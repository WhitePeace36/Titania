/*
 * Wave 853 regression test: Windows 10.0.26100 Oracle Parity for
 * COM, RPC MES, WMI, Networking (iphlpapi / ICMP / DNS), Power, and CfgMgr32.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_fail++; \
    } \
} while (0)

#define VTBL(p) (*(void ***)(p))
#define REL(p) do { if (p) { ((ULONG (WINAPI *)(void *))VTBL(p)[2])(p); (p) = NULL; } } while (0)

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? (void *)GetProcAddress(m, fn) : NULL;
}

/* ---- VEH helper for intentional AV parity (GetIfTable2(NULL)) ---- */
static jmp_buf g_av_jmp;
static volatile LONG g_av_armed;
static volatile DWORD g_av_code;
static LONG CALLBACK av_veh(PEXCEPTION_POINTERS ep)
{
    if (g_av_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_armed = 0;
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- COM helpers ---- */
static const GUID CLSID_W853_Single = { 0x8530c001, 0x4b2d, 0x4e9f, {0x91,0x23,0x45,0x67,0x89,0xab,0xcd,0x01} };
static const GUID IID_IUnk_853      = { 0x00000000, 0x0000, 0x0000, {0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID IID_ICF_853       = { 0x00000001, 0x0000, 0x0000, {0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID IID_ISpy_853      = { 0x0000001d, 0x0000, 0x0000, {0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID CLSID_WbemLoc_853 = { 0x4590f811, 0x1d3a, 0x11d0, {0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24} };
static const GUID IID_IWbemLoc_853  = { 0xdc12a687, 0x737f, 0x11cf, {0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24} };

typedef struct { void **lpVtbl; volatile LONG refs; } DummyObj;
static HRESULT WINAPI dummy_qi(void *s, const GUID *r, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (memcmp(r, &IID_IUnk_853, sizeof(GUID)) == 0) {
        *ppv = s; InterlockedIncrement(&((DummyObj *)s)->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dummy_ar(void *s) { return (ULONG)InterlockedIncrement(&((DummyObj *)s)->refs); }
static ULONG WINAPI dummy_rl(void *s) { return (ULONG)InterlockedDecrement(&((DummyObj *)s)->refs); }
static void *g_dummy_vtbl[3] = { (void *)dummy_qi, (void *)dummy_ar, (void *)dummy_rl };

typedef struct { void **lpVtbl; volatile LONG refs; volatile LONG creates; DummyObj *target; } SingleCF;
static HRESULT WINAPI cf_qi(void *s, const GUID *r, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (memcmp(r, &IID_IUnk_853, sizeof(GUID)) == 0 || memcmp(r, &IID_ICF_853, sizeof(GUID)) == 0) {
        *ppv = s; InterlockedIncrement(&((SingleCF *)s)->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_ar(void *s) { return (ULONG)InterlockedIncrement(&((SingleCF *)s)->refs); }
static ULONG WINAPI cf_rl(void *s) { return (ULONG)InterlockedDecrement(&((SingleCF *)s)->refs); }
static HRESULT WINAPI cf_create(void *s, void *outer, const GUID *r, void **ppv)
{
    SingleCF *cf = (SingleCF *)s;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    InterlockedIncrement(&cf->creates);
    return dummy_qi(cf->target, r, ppv);
}
static HRESULT WINAPI cf_lock(void *s, BOOL l) { (void)s; (void)l; return S_OK; }
static void *g_cf_vtbl[5] = { (void *)cf_qi, (void *)cf_ar, (void *)cf_rl, (void *)cf_create, (void *)cf_lock };

typedef struct {
    void **lpVtbl;
    volatile LONG refs;
    volatile LONG pre_alloc, post_alloc, pre_realloc, post_realloc, pre_free, post_free;
    volatile LONG force_realloc_fail;
    volatile LONG last_free_spyed;
} TestSpy;
static HRESULT WINAPI spy_qi(void *s, const GUID *r, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (memcmp(r, &IID_IUnk_853, sizeof(GUID)) == 0 || memcmp(r, &IID_ISpy_853, sizeof(GUID)) == 0) {
        *ppv = s; InterlockedIncrement(&((TestSpy *)s)->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG  WINAPI spy_ar(void *s) { return (ULONG)InterlockedIncrement(&((TestSpy *)s)->refs); }
static ULONG  WINAPI spy_rl(void *s) { return (ULONG)InterlockedDecrement(&((TestSpy *)s)->refs); }
static SIZE_T WINAPI spy_pre_alloc(void *s, SIZE_T cb) { InterlockedIncrement(&((TestSpy *)s)->pre_alloc); return cb == 853 ? 0 : cb; }   /* refuses 853 bytes */
static void  *WINAPI spy_post_alloc(void *s, void *p) { InterlockedIncrement(&((TestSpy *)s)->post_alloc); return p; }
static void  *WINAPI spy_pre_free(void *s, void *p, BOOL sp)
{
    TestSpy *ts = (TestSpy *)s;
    InterlockedIncrement(&ts->pre_free);
    InterlockedExchange(&ts->last_free_spyed, sp ? 1 : 0);
    return p;
}
static void   WINAPI spy_post_free(void *s, BOOL sp) { (void)sp; InterlockedIncrement(&((TestSpy *)s)->post_free); }
static SIZE_T WINAPI spy_pre_realloc(void *s, void *p, SIZE_T cb, void **ppn, BOOL sp)
{
    TestSpy *ts = (TestSpy *)s;
    (void)sp; InterlockedIncrement(&ts->pre_realloc);
    if (ppn) *ppn = p;
    if (ts->force_realloc_fail && cb > 0) return 0;
    return cb;
}
static void  *WINAPI spy_post_realloc(void *s, void *p, BOOL sp) { (void)sp; InterlockedIncrement(&((TestSpy *)s)->post_realloc); return p; }
static void  *WINAPI spy_pre_gs(void *s, void *p, BOOL sp) { (void)s; (void)sp; return p; }
static SIZE_T WINAPI spy_post_gs(void *s, SIZE_T cb, BOOL sp) { (void)s; (void)sp; return cb; }
static void  *WINAPI spy_pre_da(void *s, void *p, BOOL sp) { (void)s; (void)sp; return p; }
static int    WINAPI spy_post_da(void *s, void *p, BOOL sp, int f) { (void)s; (void)p; (void)sp; return f; }
static void   WINAPI spy_pre_min(void *s) { (void)s; }
static void   WINAPI spy_post_min(void *s) { (void)s; }
static void *g_spy_vtbl[15] = {
    (void *)spy_qi, (void *)spy_ar, (void *)spy_rl,
    (void *)spy_pre_alloc, (void *)spy_post_alloc,
    (void *)spy_pre_free, (void *)spy_post_free,
    (void *)spy_pre_realloc, (void *)spy_post_realloc,
    (void *)spy_pre_gs, (void *)spy_post_gs,
    (void *)spy_pre_da, (void *)spy_post_da,
    (void *)spy_pre_min, (void *)spy_post_min
};

typedef struct { void **lpVtbl; } DispObj;
static HRESULT WINAPI dobj_qi(void *s, const GUID *r, void **ppv) { (void)s; (void)r; if (ppv) *ppv = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dobj_ar(void *s) { (void)s; return 1; }
static ULONG WINAPI dobj_rl(void *s) { (void)s; return 1; }
static LONG  WINAPI dobj_add(void *s, LONG a, LONG b) { (void)s; return a + b; }
static void *g_dobj_vtbl[4] = { (void *)dobj_qi, (void *)dobj_ar, (void *)dobj_rl, (void *)dobj_add };

static void test_com(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)));

    /* 1. CoRevokeClassObject with a cookie never given out (Windows 11, wave_853:158) */
    CHECK(CoRevokeClassObject(0x7FFFFFFFu) == CO_E_OBJNOTREG);

    /* 2. REGCLS_SINGLEUSE auto-revokes after 1st activation */
    static DummyObj d = { g_dummy_vtbl, 1 };
    static SingleCF cf = { g_cf_vtbl, 1, 0, &d };
    DWORD cookie = 0;
    CHECK(CoRegisterClassObject(&CLSID_W853_Single, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_SINGLEUSE, &cookie) == S_OK && cookie != 0);
    IUnknown *o1 = NULL, *o2 = NULL;
    CHECK(CoCreateInstance(&CLSID_W853_Single, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&o1) == S_OK && o1 != NULL);
    if (o1) IUnknown_Release(o1);
    CHECK(cf.creates == 1);
    CHECK(CoCreateInstance(&CLSID_W853_Single, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&o2) == REGDB_E_CLASSNOTREG && o2 == NULL);
    CHECK(CoRevokeClassObject(cookie) == S_OK);
    CHECK(CoRevokeClassObject(cookie) == S_OK);

    /* 3. CoTaskMemRealloc(p, 0) frees p and returns NULL; CoTaskMemRealloc(NULL, 0) allocates */
    void *p = CoTaskMemAlloc(64);
    CHECK(p != NULL);
    void *p0 = CoTaskMemRealloc(p, 0);
    CHECK(p0 == NULL);
    void *pn0 = CoTaskMemRealloc(NULL, 0);
    CHECK(pn0 != NULL);
    CoTaskMemFree(pn0);

    /* 4. CoRegisterMallocSpy hooks, fSpyed accuracy, PreRealloc->0 preservation, and deferred revoke */
    void *pre_spy_blk = CoTaskMemAlloc(24);
    CHECK(pre_spy_blk != NULL);
    void *pre_spy_re = CoTaskMemAlloc(24);
    CHECK(pre_spy_re != NULL);
    static TestSpy spy = { g_spy_vtbl, 1, 0, 0, 0, 0, 0, 0, 0, -1 };
    CHECK(CoRegisterMallocSpy((LPMALLOCSPY)&spy) == S_OK);
    CHECK(CoRegisterMallocSpy((LPMALLOCSPY)&spy) == CO_E_OBJISREG);
    /* Free block allocated before spy registration -> fSpyed == FALSE */
    CoTaskMemFree(pre_spy_blk);
    CHECK(spy.last_free_spyed == 0);
    /* A pre-spy block that is reallocated is spied from there on (Windows 11, wave_853:198) */
    pre_spy_re = CoTaskMemRealloc(pre_spy_re, 128);
    CHECK(pre_spy_re != NULL);
    spy.last_free_spyed = -1;
    CoTaskMemFree(pre_spy_re);
    CHECK(spy.last_free_spyed == 1);
    /* Normal alloc/realloc/realloc(0) */
    void *sp = CoTaskMemAlloc(32);
    CHECK(sp != NULL);
    void *sp2 = CoTaskMemRealloc(sp, 96);
    CHECK(sp2 != NULL);
    void *sp3 = CoTaskMemRealloc(sp2, 0);
    CHECK(sp3 == NULL);
    /* PreRealloc returning 0 for n > 0 fails without freeing the original block */
    char *keep = (char *)CoTaskMemAlloc(16);
    CHECK(keep != NULL);
    if (keep) {
        memcpy(keep, "w853-keep", 10);
        spy.force_realloc_fail = 1;
        SetLastError(0xdead);
        CHECK(CoTaskMemRealloc(keep, 64) == NULL);
        CHECK(GetLastError() == 0xdead);   /* kept (the same row) */
        spy.force_realloc_fail = 0;
        /* a refused CoTaskMemAlloc has no PostAlloc either (sweep166 CoTaskMemAlloc.PreAlloc_gives_0) */
        LONG posts = spy.post_alloc;
        CHECK(CoTaskMemAlloc(853) == NULL && GetLastError() == 0xdead && spy.post_alloc == posts);
        CHECK(memcmp(keep, "w853-keep", 10) == 0);
    }
    /* Deferred revoke: E_ACCESSDENIED while spied block `keep` is live; a new block is spied too, so
     * freeing `keep` does not finalize the revoke, freeing the last one does (Windows 11, wave_853:220/223) */
    CHECK(CoRevokeMallocSpy() == E_ACCESSDENIED);
    LONG pa_before = spy.pre_alloc, post_before = spy.post_alloc;
    void *during_pend = CoTaskMemAlloc(32);
    CHECK(during_pend != NULL && spy.pre_alloc == pa_before + 1 && spy.post_alloc == post_before + 1);
    CoTaskMemFree(keep);
    CHECK(spy.last_free_spyed == 1);
    CHECK(CoRevokeMallocSpy() == E_ACCESSDENIED);
    CoTaskMemFree(during_pend);
    CHECK(spy.last_free_spyed == 1);
    CHECK(CoRevokeMallocSpy() == CO_E_OBJNOTREG);
    /* Re-register and clean immediate revoke with no live spied blocks */
    CHECK(CoRegisterMallocSpy((LPMALLOCSPY)&spy) == S_OK);
    CHECK(spy.pre_alloc >= 2 && spy.post_alloc >= 2);
    /* CoTaskMemRealloc(sp2, 0) is a Free for the spy (Windows 11, wave_853:228: three) */
    CHECK(spy.pre_realloc == 3);
    CHECK(spy.post_realloc == 2);   /* none for the one that was refused (Windows 11, sweep166 CoTaskMemRealloc.spied_block.PreRealloc_gives_0) */
    CHECK(spy.pre_free >= 3 && spy.post_free >= 3);
    CHECK(CoRevokeMallocSpy() == S_OK);
    CHECK(CoRevokeMallocSpy() == CO_E_OBJNOTREG);

    /* 5. DispInvoke missing required parameter (VT_ERROR / DISP_E_PARAMNOTFOUND) -> DISP_E_PARAMNOTOPTIONAL */
    static WCHAR nm_add[] = L"Add", nm_a[] = L"a", nm_b[] = L"b";
    static PARAMDATA pa[2] = { { nm_a, VT_I4 }, { nm_b, VT_I4 } };
    static METHODDATA md[1] = { { nm_add, pa, 10, 3, CC_STDCALL, 2, DISPATCH_METHOD, VT_I4 } };
    static INTERFACEDATA idata = { md, 1 };
    ITypeInfo *ti = NULL;
    CHECK(CreateDispTypeInfo(&idata, LOCALE_USER_DEFAULT, &ti) == S_OK && ti != NULL);
    if (ti) {
        DispObj dobj = { g_dobj_vtbl };
        VARIANT args[2], res;
        VariantInit(&args[0]); VariantInit(&args[1]); VariantInit(&res);
        args[0].vt = VT_ERROR; args[0].scode = DISP_E_PARAMNOTFOUND;
        args[1].vt = VT_I4; args[1].lVal = 5;
        DISPPARAMS dp = { args, NULL, 2, 0 };
        CHECK(DispInvoke(&dobj, ti, 10, DISPATCH_METHOD, &dp, &res, NULL, NULL) == DISP_E_PARAMNOTOPTIONAL);
        ITypeInfo_Release(ti);
    }

    /* 6. Monikers: AntiMoniker composite cancellation & FileMoniker RelativePathTo */
    IBindCtx *bc = NULL;
    IMoniker *mk1 = NULL, *mk2 = NULL, *mi = NULL, *mc = NULL, *ma = NULL, *mr = NULL, *rel = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK);
    CHECK(CreateFileMoniker(L"C:\\Alpha\\Beta\\doc.txt", &mk1) == S_OK);
    CHECK(CreateFileMoniker(L"C:\\Alpha\\other.txt", &mk2) == S_OK);
    CHECK(CreateItemMoniker(L"!", L"Sheet1", &mi) == S_OK);
    CHECK(IMoniker_ComposeWith(mk1, mi, FALSE, &mc) == S_OK && mc != NULL);
    CHECK(CreateAntiMoniker(&ma) == S_OK);
    CHECK(IMoniker_ComposeWith(mc, ma, FALSE, &mr) == S_OK && mr != NULL);
    if (mr) CHECK(IMoniker_IsEqual(mr, mk1) == S_OK);
    CHECK(IMoniker_RelativePathTo(mk1, mk2, &rel) == S_OK && rel != NULL);
    if (rel && bc) {
        LPOLESTR disp = NULL;
        CHECK(IMoniker_GetDisplayName(rel, bc, NULL, &disp) == S_OK && disp != NULL);
        if (disp) {
            CHECK(_wcsicmp(disp, L"..\\..\\other.txt") == 0);
            CoTaskMemFree(disp);
        }
        /* Roundtrip: mk1 o rel == mk2 */
        IMoniker *rt = NULL;
        CHECK(IMoniker_ComposeWith(mk1, rel, FALSE, &rt) == S_OK && rt != NULL);
        if (rt) {
            CHECK(IMoniker_IsEqual(rt, mk2) == S_OK);
            IMoniker_Release(rt);
        }
    }
    if (rel) IMoniker_Release(rel);
    /* Rooted vs relative FileMoniker -> MK_S_HIM */
    {
        IMoniker *m_root = NULL, *m_rel = NULL, *m_out = NULL;
        CHECK(CreateFileMoniker(L"\\foo\\a", &m_root) == S_OK);
        CHECK(CreateFileMoniker(L"foo\\b", &m_rel) == S_OK);
        if (m_root && m_rel) {
            CHECK(IMoniker_RelativePathTo(m_root, m_rel, &m_out) == MK_S_HIM && m_out == m_rel);
        }
        if (m_out) IMoniker_Release(m_out);
        if (m_rel) IMoniker_Release(m_rel);
        if (m_root) IMoniker_Release(m_root);
    }
    if (mr) IMoniker_Release(mr);
    if (ma) IMoniker_Release(ma);
    if (mc) IMoniker_Release(mc);
    if (mi) IMoniker_Release(mi);
    if (mk2) IMoniker_Release(mk2);
    if (mk1) IMoniker_Release(mk1);
    if (bc) IBindCtx_Release(bc);

    CoUninitialize();
}

static void test_rpc_mes(void)
{
    typedef LONG (WINAPI *fn_MesDec)(char *, ULONG, void **);
    typedef LONG (WINAPI *fn_MesEnc)(char **, ULONG *, void **);
    typedef LONG (WINAPI *fn_MesReset)(void *, ULONG, ULONG, char **, ULONG, ULONG *);
    typedef LONG (WINAPI *fn_MesFree)(void *);
    fn_MesDec pDec = (fn_MesDec)gpa("rpcrt4.dll", "MesDecodeBufferHandleCreate");
    fn_MesEnc pEnc = (fn_MesEnc)gpa("rpcrt4.dll", "MesEncodeDynBufferHandleCreate");
    fn_MesReset pReset = (fn_MesReset)gpa("rpcrt4.dll", "MesBufferHandleReset");
    fn_MesFree pFree = (fn_MesFree)gpa("rpcrt4.dll", "MesHandleFree");
    CHECK(pDec && pEnc && pReset && pFree);
    if (!pDec || !pEnc || !pReset || !pFree) return;

    ULONGLONG buf[8];
    memset(buf, 0, sizeof(buf));
    void *h = NULL;
    /* Unaligned buffer -> RPC_X_INVALID_BUFFER (1784 / 0x6f8) */
    CHECK(pDec(((char *)buf) + 1, 32, &h) == 1784);
    /* Aligned buffer -> RPC_S_OK (0) */
    char *aligned = (char *)(((uintptr_t)buf + 7u) & ~(uintptr_t)7u);
    CHECK(pDec(aligned, 32, &h) == 0 && h != NULL);
    if (h) CHECK(pFree(h) == 0);
    /* Sibling: MesBufferHandleReset with unaligned fixed buffer -> 1784 */
    char *dbuf = NULL; ULONG enc = 0; h = NULL;
    CHECK(pEnc(&dbuf, &enc, &h) == 0 && h != NULL);
    if (h) {
        char *unaligned = aligned + 1;
        CHECK(pReset(h, 1, 1, &unaligned, 32, NULL) == 1784);
        CHECK(pReset(h, 1, 1, &aligned, 32, NULL) == 0);
        CHECK(pFree(h) == 0);
    }
}

static void test_wmi(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    void *loc = NULL, *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLoc_853, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLoc_853, &loc);
    CHECK(SUCCEEDED(hr) && loc != NULL);
    if (loc) {
        typedef HRESULT (WINAPI *fn_Conn)(void *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, void **);
        typedef HRESULT (WINAPI *fn_GetObj)(void *, BSTR, LONG, void *, void **, void **);
        typedef HRESULT (WINAPI *fn_ExecQ)(void *, BSTR, BSTR, LONG, void *, void **);
        typedef HRESULT (WINAPI *fn_Next)(void *, LONG, ULONG, void **, ULONG *);
        typedef HRESULT (WINAPI *fn_Get)(void *, LPCWSTR, LONG, VARIANT *, LONG *, LONG *);

        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        hr = ((fn_Conn)VTBL(loc)[3])(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        SysFreeString(ns);
        CHECK(SUCCEEDED(hr) && svc != NULL);
        if (svc) {
            /* 1. GetObject on unknown class -> WBEM_E_NOT_FOUND (0x80041002) */
            BSTR bad = SysAllocString(L"Win32___NoSuchClassW853__");
            void *ob = NULL;
            CHECK(((fn_GetObj)VTBL(svc)[6])(svc, bad, 0, NULL, &ob, NULL) == (HRESULT)0x80041002u && ob == NULL);
            SysFreeString(bad);

            /* 2. Projected SELECT omitting key (Handle) -> __PATH is VT_NULL */
            BSTR wql = SysAllocString(L"WQL");
            WCHAR qbuf[128];
            swprintf(qbuf, 128, L"SELECT Name, ProcessId, ParentProcessId FROM Win32_Process WHERE ProcessId = %lu",
                     (unsigned long)GetCurrentProcessId());
            BSTR q = SysAllocString(qbuf);
            void *en = NULL, *pr = NULL;
            ULONG got = 0;
            CHECK(((fn_ExecQ)VTBL(svc)[20])(svc, wql, q, 0, NULL, &en) == S_OK && en != NULL);
            SysFreeString(q);
            if (en) {
                CHECK(((fn_Next)VTBL(en)[4])(en, 2000, 1, &pr, &got) == S_OK && got == 1 && pr != NULL);
                if (pr) {
                    VARIANT vp, vc;
                    VariantInit(&vp); VariantInit(&vc);
                    CHECK(((fn_Get)VTBL(pr)[4])(pr, L"__CLASS", 0, &vc, NULL, NULL) == S_OK && vc.vt == VT_BSTR);
                    CHECK(((fn_Get)VTBL(pr)[4])(pr, L"__PATH", 0, &vp, NULL, NULL) == S_OK && vp.vt == VT_NULL);
                    VariantClear(&vp); VariantClear(&vc);
                    REL(pr);
                }
                REL(en);
            }

            /* 3. SELECT * includes key (Handle) -> __PATH is non-empty BSTR */
            swprintf(qbuf, 128, L"SELECT * FROM Win32_Process WHERE ProcessId = %lu",
                     (unsigned long)GetCurrentProcessId());
            q = SysAllocString(qbuf);
            en = NULL; pr = NULL; got = 0;
            CHECK(((fn_ExecQ)VTBL(svc)[20])(svc, wql, q, 0, NULL, &en) == S_OK && en != NULL);
            SysFreeString(q);
            if (en) {
                CHECK(((fn_Next)VTBL(en)[4])(en, 2000, 1, &pr, &got) == S_OK && got == 1 && pr != NULL);
                if (pr) {
                    VARIANT vp; VariantInit(&vp);
                    CHECK(((fn_Get)VTBL(pr)[4])(pr, L"__PATH", 0, &vp, NULL, NULL) == S_OK && vp.vt == VT_BSTR && SysStringLen(vp.bstrVal) > 0);
                    VariantClear(&vp);
                    REL(pr);
                }
                REL(en);
            }
            SysFreeString(wql);
            REL(svc);
        }
        REL(loc);
    }
    CoUninitialize();
}

static volatile LONG g_if_cb_count;
static void WINAPI w853_if_cb(void *ctx, void *row, DWORD type)
{
    (void)ctx; (void)row;
    if (type == 3 /* MibInitialNotification */) InterlockedIncrement(&g_if_cb_count);
}

static void test_net_icmp_dns(void)
{
    typedef DWORD (WINAPI *fn_NameToLuidW)(const WCHAR *, ULONGLONG *);
    typedef DWORD (WINAPI *fn_NameToLuidA)(const char *, ULONGLONG *);
    typedef DWORD (WINAPI *fn_GetIfTable2)(void **);
    typedef DWORD (WINAPI *fn_CancelN2)(HANDLE);
    typedef DWORD (WINAPI *fn_NotifyIf)(USHORT, void *, void *, BOOLEAN, HANDLE *);
    typedef DWORD (WINAPI *fn_TcpStEx)(void *, ULONG);
    typedef DWORD (WINAPI *fn_UdpStEx)(void *, ULONG);
    typedef DWORD (WINAPI *fn_IpStEx)(void *, ULONG);
    typedef HANDLE (WINAPI *fn_IcmpCreate)(void);
    typedef BOOL  (WINAPI *fn_IcmpClose)(HANDLE);
    typedef DWORD (WINAPI *fn_IcmpEcho)(HANDLE, DWORD, void *, WORD, void *, void *, DWORD, DWORD);

    fn_NameToLuidW pN2LW = (fn_NameToLuidW)gpa("iphlpapi.dll", "ConvertInterfaceNameToLuidW");
    fn_NameToLuidA pN2LA = (fn_NameToLuidA)gpa("iphlpapi.dll", "ConvertInterfaceNameToLuidA");
    fn_GetIfTable2 pIfT2 = (fn_GetIfTable2)gpa("iphlpapi.dll", "GetIfTable2");
    fn_CancelN2 pCancel = (fn_CancelN2)gpa("iphlpapi.dll", "CancelMibChangeNotify2");
    fn_NotifyIf pNotify = (fn_NotifyIf)gpa("iphlpapi.dll", "NotifyIpInterfaceChange");
    fn_TcpStEx pTcpSt = (fn_TcpStEx)gpa("iphlpapi.dll", "GetTcpStatisticsEx");
    fn_UdpStEx pUdpSt = (fn_UdpStEx)gpa("iphlpapi.dll", "GetUdpStatisticsEx");
    fn_IpStEx pIpSt = (fn_IpStEx)gpa("iphlpapi.dll", "GetIpStatisticsEx");
    fn_IcmpCreate pIcmpCreate = (fn_IcmpCreate)gpa("iphlpapi.dll", "IcmpCreateFile");
    fn_IcmpClose pIcmpClose = (fn_IcmpClose)gpa("iphlpapi.dll", "IcmpCloseHandle");
    fn_IcmpEcho pIcmpEcho = (fn_IcmpEcho)gpa("iphlpapi.dll", "IcmpSendEcho");

    CHECK(pN2LW && pN2LA && pIfT2 && pCancel && pNotify && pTcpSt && pUdpSt && pIpSt);
    CHECK(pIcmpCreate && pIcmpClose && pIcmpEcho);

    /* 1. ConvertInterfaceNameToLuidW/A bogus -> ERROR_INVALID_NAME (123 / 0x7b) */
    ULONGLONG luid = 0;
    CHECK(pN2LW(L"__no_such_iface_w853__", &luid) == ERROR_INVALID_NAME);
    CHECK(pN2LA("__no_such_iface_w853__", &luid) == ERROR_INVALID_NAME);

    /* 2. GetIfTable2(NULL) -> STATUS_ACCESS_VIOLATION (0xc0000005) */
    PVOID veh = AddVectoredExceptionHandler(1, av_veh);
    g_av_code = 0;
    if (setjmp(g_av_jmp) == 0) {
        g_av_armed = 1;
        pIfT2(NULL);
        g_av_armed = 0;
    }
    RemoveVectoredExceptionHandler(veh);
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION);

    /* 3. CancelMibChangeNotify2(NULL) -> ERROR_INVALID_HANDLE (6) */
    CHECK(pCancel(NULL) == ERROR_INVALID_HANDLE);

    /* 4. NotifyIpInterfaceChange initial notification fires synchronously before return */
    g_if_cb_count = 0;
    HANDLE hn = NULL;
    CHECK(pNotify(0, (void *)w853_if_cb, NULL, TRUE, &hn) == NO_ERROR && hn != NULL);
    CHECK(g_if_cb_count == 1);
    CHECK(pCancel(hn) == NO_ERROR);

    /* 5. GetTcpStatisticsEx / GetUdpStatisticsEx bad AF -> ERROR_NOT_SUPPORTED (50); GetIpStatisticsEx ->
     * ERROR_INVALID_PARAMETER on Win11 26100 (Wave 914, 2172543b; tests/wave_914.c) */
    BYTE stats_buf[128];
    CHECK(pTcpSt(stats_buf, 99) == ERROR_NOT_SUPPORTED);
    CHECK(pUdpSt(stats_buf, 99) == ERROR_NOT_SUPPORTED);
    CHECK(pIpSt(stats_buf, 99) == ERROR_INVALID_PARAMETER);

    /* 6. ICMP invalid handle & small buf -> ERROR_INVALID_PARAMETER (87) */
    SetLastError(0);
    CHECK(!pIcmpClose(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_PARAMETER);
    BYTE rbuf[128];
    char msg[4] = "abc";
    SetLastError(0);
    CHECK(pIcmpEcho(INVALID_HANDLE_VALUE, 0x0100007Fu, msg, 3, NULL, rbuf, sizeof(rbuf), 500) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER);
    HANDLE hi = pIcmpCreate();
    CHECK(hi != INVALID_HANDLE_VALUE);
    if (hi != INVALID_HANDLE_VALUE) {
        BYTE small_b[4] = { 0 };
        SetLastError(0);
        CHECK(pIcmpEcho(hi, 0x0100007Fu, msg, 3, NULL, small_b, sizeof(small_b), 500) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(pIcmpClose(hi));
    }

    /* 7. GetAddrInfoExW & GetAddrInfoExA bad namespace -> WSASERVICE_NOT_FOUND (10108 / 0x277c) */
    WSADATA wd;
    CHECK(WSAStartup(0x0202, &wd) == 0);
    typedef int (WINAPI *fn_GaiW)(const WCHAR *, const WCHAR *, DWORD, void *, void *, void **, void *, void *, void *, HANDLE *);
    typedef int (WINAPI *fn_GaiA)(const char *, const char *, DWORD, void *, void *, void **, void *, void *, void *, HANDLE *);
    fn_GaiW pGaiW = (fn_GaiW)gpa("ws2_32.dll", "GetAddrInfoExW");
    fn_GaiA pGaiA = (fn_GaiA)gpa("ws2_32.dll", "GetAddrInfoExA");
    CHECK(pGaiW && pGaiA);
    if (pGaiW && pGaiA) {
        void *res = (void *)0x1;
        CHECK(pGaiW(L"localhost", L"80", 99999u, NULL, NULL, &res, NULL, NULL, NULL, NULL) == 10108 && res == NULL);
        res = (void *)0x1;
        CHECK(pGaiA("localhost", "80", 99999u, NULL, NULL, &res, NULL, NULL, NULL, NULL) == 10108 && res == NULL);
    }
    WSACleanup();
}

static void test_pwr_cm(void)
{
    /* 1. CallNtPowerInformation(SystemBatteryState) small buffer -> STATUS_BUFFER_TOO_SMALL (0xc0000023) */
    typedef LONG (WINAPI *fn_Pwr)(int, void *, ULONG, void *, ULONG);
    fn_Pwr pPwr = (fn_Pwr)gpa("powrprof.dll", "CallNtPowerInformation");
    CHECK(pPwr != NULL);
    if (pPwr) {
        BYTE small_b[4] = { 0 };
        BYTE full_b[32] = { 0 };
        CHECK((DWORD)pPwr(5, NULL, 0, small_b, sizeof(small_b)) == 0xC0000023u);
        CHECK((DWORD)pPwr(5, NULL, 0, full_b, sizeof(full_b)) == 0u);
    }

    /* 2. CM_Get_Device_Interface_ListW with len=0 -> CR_INVALID_POINTER (0x3) */
    typedef DWORD (WINAPI *fn_CmIfW)(const GUID *, const WCHAR *, WCHAR *, ULONG, ULONG);
    typedef DWORD (WINAPI *fn_CmIfA)(const GUID *, const char *, char *, ULONG, ULONG);
    fn_CmIfW pIfW = (fn_CmIfW)gpa("cfgmgr32.dll", "CM_Get_Device_Interface_ListW");
    fn_CmIfA pIfA = (fn_CmIfA)gpa("cfgmgr32.dll", "CM_Get_Device_Interface_ListA");
    CHECK(pIfW && pIfA);
    if (pIfW && pIfA) {
        static const GUID bogus = { 0xdeadbeef, 0x1234, 0x5678, {1,2,3,4,5,6,7,8} };
        WCHAR wb[2] = { 0 };
        char ab[2] = { 0 };
        CHECK(pIfW(&bogus, NULL, wb, 0, 0) == 0x3u);
        CHECK(pIfA(&bogus, NULL, ab, 0, 0) == 0x3u);
    }
}

int main(void)
{
    test_com();
    test_rpc_mes();
    test_wmi();
    test_net_icmp_dns();
    test_pwr_cm();
    if (g_fail) {
        fprintf(stderr, "WAVE_853 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_853 OK\n");
    return 0;
}
