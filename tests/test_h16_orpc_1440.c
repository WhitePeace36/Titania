/*
 * Regression test for Hunt-16 ORPC / COM / Post-AppCall / SelfPin / Guest-Heap batch:
 *   1. src/p2_security_ext.cpp   (H16O-11): AuthzAccessCheck callback ACE pointer in guest VM/heap
 *   2. src/p3_nobuiltin_a.cpp    (H16N-10): WdsPublishImmediateEx post-AppCall *pdwResult + WDS callback guest-heap pData/pwszEvent
 *   3. src/p3_zero_empty.cpp     (H16O-8):  InstallEngineObj::RegisterInstallEngineCallback SelfPin across cb->AddRef()
 *   4. src/d3dcompiler_link.cpp  (SIB-H16CB-5): FunctionLinkingGraph::CallFunction SelfPin + post-AppCall *out_node
 *   5. src/quartz.cpp            (SIB-H16CB-19): FilterInfo::get_Filter + FilterGraph::{AddFilter,SetSyncSource,SetSite} SelfPin
 *   6. src/combase_proxy_ext.cpp (SIB-H16IO-18): NdrpFindInterface post-AppCall *ppInfo/*pIndex
 *   7. src/ole32_ole.cpp         (SIB-H16IO-19): ReadClassStg / ReadFmtUserTypeStg post-AppCall outputs
 *   8. src/ole32_moniker.cpp     (SIB-H16IO-19): RelativePathTo / Enum / Next / GetSizeMax / Hash / Inverse / GetDisplayName / MkParseDisplayName
 *   9. src/orpc.cpp              (H16O-5, SIB-H16IO-15): mgr_qi & ndr_proxy SelfPin + post-AppCall *out + ChannelBase probes + export_itf vtable probe
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <olectl.h>
#include <ocidl.h>
#include <rpcproxy.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

static void check_fail(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "FAIL: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    fflush(stderr);
    g_fails++;
}

#define CHECK(cond, ...) do { if (!(cond)) check_fail(__VA_ARGS__); } while (0)

static void check_guest_ptr(const void *p, const char *what)
{
    CHECK(p != NULL, "%s: NULL pointer", what);
    if (!p) return;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T r = VirtualQuery(p, &mbi, sizeof(mbi));
    CHECK(r == sizeof(mbi) && mbi.State == MEM_COMMIT,
          "%s: ptr=%p not in committed guest VM (vq=%lu state=0x%lx)",
          what, p, (unsigned long)r, (unsigned long)mbi.State);
#if !defined(_WIN64)
    CHECK((uintptr_t)p < 0x7FFF0000u, "%s: i386 ptr=%p exceeds 2GiB user limit", what, p);
#endif
    CHECK(HeapValidate(GetProcessHeap(), 0, p) != 0,
          "%s: ptr=%p not allocated from guest process heap (HeapValidate=0)", what, p);
}

/* =========================================================================
 * 1. H16O-11: src/p2_security_ext.cpp — AuthzAccessCheck callback ACE pointer
 * ========================================================================= */
typedef BOOL (WINAPI *pfn_authz_cb_t)(HANDLE, PVOID, PVOID, PBOOL);
typedef BOOL (WINAPI *pfn_authz_init_rm_t)(DWORD, pfn_authz_cb_t, PVOID, PVOID, LPCWSTR, HANDLE *);
typedef BOOL (WINAPI *pfn_authz_free_rm_t)(HANDLE);
typedef BOOL (WINAPI *pfn_authz_init_ctx_tok_t)(DWORD, HANDLE, HANDLE, PLARGE_INTEGER, LUID, PVOID, HANDLE *);
typedef BOOL (WINAPI *pfn_authz_free_ctx_t)(HANDLE);
typedef BOOL (WINAPI *pfn_authz_free_res_t)(HANDLE);

typedef struct {
    ACCESS_MASK DesiredAccess;
    PSID PrincipalSelfSid;
    PVOID ObjectTypeList;
    DWORD ObjectTypeListLength;
    PVOID OptionalArguments;
} TEST_AUTHZ_ACCESS_REQUEST;

typedef struct {
    DWORD ResultListLength;
    PACCESS_MASK GrantedAccessMask;
    PDWORD SaclEvaluationResults;
    PDWORD Error;
} TEST_AUTHZ_ACCESS_REPLY;

typedef BOOL (WINAPI *pfn_authz_access_check_t)(DWORD, HANDLE, TEST_AUTHZ_ACCESS_REQUEST *,
                                                HANDLE, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *,
                                                DWORD, TEST_AUTHZ_ACCESS_REPLY *, HANDLE *);

static int g_authz_cb_calls = 0;

static BOOL WINAPI test_authz_cb(HANDLE hCtx, PVOID pAce, PVOID pArgs, PBOOL pbAceApplicable)
{
    (void)hCtx; (void)pArgs;
    g_authz_cb_calls++;
    check_guest_ptr(pAce, "AuthzAccessCheck callback pAce");
    if (pAce) {
        BYTE *sid = (BYTE *)pAce + 8; /* offsetof(ACCESS_ALLOWED_CALLBACK_ACE, SidStart) */
        CHECK(IsValidSid(sid) != 0, "AuthzAccessCheck callback IsValidSid(pAce->SidStart) failed");
        BYTE hdr[8] = {0};
        SIZE_T nread = 0;
        CHECK(ReadProcessMemory(GetCurrentProcess(), pAce, hdr, sizeof(hdr), &nread) && nread == sizeof(hdr),
              "AuthzAccessCheck callback ReadProcessMemory(pAce) failed err=%lu", (unsigned long)GetLastError());
    }
    *pbAceApplicable = TRUE;
    return TRUE;
}

static void test_p2_security_authz_ace(void)
{
    HMODULE m = LoadLibraryW(L"authz.dll");
    CHECK(m != NULL, "LoadLibrary authz.dll");
    if (!m) return;

    pfn_authz_init_rm_t pInitRM = (pfn_authz_init_rm_t)(void *)GetProcAddress(m, "AuthzInitializeResourceManager");
    pfn_authz_free_rm_t pFreeRM = (pfn_authz_free_rm_t)(void *)GetProcAddress(m, "AuthzFreeResourceManager");
    pfn_authz_init_ctx_tok_t pInitCtx = (pfn_authz_init_ctx_tok_t)(void *)GetProcAddress(m, "AuthzInitializeContextFromToken");
    pfn_authz_free_ctx_t pFreeCtx = (pfn_authz_free_ctx_t)(void *)GetProcAddress(m, "AuthzFreeContext");
    pfn_authz_access_check_t pCheck = (pfn_authz_access_check_t)(void *)GetProcAddress(m, "AuthzAccessCheck");
    pfn_authz_free_res_t pFreeRes = (pfn_authz_free_res_t)(void *)GetProcAddress(m, "AuthzFreeHandle");
    CHECK(pInitRM && pFreeRM && pInitCtx && pFreeCtx && pCheck && pFreeRes, "authz exports missing");
    if (!pInitRM || !pCheck) return;

    HANDLE rm = NULL;
    CHECK(pInitRM(1 /* AUTHZ_RM_FLAG_NO_AUDIT */, test_authz_cb, NULL, NULL, L"test", &rm) && rm,
          "AuthzInitializeResourceManager failed err=%lu", (unsigned long)GetLastError());
    if (!rm) return;

    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) != 0, "OpenProcessToken failed");
    HANDLE ctx = NULL;
    LUID z = {0, 0};
    if (tok) {
        CHECK(pInitCtx(0, tok, rm, NULL, z, NULL, &ctx) && ctx,
              "AuthzInitializeContextFromToken failed err=%lu", (unsigned long)GetLastError());
        CloseHandle(tok);
    }
    if (ctx) {
        /* Build SD with an ACCESS_ALLOWED_CALLBACK_ACE (type=9) for Everyone (S-1-1-0). */
        SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
        PSID world_sid = NULL;
        CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid) != 0,
              "AllocateAndInitializeSid failed");
        if (world_sid) {
            DWORD sid_len = GetLengthSid(world_sid);
            DWORD ace_sz = 8 + sid_len;
            DWORD acl_sz = (DWORD)sizeof(ACL) + ace_sz;
            BYTE acl_buf[128];
            memset(acl_buf, 0, sizeof(acl_buf));
            PACL pacl = (PACL)acl_buf;
            CHECK(InitializeAcl(pacl, acl_sz, ACL_REVISION) != 0, "InitializeAcl failed");
            BYTE ace_buf[64];
            memset(ace_buf, 0, sizeof(ace_buf));
            ACE_HEADER *ah = (ACE_HEADER *)ace_buf;
            ah->AceType = 9; /* ACCESS_ALLOWED_CALLBACK_ACE_TYPE */
            ah->AceFlags = 0;
            ah->AceSize = (WORD)ace_sz;
            DWORD mask = 0x00000001u;
            memcpy(ace_buf + 4, &mask, 4);
            memcpy(ace_buf + 8, world_sid, sid_len);
            CHECK(AddAce(pacl, ACL_REVISION, MAXDWORD, ace_buf, ace_sz) != 0, "AddAce failed");

            SECURITY_DESCRIPTOR sd;
            CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) != 0, "InitSD failed");
            CHECK(SetSecurityDescriptorDacl(&sd, TRUE, pacl, FALSE) != 0, "SetSDDacl failed");

            TEST_AUTHZ_ACCESS_REQUEST req;
            memset(&req, 0, sizeof(req));
            req.DesiredAccess = 0x00000001u;
            ACCESS_MASK granted = 0;
            DWORD err = 0;
            TEST_AUTHZ_ACCESS_REPLY rep;
            memset(&rep, 0, sizeof(rep));
            rep.ResultListLength = 1;
            rep.GrantedAccessMask = &granted;
            rep.Error = &err;

            g_authz_cb_calls = 0;
            HANDLE hres = NULL;
            BOOL ok = pCheck(0, ctx, &req, NULL, &sd, NULL, 0, &rep, &hres);
            CHECK(ok && g_authz_cb_calls == 1 && granted == 0x1u && err == ERROR_SUCCESS,
                  "AuthzAccessCheck failed ok=%d calls=%d granted=0x%lx err=%lu",
                  ok, g_authz_cb_calls, (unsigned long)granted, (unsigned long)err);
            if (hres) pFreeRes(hres);
            FreeSid(world_sid);
        }
        pFreeCtx(ctx);
    }
    pFreeRM(rm);
}

/* =========================================================================
 * 2. H16N-10: src/p3_nobuiltin_a.cpp — WdsPublishImmediateEx & WdsIterateQueue
 * ========================================================================= */
static DWORD *g_wds_result_page = NULL;
static int g_wds_sub_calls = 0;
static int g_wds_iter_calls = 0;

static DWORD WINAPI test_wds_sub_cb(DWORD dwEventId, void *pData, void *pvCtx)
{
    (void)dwEventId; (void)pvCtx;
    g_wds_sub_calls++;
    check_guest_ptr(pData, "WdsSubscribeEx callback pData");
    if (g_wds_result_page) {
        VirtualFree(g_wds_result_page, 0, MEM_RELEASE);
        g_wds_result_page = NULL;
    }
    return 0x1234u;
}

static BOOL WINAPI test_wds_iter_cb(const WCHAR *pwszEvent, void *pData, void *pvCtx)
{
    (void)pvCtx;
    g_wds_iter_calls++;
    check_guest_ptr(pwszEvent, "WdsIterateQueue callback pwszEvent");
    check_guest_ptr(pData, "WdsIterateQueue callback pData");
    return TRUE;
}

static void test_p3_nobuiltin_wds(void)
{
    HMODULE m = LoadLibraryW(L"wdscore.dll");
    CHECK(m != NULL, "LoadLibrary wdscore.dll");
    if (!m) return;

    typedef ULONG_PTR (WINAPI *sub_t)(DWORD, const WCHAR *, DWORD, void *, void *);
    typedef BOOL (WINAPI *unsub_t)(ULONG_PTR);
    typedef BOOL (WINAPI *pub_imm_t)(DWORD, const WCHAR *, const void *, DWORD, DWORD *);
    typedef BOOL (WINAPI *pub_ex_t)(DWORD, const WCHAR *, const void *, DWORD, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *iter_t)(DWORD, const WCHAR *, void *, void *, DWORD, void *, void *);
    typedef BOOL (WINAPI *init_u32_t)(void *, DWORD);

    sub_t pSub = (sub_t)(void *)GetProcAddress(m, "WdsSubscribeEx");
    unsub_t pUnsub = (unsub_t)(void *)GetProcAddress(m, "WdsUnsubscribe");
    pub_imm_t pPubImm = (pub_imm_t)(void *)GetProcAddress(m, "WdsPublishImmediateEx");
    pub_ex_t pPubEx = (pub_ex_t)(void *)GetProcAddress(m, "WdsPublishEx");
    iter_t pIter = (iter_t)(void *)GetProcAddress(m, "WdsIterateQueue");
    init_u32_t pInitU32 = (init_u32_t)(void *)GetProcAddress(m, "WdsInitializeDataUInt32");
    CHECK(pSub && pUnsub && pPubImm && pPubEx && pIter && pInitU32, "wdscore exports missing");
    if (!pSub || !pPubImm || !pIter) return;

    BYTE wds_data[64];
    memset(wds_data, 0, sizeof(wds_data));
    CHECK(pInitU32(wds_data, 42) != 0, "WdsInitializeDataUInt32 failed");

    /* 2a. WdsPublishImmediateEx: callback checks guest pData AND unmaps pdwResult */
    g_wds_sub_calls = 0;
    ULONG_PTR cookie = pSub(77, L"H16TestEvent", 0, (void *)test_wds_sub_cb, NULL);
    CHECK(cookie != 0, "WdsSubscribeEx failed");
    if (cookie) {
        g_wds_result_page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(g_wds_result_page != NULL, "VirtualAlloc wds result page");
        if (g_wds_result_page) {
            BOOL ok = pPubImm(77, L"H16TestEvent", wds_data, 0, g_wds_result_page);
            CHECK(!ok && g_wds_sub_calls == 1,
                  "WdsPublishImmediateEx after pdwResult unmap expected FALSE (ok=%d calls=%d)",
                  ok, g_wds_sub_calls);
            if (g_wds_result_page) { VirtualFree(g_wds_result_page, 0, MEM_RELEASE); g_wds_result_page = NULL; }
        }
        pUnsub(cookie);
    }

    /* 2b. WdsIterateQueue: callback checks guest pwszEvent and pData */
    g_wds_iter_calls = 0;
    CHECK(pPubEx(88, L"H16QueueEvent", wds_data, 0, 0, 0, 0) != 0, "WdsPublishEx failed");
    CHECK(pIter(88, L"H16QueueEvent", (void *)test_wds_iter_cb, NULL, 0, NULL, NULL) != 0, "WdsIterateQueue failed");
    CHECK(g_wds_iter_calls >= 1, "WdsIterateQueue callback not called");
}

/* =========================================================================
 * 3. H16O-8: src/p3_zero_empty.cpp — InstallEngineObj::RegisterInstallEngineCallback
 * ========================================================================= */
static const GUID CLSID_InstallEngine_t = { 0x6e449686, 0xc509, 0x11cf, { 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c } };
static const GUID IID_IInstallEngine2_t = { 0x6e449689, 0xc509, 0x11cf, { 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c } };

typedef struct {
    void **lpVtbl;
    LONG refs;
    LONG releases;
    IUnknown *eng_to_release;
} EvilInsCb;

static HRESULT WINAPI ins_cb_qi(void *self, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = self;
    return S_OK;
}
static ULONG WINAPI ins_cb_addref(void *self)
{
    EvilInsCb *c = (EvilInsCb *)self;
    if (c->eng_to_release) {
        IUnknown *u = c->eng_to_release;
        c->eng_to_release = NULL;
        IUnknown_Release(u);
    }
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI ins_cb_release(void *self)
{
    EvilInsCb *c = (EvilInsCb *)self;
    InterlockedIncrement(&c->releases);
    return (ULONG)InterlockedDecrement(&c->refs);
}
static void *g_ins_cb_vtbl[3] = { (void *)ins_cb_qi, (void *)ins_cb_addref, (void *)ins_cb_release };

static void test_p3_zero_empty_inseng(void)
{
    IUnknown *eng = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_InstallEngine_t, NULL, CLSCTX_INPROC_SERVER, &IID_IInstallEngine2_t, (void **)&eng);
    CHECK(SUCCEEDED(hr) && eng != NULL, "CoCreateInstance(CLSID_InstallEngine) failed hr=0x%lx", (unsigned long)hr);
    if (!eng) return;

    EvilInsCb cb;
    memset(&cb, 0, sizeof(cb));
    cb.lpVtbl = g_ins_cb_vtbl;
    cb.refs = 1;
    cb.eng_to_release = eng;

    /* Slot 10 = RegisterInstallEngineCallback (IUnknown 0..2, 7 methods 3..9, Register=10) */
    typedef HRESULT (WINAPI *reg_cb_t)(void *, void *);
    void **vt = *(void ***)eng;
    hr = ((reg_cb_t)vt[10])(eng, &cb);
    CHECK(hr == S_OK, "RegisterInstallEngineCallback failed hr=0x%lx", (unsigned long)hr);
    /* With SelfPin, eng stayed alive across AddRef, stored cb, then released eng -> ~InstallEngineObj called cb->Release(). */
    CHECK(cb.eng_to_release == NULL && cb.releases == 1 && cb.refs == 1,
          "InstallEngine SelfPin failed: releases=%ld refs=%ld (expected 1, 1)",
          (long)cb.releases, (long)cb.refs);
}

/* =========================================================================
 * 4. SIB-H16CB-5: src/d3dcompiler_link.cpp — FunctionLinkingGraph::CallFunction
 * ========================================================================= */
typedef struct {
    void **lpVtbl;
    LONG refs;
    LONG releases;
    IUnknown *flg_to_release;
    void *page_to_unmap;
} EvilD3dMod;

static HRESULT WINAPI d3dmod_qi(void *self, REFIID riid, void **ppv) { (void)self; (void)riid; *ppv = NULL; return E_NOINTERFACE; }
static ULONG WINAPI d3dmod_addref(void *self)
{
    EvilD3dMod *m = (EvilD3dMod *)self;
    if (m->flg_to_release) {
        IUnknown *u = m->flg_to_release;
        m->flg_to_release = NULL;
        IUnknown_Release(u);
    }
    if (m->page_to_unmap) {
        void *p = m->page_to_unmap;
        m->page_to_unmap = NULL;
        VirtualFree(p, 0, MEM_RELEASE);
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI d3dmod_release(void *self)
{
    EvilD3dMod *m = (EvilD3dMod *)self;
    InterlockedIncrement(&m->releases);
    return (ULONG)InterlockedDecrement(&m->refs);
}
static void *g_d3dmod_vtbl[5] = { (void *)d3dmod_qi, (void *)d3dmod_addref, (void *)d3dmod_release, NULL, NULL };

static void test_d3dcompiler_flg_callfn(void)
{
    HMODULE m = LoadLibraryW(L"d3dcompiler_47.dll");
    CHECK(m != NULL, "LoadLibrary d3dcompiler_47.dll");
    if (!m) return;
    typedef HRESULT (WINAPI *create_flg_t)(UINT, IUnknown **);
    create_flg_t pCreate = (create_flg_t)(void *)GetProcAddress(m, "D3DCreateFunctionLinkingGraph");
    CHECK(pCreate != NULL, "D3DCreateFunctionLinkingGraph missing");
    if (!pCreate) return;

    typedef HRESULT (WINAPI *call_fn_t)(void *, const char *, void *, const char *, IUnknown **);

    /* 4a: SelfPin across mod->AddRef() dropping last ref on FunctionLinkingGraph */
    IUnknown *flg = NULL;
    HRESULT hr = pCreate(0, &flg);
    CHECK(SUCCEEDED(hr) && flg != NULL, "D3DCreateFunctionLinkingGraph failed hr=0x%lx", (unsigned long)hr);
    if (flg) {
        EvilD3dMod mod;
        memset(&mod, 0, sizeof(mod));
        mod.lpVtbl = g_d3dmod_vtbl;
        mod.refs = 1;
        mod.flg_to_release = flg;

        IUnknown *node = NULL;
        /* Slot 6 = CallFunction (0..2 IUnknown, 3 CreateModuleInstance, 4 SetInput, 5 SetOutput, 6 CallFunction) */
        hr = ((call_fn_t)(*(void ***)flg)[6])(flg, "ns", &mod, "MyFunc", &node);
        CHECK(hr == S_OK && node != NULL, "CallFunction(SelfPin) failed hr=0x%lx", (unsigned long)hr);
        if (node) IUnknown_Release(node);
        CHECK(mod.flg_to_release == NULL && mod.releases == 1 && mod.refs == 1,
              "CallFunction SelfPin failed: mod releases=%ld refs=%ld (expected 1, 1)",
              (long)mod.releases, (long)mod.refs);
    }

    /* 4b: Post-AppCall *out_node unmap */
    flg = NULL;
    hr = pCreate(0, &flg);
    if (SUCCEEDED(hr) && flg) {
        IUnknown **out_page = (IUnknown **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(out_page != NULL, "VirtualAlloc d3dcompiler out_page");
        if (out_page) {
            EvilD3dMod mod2;
            memset(&mod2, 0, sizeof(mod2));
            mod2.lpVtbl = g_d3dmod_vtbl;
            mod2.refs = 1;
            mod2.page_to_unmap = out_page;

            hr = ((call_fn_t)(*(void ***)flg)[6])(flg, NULL, &mod2, "MyFunc2", out_page);
            CHECK(hr == E_POINTER, "CallFunction(unmap out_node) expected E_POINTER got 0x%lx", (unsigned long)hr);
            CHECK(mod2.releases == 1 && mod2.refs == 1,
                  "CallFunction(unmap out_node) leaked mod ref: releases=%ld refs=%ld",
                  (long)mod2.releases, (long)mod2.refs);
        }
        IUnknown_Release(flg);
    }
}

/* =========================================================================
 * 5. SIB-H16CB-19: src/quartz.cpp — FilterInfo::get_Filter & FilterGraph SelfPins
 * ========================================================================= */
static const GUID CLSID_FilterGraphNoThread_t = { 0xe436ebb8, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IFilterGraph_t          = { 0x56a8689f, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IMediaFilter_t          = { 0x56a86899, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IMediaControl_t         = { 0x56a868b1, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IAMCollection_t         = { 0x56a868b9, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IFilterInfo_t           = { 0x56a868ba, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IObjectWithSite_t       = { 0xfc4801a3, 0x2ba9, 0x11cf, { 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52 } };

typedef struct {
    void **lpVtbl;
    LONG refs;
    LONG releases;
    IUnknown *release_on_addref;
    IUnknown *release_on_join;
    IUnknown *release_on_qi_clk;
    void *unmap_on_addref;
} EvilQuartzObj;

static HRESULT WINAPI qobj_qi(void *self, REFIID riid, void **ppv)
{
    EvilQuartzObj *o = (EvilQuartzObj *)self;
    if (o->release_on_qi_clk) {
        IUnknown *u = o->release_on_qi_clk;
        o->release_on_qi_clk = NULL;
        IUnknown_Release(u);
    }
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = self; ((ULONG (WINAPI *)(void *))(*(void ***)self)[1])(self); return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI qobj_addref(void *self)
{
    EvilQuartzObj *o = (EvilQuartzObj *)self;
    if (o->release_on_addref) {
        IUnknown *u = o->release_on_addref;
        o->release_on_addref = NULL;
        IUnknown_Release(u);
    }
    if (o->unmap_on_addref) {
        void *p = o->unmap_on_addref;
        o->unmap_on_addref = NULL;
        VirtualFree(p, 0, MEM_RELEASE);
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI qobj_release(void *self)
{
    EvilQuartzObj *o = (EvilQuartzObj *)self;
    InterlockedIncrement(&o->releases);
    return (ULONG)InterlockedDecrement(&o->refs);
}
static HRESULT WINAPI qobj_stub_ok(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI qobj_stub_2(void *self, void *a) { (void)self; (void)a; return S_OK; }
static HRESULT WINAPI qobj_stub_3(void *self, void *a, void *b)
{
    EvilQuartzObj *o = (EvilQuartzObj *)self;
    (void)a; (void)b;
    if (!a && o->release_on_join) {
        IUnknown *u = o->release_on_join;
        o->release_on_join = NULL;
        IUnknown_Release(u);
    }
    return S_OK;
}
static HRESULT WINAPI qobj_enum_pins(void *self, void **pp) { (void)self; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI qobj_get_state(void *self, DWORD ms, DWORD *st) { (void)self; (void)ms; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI qobj_run(void *self, int64_t t) { (void)self; (void)t; return S_OK; }

/* IBaseFilter has 15 slots (0..14): 0-2 IUnknown, 3 GetClassID, 4 Stop, 5 Pause, 6 Run, 7 GetState, 8 SetSyncSource, 9 GetSyncSource, 10 EnumPins, 11 FindPin, 12 QueryFilterInfo, 13 JoinFilterGraph, 14 QueryVendorInfo */
static void *g_qobj_vtbl[16] = {
    (void *)qobj_qi, (void *)qobj_addref, (void *)qobj_release,
    (void *)qobj_stub_2, (void *)qobj_stub_ok, (void *)qobj_stub_ok,
    (void *)qobj_run, (void *)qobj_get_state, (void *)qobj_stub_2,
    (void *)qobj_stub_2, (void *)qobj_enum_pins, (void *)qobj_stub_3,
    (void *)qobj_stub_2, (void *)qobj_stub_3, (void *)qobj_stub_2, NULL
};

typedef struct {
    void **lpVtbl;
    LONG refs;
    IUnknown *release_on_qdir;
} EvilQuartzPin;

static HRESULT WINAPI qpin_qi(void *s, REFIID r, void **p) { (void)s;(void)r;*p=NULL; return E_NOINTERFACE; }
static ULONG WINAPI qpin_ar(void *s) { return (ULONG)InterlockedIncrement(&((EvilQuartzPin *)s)->refs); }
static ULONG WINAPI qpin_rel(void *s) { return (ULONG)InterlockedDecrement(&((EvilQuartzPin *)s)->refs); }
static HRESULT WINAPI qpin_qdir(void *s, int *dir)
{
    EvilQuartzPin *p = (EvilQuartzPin *)s;
    if (p->release_on_qdir) {
        IUnknown *u = p->release_on_qdir;
        p->release_on_qdir = NULL;
        IUnknown_Release(u);
    }
    *dir = 1; /* PINDIR_OUTPUT */
    return S_OK;
}
static HRESULT WINAPI qpin_qinfo(void *s, void *info) { (void)s;(void)info; return E_NOTIMPL; }
static HRESULT WINAPI qpin_stub(void *s) { (void)s; return E_NOTIMPL; }
/* IPin: 0-2 IUnknown, 3 Connect, 4 ReceiveConnection, 5 Disconnect, 6 ConnectedTo, 7 ConnectionMediaType, 8 QueryPinInfo, 9 QueryDirection */
static void *g_qpin_vtbl[11] = {
    (void *)qpin_qi, (void *)qpin_ar, (void *)qpin_rel,
    (void *)qpin_stub, (void *)qpin_stub, (void *)qpin_stub,
    (void *)qpin_stub, (void *)qpin_stub, (void *)qpin_qinfo, (void *)qpin_qdir, NULL
};

static void test_quartz_selfpin(void)
{
    typedef HRESULT (WINAPI *add_flt_t)(void *, void *, const WCHAR *);
    typedef HRESULT (WINAPI *set_clk_t)(void *, void *);
    typedef HRESULT (WINAPI *set_site_t)(void *, void *);
    typedef HRESULT (WINAPI *get_fcol_t)(void *, IDispatch **);
    typedef HRESULT (WINAPI *col_item_t)(void *, LONG, IUnknown **);
    typedef HRESULT (WINAPI *fi_get_flt_t)(void *, IUnknown **);

    /* 5a: FilterInfoImpl::get_Filter SelfPin (SIB-H16CB-19) */
    IUnknown *fg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraphNoThread_t, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph_t, (void **)&fg);
    CHECK(SUCCEEDED(hr) && fg != NULL, "CoCreateInstance(CLSID_FilterGraphNoThread) hr=0x%lx", (unsigned long)hr);
    if (fg) {
        EvilQuartzObj flt;
        memset(&flt, 0, sizeof(flt));
        flt.lpVtbl = g_qobj_vtbl;
        flt.refs = 1;
        /* IFilterGraph::AddFilter is slot 3 */
        hr = ((add_flt_t)(*(void ***)fg)[3])(fg, &flt, L"TestFilter");
        CHECK(hr == S_OK, "IFilterGraph::AddFilter failed hr=0x%lx", (unsigned long)hr);

        IUnknown *mc = NULL;
        hr = IUnknown_QueryInterface(fg, &IID_IMediaControl_t, (void **)&mc);
        CHECK(SUCCEEDED(hr) && mc != NULL, "QI IMediaControl failed hr=0x%lx", (unsigned long)hr);
        if (mc) {
            /* IMediaControl: IDispatch (0..6), 7 Run, 8 Pause, 9 Stop, 10 GetState, 11 RenderFile, 12 AddSourceFilter, 13 get_FilterCollection */
            IDispatch *col_disp = NULL;
            hr = ((get_fcol_t)(*(void ***)mc)[13])(mc, &col_disp);
            CHECK(SUCCEEDED(hr) && col_disp != NULL, "get_FilterCollection failed hr=0x%lx", (unsigned long)hr);
            if (col_disp) {
                IUnknown *col = NULL;
                hr = IDispatch_QueryInterface(col_disp, &IID_IAMCollection_t, (void **)&col);
                CHECK(SUCCEEDED(hr) && col != NULL, "QI IAMCollection failed hr=0x%lx", (unsigned long)hr);
                if (col) {
                    /* IAMCollection: IDispatch (0..6), 7 get_Count, 8 Item */
                    IUnknown *item = NULL;
                    hr = ((col_item_t)(*(void ***)col)[8])(col, 0, &item);
                    CHECK(SUCCEEDED(hr) && item != NULL, "IAMCollection::Item(0) failed hr=0x%lx", (unsigned long)hr);
                    if (item) {
                        IUnknown *fi = NULL;
                        hr = IUnknown_QueryInterface(item, &IID_IFilterInfo_t, (void **)&fi);
                        IUnknown_Release(item);
                        /* Drop collection refs so fi's refcount is 1 (caller holds the last ref). */
                        IUnknown_Release(col); col = NULL;
                        IDispatch_Release(col_disp); col_disp = NULL;
                        CHECK(SUCCEEDED(hr) && fi != NULL, "QI IFilterInfo failed hr=0x%lx", (unsigned long)hr);
                        if (fi) {
                            /* Release fi inside flt->AddRef() while also unmapping out! */
                            IUnknown **out_page = (IUnknown **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                            CHECK(out_page != NULL, "VirtualAlloc fi out_page");
                            if (out_page) {
                                LONG before_refs = flt.refs;
                                flt.release_on_addref = fi;
                                flt.unmap_on_addref = out_page;
                                /* IFilterInfo: IDispatch (0..6), 7 FindPin, 8 get_Name, 9 get_VendorInfo, 10 get_Filter */
                                hr = ((fi_get_flt_t)(*(void ***)fi)[10])(fi, out_page);
                                CHECK(hr == E_POINTER, "FilterInfo::get_Filter(self-release+unmap) expected E_POINTER got 0x%lx", (unsigned long)hr);
                                CHECK(flt.release_on_addref == NULL && flt.refs == before_refs - 1,
                                      "FilterInfo::get_Filter refcount mismatch: got %ld expected %ld",
                                      (long)flt.refs, (long)(before_refs - 1));
                            }
                        }
                    }
                    if (col) IUnknown_Release(col);
                }
                if (col_disp) IDispatch_Release(col_disp);
            }
            IUnknown_Release(mc);
        }
        IUnknown_Release(fg);
        CHECK(flt.refs == 1, "FilterInfo cleanup refs=%ld expected 1", (long)flt.refs);
    }

    /* 5b: FilterGraph::AddFilter SelfPin */
    fg = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_FilterGraphNoThread_t, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph_t, (void **)&fg)) && fg) {
        EvilQuartzObj flt2;
        memset(&flt2, 0, sizeof(flt2));
        flt2.lpVtbl = g_qobj_vtbl;
        flt2.refs = 1;
        flt2.release_on_addref = fg;
        hr = ((add_flt_t)(*(void ***)fg)[3])(fg, &flt2, L"SelfPinFilter");
        CHECK(hr == S_OK && flt2.release_on_addref == NULL && flt2.releases >= 1 && flt2.refs == 1,
              "FilterGraph::AddFilter SelfPin failed hr=0x%lx rel=%ld refs=%ld",
              (unsigned long)hr, (long)flt2.releases, (long)flt2.refs);
    }

    /* 5c: GraphMediaFilter::SetSyncSource SelfPin */
    fg = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_FilterGraphNoThread_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaFilter_t, (void **)&fg)) && fg) {
        EvilQuartzObj clk;
        memset(&clk, 0, sizeof(clk));
        clk.lpVtbl = g_qobj_vtbl;
        clk.refs = 1;
        clk.release_on_addref = fg;
        /* IMediaFilter::SetSyncSource is slot 8 */
        hr = ((set_clk_t)(*(void ***)fg)[8])(fg, &clk);
        CHECK(hr == S_OK && clk.release_on_addref == NULL && clk.releases >= 1 && clk.refs == 1,
              "IMediaFilter::SetSyncSource SelfPin failed hr=0x%lx rel=%ld refs=%ld",
              (unsigned long)hr, (long)clk.releases, (long)clk.refs);
    }

    /* 5d: GraphObjectWithSite::SetSite SelfPin */
    fg = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_FilterGraphNoThread_t, NULL, CLSCTX_INPROC_SERVER, &IID_IObjectWithSite_t, (void **)&fg)) && fg) {
        EvilQuartzObj site;
        memset(&site, 0, sizeof(site));
        site.lpVtbl = g_qobj_vtbl;
        site.refs = 1;
        site.release_on_addref = fg;
        /* IObjectWithSite::SetSite is slot 3 */
        hr = ((set_site_t)(*(void ***)fg)[3])(fg, &site);
        CHECK(hr == S_OK && site.release_on_addref == NULL && site.releases >= 1 && site.refs == 1,
              "IObjectWithSite::SetSite SelfPin failed hr=0x%lx rel=%ld refs=%ld",
              (unsigned long)hr, (long)site.releases, (long)site.refs);
    }

    /* 5e: FilterGraph::RemoveFilter SelfPin (slot 4) */
    fg = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_FilterGraphNoThread_t, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph_t, (void **)&fg)) && fg) {
        typedef HRESULT (WINAPI *rem_flt_t)(void *, void *);
        EvilQuartzObj flt3;
        memset(&flt3, 0, sizeof(flt3));
        flt3.lpVtbl = g_qobj_vtbl;
        flt3.refs = 1;
        hr = ((add_flt_t)(*(void ***)fg)[3])(fg, &flt3, L"RemPinFilter");
        CHECK(hr == S_OK, "AddFilter for RemoveFilter SelfPin hr=0x%lx", (unsigned long)hr);
        flt3.release_on_join = fg;
        hr = ((rem_flt_t)(*(void ***)fg)[4])(fg, &flt3);
        CHECK(hr == S_OK && flt3.release_on_join == NULL && flt3.refs == 1,
              "FilterGraph::RemoveFilter SelfPin failed hr=0x%lx refs=%ld", (unsigned long)hr, (long)flt3.refs);
    }

    /* 5f: FilterGraph::SetDefaultSyncSource SelfPin (slot 10) */
    fg = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_FilterGraphNoThread_t, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph_t, (void **)&fg)) && fg) {
        typedef HRESULT (WINAPI *set_def_clk_t)(void *);
        EvilQuartzObj flt4;
        memset(&flt4, 0, sizeof(flt4));
        flt4.lpVtbl = g_qobj_vtbl;
        flt4.refs = 1;
        hr = ((add_flt_t)(*(void ***)fg)[3])(fg, &flt4, L"DefClkPinFilter");
        CHECK(hr == S_OK, "AddFilter for SetDefaultSyncSource SelfPin hr=0x%lx", (unsigned long)hr);
        flt4.release_on_qi_clk = fg;
        /* IFilterGraph: 0-2 IUnknown, 3 AddFilter, 4 RemoveFilter, 5 EnumFilters, 6 FindFilterByName, 7 ConnectDirect, 8 Reconnect, 9 Disconnect, 10 SetDefaultSyncSource */
        hr = ((set_def_clk_t)(*(void ***)fg)[10])(fg);
        CHECK(hr == S_OK && flt4.release_on_qi_clk == NULL && flt4.refs == 1,
              "FilterGraph::SetDefaultSyncSource SelfPin failed hr=0x%lx refs=%ld", (unsigned long)hr, (long)flt4.refs);
    }

    /* 5g: FilterGraph::ConnectDirect SelfPin (slot 7) */
    fg = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_FilterGraphNoThread_t, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph_t, (void **)&fg)) && fg) {
        typedef HRESULT (WINAPI *conn_dir_t)(void *, void *, void *, const void *);
        EvilQuartzPin pin1 = { g_qpin_vtbl, 1, fg };
        EvilQuartzPin pin2 = { g_qpin_vtbl, 1, NULL };
        hr = ((conn_dir_t)(*(void ***)fg)[7])(fg, &pin1, &pin2, NULL);
        CHECK(FAILED(hr) && pin1.release_on_qdir == NULL,
              "FilterGraph::ConnectDirect SelfPin failed hr=0x%lx", (unsigned long)hr);
    }
}

/* =========================================================================
 * 6. SIB-H16IO-18: src/combase_proxy_ext.cpp — NdrpFindInterface
 * ========================================================================= */
static void *g_ndr_unmap_page = NULL;
static int g_ndr_lookup_ret = 1;

static int WINAPI test_iid_lookup_rtn(const IID *riid, int *pIndex)
{
    (void)riid;
    *pIndex = 7;
    if (g_ndr_unmap_page) {
        VirtualFree(g_ndr_unmap_page, 0, MEM_RELEASE);
        g_ndr_unmap_page = NULL;
    }
    return g_ndr_lookup_ret;
}

static void test_combase_ndr_find_iface(void)
{
    HMODULE m = LoadLibraryW(L"combase.dll");
    CHECK(m != NULL, "LoadLibrary combase.dll");
    if (!m) return;
    typedef BOOL (WINAPI *find_t)(const ProxyFileInfo **, const IID *, const ProxyFileInfo **, LONG *);
    find_t pFind = (find_t)(void *)GetProcAddress(m, "NdrpFindInterface");
    CHECK(pFind != NULL, "NdrpFindInterface missing");
    if (!pFind) return;

    /* 6a: pIIDLookupRtn unmaps ppInfo & pIndex and returns hit=1 */
    ProxyFileInfo pfi1 = { .pIIDLookupRtn = test_iid_lookup_rtn };
    const ProxyFileInfo *list1[2] = { &pfi1, NULL };

    BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc ndr page 1");
    if (page) {
        g_ndr_unmap_page = page;
        g_ndr_lookup_ret = 1;
        BOOL ok = pFind(list1, &IID_IUnknown, (const ProxyFileInfo **)page, (LONG *)(page + 64));
        CHECK(!ok, "NdrpFindInterface(hit=1, unmapped out) expected FALSE got %d", ok);
    }

    /* 6b: pIIDLookupRtn unmaps ppInfo & pIndex and returns 0, then list[1] stub vtbl matches! */
    static const IID k_match_iid = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
    CInterfaceStubVtbl sv = { .header = { .piid = &k_match_iid } };
    CInterfaceStubVtbl *sv_list[1] = { &sv };
    ProxyFileInfo pfi2 = { .pStubVtblList = sv_list, .TableSize = 1 };
    const ProxyFileInfo *list2[3] = { &pfi1, &pfi2, NULL };

    page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc ndr page 2");
    if (page) {
        g_ndr_unmap_page = page;
        g_ndr_lookup_ret = 0;
        BOOL ok = pFind(list2, &k_match_iid, (const ProxyFileInfo **)page, (LONG *)(page + 64));
        CHECK(!ok, "NdrpFindInterface(fallthrough match, unmapped out) expected FALSE got %d", ok);
    }
}

/* =========================================================================
 * 7. SIB-H16IO-19: src/ole32_ole.cpp — ReadClassStg & ReadFmtUserTypeStg
 * ========================================================================= */
typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    void *unmap_on_read;
} EvilCompObjStm;

static HRESULT STDMETHODCALLTYPE ecostm_qi(IStream *s, REFIID r, void **p) { (void)s; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ecostm_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((EvilCompObjStm *)s)->refs); }
static ULONG STDMETHODCALLTYPE ecostm_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((EvilCompObjStm *)s)->refs); }
static HRESULT STDMETHODCALLTYPE ecostm_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    EvilCompObjStm *e = (EvilCompObjStm *)s;
    /* Minimal valid 28+ byte \1CompObj header */
    BYTE hdr[40];
    memset(hdr, 0, sizeof(hdr));
    DWORD v = 0xFFFE0001u; memcpy(hdr, &v, 4);
    ULONG n = cb < sizeof(hdr) ? cb : (ULONG)sizeof(hdr);
    memcpy(pv, hdr, n);
    if (pcbRead) *pcbRead = n;
    if (e->unmap_on_read) {
        VirtualFree(e->unmap_on_read, 0, MEM_RELEASE);
        e->unmap_on_read = NULL;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ecostm_write(IStream *s, const void *pv, ULONG cb, ULONG *w) { (void)s;(void)pv;(void)cb;(void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ecostm_seek(IStream *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n) { (void)s;(void)m;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ecostm_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s;(void)sz; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ecostm_copyto(IStream *s, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)p;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ecostm_commit(IStream *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ecostm_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ecostm_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ecostm_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ecostm_stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)s; (void)f;
    memset(st, 0, sizeof(*st));
    st->cbSize.QuadPart = 40;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ecostm_clone(IStream *s, IStream **p) { (void)s; *p = NULL; return E_NOTIMPL; }

static const IStreamVtbl g_ecostm_vtbl = {
    ecostm_qi, ecostm_ar, ecostm_rel, ecostm_read, ecostm_write, ecostm_seek,
    ecostm_setsize, ecostm_copyto, ecostm_commit, ecostm_revert, ecostm_lock,
    ecostm_unlock, ecostm_stat, ecostm_clone
};

typedef struct {
    const IStorageVtbl *lpVtbl;
    LONG refs;
    void *unmap_on_stat;
    EvilCompObjStm *stm;
} EvilStg;

static HRESULT STDMETHODCALLTYPE estg_qi(IStorage *s, REFIID r, void **p) { (void)s; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE estg_ar(IStorage *s) { return (ULONG)InterlockedIncrement(&((EvilStg *)s)->refs); }
static ULONG STDMETHODCALLTYPE estg_rel(IStorage *s) { return (ULONG)InterlockedDecrement(&((EvilStg *)s)->refs); }
static HRESULT STDMETHODCALLTYPE estg_createstm(IStorage *s, LPCOLESTR n, DWORD m, DWORD r1, DWORD r2, IStream **p) { (void)s;(void)n;(void)m;(void)r1;(void)r2;*p=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE estg_openstm(IStorage *s, LPCOLESTR n, void *r1, DWORD m, DWORD r2, IStream **p)
{
    (void)n; (void)r1; (void)m; (void)r2;
    EvilStg *e = (EvilStg *)s;
    if (!e->stm) { *p = NULL; return STG_E_FILENOTFOUND; }
    InterlockedIncrement(&e->stm->refs);
    *p = (IStream *)e->stm;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE estg_createstg(IStorage *s, LPCOLESTR n, DWORD m, DWORD r1, DWORD r2, IStorage **p) { (void)s;(void)n;(void)m;(void)r1;(void)r2;*p=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE estg_openstg(IStorage *s, LPCOLESTR n, IStorage *pr, DWORD m, SNB snb, DWORD r, IStorage **p) { (void)s;(void)n;(void)pr;(void)m;(void)snb;(void)r;*p=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE estg_copyto(IStorage *s, DWORD c, const IID *r, SNB snb, IStorage *d) { (void)s;(void)c;(void)r;(void)snb;(void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE estg_move(IStorage *s, LPCOLESTR n, IStorage *d, LPCOLESTR nn, DWORD f) { (void)s;(void)n;(void)d;(void)nn;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE estg_commit(IStorage *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE estg_revert(IStorage *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE estg_enum(IStorage *s, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **p) { (void)s;(void)r1;(void)r2;(void)r3;*p=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE estg_destroy(IStorage *s, LPCOLESTR n) { (void)s;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE estg_rename(IStorage *s, LPCOLESTR o, LPCOLESTR n) { (void)s;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE estg_settimes(IStorage *s, LPCOLESTR n, const FILETIME *a, const FILETIME *b, const FILETIME *c) { (void)s;(void)n;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE estg_setclass(IStorage *s, REFCLSID c) { (void)s;(void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE estg_setstate(IStorage *s, DWORD a, DWORD b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE estg_stat(IStorage *s, STATSTG *st, DWORD f)
{
    (void)f;
    EvilStg *e = (EvilStg *)s;
    memset(st, 0, sizeof(*st));
    st->clsid = IID_IStream;
    if (e->unmap_on_stat) {
        VirtualFree(e->unmap_on_stat, 0, MEM_RELEASE);
        e->unmap_on_stat = NULL;
    }
    return S_OK;
}

static const IStorageVtbl g_estg_vtbl = {
    estg_qi, estg_ar, estg_rel, estg_createstm, estg_openstm, estg_createstg,
    estg_openstg, estg_copyto, estg_move, estg_commit, estg_revert, estg_enum,
    estg_destroy, estg_rename, estg_settimes, estg_setclass, estg_setstate, estg_stat
};

static void test_ole32_ole_postio(void)
{
    /* 7a: ReadClassStg post-AppCall *clsid unmap */
    GUID *clsid_page = (GUID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(clsid_page != NULL, "VirtualAlloc ReadClassStg page");
    if (clsid_page) {
        EvilStg stg;
        memset(&stg, 0, sizeof(stg));
        stg.lpVtbl = &g_estg_vtbl;
        stg.refs = 1;
        stg.unmap_on_stat = clsid_page;
        HRESULT hr = ReadClassStg((IStorage *)&stg, clsid_page);
        CHECK(hr == E_POINTER, "ReadClassStg(unmap clsid) expected E_POINTER got 0x%lx", (unsigned long)hr);
    }

    /* 7b: ReadFmtUserTypeStg post-AppCall *cf / *user_type unmap */
    BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc ReadFmtUserTypeStg page");
    if (page) {
        EvilCompObjStm stm;
        memset(&stm, 0, sizeof(stm));
        stm.lpVtbl = &g_ecostm_vtbl;
        stm.refs = 1;
        stm.unmap_on_read = page;
        EvilStg stg;
        memset(&stg, 0, sizeof(stg));
        stg.lpVtbl = &g_estg_vtbl;
        stg.refs = 1;
        stg.stm = &stm;
        HRESULT hr = ReadFmtUserTypeStg((IStorage *)&stg, (CLIPFORMAT *)page, (LPOLESTR *)(page + 64));
        CHECK(hr == E_POINTER, "ReadFmtUserTypeStg(unmap out) expected E_POINTER got 0x%lx", (unsigned long)hr);
    }
}

/* =========================================================================
 * 8. SIB-H16IO-19: src/ole32_moniker.cpp — Moniker post-AppCall outputs
 * ========================================================================= */
typedef struct {
    const IMonikerVtbl *lpVtbl;
    LONG refs;
    void *unmap_on_addref;
    void *unmap_on_getsize;
    void *unmap_on_hash;
    void *unmap_on_inverse;
    void *unmap_on_display;
    IUnknown *release_on_hash;
} EvilMk;

static HRESULT STDMETHODCALLTYPE emk_qi(IMoniker *m, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMoniker)) {
        *p = m;
        InterlockedIncrement(&((EvilMk *)m)->refs);
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE emk_ar(IMoniker *m)
{
    EvilMk *e = (EvilMk *)m;
    if (e->unmap_on_addref) {
        void *p = e->unmap_on_addref;
        e->unmap_on_addref = NULL;
        VirtualFree(p, 0, MEM_RELEASE);
    }
    return (ULONG)InterlockedIncrement(&e->refs);
}
static ULONG STDMETHODCALLTYPE emk_rel(IMoniker *m) { return (ULONG)InterlockedDecrement(&((EvilMk *)m)->refs); }
static HRESULT STDMETHODCALLTYPE emk_clsid(IMoniker *m, CLSID *c) { (void)m; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT STDMETHODCALLTYPE emk_isdirty(IMoniker *m) { (void)m; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE emk_load(IMoniker *m, IStream *s) { (void)m;(void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE emk_save(IMoniker *m, IStream *s, BOOL c) { (void)m;(void)s;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE emk_getsize(IMoniker *m, ULARGE_INTEGER *n)
{
    EvilMk *e = (EvilMk *)m;
    n->QuadPart = 32;
    if (e->unmap_on_getsize) { VirtualFree(e->unmap_on_getsize, 0, MEM_RELEASE); e->unmap_on_getsize = NULL; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE emk_bto(IMoniker *m, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)m;(void)b;(void)l;(void)r;*o=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE emk_bts(IMoniker *m, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)m;(void)b;(void)l;(void)r;*o=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE emk_reduce(IMoniker *m, IBindCtx *b, DWORD h, IMoniker **l, IMoniker **o) { (void)m;(void)b;(void)h;(void)l;*o=NULL; return MK_S_REDUCED_TO_SELF; }
static HRESULT STDMETHODCALLTYPE emk_compose(IMoniker *m, IMoniker *r, BOOL only, IMoniker **o) { (void)m;(void)r;(void)only;*o=NULL; return MK_E_NEEDGENERIC; }
static HRESULT STDMETHODCALLTYPE emk_enum(IMoniker *m, BOOL f, IEnumMoniker **o) { (void)m;(void)f;*o=NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE emk_isequal(IMoniker *m, IMoniker *o) { return m == o ? S_OK : S_FALSE; }
static HRESULT STDMETHODCALLTYPE emk_hash(IMoniker *m, DWORD *h)
{
    EvilMk *e = (EvilMk *)m;
    *h = 0x55AA1234u;
    if (e->release_on_hash) { IUnknown *u = e->release_on_hash; e->release_on_hash = NULL; IUnknown_Release(u); }
    if (e->unmap_on_hash) { VirtualFree(e->unmap_on_hash, 0, MEM_RELEASE); e->unmap_on_hash = NULL; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE emk_isrun(IMoniker *m, IBindCtx *b, IMoniker *l, IMoniker *n) { (void)m;(void)b;(void)l;(void)n; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE emk_time(IMoniker *m, IBindCtx *b, IMoniker *l, FILETIME *t) { (void)m;(void)b;(void)l;(void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE emk_inv(IMoniker *m, IMoniker **o)
{
    EvilMk *e = (EvilMk *)m;
    HRESULT hr = CreateAntiMoniker(o);
    if (e->unmap_on_inverse) { VirtualFree(e->unmap_on_inverse, 0, MEM_RELEASE); e->unmap_on_inverse = NULL; }
    return hr;
}
static HRESULT STDMETHODCALLTYPE emk_cp(IMoniker *m, IMoniker *other, IMoniker **o) { (void)m;(void)other;*o=NULL; return MK_E_NOPREFIX; }
static HRESULT STDMETHODCALLTYPE emk_relp(IMoniker *m, IMoniker *other, IMoniker **o) { (void)m;(void)other;*o=NULL; return MK_E_NOTBINDABLE; }
static HRESULT STDMETHODCALLTYPE emk_disp(IMoniker *m, IBindCtx *b, IMoniker *l, LPOLESTR *o)
{
    (void)b; (void)l;
    EvilMk *e = (EvilMk *)m;
    LPOLESTR s = (LPOLESTR)CoTaskMemAlloc(6);
    if (s) { s[0] = L'!'; s[1] = L'x'; s[2] = 0; }
    *o = s;
    if (e->unmap_on_display) { VirtualFree(e->unmap_on_display, 0, MEM_RELEASE); e->unmap_on_display = NULL; }
    return s ? S_OK : E_OUTOFMEMORY;
}
static HRESULT STDMETHODCALLTYPE emk_parse(IMoniker *m, IBindCtx *b, IMoniker *l, LPOLESTR d, ULONG *e, IMoniker **o) { (void)m;(void)b;(void)l;(void)d;(void)e;*o=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE emk_issys(IMoniker *m, DWORD *k) { (void)m; *k = MKSYS_NONE; return S_FALSE; }

static const IMonikerVtbl g_emk_vtbl = {
    emk_qi, emk_ar, emk_rel, emk_clsid, emk_isdirty, emk_load, emk_save, emk_getsize,
    emk_bto, emk_bts, emk_reduce, emk_compose, emk_enum, emk_isequal, emk_hash,
    emk_isrun, emk_time, emk_inv, emk_cp, emk_relp, emk_disp, emk_parse, emk_issys
};

typedef struct {
    const IBindCtxVtbl *lpVtbl;
    LONG refs;
    void *unmap_on_rot;
} EvilBC;

static HRESULT STDMETHODCALLTYPE ebc_qi(IBindCtx *b, REFIID r, void **p) { (void)b;(void)r;*p=NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ebc_ar(IBindCtx *b) { return (ULONG)InterlockedIncrement(&((EvilBC *)b)->refs); }
static ULONG STDMETHODCALLTYPE ebc_rel(IBindCtx *b) { return (ULONG)InterlockedDecrement(&((EvilBC *)b)->refs); }
static HRESULT STDMETHODCALLTYPE ebc_regobj(IBindCtx *b, IUnknown *u) { (void)b;(void)u; return S_OK; }
static HRESULT STDMETHODCALLTYPE ebc_revobj(IBindCtx *b, IUnknown *u) { (void)b;(void)u; return S_OK; }
static HRESULT STDMETHODCALLTYPE ebc_relall(IBindCtx *b) { (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE ebc_setbo(IBindCtx *b, BIND_OPTS *o) { (void)b;(void)o; return S_OK; }
static HRESULT STDMETHODCALLTYPE ebc_getbo(IBindCtx *b, BIND_OPTS *o) { (void)b;(void)o; return S_OK; }
static HRESULT STDMETHODCALLTYPE ebc_getrot(IBindCtx *b, IRunningObjectTable **r)
{
    EvilBC *e = (EvilBC *)b;
    *r = NULL;
    if (e->unmap_on_rot) { VirtualFree(e->unmap_on_rot, 0, MEM_RELEASE); e->unmap_on_rot = NULL; }
    return E_FAIL;
}
static HRESULT STDMETHODCALLTYPE ebc_regparam(IBindCtx *b, LPOLESTR k, IUnknown *u) { (void)b;(void)k;(void)u; return S_OK; }
static HRESULT STDMETHODCALLTYPE ebc_getparam(IBindCtx *b, LPOLESTR k, IUnknown **u) { (void)b;(void)k;*u=NULL; return E_FAIL; }
static HRESULT STDMETHODCALLTYPE ebc_enumparam(IBindCtx *b, IEnumString **e) { (void)b;*e=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ebc_revparam(IBindCtx *b, LPOLESTR k) { (void)b;(void)k; return S_OK; }

static const IBindCtxVtbl g_ebc_vtbl = {
    ebc_qi, ebc_ar, ebc_rel, ebc_regobj, ebc_revobj, ebc_relall,
    ebc_setbo, ebc_getbo, ebc_getrot, ebc_regparam, ebc_getparam, ebc_enumparam, ebc_revparam
};

typedef struct {
    const IMarshalVtbl *lpVtbl;
    LONG refs;
    void *unmap_on_size;
} EvilMarshalTarget;

static HRESULT STDMETHODCALLTYPE emt_qi(IMarshal *m, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMarshal)) { *p = m; InterlockedIncrement(&((EvilMarshalTarget *)m)->refs); return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE emt_ar(IMarshal *m) { return (ULONG)InterlockedIncrement(&((EvilMarshalTarget *)m)->refs); }
static ULONG STDMETHODCALLTYPE emt_rel(IMarshal *m) { return (ULONG)InterlockedDecrement(&((EvilMarshalTarget *)m)->refs); }
static HRESULT STDMETHODCALLTYPE emt_cls(IMarshal *m, REFIID r, void *p, DWORD c, void *pv, DWORD f, CLSID *cl) { (void)m;(void)r;(void)p;(void)c;(void)pv;(void)f; memset(cl,0,sizeof(*cl)); return S_OK; }
static HRESULT STDMETHODCALLTYPE emt_sz(IMarshal *m, REFIID r, void *p, DWORD c, void *pv, DWORD f, DWORD *sz)
{
    (void)r;(void)p;(void)c;(void)pv;(void)f;
    EvilMarshalTarget *e = (EvilMarshalTarget *)m;
    *sz = 128;
    if (e->unmap_on_size) { VirtualFree(e->unmap_on_size, 0, MEM_RELEASE); e->unmap_on_size = NULL; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE emt_mi(IMarshal *m, IStream *s, REFIID r, void *p, DWORD c, void *pv, DWORD f) { (void)m;(void)s;(void)r;(void)p;(void)c;(void)pv;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE emt_ui(IMarshal *m, IStream *s, REFIID r, void **p) { (void)m;(void)s;(void)r;*p=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE emt_rmd(IMarshal *m, IStream *s) { (void)m;(void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE emt_disc(IMarshal *m, DWORD r) { (void)m;(void)r; return S_OK; }

static const IMarshalVtbl g_emt_vtbl = {
    emt_qi, emt_ar, emt_rel, emt_cls, emt_sz, emt_mi, emt_ui, emt_rmd, emt_disc
};

static void test_ole32_moniker_postio(void)
{
    IMoniker *fmk = NULL;
    HRESULT hr = CreateFileMoniker(L"C:\\test_moniker_a", &fmk);
    CHECK(SUCCEEDED(hr) && fmk != NULL, "CreateFileMoniker hr=0x%lx", (unsigned long)hr);
    if (!fmk) return;

    EvilMk emk;
    memset(&emk, 0, sizeof(emk));
    emk.lpVtbl = &g_emk_vtbl;
    emk.refs = 1;

    /* 8a: FileMoniker::RelativePathTo post-AppCall *out unmap */
    IMoniker **out_page = (IMoniker **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (out_page) {
        emk.unmap_on_addref = out_page;
        hr = IMoniker_RelativePathTo(fmk, (IMoniker *)&emk, out_page);
        CHECK(hr == E_POINTER && emk.refs == 1,
              "RelativePathTo(unmap out) hr=0x%lx refs=%ld", (unsigned long)hr, (long)emk.refs);
    }

    /* 8b: CompositeMoniker methods with post-AppCall output unmap */
    IMoniker *comp = NULL;
    hr = CreateGenericComposite(fmk, (IMoniker *)&emk, &comp);
    CHECK(SUCCEEDED(hr) && comp != NULL, "CreateGenericComposite hr=0x%lx", (unsigned long)hr);
    if (comp) {
        LONG base_refs = emk.refs;

        ULARGE_INTEGER *sz_page = (ULARGE_INTEGER *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (sz_page) {
            emk.unmap_on_getsize = sz_page;
            hr = IMoniker_GetSizeMax(comp, sz_page);
            CHECK(hr == E_POINTER, "Composite::GetSizeMax(unmap) expected E_POINTER got 0x%lx", (unsigned long)hr);
        }

        DWORD *h_page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (h_page) {
            emk.unmap_on_hash = h_page;
            hr = IMoniker_Hash(comp, h_page);
            CHECK(hr == E_POINTER, "Composite::Hash(unmap) expected E_POINTER got 0x%lx", (unsigned long)hr);
        }

        IEnumMoniker **em_page = (IEnumMoniker **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (em_page) {
            emk.unmap_on_addref = em_page;
            hr = IMoniker_Enum(comp, TRUE, em_page);
            CHECK(hr == E_POINTER && emk.refs == base_refs,
                  "Composite::Enum(unmap) hr=0x%lx refs=%ld expected %ld",
                  (unsigned long)hr, (long)emk.refs, (long)base_refs);
        }

        IEnumMoniker *en = NULL;
        hr = IMoniker_Enum(comp, TRUE, &en);
        CHECK(SUCCEEDED(hr) && en != NULL, "Composite::Enum(normal) hr=0x%lx", (unsigned long)hr);
        if (en) {
            IMoniker **nxt_page = (IMoniker **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (nxt_page) {
                emk.unmap_on_addref = nxt_page;
                ULONG got = 0;
                hr = IEnumMoniker_Next(en, 2, nxt_page, &got);
                CHECK(hr == E_POINTER, "MonikerEnum::Next(unmap) expected E_POINTER got 0x%lx", (unsigned long)hr);
            }
            IEnumMoniker_Release(en);
        }

        IMoniker **inv_page = (IMoniker **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (inv_page) {
            emk.unmap_on_inverse = inv_page;
            hr = IMoniker_Inverse(comp, inv_page);
            CHECK(hr == E_POINTER, "Composite::Inverse(unmap) expected E_POINTER got 0x%lx", (unsigned long)hr);
        }

        IBindCtx *bc = NULL;
        if (SUCCEEDED(CreateBindCtx(0, &bc)) && bc) {
            LPOLESTR *dn_page = (LPOLESTR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (dn_page) {
                emk.unmap_on_display = dn_page;
                hr = IMoniker_GetDisplayName(comp, bc, NULL, dn_page);
                CHECK(hr == E_POINTER, "Composite::GetDisplayName(unmap) expected E_POINTER got 0x%lx", (unsigned long)hr);
            }
            IBindCtx_Release(bc);
        }

        IMoniker_Release(comp);
    }

    /* 8d: MonikerEnum::Next k=1 out-unmap & fetched-unmap must NOT leak k=0 item and must roll back `at` */
    EvilMk emk1, emk2;
    memset(&emk1, 0, sizeof(emk1)); emk1.lpVtbl = &g_emk_vtbl; emk1.refs = 1;
    memset(&emk2, 0, sizeof(emk2)); emk2.lpVtbl = &g_emk_vtbl; emk2.refs = 1;
    IMoniker *comp2 = NULL;
    hr = CreateGenericComposite((IMoniker *)&emk1, (IMoniker *)&emk2, &comp2);
    CHECK(SUCCEEDED(hr) && comp2 != NULL, "CreateGenericComposite(emk1, emk2) hr=0x%lx", (unsigned long)hr);
    if (comp2) {
        /* Upfront bad-out probe checks */
        void *bad = (void *)(uintptr_t)0x10000;
        CHECK(IMoniker_CommonPrefixWith(comp2, (IMoniker *)&emk1, (IMoniker **)bad) == E_POINTER, "Composite::CommonPrefixWith(bad out)");
        CHECK(IMoniker_Inverse(comp2, (IMoniker **)bad) == E_POINTER, "Composite::Inverse(bad out)");
        CHECK(IMoniker_RelativePathTo(comp2, (IMoniker *)&emk1, (IMoniker **)bad) == E_POINTER, "Composite::RelativePathTo(bad out)");
        IBindCtx *bc0 = NULL;
        if (SUCCEEDED(CreateBindCtx(0, &bc0)) && bc0) {
            CHECK(IMoniker_GetDisplayName(comp2, bc0, NULL, (LPOLESTR *)bad) == E_POINTER, "Composite::GetDisplayName(bad out)");
            IMoniker *amk = NULL;
            if (SUCCEEDED(CreateAntiMoniker(&amk)) && amk) {
                CHECK(IMoniker_GetDisplayName(amk, bc0, NULL, (LPOLESTR *)bad) == E_POINTER, "AntiMoniker::GetDisplayName(bad out)");
                IMoniker_Release(amk);
            }
            IBindCtx_Release(bc0);
        }

        IEnumMoniker *en2 = NULL;
        hr = IMoniker_Enum(comp2, TRUE, &en2);
        CHECK(SUCCEEDED(hr) && en2 != NULL, "comp2::Enum hr=0x%lx", (unsigned long)hr);
        if (en2) {
            LONG r1_before = emk1.refs, r2_before = emk2.refs;
            IMoniker **nxt_page = (IMoniker **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (nxt_page) {
                emk2.unmap_on_addref = nxt_page;
                ULONG got = 99;
                hr = IEnumMoniker_Next(en2, 2, nxt_page, &got);
                CHECK(hr == E_POINTER && emk1.refs == r1_before && emk2.refs == r2_before,
                      "MonikerEnum::Next(k=1 out unmap) leaked/mismatched: hr=0x%lx r1=%ld/%ld r2=%ld/%ld",
                      (unsigned long)hr, (long)emk1.refs, (long)r1_before, (long)emk2.refs, (long)r2_before);
            }
            ULONG *fetch_page = (ULONG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (fetch_page) {
                IMoniker *arr[2] = { NULL, NULL };
                emk2.unmap_on_addref = fetch_page;
                hr = IEnumMoniker_Next(en2, 2, arr, fetch_page);
                CHECK(hr == E_POINTER && arr[0] == NULL && arr[1] == NULL &&
                      emk1.refs == r1_before && emk2.refs == r2_before,
                      "MonikerEnum::Next(fetched unmap) leaked/mismatched: hr=0x%lx r1=%ld/%ld r2=%ld/%ld",
                      (unsigned long)hr, (long)emk1.refs, (long)r1_before, (long)emk2.refs, (long)r2_before);
            }
            /* Verify cursor `at` was rolled back to 0 so Next(1) still yields emk1 */
            IMoniker *first = NULL;
            ULONG got1 = 0;
            hr = IEnumMoniker_Next(en2, 1, &first, &got1);
            CHECK(hr == S_OK && got1 == 1 && first == (IMoniker *)&emk1,
                  "MonikerEnum::Next rollback failed: hr=0x%lx got=%lu first=%p", (unsigned long)hr, (unsigned long)got1, (void *)first);
            if (first) IMoniker_Release(first);
            IEnumMoniker_Release(en2);
        }

        /* 8e: CompositeMoniker SelfPin across Hash() releasing last ref on comp2 */
        emk1.release_on_hash = (IUnknown *)comp2;
        DWORD hv = 0;
        hr = IMoniker_Hash(comp2, &hv);
        CHECK(hr == S_OK && emk1.release_on_hash == NULL && emk1.refs == 1 && emk2.refs == 1,
              "CompositeMoniker::Hash SelfPin failed: hr=0x%lx r1=%ld r2=%ld",
              (unsigned long)hr, (long)emk1.refs, (long)emk2.refs);
    }

    /* 8f: PointerMoniker::Marshal::GetMarshalSizeMax post-AppCall *sz unmap */
    EvilMarshalTarget emt = { &g_emt_vtbl, 1, NULL };
    IMoniker *pmk = NULL;
    hr = CreatePointerMoniker((IUnknown *)&emt, &pmk);
    CHECK(SUCCEEDED(hr) && pmk != NULL, "CreatePointerMoniker hr=0x%lx", (unsigned long)hr);
    if (pmk) {
        IMarshal *pm = NULL;
        hr = IMoniker_QueryInterface(pmk, &IID_IMarshal, (void **)&pm);
        CHECK(SUCCEEDED(hr) && pm != NULL, "PointerMoniker QI IMarshal hr=0x%lx", (unsigned long)hr);
        if (pm) {
            DWORD *sz_page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (sz_page) {
                emt.unmap_on_size = sz_page;
                hr = IMarshal_GetMarshalSizeMax(pm, &IID_IMoniker, pmk, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL, sz_page);
                CHECK(hr == E_POINTER, "PointerMoniker::GetMarshalSizeMax(unmap sz) expected E_POINTER got 0x%lx", (unsigned long)hr);
            }
            IMarshal_Release(pm);
        }
        IMoniker_Release(pmk);
        CHECK(emt.refs == 1, "PointerMoniker cleanup emt.refs=%ld expected 1", (long)emt.refs);
    }

    /* 8c: MkParseDisplayName post-AppCall *out unmap */
    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(tmpfile, L"%sh16_mkparse_1440.tmp", tmpdir);
    HANDLE hf = CreateFileW(tmpfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        IMoniker **mk_page = (IMoniker **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (mk_page) {
            EvilBC ebc;
            memset(&ebc, 0, sizeof(ebc));
            ebc.lpVtbl = &g_ebc_vtbl;
            ebc.refs = 1;
            ebc.unmap_on_rot = mk_page;
            ULONG eaten = 0;
            hr = MkParseDisplayName((IBindCtx *)&ebc, tmpfile, &eaten, mk_page);
            CHECK(hr == E_POINTER, "MkParseDisplayName(unmap out) expected E_POINTER got 0x%lx", (unsigned long)hr);
        }
        DeleteFileW(tmpfile);
    }

    IMoniker_Release(fmk);
    CHECK(emk.refs == 1, "Moniker cleanup refs=%ld expected 1", (long)emk.refs);
}

/* =========================================================================
 * 9. H16O-5 & SIB-H16IO-15: src/orpc.cpp — mgr_qi, ndr_proxy, ChannelBase, export_itf
 * ========================================================================= */
static const GUID IID_TestNdrOrpc_t  = { 0x71440a01, 0x1234, 0x5678, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02 } };
static const GUID CLSID_TestNdrPS_t  = { 0x71440a02, 0x1234, 0x5678, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02 } };

static HWND g_orpc_client_hwnd = NULL;
static IUnknown *g_orpc_proxy_to_release = NULL;
static void *g_orpc_out_to_unmap = NULL;
static int g_orpc_msg_hits = 0;

static LRESULT CALLBACK orpc_client_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_APP + 1) {
        g_orpc_msg_hits++;
        if (g_orpc_proxy_to_release) {
            IUnknown *p = g_orpc_proxy_to_release;
            g_orpc_proxy_to_release = NULL;
            IUnknown_Release(p);
        }
        if (g_orpc_out_to_unmap) {
            void *pg = g_orpc_out_to_unmap;
            g_orpc_out_to_unmap = NULL;
            VirtualFree(pg, 0, MEM_RELEASE);
        }
        return 1;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* Server object exported from MTA: QI(IID_IStream) sends WM_APP+1 to STA client! */
typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    BOOL notify_client;
} OrpcSrvObj;

static HRESULT STDMETHODCALLTYPE srv_qi(IStream *s, REFIID riid, void **ppv)
{
    OrpcSrvObj *o = (OrpcSrvObj *)s;
    if (IsEqualIID(riid, &IID_IStream) && o->notify_client && g_orpc_client_hwnd) {
        SendMessageW(g_orpc_client_hwnd, WM_APP + 1, 0, 0);
    }
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream) ||
        IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_TestNdrOrpc_t)) {
        *ppv = s;
        InterlockedIncrement(&o->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE srv_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((OrpcSrvObj *)s)->refs); }
static ULONG STDMETHODCALLTYPE srv_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((OrpcSrvObj *)s)->refs); }
static HRESULT STDMETHODCALLTYPE srv_rd(IStream *s, void *pv, ULONG cb, ULONG *r) { (void)s;(void)pv;(void)cb;if(r)*r=0; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE srv_wr(IStream *s, const void *pv, ULONG cb, ULONG *w) { (void)s;(void)pv;if(w)*w=cb; return S_OK; }
static HRESULT STDMETHODCALLTYPE srv_sk(IStream *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n) { (void)s;(void)m;(void)o;if(n)n->QuadPart=0; return S_OK; }
static HRESULT STDMETHODCALLTYPE srv_ss(IStream *s, ULARGE_INTEGER sz) { (void)s;(void)sz; return S_OK; }
static HRESULT STDMETHODCALLTYPE srv_ct(IStream *s, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)p;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE srv_cm(IStream *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE srv_rv(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE srv_lk(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE srv_ul(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE srv_st(IStream *s, STATSTG *st, DWORD f) { (void)s;(void)f;memset(st,0,sizeof(*st)); return S_OK; }
static HRESULT STDMETHODCALLTYPE srv_cl(IStream *s, IStream **p) { (void)s;*p=NULL; return E_NOTIMPL; }

static const IStreamVtbl g_srv_vtbl = {
    srv_qi, srv_ar, srv_rel, srv_rd, srv_wr, srv_sk, srv_ss, srv_ct, srv_cm, srv_rv, srv_lk, srv_ul, srv_st, srv_cl
};

/* Custom IPSFactoryBuffer + IRpcProxyBuffer to test ndr_proxy SelfPin, *out unmap, & ChannelBase probes */
static IUnknown *g_ndr_proxy_release = NULL;
static void *g_ndr_out_unmap = NULL;
static int g_ndr_chan_checked = 0;

typedef struct {
    void **lpVtbl;
    LONG refs;
    IUnknown *outer;
    IRpcChannelBuffer *chan;
} FakeNdrProxy;

static HRESULT WINAPI fnp_qi(void *self, REFIID r, void **p)
{
    FakeNdrProxy *f = (FakeNdrProxy *)self;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRpcProxyBuffer)) { *p = f; InterlockedIncrement(&f->refs); return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fnp_ar(void *self) { return (ULONG)InterlockedIncrement(&((FakeNdrProxy *)self)->refs); }
static ULONG WINAPI fnp_rel(void *self)
{
    FakeNdrProxy *f = (FakeNdrProxy *)self;
    LONG r = InterlockedDecrement(&f->refs);
    if (r == 0) {
        if (f->chan) IRpcChannelBuffer_Release(f->chan);
        HeapFree(GetProcessHeap(), 0, f);
    }
    return (ULONG)r;
}
static HRESULT WINAPI fnp_connect(void *self, IRpcChannelBuffer *ch)
{
    FakeNdrProxy *f = (FakeNdrProxy *)self;
    f->chan = ch;
    if (ch) IRpcChannelBuffer_AddRef(ch);
    /* Test ChannelBase::{GetBuffer, FreeBuffer, GetDestCtx} with invalid/unmapped pointers */
    void *bad = (void *)(uintptr_t)0x10000;
    HRESULT h1 = IRpcChannelBuffer_GetBuffer(ch, (RPCOLEMESSAGE *)bad, &IID_TestNdrOrpc_t);
    HRESULT h2 = IRpcChannelBuffer_FreeBuffer(ch, (RPCOLEMESSAGE *)bad);
    HRESULT h3 = IRpcChannelBuffer_GetDestCtx(ch, (DWORD *)bad, NULL);
    HRESULT h4 = IRpcChannelBuffer_GetDestCtx(ch, NULL, (void **)bad);
    CHECK(h1 == E_INVALIDARG && h2 == E_INVALIDARG && h3 == E_POINTER && h4 == E_POINTER,
          "ChannelBase bad-ptr probes failed: h1=0x%lx h2=0x%lx h3=0x%lx h4=0x%lx",
          (unsigned long)h1, (unsigned long)h2, (unsigned long)h3, (unsigned long)h4);
    g_ndr_chan_checked++;
    if (g_ndr_out_unmap) {
        void *pg = g_ndr_out_unmap;
        g_ndr_out_unmap = NULL;
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    return S_OK;
}
static void WINAPI fnp_disconnect(void *self)
{
    FakeNdrProxy *f = (FakeNdrProxy *)self;
    if (f->chan) { IRpcChannelBuffer_Release(f->chan); f->chan = NULL; }
}
static void *g_fnp_vtbl[5] = { (void *)fnp_qi, (void *)fnp_ar, (void *)fnp_rel, (void *)fnp_connect, (void *)fnp_disconnect };

typedef struct {
    void **lpVtbl;
    IUnknown *outer;
} FakeNdrItf;
static HRESULT WINAPI fni_qi(void *self, REFIID r, void **p) { return IUnknown_QueryInterface(((FakeNdrItf *)self)->outer, r, p); }
static ULONG WINAPI fni_ar(void *self) { return IUnknown_AddRef(((FakeNdrItf *)self)->outer); }
static ULONG WINAPI fni_rel(void *self) { return IUnknown_Release(((FakeNdrItf *)self)->outer); }
static void *g_fni_vtbl[3] = { (void *)fni_qi, (void *)fni_ar, (void *)fni_rel };

typedef struct {
    void **lpVtbl;
    LONG refs;
} FakePSFactory;

static HRESULT WINAPI fps_qi(void *self, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPSFactoryBuffer)) { *p = self; InterlockedIncrement(&((FakePSFactory *)self)->refs); return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fps_ar(void *self) { return (ULONG)InterlockedIncrement(&((FakePSFactory *)self)->refs); }
static ULONG WINAPI fps_rel(void *self) { return (ULONG)InterlockedDecrement(&((FakePSFactory *)self)->refs); }
static HRESULT WINAPI fps_create_proxy(void *self, IUnknown *outer, REFIID riid, IRpcProxyBuffer **ppProxy, void **ppv)
{
    (void)self; (void)riid;
    FakeNdrProxy *p = (FakeNdrProxy *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*p) + sizeof(FakeNdrItf));
    if (!p) return E_OUTOFMEMORY;
    p->lpVtbl = g_fnp_vtbl;
    p->refs = 1;
    p->outer = outer;
    FakeNdrItf *itf = (FakeNdrItf *)(p + 1);
    itf->lpVtbl = g_fni_vtbl;
    itf->outer = outer;
    /* Standard COM aggregation: CreateProxy AddRefs outer for the returned ppv */
    if (outer) IUnknown_AddRef(outer);
    /* Drop caller's last ref on ProxyMgr inside CreateProxy! */
    if (g_ndr_proxy_release) {
        IUnknown *u = g_ndr_proxy_release;
        g_ndr_proxy_release = NULL;
        IUnknown_Release(u);
    }
    *ppProxy = (IRpcProxyBuffer *)p;
    *ppv = itf;
    return S_OK;
}
static HRESULT WINAPI fps_create_stub(void *self, REFIID riid, IUnknown *srv, IRpcStubBuffer **ppStub)
{
    (void)self; (void)riid; (void)srv; *ppStub = NULL; return E_NOTIMPL;
}
static void *g_fps_vtbl[5] = { (void *)fps_qi, (void *)fps_ar, (void *)fps_rel, (void *)fps_create_proxy, (void *)fps_create_stub };

typedef struct {
    HANDLE ready;
    HANDLE done;
    IStream *mstm1;
    IStream *mstm2;
    IStream *mstm3;
    IStream *mstm4;
    OrpcSrvObj obj1;
    OrpcSrvObj obj2;
    OrpcSrvObj obj3;
    OrpcSrvObj obj4;
    HRESULT hr_setup;
} OrpcMtaCtx;

static HRESULT marshal_orpc_local(IUnknown *obj, IStream **out_stm)
{
    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    if (FAILED(hr)) return hr;
    hr = CoMarshalInterface(stm, &IID_IUnknown, obj, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
    if (FAILED(hr)) { IStream_Release(stm); return hr; }
    LARGE_INTEGER z = {{0, 0}};
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    *out_stm = stm;
    return S_OK;
}

static HRESULT unmarshal_orpc_local(IStream *stm, void **out)
{
    HRESULT hr = CoUnmarshalInterface(stm, &IID_IUnknown, out);
    IStream_Release(stm);
    return hr;
}

static DWORD WINAPI orpc_mta_server(void *arg)
{
    OrpcMtaCtx *c = (OrpcMtaCtx *)arg;
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr)) { c->hr_setup = hr; SetEvent(c->ready); return 1; }

    OrpcSrvObj *objs[4] = { &c->obj1, &c->obj2, &c->obj3, &c->obj4 };
    IStream **mstms[4] = { &c->mstm1, &c->mstm2, &c->mstm3, &c->mstm4 };
    for (int i = 0; i < 4 && SUCCEEDED(hr); i++) {
        memset(objs[i], 0, sizeof(*objs[i]));
        objs[i]->lpVtbl = &g_srv_vtbl;
        objs[i]->refs = 1;
        objs[i]->notify_client = (i < 2);
        hr = marshal_orpc_local((IUnknown *)objs[i], mstms[i]);
    }
    c->hr_setup = hr;
    SetEvent(c->ready);
    WaitForSingleObject(c->done, 5000);
    CoUninitialize();
    return 0;
}

static void test_orpc_h16o5(void)
{
    /* Register STA client window to receive SendMessageW during rpc() */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = orpc_client_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H16OrpcClientWnd";
    RegisterClassW(&wc);
    g_orpc_client_hwnd = CreateWindowExW(0, L"H16OrpcClientWnd", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(g_orpc_client_hwnd != NULL, "CreateWindowExW client hwnd");

    /* 9d: orpc::export_itf unprobed vtable (bad IUnknown passed to CoMarshalInterface MSHCTX_LOCAL) */
    struct { void *lpVtbl; } bad_unk = { NULL };
    IStream *bad_stm = NULL;
    HRESULT hr = marshal_orpc_local((IUnknown *)&bad_unk, &bad_stm);
    CHECK(FAILED(hr) && bad_stm == NULL, "export_itf(NULL vtbl) expected failure got hr=0x%lx", (unsigned long)hr);
    bad_unk.lpVtbl = (void *)(uintptr_t)0x10000;
    hr = marshal_orpc_local((IUnknown *)&bad_unk, &bad_stm);
    CHECK(FAILED(hr) && bad_stm == NULL, "export_itf(unmapped vtbl) expected failure got hr=0x%lx", (unsigned long)hr);

    /* Register custom PSFactory for ndr_proxy subtests */
    FakePSFactory psf = { g_fps_vtbl, 1 };
    DWORD ps_cookie = 0;
    hr = CoRegisterClassObject(&CLSID_TestNdrPS_t, (IUnknown *)&psf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ps_cookie);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject PSFactory hr=0x%lx", (unsigned long)hr);
    hr = CoRegisterPSClsid(&IID_TestNdrOrpc_t, &CLSID_TestNdrPS_t);
    CHECK(SUCCEEDED(hr), "CoRegisterPSClsid hr=0x%lx", (unsigned long)hr);

    OrpcMtaCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, orpc_mta_server, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread orpc_mta_server");
    if (th && WaitForSingleObject(ctx.ready, 5000) == WAIT_OBJECT_0 && SUCCEEDED(ctx.hr_setup)) {
        /* 9a: mgr_qi SelfPin across STA-pumping rpc() */
        IUnknown *p1 = NULL;
        hr = unmarshal_orpc_local(ctx.mstm1, (void **)&p1);
        CHECK(SUCCEEDED(hr) && p1 != NULL, "unmarshal p1 hr=0x%lx", (unsigned long)hr);
        if (p1) {
            g_orpc_msg_hits = 0;
            g_orpc_proxy_to_release = p1;
            g_orpc_out_to_unmap = NULL;
            IStream *out_s = NULL;
            hr = IUnknown_QueryInterface(p1, &IID_IStream, (void **)&out_s);
            CHECK(g_orpc_msg_hits == 1 && g_orpc_proxy_to_release == NULL,
                  "mgr_qi(SelfPin) did not pump STA message (hits=%d)", g_orpc_msg_hits);
            CHECK(hr == S_OK && out_s != NULL, "mgr_qi(SelfPin) failed hr=0x%lx", (unsigned long)hr);
            if (out_s) {
                ULONG wr = 0;
                hr = IStream_Write(out_s, "hi", 2, &wr);
                CHECK(hr == S_OK && wr == 2, "mgr_qi(SelfPin) returned proxy call failed hr=0x%lx", (unsigned long)hr);
                IStream_Release(out_s);
            }
        }

        /* 9b: mgr_qi post-AppCall *out unmap */
        IUnknown *p2 = NULL;
        hr = unmarshal_orpc_local(ctx.mstm2, (void **)&p2);
        CHECK(SUCCEEDED(hr) && p2 != NULL, "unmarshal p2 hr=0x%lx", (unsigned long)hr);
        if (p2) {
            void **out_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (out_page) {
                g_orpc_msg_hits = 0;
                g_orpc_proxy_to_release = NULL;
                g_orpc_out_to_unmap = out_page;
                hr = IUnknown_QueryInterface(p2, &IID_IStream, out_page);
                CHECK(g_orpc_msg_hits == 1 && hr == E_POINTER,
                      "mgr_qi(unmap out) expected E_POINTER got hr=0x%lx hits=%d",
                      (unsigned long)hr, g_orpc_msg_hits);
            }
            IUnknown_Release(p2);
        }

        /* 9c-1: ndr_proxy SelfPin + ChannelBase bad-ptr probes */
        IUnknown *p3 = NULL;
        hr = unmarshal_orpc_local(ctx.mstm3, (void **)&p3);
        CHECK(SUCCEEDED(hr) && p3 != NULL, "unmarshal p3 hr=0x%lx", (unsigned long)hr);
        if (p3) {
            g_ndr_proxy_release = p3;
            g_ndr_out_unmap = NULL;
            g_ndr_chan_checked = 0;
            IUnknown *ndr_itf = NULL;
            hr = IUnknown_QueryInterface(p3, &IID_TestNdrOrpc_t, (void **)&ndr_itf);
            CHECK(hr == S_OK && ndr_itf != NULL && g_ndr_proxy_release == NULL && g_ndr_chan_checked == 1,
                  "ndr_proxy(SelfPin) failed hr=0x%lx chan=%d", (unsigned long)hr, g_ndr_chan_checked);
            if (ndr_itf) IUnknown_Release(ndr_itf);
        }

        /* 9c-2: ndr_proxy post-AppCall *out unmap */
        IUnknown *p4 = NULL;
        hr = unmarshal_orpc_local(ctx.mstm4, (void **)&p4);
        CHECK(SUCCEEDED(hr) && p4 != NULL, "unmarshal p4 hr=0x%lx", (unsigned long)hr);
        if (p4) {
            void **out_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (out_page) {
                g_ndr_proxy_release = NULL;
                g_ndr_out_unmap = out_page;
                hr = IUnknown_QueryInterface(p4, &IID_TestNdrOrpc_t, out_page);
                CHECK(hr == E_POINTER, "ndr_proxy(unmap out) expected E_POINTER got hr=0x%lx", (unsigned long)hr);
            }
            IUnknown_Release(p4);
        }
    } else {
        CHECK(0, "orpc_mta_server setup failed hr=0x%lx", (unsigned long)ctx.hr_setup);
    }

    SetEvent(ctx.done);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CloseHandle(ctx.ready);
    CloseHandle(ctx.done);
    if (ps_cookie) CoRevokeClassObject(ps_cookie);
    if (g_orpc_client_hwnd) { DestroyWindow(g_orpc_client_hwnd); g_orpc_client_hwnd = NULL; }
}

static int want(const char *arg, const char *name)
{
    return !arg || strcmp(arg, name) == 0;
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx STA hr=0x%lx", (unsigned long)hr);

    if (want(only, "authz"))      test_p2_security_authz_ace();
    if (want(only, "wds"))        test_p3_nobuiltin_wds();
    if (want(only, "inseng"))     test_p3_zero_empty_inseng();
    if (want(only, "d3dc"))       test_d3dcompiler_flg_callfn();
    if (want(only, "quartz"))     test_quartz_selfpin();
    if (want(only, "combase"))    test_combase_ndr_find_iface();
    if (want(only, "ole"))        test_ole32_ole_postio();
    if (want(only, "moniker"))    test_ole32_moniker_postio();
    if (want(only, "orpc"))       test_orpc_h16o5();

    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "test_h16_orpc_1440: %d FAILURES\n", g_fails);
        return 1;
    }
    printf("TEST_H16_ORPC_1440 OK\n");
    return 0;
}
