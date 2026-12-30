/*
 * Regression test for Hunt 47 P1 COM/SEH/ABA batch + H46-PKO-03/09:
 *  - H47-COM-01: ABA-safe handle-slot rollback & poke/peek safety (advapi32, kernelbase CreateAppSiloToken,
 *                rpcrt4 I_RpcSetSystemHandle/I_RpcGetSystemHandle, ws2_32 WahOpenCurrentThread/WahCloseThread)
 *  - H46-PKO-03: MFTEnum secondary poke fault (count before clsids)
 *  - H46-PKO-09: RecordInfo::RecordCopy overlapping dst > src transfer (> 512 B)
 *  - H47-COM-10: AggIdHandler & RecordInfo chained-SEH cleanup outside C++ destructors
 *  - H47-COM-05: CompositeMoniker::Load & StdHlinkBrowseContext::Load chained-SEH re-arming drainers
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL %s:%d: %s (gle=%lu)\n", __FILE__, __LINE__, #c, GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE0470001u

/* VEH + setjmp helper that stays armed across chained SEH unwinds until setjmp returns. */
static jmp_buf g_jmp;
static volatile LONG g_armed = 0;
static volatile LONG g_seh_hits = 0;
static DWORD g_armed_tid = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_armed || GetCurrentThreadId() != g_armed_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!ep || !ep->ExceptionRecord || ep->ExceptionRecord->ExceptionCode != TEST_SEH_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_seh_hits);
    longjmp(g_jmp, 1);
}

#define CAUGHT_CHAINED_SEH(expr) __extension__({ \
    int caught_ = 0; \
    g_seh_hits = 0; \
    g_armed_tid = GetCurrentThreadId(); \
    if (!setjmp(g_jmp)) { g_armed = 1; (void)(expr); } else { caught_ = 1; } \
    g_armed = 0; \
    caught_; \
})

/* =========================================================================
 * 1. H47-COM-01: Handle-slot rollback & peek/poke safety
 * ========================================================================= */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} LSA_US;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    LSA_US *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} LSA_OA;

typedef struct {
    HANDLE ThreadHandle;
    DWORD_PTR Reserved;
} WAH_THREAD_ID;

static void test_h47_com_01_handle_rollback(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL);
    if (!ro) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp));

    /* 1a. advapi32: SaferCreateLevel + SaferComputeTokenFromLevel with read-only output */
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    CHECK(hAdv != NULL);
    if (hAdv) {
        typedef BOOL (WINAPI *pfn_SaferCreateLevel)(DWORD, DWORD, DWORD, HANDLE *, LPVOID);
        typedef BOOL (WINAPI *pfn_SaferComputeToken)(HANDLE, HANDLE, HANDLE *, DWORD, LPVOID);
        typedef BOOL (WINAPI *pfn_SaferCloseLevel)(HANDLE);
        pfn_SaferCreateLevel pSCL = (pfn_SaferCreateLevel)GetProcAddress(hAdv, "SaferCreateLevel");
        pfn_SaferComputeToken pSCT = (pfn_SaferComputeToken)GetProcAddress(hAdv, "SaferComputeTokenFromLevel");
        pfn_SaferCloseLevel pSCl = (pfn_SaferCloseLevel)GetProcAddress(hAdv, "SaferCloseLevel");
        if (pSCL && pSCT && pSCl) {
            HANDLE lvl = NULL;
            if (pSCL(2 /* SAFER_SCOPEID_USER */, 0x20000 /* NORMALUSER */, 1 /* OPEN */, &lvl, NULL)) {
                CHECK(!pSCT(lvl, NULL, (HANDLE *)ro, 0, NULL));
                HANDLE tok = NULL;
                CHECK(pSCT(lvl, NULL, &tok, 0, NULL));
                if (tok) CHECK(CloseHandle(tok));
                CHECK(pSCl(lvl));
            }
        }
        /* LSA open secret / trusted domain with read-only out pointer */
        typedef LONG (WINAPI *pfn_LsaOpenPolicy)(LSA_US *, LSA_OA *, DWORD, HANDLE *);
        typedef LONG (WINAPI *pfn_LsaClose)(HANDLE);
        typedef LONG (WINAPI *pfn_LsaOpenTDByName)(HANDLE, LSA_US *, DWORD, HANDLE *);
        pfn_LsaOpenPolicy pLOP = (pfn_LsaOpenPolicy)GetProcAddress(hAdv, "LsaOpenPolicy");
        pfn_LsaClose pLC = (pfn_LsaClose)GetProcAddress(hAdv, "LsaClose");
        pfn_LsaOpenTDByName pLOTD = (pfn_LsaOpenTDByName)GetProcAddress(hAdv, "LsaOpenTrustedDomainByName");
        if (pLOP && pLC && pLOTD) {
            LSA_OA oa;
            memset(&oa, 0, sizeof oa);
            HANDLE pol = NULL;
            if (pLOP(NULL, &oa, 0x000F0FFFu, &pol) == 0 && pol) {
                WCHAR dn[] = L"nonexistent.test";
                LSA_US us = { (USHORT)(sizeof(dn) - 2), (USHORT)sizeof(dn), dn };
                LONG st = pLOTD(pol, &us, 1, (HANDLE *)ro);
                CHECK(st != 0);
                pLC(pol);
            }
        }
    }

    /* 1b. kernelbase: CreateAppSiloToken rollback & round-trip */
    HMODULE hKb = GetModuleHandleA("kernelbase.dll");
    if (hKb) {
        typedef BOOL (WINAPI *pfn_CreateAppSiloToken)(HANDLE, PSID, HANDLE *);
        pfn_CreateAppSiloToken pCAST = (pfn_CreateAppSiloToken)GetProcAddress(hKb, "CreateAppSiloToken");
        if (pCAST) {
            HANDLE base_tok = NULL;
            CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &base_tok));
            if (base_tok) {
                /* S-1-15-2-10-20-30-40-50-60-70 */
                BYTE sid_buf[8 + 8 * 4];
                memset(sid_buf, 0, sizeof sid_buf);
                sid_buf[0] = 1;
                sid_buf[1] = 8;
                sid_buf[7] = 15;
                DWORD subs[8] = { 2, 10, 20, 30, 40, 50, 60, 70 };
                memcpy(sid_buf + 8, subs, sizeof subs);

                SetLastError(0);
                CHECK(!pCAST(base_tok, sid_buf, (HANDLE *)ro));
                CHECK(GetLastError() == ERROR_NOACCESS);

                HANDLE new_tok = NULL;
                CHECK(pCAST(base_tok, sid_buf, &new_tok));
                CHECK(new_tok != NULL);
                if (new_tok) CHECK(CloseHandle(new_tok));
                CHECK(CloseHandle(base_tok));
            }
        }
    }

    /* 1c. rpcrt4: I_RpcSetSystemHandle / I_RpcGetSystemHandle / I_RpcFreeSystemHandleCollection */
    HMODULE hRpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hRpc != NULL);
    if (hRpc) {
        typedef LONG (WINAPI *pfn_SetSysH)(void *, BYTE, ULONG, void *, ULONG *);
        typedef LONG (WINAPI *pfn_GetSysH)(BYTE *, BYTE, ULONG, ULONG, void *);
        typedef LONG (WINAPI *pfn_FreeSysC)(void *, ULONG);
        pfn_SetSysH pSet = (pfn_SetSysH)GetProcAddress(hRpc, "I_RpcSetSystemHandle");
        pfn_GetSysH pGet = (pfn_GetSysH)GetProcAddress(hRpc, "I_RpcGetSystemHandle");
        pfn_FreeSysC pFree = (pfn_FreeSysC)GetProcAddress(hRpc, "I_RpcFreeSystemHandleCollection");
        if (pSet && pGet && pFree) {
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            CHECK(ev != NULL);
            if (ev) {
                void *call_obj = (void *)(uintptr_t)0x4701u;
                CHECK(pSet(ev, 1, 0, call_obj, (ULONG *)ro) != 0);
                ULONG idx = 0;
                CHECK(pSet(ev, 1, 0, call_obj, &idx) == 0 && idx != 0);
                CHECK(pGet((BYTE *)ro, 1, 0, idx, call_obj) != 0);
                HANDLE dup = NULL;
                CHECK(pGet((BYTE *)&dup, 1, 0, idx, call_obj) == 0 && dup != NULL);
                if (dup) {
                    CHECK(SetEvent(ev));
                    CHECK(WaitForSingleObject(dup, 0) == WAIT_OBJECT_0);
                    CHECK(CloseHandle(dup));
                }
                CHECK(pFree(call_obj, 0) == 0);
                CHECK(CloseHandle(ev));
            }
        }
    }

    /* 1d. ws2_32: WahOpenApcHelper / WahOpenCurrentThread / WahCloseThread */
    HMODULE hWs = LoadLibraryA("ws2_32.dll");
    CHECK(hWs != NULL);
    if (hWs) {
        typedef DWORD (WINAPI *pfn_WahOpenApc)(HANDLE *);
        typedef DWORD (WINAPI *pfn_WahCloseApc)(HANDLE);
        typedef DWORD (WINAPI *pfn_WahOpenCur)(HANDLE, WAH_THREAD_ID *);
        typedef DWORD (WINAPI *pfn_WahCloseThr)(HANDLE, WAH_THREAD_ID *);
        pfn_WahOpenApc pOA = (pfn_WahOpenApc)GetProcAddress(hWs, "WahOpenApcHelper");
        pfn_WahCloseApc pCA = (pfn_WahCloseApc)GetProcAddress(hWs, "WahCloseApcHelper");
        pfn_WahOpenCur pOC = (pfn_WahOpenCur)GetProcAddress(hWs, "WahOpenCurrentThread");
        pfn_WahCloseThr pCT = (pfn_WahCloseThr)GetProcAddress(hWs, "WahCloseThread");
        if (pOA && pCA && pOC && pCT) {
            HANDLE ah = NULL;
            CHECK(pOA(&ah) == 0 && ah != NULL);
            if (ah) {
                CHECK(pOC(ah, (WAH_THREAD_ID *)ro) == ERROR_INVALID_PARAMETER);
                CHECK(pCT(ah, (WAH_THREAD_ID *)ro) == ERROR_INVALID_PARAMETER);
                WAH_THREAD_ID tid;
                memset(&tid, 0, sizeof tid);
                CHECK(pOC(ah, &tid) == 0 && tid.ThreadHandle != NULL);
                CHECK(pCT(ah, &tid) == 0);
                CHECK(tid.ThreadHandle == NULL && tid.Reserved == 0);
                CHECK(pCA(ah) == 0);
            }
        }
    }

    VirtualFree(ro, 0, MEM_RELEASE);
}

/* =========================================================================
 * 2. H46-PKO-03: MFTEnum secondary poke fault (count before clsids)
 * ========================================================================= */
static void test_h46_pko_03_mftenum(void)
{
    HMODULE hMf = LoadLibraryA("mfplat.dll");
    CHECK(hMf != NULL);
    if (!hMf) return;
    typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
    typedef HRESULT (WINAPI *pfn_MFTEnum)(GUID, UINT32, const void *, const void *, void *, GUID **, UINT32 *);
    pfn_MFStartup pStart = (pfn_MFStartup)GetProcAddress(hMf, "MFStartup");
    pfn_MFShutdown pShut = (pfn_MFShutdown)GetProcAddress(hMf, "MFShutdown");
    pfn_MFTEnum pEnum = (pfn_MFTEnum)GetProcAddress(hMf, "MFTEnum");
    CHECK(pStart && pShut && pEnum);
    if (!pStart || !pShut || !pEnum) return;

    CHECK(pStart(0x00020070u, 0) == S_OK);
    static const GUID kCatAudioDec = { 0x9ea73fb4, 0xef7a, 0x4559, { 0x8d, 0x5d, 0x71, 0x9d, 0x8f, 0x04, 0x26, 0xc7 } };

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL);
    if (ro) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp));
        GUID *sentinel = (GUID *)(uintptr_t)0x12345678u;
        GUID *out = sentinel;
        HRESULT hr = pEnum(kCatAudioDec, 0, NULL, NULL, NULL, &out, (UINT32 *)ro);
        CHECK(hr == E_POINTER);
        CHECK(out == sentinel || out == NULL);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    GUID *clsids = NULL;
    UINT32 cnt = 0;
    HRESULT hr = pEnum(kCatAudioDec, 0, NULL, NULL, NULL, &clsids, &cnt);
    CHECK(hr == S_OK);
    if (clsids) CoTaskMemFree(clsids);
    pShut();
}

/* =========================================================================
 * 3 & 4. H46-PKO-09 + H47-COM-10: RecordInfo overlap copy & chained-SEH destroy
 * ========================================================================= */
typedef struct MockTypeInfo MockTypeInfo;
struct MockTypeInfo {
    const ITypeInfoVtbl *lpVtbl;
    LONG refs;
    LONG rel_calls;
    int throw_on_release;
    TYPEATTR attr;
    int n_subs;
    MockTypeInfo *subs[2];
    VARDESC vds[2];
    WCHAR field_names[2][16];
};

static HRESULT WINAPI mti_qi(ITypeInfo *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITypeInfo)) {
        InterlockedIncrement(&((MockTypeInfo *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mti_addref(ITypeInfo *s) { return (ULONG)InterlockedIncrement(&((MockTypeInfo *)s)->refs); }
static ULONG WINAPI mti_release(ITypeInfo *s)
{
    MockTypeInfo *m = (MockTypeInfo *)s;
    InterlockedIncrement(&m->rel_calls);
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_on_release) {
        m->throw_on_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI mti_get_ta(ITypeInfo *s, TYPEATTR **pp)
{
    *pp = &((MockTypeInfo *)s)->attr;
    return S_OK;
}
static HRESULT WINAPI mti_get_tc(ITypeInfo *s, ITypeComp **pp) { (void)s; *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_fd(ITypeInfo *s, UINT i, FUNCDESC **pp) { (void)s; (void)i; *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_vd(ITypeInfo *s, UINT i, VARDESC **pp)
{
    MockTypeInfo *m = (MockTypeInfo *)s;
    if ((int)i >= m->n_subs) return TYPE_E_ELEMENTNOTFOUND;
    *pp = &m->vds[i];
    return S_OK;
}
static HRESULT WINAPI mti_get_names(ITypeInfo *s, MEMBERID id, BSTR *rg, UINT cMax, UINT *pc)
{
    MockTypeInfo *m = (MockTypeInfo *)s;
    if (id < 1 || id > m->n_subs || cMax < 1) return TYPE_E_ELEMENTNOTFOUND;
    rg[0] = SysAllocString(m->field_names[id - 1]);
    *pc = 1;
    return S_OK;
}
static HRESULT WINAPI mti_get_reftype_impl(ITypeInfo *s, UINT i, HREFTYPE *p) { (void)s; (void)i; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_impl_flags(ITypeInfo *s, UINT i, INT *p) { (void)s; (void)i; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_ids(ITypeInfo *s, LPOLESTR *n, UINT c, MEMBERID *id) { (void)s; (void)n; (void)c; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI mti_invoke(ITypeInfo *s, PVOID p, MEMBERID id, WORD w, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{ (void)s; (void)p; (void)id; (void)w; (void)dp; (void)vr; (void)ei; (void)ae; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_doc(ITypeInfo *s, MEMBERID id, BSTR *name, BSTR *doc, DWORD *hc, BSTR *hf)
{
    (void)s; (void)id;
    if (name) *name = SysAllocString(L"TestRec");
    if (doc) *doc = NULL;
    if (hc) *hc = 0;
    if (hf) *hf = NULL;
    return S_OK;
}
static HRESULT WINAPI mti_get_dll(ITypeInfo *s, MEMBERID id, INVOKEKIND ik, BSTR *dn, BSTR *nm, WORD *ord)
{ (void)s; (void)id; (void)ik; (void)dn; (void)nm; (void)ord; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_ref_ti(ITypeInfo *s, HREFTYPE href, ITypeInfo **pp)
{
    MockTypeInfo *m = (MockTypeInfo *)s;
    if (href < 1 || (int)href > m->n_subs) return TYPE_E_ELEMENTNOTFOUND;
    MockTypeInfo *sub = m->subs[href - 1];
    InterlockedIncrement(&sub->refs);
    *pp = (ITypeInfo *)sub;
    return S_OK;
}
static HRESULT WINAPI mti_addr(ITypeInfo *s, MEMBERID id, INVOKEKIND ik, PVOID *pp) { (void)s; (void)id; (void)ik; (void)pp; return E_NOTIMPL; }
static HRESULT WINAPI mti_create_inst(ITypeInfo *s, IUnknown *o, REFIID r, PVOID *pp) { (void)s; (void)o; (void)r; (void)pp; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_mops(ITypeInfo *s, MEMBERID id, BSTR *p) { (void)s; (void)id; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_tlib(ITypeInfo *s, ITypeLib **pp, UINT *pi) { (void)s; (void)pp; (void)pi; return E_NOTIMPL; }
static void WINAPI mti_rel_ta(ITypeInfo *s, TYPEATTR *p) { (void)s; (void)p; }
static void WINAPI mti_rel_fd(ITypeInfo *s, FUNCDESC *p) { (void)s; (void)p; }
static void WINAPI mti_rel_vd(ITypeInfo *s, VARDESC *p) { (void)s; (void)p; }

static const ITypeInfoVtbl g_mti_vtbl = {
    mti_qi, mti_addref, mti_release,
    mti_get_ta, mti_get_tc, mti_get_fd, mti_get_vd, mti_get_names,
    mti_get_reftype_impl, mti_get_impl_flags, mti_get_ids, mti_invoke,
    mti_get_doc, mti_get_dll, mti_get_ref_ti, mti_addr, mti_create_inst,
    mti_get_mops, mti_get_tlib, mti_rel_ta, mti_rel_fd, mti_rel_vd
};

static void init_mock_ti(MockTypeInfo *m, DWORD guid_d1, ULONG cb_size)
{
    memset(m, 0, sizeof *m);
    m->lpVtbl = &g_mti_vtbl;
    m->refs = 1;
    m->attr.guid.Data1 = guid_d1;
    m->attr.typekind = TKIND_RECORD;
    m->attr.cbSizeInstance = cb_size;
}

static void test_recordinfo_overlap_and_chained_seh(void)
{
    /* 3. H46-PKO-09: overlapping RecordCopy (dst > src, > 512 B) */
    MockTypeInfo big_ti;
    init_mock_ti(&big_ti, 0x46090001u, 1536);

    IRecordInfo *ri = NULL;
    HRESULT hr = GetRecordInfoFromTypeInfo((ITypeInfo *)&big_ti, &ri);
    CHECK(hr == S_OK && ri != NULL);
    if (ri) {
        ULONG sz = 0;
        CHECK(IRecordInfo_GetSize(ri, &sz) == S_OK && sz == 1536);

        BYTE buf[1536 + 192];
        BYTE ref[1536];
        for (size_t i = 0; i < 1536; i++) {
            ref[i] = (BYTE)((i * 37u + (i >> 8) * 13u + 7u) & 0xFFu);
            buf[i] = ref[i];
        }
        memset(buf + 1536, 0xCC, 192);

        /* Overlapping dst > src: offset +192, size 1536 (> 512 B chunk) */
        CHECK(IRecordInfo_RecordCopy(ri, buf, buf + 192) == S_OK);
        CHECK(memcmp(buf + 192, ref, 1536) == 0);

        /* Also test overlapping dst < src */
        CHECK(IRecordInfo_RecordCopy(ri, buf + 192, buf) == S_OK);
        CHECK(memcmp(buf, ref, 1536) == 0);

        IRecordInfo_Release(ri);
    }

    /* 4a. H47-COM-10: RecordInfo::destroy chained-SEH across nested fields + outer ti */
    MockTypeInfo sub0, sub1, outer;
    init_mock_ti(&sub0, 0x47100001u, 16);
    init_mock_ti(&sub1, 0x47100002u, 16);
    init_mock_ti(&outer, 0x47100003u, 32);
    outer.attr.cVars = 2;
    outer.n_subs = 2;
    outer.subs[0] = &sub0;
    outer.subs[1] = &sub1;
    wcscpy(outer.field_names[0], L"sub0");
    wcscpy(outer.field_names[1], L"sub1");
    for (int i = 0; i < 2; i++) {
        outer.vds[i].memid = i + 1;
        outer.vds[i].varkind = VAR_PERINSTANCE;
        outer.vds[i].oInst = (ULONG)(i * 16);
        outer.vds[i].elemdescVar.tdesc.vt = VT_USERDEFINED;
        outer.vds[i].elemdescVar.tdesc.hreftype = (HREFTYPE)(i + 1);
    }

    IRecordInfo *ori = NULL;
    hr = GetRecordInfoFromTypeInfo((ITypeInfo *)&outer, &ori);
    CHECK(hr == S_OK && ori != NULL);
    if (ori) {
        /* Reset rel_calls after build, arm throw_on_release on sub0, sub1, and outer! */
        sub0.rel_calls = 0;
        sub1.rel_calls = 0;
        outer.rel_calls = 0;
        sub0.throw_on_release = 1;
        sub1.throw_on_release = 1;
        outer.throw_on_release = 1;

        int caught = CAUGHT_CHAINED_SEH(IRecordInfo_Release(ori));
        CHECK(caught == 1);
        /* All 3 owned COM refs MUST have been released exactly once despite 3 chained SEH throws! */
        CHECK(sub1.rel_calls == 1);
        CHECK(sub0.rel_calls == 1);
        CHECK(outer.rel_calls == 1);
        CHECK(g_seh_hits == 3);
    }
}

/* =========================================================================
 * 4b. H47-COM-10: AggIdHandler chained-SEH destroy outside destructor
 * ========================================================================= */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG rel_calls;
    int throw_on_release;
} ThrowUnk;

static HRESULT WINAPI tu_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((ThrowUnk *)s)->refs); *o = s; return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((ThrowUnk *)s)->refs); }
static ULONG WINAPI tu_release(IUnknown *s)
{
    ThrowUnk *u = (ThrowUnk *)s;
    InterlockedIncrement(&u->rel_calls);
    ULONG r = (ULONG)InterlockedDecrement(&u->refs);
    if (u->throw_on_release) {
        u->throw_on_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static const IUnknownVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

static void test_agg_id_handler_seh(void)
{
    HMODULE hCb = LoadLibraryA("combase.dll");
    CHECK(hCb != NULL);
    if (!hCb) return;
    typedef HRESULT (WINAPI *pfn_CreateCAggId)(const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_SetHandler)(IUnknown *, IUnknown *);
    pfn_CreateCAggId pCreate = (pfn_CreateCAggId)GetProcAddress(hCb, "InternalCreateCAggId");
    pfn_SetHandler pSetH = (pfn_SetHandler)GetProcAddress(hCb, "InternalCAggIdSetHandler");
    CHECK(pCreate && pSetH);
    if (!pCreate || !pSetH) return;

    static const GUID kCls = { 0x4710aaaa, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    IUnknown *agg = NULL;
    CHECK(pCreate(&kCls, (void **)&agg) == S_OK && agg != NULL);
    if (!agg) return;

    /* Force stdm creation via IMarshal tear-off */
    IMarshal *im = NULL;
    if (IUnknown_QueryInterface(agg, &IID_IMarshal, (void **)&im) == S_OK && im) {
        CLSID ucls;
        memset(&ucls, 0, sizeof ucls);
        (void)IMarshal_GetUnmarshalClass(im, &IID_IUnknown, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &ucls);
        IMarshal_Release(im);
    }

    ThrowUnk handler = { &g_tu_vtbl, 1, 0, 0 };
    CHECK(pSetH(agg, (IUnknown *)&handler) == S_OK);
    handler.throw_on_release = 1;

    int caught = CAUGHT_CHAINED_SEH(IUnknown_Release(agg));
    CHECK(caught == 1);
    CHECK(handler.rel_calls == 1);
    CHECK(handler.refs == 1);
}

/* =========================================================================
 * 5. H47-COM-05: CompositeMoniker::Load & StdHlinkBrowseContext::Load chained-SEH
 * ========================================================================= */
typedef struct {
    const IMonikerVtbl *lpVtbl;
    LONG refs;
    LONG rel_calls;
    int throw_on_release;
} ThrowMoniker;

static HRESULT WINAPI tm_qi(IMoniker *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPersist) ||
        IsEqualIID(r, &IID_IPersistStream) || IsEqualIID(r, &IID_IMoniker)) {
        InterlockedIncrement(&((ThrowMoniker *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tm_addref(IMoniker *s) { return (ULONG)InterlockedIncrement(&((ThrowMoniker *)s)->refs); }
static ULONG WINAPI tm_release(IMoniker *s)
{
    ThrowMoniker *m = (ThrowMoniker *)s;
    InterlockedIncrement(&m->rel_calls);
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_on_release) {
        m->throw_on_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI tm_getclsid(IMoniker *s, CLSID *c) { (void)s; memset(c, 0, sizeof *c); return S_OK; }
static HRESULT WINAPI tm_isdirty(IMoniker *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI tm_load(IMoniker *s, IStream *p) { (void)s; (void)p; return S_OK; }
static HRESULT WINAPI tm_save(IMoniker *s, IStream *p, BOOL f) { (void)s; (void)p; (void)f; return S_OK; }
static HRESULT WINAPI tm_sizemax(IMoniker *s, ULARGE_INTEGER *u) { (void)s; u->QuadPart = 0; return S_OK; }
static HRESULT WINAPI tm_bind_obj(IMoniker *s, IBindCtx *b, IMoniker *t, REFIID r, void **o) { (void)s; (void)b; (void)t; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tm_bind_stg(IMoniker *s, IBindCtx *b, IMoniker *t, REFIID r, void **o) { (void)s; (void)b; (void)t; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tm_reduce(IMoniker *s, IBindCtx *b, DWORD h, IMoniker **t, IMoniker **o) { (void)b; (void)h; (void)t; tm_addref(s); *o = s; return MK_S_REDUCED_TO_SELF; }
static HRESULT WINAPI tm_compose(IMoniker *s, IMoniker *r, BOOL only, IMoniker **o) { (void)s; (void)r; (void)only; *o = NULL; return MK_E_NEEDGENERIC; }
static HRESULT WINAPI tm_enum(IMoniker *s, BOOL f, IEnumMoniker **o) { (void)s; (void)f; *o = NULL; return S_OK; }
static HRESULT WINAPI tm_isequal(IMoniker *s, IMoniker *other) { return (s == other) ? S_OK : S_FALSE; }
static HRESULT WINAPI tm_hash(IMoniker *s, DWORD *d) { (void)s; *d = 0x47u; return S_OK; }
static HRESULT WINAPI tm_isrunning(IMoniker *s, IBindCtx *b, IMoniker *t, IMoniker *n) { (void)s; (void)b; (void)t; (void)n; return S_FALSE; }
static HRESULT WINAPI tm_gettime(IMoniker *s, IBindCtx *b, IMoniker *t, FILETIME *f) { (void)s; (void)b; (void)t; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI tm_inverse(IMoniker *s, IMoniker **o) { (void)s; *o = NULL; return MK_E_NOINVERSE; }
static HRESULT WINAPI tm_common(IMoniker *s, IMoniker *other, IMoniker **o) { (void)s; (void)other; *o = NULL; return MK_E_NOPREFIX; }
static HRESULT WINAPI tm_relpath(IMoniker *s, IMoniker *other, IMoniker **o) { (void)s; (void)other; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tm_getdisp(IMoniker *s, IBindCtx *b, IMoniker *t, LPOLESTR *o) { (void)s; (void)b; (void)t; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tm_parsedisp(IMoniker *s, IBindCtx *b, IMoniker *t, LPOLESTR d, ULONG *e, IMoniker **o) { (void)s; (void)b; (void)t; (void)d; (void)e; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tm_issys(IMoniker *s, DWORD *m) { (void)s; *m = MKSYS_NONE; return S_FALSE; }

static const IMonikerVtbl g_tm_vtbl = {
    tm_qi, tm_addref, tm_release,
    tm_getclsid, tm_isdirty, tm_load, tm_save, tm_sizemax,
    tm_bind_obj, tm_bind_stg, tm_reduce, tm_compose, tm_enum,
    tm_isequal, tm_hash, tm_isrunning, tm_gettime, tm_inverse,
    tm_common, tm_relpath, tm_getdisp, tm_parsedisp, tm_issys
};

static void test_moniker_and_hlink_chained_seh(void)
{
    /* 5a. CompositeMoniker::Load old_parts chained-SEH re-arming */
    ThrowMoniker mk[2];
    for (int i = 0; i < 2; i++) {
        memset(&mk[i], 0, sizeof mk[i]);
        mk[i].lpVtbl = &g_tm_vtbl;
        mk[i].refs = 1;
    }
    IMoniker *comp = NULL;
    HRESULT hr = CreateGenericComposite((IMoniker *)&mk[0], (IMoniker *)&mk[1], &comp);
    CHECK(hr == S_OK && comp != NULL);
    if (comp) {
        IPersistStream *ps = NULL;
        CHECK(IMoniker_QueryInterface(comp, &IID_IPersistStream, (void **)&ps) == S_OK && ps != NULL);
        if (ps) {
            IStream *stm = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm != NULL);
            if (stm) {
                DWORD n = 2;
                ULONG wr = 0;
                CHECK(IStream_Write(stm, &n, sizeof n, &wr) == S_OK);
                LARGE_INTEGER z = {{ 0 }};
                CHECK(IStream_Seek(stm, z, STREAM_SEEK_SET, NULL) == S_OK);

                mk[0].rel_calls = 0;
                mk[1].rel_calls = 0;
                mk[0].throw_on_release = 1;
                mk[1].throw_on_release = 1;

                int caught = CAUGHT_CHAINED_SEH(IPersistStream_Load(ps, stm));
                CHECK(caught == 1);
                /* Both old_parts monikers MUST be released exactly once despite chained SEH! */
                CHECK(mk[1].rel_calls == 1);
                CHECK(mk[0].rel_calls == 1);
                CHECK(g_seh_hits == 2);
                IStream_Release(stm);
            }
            IPersistStream_Release(ps);
        }
        IMoniker_Release(comp);
    }

    /* 5b. StdHlinkBrowseContext::Load chained-SEH re-arming */
    HMODULE hHl = LoadLibraryA("hlink.dll");
    CHECK(hHl != NULL);
    if (hHl) {
        typedef HRESULT (WINAPI *pfn_HlinkCreateBC)(IUnknown *, REFIID, void **);
        pfn_HlinkCreateBC pCreateBC = (pfn_HlinkCreateBC)GetProcAddress(hHl, "HlinkCreateBrowseContext");
        CHECK(pCreateBC != NULL);
        if (pCreateBC) {
            static const GUID kIID_IHlinkBrowseContext =
                { 0x79EAC9C7, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };
            typedef struct T_IHBCVtbl {
                HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
                ULONG   (WINAPI *AddRef)(void *);
                ULONG   (WINAPI *Release)(void *);
                HRESULT (WINAPI *Register)(void *, DWORD, IUnknown *, IMoniker *, DWORD *);
                HRESULT (WINAPI *GetObject)(void *, IMoniker *, BOOL, IUnknown **);
                HRESULT (WINAPI *Revoke)(void *, DWORD);
                HRESULT (WINAPI *SetBrowseWindowInfo)(void *, void *);
                HRESULT (WINAPI *GetBrowseWindowInfo)(void *, void *);
                HRESULT (WINAPI *SetInitialHlink)(void *, IMoniker *, LPCWSTR, LPCWSTR);
                HRESULT (WINAPI *OnNavigateHlink)(void *, DWORD, IMoniker *, LPCWSTR, LPCWSTR, ULONG *);
            } T_IHBCVtbl;
            typedef struct { const T_IHBCVtbl *lpVtbl; } T_IHBC;

            /* Serialize an empty browse context first so Load() swaps out the populated stack */
            T_IHBC *empty_bc = NULL;
            IStream *empty_stm = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &empty_stm) == S_OK && empty_stm != NULL);
            CHECK(pCreateBC(NULL, &kIID_IHlinkBrowseContext, (void **)&empty_bc) == S_OK && empty_bc != NULL);
            if (empty_bc && empty_stm) {
                IPersistStream *eps = NULL;
                CHECK(empty_bc->lpVtbl->QueryInterface(empty_bc, &IID_IPersist, (void **)&eps) == S_OK && eps);
                if (eps) {
                    CHECK(IPersistStream_Save(eps, empty_stm, TRUE) == S_OK);
                    IPersistStream_Release(eps);
                }
                empty_bc->lpVtbl->Release(empty_bc);
            }

            T_IHBC *bc = NULL;
            CHECK(pCreateBC(NULL, &kIID_IHlinkBrowseContext, (void **)&bc) == S_OK && bc != NULL);
            if (bc && empty_stm) {
                ThrowMoniker hmk[2];
                for (int i = 0; i < 2; i++) {
                    memset(&hmk[i], 0, sizeof hmk[i]);
                    hmk[i].lpVtbl = &g_tm_vtbl;
                    hmk[i].refs = 1;
                }
                CHECK(bc->lpVtbl->SetInitialHlink(bc, (IMoniker *)&hmk[0], L"loc0", L"fn0") == S_OK);
                ULONG hlid = 0;
                CHECK(bc->lpVtbl->OnNavigateHlink(bc, 0, (IMoniker *)&hmk[1], L"loc1", L"fn1", &hlid) == S_OK);

                IPersistStream *ps = NULL;
                CHECK(bc->lpVtbl->QueryInterface(bc, &IID_IPersist, (void **)&ps) == S_OK && ps);
                if (ps) {
                    LARGE_INTEGER z = {{ 0 }};
                    CHECK(IStream_Seek(empty_stm, z, STREAM_SEEK_SET, NULL) == S_OK);

                    hmk[0].rel_calls = 0;
                    hmk[1].rel_calls = 0;
                    hmk[0].throw_on_release = 1;
                    hmk[1].throw_on_release = 1;

                    int caught = CAUGHT_CHAINED_SEH(IPersistStream_Load(ps, empty_stm));
                    CHECK(caught == 1);
                    /* Both swapped-out stack entries MUST be released once each despite chained SEH! */
                    CHECK(hmk[1].rel_calls == 1);
                    CHECK(hmk[0].rel_calls == 1);
                    CHECK(g_seh_hits == 2);
                    IPersistStream_Release(ps);
                }
                bc->lpVtbl->Release(bc);
            }
            if (empty_stm) IStream_Release(empty_stm);
        }
    }
}

int main(void)
{
    void *vh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(vh != NULL);
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)));

    test_h47_com_01_handle_rollback();
    test_h46_pko_03_mftenum();
    test_recordinfo_overlap_and_chained_seh();
    test_agg_id_handler_seh();
    test_moniker_and_hlink_chained_seh();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        fprintf(stderr, "TEST_H47_P1_COM01_05_ABA_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H47_P1_COM01_05_ABA_1440 OK\n");
    return 0;
}
