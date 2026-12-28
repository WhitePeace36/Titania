/*
 * test_fuzz_f23_f24_1440.c: Dual-arch regression tests for Pass-1 Waves F23 + F24 Win11 26100 parity:
 *   #91 (src/oleaut32_typelib.cpp): CLSID_PSDispatch / CLSID_PSOAInterface MS-OAUT NDR IDispatch wire format
 *                                   + RpcRaiseException(RPC_X_BAD_STUB_DATA / RPC_S_INVALID_BOUND) on corrupt data
 *   #92 (src/oleaut32_typelib.cpp): LoadTypeLibEx STG_E_READFAULT / STG_E_SEEKERROR on truncated/OOB MSFT .tlb
 *   #93 (src/rpcrt4_ext.cpp)      : NdrpGetProcFormatString returns DISP_E_BADVARTYPE on invalid VARTYPE
 *   #94 (src/qmgr.cpp)            : BITS CreateJob(NULL) -> 0x800706F4 & AddFileWithRanges(0, NULL) -> S_OK
 *   #95a (src/snmp_net_ext.cpp)   : WSDGenerateFault NULL pContext -> E_INVALIDARG; valid IWSDXMLContext -> S_OK
 *   #95b (src/mpr.cpp)            : WNetPropertyDialogW/A -> ERROR_NOT_SUPPORTED (50)
 *   #95c (src/httpapi.cpp)        : HttpWaitForDemandStart non-controller -> 1343 (ERROR_INVALID_ID_AUTHORITY);
 *                                   HttpDelegateRequest(Ex) zero/unbound url_group_id -> 87; bound gid2 -> NO_ERROR
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <http.h>
#ifndef HTTP_CREATE_REQUEST_QUEUE_FLAG_CONTROLLER
#define HTTP_CREATE_REQUEST_QUEUE_FLAG_CONTROLLER 0x00000002u
#endif
#include <objbase.h>
#include <oleauto.h>
#include <rpc.h>
#include <rpcndr.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static void wr16(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

/* ==================================================================
 * #91: CLSID_PSDispatch / CLSID_PSOAInterface MS-OAUT NDR + SEH
 * ================================================================== */
static const GUID kCLSID_PSDispatch    = { 0x00020420, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kCLSID_PSOAInterface = { 0x00020424, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_IPSFactoryBuf   = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };
static const GUID kIID_IRpcChannelBuf  = { 0xD5F56B60, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };

typedef struct { const IRpcChannelBufferVtbl *lpVtbl; LONG refs; IRpcStubBuffer *stub; } MemChan;
static HRESULT WINAPI mc_qi(IRpcChannelBuffer *This, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IRpcChannelBuf)) { *o = This; ((MemChan *)This)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mc_ar(IRpcChannelBuffer *This) { return (ULONG)InterlockedIncrement(&((MemChan *)This)->refs); }
static ULONG WINAPI mc_rl(IRpcChannelBuffer *This) { return (ULONG)InterlockedDecrement(&((MemChan *)This)->refs); }
static HRESULT WINAPI mc_getbuf(IRpcChannelBuffer *This, RPCOLEMESSAGE *m, REFIID r)
{
    (void)This; (void)r;
    m->Buffer = CoTaskMemAlloc(m->cbBuffer ? m->cbBuffer : 16);
    return m->Buffer ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI mc_send(IRpcChannelBuffer *This, RPCOLEMESSAGE *m, ULONG *st)
{
    MemChan *c = (MemChan *)This;
    if (st) *st = 0;
    return IRpcStubBuffer_Invoke(c->stub, m, This);
}
static HRESULT WINAPI mc_freebuf(IRpcChannelBuffer *This, RPCOLEMESSAGE *m)
{
    (void)This;
    if (m->Buffer) { CoTaskMemFree(m->Buffer); m->Buffer = NULL; }
    return S_OK;
}
static HRESULT WINAPI mc_dest(IRpcChannelBuffer *This, DWORD *d, void **p)
{
    (void)This; if (d) *d = MSHCTX_INPROC; if (p) *p = NULL; return S_OK;
}
static HRESULT WINAPI mc_conn(IRpcChannelBuffer *This) { (void)This; return S_OK; }
static const IRpcChannelBufferVtbl g_mc_vtbl = { mc_qi, mc_ar, mc_rl, mc_getbuf, mc_send, mc_freebuf, mc_dest, mc_conn };

typedef struct { const IDispatchVtbl *lpVtbl; LONG refs; } MockDisp;
static HRESULT WINAPI md_qi(IDispatch *This, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) { *o = This; ((MockDisp *)This)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md_ar(IDispatch *This) { return (ULONG)InterlockedIncrement(&((MockDisp *)This)->refs); }
static ULONG WINAPI md_rl(IDispatch *This) { return (ULONG)InterlockedDecrement(&((MockDisp *)This)->refs); }
static HRESULT WINAPI md_gtic(IDispatch *This, UINT *pct) { (void)This; *pct = 3; return S_OK; }
static HRESULT WINAPI md_gti(IDispatch *This, UINT i, LCID l, ITypeInfo **pp) { (void)This; (void)i; (void)l; *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI md_gids(IDispatch *This, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)This; (void)r; (void)l;
    for (UINT i = 0; i < c; i++)
        ids[i] = (names[i] && wcscmp(names[i], L"Ping") == 0) ? 10 : (names[i] == NULL ? 99 : DISPID_UNKNOWN);
    return S_OK;
}
static HRESULT WINAPI md_inv(IDispatch *This, DISPID id, REFIID r, LCID l, WORD fl, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)This; (void)r; (void)l; (void)fl;
    if (id == 77) {
        if (ei) {
            ei->wCode = 42;
            ei->bstrSource = SysAllocString(L"F23Src");
            ei->bstrDescription = SysAllocString(L"F23Desc");
            ei->scode = E_FAIL;
        }
        if (ae) *ae = 1;
        return DISP_E_EXCEPTION;
    }
    if (id == 88) {
        /* Mutate VT_I4|VT_BYREF argument in-place for cVarRef round-trip test */
        if (!dp || dp->cArgs != 1 || V_VT(&dp->rgvarg[0]) != (VT_I4 | VT_BYREF) || !V_I4REF(&dp->rgvarg[0]))
            return DISP_E_TYPEMISMATCH;
        *V_I4REF(&dp->rgvarg[0]) += 32;
        if (res) {
            static LONG byref_ret_val = 555;
            V_VT(res) = VT_I4 | VT_BYREF;
            V_I4REF(res) = &byref_ret_val;
        }
        return S_OK;
    }
    if (id == 89) {
        /* Return VT_I4|VT_BYREF even when caller ignores pVarResult (tests proxy UserFree path) */
        if (res) {
            static LONG ignored_byref = 909;
            V_VT(res) = VT_I4 | VT_BYREF;
            V_I4REF(res) = &ignored_byref;
        }
        return S_OK;
    }
    if (id != 10 || !dp || dp->cArgs != 2) return DISP_E_MEMBERNOTFOUND;
    LONG n = (V_VT(&dp->rgvarg[0]) == VT_I4) ? V_I4(&dp->rgvarg[0]) : -1;
    BSTR s = (V_VT(&dp->rgvarg[1]) == VT_BSTR) ? V_BSTR(&dp->rgvarg[1]) : L"?";
    if (res) {
        WCHAR buf[64];
        swprintf(buf, 64, L"%ls=%ld", s, (long)n);
        V_VT(res) = VT_BSTR;
        V_BSTR(res) = SysAllocString(buf);
    }
    return S_OK;
}
static const IDispatchVtbl g_md_vtbl = { md_qi, md_ar, md_rl, md_gtic, md_gti, md_gids, md_inv };

static jmp_buf g_rpc_jb;
static volatile DWORD g_rpc_exc = 0;
static volatile LONG g_rpc_armed = 0;
static LONG CALLBACK rpc_catch_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_rpc_armed && (c == 1783u || c == 1734u || c == 1733u || c == 1780u)) {
        g_rpc_armed = 0;
        g_rpc_exc = c;
        longjmp(g_rpc_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD invoke_raw_catch(IRpcStubBuffer *stub, IRpcChannelBuffer *ch, ULONG method, BYTE *buf, ULONG len, HRESULT *out_hr)
{
    RPCOLEMESSAGE msg;
    memset(&msg, 0, sizeof msg);
    msg.dataRepresentation = NDR_LOCAL_DATA_REPRESENTATION;
    msg.Buffer = buf;
    msg.cbBuffer = len;
    msg.iMethod = method;
    PVOID vh = AddVectoredExceptionHandler(1, rpc_catch_veh);
    g_rpc_exc = 0;
    HRESULT hr = S_OK;
    if (setjmp(g_rpc_jb) == 0) {
        g_rpc_armed = 1;
        hr = IRpcStubBuffer_Invoke(stub, &msg, ch);
        g_rpc_armed = 0;
    }
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (msg.Buffer && msg.Buffer != buf) CoTaskMemFree(msg.Buffer);
    if (out_hr) *out_hr = hr;
    return g_rpc_exc;
}

static void test_91_psdispatch_ndr(void)
{
    const GUID *cls[2] = { &kCLSID_PSDispatch, &kCLSID_PSOAInterface };
    for (int ci = 0; ci < 2; ci++) {
        IPSFactoryBuffer *psf = NULL;
        HRESULT hr = CoGetClassObject(cls[ci], CLSCTX_INPROC_SERVER, NULL, &kIID_IPSFactoryBuf, (void **)&psf);
        CHECK(hr == S_OK && psf, "#91 CoGetClassObject[%d] hr=0x%lx", ci, (unsigned long)hr);
        if (!psf) continue;
        MockDisp srv = { &g_md_vtbl, 1 };
        IRpcStubBuffer *stub = NULL;
        IRpcProxyBuffer *pbuf = NULL;
        IDispatch *disp = NULL;
        CHECK(IPSFactoryBuffer_CreateStub(psf, &IID_IDispatch, (IUnknown *)&srv, &stub) == S_OK && stub, "#91 CreateStub[%d]", ci);
        CHECK(IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_IDispatch, &pbuf, (void **)&disp) == S_OK && pbuf && disp, "#91 CreateProxy[%d]", ci);
        if (stub && pbuf && disp) {
            MemChan ch = { &g_mc_vtbl, 1, stub };
            CHECK(IRpcProxyBuffer_Connect(pbuf, (IRpcChannelBuffer *)&ch) == S_OK, "#91 Connect[%d]", ci);
            UINT cnt = 0;
            CHECK(IDispatch_GetTypeInfoCount(disp, &cnt) == S_OK && cnt == 3, "#91 GTIC[%d]=%u", ci, cnt);
            LPOLESTR nms[2] = { (LPOLESTR)L"Ping", NULL };
            DISPID dids[2] = { 0, 0 };
            CHECK(IDispatch_GetIDsOfNames(disp, &IID_NULL, nms, 2, 0, dids) == S_OK && dids[0] == 10 && dids[1] == 99,
                  "#91 GetIDsOfNames[%d] ids=%ld,%ld", ci, (long)dids[0], (long)dids[1]);

            VARIANT av[2], rv;
            VariantInit(&av[0]); VariantInit(&av[1]); VariantInit(&rv);
            V_VT(&av[0]) = VT_I4; V_I4(&av[0]) = 123;
            V_VT(&av[1]) = VT_BSTR; V_BSTR(&av[1]) = SysAllocString(L"ok");
            DISPPARAMS dp = { av, NULL, 2, 0 };
            hr = IDispatch_Invoke(disp, 10, &IID_NULL, 0, DISPATCH_METHOD, &dp, &rv, NULL, NULL);
            CHECK(hr == S_OK && V_VT(&rv) == VT_BSTR && V_BSTR(&rv) && wcscmp(V_BSTR(&rv), L"ok=123") == 0,
                  "#91 Invoke[%d] happy hr=0x%lx", ci, (unsigned long)hr);
            VariantClear(&rv);
            /* NULL pVarResult path */
            hr = IDispatch_Invoke(disp, 10, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
            CHECK(hr == S_OK, "#91 Invoke[%d] NULL res hr=0x%lx", ci, (unsigned long)hr);
            VariantClear(&av[1]);

            /* EXCEPINFO + pArgErr round-trip */
            EXCEPINFO ei; memset(&ei, 0, sizeof ei);
            UINT ae = 0;
            DISPPARAMS edp = { NULL, NULL, 0, 0 };
            hr = IDispatch_Invoke(disp, 77, &IID_NULL, 0, DISPATCH_METHOD, &edp, NULL, &ei, &ae);
            CHECK(hr == DISP_E_EXCEPTION && ei.wCode == 42 && ei.bstrSource && wcscmp(ei.bstrSource, L"F23Src") == 0 &&
                  ei.bstrDescription && wcscmp(ei.bstrDescription, L"F23Desc") == 0 && ae == 1,
                  "#91 Invoke[%d] EXCEPINFO hr=0x%lx wc=%u ae=%u", ci, (unsigned long)hr, ei.wCode, ae);
            SysFreeString(ei.bstrSource); SysFreeString(ei.bstrDescription); SysFreeString(ei.bstrHelpFile);

            /* Direct stub corrupt wire checks: must raise RPC_X_BAD_STUB_DATA (1783) or RPC_S_INVALID_BOUND (1734) */
            if (ci == 0) {
                HRESULT raw_hr = S_OK;
                BYTE mbuf[48]; memset(mbuf, 0, sizeof mbuf);
                wr32(mbuf + 0, 42); wr16(mbuf + 24, DISPATCH_METHOD); wr32(mbuf + 29, 1); wr16(mbuf + 37, VT_I4);
                DWORD exc = invoke_raw_catch(stub, (IRpcChannelBuffer *)&ch, 6, mbuf, sizeof mbuf, &raw_hr);
                CHECK(exc == 1783u, "#91 non-NDR 48B msg raises 1783 (got exc=%lu hr=0x%lx)", (unsigned long)exc, (unsigned long)raw_hr);

                BYTE trunc[16]; memset(trunc, 0, sizeof trunc);
                exc = invoke_raw_catch(stub, (IRpcChannelBuffer *)&ch, 6, trunc, sizeof trunc, &raw_hr);
                CHECK(exc == 1783u, "#91 truncated Invoke raises 1783 (got exc=%lu)", (unsigned long)exc);

                BYTE negb[56]; memset(negb, 0, sizeof negb);
                wr32(negb + 28, 0x00020000u); /* rgvarg ptr */
                wr32(negb + 36, 1);           /* cArgs */
                wr32(negb + 44, 0x80000001u); /* negative rgvarg max_count -> RPC_S_INVALID_BOUND */
                exc = invoke_raw_catch(stub, (IRpcChannelBuffer *)&ch, 6, negb, sizeof negb, &raw_hr);
                CHECK(exc == 1734u, "#91 negative rgvarg max_count raises 1734 (got exc=%lu)", (unsigned long)exc);

                BYTE bad_gids[20]; memset(bad_gids, 0, sizeof bad_gids);
                wr32(bad_gids + 16, 100); /* cNames=100 in 20B buffer */
                exc = invoke_raw_catch(stub, (IRpcChannelBuffer *)&ch, 5, bad_gids, sizeof bad_gids, &raw_hr);
                CHECK(exc == 1783u, "#91 truncated GetIDsOfNames raises 1783 (got exc=%lu)", (unsigned long)exc);

                /* Review F2a: negative idx_max -> RPC_S_INVALID_BOUND (1734) */
                BYTE neg_idx[64]; memset(neg_idx, 0, sizeof neg_idx);
                wr32(neg_idx + 44, 1);           /* cVarRef = 1 (rgv_ref=0, rgn_ref=0, cArgs=0, cNamed=0) */
                wr32(neg_idx + 48, 0x80000001u); /* idx_max = negative -> 1734 */
                exc = invoke_raw_catch(stub, (IRpcChannelBuffer *)&ch, 6, neg_idx, sizeof neg_idx, &raw_hr);
                CHECK(exc == 1734u, "#91 review F2 negative idx_max raises 1734 (got exc=%lu)", (unsigned long)exc);

                /* Review F4: mismatched conformant count (cArgs=0, rgv_max=10000) rejected immediately -> 1783 */
                BYTE mis_cnt[64]; memset(mis_cnt, 0, sizeof mis_cnt);
                wr32(mis_cnt + 28, 0x00020000u); /* rgv_ref != 0 */
                wr32(mis_cnt + 36, 0);           /* cArgs = 0 */
                wr32(mis_cnt + 44, 10000u);      /* rgv_max = 10000 != cArgs */
                exc = invoke_raw_catch(stub, (IRpcChannelBuffer *)&ch, 6, mis_cnt, sizeof mis_cnt, &raw_hr);
                CHECK(exc == 1783u, "#91 review F4 mismatched rgv_max raises 1783 (got exc=%lu)", (unsigned long)exc);

                /* Review F2b+F2c: OOB/dup vref_idx -> 1783; valid cVarRef=1 VT_I4|VT_BYREF round-trip mutates *plVal;
                 * plus Review F3: 4-byte-misaligned msg->Buffer multi-arg Invoke succeeds */
                {
                    ULONG ufl = MAKELONG(MSHCTX_INPROC, 0);
                    VARIANT v_empty; VariantInit(&v_empty);
                    LONG byref_in = 10;
                    VARIANT v_ref; VariantInit(&v_ref); V_VT(&v_ref) = VT_I4 | VT_BYREF; V_I4REF(&v_ref) = &byref_in;
                    union { uint64_t al; BYTE b[512]; } wire;
                    /* Build valid cVarRef=1 RemoteInvoke for dispId=88 (cArgs=1: VT_EMPTY placeholder + vref[0]=VT_I4|VT_BYREF(10)) */
                    memset(&wire, 0, sizeof wire);
                    size_t wp = 0;
                    wr32(wire.b + wp, 88); wp += 4;
                    wp += 16; /* IID_NULL */
                    wr32(wire.b + wp, 0); wp += 4;
                    wr32(wire.b + wp, DISPATCH_METHOD | 0x000C0000u); wp += 4; /* want res, no ei/ae */
                    wr32(wire.b + wp, 0x00020000u); wp += 4; /* rgv_ref */
                    wr32(wire.b + wp, 0); wp += 4;           /* rgn_ref */
                    wr32(wire.b + wp, 1); wp += 4;           /* cArgs = 1 */
                    wr32(wire.b + wp, 0); wp += 4;           /* cNamed = 0 */
                    wr32(wire.b + wp, 1); wp += 4;           /* rgv_max = 1 (wp=48, 8B-aligned) */
                    BYTE *e1 = VARIANT_UserMarshal(&ufl, wire.b + wp, &v_empty);
                    wp = ((size_t)(e1 - wire.b) + 3u) & ~3u;
                    wr32(wire.b + wp, 1); wp += 4;           /* cVarRef = 1 */
                    wr32(wire.b + wp, 1); wp += 4;           /* idx_max = 1 */
                    size_t idx_off = wp;
                    wr32(wire.b + wp, 99); wp += 4;          /* OOB vref_idx[0] = 99 */
                    wr32(wire.b + wp, 1); wp += 4;           /* ref_max = 1 */
                    wp = (wp + 7u) & ~7u;
                    BYTE *e2 = VARIANT_UserMarshal(&ufl, wire.b + wp, &v_ref);
                    wp = (size_t)(e2 - wire.b);

                    /* OOB vref_idx=99 -> 1783 */
                    exc = invoke_raw_catch(stub, (IRpcChannelBuffer *)&ch, 6, wire.b, (ULONG)wp, &raw_hr);
                    CHECK(exc == 1783u, "#91 review F2 OOB vref_idx raises 1783 (got exc=%lu)", (unsigned long)exc);

                    /* Valid vref_idx=0 -> S_OK, reply rgVarRef[0] carries mutated VT_I4|VT_BYREF == 42 */
                    wr32(wire.b + idx_off, 0);
                    RPCOLEMESSAGE vmsg; memset(&vmsg, 0, sizeof vmsg);
                    vmsg.dataRepresentation = NDR_LOCAL_DATA_REPRESENTATION;
                    vmsg.Buffer = wire.b; vmsg.cbBuffer = (ULONG)wp; vmsg.iMethod = 6;
                    HRESULT vhr = IRpcStubBuffer_Invoke(stub, &vmsg, (IRpcChannelBuffer *)&ch);
                    CHECK(vhr == S_OK && vmsg.Buffer && vmsg.Buffer != wire.b && vmsg.cbBuffer >= 40,
                          "#91 review F2 cVarRef=1 VT_I4|VT_BYREF Invoke hr=0x%lx cb=%lu", (unsigned long)vhr, (unsigned long)vmsg.cbBuffer);
                    if (vhr == S_OK && vmsg.Buffer && vmsg.Buffer != wire.b) {
                        /* Unmarshal reply: pVarResult, EXCEPINFO, pArgErr, cVarRef, rgVarRef[0], HRESULT */
                        BYTE *rp = (BYTE *)vmsg.Buffer;
                        VARIANT rres; VariantInit(&rres);
                        rp = VARIANT_UserUnmarshal(&ufl, rp, &rres);
                        CHECK(V_VT(&rres) == (VT_I4 | VT_BYREF) && V_I4REF(&rres) && *V_I4REF(&rres) == 555,
                              "#91 review F2 cVarRef reply pVarResult vt=0x%x", V_VT(&rres));
                        VARIANT_UserFree(&ufl, &rres);
                        /* Skip EXCEPINFO (wCode+pad + 3 NULL BSTRs + dwHelp+0+0+scode) + pArgErr */
                        rp = (BYTE *)(((uintptr_t)rp + 3u) & ~(uintptr_t)3u);
                        rp += 4; /* wCode + pad */
                        for (int bi = 0; bi < 3; bi++) { BSTR bs = NULL; rp = BSTR_UserUnmarshal(&ufl, rp, &bs); SysFreeString(bs); }
                        rp = (BYTE *)(((uintptr_t)rp + 3u) & ~(uintptr_t)3u);
                        rp += 16 + 4; /* dwHelp+0+0+scode + pArgErr */
                        DWORD out_vr = *(const DWORD *)rp; rp += 4;
                        VARIANT rout; VariantInit(&rout);
                        if (out_vr == 1) rp = VARIANT_UserUnmarshal(&ufl, rp, &rout);
                        CHECK(out_vr == 1 && V_VT(&rout) == (VT_I4 | VT_BYREF) && V_I4REF(&rout) && *V_I4REF(&rout) == 42,
                              "#91 review F2 cVarRef reply mutated *plVal=%ld (want 42)",
                              (V_VT(&rout) == (VT_I4 | VT_BYREF) && V_I4REF(&rout)) ? (long)*V_I4REF(&rout) : -1L);
                        VARIANT_UserFree(&ufl, &rout);
                        CoTaskMemFree(vmsg.Buffer);
                    }

                    /* Duplicate vref_idx {0, 0} with cArgs=2 -> 1783 */
                    memset(&wire, 0, sizeof wire);
                    wp = 0;
                    wr32(wire.b + wp, 88); wp += 4; wp += 16; wr32(wire.b + wp, 0); wp += 4;
                    wr32(wire.b + wp, DISPATCH_METHOD | 0x000E0000u); wp += 4;
                    wr32(wire.b + wp, 0x00020000u); wp += 4; wr32(wire.b + wp, 0); wp += 4;
                    wr32(wire.b + wp, 2); wp += 4; wr32(wire.b + wp, 0); wp += 4;
                    wr32(wire.b + wp, 2); wp += 4;
                    e1 = VARIANT_UserMarshal(&ufl, wire.b + wp, &v_empty);
                    wp = ((size_t)(e1 - wire.b) + 7u) & ~7u;
                    e1 = VARIANT_UserMarshal(&ufl, wire.b + wp, &v_empty);
                    wp = ((size_t)(e1 - wire.b) + 3u) & ~3u;
                    wr32(wire.b + wp, 2); wp += 4; /* cVarRef = 2 */
                    wr32(wire.b + wp, 2); wp += 4; /* idx_max = 2 */
                    wr32(wire.b + wp, 0); wp += 4; /* dup idx 0 */
                    wr32(wire.b + wp, 0); wp += 4; /* dup idx 0 */
                    wr32(wire.b + wp, 2); wp += 4; /* ref_max = 2 */
                    exc = invoke_raw_catch(stub, (IRpcChannelBuffer *)&ch, 6, wire.b, (ULONG)wp, &raw_hr);
                    CHECK(exc == 1783u, "#91 review F2 duplicate vref_idx raises 1783 (got exc=%lu)", (unsigned long)exc);

                    /* Review F3: 4-byte-misaligned msg->Buffer multi-arg Invoke succeeds cleanly */
                    VARIANT a0, a1; VariantInit(&a0); VariantInit(&a1);
                    V_VT(&a0) = VT_I4; V_I4(&a0) = 7;
                    V_VT(&a1) = VT_BSTR; V_BSTR(&a1) = SysAllocString(L"mis");
                    memset(&wire, 0, sizeof wire);
                    BYTE *unaligned = wire.b + 4; /* 4-byte aligned, NOT 8-byte aligned! */
                    wp = 0;
                    wr32(unaligned + wp, 10); wp += 4; wp += 16; wr32(unaligned + wp, 0); wp += 4;
                    wr32(unaligned + wp, DISPATCH_METHOD | 0x000E0000u); wp += 4;
                    wr32(unaligned + wp, 0x00020000u); wp += 4; wr32(unaligned + wp, 0); wp += 4;
                    wr32(unaligned + wp, 2); wp += 4; wr32(unaligned + wp, 0); wp += 4;
                    wr32(unaligned + wp, 2); wp += 4; /* wp=48 relative to unaligned */
                    {
                        union { uint64_t al; BYTE b[128]; } tmpv;
                        memset(&tmpv, 0, sizeof tmpv);
                        BYTE *te = VARIANT_UserMarshal(&ufl, tmpv.b, &a0);
                        size_t tn = (size_t)(te - tmpv.b);
                        memcpy(unaligned + wp, tmpv.b, tn); wp += tn;
                        wp = (wp + 7u) & ~7u;
                        memset(&tmpv, 0, sizeof tmpv);
                        te = VARIANT_UserMarshal(&ufl, tmpv.b, &a1);
                        tn = (size_t)(te - tmpv.b);
                        memcpy(unaligned + wp, tmpv.b, tn); wp += tn;
                    }
                    wp = (wp + 3u) & ~3u;
                    wr32(unaligned + wp, 0); wp += 4; wr32(unaligned + wp, 0); wp += 4; wr32(unaligned + wp, 0); wp += 4;
                    RPCOLEMESSAGE umsg; memset(&umsg, 0, sizeof umsg);
                    umsg.dataRepresentation = NDR_LOCAL_DATA_REPRESENTATION;
                    umsg.Buffer = unaligned; umsg.cbBuffer = (ULONG)wp; umsg.iMethod = 6;
                    HRESULT uhr = IRpcStubBuffer_Invoke(stub, &umsg, (IRpcChannelBuffer *)&ch);
                    CHECK(uhr == S_OK, "#91 review F3 4B-misaligned multi-arg Invoke hr=0x%lx", (unsigned long)uhr);
                    if (umsg.Buffer && umsg.Buffer != unaligned) CoTaskMemFree(umsg.Buffer);
                    VariantClear(&a1);
                }

                /* Review F1: ignored pVarResult returning VT_I4|VT_BYREF through proxy frees cleanly */
                {
                    DISPPARAMS edp2 = { NULL, NULL, 0, 0 };
                    hr = IDispatch_Invoke(disp, 89, &IID_NULL, 0, DISPATCH_METHOD, &edp2, NULL, NULL, NULL);
                    CHECK(hr == S_OK, "#91 review F1 proxy ignored VT_BYREF pVarResult hr=0x%lx", (unsigned long)hr);
                }
            }
            IRpcProxyBuffer_Disconnect(pbuf);
        }
        if (disp) IDispatch_Release(disp);
        if (pbuf) IRpcProxyBuffer_Release(pbuf);
        if (stub) { IRpcStubBuffer_Disconnect(stub); IRpcStubBuffer_Release(stub); }
        IPSFactoryBuffer_Release(psf);
    }
}

/* ==================================================================
 * #92: LoadTypeLibEx MSFT STG_E_READFAULT / STG_E_SEEKERROR parity
 * ================================================================== */
static void write_blob(const WCHAR *p, const BYTE *b, DWORD len)
{
    HANDLE f = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(f, b, len, &wr, NULL); CloseHandle(f); }
}

static void test_92_typelib_errors(const WCHAR *tdir)
{
    static const GUID gLib = { 0x92f23001, 0x1440, 0x4000, { 0x80,1,2,3,4,5,6,7 } };
    static const GUID gItf = { 0x92f23002, 0x1440, 0x4000, { 0x80,1,2,3,4,5,6,8 } };
    WCHAR orig_p[MAX_PATH], mut_p[MAX_PATH];
    _snwprintf(orig_p, MAX_PATH, L"%ls\\f23_orig.tlb", tdir);
    _snwprintf(mut_p, MAX_PATH, L"%ls\\f23_mut.tlb", tdir);

    ICreateTypeLib2 *ctl = NULL;
    CHECK(CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, orig_p, &ctl) == S_OK && ctl, "#92 CreateTypeLib2");
    if (!ctl) return;
    ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"F23Lib");
    ICreateTypeLib2_SetGuid(ctl, &gLib);
    ICreateTypeInfo *cti = NULL;
    if (ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IF23", TKIND_INTERFACE, &cti) == S_OK && cti) {
        ICreateTypeInfo_SetGuid(cti, &gItf);
        FUNCDESC fd; memset(&fd, 0, sizeof fd);
        fd.memid = 1; fd.funckind = FUNC_PUREVIRTUAL; fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL; fd.oVft = (SHORT)(3 * sizeof(void *));
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        ICreateTypeInfo_AddFuncDesc(cti, 0, &fd);
        LPOLESTR fn = (LPOLESTR)L"Go";
        ICreateTypeInfo_SetFuncAndParamNames(cti, 0, &fn, 1);
        ICreateTypeInfo_LayOut(cti);
        ICreateTypeInfo_Release(cti);
    }
    CHECK(ICreateTypeLib2_SaveAllChanges(ctl) == S_OK, "#92 SaveAllChanges");
    ICreateTypeLib2_Release(ctl);

    BYTE raw[4096]; DWORD len = 0;
    HANDLE hf = CreateFileW(orig_p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE && ReadFile(hf, raw, sizeof raw, &len, NULL) && len >= 0x150, "#92 read orig len=%lu", (unsigned long)len);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    if (len < 0x150) { DeleteFileW(orig_p); return; }

    /* Happy path */
    ITypeLib *tl = NULL;
    CHECK(LoadTypeLibEx(orig_p, REGKIND_NONE, &tl) == S_OK && tl && ITypeLib_GetTypeInfoCount(tl) == 1, "#92 happy LoadTypeLibEx");
    if (tl) ITypeLib_Release(tl);

    /* Truncated MSFT header (< 0x54) and truncated segment directory (110 bytes) -> STG_E_READFAULT (0x8003001E) */
    write_blob(mut_p, raw, 0x30);
    tl = NULL;
    HRESULT hr = LoadTypeLibEx(mut_p, REGKIND_NONE, &tl);
    CHECK(hr == (HRESULT)0x8003001E && !tl, "#92 trunc hdr hr=0x%08lx (want STG_E_READFAULT)", (unsigned long)hr);
    if (tl) ITypeLib_Release(tl);

    write_blob(mut_p, raw, 110);
    tl = NULL;
    hr = LoadTypeLibEx(mut_p, REGKIND_NONE, &tl);
    CHECK(hr == (HRESULT)0x8003001E && !tl, "#92 trunc segdir hr=0x%08lx (want STG_E_READFAULT)", (unsigned long)hr);
    if (tl) ITypeLib_Release(tl);

    /* OOB segment offset -> STG_E_SEEKERROR (0x80030019) */
    BYTE oob[4096]; memcpy(oob, raw, len);
    wr32(oob + 0x58, 0x7FFFFF00u); /* S_TYPEINFO offset past EOF */
    write_blob(mut_p, oob, len);
    tl = NULL;
    hr = LoadTypeLibEx(mut_p, REGKIND_NONE, &tl);
    CHECK(hr == (HRESULT)0x80030019 && !tl, "#92 OOB seg offset hr=0x%08lx (want STG_E_SEEKERROR)", (unsigned long)hr);
    if (tl) ITypeLib_Release(tl);

    /* Negative optional helpfile offset (0xFFFF0000) when S_STRING absent -> still loads S_OK */
    BYTE negopt[4096]; memcpy(negopt, raw, len);
    wr32(negopt + 0x3C, 0xFFFF0000u);
    write_blob(mut_p, negopt, len);
    tl = NULL;
    hr = LoadTypeLibEx(mut_p, REGKIND_NONE, &tl);
    CHECK(hr == S_OK && tl && ITypeLib_GetTypeInfoCount(tl) == 1, "#92 neg optional helpfile hr=0x%08lx", (unsigned long)hr);
    if (tl) ITypeLib_Release(tl);

    /* Non-MSFT magic -> TYPE_E_CANTLOADLIBRARY */
    BYTE badm[64]; memset(badm, 'X', sizeof badm);
    write_blob(mut_p, badm, sizeof badm);
    tl = NULL;
    hr = LoadTypeLibEx(mut_p, REGKIND_NONE, &tl);
    CHECK(hr == TYPE_E_CANTLOADLIBRARY && !tl, "#92 bad magic hr=0x%08lx", (unsigned long)hr);
    if (tl) ITypeLib_Release(tl);

    DeleteFileW(orig_p);
    DeleteFileW(mut_p);
}

/* ==================================================================
 * #93: rpcrt4!NdrpGetProcFormatString DISP_E_BADVARTYPE
 * ================================================================== */
static void test_93_oicf_proc_fmt(void)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "#93 LoadLibrary(rpcrt4)");
    if (!hrpc) return;
    typedef HRESULT (WINAPI *pGC)(void **);
    typedef HRESULT (WINAPI *pRC)(void *);
    typedef HRESULT (WINAPI *pGPF)(void *, ITypeInfo *, FUNCDESC *, USHORT, void *, USHORT *);
    pGC  fGC  = (pGC)(void *)GetProcAddress(hrpc, "NdrpGetTypeGenCookie");
    pRC  fRC  = (pRC)(void *)GetProcAddress(hrpc, "NdrpReleaseTypeGenCookie");
    pGPF fGPF = (pGPF)(void *)GetProcAddress(hrpc, "NdrpGetProcFormatString");
    CHECK(fGC && fRC && fGPF, "#93 rpcrt4 exports");
    if (fGC && fRC && fGPF) {
        void *ck = NULL;
        CHECK(fGC(&ck) == S_OK && ck, "#93 GetTypeGenCookie");
        if (ck) {
            ELEMDESC ps[2]; memset(ps, 0, sizeof ps);
            ps[0].tdesc.vt = VT_I4; ps[0].paramdesc.wParamFlags = PARAMFLAG_FIN;
            ps[1].tdesc.vt = VT_BSTR; ps[1].paramdesc.wParamFlags = PARAMFLAG_FIN;
            FUNCDESC fd; memset(&fd, 0, sizeof fd);
            fd.memid = 1; fd.lprgelemdescParam = ps; fd.cParams = 2;
            fd.elemdescFunc.tdesc.vt = VT_HRESULT;
            BYTE pfmt[160]; USHORT plen = 0;
            HRESULT hr = fGPF(ck, NULL, &fd, 3, pfmt, &plen);
            CHECK(hr == S_OK && plen >= 24, "#93 valid FUNCDESC hr=0x%lx len=%u", (unsigned long)hr, plen);

            /* Invalid parameter VARTYPE 0x7FFF -> DISP_E_BADVARTYPE (0x80020008), plen=0 */
            ps[1].tdesc.vt = 0x7FFFu;
            plen = 99;
            hr = fGPF(ck, NULL, &fd, 3, pfmt, &plen);
            CHECK(hr == DISP_E_BADVARTYPE && plen == 0, "#93 bad param VT hr=0x%lx len=%u", (unsigned long)hr, plen);

            /* Invalid return VARTYPE 0x7FFF -> DISP_E_BADVARTYPE (0x80020008), plen=0 */
            ps[1].tdesc.vt = VT_VARIANT;
            fd.elemdescFunc.tdesc.vt = 0x7FFFu;
            plen = 99;
            hr = fGPF(ck, NULL, &fd, 3, pfmt, &plen);
            CHECK(hr == DISP_E_BADVARTYPE && plen == 0, "#93 bad ret VT hr=0x%lx len=%u", (unsigned long)hr, plen);

            fRC(ck);
        }
    }
    FreeLibrary(hrpc);
}

/* ==================================================================
 * #94: qmgr (BITS) CreateJob(NULL) -> 0x800706F4 & AddFileWithRanges(0, NULL) -> S_OK
 * ================================================================== */
static const GUID kCLSID_BCM = { 0x4991D34B, 0x80A1, 0x4291, { 0x83,0xB6,0x33,0x28,0x36,0x6B,0x90,0x97 } };
static const GUID kIID_IBCM  = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89,0x7C,0xDA,0xA1,0xB7,0x8C,0xEE,0x7C } };
static const GUID kIID_IBCJ3 = { 0x443C8934, 0x90FF, 0x48ED, { 0xBC,0xDE,0x26,0xF5,0xC7,0x45,0x00,0x42 } };

typedef struct { UINT64 InitialOffset; UINT64 Length; } F24_BG_RANGE;
#define VSLOT(o, idx, fn) ((fn)((*(void ***)(o))[(idx)]))

static void test_94_bits_qmgr(const WCHAR *tdir)
{
    void *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_BCM, NULL, CLSCTX_LOCAL_SERVER, &kIID_IBCM, &mgr);
    CHECK(hr == S_OK && mgr, "#94 BITS CoCreateInstance hr=0x%lx", (unsigned long)hr);
    if (!mgr) return;

    GUID jid; void *job = NULL;
    hr = VSLOT(mgr, 3, HRESULT (WINAPI *)(void *, LPCWSTR, DWORD, GUID *, void **))(mgr, NULL, 0, &jid, &job);
    CHECK(hr == (HRESULT)0x800706F4u, "#94 CreateJob(NULL name) -> 0x800706F4 got=0x%08lx", (unsigned long)hr);
    hr = VSLOT(mgr, 3, HRESULT (WINAPI *)(void *, LPCWSTR, DWORD, GUID *, void **))(mgr, L"Bad", 0, NULL, &job);
    CHECK(hr == (HRESULT)0x800706F4u, "#94 CreateJob(NULL jid) -> 0x800706F4 got=0x%08lx", (unsigned long)hr);
    hr = VSLOT(mgr, 3, HRESULT (WINAPI *)(void *, LPCWSTR, DWORD, GUID *, void **))(mgr, L"Bad", 0, &jid, NULL);
    CHECK(hr == (HRESULT)0x800706F4u, "#94 CreateJob(NULL ppJob) -> 0x800706F4 got=0x%08lx", (unsigned long)hr);

    hr = VSLOT(mgr, 3, HRESULT (WINAPI *)(void *, LPCWSTR, DWORD, GUID *, void **))(mgr, L"F24BitsJob", 0, &jid, &job);
    CHECK(hr == S_OK && job, "#94 CreateJob happy hr=0x%lx", (unsigned long)hr);
    if (job) {
        void *job3 = NULL;
        hr = ((IUnknown *)job)->lpVtbl->QueryInterface((IUnknown *)job, &kIID_IBCJ3, &job3);
        CHECK(hr == S_OK && job3, "#94 QI IBackgroundCopyJob3");
        if (job3) {
            WCHAR dst[MAX_PATH];
            _snwprintf(dst, MAX_PATH, L"%ls\\f24_bits.bin", tdir);
            /* Whole-file AddFileWithRanges(0, NULL) succeeds S_OK */
            hr = VSLOT(job3, 44, HRESULT (WINAPI *)(void *, LPCWSTR, LPCWSTR, DWORD, const void *))(
                     job3, L"http://127.0.0.1:9/whole", dst, 0, NULL);
            CHECK(hr == S_OK, "#94 AddFileWithRanges(0, NULL) -> S_OK got=0x%08lx", (unsigned long)hr);
            /* 0 count with non-NULL Ranges -> E_INVALIDARG */
            F24_BG_RANGE r0 = { 0, 16 };
            hr = VSLOT(job3, 44, HRESULT (WINAPI *)(void *, LPCWSTR, LPCWSTR, DWORD, const void *))(
                     job3, L"http://127.0.0.1:9/nonnull", dst, 0, &r0);
            CHECK(hr == E_INVALIDARG, "#94 AddFileWithRanges(0, non-NULL) -> E_INVALIDARG got=0x%08lx", (unsigned long)hr);
            /* Valid range -> S_OK */
            WCHAR dst2[MAX_PATH];
            _snwprintf(dst2, MAX_PATH, L"%ls\\f24_bits2.bin", tdir);
            hr = VSLOT(job3, 44, HRESULT (WINAPI *)(void *, LPCWSTR, LPCWSTR, DWORD, const void *))(
                     job3, L"http://127.0.0.1:9/part", dst2, 1, &r0);
            CHECK(hr == S_OK, "#94 AddFileWithRanges(1, valid) -> S_OK got=0x%08lx", (unsigned long)hr);
            /* EnumFiles (slot 5) confirms both files added */
            void *en = NULL;
            hr = VSLOT(job, 5, HRESULT (WINAPI *)(void *, void **))(job, &en);
            ULONG fcnt = 0;
            if (hr == S_OK && en) {
                VSLOT(en, 7, HRESULT (WINAPI *)(void *, ULONG *))(en, &fcnt);
                ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
            }
            CHECK(fcnt == 2, "#94 EnumFiles count=%lu (want 2)", (unsigned long)fcnt);
            ((IUnknown *)job3)->lpVtbl->Release((IUnknown *)job3);
        }
        CHECK(VSLOT(job, 8, HRESULT (WINAPI *)(void *))(job) == S_OK, "#94 Cancel job");
        ((IUnknown *)job)->lpVtbl->Release((IUnknown *)job);
    }
    ((IUnknown *)mgr)->lpVtbl->Release((IUnknown *)mgr);
}

/* ==================================================================
 * #95a: wsdapi!WSDGenerateFault pContext validation + round-trip
 * ================================================================== */
typedef struct { const WCHAR *Uri; const WCHAR *PreferredPrefix; void *Names; DWORD NamesCount; DWORD Encoding; } F24_WSD_NS;
typedef struct { F24_WSD_NS *Space; const WCHAR *LocalName; } F24_WSD_NAME;
typedef struct { F24_WSD_NAME *Value; void *Subcode; } F24_WSD_FCODE;
typedef struct { F24_WSD_FCODE *Code; void *Reason; const WCHAR *Node; const WCHAR *Role; void *Detail; } F24_WSD_FAULT;

static void test_95a_wsd_fault(void)
{
    HMODULE hw = LoadLibraryA("wsdapi.dll");
    CHECK(hw != NULL, "#95a LoadLibrary(wsdapi)");
    if (!hw) return;
    typedef HRESULT (WINAPI *pCtx)(void **);
    typedef HRESULT (WINAPI *pGen)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, void *, void **);
    typedef HRESULT (WINAPI *pProc)(const void *, void *, void **);
    typedef void    (WINAPI *pFree)(void *);
    pCtx  fCtx  = (pCtx)(void *)GetProcAddress(hw, "WSDXMLCreateContext");
    pGen  fGen  = (pGen)(void *)GetProcAddress(hw, "WSDGenerateFault");
    pProc fProc = (pProc)(void *)GetProcAddress(hw, "WSDProcessFault");
    pFree fFree = (pFree)(void *)GetProcAddress(hw, "WSDFreeLinkedMemory");
    CHECK(fCtx && fGen && fProc && fFree, "#95a wsdapi exports");
    if (fCtx && fGen && fProc && fFree) {
        F24_WSD_FAULT *flt = (F24_WSD_FAULT *)(uintptr_t)1;
        CHECK(fGen(L"Sender", L"BadArg", L"Invalid", L"det", NULL, (void **)&flt) == E_INVALIDARG && flt == NULL,
              "#95a WSDGenerateFault(NULL ctx) -> E_INVALIDARG");
        void *ctx = NULL;
        CHECK(fCtx(&ctx) == S_OK && ctx, "#95a WSDXMLCreateContext");
        if (ctx) {
            CHECK(fGen(L"Sender", L"BadArg", L"Invalid", L"det", ctx, (void **)&flt) == S_OK && flt,
                  "#95a WSDGenerateFault(valid ctx) -> S_OK");
            if (flt) {
                F24_WSD_FAULT *pf = NULL;
                CHECK(fProc(flt, ctx, (void **)&pf) == S_OK && pf && pf->Code && pf->Code->Value &&
                      pf->Code->Value->LocalName && wcscmp(pf->Code->Value->LocalName, L"Sender") == 0,
                      "#95a WSDProcessFault round-trip");
                if (pf) fFree(pf);
                fFree(flt);
            }
            ((IUnknown *)ctx)->lpVtbl->Release((IUnknown *)ctx);
        }
    }
    FreeLibrary(hw);
}

/* ==================================================================
 * #95b: mpr!WNetPropertyDialogW/A -> ERROR_NOT_SUPPORTED (50)
 * ================================================================== */
static void test_95b_mpr_prop_dialog(void)
{
    HMODULE hm = LoadLibraryA("mpr.dll");
    CHECK(hm != NULL, "#95b LoadLibrary(mpr)");
    if (!hm) return;
    typedef DWORD (WINAPI *pDlgW)(HWND, DWORD, DWORD, LPWSTR, DWORD);
    typedef DWORD (WINAPI *pDlgA)(HWND, DWORD, DWORD, LPSTR, DWORD);
    pDlgW fW = (pDlgW)(void *)GetProcAddress(hm, "WNetPropertyDialogW");
    pDlgA fA = (pDlgA)(void *)GetProcAddress(hm, "WNetPropertyDialogA");
    CHECK(fW && fA, "#95b mpr exports");
    if (fW && fA) {
        WCHAR locw[] = L"Q:\\local", uncw[] = L"\\\\srv\\share";
        char  loca[] = "Q:\\local",  unca[] = "\\\\srv\\share";
        SetLastError(0);
        CHECK(fW(NULL, 1, 0, locw, 1) == ERROR_NOT_SUPPORTED && GetLastError() == ERROR_NOT_SUPPORTED, "#95b WNetPropertyDialogW(local)->50");
        CHECK(fW(NULL, 1, 0, uncw, 1) == ERROR_NOT_SUPPORTED, "#95b WNetPropertyDialogW(UNC)->50");
        SetLastError(0);
        CHECK(fA(NULL, 1, 0, loca, 1) == ERROR_NOT_SUPPORTED && GetLastError() == ERROR_NOT_SUPPORTED, "#95b WNetPropertyDialogA(local)->50");
        CHECK(fA(NULL, 1, 0, unca, 1) == ERROR_NOT_SUPPORTED, "#95b WNetPropertyDialogA(UNC)->50");
    }
    FreeLibrary(hm);
}

/* ==================================================================
 * #95c: httpapi HttpWaitForDemandStart + HttpDelegateRequest(Ex)
 * ================================================================== */
typedef struct { uint16_t port; char resp[512]; BOOL ok; } HttpCliArg;
static DWORD WINAPI http_cli_thread(LPVOID p)
{
    HttpCliArg *a = (HttpCliArg *)p;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 1;
    struct sockaddr_in sa; memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = htons(a->port);
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) == 0) {
        char req[128];
        int n = snprintf(req, sizeof req, "GET /f24/ping HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n", (unsigned)a->port);
        send(s, req, n, 0);
        int tot = 0, r;
        while (tot + 1 < (int)sizeof a->resp && (r = recv(s, a->resp + tot, (int)sizeof a->resp - 1 - tot, 0)) > 0) tot += r;
        a->resp[tot] = 0;
        a->ok = (tot > 0);
    }
    closesocket(s);
    return 0;
}

static uint16_t pick_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;
    struct sockaddr_in sa; memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    uint16_t p = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) == 0) {
        int sl = sizeof sa;
        if (getsockname(s, (struct sockaddr *)&sa, &sl) == 0) p = ntohs(sa.sin_port);
    }
    closesocket(s);
    return p;
}

static void test_95c_httpapi_demand_delegate(void)
{
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    HTTPAPI_VERSION ver = HTTPAPI_VERSION_2;
    CHECK(HttpInitialize(ver, HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR, "#95c HttpInitialize");
    HTTP_SERVER_SESSION_ID sid = 0;
    HTTP_URL_GROUP_ID gid1 = 0, gid2 = 0;
    HANDLE q_nc = NULL, q1 = NULL, q2 = NULL;
    CHECK(HttpCreateServerSession(ver, &sid, 0) == NO_ERROR, "#95c Session");
    CHECK(HttpCreateUrlGroup(sid, &gid1, 0) == NO_ERROR && HttpCreateUrlGroup(sid, &gid2, 0) == NO_ERROR, "#95c UrlGroups");
    CHECK(HttpCreateRequestQueue(ver, NULL, NULL, 0, &q_nc) == NO_ERROR && q_nc, "#95c non-ctrl queue");
    CHECK(HttpCreateRequestQueue(ver, NULL, NULL, HTTP_CREATE_REQUEST_QUEUE_FLAG_CONTROLLER, &q1) == NO_ERROR && q1, "#95c ctrl q1");
    CHECK(HttpCreateRequestQueue(ver, NULL, NULL, HTTP_CREATE_REQUEST_QUEUE_FLAG_CONTROLLER, &q2) == NO_ERROR && q2, "#95c ctrl q2");

    /* Non-controller queue -> 1343 (ERROR_INVALID_ID_AUTHORITY) */
    OVERLAPPED ov; memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(HttpWaitForDemandStart(q_nc, &ov) == ERROR_INVALID_ID_AUTHORITY, "#95c DemandStart(non-ctrl) -> 1343");
    CHECK(HttpWaitForDemandStart(q_nc, NULL) == ERROR_INVALID_ID_AUTHORITY, "#95c DemandStart(sync non-ctrl) -> 1343");
    HttpCloseRequestQueue(q_nc);

    HTTP_BINDING_INFO bi1 = { {1}, q1 }, bi2 = { {1}, q2 };
    CHECK(HttpSetUrlGroupProperty(gid1, HttpServerBindingProperty, &bi1, sizeof bi1) == NO_ERROR, "#95c bind gid1->q1");
    CHECK(HttpSetUrlGroupProperty(gid2, HttpServerBindingProperty, &bi2, sizeof bi2) == NO_ERROR, "#95c bind gid2->q2");
    uint16_t port = pick_port();
    WCHAR url[128]; _snwprintf(url, 128, L"http://127.0.0.1:%u/f24/", (unsigned)port);
    CHECK(port && HttpAddUrlToUrlGroup(gid1, url, 0x2401, 0) == NO_ERROR, "#95c AddUrl");

    /* Controller queue DemandStart wakes on request, then HttpDelegateRequest validates gid */
    ResetEvent(ov.hEvent);
    ULONG drc = HttpWaitForDemandStart(q1, &ov);
    CHECK(drc == ERROR_IO_PENDING, "#95c DemandStart(ctrl q1) -> 997 got=%lu", (unsigned long)drc);

    HttpCliArg ca; memset(&ca, 0, sizeof ca); ca.port = port;
    HANDLE cth = CreateThread(NULL, 0, http_cli_thread, &ca, 0, NULL);
    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0, "#95c DemandStart woke");
    CloseHandle(ov.hEvent);

    BYTE rbuf[2048]; memset(rbuf, 0, sizeof rbuf); ULONG rgot = 0;
    ULONG rrc = HttpReceiveHttpRequest(q1, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof rbuf, &rgot, NULL);
    CHECK(rrc == NO_ERROR, "#95c Receive on q1 rc=%lu", (unsigned long)rrc);
    if (rrc == NO_ERROR) {
        HMODULE hh = GetModuleHandleA("httpapi.dll");
        typedef ULONG (WINAPI *pDel)(HANDLE, HANDLE, HTTP_REQUEST_ID, HTTP_URL_GROUP_ID, ULONG);
        typedef ULONG (WINAPI *pDelEx)(HANDLE, HANDLE, HTTP_REQUEST_ID, HTTP_URL_GROUP_ID, ULONG, void *);
        pDel fDel = (pDel)(void *)GetProcAddress(hh, "HttpDelegateRequest");
        pDelEx fDelEx = (pDelEx)(void *)GetProcAddress(hh, "HttpDelegateRequestEx");
        HTTP_REQUEST_ID rid = ((PHTTP_REQUEST)rbuf)->RequestId;
        CHECK(fDel && fDel(q1, q2, rid, 0, 0) == ERROR_INVALID_PARAMETER, "#95c Delegate(gid=0) -> 87");
        CHECK(fDel && fDel(q1, q2, rid, gid1, 0) == ERROR_INVALID_PARAMETER, "#95c Delegate(wrong gid1) -> 87");
        CHECK(fDelEx && fDelEx(q1, q2, rid, 0, 0, NULL) == ERROR_INVALID_PARAMETER, "#95c DelegateEx(gid=0) -> 87");
        CHECK(fDel && fDel(q1, q2, rid, gid2, 0) == NO_ERROR, "#95c Delegate(gid2) -> 0");
        memset(rbuf, 0, sizeof rbuf);
        ULONG r2 = HttpReceiveHttpRequest(q2, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof rbuf, &rgot, NULL);
        CHECK(r2 == NO_ERROR, "#95c Receive delegated on q2 rc=%lu", (unsigned long)r2);
        if (r2 == NO_ERROR) {
            const char *body = "F24_DEL_OK";
            HTTP_DATA_CHUNK dc; memset(&dc, 0, sizeof dc);
            dc.DataChunkType = HttpDataChunkFromMemory;
            dc.FromMemory.pBuffer = (void *)body; dc.FromMemory.BufferLength = (ULONG)strlen(body);
            HTTP_RESPONSE resp; memset(&resp, 0, sizeof resp);
            resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
            resp.EntityChunkCount = 1; resp.pEntityChunks = &dc;
            ULONG sent = 0;
            CHECK(HttpSendHttpResponse(q2, ((PHTTP_REQUEST)rbuf)->RequestId, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL) == NO_ERROR,
                  "#95c SendHttpResponse on q2");
        }
    }
    if (cth) { WaitForSingleObject(cth, 3000); CloseHandle(cth); }
    CHECK(ca.ok && strstr(ca.resp, "F24_DEL_OK") != NULL, "#95c client got F24_DEL_OK: [%s]", ca.resp);

    HttpCloseUrlGroup(gid2);
    HttpCloseUrlGroup(gid1);
    HttpCloseServerSession(sid);
    HttpCloseRequestQueue(q1);
    HttpCloseRequestQueue(q2);
    HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
    WSACleanup();
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    WCHAR tmp[MAX_PATH], tdir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(tdir, MAX_PATH, L"%lsf23f24_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(tdir, NULL);

    test_91_psdispatch_ndr();
    test_92_typelib_errors(tdir);
    test_93_oicf_proc_fmt();
    test_94_bits_qmgr(tdir);
    test_95a_wsd_fault();
    test_95b_mpr_prop_dialog();
    test_95c_httpapi_demand_delegate();

    RemoveDirectoryW(tdir);
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_F23_F24_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_FUZZ_F23_F24_1440 OK (%d checks)\n", g_pass);
    return 0;
}
