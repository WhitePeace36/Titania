/*
 * Phase 8 Pass 1 Suite 4 (p8s4): 3-Stage Win11 26100 vs Titania Differential Fuzzer
 * Newly Implemented COM / OLE / RPC-NDR / TypeLib / PropSys / WinRT / TaskSchd Stubs
 * (30 target src/ files across 3 pools: com_rpc, ole_prop, winrt_ts).
 *
 * Stages:
 *   Stage 1 (--stage 1): seed=0 deterministic parameter & boundary sweeps
 *   Stage 2 (--stage 2): seeds=16, steps=24 stateful multi-step lifecycles
 *   Stage 3 (--stage 3): 3A mutated structured binary blobs + 3B 150ms MT stress (step=9999)
 */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef COBJMACROS
#define COBJMACROS
#endif
#ifndef INITGUID
#define INITGUID
#endif
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#define SF_DEFAULT_SEEDS 16u
#define SF_DEFAULT_STEPS 24u
#define SF_HEAVY_SEEDS   128u

#include "seq_fuzz_common.h"

#include <stddef.h>
#include <wchar.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <oleidl.h>
#include <ocidl.h>
#include <rpc.h>
#include <rpcndr.h>
#include <rpcproxy.h>
#include <shlwapi.h>
#include <urlmon.h>
#include <fusion.h>

/* =========================================================================
 * Portable RPC/COM Exception Capture (extends SF_TRY for RpcRaiseException)
 * ========================================================================= */

static int rpc_exc_catchable(DWORD c)
{
    if (sf_exc_catchable(c)) return 1;
    if (c >= 1700UL && c <= 1999UL) return 1;          /* RPC_S_* / RPC_X_* */
    if (c == ERROR_OUTOFMEMORY || c == ERROR_NOT_ENOUGH_MEMORY || c == ERROR_INVALID_PARAMETER) return 1;
    if (c >= 0x80000000UL && c <= 0x8FFFFFFFUL) return 1; /* All COM/OLE/STG/DISP/RPC/Win32 failure HRESULTs (never 0xC000xxxx crashes) */
    return 0;
}

static void rpc_veh_begin(void) { sf_veh_begin(); }
static void rpc_veh_end(void)   {}

#define RPC_TRY             SF_TRY_FILTER(rpc_exc_catchable)
#define RPC_CATCH(code_var) SF_CATCH(code_var)
#define RPC_TRY_END         SF_TRY_END

/* =========================================================================
 * Common Helpers & Little-Endian Writers
 * ========================================================================= */

#define DEF_GUID(name, l, w1, w2, b1,b2,b3,b4,b5,b6,b7,b8) \
    static const GUID name = { l, w1, w2, { b1,b2,b3,b4,b5,b6,b7,b8 } }

static void wr16_le(BYTE *p, uint16_t v)
{
    p[0] = (BYTE)(v & 0xFFu);
    p[1] = (BYTE)((v >> 8) & 0xFFu);
}

static void wr32_le(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)(v & 0xFFu);
    p[1] = (BYTE)((v >> 8) & 0xFFu);
    p[2] = (BYTE)((v >> 16) & 0xFFu);
    p[3] = (BYTE)((v >> 24) & 0xFFu);
}

static void wr64_le(BYTE *p, uint64_t v)
{
    wr32_le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr32_le(p + 4, (uint32_t)(v >> 32));
}

static uint64_t hash_wstr(const WCHAR *s)
{
    if (!s) return 0ULL;
    return sf_hash_bytes(s, wcslen(s) * sizeof(WCHAR));
}

static int write_bytes_file(const WCHAR *path, const void *buf, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = (len == 0) ? TRUE : (WriteFile(h, buf, len, &wr, NULL) && wr == len);
    CloseHandle(h);
    return ok ? 1 : 0;
}

static const GUID kGUID_NULL = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

static void *WINAPI rpc_heap_alloc(size_t sz) { return HeapAlloc(GetProcessHeap(), 0, sz); }
static void  WINAPI rpc_heap_free(void *p)    { HeapFree(GetProcessHeap(), 0, p); }

/* Minimal IUnknown mock */
typedef struct {
    IUnknown unk;
    LONG refs;
} SimpleUnk;

static HRESULT WINAPI su_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((SimpleUnk *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI su_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((SimpleUnk *)s)->refs); }
static ULONG WINAPI su_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&((SimpleUnk *)s)->refs); }
static IUnknownVtbl g_su_vtbl = { su_qi, su_ar, su_rl };

/* Minimal deterministic CLR PE DLL builder (for Fusion & RoMetaData) */
static DWORD build_clr_dll(BYTE *img, DWORD cap, const char *asm_name, WORD v0, WORD v1, WORD v2, WORD v3)
{
    if (cap < 4096) return 0;
    memset(img, 0, 4096);
    img[0] = 'M'; img[1] = 'Z';
    wr32_le(img + 60, 0x80u);
    BYTE *nt = img + 0x80;
    nt[0] = 'P'; nt[1] = 'E';
    wr16_le(nt + 4, 0x014Cu);
    wr16_le(nt + 6, 1u);
    wr16_le(nt + 20, 0xE0u);
    wr16_le(nt + 22, 0x2102u);
    BYTE *opt = nt + 24;
    wr16_le(opt + 0, 0x010Bu);
    wr32_le(opt + 32, 0x1000u);
    wr32_le(opt + 36, 0x200u);
    wr32_le(opt + 56, 0x4000u);
    wr32_le(opt + 60, 0x200u);
    wr32_le(opt + 92, 16u);
    wr32_le(opt + 96 + 14 * 8, 0x1000u);
    wr32_le(opt + 96 + 14 * 8 + 4, 72u);
    BYTE *sec = opt + 0xE0;
    memcpy(sec, ".text\0\0\0", 8);
    wr32_le(sec + 8, 0xC00u);
    wr32_le(sec + 12, 0x1000u);
    wr32_le(sec + 16, 0xC00u);
    wr32_le(sec + 20, 0x200u);
    BYTE *clr = img + 0x200;
    wr32_le(clr + 0, 72u);
    wr16_le(clr + 4, 2u);
    wr16_le(clr + 6, 5u);
    wr32_le(clr + 8, 0x1050u);
    wr32_le(clr + 12, 0x800u);
    wr32_le(clr + 16, 1u);
    BYTE *md = img + 0x250;
    wr32_le(md + 0, 0x424A5342u); /* BSJB */
    wr16_le(md + 4, 1u); wr16_le(md + 6, 1u);
    const char *cver = "v2.0.50727";
    wr32_le(md + 12, 12u);
    memcpy(md + 16, cver, 10);
    wr16_le(md + 16 + 12 + 2, 3u);
    BYTE *sh = md + 16 + 12 + 4;
    wr32_le(sh + 0, 0x100u); wr32_le(sh + 4, 0x200u); memcpy(sh + 8, "#~", 3); sh += 12;
    wr32_le(sh + 0, 0x300u); wr32_le(sh + 4, 0x200u); memcpy(sh + 8, "#Strings", 9); sh += 20;
    wr32_le(sh + 0, 0x500u); wr32_le(sh + 4, 0x100u); memcpy(sh + 8, "#Blob", 6);
    BYTE *strs = md + 0x300;
    size_t nlen = strlen(asm_name);
    if (nlen > 60) nlen = 60;
    memcpy(strs + 1, asm_name, nlen);
    strs[1 + nlen] = 0;
    BYTE *blob = md + 0x500;
    blob[1] = 16;
    for (int i = 0; i < 16; i++) blob[2 + i] = (BYTE)(i + 1);
    BYTE *tbl = md + 0x100;
    tbl[4] = 2;
    uint64_t mask = (1ULL << 0x20);
    wr64_le(tbl + 8, mask);
    wr32_le(tbl + 24, 1u);
    BYTE *p = tbl + 28;
    wr32_le(p + 0, 0x8004u);
    wr16_le(p + 4, v0); wr16_le(p + 6, v1); wr16_le(p + 8, v2); wr16_le(p + 10, v3);
    wr16_le(p + 16, 1u);
    wr16_le(p + 18, 1u);
    return 4096u;
}

/* =========================================================================
 * POOL 1: com_rpc
 * Covers: rpcproxy, rpcrt4_ext, oleaut32_typelib, oleaut32_ext, usrmarshal,
 *         com_runtime, combase_ext, combase_internal_ext, comsvcs,
 *         p3_com_sat, atl
 * ========================================================================= */

DEF_GUID(kIID_ITestOicf,         0x1440A001, 0x1234, 0x5678, 0xAA,0xBB,0xCC,0xDD,0x11,0x22,0x33,0x44);
DEF_GUID(kIID_IPSFactoryBuf,     0xD5F569D0, 0x593B, 0x101A, 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A);
DEF_GUID(kIID_IRpcChanBuf,       0xD5F56B60, 0x593B, 0x101A, 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A);
DEF_GUID(kCLSID_PSDispatch,      0x00020420, 0x0000, 0x0000, 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
DEF_GUID(kCLSID_PSOAInterface,   0x00020424, 0x0000, 0x0000, 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
DEF_GUID(kRecGuid,               0x77112233, 0x4455, 0x6677, 0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0x01);
DEF_GUID(kRawRecGuid,            0x77112233, 0x4455, 0x6677, 0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0x02);
DEF_GUID(kGuidLibCust,           0x11111440, 0x0001, 0x0001, 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08);
DEF_GUID(kGuidTypeCust,          0x22221440, 0x0001, 0x0001, 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08);
DEF_GUID(kGuidFuncCust,          0x33331440, 0x0001, 0x0001, 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08);
DEF_GUID(kCLSID_CorMDDisp,       0xE5CB7A31, 0x7512, 0x11D2, 0x89,0xCE,0x00,0x80,0xC7,0x92,0xE5,0xD8);
DEF_GUID(kIID_IMDDispEx,         0x31BCFCE2, 0xDAFB, 0x11D2, 0x9F,0x81,0x00,0xC0,0x4F,0x79,0xA0,0xA3);
DEF_GUID(kIID_IMDTables,         0xD8F579AB, 0x402D, 0x4B8E, 0x82,0xD9,0x5D,0x63,0xB1,0x06,0x5C,0x68);
DEF_GUID(kIID_IMDAsmImport,      0xEE62470B, 0xE94B, 0x424E, 0x9B,0x7C,0x2F,0x00,0xC9,0x24,0x9F,0x93);
DEF_GUID(kCLSID_CServiceConfig,  0xECABB0C8, 0x7F19, 0x11D2, 0x97,0x8E,0x00,0x00,0xF8,0x75,0x7E,0x2A);
DEF_GUID(kIID_ISvcTxConfig,      0x59F4C2A3, 0xD3D7, 0x4A31, 0xB6,0xE4,0x6A,0xB3,0x17,0x7C,0x50,0xB9);

/* --- In-proc IRpcChannelBuffer for /Oicf & PSOAInterface/PSDispatch --- */
typedef struct { const IRpcChannelBufferVtbl *lpVtbl; LONG refs; IRpcStubBuffer *stub; } P8MemChan;
static HRESULT WINAPI p8mc_qi(IRpcChannelBuffer *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IRpcChanBuf)) {
        InterlockedIncrement(&((P8MemChan *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8mc_ar(IRpcChannelBuffer *s) { return (ULONG)InterlockedIncrement(&((P8MemChan *)s)->refs); }
static ULONG WINAPI p8mc_rl(IRpcChannelBuffer *s) { return (ULONG)InterlockedDecrement(&((P8MemChan *)s)->refs); }
static HRESULT WINAPI p8mc_getbuf(IRpcChannelBuffer *s, RPCOLEMESSAGE *m, REFIID r)
{
    (void)s; (void)r;
    m->Buffer = CoTaskMemAlloc(m->cbBuffer ? m->cbBuffer : 8);
    return m->Buffer ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI p8mc_sendrecv(IRpcChannelBuffer *s, RPCOLEMESSAGE *m, ULONG *st)
{
    P8MemChan *c = (P8MemChan *)s;
    void *req = m->Buffer;
    HRESULT hr = IRpcStubBuffer_Invoke(c->stub, m, s);
    if (m->Buffer != req) CoTaskMemFree(req);
    if (st) *st = (ULONG)hr;
    return hr;
}
static HRESULT WINAPI p8mc_freebuf(IRpcChannelBuffer *s, RPCOLEMESSAGE *m)
{
    (void)s;
    if (m->Buffer) { CoTaskMemFree(m->Buffer); m->Buffer = NULL; }
    return S_OK;
}
static HRESULT WINAPI p8mc_getdest(IRpcChannelBuffer *s, DWORD *ctx, void **pv)
{
    (void)s; if (ctx) *ctx = MSHCTX_INPROC; if (pv) *pv = NULL; return S_OK;
}
static HRESULT WINAPI p8mc_isconn(IRpcChannelBuffer *s) { (void)s; return S_OK; }
static const IRpcChannelBufferVtbl g_p8mc_vtbl = {
    p8mc_qi, p8mc_ar, p8mc_rl, p8mc_getbuf, p8mc_sendrecv, p8mc_freebuf, p8mc_getdest, p8mc_isconn
};

/* --- /Oicf TableVersion=1 test interface --- */
typedef struct P8TestOicf P8TestOicf;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(P8TestOicf *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8TestOicf *);
    ULONG   (WINAPI *Release)(P8TestOicf *);
    HRESULT (WINAPI *Add)(P8TestOicf *, LONG a, LONG b, LONG *out);
} P8TestOicfVtbl;
struct P8TestOicf { const P8TestOicfVtbl *lpVtbl; LONG refs; };

static HRESULT WINAPI p8to_qi(P8TestOicf *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ITestOicf)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8to_ar(P8TestOicf *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI p8to_rl(P8TestOicf *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI p8to_add(P8TestOicf *s, LONG a, LONG b, LONG *out)
{
    (void)s; if (!out) return E_POINTER; *out = (LONG)((uint32_t)a + (uint32_t)b); return S_OK;
}
static const P8TestOicfVtbl g_p8to_vtbl = { p8to_qi, p8to_ar, p8to_rl, p8to_add };

#ifdef _WIN64
#define P8_OICF_STACK 40, 0
#define P8_OICF_OFF1   8, 0
#define P8_OICF_OFF2  16, 0
#define P8_OICF_OFF3  24, 0
#define P8_OICF_OFFR  32, 0
#else
#define P8_OICF_STACK 20, 0
#define P8_OICF_OFF1   4, 0
#define P8_OICF_OFF2   8, 0
#define P8_OICF_OFF3  12, 0
#define P8_OICF_OFFR  16, 0
#endif

static const BYTE g_p8_oicf_proc[] = {
    0x33, 0x6C,
    0x00, 0x00, 0x00, 0x00,
    0x03, 0x00,
    P8_OICF_STACK,
    0x08, 0x00,
    0x08, 0x00,
    0x04,
    0x04,
    0x48, 0x00, P8_OICF_OFF1, 0x08, 0x00,
    0x48, 0x00, P8_OICF_OFF2, 0x08, 0x00,
    0x50, 0x01, P8_OICF_OFF3, 0x08, 0x00,
    0x70, 0x00, P8_OICF_OFFR, 0x08, 0x00,
};
static const BYTE g_p8_oicf_types[] = { 0x00, 0x00 };
static const unsigned short g_p8_oicf_offs[4] = { 0, 0, 0, 0 };

typedef struct { const GUID *piid; void *methods[4]; } P8ProxyVtblV1;
typedef struct { const GUID *piid; const void *pServerInfo; ULONG DispatchTableCount; const void *pDispatchTable; } P8StubHdr;
typedef struct { P8StubHdr header; void *Vtbl[10]; } P8StubVtbl;
typedef struct {
    void *const *pProxyVtblList;
    P8StubVtbl *const *pStubVtblList;
    const char *const *pNamesArray;
    const GUID **pDelegatedIIDs;
    void *pIIDLookupRtn;
    USHORT TableSize, TableVersion;
    const GUID **pAsyncIIDLookup;
    LONG_PTR f2, f3, f4;
} P8ProxyFileInfo;
typedef struct { const void *lpVtbl; LONG RefCount; const P8ProxyFileInfo **pProxyFileList; LONG Filler1; } P8CStdPSF;

static P8CStdPSF g_p8_oicf_fac;
static ULONG WINAPI p8_oicf_stub_rel(IRpcStubBuffer *s)
{
    typedef ULONG (WINAPI *rel_t)(IRpcStubBuffer *, IPSFactoryBuffer *);
    HMODULE h = GetModuleHandleA("rpcrt4.dll");
    rel_t fn = h ? (rel_t)(void *)GetProcAddress(h, "NdrCStdStubBuffer_Release") : NULL;
    return fn ? fn(s, (IPSFactoryBuffer *)&g_p8_oicf_fac) : 0;
}

/* --- Mock IDispatch for PSOAInterface / PSDispatch & Cross-Apt --- */
typedef struct { const IDispatchVtbl *lpVtbl; LONG refs; } P8MockDisp;
static HRESULT WINAPI p8md_qi(IDispatch *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) {
        InterlockedIncrement(&((P8MockDisp *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8md_ar(IDispatch *s) { return (ULONG)InterlockedIncrement(&((P8MockDisp *)s)->refs); }
static ULONG WINAPI p8md_rl(IDispatch *s) { return (ULONG)InterlockedDecrement(&((P8MockDisp *)s)->refs); }
static HRESULT WINAPI p8md_gtic(IDispatch *s, UINT *pct) { (void)s; if (!pct) return E_POINTER; *pct = 3; return S_OK; }
static HRESULT WINAPI p8md_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **pp) { (void)s; (void)i; (void)l; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8md_gids(IDispatch *s, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)s; (void)r; (void)l;
    for (UINT i = 0; i < c; i++)
        ids[i] = (names[i] && wcscmp(names[i], L"Echo") == 0) ? 42 : DISPID_UNKNOWN;
    return (c && ids[0] == 42) ? S_OK : DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI p8md_inv(IDispatch *s, DISPID id, REFIID r, LCID l, WORD fl, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)s; (void)r; (void)l; (void)fl; (void)ei; (void)ae;
    if (id != 42 || !dp || dp->cArgs != 2) return DISP_E_MEMBERNOTFOUND;
    LONG n = (V_VT(&dp->rgvarg[0]) == VT_I4) ? V_I4(&dp->rgvarg[0]) : -1;
    const WCHAR *str = (V_VT(&dp->rgvarg[1]) == VT_BSTR && V_BSTR(&dp->rgvarg[1])) ? V_BSTR(&dp->rgvarg[1]) : L"?";
    if (res) {
        WCHAR buf[64];
        _snwprintf(buf, 64, L"%ls:%ld", str, (long)n);
        buf[63] = 0;
        V_VT(res) = VT_BSTR;
        V_BSTR(res) = SysAllocString(buf);
    }
    return S_OK;
}
static const IDispatchVtbl g_p8md_vtbl = { p8md_qi, p8md_ar, p8md_rl, p8md_gtic, p8md_gti, p8md_gids, p8md_inv };

/* --- IRecordInfo mock for VT_RECORD / SF_RECORD user marshaling --- */
typedef struct { LONG id; BSTR tag; } P8Rec;
typedef struct { IRecordInfo iface; LONG refs; int raw_mode; } P8RecInfo;

static HRESULT WINAPI p8ri_qi(IRecordInfo *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRecordInfo)) {
        InterlockedIncrement(&((P8RecInfo *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8ri_ar(IRecordInfo *s) { return (ULONG)InterlockedIncrement(&((P8RecInfo *)s)->refs); }
static ULONG WINAPI p8ri_rl(IRecordInfo *s) { return (ULONG)InterlockedDecrement(&((P8RecInfo *)s)->refs); }
static HRESULT WINAPI p8ri_init(IRecordInfo *s, PVOID p)
{
    if (!p) return E_INVALIDARG;
    memset(p, 0, ((P8RecInfo *)s)->raw_mode ? 16 : sizeof(P8Rec));
    return S_OK;
}
static HRESULT WINAPI p8ri_clear(IRecordInfo *s, PVOID p)
{
    if (!p) return E_INVALIDARG;
    if (!((P8RecInfo *)s)->raw_mode) {
        P8Rec *r = (P8Rec *)p;
        if (r->tag) { SysFreeString(r->tag); r->tag = NULL; }
        r->id = 0;
    } else {
        memset(p, 0, 16);
    }
    return S_OK;
}
static HRESULT WINAPI p8ri_copy(IRecordInfo *s, PVOID src, PVOID dst)
{
    if (!src || !dst) return E_INVALIDARG;
    if (!((P8RecInfo *)s)->raw_mode) {
        P8Rec *a = (P8Rec *)src, *b = (P8Rec *)dst;
        b->id = a->id;
        b->tag = a->tag ? SysAllocString(a->tag) : NULL;
    } else {
        memcpy(dst, src, 16);
    }
    return S_OK;
}
static HRESULT WINAPI p8ri_guid(IRecordInfo *s, GUID *g)
{
    if (!g) return E_INVALIDARG;
    *g = ((P8RecInfo *)s)->raw_mode ? kRawRecGuid : kRecGuid;
    return S_OK;
}
static HRESULT WINAPI p8ri_name(IRecordInfo *s, BSTR *n) { (void)s; if (!n) return E_INVALIDARG; *n = SysAllocString(L"P8Rec"); return S_OK; }
static HRESULT WINAPI p8ri_size(IRecordInfo *s, ULONG *sz) { if (!sz) return E_INVALIDARG; *sz = ((P8RecInfo *)s)->raw_mode ? 16u : (ULONG)sizeof(P8Rec); return S_OK; }
static HRESULT WINAPI p8ri_ti(IRecordInfo *s, ITypeInfo **t) { (void)s; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8ri_gf(IRecordInfo *s, PVOID p, LPCOLESTR nm, VARIANT *v)
{
    if (((P8RecInfo *)s)->raw_mode) return E_NOTIMPL;
    if (!p || !nm || !v) return E_INVALIDARG;
    P8Rec *r = (P8Rec *)p;
    VariantInit(v);
    if (wcscmp(nm, L"id") == 0) { V_VT(v) = VT_I4; V_I4(v) = r->id; return S_OK; }
    if (wcscmp(nm, L"tag") == 0) { V_VT(v) = VT_BSTR; V_BSTR(v) = r->tag ? SysAllocString(r->tag) : SysAllocString(L""); return S_OK; }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI p8ri_gfnc(IRecordInfo *s, PVOID p, LPCOLESTR nm, VARIANT *v, PVOID *ca) { (void)s;(void)p;(void)nm;(void)v;(void)ca; return E_NOTIMPL; }
static HRESULT WINAPI p8ri_pf(IRecordInfo *s, ULONG fl, PVOID p, LPCOLESTR nm, VARIANT *v)
{
    (void)fl;
    if (((P8RecInfo *)s)->raw_mode) return E_NOTIMPL;
    if (!p || !nm || !v) return E_INVALIDARG;
    P8Rec *r = (P8Rec *)p;
    if (wcscmp(nm, L"id") == 0 && V_VT(v) == VT_I4) { r->id = V_I4(v); return S_OK; }
    if (wcscmp(nm, L"tag") == 0 && V_VT(v) == VT_BSTR) {
        if (r->tag) SysFreeString(r->tag);
        r->tag = V_BSTR(v) ? SysAllocString(V_BSTR(v)) : NULL;
        return S_OK;
    }
    return E_INVALIDARG;
}
static HRESULT WINAPI p8ri_pfnc(IRecordInfo *s, ULONG fl, PVOID p, LPCOLESTR nm, VARIANT *v) { (void)s;(void)fl;(void)p;(void)nm;(void)v; return E_NOTIMPL; }
static HRESULT WINAPI p8ri_gfn(IRecordInfo *s, ULONG *cn, BSTR *arr)
{
    if (((P8RecInfo *)s)->raw_mode) return E_NOTIMPL;
    if (!cn) return E_INVALIDARG;
    if (!arr) { *cn = 2; return S_OK; }
    if (*cn > 0) arr[0] = SysAllocString(L"id");
    if (*cn > 1) arr[1] = SysAllocString(L"tag");
    *cn = (*cn >= 2) ? 2 : *cn;
    return S_OK;
}
static BOOL WINAPI p8ri_match(IRecordInfo *s, IRecordInfo *o) { return s == o; }
static PVOID WINAPI p8ri_create(IRecordInfo *s) { return calloc(1, ((P8RecInfo *)s)->raw_mode ? 16 : sizeof(P8Rec)); }
static HRESULT WINAPI p8ri_ccopy(IRecordInfo *s, PVOID src, PVOID *dst)
{
    if (!dst) return E_INVALIDARG;
    void *p = p8ri_create(s);
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p8ri_copy(s, src, p);
    if (FAILED(hr)) { free(p); return hr; }
    *dst = p;
    return S_OK;
}
static HRESULT WINAPI p8ri_destroy(IRecordInfo *s, PVOID p) { if (!p) return S_OK; p8ri_clear(s, p); free(p); return S_OK; }
static IRecordInfoVtbl g_p8ri_vtbl = {
    p8ri_qi, p8ri_ar, p8ri_rl, p8ri_init, p8ri_clear, p8ri_copy, p8ri_guid, p8ri_name, p8ri_size,
    p8ri_ti, p8ri_gf, p8ri_gfnc, p8ri_pf, p8ri_pfnc, p8ri_gfn, p8ri_match, p8ri_create, p8ri_ccopy, p8ri_destroy
};

/* --- Mock Calc for CreateTypeInfoView::Invoke --- */
typedef struct P8Calc P8Calc;
typedef struct {
    HRESULT (WINAPI *QI)(P8Calc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8Calc *);
    ULONG   (WINAPI *Release)(P8Calc *);
    HRESULT (WINAPI *Add)(P8Calc *, LONG a, LONG b, LONG *out);
} P8CalcVtbl;
struct P8Calc { const P8CalcVtbl *lpVtbl; };
static HRESULT WINAPI p8c_qi(P8Calc *s, REFIID r, void **o) { (void)s;(void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI p8c_ar(P8Calc *s) { (void)s; return 1; }
static ULONG WINAPI p8c_rl(P8Calc *s) { (void)s; return 1; }
static HRESULT WINAPI p8c_add(P8Calc *s, LONG a, LONG b, LONG *out) { (void)s; if (!out) return E_POINTER; *out = a + b; return S_OK; }
static const P8CalcVtbl g_p8c_vtbl = { p8c_qi, p8c_ar, p8c_rl, p8c_add };

/* --- RoMetaData minimal C vtables --- */
typedef struct P8MDDisp P8MDDisp;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8MDDisp *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8MDDisp *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8MDDisp *);
    HRESULT (STDMETHODCALLTYPE *DefineScope)(P8MDDisp *, REFIID, DWORD, REFIID, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *OpenScope)(P8MDDisp *, LPCWSTR, DWORD, REFIID, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *OpenScopeOnMemory)(P8MDDisp *, const void *, ULONG, DWORD, REFIID, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *SetOption)(P8MDDisp *, REFIID, const VARIANT *);
    HRESULT (STDMETHODCALLTYPE *GetOption)(P8MDDisp *, REFIID, VARIANT *);
    HRESULT (STDMETHODCALLTYPE *OpenScopeOnITypeInfo)(P8MDDisp *, ITypeInfo *, DWORD, REFIID, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetCORSystemDirectory)(P8MDDisp *, LPWSTR, DWORD, DWORD *);
    HRESULT (STDMETHODCALLTYPE *FindAssembly)(P8MDDisp *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, ULONG, ULONG *);
    HRESULT (STDMETHODCALLTYPE *FindAssemblyModule)(P8MDDisp *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, ULONG, ULONG *);
} P8MDDispVtbl;
struct P8MDDisp { const P8MDDispVtbl *lpVtbl; };

typedef struct P8MDTbl P8MDTbl;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8MDTbl *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8MDTbl *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8MDTbl *);
    HRESULT (STDMETHODCALLTYPE *GetStringHeapSize)(P8MDTbl *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *GetBlobHeapSize)(P8MDTbl *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *GetGuidHeapSize)(P8MDTbl *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *GetUserStringHeapSize)(P8MDTbl *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *GetNumTables)(P8MDTbl *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *GetTableIndex)(P8MDTbl *, ULONG, ULONG *);
    HRESULT (STDMETHODCALLTYPE *GetTableInfo)(P8MDTbl *, ULONG, ULONG *, ULONG *, ULONG *, ULONG *, const char **);
    HRESULT (STDMETHODCALLTYPE *GetColumnInfo)(P8MDTbl *, ULONG, ULONG, ULONG *, ULONG *, ULONG *, const char **);
    HRESULT (STDMETHODCALLTYPE *GetCodedTokenInfo)(P8MDTbl *, ULONG, ULONG *, const ULONG **, const char **);
} P8MDTblVtbl;
struct P8MDTbl { const P8MDTblVtbl *lpVtbl; };

typedef struct P8MDAsm P8MDAsm;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8MDAsm *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8MDAsm *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8MDAsm *);
    void *pad[9];
    HRESULT (STDMETHODCALLTYPE *GetAssemblyFromScope)(P8MDAsm *, uint32_t *);
    void *pad2[3];
    HRESULT (STDMETHODCALLTYPE *FindAssembliesByName)(P8MDAsm *, LPCWSTR, LPCWSTR, LPCWSTR, IUnknown **, ULONG, ULONG *);
} P8MDAsmVtbl;
struct P8MDAsm { const P8MDAsmVtbl *lpVtbl; };

/* --- comsvcs C vtables --- */
typedef struct P8ObjCtx P8ObjCtx;
typedef struct {
    HRESULT (WINAPI *QI)(P8ObjCtx *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8ObjCtx *);
    ULONG   (WINAPI *Release)(P8ObjCtx *);
    HRESULT (WINAPI *CreateInstance)(P8ObjCtx *, REFCLSID, REFIID, void **);
    HRESULT (WINAPI *SetComplete)(P8ObjCtx *);
    HRESULT (WINAPI *SetAbort)(P8ObjCtx *);
    HRESULT (WINAPI *EnableCommit)(P8ObjCtx *);
    HRESULT (WINAPI *DisableCommit)(P8ObjCtx *);
    BOOL    (WINAPI *IsInTransaction)(P8ObjCtx *);
    BOOL    (WINAPI *IsSecurityEnabled)(P8ObjCtx *);
    HRESULT (WINAPI *IsCallerInRole)(P8ObjCtx *, BSTR, BOOL *);
} P8ObjCtxVtbl;
struct P8ObjCtx { const P8ObjCtxVtbl *lpVtbl; };

typedef struct P8SvcTxCfg P8SvcTxCfg;
typedef struct {
    HRESULT (WINAPI *QI)(P8SvcTxCfg *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8SvcTxCfg *);
    ULONG   (WINAPI *Release)(P8SvcTxCfg *);
    HRESULT (WINAPI *ConfigureTransaction)(P8SvcTxCfg *, int);
    HRESULT (WINAPI *IsolationLevel)(P8SvcTxCfg *, int);
    HRESULT (WINAPI *TransactionTimeout)(P8SvcTxCfg *, ULONG);
    HRESULT (WINAPI *BringYourOwnTransaction)(P8SvcTxCfg *, const WCHAR *);
    HRESULT (WINAPI *NewTransactionDescription)(P8SvcTxCfg *, const WCHAR *);
    HRESULT (WINAPI *ConfigureBYOT)(P8SvcTxCfg *, IUnknown *);
} P8SvcTxCfgVtbl;
struct P8SvcTxCfg { const P8SvcTxCfgVtbl *lpVtbl; };

/* --- ATL mock ActiveX control --- */
typedef struct P8AxCtrl {
    const IOleObjectVtbl *ole_vtbl;
    const IOleInPlaceObjectVtbl *ipo_vtbl;
    LONG refs;
    IOleClientSite *site;
    int ext_calls;
    int rect_calls;
    RECT last_pos;
} P8AxCtrl;

static P8AxCtrl *p8ax_from_ipo(IOleInPlaceObject *p)
{
    return (P8AxCtrl *)((char *)p - offsetof(P8AxCtrl, ipo_vtbl));
}
static HRESULT WINAPI p8ax_qi_impl(P8AxCtrl *c, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IOleObject)) {
        InterlockedIncrement(&c->refs); *o = &c->ole_vtbl; return S_OK;
    }
    if (IsEqualIID(r, &IID_IOleInPlaceObject)) {
        InterlockedIncrement(&c->refs); *o = &c->ipo_vtbl; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI p8ax_ole_qi(IOleObject *s, REFIID r, void **o) { return p8ax_qi_impl((P8AxCtrl *)s, r, o); }
static ULONG   WINAPI p8ax_ole_ar(IOleObject *s) { return (ULONG)InterlockedIncrement(&((P8AxCtrl *)s)->refs); }
static ULONG   WINAPI p8ax_ole_rl(IOleObject *s) { return (ULONG)InterlockedDecrement(&((P8AxCtrl *)s)->refs); }
static HRESULT WINAPI p8ax_set_site(IOleObject *s, IOleClientSite *cs)
{
    P8AxCtrl *c = (P8AxCtrl *)s;
    if (c->site) IOleClientSite_Release(c->site);
    c->site = cs;
    if (cs) IOleClientSite_AddRef(cs);
    return S_OK;
}
static HRESULT WINAPI p8ax_get_ext(IOleObject *s, DWORD aspect, SIZEL *sz)
{
    (void)aspect;
    P8AxCtrl *c = (P8AxCtrl *)s;
    c->ext_calls++;
    if (!sz) return E_POINTER;
    sz->cx = 2540; sz->cy = 5080;
    return S_OK;
}
static HRESULT WINAPI p8ax_ole_get_site(IOleObject *s, IOleClientSite **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ole_host_names(IOleObject *s, LPCOLESTR a, LPCOLESTR b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ole_close(IOleObject *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI p8ax_ole_set_mk(IOleObject *s, DWORD w, IMoniker *m) { (void)s;(void)w;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ole_get_mk(IOleObject *s, DWORD a, DWORD w, IMoniker **o) { (void)s;(void)a;(void)w; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ole_init_data(IOleObject *s, IDataObject *d, BOOL c, DWORD r) { (void)s;(void)d;(void)c;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ole_clip_data(IOleObject *s, DWORD r, IDataObject **o) { (void)s;(void)r; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ole_do_verb(IOleObject *s, LONG v, LPMSG m, IOleClientSite *cs, LONG li, HWND hw, LPCRECT rc) { (void)s;(void)v;(void)m;(void)cs;(void)li;(void)hw;(void)rc; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ole_enum_verbs(IOleObject *s, IEnumOLEVERB **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ole_update(IOleObject *s) { (void)s; return S_OK; }
static HRESULT WINAPI p8ax_ole_uptodate(IOleObject *s) { (void)s; return S_OK; }
static HRESULT WINAPI p8ax_ole_user_clsid(IOleObject *s, CLSID *c) { (void)s; if (c) memset(c, 0, sizeof *c); return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ole_user_type(IOleObject *s, DWORD f, LPOLESTR *o) { (void)s;(void)f; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ole_set_ext(IOleObject *s, DWORD a, SIZEL *sz) { (void)s;(void)a;(void)sz; return S_OK; }
static HRESULT WINAPI p8ax_ole_advise(IOleObject *s, IAdviseSink *k, DWORD *c) { (void)s;(void)k; if (c) *c = 0; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ole_unadvise(IOleObject *s, DWORD c) { (void)s;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ole_enum_adv(IOleObject *s, IEnumSTATDATA **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ole_misc(IOleObject *s, DWORD a, DWORD *st) { (void)s;(void)a; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI p8ax_ole_color(IOleObject *s, LOGPALETTE *p) { (void)s;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ipo_qi(IOleInPlaceObject *s, REFIID r, void **o) { return p8ax_qi_impl(p8ax_from_ipo(s), r, o); }
static ULONG   WINAPI p8ax_ipo_ar(IOleInPlaceObject *s) { return (ULONG)InterlockedIncrement(&p8ax_from_ipo(s)->refs); }
static ULONG   WINAPI p8ax_ipo_rl(IOleInPlaceObject *s) { return (ULONG)InterlockedDecrement(&p8ax_from_ipo(s)->refs); }
static HRESULT WINAPI p8ax_ipo_get_win(IOleInPlaceObject *s, HWND *h) { (void)s; if (h) *h = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ipo_ctx_help(IOleInPlaceObject *s, BOOL f) { (void)s;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI p8ax_ipo_deact(IOleInPlaceObject *s) { (void)s; return S_OK; }
static HRESULT WINAPI p8ax_ipo_uideact(IOleInPlaceObject *s) { (void)s; return S_OK; }
static HRESULT WINAPI p8ax_set_rects(IOleInPlaceObject *s, LPCRECT pos, LPCRECT clip)
{
    (void)clip;
    P8AxCtrl *c = p8ax_from_ipo(s);
    c->rect_calls++;
    if (pos) c->last_pos = *pos;
    return S_OK;
}
static HRESULT WINAPI p8ax_ipo_react(IOleInPlaceObject *s) { (void)s; return E_NOTIMPL; }

static const IOleObjectVtbl g_p8ax_ole_vtbl = {
    p8ax_ole_qi, p8ax_ole_ar, p8ax_ole_rl, p8ax_set_site,
    p8ax_ole_get_site, p8ax_ole_host_names, p8ax_ole_close,
    p8ax_ole_set_mk, p8ax_ole_get_mk, p8ax_ole_init_data,
    p8ax_ole_clip_data, p8ax_ole_do_verb, p8ax_ole_enum_verbs,
    p8ax_ole_update, p8ax_ole_uptodate, p8ax_ole_user_clsid,
    p8ax_ole_user_type, p8ax_ole_set_ext, p8ax_get_ext,
    p8ax_ole_advise, p8ax_ole_unadvise, p8ax_ole_enum_adv,
    p8ax_ole_misc, p8ax_ole_color
};
static const IOleInPlaceObjectVtbl g_p8ax_ipo_vtbl = {
    p8ax_ipo_qi, p8ax_ipo_ar, p8ax_ipo_rl,
    p8ax_ipo_get_win, p8ax_ipo_ctx_help,
    p8ax_ipo_deact, p8ax_ipo_uideact,
    p8ax_set_rects, p8ax_ipo_react
};

/* --- CleanROT worker thread helper --- */
typedef struct {
    HANDLE ready_ev;
    HANDLE done_ev;
    DWORD  tid;
    IMoniker *mk;
    HRESULT hr;
} P8RotWorkerCtx;

static DWORD WINAPI p8_rot_worker(LPVOID arg)
{
    P8RotWorkerCtx *c = (P8RotWorkerCtx *)arg;
    c->tid = GetCurrentThreadId();
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (SUCCEEDED(hr)) {
        IRunningObjectTable *rot = NULL;
        c->hr = GetRunningObjectTable(0, &rot);
        if (SUCCEEDED(c->hr) && rot) {
            SimpleUnk obj = { { &g_su_vtbl }, 1 };
            DWORD ck = 0;
            c->hr = IRunningObjectTable_Register(rot, 0, &obj.unk, c->mk, &ck);
            SetEvent(c->ready_ev);
            WaitForSingleObject(c->done_ev, 5000);
            if (SUCCEEDED(c->hr) && ck) IRunningObjectTable_Revoke(rot, ck);
            IRunningObjectTable_Release(rot);
        } else {
            SetEvent(c->ready_ev);
        }
        CoUninitialize();
    } else {
        c->hr = hr;
        SetEvent(c->ready_ev);
    }
    return 0;
}

/* --- Cross-apartment worker thread for Stage 2 --- */
typedef struct {
    HANDLE go_ev;
    HANDLE done_ev;
    IStream *marshal_stm;
    LONG arg_a;
    LONG arg_b;
    HRESULT call_hr;
    uint64_t out_hash;
    int quit;
} P8XaptCtx;

static DWORD WINAPI p8_xapt_worker(LPVOID arg)
{
    P8XaptCtx *c = (P8XaptCtx *)arg;
    HRESULT ihr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (;;) {
        WaitForSingleObject(c->go_ev, INFINITE);
        if (c->quit) { SetEvent(c->done_ev); break; }
        c->call_hr = E_FAIL;
        c->out_hash = 0;
        if (c->marshal_stm) {
            IDispatch *d = NULL;
            HRESULT hr = CoGetInterfaceAndReleaseStream(c->marshal_stm, &IID_IDispatch, (void **)&d);
            c->marshal_stm = NULL;
            if (SUCCEEDED(hr) && d) {
                VARIANT av[2], rv;
                VariantInit(&av[0]); VariantInit(&av[1]); VariantInit(&rv);
                V_VT(&av[0]) = VT_I4; V_I4(&av[0]) = c->arg_a;
                V_VT(&av[1]) = VT_BSTR; V_BSTR(&av[1]) = SysAllocString(L"xapt");
                DISPPARAMS dp = { av, NULL, 2, 0 };
                hr = IDispatch_Invoke(d, 42, &kGUID_NULL, 0, DISPATCH_METHOD, &dp, &rv, NULL, NULL);
                c->call_hr = hr;
                if (SUCCEEDED(hr) && V_VT(&rv) == VT_BSTR && V_BSTR(&rv))
                    c->out_hash = hash_wstr(V_BSTR(&rv));
                VariantClear(&av[1]);
                VariantClear(&rv);
                IDispatch_Release(d);
            } else {
                c->call_hr = hr;
            }
        }
        SetEvent(c->done_ev);
    }
    if (SUCCEEDED(ihr)) CoUninitialize();
    return 0;
}

typedef struct { ULONG ulCntData; BYTE abData[32]; } P8IrotBuf;
typedef struct { ULONG size; P8IrotBuf *interfaces[1]; } P8IrotList;

/* Static cache of a deterministic minimal TypeLib blob for Stage 3A */
static BYTE  g_tlb_seed_buf[4096];
static DWORD g_tlb_seed_len = 0;

static void build_tlb_seed(const WCHAR *tmp_dir)
{
    if (g_tlb_seed_len > 0) return;
    WCHAR p[MAX_PATH];
    _snwprintf(p, MAX_PATH, L"%ls\\p8s4_seed.tlb", tmp_dir);
    p[MAX_PATH - 1] = 0;
    ICreateTypeLib2 *ctl = NULL;
    if (CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, p, &ctl) == S_OK && ctl) {
        ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"P8SeedLib");
        ICreateTypeLib2_SetGuid(ctl, &kGuidLibCust);
        ICreateTypeInfo *cti = NULL;
        if (ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IP8Seed", TKIND_INTERFACE, &cti) == S_OK && cti) {
            ICreateTypeInfo_SetGuid(cti, &kGuidTypeCust);
            FUNCDESC fd; memset(&fd, 0, sizeof fd);
            fd.memid = 1; fd.funckind = FUNC_PUREVIRTUAL; fd.invkind = INVOKE_FUNC;
            fd.callconv = CC_STDCALL; fd.oVft = (SHORT)(3 * sizeof(void *));
            fd.elemdescFunc.tdesc.vt = VT_HRESULT;
            ICreateTypeInfo_AddFuncDesc(cti, 0, &fd);
            LPOLESTR nm = (LPOLESTR)L"Ping";
            ICreateTypeInfo_SetFuncAndParamNames(cti, 0, &nm, 1);
            ICreateTypeInfo_LayOut(cti);
            ICreateTypeInfo_Release(cti);
        }
        ICreateTypeLib2_SaveAllChanges(ctl);
        ICreateTypeLib2_Release(ctl);
    }
    HANDLE hf = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD rd = 0;
        if (ReadFile(hf, g_tlb_seed_buf, sizeof g_tlb_seed_buf, &rd, NULL) && rd > 0)
            g_tlb_seed_len = rd;
        CloseHandle(hf);
    }
    DeleteFileW(p);
}

static int run_com_rpc_stage1(sf_config_t *cfg, const WCHAR *tmp_dir)
{
    const char *pool = "com_rpc";
    uint32_t step = 0;

    /* 1. BindCtx::EnumObjectParam */
    {
        sf_set_ctx(cfg, pool, 0, step, "bindctx_enum");
        IBindCtx *bc = NULL;
        HRESULT hr = CreateBindCtx(0, &bc);
        if (SUCCEEDED(hr) && bc) {
            IEnumString *es = (IEnumString *)(uintptr_t)1;
            HRESULT ehr = IBindCtx_EnumObjectParam(bc, &es);
            int es_null = (es == NULL) ? 1 : 0;
            if (SUCCEEDED(ehr) && es) IEnumString_Release(es);
            sf_log_step(cfg, pool, 0, step++, "bindctx_enum", ehr, 0, "null=%d", es_null);
            SimpleUnk su = { { &g_su_vtbl }, 1 };
            HRESULT rhr = IBindCtx_RegisterObjectParam(bc, (LPOLESTR)L"k1", &su.unk);
            IUnknown *got = NULL;
            HRESULT ghr = IBindCtx_GetObjectParam(bc, (LPOLESTR)L"k1", &got);
            if (got) IUnknown_Release(got);
            HRESULT vhr = IBindCtx_RevokeObjectParam(bc, (LPOLESTR)L"k1");
            sf_log_step(cfg, pool, 0, step++, "bindctx_param", rhr, 0, "g=0x%lx,v=0x%lx,rc=%ld",
                        (unsigned long)ghr, (unsigned long)vhr, (long)su.refs);
            IBindCtx_Release(bc);
        } else {
            sf_log_step(cfg, pool, 0, step++, "bindctx_enum", hr, 0, "create_fail");
        }
    }

    /* 2. InternalIrotRegister / GetObject2 / GetObject3 / IsRunning2 / GetTime2 / Enum2 / Revoke */
    {
        HMODULE cb = LoadLibraryA("combase.dll");
        typedef HRESULT (WINAPI *reg_t)(const void *, const void *, const void *, const FILETIME *, DWORD, DWORD *, void **);
        typedef HRESULT (WINAPI *rev_t)(DWORD, void **, void **, void **);
        typedef HRESULT (WINAPI *note_t)(DWORD, const FILETIME *);
        typedef HRESULT (WINAPI *isrun2_t)(DWORD, const void *);
        typedef HRESULT (WINAPI *get2_t)(DWORD, const void *, void **, DWORD *, DWORD, DWORD);
        typedef HRESULT (WINAPI *get3_t)(DWORD, DWORD, const void *, void **, DWORD *, DWORD, DWORD);
        typedef HRESULT (WINAPI *time2_t)(DWORD, const void *, FILETIME *);
        typedef HRESULT (WINAPI *enum2_t)(DWORD, void **);
        reg_t    pReg   = cb ? (reg_t)(void *)GetProcAddress(cb, "InternalIrotRegister") : NULL;
        rev_t    pRev   = cb ? (rev_t)(void *)GetProcAddress(cb, "InternalIrotRevoke") : NULL;
        note_t   pNote  = cb ? (note_t)(void *)GetProcAddress(cb, "InternalIrotNoteChangeTime") : NULL;
        isrun2_t pRun2  = cb ? (isrun2_t)(void *)GetProcAddress(cb, "InternalIrotIsRunning2") : NULL;
        get2_t   pGet2  = cb ? (get2_t)(void *)GetProcAddress(cb, "InternalIrotGetObject2") : NULL;
        get3_t   pGet3  = cb ? (get3_t)(void *)GetProcAddress(cb, "InternalIrotGetObject3") : NULL;
        time2_t  pTime2 = cb ? (time2_t)(void *)GetProcAddress(cb, "InternalIrotGetTimeOfLastChange2") : NULL;
        enum2_t  pEnum2 = cb ? (enum2_t)(void *)GetProcAddress(cb, "InternalIrotEnumRunning2") : NULL;
        if (pReg && pRev && pNote && pRun2 && pGet2 && pGet3 && pTime2 && pEnum2) {
            P8IrotBuf key = { 12, "p8s4-irot-k1" };
            P8IrotBuf obj = { 10, "P8S4-OBJ!!" };
            P8IrotBuf mk  = { 11, "P8S4-MK-01!" };
            FILETIME ft1 = { 111, 222 }, ft2 = { 333, 444 }, fto = { 0, 0 };
            /* 16-byte SCMREGKEY-sized buffer prevents stack overflow on Win11 InternalIrot* */
            DWORD ck[4] = { 0, 0, 0, 0 };
            void *ctx = NULL;
            volatile HRESULT hr = E_FAIL;
            DWORD exc_ir = 0;
            sf_set_ctx(cfg, pool, 0, step, "irot_reg");
            SF_TRY {
                hr = pReg(&key, &obj, &mk, &ft1, 0, &ck[0], &ctx);
            } SF_CATCH(exc_ir) {
                hr = (HRESULT)exc_ir;
            } SF_TRY_END;
            sf_log_step(cfg, pool, 0, step++, "irot_reg", hr, 0, "has_ck=%d", ck[0] != 0 ? 1 : 0);
            if (SUCCEEDED(hr) && exc_ir == 0) {
                volatile HRESULT r0 = E_FAIL, r1 = E_FAIL, r2 = E_FAIL;
                SF_TRY {
                    r0 = pRun2(0, &key);
                    r1 = pRun2(GetCurrentProcessId(), &key);
                    r2 = pRun2(0x7FFFFFFEu, &key);
                } SF_CATCH(exc_ir) { r0 = (HRESULT)exc_ir; } SF_TRY_END;
                sf_log_step(cfg, pool, 0, step++, "irot_isrun2", r0, 0, "self=0x%lx,other=0x%lx",
                            (unsigned long)r1, (unsigned long)r2);

                P8IrotBuf * volatile g2 = NULL; DWORD ck2[4] = { 0, 0, 0, 0 };
                volatile HRESULT h2 = E_FAIL;
                SF_TRY {
                    h2 = pGet2(0, &key, (void **)&g2, &ck2[0], 0, 0);
                } SF_CATCH(exc_ir) { h2 = (HRESULT)exc_ir; } SF_TRY_END;
                uint64_t hh2 = (SUCCEEDED(h2) && g2) ? sf_hash_bytes(g2->abData, g2->ulCntData) : 0;
                sf_log_step(cfg, pool, 0, step++, "irot_get2", h2, 0, "ckm=%d,h=%016llx",
                            (ck2[0] == ck[0]) ? 1 : 0, (unsigned long long)hh2);
                if (g2) CoTaskMemFree(g2);

                P8IrotBuf * volatile g3 = NULL; DWORD ck3[4] = { 0, 0, 0, 0 };
                volatile HRESULT h3 = E_FAIL;
                SF_TRY {
                    h3 = pGet3(GetCurrentProcessId(), 0, &key, (void **)&g3, &ck3[0], 0, 0);
                } SF_CATCH(exc_ir) { h3 = (HRESULT)exc_ir; } SF_TRY_END;
                uint64_t hh3 = (SUCCEEDED(h3) && g3) ? sf_hash_bytes(g3->abData, g3->ulCntData) : 0;
                sf_log_step(cfg, pool, 0, step++, "irot_get3", h3, 0, "ckm=%d,h=%016llx",
                            (ck3[0] == ck[0]) ? 1 : 0, (unsigned long long)hh3);
                if (g3) CoTaskMemFree(g3);

                volatile HRESULT hn = E_FAIL, ht = E_FAIL;
                SF_TRY {
                    hn = pNote(ck[0], &ft2);
                    ht = pTime2(0, &key, &fto);
                } SF_CATCH(exc_ir) { ht = (HRESULT)exc_ir; } SF_TRY_END;
                sf_log_step(cfg, pool, 0, step++, "irot_time2", ht, 0, "note=0x%lx,tm=%d",
                            (unsigned long)hn, (fto.dwLowDateTime == 333 && fto.dwHighDateTime == 444) ? 1 : 0);

                P8IrotList * volatile lst = NULL;
                volatile HRESULT he = E_FAIL;
                SF_TRY {
                    he = pEnum2(0, (void **)&lst);
                } SF_CATCH(exc_ir) { he = (HRESULT)exc_ir; } SF_TRY_END;
                int found = 0;
                if (SUCCEEDED(he) && lst) {
                    for (ULONG i = 0; i < lst->size; i++) {
                        if (lst->interfaces[i]) {
                            if (lst->interfaces[i]->ulCntData == mk.ulCntData &&
                                memcmp(lst->interfaces[i]->abData, mk.abData, mk.ulCntData) == 0)
                                found = 1;
                            CoTaskMemFree(lst->interfaces[i]);
                        }
                    }
                    CoTaskMemFree(lst);
                }
                void * volatile ro = NULL, * volatile rm = NULL;
                volatile HRESULT hv = E_FAIL, post_run = E_FAIL, post_get = E_FAIL;
                P8IrotBuf * volatile gpost = NULL; DWORD ckp[4] = { 0, 0, 0, 0 };
                SF_TRY {
                    hv = pRev(ck[0], &ctx, (void **)&ro, (void **)&rm);
                    post_run = pRun2(0, &key);
                    post_get = pGet2(0, &key, (void **)&gpost, &ckp[0], 0, 0);
                } SF_CATCH(exc_ir) { hv = (HRESULT)exc_ir; } SF_TRY_END;
                if (ro) CoTaskMemFree(ro);
                if (rm) CoTaskMemFree(rm);
                if (gpost) CoTaskMemFree(gpost);
                sf_log_step(cfg, pool, 0, step++, "irot_enum_rev", hv, 0, "en=0x%lx,f=%d,pr=0x%lx,pg=0x%lx",
                            (unsigned long)he, found, (unsigned long)post_run, (unsigned long)post_get);
            }
        }
        if (cb) FreeLibrary(cb);
    }

    /* 3. CleanROTForApartment */
    {
        HMODULE ole = GetModuleHandleW(L"ole32.dll");
        typedef HRESULT (WINAPI *clean_rot_t)(DWORD);
        clean_rot_t pClean = ole ? (clean_rot_t)(void *)GetProcAddress(ole, "CleanROTForApartment") : NULL;
        IRunningObjectTable *rot = NULL;
        if (pClean && GetRunningObjectTable(0, &rot) == S_OK && rot) {
            IMoniker *mkA = NULL, *mkB = NULL;
            CreateItemMoniker(L"!", L"P8S4RotA", &mkA);
            CreateItemMoniker(L"!", L"P8S4RotB", &mkB);
            SimpleUnk objA = { { &g_su_vtbl }, 1 };
            DWORD ckA = 0;
            HRESULT ra = (mkA && mkB) ? IRunningObjectTable_Register(rot, 0, &objA.unk, mkA, &ckA) : E_FAIL;
            P8RotWorkerCtx ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            ctx.done_ev  = CreateEventW(NULL, TRUE, FALSE, NULL);
            ctx.mk = mkB;
            HANDLE th = (ctx.ready_ev && ctx.done_ev && mkB) ? CreateThread(NULL, 0, p8_rot_worker, &ctx, 0, NULL) : NULL;
            if (th) WaitForSingleObject(ctx.ready_ev, 5000);
            HRESULT c1 = th ? pClean(ctx.tid) : E_FAIL;
            HRESULT runB = mkB ? IRunningObjectTable_IsRunning(rot, mkB) : E_FAIL;
            HRESULT runA1 = mkA ? IRunningObjectTable_IsRunning(rot, mkA) : E_FAIL;
            HRESULT c2 = pClean(0);
            HRESULT runA2 = mkA ? IRunningObjectTable_IsRunning(rot, mkA) : E_FAIL;
            /* Defensive revoke if pClean(0) did not remove ckA, preventing stack UAF on objA */
            if (ckA) IRunningObjectTable_Revoke(rot, ckA);
            if (th) {
                SetEvent(ctx.done_ev);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
            if (ctx.ready_ev) CloseHandle(ctx.ready_ev);
            if (ctx.done_ev) CloseHandle(ctx.done_ev);
            if (mkA) IMoniker_Release(mkA);
            if (mkB) IMoniker_Release(mkB);
            IRunningObjectTable_Release(rot);
            sf_log_step(cfg, pool, 0, step++, "clean_rot_apt", c1, 0,
                        "ra=0x%lx,c2=0x%lx,rB=0x%lx,rA1=0x%lx,rA2=0x%lx",
                        (unsigned long)ra, (unsigned long)c2, (unsigned long)runB,
                        (unsigned long)runA1, (unsigned long)runA2);
        }
    }

    /* 4. CreateTypeInfoView / CreateDispTypeInfo */
    {
        WCHAR tlbp[MAX_PATH];
        _snwprintf(tlbp, MAX_PATH, L"%ls\\p8s4_s1.tlb", tmp_dir);
        tlbp[MAX_PATH - 1] = 0;
        ICreateTypeLib2 *ctl = NULL;
        HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlbp, &ctl);
        if (SUCCEEDED(hr) && ctl) {
            ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"P8S1Lib");
            ICreateTypeInfo *cti = NULL;
            HRESULT hti = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IP8Calc", TKIND_INTERFACE, &cti);
            if (SUCCEEDED(hti) && cti) {
                ICreateTypeInfo2 *cti2 = NULL;
                ITypeInfo2 *ti2 = NULL;
                ICreateTypeInfo_QueryInterface(cti, &IID_ICreateTypeInfo2, (void **)&cti2);
                ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo2, (void **)&ti2);
                TYPEDESC td_i4; memset(&td_i4, 0, sizeof td_i4); td_i4.vt = VT_I4;
                ELEMDESC ps[3]; memset(ps, 0, sizeof ps);
                ps[0].tdesc.vt = VT_I4; ps[0].paramdesc.wParamFlags = PARAMFLAG_FIN;
                ps[1].tdesc.vt = VT_I4; ps[1].paramdesc.wParamFlags = PARAMFLAG_FIN;
                ps[2].tdesc.vt = VT_PTR; ps[2].tdesc.lptdesc = &td_i4;
                ps[2].paramdesc.wParamFlags = PARAMFLAG_FOUT | PARAMFLAG_FRETVAL;
                FUNCDESC fd; memset(&fd, 0, sizeof fd);
                fd.memid = 100; fd.lprgelemdescParam = ps; fd.funckind = FUNC_PUREVIRTUAL;
                fd.invkind = INVOKE_FUNC; fd.callconv = CC_STDCALL; fd.cParams = 3;
                fd.oVft = (SHORT)(3 * sizeof(void *)); fd.elemdescFunc.tdesc.vt = VT_HRESULT;
                HRESULT hadd = ICreateTypeInfo_AddFuncDesc(cti, 0, &fd);
                LPOLESTR nms[4] = { (LPOLESTR)L"Add", (LPOLESTR)L"a", (LPOLESTR)L"b", (LPOLESTR)L"r" };
                ICreateTypeInfo_SetFuncAndParamNames(cti, 0, nms, 4);
                if (cti2 && ti2) {
                    VARIANT vf; VariantInit(&vf); V_VT(&vf) = VT_I4; V_I4(&vf) = 333;
                    HRESULT hsc = ICreateTypeInfo2_SetFuncCustData(cti2, 0, &kGuidFuncCust, &vf);
                    HRESULT hoob = ICreateTypeInfo2_SetFuncCustData(cti2, 99, &kGuidFuncCust, &vf);
                    BSTR gn[4] = { 0 }; UINT cnt = 0;
                    HRESULT hgn = ITypeInfo2_GetNames(ti2, 100, gn, 4, &cnt);
                    uint64_t nh = 0;
                    for (UINT i = 0; i < cnt && i < 4; i++) {
                        if (gn[i]) { nh ^= hash_wstr(gn[i]) + i; SysFreeString(gn[i]); }
                    }
                    UINT fidx = 99;
                    HRESULT hfi = ITypeInfo2_GetFuncIndexOfMemId(ti2, 100, INVOKE_FUNC, &fidx);
                    HRESULT hfi_bad = ITypeInfo2_GetFuncIndexOfMemId(ti2, 100, INVOKE_PROPERTYGET, &fidx);
                    HRESULT hnull_cd = ITypeInfo2_GetAllFuncCustData(ti2, 99, NULL);
                    ITypeComp *tc = NULL;
                    HRESULT htc = ITypeInfo2_GetTypeComp(ti2, &tc);
                    int b_ok = 0;
                    if (SUCCEEDED(htc) && tc) {
                        ITypeInfo *bti = NULL; DESCKIND dk = DESCKIND_NONE; BINDPTR bp; memset(&bp, 0, sizeof bp);
                        if (ITypeComp_Bind(tc, (LPOLESTR)L"Add", 0, INVOKE_FUNC, &bti, &dk, &bp) == S_OK) {
                            b_ok = (dk == DESCKIND_FUNCDESC && bp.lpfuncdesc && bp.lpfuncdesc->memid == 100) ? 1 : 0;
                            if (bti && bp.lpfuncdesc) ITypeInfo_ReleaseFuncDesc(bti, bp.lpfuncdesc);
                            if (bti) ITypeInfo_Release(bti);
                        }
                        ITypeComp_Release(tc);
                    }
                    P8Calc calc = { &g_p8c_vtbl };
                    VARIANT av[2], rv;
                    VariantInit(&av[0]); VariantInit(&av[1]); VariantInit(&rv);
                    V_VT(&av[0]) = VT_I4; V_I4(&av[0]) = 17;
                    V_VT(&av[1]) = VT_I4; V_I4(&av[1]) = 25;
                    DISPPARAMS dp = { av, NULL, 2, 0 };
                    HRESULT hinv = ITypeInfo2_Invoke(ti2, &calc, 100, DISPATCH_METHOD, &dp, &rv, NULL, NULL);
                    sf_log_step(cfg, pool, 0, step++, "ti_view_sweep", hinv, 0,
                                "add=0x%lx,sc=0x%lx,oob=0x%lx,gn=0x%lx,c=%u,fi=0x%lx,fib=0x%lx,ncd=0x%lx,tc=%d,sum=%ld,h=%016llx",
                                (unsigned long)hadd, (unsigned long)hsc, (unsigned long)hoob,
                                (unsigned long)hgn, cnt, (unsigned long)hfi, (unsigned long)hfi_bad,
                                (unsigned long)hnull_cd, b_ok, (V_VT(&rv) == VT_I4) ? (long)V_I4(&rv) : -1L,
                                (unsigned long long)nh);
                    VariantClear(&rv);
                }
                if (ti2) ITypeInfo2_Release(ti2);
                if (cti2) ICreateTypeInfo2_Release(cti2);
                ICreateTypeInfo_Release(cti);
            }
            ICreateTypeLib2_Release(ctl);
        }
        DeleteFileW(tlbp);

        /* CreateDispTypeInfo */
        PARAMDATA pdata[1] = { { (OLECHAR *)L"x", VT_I4 } };
        METHODDATA mdata[1] = { { (OLECHAR *)L"Ping", pdata, 7, 0, CC_STDCALL, 1, DISPATCH_METHOD, VT_I4 } };
        INTERFACEDATA idata = { mdata, 1 };
        ITypeInfo *dti = NULL;
        HRESULT dhr = CreateDispTypeInfo(&idata, LOCALE_NEUTRAL, &dti);
        HRESULT ctl_hr = E_FAIL;
        int dtc_ok = 0;
        if (SUCCEEDED(dhr) && dti) {
            ITypeLib *dtl = (ITypeLib *)(uintptr_t)1; UINT idx = 0;
            ctl_hr = ITypeInfo_GetContainingTypeLib(dti, &dtl, &idx);
            if (SUCCEEDED(ctl_hr) && dtl) ITypeLib_Release(dtl);
            ITypeComp *dtc = NULL;
            if (ITypeInfo_GetTypeComp(dti, &dtc) == S_OK && dtc) {
                dtc_ok = 1;
                ITypeComp_Release(dtc);
            }
            ITypeInfo_Release(dti);
        }
        sf_log_step(cfg, pool, 0, step++, "disp_ti", dhr, 0, "gctl=0x%lx,tc=%d",
                    (unsigned long)ctl_hr, dtc_ok);
    }

    /* 5. NdrpVarVtOfTypeDesc / NdrpGetProcFormatString / I_RpcGetDefaultSD / I_Rpc*SystemHandle */
    {
        HMODULE rpc = LoadLibraryA("rpcrt4.dll");
        typedef HRESULT (WINAPI *varvt_t)(void *, void *, WORD *);
        typedef HRESULT (WINAPI *gck_t)(void **);
        typedef HRESULT (WINAPI *rck_t)(void *);
        typedef HRESULT (WINAPI *gpfmt_t)(void *, void *, void *, USHORT, void *, USHORT *);
        typedef LONG    (WINAPI *gdsd_t)(void **);
        typedef void    (WINAPI *rfree_t)(void *);
        typedef LONG    (WINAPI *setsh_t)(void *, BYTE, ULONG, void *, ULONG *);
        typedef LONG    (WINAPI *getsh_t)(BYTE *, BYTE, ULONG, ULONG, void *);
        typedef void    (WINAPI *fsh_t)(BYTE, void *);
        typedef LONG    (WINAPI *fshc_t)(void *, ULONG);
        varvt_t pVarVt = rpc ? (varvt_t)(void *)GetProcAddress(rpc, "NdrpVarVtOfTypeDesc") : NULL;
        gck_t   pGCk   = rpc ? (gck_t)(void *)GetProcAddress(rpc, "NdrpGetTypeGenCookie") : NULL;
        rck_t   pRCk   = rpc ? (rck_t)(void *)GetProcAddress(rpc, "NdrpReleaseTypeGenCookie") : NULL;
        gpfmt_t pGPFmt = rpc ? (gpfmt_t)(void *)GetProcAddress(rpc, "NdrpGetProcFormatString") : NULL;
        gdsd_t  pDefSD = rpc ? (gdsd_t)(void *)GetProcAddress(rpc, "I_RpcGetDefaultSD") : NULL;
        rfree_t pRFree = rpc ? (rfree_t)(void *)GetProcAddress(rpc, "I_RpcFree") : NULL;
        setsh_t pSetSH = rpc ? (setsh_t)(void *)GetProcAddress(rpc, "I_RpcSetSystemHandle") : NULL;
        getsh_t pGetSH = rpc ? (getsh_t)(void *)GetProcAddress(rpc, "I_RpcGetSystemHandle") : NULL;
        fsh_t   pFreeSH = rpc ? (fsh_t)(void *)GetProcAddress(rpc, "I_RpcFreeSystemHandle") : NULL;
        fshc_t  pFreeSHC = rpc ? (fshc_t)(void *)GetProcAddress(rpc, "I_RpcFreeSystemHandleCollection") : NULL;

        if (pVarVt) {
            WORD vt1 = 0, vt2 = 0, vt3 = 0, vt4 = 0, vt_bad = 0;
            TYPEDESC td_i4; memset(&td_i4, 0, sizeof td_i4); td_i4.vt = VT_I4;
            TYPEDESC td_p;  memset(&td_p, 0, sizeof td_p);   td_p.vt = VT_PTR; td_p.lptdesc = &td_i4;
            TYPEDESC td_b;  memset(&td_b, 0, sizeof td_b);   td_b.vt = VT_BSTR;
            TYPEDESC td_sa; memset(&td_sa, 0, sizeof td_sa); td_sa.vt = VT_SAFEARRAY; td_sa.lptdesc = &td_b;
            ARRAYDESC ad;   memset(&ad, 0, sizeof ad); ad.tdescElem.vt = VT_UI2; ad.cDims = 1; ad.rgbounds[0].cElements = 4;
            TYPEDESC td_ca; memset(&td_ca, 0, sizeof td_ca); td_ca.vt = VT_CARRAY; td_ca.lpadesc = &ad;
            volatile HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL, h4 = E_FAIL, h5 = E_FAIL, h6 = E_FAIL;
            DWORD exc_vt = 0;
            RPC_TRY { h1 = pVarVt(NULL, &td_i4, &vt1); } RPC_CATCH(exc_vt) { h1 = (HRESULT)exc_vt; } RPC_TRY_END;
            RPC_TRY { h2 = pVarVt(NULL, &td_p, &vt2);  } RPC_CATCH(exc_vt) { h2 = (HRESULT)exc_vt; } RPC_TRY_END;
            RPC_TRY { h3 = pVarVt(NULL, &td_sa, &vt3); } RPC_CATCH(exc_vt) { h3 = (HRESULT)exc_vt; } RPC_TRY_END;
            RPC_TRY { h4 = pVarVt(NULL, &td_ca, &vt4); } RPC_CATCH(exc_vt) { h4 = (HRESULT)exc_vt; } RPC_TRY_END;
            RPC_TRY { h5 = pVarVt(NULL, NULL, &vt_bad);} RPC_CATCH(exc_vt) { h5 = (HRESULT)exc_vt; } RPC_TRY_END;
            RPC_TRY { h6 = pVarVt(NULL, &td_i4, NULL); } RPC_CATCH(exc_vt) { h6 = (HRESULT)exc_vt; } RPC_TRY_END;
            sf_log_step(cfg, pool, 0, step++, "ndrp_varvt", h1, 0,
                        "v=%x,%x,%x,%x,h2=0x%lx,h3=0x%lx,h4=0x%lx,n1=0x%lx,n2=0x%lx",
                        vt1, vt2, vt3, vt4, (unsigned long)h2, (unsigned long)h3,
                        (unsigned long)h4, (unsigned long)h5, (unsigned long)h6);
        }
        if (pGCk && pRCk && pGPFmt) {
            void *ck = NULL;
            HRESULT hc = pGCk(&ck);
            USHORT plen = 0; volatile HRESULT hf = E_FAIL;
            if (SUCCEEDED(hc) && ck) {
                ELEMDESC ps[2]; memset(ps, 0, sizeof ps);
                ps[0].tdesc.vt = VT_I4; ps[0].paramdesc.wParamFlags = PARAMFLAG_FIN;
                ps[1].tdesc.vt = VT_R8; ps[1].paramdesc.wParamFlags = PARAMFLAG_FIN;
                FUNCDESC fd; memset(&fd, 0, sizeof fd);
                fd.memid = 1; fd.lprgelemdescParam = ps; fd.cParams = 2; fd.elemdescFunc.tdesc.vt = VT_HRESULT;
                BYTE pfmt[128]; memset(pfmt, 0, sizeof pfmt);
                DWORD exc_pf = 0;
                RPC_TRY {
                    hf = pGPFmt(ck, NULL, &fd, 3, pfmt, &plen);
                } RPC_CATCH(exc_pf) {
                    hf = (HRESULT)exc_pf;
                } RPC_TRY_END;
                pRCk(ck);
            }
            sf_log_step(cfg, pool, 0, step++, "ndrp_procfmt", hf, 0, "hc=0x%lx,ok=%d",
                        (unsigned long)hc, (plen >= 16) ? 1 : 0);
        }
        if (pDefSD && pRFree) {
            volatile LONG rn = 0;
            DWORD exc_sd = 0;
            SF_TRY { rn = pDefSD(NULL); } SF_CATCH(exc_sd) { rn = (LONG)exc_sd; } SF_TRY_END;
            void *sd = NULL;
            LONG rs = pDefSD(&sd);
            int valid = 0, sr = 0, dacl = 0, own = 0;
            if (rs == 0 && sd) {
                valid = IsValidSecurityDescriptor(sd) ? 1 : 0;
                SECURITY_DESCRIPTOR_CONTROL ctrl = 0; DWORD rev = 0;
                if (GetSecurityDescriptorControl(sd, &ctrl, &rev) && (ctrl & SE_SELF_RELATIVE)) sr = 1;
                BOOL dp = FALSE, dd = FALSE; PACL pa = NULL;
                if (GetSecurityDescriptorDacl(sd, &dp, &pa, &dd) && dp && pa) dacl = 1;
                PSID ps = NULL; BOOL od = FALSE;
                if (GetSecurityDescriptorOwner(sd, &ps, &od) && ps) own = 1;
                pRFree(sd);
            }
            sf_log_step(cfg, pool, 0, step++, "rpc_default_sd", rs, 0, "rn=%ld,v=%d,sr=%d,d=%d,o=%d",
                        (long)rn, valid, sr, dacl, own);
        }
        if (pSetSH && pGetSH) {
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            if (ev) {
                void *call_obj = (void *)(uintptr_t)0xCAFE1440u;
                ULONG idx = 0;
                volatile LONG r_null = -1, r_set = -1, r_bad = -1, r_get = -1, r_fc = -1;
                volatile int sig_ok = 0;
                DWORD exc_sh = 0;
                SF_TRY {
                    r_null = pSetSH(NULL, 5, 0, call_obj, &idx);
                    r_set  = pSetSH(ev, 5, 0, call_obj, &idx);
                    HANDLE ev_out = NULL;
                    r_bad  = (r_set == 0) ? pGetSH((BYTE *)&ev_out, 9, 0, idx, call_obj) : -1;
                    r_get  = (r_set == 0) ? pGetSH((BYTE *)&ev_out, 5, 0, idx, call_obj) : -1;
                    if (r_get == 0 && ev_out) {
                        SetEvent(ev);
                        sig_ok = (WaitForSingleObject(ev_out, 0) == WAIT_OBJECT_0) ? 1 : 0;
                        if (pFreeSH) pFreeSH(5, ev_out); else CloseHandle(ev_out);
                    }
                    r_fc = pFreeSHC ? pFreeSHC(call_obj, 0) : 0;
                } SF_CATCH(exc_sh) {
                    r_set = (LONG)exc_sh;
                } SF_TRY_END;
                CloseHandle(ev);
                sf_log_step(cfg, pool, 0, step++, "rpc_syshandle", r_set, 0,
                            "rn=%d,rb=%d,rg=%ld,sig=%d,fc=%ld",
                            r_null != 0 ? 1 : 0, r_bad != 0 ? 1 : 0, (long)r_get, (int)sig_ok, (long)r_fc);
            }
        }
        /* NdrMesProcEncodeDecode3 roundtrip */
        {
            typedef LONG (WINAPI *mes_enc_t)(char **, ULONG *, void **);
            typedef LONG (WINAPI *mes_dec_t)(char *, ULONG, void **);
            typedef LONG (WINAPI *mes_free_t)(void *);
#ifdef _WIN64
            typedef LONG_PTR (WINAPI  *mes3_fn_t)(void *, const void *, ULONG, ...);
#else
            typedef LONG_PTR (__cdecl *mes3_fn_t)(void *, const void *, ULONG, ...);
#endif
            mes_enc_t  pEnc  = rpc ? (mes_enc_t)(void *)GetProcAddress(rpc, "MesEncodeDynBufferHandleCreate") : NULL;
            mes_dec_t  pDec  = rpc ? (mes_dec_t)(void *)GetProcAddress(rpc, "MesDecodeBufferHandleCreate") : NULL;
            mes_free_t pFree = rpc ? (mes_free_t)(void *)GetProcAddress(rpc, "MesHandleFree") : NULL;
            mes3_fn_t  pMes3 = rpc ? (mes3_fn_t)(void *)GetProcAddress(rpc, "NdrMesProcEncodeDecode3") : NULL;
            if (pEnc && pDec && pFree && pMes3) {
                static const unsigned char tfmt[] = { 0x08, 0x5B };
                static const unsigned short poffs[] = { 0 };
                MIDL_STUB_DESC ms; memset(&ms, 0, sizeof ms);
                ms.pfnAllocate = rpc_heap_alloc; ms.pfnFree = rpc_heap_free;
                ms.pFormatTypes = tfmt; ms.Version = 0x50002;
                struct {
                    const MIDL_STUB_DESC *pStubDesc;
                    const unsigned char *ProcFormatString;
                    const unsigned short *FormatStringOffset;
                    void *pTransferSyntax;
                    ULONG_PTR nCount;
                    void *pSyntaxInfo;
                } pi;
                memset(&pi, 0, sizeof pi);
                pi.pStubDesc = &ms; pi.ProcFormatString = tfmt; pi.FormatStringOffset = poffs;
                char *ebuf = NULL; ULONG elen = 0; void *hE = NULL;
                LONG re = pEnc(&ebuf, &elen, &hE);
                DWORD vin = 0x12345678u, vout = 0;
                DWORD exc = 0;
                if (re == 0 && hE) {
                    RPC_TRY {
                        pMes3(hE, &pi, 0, NULL, &vin);
                    } RPC_CATCH(exc) {} RPC_TRY_END;
                    pFree(hE);
                    if (ebuf && elen >= 4) {
                        void *hD = NULL;
                        if (pDec(ebuf, elen, &hD) == 0 && hD) {
                            RPC_TRY {
                                pMes3(hD, &pi, 0, NULL, &vout);
                            } RPC_CATCH(exc) {} RPC_TRY_END;
                            pFree(hD);
                        }
                        rpc_heap_free(ebuf);
                    }
                }
                sf_log_step(cfg, pool, 0, step++, "ndr_mes_proc3", re, 0,
                            "eq=%d,seh=0x%08lx", (vout == vin) ? 1 : 0, (unsigned long)exc);
            } else {
                sf_log_step(cfg, pool, 0, step++, "ndr_mes_proc3", 0, 0, "skip=1");
            }
        }
        if (rpc) FreeLibrary(rpc);
    }

    /* 6. IMetaDataTables::GetCodedTokenInfo + OpenScopeOnMemory + FindAssembly */
    {
        HMODULE hmd = LoadLibraryW(L"rometadata.dll");
        typedef HRESULT (WINAPI *getdisp_t)(REFCLSID, REFIID, void **);
        getdisp_t pGetDisp = hmd ? (getdisp_t)(void *)GetProcAddress(hmd, "MetaDataGetDispenser") : NULL;
        if (pGetDisp) {
            P8MDDisp *disp = NULL;
            HRESULT hr = pGetDisp(&kCLSID_CorMDDisp, &kIID_IMDDispEx, (void **)&disp);
            if (SUCCEEDED(hr) && disp) {
                BYTE clr_img[4096];
                DWORD clr_sz = build_clr_dll(clr_img, sizeof clr_img, "P8S4ProbeAsm", 1, 2, 3, 4);
                P8MDTbl *tbl = NULL;
                HRESULT ho = disp->lpVtbl->OpenScopeOnMemory(disp, clr_img, clr_sz, 0, &kIID_IMDTables, (IUnknown **)&tbl);
                if (SUCCEEDED(ho) && tbl) {
                    ULONG c0 = 0, c64 = 0, c74 = 0, c99 = 3;
                    const ULONG *t64 = NULL; const char *n64 = NULL, *n74 = NULL;
                    HRESULT h0  = tbl->lpVtbl->GetCodedTokenInfo(tbl, 0, &c0, &t64, &n64);
                    HRESULT h64 = tbl->lpVtbl->GetCodedTokenInfo(tbl, 64, &c64, &t64, &n64);
                    uint64_t th = (SUCCEEDED(h64) && t64 && c64 <= 16) ? sf_hash_bytes(t64, c64 * sizeof(ULONG)) : 0;
                    HRESULT h74 = tbl->lpVtbl->GetCodedTokenInfo(tbl, 74, &c74, &t64, &n74);
                    HRESULT h99 = tbl->lpVtbl->GetCodedTokenInfo(tbl, 99, &c99, &t64, &n74);
                    sf_log_step(cfg, pool, 0, step++, "md_coded_tok", h64, 0,
                                "h0=0x%lx,c0=%lu,c64=%lu,h74=0x%lx,c74=%lu,h99=0x%lx,h=%016llx",
                                (unsigned long)h0, (unsigned long)c0, (unsigned long)c64,
                                (unsigned long)h74, (unsigned long)c74, (unsigned long)h99,
                                (unsigned long long)th);
                    tbl->lpVtbl->Release(tbl);
                } else {
                    sf_log_step(cfg, pool, 0, step++, "md_coded_tok", ho, 0, "open_fail");
                }
                WCHAR cdir[64]; DWORD clen = 0;
                HRESULT hcd = disp->lpVtbl->GetCORSystemDirectory(disp, cdir, 64, &clen);
                /* FindAssembly on temp file */
                WCHAR sub[MAX_PATH], dllp[MAX_PATH];
                _snwprintf(sub, MAX_PATH, L"%ls\\mdsub", tmp_dir); sub[MAX_PATH - 1] = 0;
                CreateDirectoryW(sub, NULL);
                _snwprintf(dllp, MAX_PATH, L"%ls\\P8S4ProbeAsm.dll", sub); dllp[MAX_PATH - 1] = 0;
                write_bytes_file(dllp, clr_img, clr_sz);
                WCHAR found[MAX_PATH] = { 0 }; ULONG fcch = 0;
                HRESULT hfa = disp->lpVtbl->FindAssembly(disp, tmp_dir, L"mdsub", NULL, L"P8S4ProbeAsm", found, MAX_PATH, &fcch);
                int fm = (SUCCEEDED(hfa) && wcsstr(found, L"P8S4ProbeAsm.dll") != NULL) ? 1 : 0;
                P8MDAsm *asmi = NULL;
                HRESULT hovf = E_FAIL;
                if (disp->lpVtbl->OpenScope(disp, dllp, 0, &kIID_IMDAsmImport, (IUnknown **)&asmi) == S_OK && asmi) {
                    IUnknown *arr[2] = { NULL, NULL }; ULONG ac = 0;
                    hovf = asmi->lpVtbl->FindAssembliesByName(asmi, tmp_dir, L"mdsub", L"P8S4ProbeAsm", arr, 0x40000001u, &ac);
                    for (ULONG i = 0; i < ac && i < 2; i++) if (arr[i]) IUnknown_Release(arr[i]);
                    asmi->lpVtbl->Release(asmi);
                }
                DeleteFileW(dllp);
                RemoveDirectoryW(sub);
                sf_log_step(cfg, pool, 0, step++, "md_find_asm", hfa, 0, "cd=0x%lx,fm=%d,ovf=0x%lx",
                            (unsigned long)hcd, fm, (unsigned long)hovf);
                disp->lpVtbl->Release(disp);
            }
        }
        if (hmd) FreeLibrary(hmd);
    }

    /* 7. comsvcs IObjectContext::IsInTransaction / IsSecurityEnabled / IsCallerInRole */
    {
        HMODULE hcs = LoadLibraryW(L"comsvcs.dll");
        typedef HRESULT (WINAPI *enter_t)(IUnknown *);
        typedef void    (WINAPI *leave_t)(IUnknown *);
        typedef HRESULT (WINAPI *getctx_t)(void **);
        enter_t  pEnter  = hcs ? (enter_t)(void *)GetProcAddress(hcs, "CoEnterServiceDomain") : NULL;
        leave_t  pLeave  = hcs ? (leave_t)(void *)GetProcAddress(hcs, "CoLeaveServiceDomain") : NULL;
        getctx_t pGetCtx = hcs ? (getctx_t)(void *)GetProcAddress(hcs, "GetObjectContext") : NULL;
        if (pEnter && pLeave && pGetCtx) {
            P8SvcTxCfg *cfg_def = NULL, *cfg_tx = NULL;
            HRESULT h1 = CoCreateInstance(&kCLSID_CServiceConfig, NULL, CLSCTX_INPROC_SERVER, &kIID_ISvcTxConfig, (void **)&cfg_def);
            HRESULT h2 = CoCreateInstance(&kCLSID_CServiceConfig, NULL, CLSCTX_INPROC_SERVER, &kIID_ISvcTxConfig, (void **)&cfg_tx);
            if (SUCCEEDED(h1) && SUCCEEDED(h2) && cfg_def && cfg_tx) {
                HRESULT hbad = cfg_tx->lpVtbl->ConfigureTransaction(cfg_tx, 99);
                HRESULT hntx = cfg_tx->lpVtbl->ConfigureTransaction(cfg_tx, 3);
                HRESULT he1 = pEnter((IUnknown *)cfg_def);
                if (SUCCEEDED(he1)) {
                    P8ObjCtx *oc = NULL;
                    HRESULT hgc = pGetCtx((void **)&oc);
                    if (SUCCEEDED(hgc) && oc) {
                        BOOL tx0 = oc->lpVtbl->IsInTransaction(oc);
                        BOOL sec0 = oc->lpVtbl->IsSecurityEnabled(oc);
                        BOOL inr0 = TRUE;
                        BSTR b_users = SysAllocString(L"Users");
                        BSTR b_every = SysAllocString(L"Everyone");
                        BSTR b_none  = SysAllocString(L"NoSuchRole_P8S4");
                        HRESULT hr_r0 = oc->lpVtbl->IsCallerInRole(oc, b_users, &inr0);
                        HRESULT hr_rn = oc->lpVtbl->IsCallerInRole(oc, b_every, NULL);
                        BOOL tx1 = FALSE;
                        HRESULT he2 = pEnter((IUnknown *)cfg_tx);
                        if (SUCCEEDED(he2)) {
                            tx1 = oc->lpVtbl->IsInTransaction(oc);
                            pLeave(NULL);
                        }
                        BOOL sec1 = FALSE, inr_ev = FALSE, inr_no = TRUE;
                        HRESULT hr_ev = E_FAIL;
                        if (ImpersonateSelf(SecurityImpersonation)) {
                            sec1 = oc->lpVtbl->IsSecurityEnabled(oc);
                            hr_ev = oc->lpVtbl->IsCallerInRole(oc, b_every, &inr_ev);
                            oc->lpVtbl->IsCallerInRole(oc, b_none, &inr_no);
                            RevertToSelf();
                        }
                        SysFreeString(b_users);
                        SysFreeString(b_every);
                        SysFreeString(b_none);
                        oc->lpVtbl->Release(oc);
                        sf_log_step(cfg, pool, 0, step++, "comsvcs_objctx", hgc, 0,
                                    "bad=0x%lx,ntx=0x%lx,tx=%d/%d,sec=%d/%d,r0=0x%lx/%d,rn=0x%lx,ev=0x%lx/%d,no=%d",
                                    (unsigned long)hbad, (unsigned long)hntx, tx0 ? 1 : 0, tx1 ? 1 : 0,
                                    sec0 ? 1 : 0, sec1 ? 1 : 0, (unsigned long)hr_r0, inr0 ? 1 : 0,
                                    (unsigned long)hr_rn, (unsigned long)hr_ev, inr_ev ? 1 : 0, inr_no ? 1 : 0);
                    }
                    pLeave(NULL);
                }
            }
            if (cfg_def) cfg_def->lpVtbl->Release(cfg_def);
            if (cfg_tx) cfg_tx->lpVtbl->Release(cfg_tx);
        }
        if (hcs) FreeLibrary(hcs);
    }

    /* 8. AtlAxWinInit + AtlAxAttachControl + RequestNewObjectLayout */
    {
        HMODULE hatl = LoadLibraryW(L"atl.dll");
        typedef BOOL    (WINAPI *axinit_t)(void);
        typedef HRESULT (WINAPI *axatt_t)(IUnknown *, HWND, IUnknown **);
        axinit_t pInit = hatl ? (axinit_t)(void *)GetProcAddress(hatl, "AtlAxWinInit") : NULL;
        axatt_t  pAtt  = hatl ? (axatt_t)(void *)GetProcAddress(hatl, "AtlAxAttachControl") : NULL;
        if (pInit && pAtt) {
            BOOL a1 = pInit();
            BOOL a2 = pInit();
            int atom_ok = (a1 >= 0xC000 && a1 <= 0xFFFF && a2 == a1) ? 1 : 0;
            HWND hw = CreateWindowW(L"STATIC", L"p8ax", WS_OVERLAPPEDWINDOW, 0, 0, 200, 150, NULL, NULL, NULL, NULL);
            HRESULT hatt = E_FAIL, hmk = E_FAIL, hlay = E_FAIL;
            int ec = 0, rc = 0;
            if (hw) {
                P8AxCtrl ctrl; memset(&ctrl, 0, sizeof ctrl);
                ctrl.ole_vtbl = &g_p8ax_ole_vtbl;
                ctrl.ipo_vtbl = &g_p8ax_ipo_vtbl;
                ctrl.refs = 1;
                IUnknown *host = NULL;
                hatt = pAtt((IUnknown *)&ctrl.ole_vtbl, hw, &host);
                if (ctrl.site) {
                    IMoniker *mk = (IMoniker *)(uintptr_t)0x1;
                    hmk = IOleClientSite_GetMoniker(ctrl.site, 1, 1, &mk);
                    if (SUCCEEDED(hmk) && mk) IMoniker_Release(mk);
                    hlay = IOleClientSite_RequestNewObjectLayout(ctrl.site);
                    ec = ctrl.ext_calls;
                    rc = ctrl.rect_calls;
                }
                if (host) IUnknown_Release(host);
                DestroyWindow(hw);
                if (ctrl.site) { IOleClientSite_Release(ctrl.site); ctrl.site = NULL; }
            }
            sf_log_step(cfg, pool, 0, step++, "atl_axwin", hatt, 0,
                        "atom=%d,mk=0x%lx,lay=0x%lx,ec=%d,rc=%d",
                        atom_ok, (unsigned long)hmk, (unsigned long)hlay, ec, rc);
        }
        if (hatl) FreeLibrary(hatl);
    }

    /* 9. usrmarshal VARIANT_UserSize NULL-ref & bad-vt exception boundaries */
    {
        ULONG fl = MAKELONG(MSHCTX_INPROC, 0);
        const VARTYPE vts[4] = { VT_RECORD, (VARTYPE)(VT_I4 | VT_BYREF), 0x7FFFu, 0x1FFFu };
        for (int i = 0; i < 4; i++) {
            VARIANT v; VariantInit(&v);
            V_VT(&v) = vts[i];
            V_BYREF(&v) = NULL;
            V_RECORDINFO(&v) = NULL;
            DWORD exc = 0;
            ULONG sz = 0;
            RPC_TRY {
                sz = VARIANT_UserSize(&fl, 0, &v);
            } RPC_CATCH(exc) {
                sz = 0;
            } RPC_TRY_END;
            sf_log_step(cfg, pool, 0, step++, "var_usize_exc", (int64_t)sz, 0,
                        "vt=0x%x,seh=0x%08lx", (unsigned)vts[i], (unsigned long)exc);
        }
    }

    /* 10. combase_ext RoReportUnhandledError & HSTRING substring/trim */
    {
        HMODULE cb = LoadLibraryW(L"combase.dll");
        typedef HRESULT (WINAPI *wcs_t)(LPCWSTR, UINT32, void **);
        typedef HRESULT (WINAPI *wds_t)(void *);
        typedef LPCWSTR (WINAPI *wrb_t)(void *, UINT32 *);
        typedef HRESULT (WINAPI *wsub_t)(void *, UINT32, UINT32, void **);
        typedef HRESULT (WINAPI *wtrim_t)(void *, void *, void **);
        typedef HRESULT (WINAPI *rorig_t)(HRESULT, void *);
        typedef HRESULT (WINAPI *grei_t)(IUnknown **);
        typedef HRESULT (WINAPI *srei_t)(IUnknown *);
        typedef HRESULT (WINAPI *rrep_t)(IUnknown *);
        wcs_t   pWcs  = cb ? (wcs_t)(void *)GetProcAddress(cb, "WindowsCreateString") : NULL;
        wds_t   pWds  = cb ? (wds_t)(void *)GetProcAddress(cb, "WindowsDeleteString") : NULL;
        wrb_t   pWrb  = cb ? (wrb_t)(void *)GetProcAddress(cb, "WindowsGetStringRawBuffer") : NULL;
        wsub_t  pWsub = cb ? (wsub_t)(void *)GetProcAddress(cb, "WindowsSubstringWithSpecifiedLength") : NULL;
        wtrim_t pWtr  = cb ? (wtrim_t)(void *)GetProcAddress(cb, "WindowsTrimStringStart") : NULL;
        rorig_t pOrig = cb ? (rorig_t)(void *)GetProcAddress(cb, "RoOriginateError") : NULL;
        grei_t  pGrei = cb ? (grei_t)(void *)GetProcAddress(cb, "GetRestrictedErrorInfo") : NULL;
        srei_t  pSrei = cb ? (srei_t)(void *)GetProcAddress(cb, "SetRestrictedErrorInfo") : NULL;
        rrep_t  pRep  = cb ? (rrep_t)(void *)GetProcAddress(cb, "RoReportUnhandledError") : NULL;
        if (pWcs && pWds && pWrb && pWsub && pWtr) {
            void *hs = NULL, *ht = NULL, *h1 = NULL, *h2 = NULL;
            pWcs(L"xxHelloWorld", 12, &hs);
            pWcs(L"x", 1, &ht);
            HRESULT hr1 = pWtr(hs, ht, &h1);
            HRESULT hr2 = h1 ? pWsub(h1, 2, 5, &h2) : E_FAIL;
            UINT32 l2 = 0;
            const WCHAR *b2 = h2 ? pWrb(h2, &l2) : NULL;
            sf_log_step(cfg, pool, 0, step++, "hstr_ops", hr2, 0, "tr=0x%lx,l=%u,h=%016llx",
                        (unsigned long)hr1, (unsigned)l2, (unsigned long long)(b2 ? sf_hash_bytes(b2, l2 * sizeof(WCHAR)) : 0ULL));
            if (h2) pWds(h2);
            if (h1) pWds(h1);
            if (ht) pWds(ht);
            if (hs) pWds(hs);
        }
        if (pWcs && pWds && pOrig && pGrei && pSrei && pRep) {
            volatile HRESULT hr_null = E_FAIL;
            DWORD exc_ro = 0;
            SF_TRY { hr_null = pRep(NULL); } SF_CATCH(exc_ro) { hr_null = (HRESULT)exc_ro; } SF_TRY_END;
            void *hm = NULL;
            pWcs(L"p8s4_err", 8, &hm);
            pOrig(E_ACCESSDENIED, hm);
            pWds(hm);
            IUnknown *rei = NULL;
            HRESULT hg1 = pGrei(&rei);
            HRESULT hr_ok = E_FAIL, hg2 = E_FAIL;
            if (SUCCEEDED(hg1) && rei) {
                pSrei(NULL);
                hr_ok = pRep(rei);
                IUnknown *got = NULL;
                hg2 = pGrei(&got);
                if (got) IUnknown_Release(got);
                IUnknown_Release(rei);
            }
            pSrei(NULL);
            sf_log_step(cfg, pool, 0, step++, "ro_unhandled_err", hr_ok, 0, "null=0x%lx,g1=0x%lx,g2=0x%lx",
                        (unsigned long)hr_null, (unsigned long)hg1, (unsigned long)hg2);
        }
        if (cb) FreeLibrary(cb);
    }

    return 1;
}

static int run_com_rpc_stage2_seed(sf_config_t *cfg, uint64_t seed)
{
    const char *pool = "com_rpc";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0xC0A10001ULL);

    HMODULE hRpc = LoadLibraryA("rpcrt4.dll");
    typedef HRESULT (WINAPI *ndgco_t)(const GUID *, const GUID *, void **, const P8ProxyFileInfo **, const GUID *, P8CStdPSF *);
    ndgco_t pNdrDllGco   = hRpc ? (ndgco_t)(void *)GetProcAddress(hRpc, "NdrDllGetClassObject") : NULL;
    void *pNdrStubCall2  = hRpc ? (void *)GetProcAddress(hRpc, "NdrStubCall2") : NULL;
    void *pNdrAlloc      = hRpc ? (void *)GetProcAddress(hRpc, "NdrOleAllocate") : NULL;
    void *pNdrFree       = hRpc ? (void *)GetProcAddress(hRpc, "NdrOleFree") : NULL;

    /* Set up reusable /Oicf proxy/stub */
    MIDL_STUB_DESC sdesc; memset(&sdesc, 0, sizeof sdesc);
    sdesc.pfnAllocate = (void *(WINAPI *)(size_t))pNdrAlloc;
    sdesc.pfnFree     = (void (WINAPI *)(void *))pNdrFree;
    sdesc.pFormatTypes = g_p8_oicf_types;
    sdesc.Version = 0x50002;
    sdesc.MIDLVersion = 0x801026E;
    MIDL_SERVER_INFO sinfo; memset(&sinfo, 0, sizeof sinfo);
    sinfo.pStubDesc = &sdesc;
    sinfo.ProcString = g_p8_oicf_proc;
    sinfo.FmtStringOffset = g_p8_oicf_offs;
    void *disp_tbl[4] = { NULL, NULL, NULL, pNdrStubCall2 };
    P8ProxyVtblV1 pvt; memset(&pvt, 0, sizeof pvt);
    pvt.piid = &kIID_ITestOicf;
    pvt.methods[3] = (void *)(INT_PTR)-1;
    P8StubVtbl svt; memset(&svt, 0, sizeof svt);
    svt.header.piid = &kIID_ITestOicf;
    svt.header.pServerInfo = &sinfo;
    svt.header.DispatchTableCount = 4;
    svt.header.pDispatchTable = disp_tbl;
    if (hRpc) {
        svt.Vtbl[0] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_QueryInterface");
        svt.Vtbl[1] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_AddRef");
        svt.Vtbl[2] = (void *)p8_oicf_stub_rel;
        svt.Vtbl[3] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_Connect");
        svt.Vtbl[4] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_Disconnect");
        svt.Vtbl[5] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_Invoke");
        svt.Vtbl[6] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_IsIIDSupported");
        svt.Vtbl[7] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_CountRefs");
        svt.Vtbl[8] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_DebugServerQueryInterface");
        svt.Vtbl[9] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_DebugServerRelease");
    }
    void *pvlist[1] = { &pvt };
    P8StubVtbl *svlist[1] = { &svt };
    const char *names[1] = { "P8TestOicf" };
    P8ProxyFileInfo pfi; memset(&pfi, 0, sizeof pfi);
    pfi.pProxyVtblList = pvlist; pfi.pStubVtblList = svlist; pfi.pNamesArray = names;
    pfi.TableSize = 1; pfi.TableVersion = 1;
    const P8ProxyFileInfo *pfilist[2] = { &pfi, NULL };
    memset(&g_p8_oicf_fac, 0, sizeof g_p8_oicf_fac);

    IPSFactoryBuffer *volatile oicf_psf = NULL;
    P8TestOicf oicf_srv = { &g_p8to_vtbl, 1 };
    IRpcStubBuffer *volatile oicf_stub = NULL;
    IRpcProxyBuffer *volatile oicf_pbuf = NULL;
    P8TestOicf *volatile oicf_proxy = NULL;
    P8MemChan oicf_ch = { &g_p8mc_vtbl, 1, NULL };
    if (pNdrDllGco && pNdrStubCall2 && pNdrAlloc && pNdrFree) {
        volatile DWORD exc_oicf = 0;
        SF_TRY {
            IPSFactoryBuffer *psf = NULL;
            IRpcStubBuffer *stb = NULL;
            IRpcProxyBuffer *pbf = NULL;
            P8TestOicf *prx = NULL;
            if (pNdrDllGco(&kIID_ITestOicf, &kIID_IPSFactoryBuf, (void **)&psf, pfilist, &kIID_ITestOicf, &g_p8_oicf_fac) == S_OK && psf) {
                oicf_psf = psf;
                if (IPSFactoryBuffer_CreateStub(psf, &kIID_ITestOicf, (IUnknown *)&oicf_srv, &stb) == S_OK &&
                    IPSFactoryBuffer_CreateProxy(psf, NULL, &kIID_ITestOicf, &pbf, (void **)&prx) == S_OK &&
                    stb && pbf && prx) {
                    oicf_stub = stb;
                    oicf_pbuf = pbf;
                    oicf_proxy = prx;
                    oicf_ch.stub = stb;
                    IRpcProxyBuffer_Connect(pbf, (IRpcChannelBuffer *)&oicf_ch);
                } else {
                    oicf_stub = stb;
                    oicf_pbuf = pbf;
                    oicf_proxy = prx;
                }
            }
        } SF_CATCH(exc_oicf) {
            (void)exc_oicf;
            oicf_proxy = NULL; oicf_pbuf = NULL; oicf_stub = NULL; oicf_psf = NULL;
        } SF_TRY_END;
    }

    /* PSOAInterface / PSDispatch proxy/stub pairs */
    IPSFactoryBuffer *ps_fac[2] = { NULL, NULL };
    IRpcStubBuffer   *ps_stb[2] = { NULL, NULL };
    IRpcProxyBuffer  *ps_pbf[2] = { NULL, NULL };
    IDispatch        *ps_prx[2] = { NULL, NULL };
    P8MockDisp        ps_srv[2] = { { &g_p8md_vtbl, 1 }, { &g_p8md_vtbl, 1 } };
    P8MemChan         ps_ch[2]  = { { &g_p8mc_vtbl, 1, NULL }, { &g_p8mc_vtbl, 1, NULL } };
    const GUID *ps_cls[2] = { &kCLSID_PSDispatch, &kCLSID_PSOAInterface };
    for (int i = 0; i < 2; i++) {
        if (CoGetClassObject(ps_cls[i], CLSCTX_INPROC_SERVER, NULL, &kIID_IPSFactoryBuf, (void **)&ps_fac[i]) == S_OK && ps_fac[i]) {
            if (IPSFactoryBuffer_CreateStub(ps_fac[i], &IID_IDispatch, (IUnknown *)&ps_srv[i], &ps_stb[i]) == S_OK &&
                IPSFactoryBuffer_CreateProxy(ps_fac[i], NULL, &IID_IDispatch, &ps_pbf[i], (void **)&ps_prx[i]) == S_OK &&
                ps_stb[i] && ps_pbf[i] && ps_prx[i]) {
                ps_ch[i].stub = ps_stb[i];
                IRpcProxyBuffer_Connect(ps_pbf[i], (IRpcChannelBuffer *)&ps_ch[i]);
            }
        }
    }

    /* Persistent cross-apartment MTA worker thread & server object for this seed */
    P8MockDisp x_srv = { &g_p8md_vtbl, 1 };
    P8XaptCtx xctx; memset(&xctx, 0, sizeof xctx);
    xctx.go_ev   = CreateEventW(NULL, FALSE, FALSE, NULL);
    xctx.done_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE xthr = (xctx.go_ev && xctx.done_ev) ? CreateThread(NULL, 0, p8_xapt_worker, &xctx, 0, NULL) : NULL;

    /* ROT & BindCtx slot table */
    IRunningObjectTable *rot = NULL;
    GetRunningObjectTable(0, &rot);
    DWORD rot_cookies[4] = { 0, 0, 0, 0 };
    IMoniker *rot_mks[4] = { NULL, NULL, NULL, NULL };
    SimpleUnk rot_objs[4];
    for (int i = 0; i < 4; i++) {
        rot_objs[i].unk.lpVtbl = &g_su_vtbl;
        rot_objs[i].refs = 1;
        WCHAR nm[32];
        _snwprintf(nm, 32, L"P8S4_S%llu_K%d", (unsigned long long)seed, i);
        CreateItemMoniker(L"!", nm, &rot_mks[i]);
    }

    P8RecInfo ri_fld = { { &g_p8ri_vtbl }, 1, 0 };
    P8RecInfo ri_raw = { { &g_p8ri_vtbl }, 1, 1 };

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 7u;
        if (op == 0) {
            sf_set_ctx(cfg, pool, seed, step, "oicf_add");
            LONG a = (LONG)(sf_rng_u32(&rng) & 0xFFFFu);
            LONG b = (LONG)(sf_rng_u32(&rng) & 0xFFFFu);
            P8TestOicf *prx = oicf_proxy;
            if (prx) {
                LONG sum = 0;
                volatile HRESULT hr = E_FAIL;
                volatile DWORD exc_add = 0;
                SF_TRY { hr = prx->lpVtbl->Add(prx, a, b, &sum); } SF_CATCH(exc_add) { hr = (HRESULT)exc_add; oicf_proxy = NULL; } SF_TRY_END;
                sf_log_step(cfg, pool, seed, step, "oicf_add", hr, 0, "sum=%ld", (long)sum);
            } else {
                sf_log_step(cfg, pool, seed, step, "oicf_add", E_FAIL, 0, "skip=1");
            }
        } else if (op == 1) {
            int idx = (int)(sf_rng_u32(&rng) & 1u);
            LONG arg_i4 = (LONG)(sf_rng_u32(&rng) % 1000u);
            uint32_t tag_num = sf_rng_u32(&rng) % 97u;
            sf_set_ctx(cfg, pool, seed, step, "psoa_invoke");
            if (ps_prx[idx]) {
                VARIANT av[2], rv;
                VariantInit(&av[0]); VariantInit(&av[1]); VariantInit(&rv);
                V_VT(&av[0]) = VT_I4; V_I4(&av[0]) = arg_i4;
                WCHAR tag[16]; _snwprintf(tag, 16, L"p%u", tag_num);
                V_VT(&av[1]) = VT_BSTR; V_BSTR(&av[1]) = SysAllocString(tag);
                DISPPARAMS dp = { av, NULL, 2, 0 };
                HRESULT hr = IDispatch_Invoke(ps_prx[idx], 42, &kGUID_NULL, 0, DISPATCH_METHOD, &dp, &rv, NULL, NULL);
                uint64_t h = (SUCCEEDED(hr) && V_VT(&rv) == VT_BSTR && V_BSTR(&rv)) ? hash_wstr(V_BSTR(&rv)) : 0;
                sf_log_step(cfg, pool, seed, step, "psoa_invoke", hr, 0, "ci=%d,h=%016llx", idx, (unsigned long long)h);
                VariantClear(&av[1]);
                VariantClear(&rv);
            } else {
                sf_log_step(cfg, pool, seed, step, "psoa_invoke", E_FAIL, 0, "no_proxy");
            }
        } else if (op == 2 && xthr) {
            sf_set_ctx(cfg, pool, seed, step, "xapt_marshal");
            LONG xarg = (LONG)(sf_rng_u32(&rng) % 500u);
            IStream *mstm = NULL;
            HRESULT hr = CoMarshalInterThreadInterfaceInStream(&IID_IDispatch, (IUnknown *)&x_srv, &mstm);
            if (SUCCEEDED(hr) && mstm) {
                xctx.marshal_stm = mstm;
                xctx.arg_a = xarg;
                SetEvent(xctx.go_ev);
                DWORD widx = 0;
                HRESULT whr = CoWaitForMultipleHandles(0, 5000, 1, &xctx.done_ev, &widx);
                HRESULT lhr = (whr == S_OK) ? xctx.call_hr : whr;
                uint64_t lh = (whr == S_OK) ? xctx.out_hash : 0ULL;
                sf_log_step(cfg, pool, seed, step, "xapt_marshal", lhr, 0, "h=%016llx",
                            (unsigned long long)lh);
            } else {
                sf_log_step(cfg, pool, seed, step, "xapt_marshal", hr, 0, "mfail");
            }
        } else if (op == 3) {
            sf_set_ctx(cfg, pool, seed, step, "vt_record_rt");
            ULONG fl = MAKELONG(MSHCTX_INPROC, 0);
            int mode = (int)(sf_rng_u32(&rng) % 3u);
            VARIANT v, out; VariantInit(&v); VariantInit(&out);
            P8Rec rec = { (LONG)(sf_rng_u32(&rng) & 0x7FFFFu), NULL };
            BYTE raw[16];
            for (int k = 0; k < 16; k++) raw[k] = (BYTE)(sf_rng_u32(&rng) & 0xFFu);
            uint32_t rtag = sf_rng_u32(&rng) % 999u;
            if (mode == 2) {
                V_VT(&v) = VT_RECORD; V_RECORD(&v) = raw; V_RECORDINFO(&v) = &ri_raw.iface;
            } else {
                WCHAR tb[16]; _snwprintf(tb, 16, L"r%u", rtag);
                rec.tag = SysAllocString(tb);
                V_VT(&v) = (VARTYPE)(mode == 1 ? (VT_RECORD | VT_BYREF) : VT_RECORD);
                V_RECORD(&v) = &rec; V_RECORDINFO(&v) = &ri_fld.iface;
            }
            DWORD exc = 0; volatile uint64_t h = 0; volatile int ok_eq = 0;
            BYTE * volatile buf = NULL;
            RPC_TRY {
                ULONG sz = VARIANT_UserSize(&fl, 0, &v);
                buf = (BYTE *)calloc(1, sz + 64);
                if (buf) {
                    BYTE *end = VARIANT_UserMarshal(&fl, (BYTE *)buf, &v);
                    BYTE *uend = VARIANT_UserUnmarshal(&fl, (BYTE *)buf, &out);
                    if (uend == end && V_RECORD(&out)) {
                        if (mode == 2) {
                            ok_eq = (memcmp(V_RECORD(&out), raw, 16) == 0) ? 1 : 0;
                            h = sf_hash_bytes(V_RECORD(&out), 16);
                        } else {
                            P8Rec *r2 = (P8Rec *)V_RECORD(&out);
                            ok_eq = (r2->id == rec.id && r2->tag && rec.tag && wcscmp(r2->tag, rec.tag) == 0) ? 1 : 0;
                            h = sf_hash_bytes(&r2->id, sizeof(r2->id)) ^ hash_wstr(r2->tag);
                        }
                    }
                    VARIANT_UserFree(&fl, &out);
                }
            } RPC_CATCH(exc) {
                ok_eq = 0;
                h = 0;
            } RPC_TRY_END;
            free((void *)buf);
            if (rec.tag) SysFreeString(rec.tag);
            sf_log_step(cfg, pool, seed, step, "vt_record_rt", ok_eq, 0, "m=%d,seh=0x%08lx,h=%016llx",
                        mode, (unsigned long)exc, (unsigned long long)h);
        } else if (op == 4) {
            sf_set_ctx(cfg, pool, seed, step, "sf_record_rt");
            ULONG fl = MAKELONG(MSHCTX_INPROC, 0);
            LONG id0 = (LONG)(sf_rng_u32(&rng) & 0xFFFFu);
            LONG id1 = (LONG)(sf_rng_u32(&rng) & 0xFFFFu);
            SAFEARRAYBOUND bnd = { 2, 0 };
            SAFEARRAY *psa = SafeArrayCreateEx(VT_RECORD, 1, &bnd, &ri_fld.iface);
            DWORD exc = 0; volatile int ok = 0; volatile uint64_t h = 0;
            if (psa) {
                P8Rec *el = NULL;
                if (SafeArrayAccessData(psa, (void **)&el) == S_OK && el) {
                    el[0].id = id0; el[0].tag = SysAllocString(L"a1");
                    el[1].id = id1; el[1].tag = SysAllocString(L"b2");
                    SafeArrayUnaccessData(psa);
                }
                BYTE * volatile buf = NULL;
                RPC_TRY {
                    ULONG sz = LPSAFEARRAY_UserSize(&fl, 0, &psa);
                    buf = (BYTE *)calloc(1, sz + 64);
                    if (buf) {
                        BYTE *end = LPSAFEARRAY_UserMarshal(&fl, (BYTE *)buf, &psa);
                        SAFEARRAY *pout = NULL;
                        BYTE *uend = LPSAFEARRAY_UserUnmarshal(&fl, (BYTE *)buf, &pout);
                        if (uend == end && pout) {
                            P8Rec *e2 = NULL;
                            if (SafeArrayAccessData(pout, (void **)&e2) == S_OK && e2) {
                                h = sf_hash_bytes(&e2[0].id, sizeof(LONG)) ^ (sf_hash_bytes(&e2[1].id, sizeof(LONG)) << 1);
                                ok = (e2[0].tag && wcscmp(e2[0].tag, L"a1") == 0 && e2[1].tag && wcscmp(e2[1].tag, L"b2") == 0) ? 1 : 0;
                                SafeArrayUnaccessData(pout);
                            }
                            LPSAFEARRAY_UserFree(&fl, &pout);
                        }
                    }
                } RPC_CATCH(exc) {
                    ok = 0;
                    h = 0;
                } RPC_TRY_END;
                free((void *)buf);
                SafeArrayDestroy(psa);
            }
            /* Win11 x86 raises either 0x80070057 or 0xc0000005 non-deterministically on synthetic P8RecInfo; normalize to boolean. */
            sf_log_step(cfg, pool, seed, step, "sf_record_rt", ok, 0, "seh_nz=%d,h=%016llx",
                        exc != 0 ? 1 : 0, (unsigned long long)h);
        } else if (op == 5 && rot) {
            int s = (int)(sf_rng_u32(&rng) & 3u);
            sf_set_ctx(cfg, pool, seed, step, "rot_step");
            if (rot_cookies[s] == 0 && rot_mks[s]) {
                HRESULT hr = IRunningObjectTable_Register(rot, 0, &rot_objs[s].unk, rot_mks[s], &rot_cookies[s]);
                HRESULT ir = IRunningObjectTable_IsRunning(rot, rot_mks[s]);
                sf_log_step(cfg, pool, seed, step, "rot_step", hr, 0, "op=reg,s=%d,ir=0x%lx", s, (unsigned long)ir);
            } else if (rot_cookies[s] != 0) {
                FILETIME ft = { 100 + step, 200 };
                HRESULT nt = IRunningObjectTable_NoteChangeTime(rot, rot_cookies[s], &ft);
                HRESULT rv = IRunningObjectTable_Revoke(rot, rot_cookies[s]);
                rot_cookies[s] = 0;
                HRESULT ir = rot_mks[s] ? IRunningObjectTable_IsRunning(rot, rot_mks[s]) : E_FAIL;
                sf_log_step(cfg, pool, seed, step, "rot_step", rv, 0, "op=rev,s=%d,nt=0x%lx,ir=0x%lx",
                            s, (unsigned long)nt, (unsigned long)ir);
            }
        } else {
            sf_set_ctx(cfg, pool, seed, step, "psoa_gtic");
            int idx = (int)(sf_rng_u32(&rng) & 1u);
            UINT cnt = 0;
            HRESULT hr = ps_prx[idx] ? IDispatch_GetTypeInfoCount(ps_prx[idx], &cnt) : E_FAIL;
            sf_log_step(cfg, pool, seed, step, "psoa_gtic", hr, 0, "ci=%d,cnt=%u", idx, cnt);
        }
    }

    /* Cleanup */
    for (int i = 0; i < 4; i++) {
        if (rot && rot_cookies[i]) IRunningObjectTable_Revoke(rot, rot_cookies[i]);
        if (rot_mks[i]) IMoniker_Release(rot_mks[i]);
    }
    if (rot) IRunningObjectTable_Release(rot);
    if (xthr) {
        xctx.quit = 1;
        SetEvent(xctx.go_ev);
        WaitForSingleObject(xthr, 5000);
        CloseHandle(xthr);
    }
    CoDisconnectObject((IUnknown *)&x_srv, 0);
    if (xctx.go_ev) CloseHandle(xctx.go_ev);
    if (xctx.done_ev) CloseHandle(xctx.done_ev);
    for (int i = 0; i < 2; i++) {
        if (ps_pbf[i]) { IRpcProxyBuffer_Disconnect(ps_pbf[i]); IRpcProxyBuffer_Release(ps_pbf[i]); }
        if (ps_prx[i]) IDispatch_Release(ps_prx[i]);
        if (ps_stb[i]) { IRpcStubBuffer_Disconnect(ps_stb[i]); IRpcStubBuffer_Release(ps_stb[i]); }
        if (ps_fac[i]) IPSFactoryBuffer_Release(ps_fac[i]);
    }
    {
        volatile DWORD exc_td = 0;
        IRpcProxyBuffer *pbf = oicf_pbuf;
        P8TestOicf *prx = oicf_proxy;
        IRpcStubBuffer *stb = oicf_stub;
        IPSFactoryBuffer *psf = oicf_psf;
        SF_TRY {
            if (pbf) { IRpcProxyBuffer_Disconnect(pbf); IRpcProxyBuffer_Release(pbf); }
            if (prx) prx->lpVtbl->Release(prx);
            if (stb) { IRpcStubBuffer_Disconnect(stb); IRpcStubBuffer_Release(stb); }
            if (psf) IPSFactoryBuffer_Release(psf);
        } SF_CATCH(exc_td) { (void)exc_td; } SF_TRY_END;
    }
    if (hRpc) FreeLibrary(hRpc);
    return 1;
}

typedef struct { volatile LONG stop; } P8MtCtx;

static DWORD WINAPI p8_com_rpc_mt_worker(LPVOID arg)
{
    P8MtCtx *ctx = (P8MtCtx *)arg;
    HRESULT ihr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE hmd = LoadLibraryW(L"rometadata.dll");
    typedef HRESULT (WINAPI *gd_t)(REFCLSID, REFIID, void **);
    gd_t pGD = hmd ? (gd_t)(void *)GetProcAddress(hmd, "MetaDataGetDispenser") : NULL;
    BYTE clr[4096];
    DWORD clr_sz = build_clr_dll(clr, sizeof clr, "P8MtAsm", 1, 0, 0, 0);
    IRunningObjectTable *rot = NULL;
    GetRunningObjectTable(0, &rot);
    DWORD tid = GetCurrentThreadId();
    uint32_t iter = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        /* Marshal VT_I4 / VT_BSTR under RPC_TRY (synthetic P8RecInfo faults in Win11 VARIANT_UserSize). */
        ULONG fl = MAKELONG(MSHCTX_INPROC, 0);
        VARIANT v, out; VariantInit(&v); VariantInit(&out);
        if (iter & 1u) {
            V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"P8MtVar");
        } else {
            V_VT(&v) = VT_I4; V_I4(&v) = (LONG)(0x12340000u ^ iter);
        }
        union { uint64_t align; BYTE b[1024]; } ubuf;
        DWORD exc_v = 0;
        RPC_TRY {
            ULONG sz = VARIANT_UserSize(&fl, 0, &v);
            if (sz > 0 && sz + 16 <= sizeof ubuf.b) {
                VARIANT_UserMarshal(&fl, ubuf.b, &v);
                VARIANT_UserUnmarshal(&fl, ubuf.b, &out);
                VARIANT_UserFree(&fl, &out);
            }
        } RPC_CATCH(exc_v) {
            (void)exc_v;
        } RPC_TRY_END;
        VariantClear(&v);
        if (rot && (iter & 3u) == 0) {
            WCHAR nm[32]; _snwprintf(nm, 32, L"MtRot_%lu_%u", (unsigned long)tid, iter & 7u);
            IMoniker *mk = NULL;
            if (CreateItemMoniker(L"!", nm, &mk) == S_OK && mk) {
                SimpleUnk su = { { &g_su_vtbl }, 1 };
                DWORD ck = 0;
                if (IRunningObjectTable_Register(rot, 0, &su.unk, mk, &ck) == S_OK && ck) {
                    IRunningObjectTable_IsRunning(rot, mk);
                    IRunningObjectTable_Revoke(rot, ck);
                }
                IMoniker_Release(mk);
            }
        }
        if (pGD && (iter & 7u) == 0) {
            P8MDDisp *d = NULL;
            if (pGD(&kCLSID_CorMDDisp, &kIID_IMDDispEx, (void **)&d) == S_OK && d) {
                P8MDTbl *t = NULL;
                if (d->lpVtbl->OpenScopeOnMemory(d, clr, clr_sz, 0, &kIID_IMDTables, (IUnknown **)&t) == S_OK && t) {
                    ULONG c = 0; const ULONG *toks = NULL; const char *nm = NULL;
                    t->lpVtbl->GetCodedTokenInfo(t, 64, &c, &toks, &nm);
                    t->lpVtbl->Release(t);
                }
                d->lpVtbl->Release(d);
            }
        }
        iter++;
    }
    if (rot) IRunningObjectTable_Release(rot);
    if (hmd) FreeLibrary(hmd);
    if (SUCCEEDED(ihr)) CoUninitialize();
    return 0;
}

static int run_com_rpc_stage3(sf_config_t *cfg, const WCHAR *tmp_dir)
{
    const char *pool = "com_rpc";
    build_tlb_seed(tmp_dir);

    /* Pre-marshal a valid VT_RECORD wire blob to mutate */
    ULONG fl = MAKELONG(MSHCTX_INPROC, 0);
    P8RecInfo ri_raw = { { &g_p8ri_vtbl }, 1, 1 };
    BYTE raw_in[16] = { 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F };
    VARIANT vs; VariantInit(&vs); V_VT(&vs) = VT_RECORD; V_RECORD(&vs) = raw_in; V_RECORDINFO(&vs) = &ri_raw.iface;
    BYTE wire_seed[1024]; memset(wire_seed, 0, sizeof wire_seed);
    ULONG wire_len = 0;
    {
        DWORD exc0 = 0;
        RPC_TRY {
            ULONG sz = VARIANT_UserSize(&fl, 0, &vs);
            if (sz > 0 && sz + 32 < sizeof wire_seed) {
                BYTE *end = VARIANT_UserMarshal(&fl, wire_seed, &vs);
                wire_len = (ULONG)(end - wire_seed);
            }
        } RPC_CATCH(exc0) {
            (void)exc0;
            wire_len = 0;
        } RPC_TRY_END;
    }

    HMODULE hRpc3 = LoadLibraryA("rpcrt4.dll");
    typedef HRESULT (WINAPI *gck3_t)(void **);
    typedef HRESULT (WINAPI *rck3_t)(void *);
    typedef HRESULT (WINAPI *gpfmt3_t)(void *, void *, void *, USHORT, void *, USHORT *);
    typedef HRESULT (WINAPI *ndgco3_t)(const GUID *, const GUID *, void **, const P8ProxyFileInfo **, const GUID *, P8CStdPSF *);
    gck3_t   pGCk3   = hRpc3 ? (gck3_t)(void *)GetProcAddress(hRpc3, "NdrpGetTypeGenCookie") : NULL;
    rck3_t   pRCk3   = hRpc3 ? (rck3_t)(void *)GetProcAddress(hRpc3, "NdrpReleaseTypeGenCookie") : NULL;
    gpfmt3_t pGPFmt3 = hRpc3 ? (gpfmt3_t)(void *)GetProcAddress(hRpc3, "NdrpGetProcFormatString") : NULL;
    ndgco3_t pNdrGco3 = hRpc3 ? (ndgco3_t)(void *)GetProcAddress(hRpc3, "NdrDllGetClassObject") : NULL;
    void *pStubCall3  = hRpc3 ? (void *)GetProcAddress(hRpc3, "NdrStubCall2") : NULL;
    void *pNdrAlloc3  = hRpc3 ? (void *)GetProcAddress(hRpc3, "NdrOleAllocate") : NULL;
    void *pNdrFree3   = hRpc3 ? (void *)GetProcAddress(hRpc3, "NdrOleFree") : NULL;

    BYTE clr_seed[4096];
    DWORD clr_seed_len = build_clr_dll(clr_seed, sizeof clr_seed, "P8S4MutAsm", 1, 0, 0, 0);

    HMODULE hmd = LoadLibraryW(L"rometadata.dll");
    typedef HRESULT (WINAPI *gd_t)(REFCLSID, REFIID, void **);
    gd_t pGD = hmd ? (gd_t)(void *)GetProcAddress(hmd, "MetaDataGetDispenser") : NULL;
    P8MDDisp *md_disp = NULL;
    if (pGD) pGD(&kCLSID_CorMDDisp, &kIID_IMDDispEx, (void **)&md_disp);

    /* 3A: Mutated structured blobs */
    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A010001ULL);
        uint32_t step = 8000;

        /* 3A-1: Mutated TypeLib .tlb */
        if (g_tlb_seed_len > 0) {
            BYTE buf[4096];
            memcpy(buf, g_tlb_seed_buf, g_tlb_seed_len);
            size_t mlen = sf_mutate_blob(&rng, buf, g_tlb_seed_len, sizeof buf);
            WCHAR tp[MAX_PATH];
            _snwprintf(tp, MAX_PATH, L"%ls\\mut_%u.tlb", tmp_dir, (unsigned)si);
            tp[MAX_PATH - 1] = 0;
            write_bytes_file(tp, buf, (DWORD)mlen);
            ITypeLib * volatile tl = NULL;
            volatile HRESULT hr = E_FAIL;
            volatile UINT tc = 0;
            DWORD exc_tlb = 0;
            sf_set_ctx(cfg, pool, seed, step, "mut_tlb");
            SF_TRY {
                ITypeLib *tmp = NULL;
                hr = LoadTypeLibEx(tp, REGKIND_NONE, &tmp);
                tl = tmp;
                if (SUCCEEDED(hr) && tmp) tc = ITypeLib_GetTypeInfoCount(tmp);
            } SF_CATCH(exc_tlb) {
                hr = (HRESULT)exc_tlb;
                tc = 0;
            } SF_TRY_END;
            if (tl) {
                DWORD exc_rel = 0;
                SF_TRY { ITypeLib_Release(tl); } SF_CATCH(exc_rel) { (void)exc_rel; } SF_TRY_END;
            }
            DeleteFileW(tp);
            sf_log_step(cfg, pool, seed, step++, "mut_tlb", hr, 0, "tc=%u", (unsigned)tc);
        }

        /* 3A-2: Mutated CLR metadata coded-token stream */
        if (md_disp && clr_seed_len > 0) {
            BYTE buf[4096];
            memcpy(buf, clr_seed, clr_seed_len);
            /* Focus mutations in metadata BSJB region [0x250..0x850] */
            sf_mutate_blob(&rng, buf + 0x250, 0x600, 0x600);
            P8MDTbl * volatile tbl = NULL;
            volatile HRESULT hr = E_FAIL;
            volatile ULONG ntbl = 0;
            DWORD exc_md = 0;
            sf_set_ctx(cfg, pool, seed, step, "mut_dotnet_md");
            SF_TRY {
                P8MDTbl *tmp = NULL;
                hr = md_disp->lpVtbl->OpenScopeOnMemory(md_disp, buf, clr_seed_len, 0, &kIID_IMDTables, (IUnknown **)&tmp);
                tbl = tmp;
                if (SUCCEEDED(hr) && tmp) {
                    ULONG n = 0;
                    tmp->lpVtbl->GetNumTables(tmp, &n);
                    ntbl = n;
                    ULONG ct = 0; const ULONG *toks = NULL; const char *nm = NULL;
                    tmp->lpVtbl->GetCodedTokenInfo(tmp, 64, &ct, &toks, &nm);
                }
            } SF_CATCH(exc_md) {
                hr = (HRESULT)exc_md;
                ntbl = 0;
            } SF_TRY_END;
            if (tbl) tbl->lpVtbl->Release(tbl);
            sf_log_step(cfg, pool, seed, step++, "mut_dotnet_md", hr, 0, "nt=%lu", (unsigned long)ntbl);
        }

        /* 3A-3: Mutated VARIANT_UserUnmarshal wire blob (8-byte aligned + RNG lockstep even if wire_len==0) */
        {
            union { uint64_t align; BYTE b[1088]; } ubuf;
            memset(&ubuf, 0, sizeof ubuf);
            if (wire_len > 0) memcpy(ubuf.b, wire_seed, wire_len);
            sf_mutate_blob(&rng, ubuf.b, wire_len ? wire_len : 64u, 1024);
            sf_set_ctx(cfg, pool, seed, step, "mut_ndr_var");
            if (wire_len > 0) {
                /* Bound clSize (8-byte blocks) so unmarshal cannot read past ubuf.b[1088] */
                uint32_t cl_sz = 0;
                memcpy(&cl_sz, ubuf.b, 4);
                if (cl_sz > 128u) { cl_sz = 128u; memcpy(ubuf.b, &cl_sz, 4); }
                VARIANT out; VariantInit(&out);
                DWORD exc = 0; volatile int ok = 0;
                RPC_TRY {
                    BYTE *uend = VARIANT_UserUnmarshal(&fl, ubuf.b, &out);
                    ok = (uend >= ubuf.b && uend <= ubuf.b + sizeof(ubuf.b)) ? 1 : 0;
                    if (ok) VARIANT_UserFree(&fl, &out);
                } RPC_CATCH(exc) {
                    ok = 0;
                } RPC_TRY_END;
                sf_log_step(cfg, pool, seed, step++, "mut_ndr_var", ok, 0, "seh=0x%08lx", (unsigned long)exc);
            } else {
                sf_log_step(cfg, pool, seed, step++, "mut_ndr_var", 0, 0, "skip=1");
            }
        }

        /* 3A-4: Mutated NDR /Oicf proc format string & wire message */
        if (pGCk3 && pRCk3 && pGPFmt3) {
            static const VARTYPE kVts[12] = {
                VT_I2, VT_I4, VT_R4, VT_R8, VT_BOOL, VT_UI4, VT_I8, VT_UI8,
                VT_BSTR, VT_VARIANT, VT_UNKNOWN, 0x7FFFu
            };
            void * volatile ck = NULL;
            volatile HRESULT hc = E_FAIL;
            volatile HRESULT hf = E_FAIL;
            volatile USHORT plen = 0;
            {
                DWORD exc_gc = 0;
                RPC_TRY {
                    void *tck = NULL;
                    hc = pGCk3(&tck);
                    ck = tck;
                } RPC_CATCH(exc_gc) { hc = (HRESULT)exc_gc; ck = NULL; } RPC_TRY_END;
            }
            ELEMDESC ps[3]; memset(ps, 0, sizeof ps);
            uint32_t np = 1u + (sf_rng_u32(&rng) % 3u);
            for (uint32_t k = 0; k < np; k++) {
                ps[k].tdesc.vt = kVts[sf_rng_u32(&rng) % 12u];
                ps[k].paramdesc.wParamFlags = (USHORT)((sf_rng_u32(&rng) & 1u) ? PARAMFLAG_FIN : (PARAMFLAG_FIN | PARAMFLAG_FOUT));
            }
            FUNCDESC fd; memset(&fd, 0, sizeof fd);
            fd.memid = 1; fd.lprgelemdescParam = ps; fd.cParams = (SHORT)np;
            fd.elemdescFunc.tdesc.vt = (sf_rng_u32(&rng) & 3u) ? VT_HRESULT : VT_I4;
            USHORT mnum = (USHORT)(3u + (sf_rng_u32(&rng) % 8u));
            if (SUCCEEDED(hc) && ck) {
                BYTE pfmt[160]; memset(pfmt, 0, sizeof pfmt);
                sf_set_ctx(cfg, pool, seed, step, "mut_oicf_fmt");
                DWORD exc_pf3 = 0;
                RPC_TRY {
                    USHORT pl = 0;
                    hf = pGPFmt3(ck, NULL, &fd, mnum, pfmt, &pl);
                    plen = pl;
                } RPC_CATCH(exc_pf3) {
                    hf = (HRESULT)exc_pf3;
                } RPC_TRY_END;
                {
                    DWORD exc_rc = 0;
                    RPC_TRY { pRCk3(ck); } RPC_CATCH(exc_rc) { (void)exc_rc; } RPC_TRY_END;
                }
            }
            /* Also feed mutated wire payload into /Oicf CStdStubBuffer_Invoke (guard pNdrGco3/CreateStub like Stage 2!) */
            BYTE obuf[32]; memset(obuf, 0, sizeof obuf);
            wr32_le(obuf + 0, 7); wr32_le(obuf + 4, 11);
            size_t oml = sf_mutate_blob(&rng, obuf, 8, sizeof obuf);
            volatile HRESULT hinv = E_FAIL;
            if (pNdrGco3 && pStubCall3 && pNdrAlloc3 && pNdrFree3) {
                MIDL_STUB_DESC sd3; memset(&sd3, 0, sizeof sd3);
                sd3.pfnAllocate = (void *(WINAPI *)(size_t))pNdrAlloc3;
                sd3.pfnFree = (void (WINAPI *)(void *))pNdrFree3;
                sd3.pFormatTypes = g_p8_oicf_types;
                sd3.Version = 0x50002; sd3.MIDLVersion = 0x801026E;
                MIDL_SERVER_INFO si3; memset(&si3, 0, sizeof si3);
                si3.pStubDesc = &sd3; si3.ProcString = g_p8_oicf_proc; si3.FmtStringOffset = g_p8_oicf_offs;
                void *dt3[4] = { NULL, NULL, NULL, pStubCall3 };
                P8ProxyVtblV1 pv3; memset(&pv3, 0, sizeof pv3);
                pv3.piid = &kIID_ITestOicf; pv3.methods[3] = (void *)(INT_PTR)-1;
                P8StubVtbl sv3; memset(&sv3, 0, sizeof sv3);
                sv3.header.piid = &kIID_ITestOicf; sv3.header.pServerInfo = &si3;
                sv3.header.DispatchTableCount = 4; sv3.header.pDispatchTable = dt3;
                sv3.Vtbl[0] = (void *)GetProcAddress(hRpc3, "CStdStubBuffer_QueryInterface");
                sv3.Vtbl[1] = (void *)GetProcAddress(hRpc3, "CStdStubBuffer_AddRef");
                sv3.Vtbl[2] = (void *)p8_oicf_stub_rel;
                sv3.Vtbl[3] = (void *)GetProcAddress(hRpc3, "CStdStubBuffer_Connect");
                sv3.Vtbl[4] = (void *)GetProcAddress(hRpc3, "CStdStubBuffer_Disconnect");
                sv3.Vtbl[5] = (void *)GetProcAddress(hRpc3, "CStdStubBuffer_Invoke");
                sv3.Vtbl[6] = (void *)GetProcAddress(hRpc3, "CStdStubBuffer_IsIIDSupported");
                sv3.Vtbl[7] = (void *)GetProcAddress(hRpc3, "CStdStubBuffer_CountRefs");
                sv3.Vtbl[8] = (void *)GetProcAddress(hRpc3, "CStdStubBuffer_DebugServerQueryInterface");
                sv3.Vtbl[9] = (void *)GetProcAddress(hRpc3, "CStdStubBuffer_DebugServerRelease");
                void *pvl3[1] = { &pv3 }; P8StubVtbl *svl3[1] = { &sv3 }; const char *nm3[1] = { "P8OicfMut" };
                P8ProxyFileInfo pfi3; memset(&pfi3, 0, sizeof pfi3);
                pfi3.pProxyVtblList = pvl3; pfi3.pStubVtblList = svl3; pfi3.pNamesArray = nm3;
                pfi3.TableSize = 1; pfi3.TableVersion = 1;
                const P8ProxyFileInfo *pfil3[2] = { &pfi3, NULL };
                memset(&g_p8_oicf_fac, 0, sizeof g_p8_oicf_fac);
                IPSFactoryBuffer * volatile psf3 = NULL;
                IRpcStubBuffer * volatile stb3 = NULL;
                P8TestOicf srv3 = { &g_p8to_vtbl, 1 };
                RPCOLEMESSAGE msg3; memset(&msg3, 0, sizeof msg3);
                msg3.Buffer = obuf; msg3.cbBuffer = (ULONG)oml; msg3.iMethod = 3;
                DWORD exc3 = 0;
                RPC_TRY {
                    IPSFactoryBuffer *tpsf = NULL;
                    if (pNdrGco3(&kIID_ITestOicf, &kIID_IPSFactoryBuf, (void **)&tpsf, pfil3, &kIID_ITestOicf, &g_p8_oicf_fac) == S_OK && tpsf) {
                        psf3 = tpsf;
                        IRpcStubBuffer *tstb = NULL;
                        if (IPSFactoryBuffer_CreateStub(tpsf, &kIID_ITestOicf, (IUnknown *)&srv3, &tstb) == S_OK && tstb) {
                            stb3 = tstb;
                            P8MemChan ch3 = { &g_p8mc_vtbl, 1, tstb };
                            hinv = IRpcStubBuffer_Invoke(tstb, &msg3, (IRpcChannelBuffer *)&ch3);
                        }
                    }
                } RPC_CATCH(exc3) {
                    hinv = (HRESULT)exc3;
                } RPC_TRY_END;
                if (msg3.Buffer && msg3.Buffer != obuf) CoTaskMemFree(msg3.Buffer);
                if (stb3) {
                    DWORD exc_td = 0;
                    SF_TRY { IRpcStubBuffer_Disconnect(stb3); IRpcStubBuffer_Release(stb3); } SF_CATCH(exc_td) { (void)exc_td; } SF_TRY_END;
                }
                if (psf3) {
                    DWORD exc_td = 0;
                    SF_TRY { IPSFactoryBuffer_Release(psf3); } SF_CATCH(exc_td) { (void)exc_td; } SF_TRY_END;
                }
            }
            sf_log_step(cfg, pool, seed, step++, "mut_oicf_fmt", hf, 0, "ok=%d,inv=0x%lx",
                        (plen >= 12) ? 1 : 0, (unsigned long)hinv);
        }

        /* 3A-5: Mutated PSOAInterface Invoke wire buffer */
        {
            BYTE mbuf[128]; memset(mbuf, 0, sizeof mbuf);
            wr32_le(mbuf + 0, 42);
            wr16_le(mbuf + 24, DISPATCH_METHOD);
            wr32_le(mbuf + 29, 1);
            wr16_le(mbuf + 37, VT_I4);
            size_t ml = sf_mutate_blob(&rng, mbuf, 48, sizeof mbuf);
            IPSFactoryBuffer *psf = NULL;
            if (CoGetClassObject(&kCLSID_PSDispatch, CLSCTX_INPROC_SERVER, NULL, &kIID_IPSFactoryBuf, (void **)&psf) == S_OK && psf) {
                P8MockDisp srv = { &g_p8md_vtbl, 1 };
                IRpcStubBuffer *stb = NULL;
                if (IPSFactoryBuffer_CreateStub(psf, &IID_IDispatch, (IUnknown *)&srv, &stb) == S_OK && stb) {
                    P8MemChan ch = { &g_p8mc_vtbl, 1, stb };
                    RPCOLEMESSAGE msg; memset(&msg, 0, sizeof msg);
                    msg.Buffer = mbuf; msg.cbBuffer = (ULONG)ml; msg.iMethod = 6;
                    sf_set_ctx(cfg, pool, seed, step, "mut_psoa_msg");
                    volatile HRESULT hr = E_FAIL;
                    DWORD exc_ps = 0;
                    RPC_TRY {
                        hr = IRpcStubBuffer_Invoke(stb, &msg, (IRpcChannelBuffer *)&ch);
                    } RPC_CATCH(exc_ps) {
                        hr = (HRESULT)exc_ps;
                    } RPC_TRY_END;
                    if (msg.Buffer && msg.Buffer != mbuf) CoTaskMemFree(msg.Buffer);
                    sf_log_step(cfg, pool, seed, step++, "mut_psoa_msg", hr, 0, "ml=%u", (unsigned)ml);
                    {
                        DWORD exc_td = 0;
                        SF_TRY { IRpcStubBuffer_Disconnect(stb); IRpcStubBuffer_Release(stb); } SF_CATCH(exc_td) { (void)exc_td; } SF_TRY_END;
                    }
                } else {
                    sf_log_step(cfg, pool, seed, step++, "mut_psoa_msg", E_FAIL, 0, "skip=1");
                }
                IPSFactoryBuffer_Release(psf);
            } else {
                sf_log_step(cfg, pool, seed, step++, "mut_psoa_msg", E_FAIL, 0, "skip=1");
            }
        }
    }

    if (md_disp) md_disp->lpVtbl->Release(md_disp);
    if (hmd) FreeLibrary(hmd);
    if (hRpc3) FreeLibrary(hRpc3);

    /* 3B: 150ms MT stress */
    {
        sf_set_ctx(cfg, pool, 0, 9999, "mt_stress");
        P8MtCtx mctx = { 0 };
        HANDLE ths[3] = { NULL, NULL, NULL };
        for (int i = 0; i < 3; i++) ths[i] = CreateThread(NULL, 0, p8_com_rpc_mt_worker, &mctx, 0, NULL);
        Sleep(150);
        InterlockedExchange(&mctx.stop, 1);
        for (int i = 0; i < 3; i++) {
            if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }
        }
        sf_log_step(cfg, pool, 0, 9999, "mt_stress", 0, 0, "ok=1");
    }
    return 1;
}

/* =========================================================================
 * POOL 2: ole_prop
 * Covers: ole32_ext, ole32_moniker, ole32_storage, ole32_propset, oleclip,
 *         oledrag, propsys, hlink, mlang, p123_com_classes
 * ========================================================================= */

DEF_GUID(kIID_IPropertyStore,        0x886D8EEB, 0x8CF2, 0x4446, 0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99);
DEF_GUID(kIID_INamedPropertyStore,   0x71604B0F, 0x97B0, 0x4764, 0x85,0x77,0x2F,0x13,0xE9,0x8A,0x14,0x22);
DEF_GUID(kIID_IPersistSerPropStg,    0xE318AD57, 0x0AA0, 0x450F, 0xAC,0xA5,0x6F,0xAB,0x71,0x03,0xD9,0x17);
DEF_GUID(kIID_IPropertyValue,        0x4BD682DD, 0x7554, 0x40E9, 0x9A,0x9B,0x82,0x65,0x4E,0xDE,0x7E,0x62);
DEF_GUID(kIID_IPropertyDescription,  0x6F79D558, 0x3E96, 0x4549, 0xA1,0xD1,0x7D,0x75,0xD2,0x28,0x88,0x14);
DEF_GUID(kIID_IPropertyEnumTypeList, 0xA99400F4, 0x3D84, 0x4557, 0x94,0xBA,0x12,0x42,0xFB,0x2C,0xC9,0xA6);
DEF_GUID(kCLSID_P8ParseTest,         0x77121440, 0x1111, 0x2222, 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAB);
DEF_GUID(kCLSID_PackagerMoniker,     0x00000308, 0x0000, 0x0000, 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
DEF_GUID(kCLSID_StdOleLink,          0x00000300, 0x0000, 0x0000, 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
DEF_GUID(kCLSID_XMLDocument,         0xCFC399AF, 0xD876, 0x11D0, 0x9C,0x10,0x00,0xC0,0x4F,0xC9,0x9C,0x8E);
DEF_GUID(kIID_IHlinkBrowseContext,   0x79EAC9C7, 0xBAF9, 0x11CE, 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B);
DEF_GUID(kCLSID_CMultiLanguage,      0x275C23E2, 0x3747, 0x11D0, 0x9F,0xEA,0x00,0xAA,0x00,0x3F,0x86,0x46);
DEF_GUID(kCLSID_CMLangString,        0xC04D65CF, 0xB70D, 0x11D0, 0xB1,0x88,0x00,0xAA,0x00,0x38,0xC9,0x69);
DEF_GUID(kIID_IMLangStringWStr,      0xC04D65D0, 0xB70D, 0x11D0, 0xB1,0x88,0x00,0xAA,0x00,0x38,0xC9,0x69);
DEF_GUID(kIID_IMLangLineBreak,       0xF5BE2EE1, 0xBFD7, 0x11D0, 0xB1,0x88,0x00,0xAA,0x00,0x38,0xC9,0x69);
DEF_GUID(kFMTID_P8Prop1,             0x61234567, 0x89AB, 0xCDEF, 0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xE1);
DEF_GUID(kFMTID_P8Prop2,             0x71234567, 0x89AB, 0xCDEF, 0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xE2);

typedef struct { GUID fmtid; DWORD pid; } P8PropKey;

typedef struct P8PropStore P8PropStore;
typedef struct {
    HRESULT (WINAPI *QI)(P8PropStore *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8PropStore *);
    ULONG   (WINAPI *Release)(P8PropStore *);
    HRESULT (WINAPI *GetCount)(P8PropStore *, DWORD *);
    HRESULT (WINAPI *GetAt)(P8PropStore *, DWORD, P8PropKey *);
    HRESULT (WINAPI *GetValue)(P8PropStore *, const P8PropKey *, PROPVARIANT *);
    HRESULT (WINAPI *SetValue)(P8PropStore *, const P8PropKey *, const PROPVARIANT *);
    HRESULT (WINAPI *Commit)(P8PropStore *);
} P8PropStoreVtbl;
struct P8PropStore { const P8PropStoreVtbl *lpVtbl; };

typedef struct P8NamedPS P8NamedPS;
typedef struct {
    HRESULT (WINAPI *QI)(P8NamedPS *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8NamedPS *);
    ULONG   (WINAPI *Release)(P8NamedPS *);
    HRESULT (WINAPI *GetNamedValue)(P8NamedPS *, LPCWSTR, PROPVARIANT *);
    HRESULT (WINAPI *SetNamedValue)(P8NamedPS *, LPCWSTR, const PROPVARIANT *);
    HRESULT (WINAPI *GetNameCount)(P8NamedPS *, DWORD *);
    HRESULT (WINAPI *GetNameAt)(P8NamedPS *, DWORD, BSTR *);
} P8NamedPSVtbl;
struct P8NamedPS { const P8NamedPSVtbl *lpVtbl; };

typedef struct P8SerPS P8SerPS;
typedef struct {
    HRESULT (WINAPI *QI)(P8SerPS *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8SerPS *);
    ULONG   (WINAPI *Release)(P8SerPS *);
    HRESULT (WINAPI *SetFlags)(P8SerPS *, DWORD);
    HRESULT (WINAPI *SetPropertyStorage)(P8SerPS *, const BYTE *, DWORD);
    HRESULT (WINAPI *GetPropertyStorage)(P8SerPS *, BYTE **, DWORD *);
} P8SerPSVtbl;
struct P8SerPS { const P8SerPSVtbl *lpVtbl; };

typedef struct P8PropEnumList P8PropEnumList;
typedef struct {
    HRESULT (WINAPI *QI)(P8PropEnumList *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8PropEnumList *);
    ULONG   (WINAPI *Release)(P8PropEnumList *);
    HRESULT (WINAPI *GetCount)(P8PropEnumList *, UINT *);
    HRESULT (WINAPI *GetAt)(P8PropEnumList *, UINT, REFIID, void **);
    HRESULT (WINAPI *GetConditionAt)(P8PropEnumList *, UINT, REFIID, void **);
    HRESULT (WINAPI *FindMatchingIndex)(P8PropEnumList *, const PROPVARIANT *, UINT *);
} P8PropEnumListVtbl;
struct P8PropEnumList { const P8PropEnumListVtbl *lpVtbl; };

/* IParseDisplayName mock */
typedef struct { IParseDisplayName pdn; LONG refs; int calls; } P8PdnObj;
static HRESULT WINAPI p8pdn_qi(IParseDisplayName *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IParseDisplayName)) {
        InterlockedIncrement(&((P8PdnObj *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8pdn_ar(IParseDisplayName *s) { return (ULONG)InterlockedIncrement(&((P8PdnObj *)s)->refs); }
static ULONG WINAPI p8pdn_rl(IParseDisplayName *s) { return (ULONG)InterlockedDecrement(&((P8PdnObj *)s)->refs); }
static HRESULT WINAPI p8pdn_parse(IParseDisplayName *s, IBindCtx *bc, LPOLESTR nm, ULONG *eaten, IMoniker **out)
{
    (void)bc;
    ((P8PdnObj *)s)->calls++;
    if (!nm || !eaten || !out) return E_INVALIDARG;
    *eaten = (ULONG)wcslen(nm);
    return CreateFileMoniker(nm, out);
}
static IParseDisplayNameVtbl g_p8pdn_vtbl = { p8pdn_qi, p8pdn_ar, p8pdn_rl, p8pdn_parse };

/* Partial-read 3-byte-chunk IStream wrapper for MemoryPropertyStore::Load */
typedef struct { const IStreamVtbl *lpVtbl; LONG refs; IStream *inner; } P8SlowStm;
static HRESULT WINAPI p8sl_qi(IStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStream) || IsEqualIID(r, &IID_ISequentialStream)) {
        InterlockedIncrement(&((P8SlowStm *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8sl_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((P8SlowStm *)s)->refs); }
static ULONG WINAPI p8sl_rl(IStream *s) { return (ULONG)InterlockedDecrement(&((P8SlowStm *)s)->refs); }
static HRESULT WINAPI p8sl_rd(IStream *s, void *pv, ULONG cb, ULONG *rd)
{
    return IStream_Read(((P8SlowStm *)s)->inner, pv, cb > 3 ? 3 : cb, rd);
}
static HRESULT WINAPI p8sl_wr(IStream *s, const void *pv, ULONG cb, ULONG *wr) { (void)s;(void)pv;(void)cb;(void)wr; return E_NOTIMPL; }
static HRESULT WINAPI p8sl_sk(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np) { return IStream_Seek(((P8SlowStm *)s)->inner, d, o, np); }
static HRESULT WINAPI p8sl_ss(IStream *s, ULARGE_INTEGER n) { (void)s;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI p8sl_ct(IStream *s, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)p;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI p8sl_cm(IStream *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI p8sl_rv(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI p8sl_lr(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI p8sl_ur(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI p8sl_st(IStream *s, STATSTG *st, DWORD f) { (void)s;(void)st;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI p8sl_cl(IStream *s, IStream **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static const IStreamVtbl g_p8sl_vtbl = {
    p8sl_qi, p8sl_ar, p8sl_rl, p8sl_rd, p8sl_wr, p8sl_sk, p8sl_ss, p8sl_ct, p8sl_cm, p8sl_rv, p8sl_lr, p8sl_ur, p8sl_st, p8sl_cl
};

/* Mock IMoniker for StdOleLinkObj */
typedef struct {
    const IMonikerVtbl *lpVtbl;
    LONG refs;
    IUnknown *target;
    BOOL running;
    int bind_calls;
} P8BindMk;
static HRESULT WINAPI p8bm_qi(IMoniker *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMoniker) || IsEqualIID(r, &IID_IPersistStream) || IsEqualIID(r, &IID_IPersist)) {
        InterlockedIncrement(&((P8BindMk *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8bm_ar(IMoniker *s) { return (ULONG)InterlockedIncrement(&((P8BindMk *)s)->refs); }
static ULONG WINAPI p8bm_rl(IMoniker *s) { return (ULONG)InterlockedDecrement(&((P8BindMk *)s)->refs); }
static HRESULT WINAPI p8bm_bind(IMoniker *s, IBindCtx *bc, IMoniker *l, REFIID r, void **o)
{
    (void)bc; (void)l; (void)r;
    P8BindMk *m = (P8BindMk *)s;
    m->bind_calls++;
    if (!o) return E_POINTER;
    if (!m->target) { *o = NULL; return E_FAIL; }
    IUnknown_AddRef(m->target);
    *o = m->target;
    return S_OK;
}
static HRESULT WINAPI p8bm_isrun(IMoniker *s, IBindCtx *bc, IMoniker *l, IMoniker *n)
{
    (void)bc; (void)l; (void)n;
    return ((P8BindMk *)s)->running ? S_OK : S_FALSE;
}
static HRESULT WINAPI p8bm_gclsid(IMoniker *s, CLSID *c) { (void)s; if (c) memset(c, 0, sizeof *c); return E_NOTIMPL; }
static HRESULT WINAPI p8bm_dirty(IMoniker *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI p8bm_load(IMoniker *s, IStream *p) { (void)s;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI p8bm_save(IMoniker *s, IStream *p, BOOL f) { (void)s;(void)p;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI p8bm_szmax(IMoniker *s, ULARGE_INTEGER *c) { (void)s; if (c) c->QuadPart = 0; return E_NOTIMPL; }
static HRESULT WINAPI p8bm_bstg(IMoniker *s, IBindCtx *bc, IMoniker *l, REFIID r, void **o) { (void)s;(void)bc;(void)l;(void)r; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8bm_reduce(IMoniker *s, IBindCtx *bc, DWORD h, IMoniker **l, IMoniker **r) { (void)s;(void)bc;(void)h;(void)l; if (r) *r = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8bm_compose(IMoniker *s, IMoniker *r, BOOL g, IMoniker **o) { (void)s;(void)r;(void)g; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8bm_enum(IMoniker *s, BOOL f, IEnumMoniker **o) { (void)s;(void)f; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8bm_iseq(IMoniker *s, IMoniker *o) { return (s == o) ? S_OK : S_FALSE; }
static HRESULT WINAPI p8bm_hash(IMoniker *s, DWORD *h) { (void)s; if (h) *h = 0; return E_NOTIMPL; }
static HRESULT WINAPI p8bm_time(IMoniker *s, IBindCtx *bc, IMoniker *l, FILETIME *f) { (void)s;(void)bc;(void)l;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI p8bm_inv(IMoniker *s, IMoniker **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8bm_cpfx(IMoniker *s, IMoniker *m, IMoniker **o) { (void)s;(void)m; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8bm_rel(IMoniker *s, IMoniker *m, IMoniker **o) { (void)s;(void)m; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8bm_gdn(IMoniker *s, IBindCtx *bc, IMoniker *l, LPOLESTR *o) { (void)s;(void)bc;(void)l; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8bm_pdn(IMoniker *s, IBindCtx *bc, IMoniker *l, LPOLESTR d, ULONG *e, IMoniker **o) { (void)s;(void)bc;(void)l;(void)d; if (e) *e = 0; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8bm_sys(IMoniker *s, DWORD *m) { (void)s; if (m) *m = MKSYS_NONE; return S_FALSE; }
static const IMonikerVtbl g_p8bm_vtbl = {
    p8bm_qi, p8bm_ar, p8bm_rl,
    p8bm_gclsid, p8bm_dirty, p8bm_load, p8bm_save, p8bm_szmax,
    p8bm_bind, p8bm_bstg, p8bm_reduce, p8bm_compose, p8bm_enum,
    p8bm_iseq, p8bm_hash, p8bm_isrun,
    p8bm_time, p8bm_inv, p8bm_cpfx, p8bm_rel,
    p8bm_gdn, p8bm_pdn, p8bm_sys
};

/* Clipboard / Drag IDataObject & Immediate-Cancel IDropSource / IDropTarget */
typedef struct { IDataObject iface; LONG refs; HRESULT set_hr; } P8DataObj;
static HRESULT WINAPI p8do_qi(IDataObject *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDataObject)) { InterlockedIncrement(&((P8DataObj *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8do_ar(IDataObject *s) { return (ULONG)InterlockedIncrement(&((P8DataObj *)s)->refs); }
static ULONG WINAPI p8do_rl(IDataObject *s) { return (ULONG)InterlockedDecrement(&((P8DataObj *)s)->refs); }
static HRESULT WINAPI p8do_gd(IDataObject *s, FORMATETC *f, STGMEDIUM *m) { (void)s;(void)f;(void)m; return DV_E_FORMATETC; }
static HRESULT WINAPI p8do_gdh(IDataObject *s, FORMATETC *f, STGMEDIUM *m) { (void)s;(void)f;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI p8do_qgd(IDataObject *s, FORMATETC *f) { (void)s;(void)f; return DV_E_FORMATETC; }
static HRESULT WINAPI p8do_gcf(IDataObject *s, FORMATETC *i, FORMATETC *o) { (void)s;(void)i;(void)o; return DATA_S_SAMEFORMATETC; }
static HRESULT WINAPI p8do_sd(IDataObject *s, FORMATETC *f, STGMEDIUM *m, BOOL rel)
{
    (void)f;
    P8DataObj *d = (P8DataObj *)s;
    if (SUCCEEDED(d->set_hr) && rel && m) ReleaseStgMedium(m);
    return d->set_hr;
}
static HRESULT WINAPI p8do_ef(IDataObject *s, DWORD dir, IEnumFORMATETC **o) { (void)s;(void)dir; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8do_da(IDataObject *s, FORMATETC *f, DWORD a, IAdviseSink *k, DWORD *c) { (void)s;(void)f;(void)a;(void)k;(void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI p8do_du(IDataObject *s, DWORD c) { (void)s;(void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI p8do_ea(IDataObject *s, IEnumSTATDATA **o) { (void)s; if (o) *o = NULL; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl g_p8do_vtbl = {
    p8do_qi, p8do_ar, p8do_rl, p8do_gd, p8do_gdh, p8do_qgd, p8do_gcf, p8do_sd, p8do_ef, p8do_da, p8do_du, p8do_ea
};

typedef struct { IDropSource iface; LONG refs; } P8CancelDropSrc;
static HRESULT WINAPI p8ds_qi(IDropSource *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDropSource)) { InterlockedIncrement(&((P8CancelDropSrc *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8ds_ar(IDropSource *s) { return (ULONG)InterlockedIncrement(&((P8CancelDropSrc *)s)->refs); }
static ULONG WINAPI p8ds_rl(IDropSource *s) { return (ULONG)InterlockedDecrement(&((P8CancelDropSrc *)s)->refs); }
static HRESULT WINAPI p8ds_qcd(IDropSource *s, BOOL esc, DWORD ks) { (void)s;(void)esc;(void)ks; return DRAGDROP_S_CANCEL; }
static HRESULT WINAPI p8ds_gf(IDropSource *s, DWORD eff) { (void)s;(void)eff; return DRAGDROP_S_USEDEFAULTCURSORS; }
static IDropSourceVtbl g_p8ds_vtbl = { p8ds_qi, p8ds_ar, p8ds_rl, p8ds_qcd, p8ds_gf };

typedef struct { IDropTarget iface; LONG refs; } P8DropTgt;
static HRESULT WINAPI p8dt_qi(IDropTarget *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDropTarget)) { InterlockedIncrement(&((P8DropTgt *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8dt_ar(IDropTarget *s) { return (ULONG)InterlockedIncrement(&((P8DropTgt *)s)->refs); }
static ULONG WINAPI p8dt_rl(IDropTarget *s) { return (ULONG)InterlockedDecrement(&((P8DropTgt *)s)->refs); }
static HRESULT WINAPI p8dt_en(IDropTarget *s, IDataObject *d, DWORD k, POINTL p, DWORD *e) { (void)s;(void)d;(void)k;(void)p; if (e) *e = DROPEFFECT_NONE; return S_OK; }
static HRESULT WINAPI p8dt_ov(IDropTarget *s, DWORD k, POINTL p, DWORD *e) { (void)s;(void)k;(void)p; if (e) *e = DROPEFFECT_NONE; return S_OK; }
static HRESULT WINAPI p8dt_lv(IDropTarget *s) { (void)s; return S_OK; }
static HRESULT WINAPI p8dt_dr(IDropTarget *s, IDataObject *d, DWORD k, POINTL p, DWORD *e) { (void)s;(void)d;(void)k;(void)p; if (e) *e = DROPEFFECT_NONE; return S_OK; }
static IDropTargetVtbl g_p8dt_vtbl = { p8dt_qi, p8dt_ar, p8dt_rl, p8dt_en, p8dt_ov, p8dt_lv, p8dt_dr };

/* Hlink C vtables */
typedef struct { ULONG cbSize; DWORD grfHLBWIF; RECT rcFramePos; RECT rcDocPos; ULONG uDockType; RECT rcTbPos; } P8HlbwInfo;
typedef struct { ULONG uHLID; WCHAR *pwzFriendlyName; } P8HlItem;
typedef struct P8EnumHl P8EnumHl;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8EnumHl *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8EnumHl *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8EnumHl *);
    HRESULT (STDMETHODCALLTYPE *Next)(P8EnumHl *, ULONG, P8HlItem *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *Skip)(P8EnumHl *, ULONG);
    HRESULT (STDMETHODCALLTYPE *Reset)(P8EnumHl *);
    HRESULT (STDMETHODCALLTYPE *Clone)(P8EnumHl *, P8EnumHl **);
} P8EnumHlVtbl;
struct P8EnumHl { const P8EnumHlVtbl *lpVtbl; };

typedef struct P8HlinkBC P8HlinkBC;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8HlinkBC *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8HlinkBC *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8HlinkBC *);
    HRESULT (STDMETHODCALLTYPE *Register)(P8HlinkBC *, DWORD, IUnknown *, IMoniker *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetObject)(P8HlinkBC *, IMoniker *, BOOL, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *Revoke)(P8HlinkBC *, DWORD);
    HRESULT (STDMETHODCALLTYPE *SetBrowseWindowInfo)(P8HlinkBC *, P8HlbwInfo *);
    HRESULT (STDMETHODCALLTYPE *GetBrowseWindowInfo)(P8HlinkBC *, P8HlbwInfo *);
    HRESULT (STDMETHODCALLTYPE *SetInitialHlink)(P8HlinkBC *, IMoniker *, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *OnNavigateHlink)(P8HlinkBC *, DWORD, IMoniker *, LPCWSTR, LPCWSTR, ULONG *);
    HRESULT (STDMETHODCALLTYPE *UpdateHlink)(P8HlinkBC *, ULONG, IMoniker *, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *EnumNavigationStack)(P8HlinkBC *, DWORD, DWORD, P8EnumHl **);
    HRESULT (STDMETHODCALLTYPE *QueryHlink)(P8HlinkBC *, DWORD, ULONG);
    HRESULT (STDMETHODCALLTYPE *GetHlink)(P8HlinkBC *, ULONG, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *SetCurrentHlink)(P8HlinkBC *, ULONG);
} P8HlinkBCVtbl;
struct P8HlinkBC { const P8HlinkBCVtbl *lpVtbl; };

/* MLang C vtables */
typedef struct P8MLStrW P8MLStrW;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8MLStrW *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8MLStrW *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8MLStrW *);
    HRESULT (STDMETHODCALLTYPE *Sync)(P8MLStrW *, BOOL);
    HRESULT (STDMETHODCALLTYPE *GetLength)(P8MLStrW *, LONG *);
    HRESULT (STDMETHODCALLTYPE *SetMLStr)(P8MLStrW *, LONG, LONG, IUnknown *, LONG, LONG);
    HRESULT (STDMETHODCALLTYPE *GetMLStr)(P8MLStrW *, LONG, LONG, IUnknown *, DWORD, const GUID *, IUnknown **, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *SetWStr)(P8MLStrW *, LONG, LONG, const WCHAR *, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *SetStrBufW)(P8MLStrW *, LONG, LONG, IUnknown *, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *GetWStr)(P8MLStrW *, LONG, LONG, WCHAR *, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *GetStrBufW)(P8MLStrW *, LONG, LONG, IUnknown **, LONG *);
    HRESULT (STDMETHODCALLTYPE *LockWStr)(P8MLStrW *, LONG, LONG, LONG, LONG, WCHAR **, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *UnlockWStr)(P8MLStrW *, const WCHAR *, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *SetLocale)(P8MLStrW *, LONG, LONG, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetLocale)(P8MLStrW *, LONG, LONG, DWORD *, LONG *, LONG *);
} P8MLStrWVtbl;
struct P8MLStrW { const P8MLStrWVtbl *lpVtbl; };

typedef struct P8MLBreak P8MLBreak;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8MLBreak *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8MLBreak *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8MLBreak *);
    HRESULT (STDMETHODCALLTYPE *BreakLineML)(P8MLBreak *, IUnknown *, LONG, LONG, LONG, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *BreakLineW)(P8MLBreak *, DWORD, const WCHAR *, LONG, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *BreakLineA)(P8MLBreak *, DWORD, UINT, const char *, LONG, LONG, LONG *, LONG *);
} P8MLBreakVtbl;
struct P8MLBreak { const P8MLBreakVtbl *lpVtbl; };

/* Deterministic minimal 1536-byte CFB (header + FAT + Dir) for Stage 3A */
static DWORD build_min_cfb(BYTE *buf, DWORD cap)
{
    if (cap < 1536) return 0;
    memset(buf, 0, 1536);
    /* Sector -1: CFB header */
    static const BYTE sig[8] = { 0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1 };
    memcpy(buf, sig, 8);
    wr16_le(buf + 24, 0x003Eu); /* minor */
    wr16_le(buf + 26, 0x0003u); /* major v3 */
    wr16_le(buf + 28, 0xFFFEu); /* byte order */
    wr16_le(buf + 30, 9u);      /* sector shift 512 */
    wr16_le(buf + 32, 6u);      /* mini sector shift 64 */
    wr32_le(buf + 44, 1u);      /* num FAT sectors */
    wr32_le(buf + 48, 1u);      /* first dir sector */
    wr32_le(buf + 56, 4096u);   /* mini cutoff */
    wr32_le(buf + 60, 0xFFFFFFFEu); /* first mini FAT = ENDOFCHAIN */
    wr32_le(buf + 68, 0xFFFFFFFEu); /* first DIFAT = ENDOFCHAIN */
    wr32_le(buf + 76, 0u);      /* DIFAT[0] = sector 0 */
    for (int i = 1; i < 109; i++) wr32_le(buf + 76 + i * 4, 0xFFFFFFFFu);
    /* Sector 0: FAT */
    BYTE *fat = buf + 512;
    wr32_le(fat + 0, 0xFFFFFFFDu); /* FATSECT */
    wr32_le(fat + 4, 0xFFFFFFFEu); /* ENDOFCHAIN (dir) */
    for (int i = 2; i < 128; i++) wr32_le(fat + i * 4, 0xFFFFFFFFu);
    /* Sector 1: Directory (Root Entry) */
    BYTE *dir = buf + 1024;
    static const WCHAR root_nm[] = L"Root Entry";
    memcpy(dir, root_nm, sizeof root_nm);
    wr16_le(dir + 64, (uint16_t)sizeof(root_nm));
    dir[66] = 5; /* Root Storage */
    dir[67] = 1; /* Black */
    wr32_le(dir + 68, 0xFFFFFFFFu);
    wr32_le(dir + 72, 0xFFFFFFFFu);
    wr32_le(dir + 76, 0xFFFFFFFFu);
    wr32_le(dir + 116, 0xFFFFFFFEu);
    return 1536u;
}

static int run_ole_prop_stage1(sf_config_t *cfg, const WCHAR *tmp_dir)
{
    const char *pool = "ole_prop";
    uint32_t step = 0;

    /* 1. PropVariantClear(VT_ILLEGAL) & PropVariantCopy(VT_ILLEGAL) */
    {
        PROPVARIANT pv, dst;
        PropVariantInit(&pv); PropVariantInit(&dst);
        pv.vt = VT_ILLEGAL;
        HRESULT hcp = PropVariantCopy(&dst, &pv);
        HRESULT hcl = PropVariantClear(&pv);
        PROPVARIANT bad; PropVariantInit(&bad); bad.vt = 0x1234;
        HRESULT hbad = PropVariantClear(&bad);
        sf_log_step(cfg, pool, 0, step++, "pv_clear_illegal", hcl, 0,
                    "cp=0x%lx,vt=%u,bad=0x%lx", (unsigned long)hcp, (unsigned)pv.vt, (unsigned long)hbad);
    }

    /* 2. PropVariantToWinRTPropertyValue & WinRTPropertyValueToPropVariant + PSGetImageReferenceForValue + GetConditionAt */
    {
        HMODULE hps = LoadLibraryA("propsys.dll");
        typedef HRESULT (WINAPI *pv2wr_t)(const PROPVARIANT *, REFIID, void **);
        typedef HRESULT (WINAPI *wr2pv_t)(IUnknown *, PROPVARIANT *);
        typedef HRESULT (WINAPI *imgref_t)(const P8PropKey *, const PROPVARIANT *, WCHAR **);
        typedef HRESULT (WINAPI *pdesc_t)(LPCWSTR, REFIID, void **);
        pv2wr_t  pPv2Wr = hps ? (pv2wr_t)(void *)GetProcAddress(hps, "PropVariantToWinRTPropertyValue") : NULL;
        wr2pv_t  pWr2Pv = hps ? (wr2pv_t)(void *)GetProcAddress(hps, "WinRTPropertyValueToPropVariant") : NULL;
        imgref_t pImg   = hps ? (imgref_t)(void *)GetProcAddress(hps, "PSGetImageReferenceForValue") : NULL;
        pdesc_t  pDesc  = hps ? (pdesc_t)(void *)GetProcAddress(hps, "PSGetPropertyDescriptionByName") : NULL;

        if (pPv2Wr && pWr2Pv) {
            PROPVARIANT pv_e, pv_o; PropVariantInit(&pv_e); PropVariantInit(&pv_o); pv_o.vt = VT_UI4;
            volatile HRESULT h_null = E_FAIL, h_emp = E_FAIL, h_bad = E_FAIL;
            DWORD exc_pv = 0;
            SF_TRY { h_null = pWr2Pv(NULL, &pv_o); } SF_CATCH(exc_pv) { h_null = (HRESULT)exc_pv; } SF_TRY_END;
            IUnknown * volatile wr_e = (IUnknown *)(uintptr_t)1;
            SF_TRY {
                IUnknown *tmp = (IUnknown *)(uintptr_t)1;
                h_emp = pPv2Wr(&pv_e, &kIID_IPropertyValue, (void **)&tmp);
                wr_e = tmp;
            } SF_CATCH(exc_pv) { h_emp = (HRESULT)exc_pv; wr_e = NULL; } SF_TRY_END;
            if (SUCCEEDED(h_emp) && wr_e && wr_e != (IUnknown *)(uintptr_t)1) IUnknown_Release(wr_e);
            SF_TRY {
                IUnknown *tmp_b = NULL;
                h_bad = pPv2Wr(NULL, &kIID_IPropertyValue, (void **)&tmp_b);
            } SF_CATCH(exc_pv) { h_bad = (HRESULT)exc_pv; } SF_TRY_END;

            PROPVARIANT pv_u, pv_u2; PropVariantInit(&pv_u); PropVariantInit(&pv_u2);
            pv_u.vt = VT_UI4; pv_u.ulVal = 0xCAFEBABEu;
            IUnknown *wr = NULL;
            HRESULT h_u1 = pPv2Wr(&pv_u, &kIID_IPropertyValue, (void **)&wr);
            HRESULT h_u2 = (SUCCEEDED(h_u1) && wr) ? pWr2Pv(wr, &pv_u2) : E_FAIL;
            if (wr) IUnknown_Release(wr);

            PROPVARIANT pv_s, pv_s2; PropVariantInit(&pv_s); PropVariantInit(&pv_s2);
            pv_s.vt = VT_LPWSTR; pv_s.pwszVal = (LPWSTR)L"P8WinRTProp";
            wr = NULL;
            HRESULT h_s1 = pPv2Wr(&pv_s, &kIID_IPropertyValue, (void **)&wr);
            HRESULT h_s2 = (SUCCEEDED(h_s1) && wr) ? pWr2Pv(wr, &pv_s2) : E_FAIL;
            uint64_t sh = (SUCCEEDED(h_s2) && pv_s2.vt == VT_LPWSTR) ? hash_wstr(pv_s2.pwszVal) : 0;
            PropVariantClear(&pv_s2);
            if (wr) IUnknown_Release(wr);

            ULONG vvals[3] = { 10, 20, 30 };
            PROPVARIANT pv_v, pv_v2; PropVariantInit(&pv_v); PropVariantInit(&pv_v2);
            pv_v.vt = VT_VECTOR | VT_UI4; pv_v.caul.cElems = 3; pv_v.caul.pElems = vvals;
            wr = NULL;
            HRESULT h_v1 = pPv2Wr(&pv_v, &kIID_IPropertyValue, (void **)&wr);
            HRESULT h_v2 = (SUCCEEDED(h_v1) && wr) ? pWr2Pv(wr, &pv_v2) : E_FAIL;
            uint64_t vh = (SUCCEEDED(h_v2) && pv_v2.vt == (VT_VECTOR | VT_UI4) && pv_v2.caul.pElems)
                        ? sf_hash_bytes(pv_v2.caul.pElems, pv_v2.caul.cElems * sizeof(ULONG)) : 0;
            PropVariantClear(&pv_v2);
            if (wr) IUnknown_Release(wr);

            sf_log_step(cfg, pool, 0, step++, "pv_winrt_bridge", h_u2, 0,
                        "n=0x%lx,e=0x%lx,en=%d,b=0x%lx,u=%d,s2=0x%lx,sh=%016llx,v2=0x%lx,vh=%016llx",
                        (unsigned long)h_null, (unsigned long)h_emp, wr_e == NULL ? 1 : 0,
                        (unsigned long)h_bad, (pv_u2.vt == VT_UI4 && pv_u2.ulVal == 0xCAFEBABEu) ? 1 : 0,
                        (unsigned long)h_s2, (unsigned long long)sh,
                        (unsigned long)h_v2, (unsigned long long)vh);
        }

        if (pImg) {
            P8PropKey pk = { kFMTID_P8Prop1, 2 };
            PROPVARIANT pv; PropVariantInit(&pv); pv.vt = VT_UI4; pv.ulVal = 50;
            WCHAR *res = (WCHAR *)(uintptr_t)1;
            HRESULT h1 = pImg(&pk, &pv, &res);
            if (SUCCEEDED(h1) && res) CoTaskMemFree(res);
            volatile HRESULT h2 = E_FAIL, h3 = E_FAIL;
            DWORD exc_im = 0;
            SF_TRY { h2 = pImg(&pk, &pv, NULL); } SF_CATCH(exc_im) { h2 = (HRESULT)exc_im; } SF_TRY_END;
            SF_TRY { h3 = pImg(NULL, &pv, &res); } SF_CATCH(exc_im) { h3 = (HRESULT)exc_im; } SF_TRY_END;
            sf_log_step(cfg, pool, 0, step++, "ps_img_ref", h1, 0, "null_out=0x%lx,null_pk=0x%lx",
                        (unsigned long)h2, (unsigned long)h3);
        }

        if (pDesc) {
            void *pd = NULL;
            HRESULT hd = pDesc(L"System.Rating", &kIID_IPropertyDescription, &pd);
            HRESULT hcond = E_FAIL, hcond_oob = E_FAIL, hcond_null = E_FAIL;
            UINT ecnt = 0;
            if (SUCCEEDED(hd) && pd) {
                /* IPropertyDescription::GetEnumTypeList is vtable slot 20 */
                typedef HRESULT (WINAPI *getl_t)(void *, REFIID, void **);
                P8PropEnumList *el = NULL;
                HRESULT hgl = ((getl_t)(*(void ***)pd)[20])(pd, &kIID_IPropertyEnumTypeList, (void **)&el);
                if (SUCCEEDED(hgl) && el) {
                    el->lpVtbl->GetCount(el, &ecnt);
                    void *cond = (void *)(uintptr_t)1;
                    hcond = el->lpVtbl->GetConditionAt(el, 0, &IID_IUnknown, &cond);
                    if (SUCCEEDED(hcond) && cond) IUnknown_Release((IUnknown *)cond);
                    hcond_oob = el->lpVtbl->GetConditionAt(el, 999, &IID_IUnknown, &cond);
                    {
                        volatile HRESULT hn = E_FAIL;
                        DWORD exc_gc = 0;
                        SF_TRY { hn = el->lpVtbl->GetConditionAt(el, 0, &IID_IUnknown, NULL); } SF_CATCH(exc_gc) { hn = (HRESULT)exc_gc; } SF_TRY_END;
                        hcond_null = hn;
                    }
                    el->lpVtbl->Release(el);
                }
                IUnknown_Release((IUnknown *)pd);
            }
            sf_log_step(cfg, pool, 0, step++, "prop_enum_cond", hcond, 0,
                        "hd=0x%lx,c=%u,oob=0x%lx,np=0x%lx",
                        (unsigned long)hd, ecnt, (unsigned long)hcond_oob, (unsigned long)hcond_null);
        }
        if (hps) FreeLibrary(hps);
    }

    /* 3. ClassMoniker / ObjrefMoniker / FileMoniker::RelativePathTo / Composite Enum::Clone */
    {
        IBindCtx *bc = NULL;
        CreateBindCtx(0, &bc);
        P8PdnObj pdn = { { &g_p8pdn_vtbl }, 1, 0 };
        DWORD reg = 0;
        CoRegisterClassObject(&kCLSID_P8ParseTest, (IUnknown *)&pdn.pdn, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
        IMoniker *cm = NULL;
        HRESULT hcm = CreateClassMoniker(&kCLSID_P8ParseTest, &cm);
        HRESULT hir = E_FAIL, hpd = E_FAIL;
        ULONG eaten = 0;
        if (SUCCEEDED(hcm) && cm && bc) {
            hir = IMoniker_IsRunning(cm, bc, NULL, NULL);
            IMoniker *out = NULL;
            hpd = IMoniker_ParseDisplayName(cm, bc, NULL, (LPOLESTR)L"item_p8", &eaten, &out);
            if (out) IMoniker_Release(out);
            IMoniker_Release(cm);
        }
        if (reg) CoRevokeClassObject(reg);
        sf_log_step(cfg, pool, 0, step++, "class_moniker", hpd, 0, "ir=0x%lx,e=%lu,c=%d",
                    (unsigned long)hir, (unsigned long)eaten, pdn.calls);

        /* FileMoniker::RelativePathTo */
        IMoniker *a = NULL, *b = NULL, *rel = NULL;
        CreateFileMoniker(L"a\\b", &a);
        CreateFileMoniker(L"..\\c", &b);
        HRESULT hr1 = (a && b) ? IMoniker_RelativePathTo(a, b, &rel) : E_FAIL;
        uint64_t rh = 0;
        if (SUCCEEDED(hr1) && rel && bc) {
            LPOLESTR dn = NULL;
            if (IMoniker_GetDisplayName(rel, bc, NULL, &dn) == S_OK && dn) {
                rh = hash_wstr(dn);
                CoTaskMemFree(dn);
            }
            IMoniker_Release(rel);
        }
        if (a) IMoniker_Release(a);
        if (b) IMoniker_Release(b);

        /* GenericComposite Enum::Clone -> E_NOTIMPL */
        IMoniker *m1 = NULL, *m2 = NULL, *gc = NULL;
        CreateItemMoniker(L"!", L"p1", &m1);
        CreateItemMoniker(L"!", L"p2", &m2);
        HRESULT hcl = E_FAIL;
        if (m1 && m2 && CreateGenericComposite(m1, m2, &gc) == S_OK && gc) {
            IEnumMoniker *em = NULL;
            if (IMoniker_Enum(gc, TRUE, &em) == S_OK && em) {
                IEnumMoniker *cl = (IEnumMoniker *)(uintptr_t)1;
                hcl = IEnumMoniker_Clone(em, &cl);
                if (SUCCEEDED(hcl) && cl) IEnumMoniker_Release(cl);
                IEnumMoniker_Release(em);
            }
            IMoniker_Release(gc);
        }
        if (m1) IMoniker_Release(m1);
        if (m2) IMoniker_Release(m2);
        if (bc) IBindCtx_Release(bc);
        sf_log_step(cfg, pool, 0, step++, "file_mk_rel_clone", hr1, 0, "rh=%016llx,cl=0x%lx",
                    (unsigned long long)rh, (unsigned long)hcl);
    }

    /* 4. Hlink special reference & XmlDocument::GetSizeMax */
    {
        HMODULE hhl = LoadLibraryW(L"hlink.dll");
        typedef HRESULT (WINAPI *gs_t)(ULONG, LPWSTR *);
        typedef HRESULT (WINAPI *ss_t)(ULONG, LPCWSTR);
        gs_t pGS = hhl ? (gs_t)(void *)GetProcAddress(hhl, "HlinkGetSpecialReference") : NULL;
        ss_t pSS = hhl ? (ss_t)(void *)GetProcAddress(hhl, "HlinkSetSpecialReference") : NULL;
        if (pGS && pSS) {
            WCHAR *out = (WCHAR *)(uintptr_t)1;
            HRESULT hg = pGS(2, &out);
            if (SUCCEEDED(hg) && out) CoTaskMemFree(out);
            HRESULT hs = pSS(2, L"C:\\P8Hist");
            sf_log_step(cfg, pool, 0, step++, "hlink_spec_ref", hg, 0, "set=0x%lx", (unsigned long)hs);
        }
        if (hhl) FreeLibrary(hhl);

        IPersistStreamInit *xpsi = NULL;
        HRESULT hx = CoCreateInstance(&kCLSID_XMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStreamInit, (void **)&xpsi);
        HRESULT hsz = E_FAIL;
        if (SUCCEEDED(hx) && xpsi) {
            ULARGE_INTEGER sz = { 0 };
            hsz = IPersistStreamInit_GetSizeMax(xpsi, &sz);
            IPersistStreamInit_Release(xpsi);
        }
        sf_log_step(cfg, pool, 0, step++, "xmldoc_szmax", hsz, 0, "co=0x%lx", (unsigned long)hx);
    }

    /* 5. IPropertyStorage::SetTimes (simple, non-simple, RO, reverted) */
    {
        WCHAR stgp[MAX_PATH];
        _snwprintf(stgp, MAX_PATH, L"%ls\\p8s4_ps_s1.stg", tmp_dir);
        stgp[MAX_PATH - 1] = 0;
        IStorage *stg = NULL;
        HRESULT hr = StgCreateDocfile(stgp, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, 0, &stg);
        if (SUCCEEDED(hr) && stg) {
            IPropertySetStorage *pss = NULL;
            if (IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss) == S_OK && pss) {
                FILETIME ct = { 0x11111111u, 0x01D90001u };
                FILETIME at = { 0x22222222u, 0x01D90002u };
                FILETIME mt = { 0x33333333u, 0x01D90003u };
                IPropertyStorage *ps = NULL;
                HRESULT hc = pss->lpVtbl->Create(pss, &kFMTID_P8Prop1, NULL, PROPSETFLAG_DEFAULT,
                                                 STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
                HRESULT hst = E_FAIL, hstat = E_FAIL;
                int tm_ok = 0;
                if (SUCCEEDED(hc) && ps) {
                    hst = ps->lpVtbl->SetTimes(ps, &ct, &at, &mt);
                    STATPROPSETSTG sp; memset(&sp, 0, sizeof sp);
                    hstat = ps->lpVtbl->Stat(ps, &sp);
                    tm_ok = (sp.ctime.dwLowDateTime == ct.dwLowDateTime &&
                             sp.mtime.dwLowDateTime == mt.dwLowDateTime) ? 1 : 0;
                    ps->lpVtbl->Commit(ps, STGC_DEFAULT);
                    ps->lpVtbl->Release(ps);
                }
                /* Also test non-simple property set SetTimes */
                IPropertyStorage *ps_ns = NULL;
                if (pss->lpVtbl->Create(pss, &kFMTID_P8Prop2, NULL, PROPSETFLAG_NONSIMPLE,
                                        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps_ns) == S_OK && ps_ns) {
                    ps_ns->lpVtbl->SetTimes(ps_ns, &ct, &at, &mt);
                    ps_ns->lpVtbl->Commit(ps_ns, STGC_DEFAULT);
                    ps_ns->lpVtbl->Release(ps_ns);
                }
                IStorage_Commit(stg, STGC_DEFAULT);
                /* Open RO and test SetTimes -> STG_E_ACCESSDENIED; then Revert parent -> STG_E_REVERTED */
                IPropertyStorage *ps_ro = NULL, *ps_rev = NULL;
                HRESULT hro = E_FAIL, hrev = E_FAIL;
                if (pss->lpVtbl->Open(pss, &kFMTID_P8Prop1, STGM_READ | STGM_SHARE_EXCLUSIVE, &ps_ro) == S_OK && ps_ro) {
                    hro = ps_ro->lpVtbl->SetTimes(ps_ro, &ct, &at, &mt);
                    ps_ro->lpVtbl->Release(ps_ro);
                }
                if (pss->lpVtbl->Open(pss, &kFMTID_P8Prop1, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps_rev) == S_OK && ps_rev) {
                    IStorage_Revert(stg);
                    hrev = ps_rev->lpVtbl->SetTimes(ps_rev, &ct, &at, &mt);
                    ps_rev->lpVtbl->Release(ps_rev);
                }
                pss->lpVtbl->Release(pss);
                sf_log_step(cfg, pool, 0, step++, "propset_settimes", hst, 0,
                            "st=0x%lx,ok=%d,ro=0x%lx,rev=0x%lx",
                            (unsigned long)hstat, tm_ok, (unsigned long)hro, (unsigned long)hrev);
            }
            IStorage_Release(stg);
        }
        DeleteFileW(stgp);
    }

    return 1;
}

static int run_ole_prop_stage2_seed(sf_config_t *cfg, uint64_t seed, const WCHAR *tmp_dir)
{
    const char *pool = "ole_prop";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x01E00002ULL);

    HMODULE hps = LoadLibraryA("propsys.dll");
    typedef HRESULT (WINAPI *cmps_t)(REFIID, void **);
    cmps_t pCreateMps = hps ? (cmps_t)(void *)GetProcAddress(hps, "PSCreateMemoryPropertyStore") : NULL;
    HMODULE hhl = LoadLibraryW(L"hlink.dll");
    typedef HRESULT (WINAPI *cbc_t)(IUnknown *, REFIID, void **);
    cbc_t pCreateBC = hhl ? (cbc_t)(void *)GetProcAddress(hhl, "HlinkCreateBrowseContext") : NULL;
    HMODULE hum = LoadLibraryW(L"urlmon.dll");
    typedef HRESULT (WINAPI *cum_t)(IMoniker *, LPCWSTR, IMoniker **, DWORD);
    cum_t pCreateUrlMk = hum ? (cum_t)(void *)GetProcAddress(hum, "CreateURLMonikerEx") : NULL;

    /* Per-seed transacted CFB storage */
    WCHAR stgp[MAX_PATH];
    _snwprintf(stgp, MAX_PATH, L"%ls\\p8_s2_%llu.stg", tmp_dir, (unsigned long long)seed);
    stgp[MAX_PATH - 1] = 0;
    IStorage *stg = NULL;
    StgCreateDocfile(stgp, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, 0, &stg);
    IStream *cfb_s[2] = { NULL, NULL };

    P8PropStore *mps = NULL;
    if (pCreateMps) pCreateMps(&kIID_IPropertyStore, (void **)&mps);

    IOleLink *link = NULL;
    CoCreateInstance(&kCLSID_StdOleLink, NULL, CLSCTX_INPROC_SERVER, &IID_IOleLink, (void **)&link);
    SimpleUnk link_tgt = { { &g_su_vtbl }, 1 };
    P8BindMk  link_mk  = { &g_p8bm_vtbl, 1, &link_tgt.unk, TRUE, 0 };

    P8MLStrW *ml1 = NULL, *ml2 = NULL;
    P8MLBreak *mlbrk = NULL;
    CoCreateInstance(&kCLSID_CMLangString, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangStringWStr, (void **)&ml1);
    CoCreateInstance(&kCLSID_CMLangString, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangStringWStr, (void **)&ml2);
    CoCreateInstance(&kCLSID_CMultiLanguage, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangLineBreak, (void **)&mlbrk);

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 7u;
        if (op == 0 && stg) {
            sf_set_ctx(cfg, pool, seed, step, "cfb_revert");
            int s = (int)(sf_rng_u32(&rng) & 1u);
            WCHAR sn[16]; _snwprintf(sn, 16, L"st%d", s);
            if (!cfb_s[s]) {
                HRESULT hr = IStorage_CreateStream(stg, sn, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &cfb_s[s]);
                ULONG wr = 0;
                if (SUCCEEDED(hr) && cfb_s[s]) IStream_Write(cfb_s[s], "abc123", 6, &wr);
                if (s == 0) IStorage_Commit(stg, STGC_DEFAULT);
                sf_log_step(cfg, pool, seed, step, "cfb_revert", hr, 0, "op=new,s=%d,wr=%lu", s, (unsigned long)wr);
            } else {
                if (s == 1) IStorage_Revert(stg);
                HRESULT hr = IStream_Revert(cfb_s[s]);
                IStream_Release(cfb_s[s]); cfb_s[s] = NULL;
                sf_log_step(cfg, pool, seed, step, "cfb_revert", hr, 0, "op=rev,s=%d", s);
            }
        } else if (op == 1 && mps) {
            sf_set_ctx(cfg, pool, seed, step, "mps_persist");
            P8PropKey pk = { kFMTID_P8Prop1, 2u + (sf_rng_u32(&rng) % 4u) };
            PROPVARIANT v; PropVariantInit(&v);
            v.vt = VT_UI4; v.ulVal = sf_rng_u32(&rng);
            HRESULT hs = mps->lpVtbl->SetValue(mps, &pk, &v);
            P8NamedPS *nps = NULL;
            if (mps->lpVtbl->QI(mps, &kIID_INamedPropertyStore, (void **)&nps) == S_OK && nps) {
                PROPVARIANT nv; PropVariantInit(&nv); nv.vt = VT_LPWSTR; nv.pwszVal = (LPWSTR)L"NamedP8";
                nps->lpVtbl->SetNamedValue(nps, L"K", &nv);
                nps->lpVtbl->Release(nps);
            }
            IPersistStream *pstm = NULL;
            HRESULT hld = E_FAIL; uint64_t gh = 0;
            if (mps->lpVtbl->QI(mps, &IID_IPersistStream, (void **)&pstm) == S_OK && pstm) {
                IStream *mem = NULL;
                if (CreateStreamOnHGlobal(NULL, TRUE, &mem) == S_OK && mem) {
                    if (IPersistStream_Save(pstm, mem, TRUE) == S_OK) {
                        LARGE_INTEGER z = { 0 };
                        IStream_Seek(mem, z, STREAM_SEEK_SET, NULL);
                        P8PropStore *mps2 = NULL;
                        if (pCreateMps(&kIID_IPropertyStore, (void **)&mps2) == S_OK && mps2) {
                            IPersistStream *pstm2 = NULL;
                            if (mps2->lpVtbl->QI(mps2, &IID_IPersistStream, (void **)&pstm2) == S_OK && pstm2) {
                                P8SlowStm slow = { &g_p8sl_vtbl, 1, mem };
                                hld = IPersistStream_Load(pstm2, (IStream *)&slow);
                                PROPVARIANT g; PropVariantInit(&g);
                                if (SUCCEEDED(hld) && mps2->lpVtbl->GetValue(mps2, &pk, &g) == S_OK && g.vt == VT_UI4)
                                    gh = sf_hash_bytes(&g.ulVal, sizeof(g.ulVal));
                                PropVariantClear(&g);
                                IPersistStream_Release(pstm2);
                            }
                            mps2->lpVtbl->Release(mps2);
                        }
                    }
                    IStream_Release(mem);
                }
                IPersistStream_Release(pstm);
            }
            sf_log_step(cfg, pool, seed, step, "mps_persist", hld, 0, "set=0x%lx,h=%016llx",
                        (unsigned long)hs, (unsigned long long)gh);
        } else if (op == 2 && link) {
            sf_set_ctx(cfg, pool, seed, step, "stdolelink");
            uint32_t sub = sf_rng_u32(&rng) % 4u;
            HRESULT hr = E_FAIL;
            if (sub == 0) {
                hr = IOleLink_SetSourceMoniker(link, (IMoniker *)&link_mk, &kGUID_NULL);
            } else if (sub == 1) {
                hr = IOleLink_BindToSource(link, 0, NULL);
            } else if (sub == 2) {
                IUnknown *b = NULL;
                hr = IOleLink_GetBoundSource(link, &b);
                if (b) IUnknown_Release(b);
            } else {
                hr = IOleLink_UnbindSource(link);
            }
            sf_log_step(cfg, pool, seed, step, "stdolelink", hr, 0, "sub=%u", sub);
        } else if (op == 3) {
            sf_set_ctx(cfg, pool, seed, step, "clip_setdata");
            P8DataObj own = { { &g_p8do_vtbl }, 1, S_OK };
            OleSetClipboard(&own.iface);
            IDataObject *clip = NULL;
            HRESULT hr = OleGetClipboard(&clip);
            HRESULT hsd = E_FAIL, hgd = E_FAIL;
            uint64_t ch = 0;
            if (SUCCEEDED(hr) && clip) {
                CLIPFORMAT cf = (CLIPFORMAT)RegisterClipboardFormatW(L"P8S4ClipStm");
                IStream *s = NULL;
                if (CreateStreamOnHGlobal(NULL, TRUE, &s) == S_OK && s) {
                    char msg[16]; int ml = snprintf(msg, sizeof msg, "clip_%u", sf_rng_u32(&rng) % 999u);
                    ULONG wr = 0; IStream_Write(s, msg, (ULONG)ml, &wr);
                    FORMATETC fe = { cf, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM };
                    STGMEDIUM sm; memset(&sm, 0, sizeof sm); sm.tymed = TYMED_ISTREAM; sm.pstm = s;
                    hsd = IDataObject_SetData(clip, &fe, &sm, FALSE);
                    IStream_Release(s);
                    FORMATETC fg = { cf, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
                    STGMEDIUM mg; memset(&mg, 0, sizeof mg);
                    hgd = IDataObject_GetData(clip, &fg, &mg);
                    if (SUCCEEDED(hgd)) {
                        if (mg.tymed == TYMED_HGLOBAL && mg.hGlobal) {
                            void *p = GlobalLock(mg.hGlobal);
                            SIZE_T gsz = GlobalSize(mg.hGlobal);
                            if (p && gsz >= (SIZE_T)ml) ch = sf_hash_bytes(p, (size_t)ml);
                            GlobalUnlock(mg.hGlobal);
                        }
                        ReleaseStgMedium(&mg);
                    }
                }
                IDataObject_Release(clip);
            }
            OleSetClipboard(NULL);
            sf_log_step(cfg, pool, seed, step, "clip_setdata", hsd, 0, "gd=0x%lx,h=%016llx",
                        (unsigned long)hgd, (unsigned long long)ch);
        } else if (op == 4 && pCreateBC) {
            sf_set_ctx(cfg, pool, seed, step, "hlink_persist");
            P8HlinkBC *bc1 = NULL, *bc2 = NULL;
            HRESULT hr = pCreateBC(NULL, &kIID_IHlinkBrowseContext, (void **)&bc1);
            HRESULT hld = E_FAIL; ULONG got = 0;
            if (SUCCEEDED(hr) && bc1) {
                P8HlbwInfo bw; memset(&bw, 0, sizeof bw); bw.cbSize = sizeof bw; bw.grfHLBWIF = 1u + (step & 3u);
                bc1->lpVtbl->SetBrowseWindowInfo(bc1, &bw);
                IMoniker *mk = NULL;
                if (pCreateUrlMk && pCreateUrlMk(NULL, L"https://example.com/p8", &mk, 0) == S_OK && mk) {
                    bc1->lpVtbl->SetInitialHlink(bc1, mk, L"top", L"P8Page");
                    IMoniker_Release(mk);
                }
                /* Probe IID_IPersist (PersistTearOff) strictly via GetClassID; use IID_IPersistStream for Save/Load */
                IPersist *p1 = NULL;
                CLSID bc_clsid; memset(&bc_clsid, 0, sizeof bc_clsid);
                HRESULT hcid = E_FAIL;
                if (bc1->lpVtbl->QI(bc1, &IID_IPersist, (void **)&p1) == S_OK && p1) {
                    hcid = IPersist_GetClassID(p1, &bc_clsid);
                    IPersist_Release(p1);
                }
                IPersistStream *ps1 = NULL, *ps2 = NULL;
                IStream *stm = NULL;
                if (bc1->lpVtbl->QI(bc1, &IID_IPersistStream, (void **)&ps1) == S_OK && ps1 &&
                    CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
                    if (IPersistStream_Save(ps1, stm, TRUE) == S_OK &&
                        pCreateBC(NULL, &kIID_IHlinkBrowseContext, (void **)&bc2) == S_OK && bc2) {
                        LARGE_INTEGER z = { 0 }; IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
                        if (bc2->lpVtbl->QI(bc2, &IID_IPersistStream, (void **)&ps2) == S_OK && ps2) {
                            hld = IPersistStream_Load(ps2, stm);
                            IPersistStream_Release(ps2);
                        }
                        P8EnumHl *en = NULL;
                        if (SUCCEEDED(hld) && bc2->lpVtbl->EnumNavigationStack(bc2, 0, 0, &en) == S_OK && en) {
                            P8HlItem it[2]; memset(it, 0, sizeof it);
                            en->lpVtbl->Next(en, 2, it, &got);
                            for (ULONG i = 0; i < got; i++) CoTaskMemFree(it[i].pwzFriendlyName);
                            en->lpVtbl->Release(en);
                        }
                        bc2->lpVtbl->Release(bc2);
                    }
                    IStream_Release(stm);
                    IPersistStream_Release(ps1);
                } else {
                    if (ps1) IPersistStream_Release(ps1);
                    hld = hcid;
                }
                bc1->lpVtbl->Release(bc1);
            }
            sf_log_step(cfg, pool, seed, step, "hlink_persist", hld, 0, "got=%lu", (unsigned long)got);
        } else if (op == 5 && ml1 && ml2 && mlbrk) {
            sf_set_ctx(cfg, pool, seed, step, "mlang_ops");
            const WCHAR *src = (step & 1u) ? L"Alpha beta gamma delta" : L"Hello world from MLang";
            LONG slen = (LONG)wcslen(src), act = 0, tot = 0;
            HRESULT h1 = ml1->lpVtbl->SetWStr(ml1, 0, -1, src, slen, &act, &tot);
            HRESULT h2 = ml2->lpVtbl->SetMLStr(ml2, 0, -1, (IUnknown *)ml1, 0, 5);
            LONG ll = 0, sk = 0;
            LONG maxc = 6 + (LONG)(sf_rng_u32(&rng) % 12u);
            HRESULT h3 = mlbrk->lpVtbl->BreakLineML(mlbrk, (IUnknown *)ml1, 0, slen, 0, maxc, &ll, &sk);
            sf_log_step(cfg, pool, seed, step, "mlang_ops", h3, 0, "h1=0x%lx,h2=0x%lx,ll=%ld,sk=%ld",
                        (unsigned long)h1, (unsigned long)h2, (long)ll, (long)sk);
        } else {
            sf_set_ctx(cfg, pool, seed, step, "oledrag_cancel");
            HWND hw = CreateWindowW(L"STATIC", L"p8d", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
            HRESULT hr_reg = E_FAIL, hr_dd = E_FAIL, hr_rev = E_FAIL;
            if (hw) {
                P8DropTgt dt = { { &g_p8dt_vtbl }, 1 };
                hr_reg = RegisterDragDrop(hw, &dt.iface);
                P8DataObj dobj = { { &g_p8do_vtbl }, 1, S_OK };
                P8CancelDropSrc dsrc = { { &g_p8ds_vtbl }, 1 };
                DWORD eff = 0;
                hr_dd = DoDragDrop(&dobj.iface, &dsrc.iface, DROPEFFECT_COPY, &eff);
                hr_rev = RevokeDragDrop(hw);
                DestroyWindow(hw);
            }
            sf_log_step(cfg, pool, seed, step, "oledrag_cancel", hr_dd, 0, "reg=0x%lx,rev=0x%lx",
                        (unsigned long)hr_reg, (unsigned long)hr_rev);
        }
    }

    if (mlbrk) mlbrk->lpVtbl->Release(mlbrk);
    if (ml2) ml2->lpVtbl->Release(ml2);
    if (ml1) ml1->lpVtbl->Release(ml1);
    if (link) { IOleLink_SetSourceMoniker(link, NULL, &kGUID_NULL); IOleLink_Release(link); }
    if (mps) mps->lpVtbl->Release(mps);
    for (int i = 0; i < 2; i++) if (cfb_s[i]) IStream_Release(cfb_s[i]);
    if (stg) IStorage_Release(stg);
    DeleteFileW(stgp);
    if (hum) FreeLibrary(hum);
    if (hhl) FreeLibrary(hhl);
    if (hps) FreeLibrary(hps);
    return 1;
}

static DWORD WINAPI p8_ole_prop_mt_worker(LPVOID arg)
{
    P8MtCtx *ctx = (P8MtCtx *)arg;
    HRESULT ihr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE hps = LoadLibraryA("propsys.dll");
    typedef HRESULT (WINAPI *cmps_t)(REFIID, void **);
    cmps_t pCM = hps ? (cmps_t)(void *)GetProcAddress(hps, "PSCreateMemoryPropertyStore") : NULL;
    uint32_t iter = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        if (pCM) {
            P8PropStore *ps = NULL;
            if (pCM(&kIID_IPropertyStore, (void **)&ps) == S_OK && ps) {
                P8PropKey pk = { kFMTID_P8Prop1, 2 };
                PROPVARIANT v, g; PropVariantInit(&v); PropVariantInit(&g);
                v.vt = VT_UI4; v.ulVal = iter;
                ps->lpVtbl->SetValue(ps, &pk, &v);
                ps->lpVtbl->GetValue(ps, &pk, &g);
                PropVariantClear(&g);
                ps->lpVtbl->Release(ps);
            }
        }
        IMoniker *a = NULL, *b = NULL, *rel = NULL;
        if (CreateFileMoniker(L"dir\\a", &a) == S_OK && CreateFileMoniker(L"..\\b", &b) == S_OK) {
            if (IMoniker_RelativePathTo(a, b, &rel) == S_OK && rel) IMoniker_Release(rel);
        }
        if (a) IMoniker_Release(a);
        if (b) IMoniker_Release(b);
        iter++;
    }
    if (hps) FreeLibrary(hps);
    if (SUCCEEDED(ihr)) CoUninitialize();
    return 0;
}

static int run_ole_prop_stage3(sf_config_t *cfg)
{
    const char *pool = "ole_prop";

    BYTE cfb_seed[1536];
    DWORD cfb_len = build_min_cfb(cfb_seed, sizeof cfb_seed);

    /* Deterministic SERIALIZEDPROPSTORAGE seed blob */
    HMODULE hps = LoadLibraryA("propsys.dll");
    typedef HRESULT (WINAPI *cmps_t)(REFIID, void **);
    cmps_t pCM = hps ? (cmps_t)(void *)GetProcAddress(hps, "PSCreateMemoryPropertyStore") : NULL;
    BYTE ser_seed[512]; DWORD ser_len = 0;
    if (pCM) {
        P8PropStore *ps = NULL;
        if (pCM(&kIID_IPropertyStore, (void **)&ps) == S_OK && ps) {
            P8PropKey pk = { kFMTID_P8Prop1, 2 };
            PROPVARIANT v; PropVariantInit(&v); v.vt = VT_UI4; v.ulVal = 0x11223344u;
            ps->lpVtbl->SetValue(ps, &pk, &v);
            P8SerPS *sps = NULL;
            if (ps->lpVtbl->QI(ps, &kIID_IPersistSerPropStg, (void **)&sps) == S_OK && sps) {
                BYTE *raw = NULL; DWORD rcb = 0;
                if (sps->lpVtbl->GetPropertyStorage(sps, &raw, &rcb) == S_OK && raw && rcb <= sizeof ser_seed) {
                    memcpy(ser_seed, raw, rcb);
                    ser_len = rcb;
                }
                if (raw) CoTaskMemFree(raw);
                sps->lpVtbl->Release(sps);
            }
            ps->lpVtbl->Release(ps);
        }
    }

    /* 3A: Mutated CFB + SERIALIZEDPROPSTORAGE + PackagerMoniker streams */
    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A020002ULL);
        uint32_t step = 8000;

        /* 3A-1: Mutated CFB via StgOpenStorageOnILockBytes */
        {
            BYTE buf[2048];
            memcpy(buf, cfb_seed, cfb_len);
            size_t ml = sf_mutate_blob(&rng, buf, cfb_len, sizeof buf);
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, ml ? ml : 1);
            HRESULT hr = E_OUTOFMEMORY;
            if (hg) {
                void *p = GlobalLock(hg);
                if (p && ml) memcpy(p, buf, ml);
                GlobalUnlock(hg);
                ILockBytes *lb = NULL;
                if (CreateILockBytesOnHGlobal(hg, TRUE, &lb) == S_OK && lb) {
                    IStorage * volatile stg = NULL;
                    volatile HRESULT h_stg = E_FAIL;
                    DWORD exc_cf = 0;
                    sf_set_ctx(cfg, pool, seed, step, "mut_cfb");
                    SF_TRY {
                        IStorage *tstg = NULL;
                        h_stg = StgOpenStorageOnILockBytes(lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &tstg);
                        stg = tstg;
                        if (SUCCEEDED(h_stg) && tstg) {
                            IPropertySetStorage *pss = NULL;
                            if (IStorage_QueryInterface(tstg, &IID_IPropertySetStorage, (void **)&pss) == S_OK && pss) {
                                IEnumSTATPROPSETSTG *ep = NULL;
                                if (pss->lpVtbl->Enum(pss, &ep) == S_OK && ep) IUnknown_Release((IUnknown *)ep);
                                pss->lpVtbl->Release(pss);
                            }
                        }
                    } SF_CATCH(exc_cf) { h_stg = (HRESULT)exc_cf; } SF_TRY_END;
                    hr = h_stg;
                    if (stg) IStorage_Release(stg);
                    ILockBytes_Release(lb);
                } else {
                    GlobalFree(hg);
                }
            }
            sf_log_step(cfg, pool, seed, step++, "mut_cfb", hr, 0, "ml=%u", (unsigned)ml);
        }

        /* 3A-2: Mutated SERIALIZEDPROPSTORAGE */
        if (pCM && ser_len > 0) {
            BYTE buf[576];
            memcpy(buf, ser_seed, ser_len);
            size_t ml = sf_mutate_blob(&rng, buf, ser_len, sizeof buf);
            P8PropStore *ps = NULL;
            HRESULT hr = E_FAIL; DWORD cnt = 0;
            if (pCM(&kIID_IPropertyStore, (void **)&ps) == S_OK && ps) {
                P8SerPS *sps = NULL;
                if (ps->lpVtbl->QI(ps, &kIID_IPersistSerPropStg, (void **)&sps) == S_OK && sps) {
                    sf_set_ctx(cfg, pool, seed, step, "mut_ser_props");
                    volatile HRESULT h_sp = E_FAIL;
                    DWORD exc_sp = 0;
                    SF_TRY {
                        h_sp = sps->lpVtbl->SetPropertyStorage(sps, buf, (DWORD)ml);
                        if (SUCCEEDED(h_sp)) ps->lpVtbl->GetCount(ps, &cnt);
                    } SF_CATCH(exc_sp) { h_sp = (HRESULT)exc_sp; cnt = 0; } SF_TRY_END;
                    hr = h_sp;
                    sps->lpVtbl->Release(sps);
                }
                ps->lpVtbl->Release(ps);
            }
            sf_log_step(cfg, pool, seed, step++, "mut_ser_props", hr, 0, "c=%lu", (unsigned long)cnt);
        }

        /* 3A-3: Mutated PackagerMoniker stream */
        {
            BYTE buf[64]; memset(buf, 0, sizeof buf);
            wr32_le(buf, 5u);
            memcpy(buf + 4, L"PkgP8", 10);
            size_t ml = sf_mutate_blob(&rng, buf, 14, sizeof buf);
            IStream *stm = NULL;
            IMoniker *pm = NULL;
            HRESULT hr = E_FAIL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm &&
                CoCreateInstance(&kCLSID_PackagerMoniker, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&pm) == S_OK && pm) {
                ULONG wr = 0; IStream_Write(stm, buf, (ULONG)ml, &wr);
                LARGE_INTEGER z = { 0 }; IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
                sf_set_ctx(cfg, pool, seed, step, "mut_pkg_mk");
                volatile HRESULT h_pm = E_FAIL;
                DWORD exc_pm = 0;
                SF_TRY { h_pm = IMoniker_Load(pm, stm); } SF_CATCH(exc_pm) { h_pm = (HRESULT)exc_pm; } SF_TRY_END;
                hr = h_pm;
            }
            if (pm) IMoniker_Release(pm);
            if (stm) IStream_Release(stm);
            sf_log_step(cfg, pool, seed, step++, "mut_pkg_mk", hr, 0, "ml=%u", (unsigned)ml);
        }
    }

    if (hps) FreeLibrary(hps);

    /* 3B: 150ms MT stress */
    {
        sf_set_ctx(cfg, pool, 0, 9999, "mt_stress");
        P8MtCtx mctx = { 0 };
        HANDLE ths[3] = { NULL, NULL, NULL };
        for (int i = 0; i < 3; i++) ths[i] = CreateThread(NULL, 0, p8_ole_prop_mt_worker, &mctx, 0, NULL);
        Sleep(150);
        InterlockedExchange(&mctx.stop, 1);
        for (int i = 0; i < 3; i++) {
            if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }
        }
        sf_log_step(cfg, pool, 0, 9999, "mt_stress", 0, 0, "ok=1");
    }
    return 1;
}

/* =========================================================================
 * POOL 3: winrt_ts
 * Covers: taskschd, taskschd_engine, winrt_classes_ext, winrt_net,
 *         windows_storage, fusion, opcservices, p4_com_classes, shcore_ext
 * ========================================================================= */

DEF_GUID(kIID_IRas,                  0x905A0FE1, 0xBC53, 0x11DF, 0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA);
DEF_GUID(kIID_INetInfoStatics,       0x5074F851, 0x950D, 0x4165, 0x9C,0x15,0x36,0x56,0x19,0x48,0x1E,0xEA);
DEF_GUID(kIID_IConnProfile2,         0xE2045145, 0x4C9F, 0x400C, 0x91,0x50,0x7E,0xC7,0xD6,0xE2,0x88,0x8A);
DEF_GUID(kIID_ICalendar,             0xCA30221D, 0x86D9, 0x40FB, 0xA2,0x6B,0xD4,0x4E,0xB7,0xCF,0x08,0xEA);
DEF_GUID(kIID_ICoreTextMgrStatics,   0x1520A388, 0xE2CF, 0x4D65, 0xAE,0xB9,0xB3,0x2D,0x86,0xFE,0x39,0xB9);
DEF_GUID(kIID_IUriFactory,           0x44A9796F, 0x723E, 0x4FDF, 0xA2,0x18,0x03,0x3E,0x75,0xB0,0xC0,0x84);
DEF_GUID(kIID_IStorageFileStatics,   0x5984C710, 0xDAF2, 0x43C8, 0x8B,0xB4,0xA4,0xD3,0xEA,0xCF,0xD0,0x3F);
DEF_GUID(kIID_IBufferFactory,        0x71AF914D, 0xC10F, 0x484B, 0xBC,0x50,0x14,0xBC,0x62,0x3B,0x3A,0x27);
DEF_GUID(kIID_IBufferByteAccess,     0x905A0FEF, 0xBC53, 0x11DF, 0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA);
DEF_GUID(kIID_IOutputStream,         0x905A0FE6, 0xBC53, 0x11DF, 0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA);
DEF_GUID(kIID_IClosable,             0x30D5A829, 0x7FA4, 0x4026, 0x83,0xBB,0xD7,0x5B,0xAE,0x4E,0xA9,0x9E);
DEF_GUID(kIID_IStreamedHandler,      0xFEF6A824, 0x2FE1, 0x4D07, 0xA3,0x5B,0xB7,0x7C,0x50,0xB5,0xF4,0xCC);
DEF_GUID(kCLSID_TaskScheduler,       0x0F87369F, 0xA4E5, 0x4CFC, 0xBD,0x3E,0x73,0xE6,0x15,0x45,0x72,0xDD);
DEF_GUID(kIID_ITaskService,          0x2FABA4C7, 0x4DA9, 0x4013, 0x96,0x97,0x20,0xCC,0x3F,0xD4,0x0F,0x85);
DEF_GUID(kIID_IEventTrigger,         0xD45B0167, 0x9653, 0x4EEF, 0xB9,0x4F,0x07,0x32,0xCA,0x7A,0xF2,0x51);
DEF_GUID(kIID_IRegisteredTask,       0x9C86F320, 0xDEE3, 0x4DD1, 0xB9,0x72,0xA3,0x03,0xF2,0x6B,0x06,0x1E);
DEF_GUID(kCLSID_OpcFactory,          0x6B2D6BA0, 0x9F3E, 0x4F27, 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E);
DEF_GUID(kIID_IOpcFactory,           0x6D0B4446, 0xCD73, 0x4AB3, 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54);
DEF_GUID(kCLSID_ADODBConnection,     0x00000514, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(kCLSID_ADODBRecordset,      0x00000535, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(kIID__Connection_60,        0x00001550, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(kIID__Recordset_60,         0x00001556, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(kCLSID_SpVoice,             0x96749377, 0x3391, 0x11D2, 0x9E,0xE3,0x00,0xC0,0x4F,0x79,0x73,0x96);
DEF_GUID(kIID_ISpVoice,              0x6C44DF74, 0x72B9, 0x4992, 0xA1,0xEC,0xEF,0x99,0x6E,0x04,0x22,0xD4);
DEF_GUID(kCLSID_SpStream,            0x715D9C59, 0x4442, 0x11D2, 0x96,0x05,0x00,0xC0,0x4F,0x8E,0xE6,0x28);
DEF_GUID(kIID_ISpStream,             0x12E3CCA9, 0x7518, 0x44C5, 0xA5,0xE7,0xBA,0x5A,0x79,0xCB,0x92,0x9E);
DEF_GUID(kSPDFID_Wfx,                0xC31ADBAE, 0x527F, 0x4FF5, 0xA2,0x30,0xF6,0x2B,0xB6,0x1F,0xF7,0x0C);

/* Mock IRandomAccessStream for shcore */
typedef struct { const void **vt; LONG refs; } P8MockRas;
static HRESULT WINAPI p8mr_qi(P8MockRas *t, const GUID *r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IRas)) {
        InterlockedIncrement(&t->refs); *o = t; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8mr_ar(P8MockRas *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI p8mr_rl(P8MockRas *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI p8mr_iids(P8MockRas *t, ULONG *c, GUID **i) { (void)t; if (c) *c = 0; if (i) *i = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8mr_rcn(P8MockRas *t, void **s) { (void)t; if (s) *s = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8mr_tl(P8MockRas *t, int *l) { (void)t; if (l) *l = 0; return E_NOTIMPL; }
static HRESULT WINAPI p8mr_u64(P8MockRas *t, ULONGLONG *v) { (void)t; if (v) *v = 0; return S_OK; }
static HRESULT WINAPI p8mr_put_sz(P8MockRas *t, ULONGLONG sz) { (void)t;(void)sz; return E_NOTIMPL; }
static HRESULT WINAPI p8mr_get_st(P8MockRas *t, ULONGLONG pos, void **o) { (void)t;(void)pos; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8mr_sk(P8MockRas *t, ULONGLONG p) { (void)t;(void)p; return S_OK; }
static HRESULT WINAPI p8mr_clone(P8MockRas *t, void **o) { (void)t; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8mr_can(P8MockRas *t, BYTE *b) { (void)t; if (b) *b = 1; return S_OK; }
static const void *g_p8mr_vt[15] = {
    (void *)p8mr_qi, (void *)p8mr_ar, (void *)p8mr_rl,
    (void *)p8mr_iids, (void *)p8mr_rcn, (void *)p8mr_tl,
    (void *)p8mr_u64, (void *)p8mr_put_sz, (void *)p8mr_get_st, (void *)p8mr_get_st,
    (void *)p8mr_u64, (void *)p8mr_sk, (void *)p8mr_clone, (void *)p8mr_can, (void *)p8mr_can
};

/* Helper for IDispatch calls (TaskSchd) */
static HRESULT p8_disp_call(IDispatch *d, LPCWSTR name, WORD flags, VARIANT *res, int argc, VARIANT *argv)
{
    DISPID id = DISPID_UNKNOWN;
    LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &kGUID_NULL, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { argv, NULL, (UINT)argc, 0 };
    DISPID putid = DISPID_PROPERTYPUT;
    if (flags & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF)) {
        dp.rgdispidNamedArgs = &putid;
        dp.cNamedArgs = 1;
    }
    return IDispatch_Invoke(d, id, &kGUID_NULL, 0, flags, &dp, res, NULL, NULL);
}

/* TaskSchd vtables */
typedef struct P8RegTask P8RegTask;
typedef struct {
    HRESULT (WINAPI *QI)(P8RegTask *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8RegTask *);
    ULONG   (WINAPI *Release)(P8RegTask *);
    void *disp[4];
    void *m[9];
    HRESULT (WINAPI *get_LastTaskResult)(P8RegTask *, LONG *);
    void *m2[7];
    HRESULT (WINAPI *GetRunTimes)(P8RegTask *, const SYSTEMTIME *, const SYSTEMTIME *, DWORD *, SYSTEMTIME **);
} P8RegTaskVtbl;
struct P8RegTask { const P8RegTaskVtbl *lpVtbl; };

typedef struct P8EvtTrig P8EvtTrig;
typedef struct {
    HRESULT (WINAPI *QI)(P8EvtTrig *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8EvtTrig *);
    ULONG   (WINAPI *Release)(P8EvtTrig *);
    void *disp[4];
    void *m[17];
    HRESULT (WINAPI *get_ValueQueries)(P8EvtTrig *, IDispatch **);
    HRESULT (WINAPI *put_ValueQueries)(P8EvtTrig *, IDispatch *);
} P8EvtTrigVtbl;
struct P8EvtTrig { const P8EvtTrigVtbl *lpVtbl; };

/* OPC C vtables */
typedef struct P8OpcFac P8OpcFac;
typedef struct P8OpcPkg P8OpcPkg;
typedef struct P8OpcPartSet P8OpcPartSet;
typedef struct P8OpcPart P8OpcPart;
typedef struct P8OpcDSM P8OpcDSM;
typedef struct P8OpcSigOpts P8OpcSigOpts;
typedef struct P8OpcSig P8OpcSig;
typedef struct P8OpcSigEnum P8OpcSigEnum;

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8OpcFac *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8OpcFac *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8OpcFac *);
    HRESULT (STDMETHODCALLTYPE *CreatePackageRootUri)(P8OpcFac *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreatePartUri)(P8OpcFac *, LPCWSTR, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateStreamOnFile)(P8OpcFac *, LPCWSTR, DWORD, void *, DWORD, IStream **);
    HRESULT (STDMETHODCALLTYPE *CreatePackage)(P8OpcFac *, P8OpcPkg **);
    HRESULT (STDMETHODCALLTYPE *ReadPackageFromStream)(P8OpcFac *, IStream *, DWORD, P8OpcPkg **);
    HRESULT (STDMETHODCALLTYPE *WritePackageToStream)(P8OpcFac *, P8OpcPkg *, DWORD, IStream *);
    HRESULT (STDMETHODCALLTYPE *CreateDigitalSignatureManager)(P8OpcFac *, P8OpcPkg *, P8OpcDSM **);
} P8OpcFacVtbl;
struct P8OpcFac { const P8OpcFacVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8OpcPkg *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8OpcPkg *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8OpcPkg *);
    HRESULT (STDMETHODCALLTYPE *GetPartSet)(P8OpcPkg *, P8OpcPartSet **);
    HRESULT (STDMETHODCALLTYPE *GetRelationshipSet)(P8OpcPkg *, IUnknown **);
} P8OpcPkgVtbl;
struct P8OpcPkg { const P8OpcPkgVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8OpcPartSet *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8OpcPartSet *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8OpcPartSet *);
    HRESULT (STDMETHODCALLTYPE *GetPart)(P8OpcPartSet *, IUnknown *, P8OpcPart **);
    HRESULT (STDMETHODCALLTYPE *CreatePart)(P8OpcPartSet *, IUnknown *, LPCWSTR, int32_t, P8OpcPart **);
    HRESULT (STDMETHODCALLTYPE *DeletePart)(P8OpcPartSet *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *PartExists)(P8OpcPartSet *, IUnknown *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetEnumerator)(P8OpcPartSet *, IUnknown **);
} P8OpcPartSetVtbl;
struct P8OpcPartSet { const P8OpcPartSetVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8OpcPart *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8OpcPart *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8OpcPart *);
    HRESULT (STDMETHODCALLTYPE *GetRelationshipSet)(P8OpcPart *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetContentStream)(P8OpcPart *, IStream **);
} P8OpcPartVtbl;
struct P8OpcPart { const P8OpcPartVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8OpcSig *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8OpcSig *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8OpcSig *);
    HRESULT (STDMETHODCALLTYPE *GetNamespaces)(P8OpcSig *, LPWSTR **, LPWSTR **, uint32_t *);
    HRESULT (STDMETHODCALLTYPE *GetSignatureId)(P8OpcSig *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetSignaturePartName)(P8OpcSig *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetSignatureMethod)(P8OpcSig *, LPWSTR *);
    void *pad[10];
    HRESULT (STDMETHODCALLTYPE *GetSignatureXml)(P8OpcSig *, uint8_t **, uint32_t *);
} P8OpcSigVtbl;
struct P8OpcSig { const P8OpcSigVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8OpcSigEnum *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8OpcSigEnum *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8OpcSigEnum *);
    HRESULT (STDMETHODCALLTYPE *MoveNext)(P8OpcSigEnum *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *MovePrevious)(P8OpcSigEnum *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetCurrent)(P8OpcSigEnum *, P8OpcSig **);
    HRESULT (STDMETHODCALLTYPE *Clone)(P8OpcSigEnum *, P8OpcSigEnum **);
} P8OpcSigEnumVtbl;
struct P8OpcSigEnum { const P8OpcSigEnumVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8OpcSigOpts *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8OpcSigOpts *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8OpcSigOpts *);
    HRESULT (STDMETHODCALLTYPE *GetSignatureId)(P8OpcSigOpts *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetSignatureId)(P8OpcSigOpts *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetSignatureMethod)(P8OpcSigOpts *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetSignatureMethod)(P8OpcSigOpts *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetDefaultDigestMethod)(P8OpcSigOpts *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetDefaultDigestMethod)(P8OpcSigOpts *, LPCWSTR);
} P8OpcSigOptsVtbl;
struct P8OpcSigOpts { const P8OpcSigOptsVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8OpcDSM *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8OpcDSM *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8OpcDSM *);
    HRESULT (STDMETHODCALLTYPE *GetSignatureOriginPartName)(P8OpcDSM *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *SetSignatureOriginPartName)(P8OpcDSM *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetSignatureEnumerator)(P8OpcDSM *, P8OpcSigEnum **);
    HRESULT (STDMETHODCALLTYPE *RemoveSignature)(P8OpcDSM *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *CreateSigningOptions)(P8OpcDSM *, P8OpcSigOpts **);
    HRESULT (STDMETHODCALLTYPE *Validate)(P8OpcDSM *, P8OpcSig *, const void *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *Sign)(P8OpcDSM *, const void *, P8OpcSigOpts *, P8OpcSig **);
    HRESULT (STDMETHODCALLTYPE *ReplaceSignatureXml)(P8OpcDSM *, IUnknown *, const uint8_t *, uint32_t, P8OpcSig **);
} P8OpcDSMVtbl;
struct P8OpcDSM { const P8OpcDSMVtbl *lpVtbl; };

/* ADODB C vtables */
typedef LONG_PTR P8AdoLong;
typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *disp[4];
    HRESULT (WINAPI *get_Properties)(void *, IUnknown **);
    HRESULT (WINAPI *get_ActualSize)(void *, P8AdoLong *);
    HRESULT (WINAPI *get_Attributes)(void *, LONG *);
    HRESULT (WINAPI *get_DefinedSize)(void *, P8AdoLong *);
    HRESULT (WINAPI *get_Name)(void *, BSTR *);
    HRESULT (WINAPI *get_Type)(void *, LONG *);
    HRESULT (WINAPI *get_Value)(void *, VARIANT *);
    HRESULT (WINAPI *put_Value)(void *, VARIANT);
    HRESULT (WINAPI *get_Precision)(void *, BYTE *);
    HRESULT (WINAPI *get_NumericScale)(void *, BYTE *);
    HRESULT (WINAPI *AppendChunk)(void *, VARIANT);
    HRESULT (WINAPI *GetChunk)(void *, LONG, VARIANT *);
} P8AdoFieldVt;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *disp[4];
    HRESULT (WINAPI *get_Count)(void *, LONG *);
    HRESULT (WINAPI *_NewEnum)(void *, IUnknown **);
    HRESULT (WINAPI *Refresh)(void *);
    HRESULT (WINAPI *get_Item)(void *, VARIANT, void **);
    HRESULT (WINAPI *_Append)(void *, BSTR, LONG, P8AdoLong, LONG);
    HRESULT (WINAPI *Delete)(void *, VARIANT);
    HRESULT (WINAPI *Append)(void *, BSTR, LONG, P8AdoLong, LONG, VARIANT);
} P8AdoFieldsVt;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *disp[4];
    HRESULT (WINAPI *get_Properties)(void *, IUnknown **);
    HRESULT (WINAPI *get_AbsolutePosition)(void *, P8AdoLong *);
    HRESULT (WINAPI *put_AbsolutePosition)(void *, P8AdoLong);
    HRESULT (WINAPI *putref_ActiveConnection)(void *, IDispatch *);
    HRESULT (WINAPI *put_ActiveConnection)(void *, VARIANT);
    HRESULT (WINAPI *get_ActiveConnection)(void *, VARIANT *);
    HRESULT (WINAPI *get_BOF)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Bookmark)(void *, VARIANT *);
    HRESULT (WINAPI *put_Bookmark)(void *, VARIANT);
    HRESULT (WINAPI *get_CacheSize)(void *, LONG *);
    HRESULT (WINAPI *put_CacheSize)(void *, LONG);
    HRESULT (WINAPI *get_CursorType)(void *, LONG *);
    HRESULT (WINAPI *put_CursorType)(void *, LONG);
    HRESULT (WINAPI *get_EOF)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Fields)(void *, void **);
    HRESULT (WINAPI *get_LockType)(void *, LONG *);
    HRESULT (WINAPI *put_LockType)(void *, LONG);
    HRESULT (WINAPI *get_MaxRecords)(void *, P8AdoLong *);
    HRESULT (WINAPI *put_MaxRecords)(void *, P8AdoLong);
    HRESULT (WINAPI *get_RecordCount)(void *, P8AdoLong *);
    HRESULT (WINAPI *putref_Source)(void *, IDispatch *);
    HRESULT (WINAPI *put_Source)(void *, BSTR);
    HRESULT (WINAPI *get_Source)(void *, VARIANT *);
    HRESULT (WINAPI *AddNew)(void *, VARIANT, VARIANT);
    HRESULT (WINAPI *CancelUpdate)(void *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *Delete)(void *, LONG);
    HRESULT (WINAPI *GetRows)(void *, LONG, VARIANT, VARIANT, VARIANT *);
    HRESULT (WINAPI *Move)(void *, P8AdoLong, VARIANT);
    HRESULT (WINAPI *MoveNext)(void *);
    HRESULT (WINAPI *MovePrevious)(void *);
    HRESULT (WINAPI *MoveFirst)(void *);
    HRESULT (WINAPI *MoveLast)(void *);
    HRESULT (WINAPI *Open)(void *, VARIANT, VARIANT, LONG, LONG, LONG);
    HRESULT (WINAPI *Requery)(void *, LONG);
    HRESULT (WINAPI *_xResync)(void *, LONG);
    HRESULT (WINAPI *Update)(void *, VARIANT, VARIANT);
    void   *pad1[13];
    HRESULT (WINAPI *UpdateBatch)(void *, LONG);
    HRESULT (WINAPI *CancelBatch)(void *, LONG);
} P8AdoRsVt;

/* SAPI C vtables */
typedef struct { WORD eEventId; WORD elParamType; ULONG ulStreamNum; ULONGLONG ullAudioStreamOffset; WPARAM wParam; LPARAM lParam; } P8SpEvent;
typedef struct { ULONGLONG ullEventInterest; ULONGLONG ullQueuedInterest; ULONG ulCount; } P8SpEvInfo;
typedef struct { ULONG a1, a2; HRESULT hr; DWORD dwRunningState; ULONG b[4]; LONG bm; USHORT ph; DWORD vis, r1, r2; } P8SpStatus;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetNotifySink)(void *, IUnknown *);
    HRESULT (WINAPI *SetNotifyWindowMessage)(void *, HWND, UINT, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyCallbackFunction)(void *, void *, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyCallbackInterface)(void *, IUnknown *, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyWin32Event)(void *);
    HRESULT (WINAPI *WaitForNotifyEvent)(void *, DWORD);
    HANDLE  (WINAPI *GetNotifyEventHandle)(void *);
    HRESULT (WINAPI *SetInterest)(void *, ULONGLONG, ULONGLONG);
    HRESULT (WINAPI *GetEvents)(void *, ULONG, P8SpEvent *, ULONG *);
    HRESULT (WINAPI *GetInfo)(void *, P8SpEvInfo *);
    HRESULT (WINAPI *SetOutput)(void *, IUnknown *, BOOL);
    HRESULT (WINAPI *GetOutputObjectToken)(void *, void **);
    HRESULT (WINAPI *GetOutputStream)(void *, void **);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Resume)(void *);
    HRESULT (WINAPI *SetVoice)(void *, void *);
    HRESULT (WINAPI *GetVoice)(void *, void **);
    HRESULT (WINAPI *Speak)(void *, const WCHAR *, DWORD, ULONG *);
    HRESULT (WINAPI *SpeakStream)(void *, void *, DWORD, ULONG *);
    HRESULT (WINAPI *GetStatus)(void *, P8SpStatus *, WCHAR **);
} P8SpVoiceVt;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(void *, ULARGE_INTEGER);
    HRESULT (WINAPI *CopyTo)(void *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
    HRESULT (WINAPI *Commit)(void *, DWORD);
    HRESULT (WINAPI *Revert)(void *);
    HRESULT (WINAPI *LockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *UnlockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *Stat)(void *, STATSTG *, DWORD);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *GetFormat)(void *, GUID *, void **);
    HRESULT (WINAPI *SetBaseStream)(void *, void *, const GUID *, const void *);
    HRESULT (WINAPI *GetBaseStream)(void *, void **);
    HRESULT (WINAPI *BindToFile)(void *, const WCHAR *, DWORD, const GUID *, const void *, ULONGLONG);
} P8SpStreamVt;

DEF_GUID(kIID_IAgileObject,          0x94EA2B94, 0xE9CC, 0x49E0, 0xC0,0xFF,0xEE,0x64,0xCA,0x8F,0x5B,0x90);
DEF_GUID(kIID_IAsyncOpSfHandler,     0xE521C894, 0x2C26, 0x5946, 0x9E,0x61,0x2B,0x5E,0x18,0x8D,0x01,0xED);

/* Heap-allocated IAsyncOperationCompletedHandler<IStorageFile> to avoid Win11 async races */
typedef struct P8AsyncDone P8AsyncDone;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8AsyncDone *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8AsyncDone *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8AsyncDone *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(P8AsyncDone *, void *, int);
} P8AsyncDoneVtbl;
struct P8AsyncDone { const P8AsyncDoneVtbl *lpVtbl; LONG refs; HANDLE ev; };

static HRESULT STDMETHODCALLTYPE p8ad_qi(P8AsyncDone *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IAsyncOpSfHandler) || IsEqualIID(r, &kIID_IAgileObject)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE p8ad_ar(P8AsyncDone *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE p8ad_rl(P8AsyncDone *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) {
        if (s->ev) CloseHandle(s->ev);
        free(s);
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE p8ad_inv(P8AsyncDone *s, void *op, int status)
{
    (void)op; (void)status;
    if (s->ev) SetEvent(s->ev);
    return S_OK;
}
static const P8AsyncDoneVtbl g_p8ad_vtbl = { p8ad_qi, p8ad_ar, p8ad_rl, p8ad_inv };

static HRESULT p8_await_sf_op(void *op_obj, void **out_sf)
{
    *out_sf = NULL;
    P8AsyncDone *done = (P8AsyncDone *)calloc(1, sizeof(P8AsyncDone));
    if (!done) return E_OUTOFMEMORY;
    done->lpVtbl = &g_p8ad_vtbl;
    done->refs = 1;
    done->ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!done->ev) { free(done); return E_OUTOFMEMORY; }
    typedef HRESULT (STDMETHODCALLTYPE *put_c_t)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *get_r_t)(void *, void **);
    HRESULT hp = ((put_c_t)(*(void ***)op_obj)[6])(op_obj, done);
    if (SUCCEEDED(hp)) {
        DWORD widx = 0;
        CoWaitForMultipleHandles(0, 2000, 1, &done->ev, &widx);
    }
    HRESULT hr = ((get_r_t)(*(void ***)op_obj)[8])(op_obj, out_sf);
    p8ad_rl(done);
    return hr;
}

/* Heap-allocated StreamedFile handler for StorageFileStatics::CreateStreamedFileAsync */
static void *g_p8_buf_fac = NULL;
typedef struct P8SfHandler P8SfHandler;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(P8SfHandler *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8SfHandler *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8SfHandler *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(P8SfHandler *, void *);
} P8SfHandlerVtbl;
struct P8SfHandler { const P8SfHandlerVtbl *lpVtbl; LONG refs; const char *payload; };

static HRESULT STDMETHODCALLTYPE p8sfh_qi(P8SfHandler *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IStreamedHandler) || IsEqualIID(r, &kIID_IAgileObject)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE p8sfh_ar(P8SfHandler *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE p8sfh_rl(P8SfHandler *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) free(s);
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE p8sfh_inv(P8SfHandler *s, void *req)
{
    if (!req || !g_p8_buf_fac) return E_INVALIDARG;
    void *os = NULL;
    if (SUCCEEDED(((IUnknown *)req)->lpVtbl->QueryInterface((IUnknown *)req, &kIID_IOutputStream, &os)) && os) {
        size_t len = strlen(s->payload);
        typedef HRESULT (STDMETHODCALLTYPE *bc_t)(void *, UINT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *pl_t)(void *, UINT32);
        typedef HRESULT (STDMETHODCALLTYPE *ba_t)(void *, BYTE **);
        typedef HRESULT (STDMETHODCALLTYPE *wa_t)(void *, void *, void **);
        void *buf = NULL;
        if (SUCCEEDED(((bc_t)(*(void ***)g_p8_buf_fac)[6])(g_p8_buf_fac, (UINT32)len, &buf)) && buf) {
            void *ba = NULL;
            if (SUCCEEDED(((IUnknown *)buf)->lpVtbl->QueryInterface((IUnknown *)buf, &kIID_IBufferByteAccess, &ba)) && ba) {
                BYTE *raw = NULL;
                if (SUCCEEDED(((ba_t)(*(void ***)ba)[3])(ba, &raw)) && raw) {
                    memcpy(raw, s->payload, len);
                    ((pl_t)(*(void ***)buf)[8])(buf, (UINT32)len);
                }
                IUnknown_Release((IUnknown *)ba);
            }
            void *wop = NULL;
            if (SUCCEEDED(((wa_t)(*(void ***)os)[6])(os, buf, &wop)) && wop) IUnknown_Release((IUnknown *)wop);
            IUnknown_Release((IUnknown *)buf);
        }
        IUnknown_Release((IUnknown *)os);
    }
    void *cl = NULL;
    if (SUCCEEDED(((IUnknown *)req)->lpVtbl->QueryInterface((IUnknown *)req, &kIID_IClosable, &cl)) && cl) {
        ((HRESULT (STDMETHODCALLTYPE *)(void *))(*(void ***)cl)[6])(cl);
        IUnknown_Release((IUnknown *)cl);
    }
    return S_OK;
}
static const P8SfHandlerVtbl g_p8sfh_vtbl = { p8sfh_qi, p8sfh_ar, p8sfh_rl, p8sfh_inv };

static int run_winrt_ts_stage1(sf_config_t *cfg, const WCHAR *tmp_dir)
{
    const char *pool = "winrt_ts";
    uint32_t step = 0;

    /* 1. shcore CreateStreamOverRandomAccessStream & CreateRandomAccessStreamOnFile */
    {
        HMODULE hs = LoadLibraryW(L"shcore.dll");
        typedef HRESULT (WINAPI *wrap_t)(void *, const GUID *, void **);
        typedef HRESULT (WINAPI *onf_t)(const WCHAR *, DWORD, const GUID *, void **);
        wrap_t pWrap = hs ? (wrap_t)(void *)GetProcAddress(hs, "CreateStreamOverRandomAccessStream") : NULL;
        onf_t  pOnF  = hs ? (onf_t)(void *)GetProcAddress(hs, "CreateRandomAccessStreamOnFile") : NULL;
        if (pWrap) {
            P8MockRas ras = { g_p8mr_vt, 1 };
            IStream *stm = NULL;
            HRESULT hr = pWrap(&ras, &IID_IStream, (void **)&stm);
            HRESULT hl = E_FAIL, hu = E_FAIL;
            if (SUCCEEDED(hr) && stm) {
                ULARGE_INTEGER u0 = { 0 }, u1; u1.QuadPart = 16;
                hl = IStream_LockRegion(stm, u0, u1, LOCK_EXCLUSIVE);
                hu = IStream_UnlockRegion(stm, u0, u1, LOCK_EXCLUSIVE);
                IStream_Release(stm);
            }
            sf_log_step(cfg, pool, 0, step++, "shcore_ras_lock", hr, 0, "lk=0x%lx,ul=0x%lx",
                        (unsigned long)hl, (unsigned long)hu);
        }
        if (pWrap && pOnF) {
            WCHAR rp[MAX_PATH]; _snwprintf(rp, MAX_PATH, L"%ls\\p8ras.bin", tmp_dir); rp[MAX_PATH - 1] = 0;
            write_bytes_file(rp, "RAS_P8S4", 8);
            IUnknown *fras = NULL;
            HRESULT hf = pOnF(rp, 0, &kIID_IRas, (void **)&fras);
            HRESULT hc = E_FAIL, hv = E_FAIL, hcl = E_FAIL;
            uint64_t rh = 0;
            if (SUCCEEDED(hf) && fras) {
                IStream *fs = NULL;
                if (pWrap(fras, &IID_IStream, (void **)&fs) == S_OK && fs) {
                    char buf[16] = { 0 }; ULONG rd = 0;
                    if (IStream_Read(fs, buf, 8, &rd) == S_OK) rh = sf_hash_bytes(buf, rd);
                    hc = IStream_Commit(fs, 0);
                    hv = IStream_Revert(fs);
                    IStream *cl = NULL;
                    hcl = IStream_Clone(fs, &cl);
                    if (cl) IStream_Release(cl);
                    IStream_Release(fs);
                }
                IUnknown_Release(fras);
            }
            DeleteFileW(rp);
            sf_log_step(cfg, pool, 0, step++, "shcore_file_ras", hf, 0,
                        "c=0x%lx,v=0x%lx,cl=0x%lx,h=%016llx",
                        (unsigned long)hc, (unsigned long)hv, (unsigned long)hcl, (unsigned long long)rh);
        }
        if (hs) FreeLibrary(hs);
    }

    /* 2. WinRT: winrt_net (Teredo + ConnectionProfile2::get_WwanConnectionProfileDetails) + Calendar + CoreText */
    {
        HMODULE hnc = LoadLibraryW(L"windows.networking.connectivity.dll");
        if (hnc) {
            typedef HRESULT (WINAPI *vfn_t)(void);
            typedef HRESULT (WINAPI *acq_t)(HANDLE *);
            typedef HRESULT (WINAPI *rel_t)(HANDLE);
            vfn_t pFix = (vfn_t)(void *)GetProcAddress(hnc, "FixDisabledComponentsForTeredo");
            vfn_t pRef = (vfn_t)(void *)GetProcAddress(hnc, "RefreshTeredoClientState");
            acq_t pAcq = (acq_t)(void *)GetProcAddress(hnc, "TeredoExtAcquireTeredoConsumerHandle");
            rel_t pRel = (rel_t)(void *)GetProcAddress(hnc, "TeredoExtReleaseTeredoConsumerHandle");
            HRESULT h1 = pFix ? pFix() : E_NOTIMPL;
            HRESULT h2 = pRef ? pRef() : E_NOTIMPL;
            HRESULT h3 = E_NOTIMPL, h4 = E_NOTIMPL;
            volatile HRESULT h5 = E_NOTIMPL;
            if (pAcq && pRel) {
                HANDLE th = NULL;
                h3 = pAcq(&th);
                if (SUCCEEDED(h3) && th) {
                    h4 = pRel(th);
                    DWORD exc_tr = 0;
                    SF_TRY { h5 = pRel(th); } SF_CATCH(exc_tr) { h5 = (HRESULT)exc_tr; } SF_TRY_END;
                }
            }
            sf_log_step(cfg, pool, 0, step++, "winrt_teredo", h1, 0, "r=0x%lx,a=0x%lx,r1=0x%lx,r2=0x%lx",
                        (unsigned long)h2, (unsigned long)h3, (unsigned long)h4, (unsigned long)h5);
            FreeLibrary(hnc);
        } else {
            sf_log_step(cfg, pool, 0, step++, "winrt_teredo", 0, 0, "skip=1");
        }

        HMODULE hcb = LoadLibraryW(L"combase.dll");
        typedef HRESULT (WINAPI *wcs_t)(LPCWSTR, UINT32, void **);
        typedef HRESULT (WINAPI *wds_t)(void *);
        typedef HRESULT (WINAPI *ra_t)(void *, void **);
        typedef HRESULT (WINAPI *gaf_t)(void *, const GUID *, void **);
        wcs_t pWcs = hcb ? (wcs_t)(void *)GetProcAddress(hcb, "WindowsCreateString") : NULL;
        wds_t pWds = hcb ? (wds_t)(void *)GetProcAddress(hcb, "WindowsDeleteString") : NULL;
        ra_t  pRa  = hcb ? (ra_t)(void *)GetProcAddress(hcb, "RoActivateInstance") : NULL;
        gaf_t pGaf = hcb ? (gaf_t)(void *)GetProcAddress(hcb, "RoGetActivationFactory") : NULL;

        if (pWcs && pWds && pRa && pGaf) {
            /* NetworkInformation -> ConnectionProfile2::get_WwanConnectionProfileDetails */
            void *hs = NULL, *ni = NULL;
            const WCHAR *s_ni = L"Windows.Networking.Connectivity.NetworkInformation";
            pWcs(s_ni, (UINT32)wcslen(s_ni), &hs);
            HRESULT hr = pGaf(hs, &kIID_INetInfoStatics, &ni);
            pWds(hs);
            HRESULT hw_ok = E_FAIL, hw_null = E_FAIL;
            int has_cp = 0;
            if (SUCCEEDED(hr) && ni) {
                void *cp = NULL;
                HRESULT hcp = ((HRESULT (WINAPI *)(void *, void **))(*(void ***)ni)[7])(ni, &cp);
                if (SUCCEEDED(hcp) && cp) {
                    has_cp = 1;
                    void *cp2 = NULL;
                    if (IUnknown_QueryInterface((IUnknown *)cp, &kIID_IConnProfile2, &cp2) == S_OK && cp2) {
                        typedef HRESULT (WINAPI *wwan_t)(void *, void **);
                        void *det = (void *)(uintptr_t)0x1;
                        hw_ok = ((wwan_t)(*(void ***)cp2)[8])(cp2, &det);
                        if (SUCCEEDED(hw_ok) && det) IUnknown_Release((IUnknown *)det);
                        {
                            volatile HRESULT hwn = E_FAIL;
                            DWORD exc_ww = 0;
                            SF_TRY { hwn = ((wwan_t)(*(void ***)cp2)[8])(cp2, NULL); } SF_CATCH(exc_ww) { hwn = (HRESULT)exc_ww; } SF_TRY_END;
                            hw_null = hwn;
                        }
                        IUnknown_Release((IUnknown *)cp2);
                    }
                    IUnknown_Release((IUnknown *)cp);
                }
                IUnknown_Release((IUnknown *)ni);
            }
            sf_log_step(cfg, pool, 0, step++, "winrt_wwan", hr, 0, "cp=%d,ok=0x%lx,np=0x%lx",
                        has_cp, (unsigned long)hw_ok, (unsigned long)hw_null);

            /* Windows.Globalization.Calendar */
            void *insp = NULL;
            const WCHAR *s_cal = L"Windows.Globalization.Calendar";
            pWcs(s_cal, (UINT32)wcslen(s_cal), &hs);
            hr = pRa(hs, &insp);
            pWds(hs);
            int now_ok = 0, fixed_ok = 0, min_ok = 0;
            if (SUCCEEDED(hr) && insp) {
                void *cal = NULL;
                if (IUnknown_QueryInterface((IUnknown *)insp, &kIID_ICalendar, &cal) == S_OK && cal) {
                    void **cvt = *(void ***)cal;
                    int64_t dt_min = -1, dt_now = 0, dt_fix = 0;
                    ((HRESULT (WINAPI *)(void *))cvt[7])(cal); /* SetToMin */
                    ((HRESULT (WINAPI *)(void *, int64_t *))cvt[16])(cal, &dt_min);
                    min_ok = (dt_min == 0) ? 1 : 0;
                    ((HRESULT (WINAPI *)(void *, int64_t))cvt[17])(cal, 133500000000000000LL);
                    ((HRESULT (WINAPI *)(void *, int64_t *))cvt[16])(cal, &dt_fix);
                    fixed_ok = (dt_fix == 133500000000000000LL) ? 1 : 0;
                    FILETIME ft; GetSystemTimeAsFileTime(&ft);
                    int64_t sys_ft = ((int64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
                    ((HRESULT (WINAPI *)(void *))cvt[18])(cal); /* SetToNow */
                    ((HRESULT (WINAPI *)(void *, int64_t *))cvt[16])(cal, &dt_now);
                    now_ok = (dt_now >= sys_ft - 600000000LL && dt_now <= sys_ft + 600000000LL) ? 1 : 0;
                    IUnknown_Release((IUnknown *)cal);
                }
                IUnknown_Release((IUnknown *)insp);
            }
            sf_log_step(cfg, pool, 0, step++, "winrt_calendar", hr, 0, "min=%d,fix=%d,now=%d",
                        min_ok, fixed_ok, now_ok);

            /* CoreTextServicesManager -> CreateEditContext */
            void *ctm_st = NULL;
            const WCHAR *s_ctm = L"Windows.UI.Text.Core.CoreTextServicesManager";
            pWcs(s_ctm, (UINT32)wcslen(s_ctm), &hs);
            hr = pGaf(hs, &kIID_ICoreTextMgrStatics, &ctm_st);
            pWds(hs);
            HRESULT hcv = E_FAIL, hec = E_FAIL;
            if (SUCCEEDED(hr) && ctm_st) {
                void *mgr = NULL;
                hcv = ((HRESULT (WINAPI *)(void *, void **))(*(void ***)ctm_st)[6])(ctm_st, &mgr);
                if (SUCCEEDED(hcv) && mgr) {
                    void *ec = NULL;
                    hec = ((HRESULT (WINAPI *)(void *, void **))(*(void ***)mgr)[9])(mgr, &ec);
                    if (ec) IUnknown_Release((IUnknown *)ec);
                    IUnknown_Release((IUnknown *)mgr);
                }
                IUnknown_Release((IUnknown *)ctm_st);
            }
            sf_log_step(cfg, pool, 0, step++, "winrt_coretext", hr, 0, "cv=0x%lx,ec=0x%lx",
                        (unsigned long)hcv, (unsigned long)hec);
        }
        if (hcb) FreeLibrary(hcb);
    }

    /* 3. IRegisteredTask::GetRunTimes (>100k uncapped check) + ComHandler run check */
    {
        IDispatch *svc = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &kIID_ITaskService, (void **)&svc);
        int ts_logged = 0;
        if (SUCCEEDED(hr) && svc) {
            VARIANT vr; VariantInit(&vr);
            p8_disp_call(svc, L"Connect", DISPATCH_METHOD, &vr, 0, NULL);
            VariantClear(&vr);
            VARIANT fp, fld; VariantInit(&fp); VariantInit(&fld);
            fp.vt = VT_BSTR; fp.bstrVal = SysAllocString(L"\\");
            if (p8_disp_call(svc, L"GetFolder", DISPATCH_METHOD, &fld, 1, &fp) == S_OK && fld.vt == VT_DISPATCH && fld.pdispVal) {
                IDispatch *rf = fld.pdispVal;
                WCHAR tname[64];
                _snwprintf(tname, 64, L"P8S4_BigRT_%lu", (unsigned long)GetCurrentProcessId());
                const WCHAR *xml_big =
                    L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
                    L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
                    L"<Triggers><TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary>"
                    L"<Repetition><Interval>PT1M</Interval></Repetition></TimeTrigger></Triggers>"
                    L"<Actions><Exec><Command>cmd.exe</Command><Arguments>/c exit 0</Arguments></Exec></Actions>"
                    L"</Task>";
                VARIANT a[6], rt;
                for (int i = 0; i < 6; i++) VariantInit(&a[i]);
                VariantInit(&rt);
                a[5].vt = VT_BSTR; a[5].bstrVal = SysAllocString(tname);
                a[4].vt = VT_BSTR; a[4].bstrVal = SysAllocString(xml_big);
                a[3].vt = VT_I4;   a[3].lVal = 6;
                a[0].vt = VT_I4;   a[0].lVal = 3;
                HRESULT rhr = p8_disp_call(rf, L"RegisterTask", DISPATCH_METHOD, &rt, 6, a);
                HRESULT ghr = E_FAIL; DWORD cnt = 100050; uint64_t rth = 0;
                if (SUCCEEDED(rhr) && rt.vt == VT_DISPATCH && rt.pdispVal) {
                    P8RegTask *tk = NULL;
                    if (IDispatch_QueryInterface(rt.pdispVal, &kIID_IRegisteredTask, (void **)&tk) == S_OK && tk) {
                        SYSTEMTIME st = { 2026, 1, 0, 1, 0, 0, 0, 0 };
                        SYSTEMTIME en = { 2026, 4, 0, 1, 0, 0, 0, 0 };
                        SYSTEMTIME *ts = NULL;
                        ghr = tk->lpVtbl->GetRunTimes(tk, &st, &en, &cnt, &ts);
                        if (ts && cnt > 0) {
                            rth = sf_hash_bytes(&ts[0], sizeof(SYSTEMTIME)) ^
                                  (sf_hash_bytes(&ts[cnt - 1], sizeof(SYSTEMTIME)) << 1);
                            CoTaskMemFree(ts);
                        }
                        tk->lpVtbl->Release(tk);
                    }
                    VARIANT del[2]; VariantInit(&del[0]); VariantInit(&del[1]);
                    del[1].vt = VT_BSTR; del[1].bstrVal = SysAllocString(tname);
                    del[0].vt = VT_I4;   del[0].lVal = 0;
                    p8_disp_call(rf, L"DeleteTask", DISPATCH_METHOD, &vr, 2, del);
                    VariantClear(&vr);
                    VariantClear(&del[1]);
                }
                VariantClear(&rt);
                for (int i = 0; i < 6; i++) VariantClear(&a[i]);
                sf_log_step(cfg, pool, 0, step++, "ts_getruntimes_100k", ghr, 0,
                            "reg=0x%lx,cnt=%lu,h=%016llx", (unsigned long)rhr, (unsigned long)cnt, (unsigned long long)rth);
                ts_logged = 1;
            }
            VariantClear(&fp); VariantClear(&fld);
            IDispatch_Release(svc);
        }
        if (!ts_logged) sf_log_step(cfg, pool, 0, step++, "ts_getruntimes_100k", 0, 0, "skip=1");
    }

    /* 4. Fusion boundary probes (AbortItem -> Commit, CreateAssemblyScavenger, CopyPDBs) */
    {
        HMODULE hf = LoadLibraryW(L"fusion.dll");
        typedef HRESULT (WINAPI *cac_t)(IAssemblyCache **, DWORD);
        typedef HRESULT (WINAPI *cpdb_t)(void *);
        cac_t  pCAC = hf ? (cac_t)(void *)GetProcAddress(hf, "CreateAssemblyCache") : NULL;
        cpdb_t pPDB = hf ? (cpdb_t)(void *)GetProcAddress(hf, "CopyPDBs") : NULL;
        if (pCAC) {
            IAssemblyCache *ac = NULL;
            HRESULT hr = pCAC(&ac, 0);
            HRESULT hsc = E_FAIL, hab = E_FAIL, hcm = E_FAIL;
            if (SUCCEEDED(hr) && ac) {
                IUnknown *scav = (IUnknown *)(uintptr_t)1;
                hsc = IAssemblyCache_CreateAssemblyScavenger(ac, &scav);
                if (SUCCEEDED(hsc) && scav && scav != (IUnknown *)(uintptr_t)1) IUnknown_Release(scav);
                IAssemblyCacheItem *it = NULL;
                if (IAssemblyCache_CreateAssemblyCacheItem(ac, 0, NULL, &it, NULL) == S_OK && it) {
                    hab = IAssemblyCacheItem_AbortItem(it);
                    ULONG disp = 0;
                    hcm = IAssemblyCacheItem_Commit(it, 0, &disp);
                    IAssemblyCacheItem_Release(it);
                }
                IAssemblyCache_Release(ac);
            }
            volatile HRESULT hpdb = E_NOTIMPL;
            if (pPDB) {
                DWORD exc_pdb = 0;
                SF_TRY {
                    hpdb = pPDB(NULL);
                } SF_CATCH(exc_pdb) {
                    hpdb = (HRESULT)exc_pdb;
                } SF_TRY_END;
            }
            sf_log_step(cfg, pool, 0, step++, "fusion_bounds", hr, 0,
                        "scav=0x%lx,ab=0x%lx,cm=0x%lx,pdb=0x%lx",
                        (unsigned long)hsc, (unsigned long)hab, (unsigned long)hcm, (unsigned long)hpdb);
        } else {
            sf_log_step(cfg, pool, 0, step++, "fusion_bounds", 0, 0, "skip=1");
        }
        if (hf) FreeLibrary(hf);
    }

    /* 5. ADODB closed Recordset & bad Connection::Open boundary probes */
    {
        void *conn = NULL;
        HRESULT hc = CoCreateInstance(&kCLSID_ADODBConnection, NULL, CLSCTX_INPROC_SERVER, &kIID__Connection_60, &conn);
        HRESULT hopen_e = E_FAIL, hopen_b = E_FAIL;
        if (SUCCEEDED(hc) && conn) {
            typedef HRESULT (WINAPI *open_t)(void *, BSTR, BSTR, BSTR, LONG);
            BSTR ecs = SysAllocString(L"");
            hopen_e = ((open_t)(*(void ***)conn)[20])(conn, ecs, NULL, NULL, -1);
            SysFreeString(ecs);
            BSTR bcs = SysAllocString(L"Provider=NoSuchP8Provider;");
            hopen_b = ((open_t)(*(void ***)conn)[20])(conn, bcs, NULL, NULL, -1);
            SysFreeString(bcs);
            IUnknown_Release((IUnknown *)conn);
        }
        void *rs = NULL;
        HRESULT hrs = CoCreateInstance(&kCLSID_ADODBRecordset, NULL, CLSCTX_INPROC_SERVER, &kIID__Recordset_60, &rs);
        HRESULT hbof = E_FAIL, heof = E_FAIL, hrc = E_FAIL, hope = E_FAIL;
        if (SUCCEEDED(hrs) && rs) {
            const P8AdoRsVt *rv = *(const P8AdoRsVt **)rs;
            VARIANT_BOOL vb = VARIANT_FALSE; P8AdoLong rc = 0; VARIANT emp; VariantInit(&emp);
            hbof = rv->get_BOF(rs, &vb);
            heof = rv->get_EOF(rs, &vb);
            hrc  = rv->get_RecordCount(rs, &rc);
            hope = rv->Open(rs, emp, emp, 0, 1, -1);
            IUnknown_Release((IUnknown *)rs);
        }
        sf_log_step(cfg, pool, 0, step++, "adodb_closed", hrs, 0,
                    "oe=0x%lx,ob=0x%lx,bof=0x%lx,eof=0x%lx,rc=0x%lx,op=0x%lx",
                    (unsigned long)hopen_e, (unsigned long)hopen_b,
                    (unsigned long)hbof, (unsigned long)heof, (unsigned long)hrc, (unsigned long)hope);
    }

    return 1;
}

static int run_winrt_ts_stage2_seed(sf_config_t *cfg, uint64_t seed, const WCHAR *tmp_dir)
{
    const char *pool = "winrt_ts";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x57520003ULL);

    /* WinRT factories for StorageFileStatics */
    HMODULE hcb = LoadLibraryW(L"combase.dll");
    typedef HRESULT (WINAPI *wcs_t)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *wds_t)(void *);
    typedef HRESULT (WINAPI *gaf_t)(void *, const GUID *, void **);
    wcs_t pWcs = hcb ? (wcs_t)(void *)GetProcAddress(hcb, "WindowsCreateString") : NULL;
    wds_t pWds = hcb ? (wds_t)(void *)GetProcAddress(hcb, "WindowsDeleteString") : NULL;
    gaf_t pGaf = hcb ? (gaf_t)(void *)GetProcAddress(hcb, "RoGetActivationFactory") : NULL;
    void *uri_fac = NULL, *sf_stat = NULL, *buf_fac = NULL;
    if (pWcs && pWds && pGaf) {
        void *hs = NULL;
        const WCHAR *s_uri = L"Windows.Foundation.Uri";
        const WCHAR *s_sf  = L"Windows.Storage.StorageFile";
        const WCHAR *s_buf = L"Windows.Storage.Streams.Buffer";
        pWcs(s_uri, (UINT32)wcslen(s_uri), &hs); pGaf(hs, &kIID_IUriFactory, &uri_fac); pWds(hs);
        pWcs(s_sf,  (UINT32)wcslen(s_sf),  &hs); pGaf(hs, &kIID_IStorageFileStatics, &sf_stat); pWds(hs);
        pWcs(s_buf, (UINT32)wcslen(s_buf), &hs); pGaf(hs, &kIID_IBufferFactory, &buf_fac); pWds(hs);
        g_p8_buf_fac = buf_fac;
    }

    /* Temp file in GetTempPathW for ms-appdata:///temp/ */
    WCHAR gtmp[MAX_PATH] = { 0 }, app_name[64], app_full[MAX_PATH];
    GetTempPathW(MAX_PATH, gtmp);
    _snwprintf(app_name, 64, L"p8s4_ws_%lu_%llu.txt", (unsigned long)GetCurrentProcessId(), (unsigned long long)seed);
    _snwprintf(app_full, MAX_PATH, L"%ls%ls", gtmp, app_name);
    app_full[MAX_PATH - 1] = 0;
    write_bytes_file(app_full, "P8_APPDATA_OK", 13);

    /* TaskScheduler */
    IDispatch *ts_svc = NULL;
    if (CoCreateInstance(&kCLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &kIID_ITaskService, (void **)&ts_svc) == S_OK && ts_svc) {
        VARIANT vr; VariantInit(&vr);
        p8_disp_call(ts_svc, L"Connect", DISPATCH_METHOD, &vr, 0, NULL);
        VariantClear(&vr);
    }

    /* OPC Factory */
    P8OpcFac *opc_fac = NULL;
    CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, (void **)&opc_fac);

    /* Fusion */
    HMODULE hfus = LoadLibraryW(L"fusion.dll");
    typedef HRESULT (WINAPI *cac_t)(IAssemblyCache **, DWORD);
    cac_t pCAC = hfus ? (cac_t)(void *)GetProcAddress(hfus, "CreateAssemblyCache") : NULL;
    IAssemblyCache *fus_ac = NULL;
    if (pCAC) pCAC(&fus_ac, 0);

    /* SAPI Voice (routed to memory SpStream so no audio hardware needed) */
    void *voice = NULL;
    if (CoCreateInstance(&kCLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpVoice, &voice) == S_OK && voice) {
        const P8SpVoiceVt *vv = *(const P8SpVoiceVt **)voice;
        vv->SetNotifyWin32Event(voice);
        vv->SetInterest(voice, (1ULL << 1) | (1ULL << 2), (1ULL << 1) | (1ULL << 2));
        void *spstm = NULL;
        if (CoCreateInstance(&kCLSID_SpStream, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpStream, &spstm) == S_OK && spstm) {
            IStream *mem = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &mem) == S_OK && mem) {
                const P8SpStreamVt *sv = *(const P8SpStreamVt **)spstm;
                sv->SetBaseStream(spstm, mem, &kSPDFID_Wfx, NULL);
                vv->SetOutput(voice, (IUnknown *)spstm, FALSE);
                IStream_Release(mem);
            }
            IUnknown_Release((IUnknown *)spstm);
        }
    }

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 6u;
        if (op == 0 && uri_fac && sf_stat && pWcs && pWds) {
            sf_set_ctx(cfg, pool, seed, step, "ws_storagefile");
            if (step & 1u) {
                /* CreateStreamedFileAsync (heap-allocated handler + put_Completed await) */
                P8SfHandler *hdl = (P8SfHandler *)calloc(1, sizeof(P8SfHandler));
                HRESULT hr = E_OUTOFMEMORY, hres = E_FAIL;
                if (hdl) {
                    hdl->lpVtbl = &g_p8sfh_vtbl;
                    hdl->refs = 1;
                    hdl->payload = "STREAMED_P8";
                    void *hdn = NULL, *op_obj = NULL;
                    pWcs(L"streamed_p8.txt", 15, &hdn);
                    typedef HRESULT (STDMETHODCALLTYPE *csf_t)(void *, void *, IUnknown *, void *, void **);
                    hr = ((csf_t)(*(void ***)sf_stat)[8])(sf_stat, hdn, (IUnknown *)hdl, NULL, &op_obj);
                    pWds(hdn);
                    if (SUCCEEDED(hr) && op_obj) {
                        void *sf = NULL;
                        hres = p8_await_sf_op(op_obj, &sf);
                        if (sf) IUnknown_Release((IUnknown *)sf);
                        IUnknown_Release((IUnknown *)op_obj);
                    }
                    p8sfh_rl(hdl);
                }
                sf_log_step(cfg, pool, seed, step, "ws_storagefile", hr, 0, "m=stream,res=0x%lx", (unsigned long)hres);
            } else {
                /* GetFileFromApplicationUriAsync(ms-appdata:///temp/...) */
                WCHAR ubuf[160]; _snwprintf(ubuf, 160, L"ms-appdata:///temp/%ls", app_name);
                void *hu = NULL, *uobj = NULL;
                pWcs(ubuf, (UINT32)wcslen(ubuf), &hu);
                HRESULT hcu = ((HRESULT (STDMETHODCALLTYPE *)(void *, void *, void **))(*(void ***)uri_fac)[6])(uri_fac, hu, &uobj);
                pWds(hu);
                HRESULT hr = E_FAIL, hres = E_FAIL;
                if (SUCCEEDED(hcu) && uobj) {
                    void *op_obj = NULL;
                    hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, void *, void **))(*(void ***)sf_stat)[7])(sf_stat, uobj, &op_obj);
                    if (SUCCEEDED(hr) && op_obj) {
                        void *sf = NULL;
                        hres = p8_await_sf_op(op_obj, &sf);
                        if (sf) IUnknown_Release((IUnknown *)sf);
                        IUnknown_Release((IUnknown *)op_obj);
                    }
                    IUnknown_Release((IUnknown *)uobj);
                }
                sf_log_step(cfg, pool, seed, step, "ws_storagefile", hr, 0, "m=uri,res=0x%lx", (unsigned long)hres);
            }
        } else if (op == 1 && ts_svc) {
            sf_set_ctx(cfg, pool, seed, step, "ts_evtrig_vq");
            VARIANT tdv, z; VariantInit(&tdv); VariantInit(&z); z.vt = VT_I4; z.lVal = 0;
            HRESULT hr = p8_disp_call(ts_svc, L"NewTask", DISPATCH_METHOD, &tdv, 1, &z);
            LONG vq_cnt = -1; int has_vq_xml = 0, has_ch_xml = 0;
            if (SUCCEEDED(hr) && tdv.vt == VT_DISPATCH && tdv.pdispVal) {
                /* Add ComHandler action (TASK_ACTION_COM_HANDLER = 5) */
                VARIANT acts; VariantInit(&acts);
                if (p8_disp_call(tdv.pdispVal, L"Actions", DISPATCH_PROPERTYGET, &acts, 0, NULL) == S_OK &&
                    acts.vt == VT_DISPATCH && acts.pdispVal) {
                    VARIANT at, act; VariantInit(&at); VariantInit(&act);
                    at.vt = VT_I4; at.lVal = 5;
                    if (p8_disp_call(acts.pdispVal, L"Create", DISPATCH_METHOD, &act, 1, &at) == S_OK &&
                        act.vt == VT_DISPATCH && act.pdispVal) {
                        VARIANT cv, dv, vr; VariantInit(&cv); VariantInit(&dv); VariantInit(&vr);
                        cv.vt = VT_BSTR; cv.bstrVal = SysAllocString(L"{11223344-5566-7788-99AA-BBCCDDEEFF00}");
                        dv.vt = VT_BSTR; dv.bstrVal = SysAllocString(L"p8s4_comdata");
                        p8_disp_call(act.pdispVal, L"ClassId", DISPATCH_PROPERTYPUT, &vr, 1, &cv);
                        p8_disp_call(act.pdispVal, L"Data", DISPATCH_PROPERTYPUT, &vr, 1, &dv);
                        VariantClear(&cv); VariantClear(&dv); VariantClear(&vr);
                    }
                    VariantClear(&act);
                }
                VariantClear(&acts);

                VARIANT trigs; VariantInit(&trigs);
                if (p8_disp_call(tdv.pdispVal, L"Triggers", DISPATCH_PROPERTYGET, &trigs, 0, NULL) == S_OK &&
                    trigs.vt == VT_DISPATCH && trigs.pdispVal) {
                    VARIANT et, trig; VariantInit(&et); VariantInit(&trig);
                    et.vt = VT_I4; et.lVal = 0; /* TASK_TRIGGER_EVENT */
                    if (p8_disp_call(trigs.pdispVal, L"Create", DISPATCH_METHOD, &trig, 1, &et) == S_OK &&
                        trig.vt == VT_DISPATCH && trig.pdispVal) {
                        P8EvtTrig *ev = NULL;
                        if (IDispatch_QueryInterface(trig.pdispVal, &kIID_IEventTrigger, (void **)&ev) == S_OK && ev) {
                            IDispatch *vq = NULL;
                            if (ev->lpVtbl->get_ValueQueries(ev, &vq) == S_OK && vq) {
                                VARIANT pa[2], pr, vc;
                                VariantInit(&pa[0]); VariantInit(&pa[1]); VariantInit(&pr); VariantInit(&vc);
                                pa[1].vt = VT_BSTR; pa[1].bstrVal = SysAllocString(L"EvP8");
                                pa[0].vt = VT_BSTR; pa[0].bstrVal = SysAllocString(L"Event/System/EventID");
                                p8_disp_call(vq, L"Create", DISPATCH_METHOD, &pr, 2, pa);
                                VariantClear(&pa[0]); VariantClear(&pa[1]); VariantClear(&pr);
                                if (p8_disp_call(vq, L"Count", DISPATCH_PROPERTYGET, &vc, 0, NULL) == S_OK)
                                    vq_cnt = vc.lVal;
                                VARIANT xv; VariantInit(&xv);
                                if (p8_disp_call(tdv.pdispVal, L"XmlText", DISPATCH_PROPERTYGET, &xv, 0, NULL) == S_OK &&
                                    xv.vt == VT_BSTR && xv.bstrVal) {
                                    has_vq_xml = (wcsstr(xv.bstrVal, L"ValueQueries") && wcsstr(xv.bstrVal, L"EvP8")) ? 1 : 0;
                                    has_ch_xml = (wcsstr(xv.bstrVal, L"ComHandler") && wcsstr(xv.bstrVal, L"p8s4_comdata")) ? 1 : 0;
                                }
                                VariantClear(&xv);
                                ev->lpVtbl->put_ValueQueries(ev, NULL);
                                IDispatch_Release(vq);
                            }
                            ev->lpVtbl->Release(ev);
                        }
                    }
                    VariantClear(&trig);
                }
                VariantClear(&trigs);
            }
            VariantClear(&tdv);
            sf_log_step(cfg, pool, seed, step, "ts_evtrig_vq", hr, 0, "c=%ld,xml=%d,ch=%d",
                        (long)vq_cnt, has_vq_xml, has_ch_xml);
        } else if (op == 2 && fus_ac) {
            sf_set_ctx(cfg, pool, seed, step, "fusion_stream");
            IAssemblyCacheItem *item = NULL;
            HRESULT hr = IAssemblyCache_CreateAssemblyCacheItem(fus_ac, 0, NULL, &item, NULL);
            HRESULT hcm = E_FAIL; int cl_ok = 0;
            if (SUCCEEDED(hr) && item) {
                char aname[32]; snprintf(aname, sizeof aname, "P8FusS%u", (unsigned)(seed % 64u));
                WCHAR wfile[48]; _snwprintf(wfile, 48, L"%hs.dll", aname);
                IStream *stm = NULL;
                if (IAssemblyCacheItem_CreateStream(item, 0, wfile, 1, 0, &stm, NULL) == S_OK && stm) {
                    BYTE img[4096];
                    DWORD sz = build_clr_dll(img, sizeof img, aname, 1, 0, (WORD)step, 0);
                    ULONG wr = 0;
                    IStream_Write(stm, img, sz, &wr);
                    IStream *cl = NULL;
                    if (IStream_Clone(stm, &cl) == S_OK && cl) {
                        LARGE_INTEGER z = { 0 }; IStream_Seek(cl, z, STREAM_SEEK_SET, NULL);
                        BYTE mz[2] = { 0 }; ULONG rd = 0;
                        if (IStream_Read(cl, mz, 2, &rd) == S_OK && rd == 2 && mz[0] == 'M' && mz[1] == 'Z') cl_ok = 1;
                        IStream_Release(cl);
                    }
                    IStream_Revert(stm);
                    IStream_Release(stm);
                }
                ULONG disp = 0;
                hcm = IAssemblyCacheItem_Commit(item, 0, &disp);
                IAssemblyCacheItem_Release(item);
                if (SUCCEEDED(hcm)) {
                    WCHAR wfull[64]; _snwprintf(wfull, 64, L"%hs, Version=1.0.%u.0", aname, (unsigned)step);
                    ULONG ud = 0;
                    IAssemblyCache_UninstallAssembly(fus_ac, 0, wfull, NULL, &ud);
                }
            }
            sf_log_step(cfg, pool, seed, step, "fusion_stream", hcm, 0, "cl=%d", cl_ok);
        } else if (op == 3 && opc_fac) {
            sf_set_ctx(cfg, pool, seed, step, "opc_dsm");
            P8OpcPkg *pkg = NULL;
            HRESULT hr = opc_fac->lpVtbl->CreatePackage(opc_fac, &pkg);
            HRESULT hsig = E_FAIL, hval = E_FAIL, hrem = E_FAIL;
            DWORD vres = 99;
            if (SUCCEEDED(hr) && pkg) {
                P8OpcPartSet *ps = NULL;
                if (pkg->lpVtbl->GetPartSet(pkg, &ps) == S_OK && ps) {
                    IUnknown *uri = NULL; P8OpcPart *pt = NULL;
                    if (opc_fac->lpVtbl->CreatePartUri(opc_fac, L"/p8.txt", &uri) == S_OK && uri) {
                        if (ps->lpVtbl->CreatePart(ps, uri, L"text/plain", 0, &pt) == S_OK && pt) {
                            IStream *pstm = NULL;
                            if (pt->lpVtbl->GetContentStream(pt, &pstm) == S_OK && pstm) {
                                ULONG wr = 0; IStream_Write(pstm, "OPC_P8", 6, &wr);
                                IStream_Revert(pstm);
                                IStream_Release(pstm);
                            }
                            pt->lpVtbl->Release(pt);
                        }
                        IUnknown_Release(uri);
                    }
                    ps->lpVtbl->Release(ps);
                }
                P8OpcDSM *dsm = NULL;
                if (opc_fac->lpVtbl->CreateDigitalSignatureManager(opc_fac, pkg, &dsm) == S_OK && dsm) {
                    P8OpcSigOpts *opts = NULL;
                    if (dsm->lpVtbl->CreateSigningOptions(dsm, &opts) == S_OK && opts) {
                        opts->lpVtbl->SetSignatureId(opts, L"idP8");
                        opts->lpVtbl->SetSignatureMethod(opts, L"http://www.w3.org/2000/09/xmldsig#rsa-sha256");
                        opts->lpVtbl->SetDefaultDigestMethod(opts, L"http://www.w3.org/2001/04/xmlenc#sha256");
                        P8OpcSig * volatile sig_v = NULL;
                        volatile HRESULT hsig_v = E_FAIL;
                        DWORD exc_sg = 0;
                        SF_TRY {
                            P8OpcSig *tsig = NULL;
                            hsig_v = dsm->lpVtbl->Sign(dsm, NULL, opts, &tsig);
                            sig_v = tsig;
                        } SF_CATCH(exc_sg) { hsig_v = (HRESULT)exc_sg; sig_v = NULL; } SF_TRY_END;
                        hsig = hsig_v;
                        P8OpcSig *sig = sig_v;
                        if (SUCCEEDED(hsig) && sig) {
                            hval = dsm->lpVtbl->Validate(dsm, sig, NULL, &vres);
                            IUnknown *suri = NULL;
                            if (sig->lpVtbl->GetSignaturePartName(sig, &suri) == S_OK && suri) {
                                hrem = dsm->lpVtbl->RemoveSignature(dsm, suri);
                                IUnknown_Release(suri);
                            }
                            sig->lpVtbl->Release(sig);
                        }
                        opts->lpVtbl->Release(opts);
                    }
                    dsm->lpVtbl->Release(dsm);
                }
                pkg->lpVtbl->Release(pkg);
            }
            sf_log_step(cfg, pool, seed, step, "opc_dsm", hsig, 0, "val=0x%lx,vr=%lu,rem=0x%lx",
                        (unsigned long)hval, (unsigned long)vres, (unsigned long)hrem);
        } else if (op == 4) {
            sf_set_ctx(cfg, pool, seed, step, "adodb_rs");
            void *rs = NULL;
            HRESULT hr = CoCreateInstance(&kCLSID_ADODBRecordset, NULL, CLSCTX_INPROC_SERVER, &kIID__Recordset_60, &rs);
            P8AdoLong rc1 = -1, rc2 = -1;
            uint64_t ch = 0; HRESULT hgr = E_FAIL;
            if (SUCCEEDED(hr) && rs) {
                const P8AdoRsVt *rv = *(const P8AdoRsVt **)rs;
                void *flds = NULL;
                if (rv->get_Fields(rs, &flds) == S_OK && flds) {
                    const P8AdoFieldsVt *fv = *(const P8AdoFieldsVt **)flds;
                    VARIANT opt; VariantInit(&opt); opt.vt = VT_ERROR; opt.scode = DISP_E_PARAMNOTFOUND;
                    BSTR n0 = SysAllocString(L"K"), n1 = SysAllocString(L"B");
                    fv->Append(flds, n0, 200, 32, 0, opt);
                    fv->Append(flds, n1, 204, 128, 0x80, opt);
                    SysFreeString(n0); SysFreeString(n1);
                    if (rv->Open(rs, opt, opt, 3, 4, 0) == S_OK) {
                        void *f0 = NULL, *f1 = NULL;
                        VARIANT i0, i1; VariantInit(&i0); VariantInit(&i1);
                        i0.vt = VT_I4; i0.lVal = 0; i1.vt = VT_I4; i1.lVal = 1;
                        fv->get_Item(flds, i0, &f0);
                        fv->get_Item(flds, i1, &f1);
                        if (f0 && f1) {
                            const P8AdoFieldVt *f0v = *(const P8AdoFieldVt **)f0;
                            const P8AdoFieldVt *f1v = *(const P8AdoFieldVt **)f1;
                            for (int r = 0; r < 2; r++) {
                                rv->AddNew(rs, opt, opt);
                                VARIANT kv; VariantInit(&kv); kv.vt = VT_BSTR; kv.bstrVal = SysAllocString(r == 0 ? L"R0" : L"R1");
                                f0v->put_Value(f0, kv); VariantClear(&kv);
                                if (r == 0) {
                                    VARIANT c1, c2, g1; VariantInit(&c1); VariantInit(&c2); VariantInit(&g1);
                                    c1.vt = VT_BSTR; c1.bstrVal = SysAllocString(L"AB");
                                    c2.vt = VT_BSTR; c2.bstrVal = SysAllocString(L"CD");
                                    f1v->AppendChunk(f1, c1); f1v->AppendChunk(f1, c2);
                                    VariantClear(&c1); VariantClear(&c2);
                                    if (f1v->GetChunk(f1, 4, &g1) == S_OK && g1.vt == VT_BSTR) ch = hash_wstr(g1.bstrVal);
                                    VariantClear(&g1);
                                }
                            }
                            rv->UpdateBatch(rs, 3);
                            rv->MoveFirst(rs);
                            rv->Delete(rs, 1);
                            rv->get_RecordCount(rs, &rc1);
                            rv->CancelBatch(rs, 3);
                            rv->get_RecordCount(rs, &rc2);
                            rv->Requery(rs, 0);
                            VARIANT rows; VariantInit(&rows);
                            hgr = rv->GetRows(rs, -1, opt, opt, &rows);
                            VariantClear(&rows);
                        }
                        if (f0) IUnknown_Release((IUnknown *)f0);
                        if (f1) IUnknown_Release((IUnknown *)f1);
                        rv->Close(rs);
                    }
                    IUnknown_Release((IUnknown *)flds);
                }
                IUnknown_Release((IUnknown *)rs);
            }
            sf_log_step(cfg, pool, seed, step, "adodb_rs", hgr, 0, "rc=%ld/%ld,h=%016llx",
                        (long)rc1, (long)rc2, (unsigned long long)ch);
        } else {
            sf_set_ctx(cfg, pool, seed, step, "sapi_voice_stm");
            HRESULT hr = E_FAIL; DWORD st_p = 9, st_r = 9; ULONG ev_got = 0;
            if (voice) {
                const P8SpVoiceVt *vv = *(const P8SpVoiceVt **)voice;
                hr = vv->Speak(voice, L"P8", 0, NULL);
                P8SpEvent evs[4]; memset(evs, 0, sizeof evs);
                vv->GetEvents(voice, 4, evs, &ev_got);
                vv->Pause(voice);
                P8SpStatus st; memset(&st, 0, sizeof st);
                if (vv->GetStatus(voice, &st, NULL) == S_OK) st_p = st.dwRunningState;
                vv->Resume(voice);
                memset(&st, 0, sizeof st);
                if (vv->GetStatus(voice, &st, NULL) == S_OK) st_r = st.dwRunningState;
            }
            /* SpStream::Clone */
            int cl_ok = 0;
            void *sp = NULL;
            if (CoCreateInstance(&kCLSID_SpStream, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpStream, &sp) == S_OK && sp) {
                const P8SpStreamVt *sv = *(const P8SpStreamVt **)sp;
                WCHAR spf[MAX_PATH]; _snwprintf(spf, MAX_PATH, L"%ls\\sp_%llu_%u.bin", tmp_dir, (unsigned long long)seed, step);
                spf[MAX_PATH - 1] = 0;
                if (sv->BindToFile(sp, spf, 3, &kSPDFID_Wfx, NULL, 0) == S_OK) {
                    ULONG wr = 0; sv->Write(sp, "SAPI_P8!", 8, &wr);
                    LARGE_INTEGER z = { 0 }; sv->Seek(sp, z, STREAM_SEEK_SET, NULL);
                    void *cl = NULL;
                    if (sv->Clone(sp, &cl) == S_OK && cl) {
                        const P8SpStreamVt *cv = *(const P8SpStreamVt **)cl;
                        char rb[16] = { 0 }; ULONG rd = 0;
                        if (cv->Read(cl, rb, 8, &rd) == S_OK && rd == 8 && memcmp(rb, "SAPI_P8!", 8) == 0) cl_ok = 1;
                        IUnknown_Release((IUnknown *)cl);
                    }
                }
                IUnknown_Release((IUnknown *)sp);
                DeleteFileW(spf);
            }
            sf_log_step(cfg, pool, seed, step, "sapi_voice_stm", hr, 0, "ev=%lu,st=%lu/%lu,cl=%d",
                        (unsigned long)(ev_got >= 2 ? 2 : ev_got), (unsigned long)st_p, (unsigned long)st_r, cl_ok);
        }
    }

    if (voice) IUnknown_Release((IUnknown *)voice);
    if (fus_ac) IAssemblyCache_Release(fus_ac);
    if (hfus) FreeLibrary(hfus);
    if (opc_fac) opc_fac->lpVtbl->Release(opc_fac);
    if (ts_svc) IDispatch_Release(ts_svc);
    DeleteFileW(app_full);
    g_p8_buf_fac = NULL;
    if (buf_fac) IUnknown_Release((IUnknown *)buf_fac);
    if (sf_stat) IUnknown_Release((IUnknown *)sf_stat);
    if (uri_fac) IUnknown_Release((IUnknown *)uri_fac);
    if (hcb) FreeLibrary(hcb);
    return 1;
}

static DWORD WINAPI p8_winrt_ts_mt_worker(LPVOID arg)
{
    P8MtCtx *ctx = (P8MtCtx *)arg;
    HRESULT ihr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *voice = NULL;
    if (CoCreateInstance(&kCLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpVoice, &voice) == S_OK && voice) {
        const P8SpVoiceVt *vv = *(const P8SpVoiceVt **)voice;
        vv->SetNotifyWin32Event(voice);
        vv->SetInterest(voice, (1ULL << 1) | (1ULL << 2), (1ULL << 1) | (1ULL << 2));
        void *sp = NULL;
        if (CoCreateInstance(&kCLSID_SpStream, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpStream, &sp) == S_OK && sp) {
            IStream *mem = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &mem) == S_OK && mem) {
                const P8SpStreamVt *sv = *(const P8SpStreamVt **)sp;
                sv->SetBaseStream(sp, mem, &kSPDFID_Wfx, NULL);
                vv->SetOutput(voice, (IUnknown *)sp, FALSE);
                IStream_Release(mem);
            }
            IUnknown_Release((IUnknown *)sp);
        }
    }
    P8OpcFac *opc = NULL;
    CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, (void **)&opc);
    uint32_t iter = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        if (voice) {
            const P8SpVoiceVt *vv = *(const P8SpVoiceVt **)voice;
            vv->Speak(voice, L"MT", 0, NULL);
            P8SpEvent evs[4]; ULONG got = 0;
            vv->GetEvents(voice, 4, evs, &got);
            vv->Pause(voice);
            vv->Resume(voice);
        }
        if (opc && (iter & 3u) == 0) {
            P8OpcPkg *pkg = NULL;
            if (opc->lpVtbl->CreatePackage(opc, &pkg) == S_OK && pkg) {
                P8OpcDSM *dsm = NULL;
                if (opc->lpVtbl->CreateDigitalSignatureManager(opc, pkg, &dsm) == S_OK && dsm) {
                    P8OpcSigEnum *en = NULL;
                    if (dsm->lpVtbl->GetSignatureEnumerator(dsm, &en) == S_OK && en) en->lpVtbl->Release(en);
                    dsm->lpVtbl->Release(dsm);
                }
                pkg->lpVtbl->Release(pkg);
            }
        }
        iter++;
    }
    if (opc) opc->lpVtbl->Release(opc);
    if (voice) IUnknown_Release((IUnknown *)voice);
    if (SUCCEEDED(ihr)) CoUninitialize();
    return 0;
}

static int run_winrt_ts_stage3(sf_config_t *cfg)
{
    const char *pool = "winrt_ts";

    static const char kTsXmlSeed[] =
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
        "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
        "<Triggers><EventTrigger><Enabled>true</Enabled>"
        "<Subscription>&lt;QueryList&gt;&lt;Query Id=\"0\"&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>"
        "<ValueQueries><Value name=\"U\">Event/System/EventID</Value></ValueQueries>"
        "</EventTrigger></Triggers>"
        "<Actions><ComHandler><ClassId>{11223344-5566-7788-99AA-BBCCDDEEFF00}</ClassId></ComHandler></Actions>"
        "</Task>";

    static const char kOpcSigXmlSeed[] =
        "<Signature Id=\"idMut\" xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
        "<SignedInfo><CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>"
        "<SignatureMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#rsa-sha256\"/></SignedInfo>"
        "<SignatureValue>AQIDBA==</SignatureValue></Signature>";

    /* Deterministic minimal ZIP/OPC package seed (0-length EOCD + 1 stored entry "[Content_Types].xml") */
    static const BYTE kMinZipSeed[] = {
        /* Local file header */
        0x50,0x4B,0x03,0x04, 0x14,0x00, 0x00,0x00, 0x00,0x00, 0x00,0x00, 0x21,0x00,
        0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x13,0x00, 0x00,0x00,
        '[','C','o','n','t','e','n','t','_','T','y','p','e','s',']','.','x','m','l',
        /* Central directory header */
        0x50,0x4B,0x01,0x02, 0x14,0x00, 0x14,0x00, 0x00,0x00, 0x00,0x00, 0x00,0x00, 0x21,0x00,
        0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x13,0x00, 0x00,0x00,
        0x00,0x00, 0x00,0x00, 0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
        '[','C','o','n','t','e','n','t','_','T','y','p','e','s',']','.','x','m','l',
        /* End of central directory */
        0x50,0x4B,0x05,0x06, 0x00,0x00, 0x00,0x00, 0x01,0x00, 0x01,0x00,
        0x41,0x00,0x00,0x00, 0x31,0x00,0x00,0x00, 0x00,0x00
    };

    IDispatch *ts_svc = NULL;
    if (CoCreateInstance(&kCLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &kIID_ITaskService, (void **)&ts_svc) == S_OK && ts_svc) {
        VARIANT vr; VariantInit(&vr);
        p8_disp_call(ts_svc, L"Connect", DISPATCH_METHOD, &vr, 0, NULL);
        VariantClear(&vr);
    }
    P8OpcFac *opc_fac = NULL;
    CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, (void **)&opc_fac);

    /* 3A: Mutated TaskSchd XML, OPC ZIP, OPC Signature XML */
    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A030003ULL);
        uint32_t step = 8000;

        /* 3A-1: Mutated Task Scheduler <ValueQueries> XML */
        if (ts_svc) {
            BYTE buf[768];
            size_t slen = sizeof(kTsXmlSeed) - 1;
            memcpy(buf, kTsXmlSeed, slen);
            size_t ml = sf_mutate_blob(&rng, buf, slen, sizeof(buf) - 1);
            buf[ml] = 0;
            WCHAR wxml[768];
            int wn = MultiByteToWideChar(CP_UTF8, 0, (const char *)buf, (int)ml, wxml, 767);
            if (wn < 0) wn = 0;
            wxml[wn] = 0;
            VARIANT tdv, z; VariantInit(&tdv); VariantInit(&z); z.vt = VT_I4; z.lVal = 0;
            HRESULT hr = E_FAIL;
            if (p8_disp_call(ts_svc, L"NewTask", DISPATCH_METHOD, &tdv, 1, &z) == S_OK &&
                tdv.vt == VT_DISPATCH && tdv.pdispVal) {
                VARIANT xv, vr; VariantInit(&xv); VariantInit(&vr);
                xv.vt = VT_BSTR; xv.bstrVal = SysAllocStringLen(wxml, (UINT)wn);
                sf_set_ctx(cfg, pool, seed, step, "mut_ts_xml");
                volatile HRESULT h_tx = E_FAIL;
                DWORD exc_tx = 0;
                SF_TRY { h_tx = p8_disp_call(tdv.pdispVal, L"XmlText", DISPATCH_PROPERTYPUT, &vr, 1, &xv); } SF_CATCH(exc_tx) { h_tx = (HRESULT)exc_tx; } SF_TRY_END;
                hr = h_tx;
                VariantClear(&xv); VariantClear(&vr);
            }
            VariantClear(&tdv);
            sf_log_step(cfg, pool, seed, step++, "mut_ts_xml", hr, 0, "ml=%u", (unsigned)ml);
        }

        /* 3A-2: Mutated OPC .zip package */
        if (opc_fac) {
            BYTE buf[256];
            memcpy(buf, kMinZipSeed, sizeof kMinZipSeed);
            size_t ml = sf_mutate_blob(&rng, buf, sizeof kMinZipSeed, sizeof buf);
            IStream *stm = NULL;
            HRESULT hr = E_FAIL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
                ULONG wr = 0; IStream_Write(stm, buf, (ULONG)ml, &wr);
                LARGE_INTEGER z = { 0 }; IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
                P8OpcPkg * volatile pkg = NULL;
                volatile HRESULT h_oz = E_FAIL;
                DWORD exc_oz = 0;
                sf_set_ctx(cfg, pool, seed, step, "mut_opc_zip");
                SF_TRY {
                    P8OpcPkg *tp = NULL;
                    h_oz = opc_fac->lpVtbl->ReadPackageFromStream(opc_fac, stm, 0, &tp);
                    pkg = tp;
                } SF_CATCH(exc_oz) { h_oz = (HRESULT)exc_oz; pkg = NULL; } SF_TRY_END;
                hr = h_oz;
                if (SUCCEEDED(hr) && pkg) pkg->lpVtbl->Release(pkg);
                IStream_Release(stm);
            }
            sf_log_step(cfg, pool, seed, step++, "mut_opc_zip", hr, 0, "ml=%u", (unsigned)ml);

            /* 3A-3: Mutated OPC signature XML */
            BYTE xbuf[384];
            size_t xlen = sizeof(kOpcSigXmlSeed) - 1;
            memcpy(xbuf, kOpcSigXmlSeed, xlen);
            size_t xml_ml = sf_mutate_blob(&rng, xbuf, xlen, sizeof xbuf);
            P8OpcPkg *pkg = NULL;
            HRESULT hrep = E_FAIL;
            if (opc_fac->lpVtbl->CreatePackage(opc_fac, &pkg) == S_OK && pkg) {
                P8OpcDSM *dsm = NULL;
                if (opc_fac->lpVtbl->CreateDigitalSignatureManager(opc_fac, pkg, &dsm) == S_OK && dsm) {
                    IUnknown *suri = NULL;
                    if (opc_fac->lpVtbl->CreatePartUri(opc_fac, L"/package/services/digital-signature/xml-signature/s1.xml", &suri) == S_OK && suri) {
                        P8OpcSig * volatile sig = NULL;
                        volatile HRESULT h_os = E_FAIL;
                        DWORD exc_os = 0;
                        sf_set_ctx(cfg, pool, seed, step, "mut_opc_sigxml");
                        SF_TRY {
                            P8OpcSig *ts = NULL;
                            h_os = dsm->lpVtbl->ReplaceSignatureXml(dsm, suri, xbuf, (uint32_t)xml_ml, &ts);
                            sig = ts;
                            if (SUCCEEDED(h_os) && ts) {
                                DWORD vr = 0;
                                dsm->lpVtbl->Validate(dsm, ts, NULL, &vr);
                            }
                        } SF_CATCH(exc_os) { h_os = (HRESULT)exc_os; } SF_TRY_END;
                        hrep = h_os;
                        if (sig) sig->lpVtbl->Release(sig);
                        IUnknown_Release(suri);
                    }
                    dsm->lpVtbl->Release(dsm);
                }
                pkg->lpVtbl->Release(pkg);
            }
            sf_log_step(cfg, pool, seed, step++, "mut_opc_sigxml", hrep, 0, "ml=%u", (unsigned)xml_ml);
        }
    }

    if (opc_fac) opc_fac->lpVtbl->Release(opc_fac);
    if (ts_svc) IDispatch_Release(ts_svc);

    /* 3B: 150ms MT stress */
    {
        sf_set_ctx(cfg, pool, 0, 9999, "mt_stress");
        P8MtCtx mctx = { 0 };
        HANDLE ths[3] = { NULL, NULL, NULL };
        for (int i = 0; i < 3; i++) ths[i] = CreateThread(NULL, 0, p8_winrt_ts_mt_worker, &mctx, 0, NULL);
        Sleep(150);
        InterlockedExchange(&mctx.stop, 1);
        for (int i = 0; i < 3; i++) {
            if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }
        }
        sf_log_step(cfg, pool, 0, 9999, "mt_stress", 0, 0, "ok=1");
    }
    return 1;
}

/* =========================================================================
 * Main Driver
 * ========================================================================= */

int main(int argc, char **argv)
{
    sf_config_t cfg;
    int pr = sf_parse_args(&cfg, argc, argv);
    if (pr < 0) return 1;
    if (pr > 0) return 0;

    HRESULT co_hr = OleInitialize(NULL);
    SF_CHECK(&cfg, "main", 0, 0, "OleInitialize", SUCCEEDED(co_hr), "OleInitialize hr=0x%08lx", (unsigned long)co_hr);

    WCHAR tmp_dir[MAX_PATH];
    memset(tmp_dir, 0, sizeof tmp_dir);
    SF_CHECK(&cfg, "main", 0, 0, "sf_make_temp_dir", sf_make_temp_dir(tmp_dir, MAX_PATH, L"p8s4"), "temp dir failed");

    rpc_veh_begin();
    HANDLE wd = sf_watchdog_start(&cfg);

    /* Pool 1: com_rpc */
    if (sf_pool_enabled(&cfg, "com_rpc")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) run_com_rpc_stage1(&cfg, tmp_dir);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t si = 0; si < cfg.num_seeds; si++) {
                cfg.total_seeds++;
                if (!run_com_rpc_stage2_seed(&cfg, cfg.seed_start + si)) break;
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) run_com_rpc_stage3(&cfg, tmp_dir);
    }

    /* Pool 2: ole_prop */
    if (sf_pool_enabled(&cfg, "ole_prop")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) run_ole_prop_stage1(&cfg, tmp_dir);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t si = 0; si < cfg.num_seeds; si++) {
                cfg.total_seeds++;
                if (!run_ole_prop_stage2_seed(&cfg, cfg.seed_start + si, tmp_dir)) break;
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) run_ole_prop_stage3(&cfg);
    }

    /* Pool 3: winrt_ts */
    if (sf_pool_enabled(&cfg, "winrt_ts")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) run_winrt_ts_stage1(&cfg, tmp_dir);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t si = 0; si < cfg.num_seeds; si++) {
                cfg.total_seeds++;
                if (!run_winrt_ts_stage2_seed(&cfg, cfg.seed_start + si, tmp_dir)) break;
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) run_winrt_ts_stage3(&cfg);
    }

    sf_watchdog_stop(wd);
    rpc_veh_end();
    sf_veh_end();
    sf_rm_tree(tmp_dir);
    OleUninitialize();

    if (cfg.failures != 0) {
        fprintf(stderr, "TEST_P8S4_FUZZ_COM_OLE_RT_1440 FAILED (%u failures, %llu seeds, %llu steps)\n",
                (unsigned)cfg.failures, (unsigned long long)cfg.total_seeds,
                (unsigned long long)cfg.total_steps);
        return 1;
    }

    if (!cfg.diff_log) {
        printf("TEST_P8S4_FUZZ_COM_OLE_RT_1440 OK (%llu seeds, %llu steps)\n",
               (unsigned long long)cfg.total_seeds, (unsigned long long)cfg.total_steps);
    }
    return 0;
}
