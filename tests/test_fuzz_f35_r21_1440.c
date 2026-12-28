/*
 * test_fuzz_f35_r21_1440.c: Dual-arch regression tests for final Pass-1 Wave F35 + Pass-2 Wave R21
 * Win11 10.0.26100 differential fuzzer parity fixes:
 *   #129  (src/wmi.cpp)             : WQL WHERE __CLASS ISA '...' returns 0 rows (ISA requires embedded object)
 *   #130  (src/wldap32.cpp)         : ldap_bind[_s]A/W error precedence (0x51 SERVER_DOWN on unconnected unknown
 *                                     method, 0x07 when connected, 0x34 LDAP_UNAVAILABLE on bad SSPI cred without AV)
 *   #122b (src/oleaut32_typelib.cpp): PSDispatch iMethod==6 big-endian NdrConvert + deferred NdrCorrelationPass
 *                                     raising RPC_S_INVALID_BOUND (1734) vs RPC_X_BAD_STUB_DATA (1783)
 *   #97   (src/utildll.cpp)         : CompareElapsedTime 3rd param is bCompareSeconds & returns signed diff t1 - t2
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemcli.h>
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

static void wr32_le(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }
static void wr32_be(BYTE *p, DWORD v) { p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v; }

/* ==================================================================
 * #129: WMI WQL ISA on string properties (__CLASS, Name) -> 0 rows
 * ================================================================== */
static void test_129_wmi_isa(void)
{
    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc, "#129 CoCreateInstance WbemLocator hr=0x%lx", (unsigned long)hr);
    if (!loc) return;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc, "#129 ConnectServer hr=0x%lx", (unsigned long)hr);
    if (!svc) { IWbemLocator_Release(loc); return; }

    BSTR wql = SysAllocString(L"WQL");
    const wchar_t *zero_queries[] = {
        L"SELECT * FROM Win32_Process WHERE __CLASS ISA 'CIM_Process'",
        L"SELECT * FROM Win32_Process WHERE __CLASS ISA 'Win32_Process'",
        L"SELECT * FROM Win32_Process WHERE Name ISA 'Win32_Process'"
    };
    for (size_t i = 0; i < sizeof(zero_queries) / sizeof(zero_queries[0]); i++) {
        BSTR q = SysAllocString(zero_queries[i]);
        IEnumWbemClassObject *en = NULL;
        hr = IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
        CHECK(hr == S_OK && en != NULL, "#129 ExecQuery[%u] hr=0x%lx", (unsigned)i, (unsigned long)hr);
        if (en) {
            IWbemClassObject *co = NULL;
            ULONG got = 99;
            HRESULT nhr = IEnumWbemClassObject_Next(en, 2000, 1, &co, &got);
            CHECK(nhr == WBEM_S_FALSE && got == 0 && co == NULL,
                  "#129 string ISA[%u] returns 0 rows nhr=0x%lx got=%lu", (unsigned)i, (unsigned long)nhr, (unsigned long)got);
            if (co) IWbemClassObject_Release(co);
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(q);
    }

    /* Unfiltered query still returns rows */
    {
        BSTR q = SysAllocString(L"SELECT * FROM Win32_Process");
        IEnumWbemClassObject *en = NULL;
        hr = IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
        CHECK(hr == S_OK && en != NULL, "#129 unfiltered Win32_Process hr=0x%lx", (unsigned long)hr);
        if (en) {
            IWbemClassObject *co = NULL;
            ULONG got = 0;
            HRESULT nhr = IEnumWbemClassObject_Next(en, 2000, 1, &co, &got);
            CHECK(nhr == S_OK && got == 1 && co != NULL, "#129 unfiltered got=%lu", (unsigned long)got);
            if (co) IWbemClassObject_Release(co);
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(q);
    }

    /* TargetInstance ISA notification query still parses and returns S_OK / WBEM_S_TIMEDOUT */
    {
        BSTR nq = SysAllocString(L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'");
        IEnumWbemClassObject *en = NULL;
        hr = IWbemServices_ExecNotificationQuery(svc, wql, nq, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
        CHECK(hr == S_OK && en != NULL, "#129 ExecNotificationQuery TargetInstance ISA hr=0x%lx", (unsigned long)hr);
        if (en) {
            IWbemClassObject *ev = NULL;
            ULONG got = 99;
            HRESULT nhr = IEnumWbemClassObject_Next(en, WBEM_NO_WAIT, 1, &ev, &got);
            CHECK(nhr == (HRESULT)WBEM_S_TIMEDOUT && got == 0 && ev == NULL,
                  "#129 Notif Next nhr=0x%lx got=%lu", (unsigned long)nhr, (unsigned long)got);
            if (ev) IWbemClassObject_Release(ev);
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(nq);
    }

    SysFreeString(wql);
    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
}

/* ==================================================================
 * #130: wldap32 ldap_bind[_s]A/W error precedence & bad-cred safety
 * ================================================================== */
static DWORD WINAPI dummy_accept_thread(LPVOID param)
{
    SOCKET ls = (SOCKET)(uintptr_t)param;
    SOCKET c = accept(ls, NULL, NULL);
    if (c != INVALID_SOCKET) {
        BYTE tmp[64];
        DWORD tv = 500;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof tv);
        (void)recv(c, (char *)tmp, sizeof tmp, 0);
        closesocket(c);
    }
    return 0;
}

static void test_130_wldap_bounds(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "#130 WSAStartup");

    HMODULE hld = LoadLibraryA("wldap32.dll");
    CHECK(hld != NULL, "#130 LoadLibrary wldap32");
    if (!hld) return;

    typedef void *(__cdecl *ldap_initA_t)(const char *, ULONG);
    typedef ULONG (__cdecl *ldap_bindA_t)(void *, char *, char *, ULONG);
    typedef ULONG (__cdecl *ldap_bind_sA_t)(void *, char *, char *, ULONG);
    typedef ULONG (__cdecl *ldap_bind_sW_t)(void *, WCHAR *, WCHAR *, ULONG);
    typedef ULONG (__cdecl *ldap_unbind_s_t)(void *);
    typedef ULONG (__cdecl *ldap_gle_t)(void);

    ldap_initA_t   pInitA   = (ldap_initA_t)(void *)GetProcAddress(hld, "ldap_initA");
    ldap_bindA_t   pBindA   = (ldap_bindA_t)(void *)GetProcAddress(hld, "ldap_bindA");
    ldap_bind_sA_t pBindSA  = (ldap_bind_sA_t)(void *)GetProcAddress(hld, "ldap_bind_sA");
    ldap_bind_sW_t pBindSW  = (ldap_bind_sW_t)(void *)GetProcAddress(hld, "ldap_bind_sW");
    ldap_unbind_s_t pUnbind = (ldap_unbind_s_t)(void *)GetProcAddress(hld, "ldap_unbind_s");
    ldap_gle_t     pGle     = (ldap_gle_t)(void *)GetProcAddress(hld, "LdapGetLastError");
    CHECK(pInitA && pBindA && pBindSA && pBindSW && pUnbind && pGle, "#130 wldap32 exports");
    if (!pInitA || !pBindA || !pBindSA || !pBindSW || !pUnbind || !pGle) return;

    /* Find a guaranteed-closed loopback port by binding ephemeral port then closing it */
    SOCKET closed_s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in csa;
    memset(&csa, 0, sizeof csa);
    csa.sin_family = AF_INET;
    csa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    csa.sin_port = 0;
    int clen = sizeof csa;
    ULONG closed_port = 65433;
    if (closed_s != INVALID_SOCKET && bind(closed_s, (struct sockaddr *)&csa, sizeof csa) == 0 &&
        getsockname(closed_s, (struct sockaddr *)&csa, &clen) == 0) {
        closed_port = ntohs(csa.sin_port);
    }
    if (closed_s != INVALID_SOCKET) closesocket(closed_s);

    /* 1. Unconnected closed port: unknown method -> 0x51 (LDAP_SERVER_DOWN); bad SSPI cred -> 0x34 (LDAP_UNAVAILABLE) */
    void *ld = pInitA("127.0.0.1", closed_port);
    CHECK(ld != NULL, "#130 ldap_initA closed port");
    if (ld) {
        ULONG r_unkA = pBindSA(ld, "cn=u", NULL, 0x9999);
        CHECK(r_unkA == 0x51u && pGle() == 0x51u, "#130 closed port bind_sA(0x9999) rc=0x%lx gle=0x%lx",
              (unsigned long)r_unkA, (unsigned long)pGle());
        ULONG r_unkW = pBindSW(ld, L"cn=u", NULL, 0x9999);
        CHECK(r_unkW == 0x51u, "#130 closed port bind_sW(0x9999) rc=0x%lx", (unsigned long)r_unkW);
        ULONG r_unk_async = pBindA(ld, "cn=u", NULL, 0x9999);
        CHECK(r_unk_async == ~0u && pGle() == 0x51u, "#130 closed port bindA(0x9999) id=0x%lx gle=0x%lx",
              (unsigned long)r_unk_async, (unsigned long)pGle());
        ULONG r_badA = pBindSA(ld, "cn=u", (char *)(uintptr_t)0x1234, 0x0486);
        CHECK(r_badA == 0x34u && pGle() == 0x34u, "#130 bad cred NEGOTIATE rc=0x%lx gle=0x%lx",
              (unsigned long)r_badA, (unsigned long)pGle());
        ULONG r_badW = pBindSW(ld, L"cn=u", (WCHAR *)(uintptr_t)0x1234, 0x1086);
        CHECK(r_badW == 0x34u, "#130 bad cred NTLM rc=0x%lx", (unsigned long)r_badW);
        ULONG r_bad_async = pBindA(ld, "cn=u", (char *)(uintptr_t)0x1234, 0x0486);
        CHECK(r_bad_async == ~0u && pGle() == 0x34u, "#130 async bad cred NEGOTIATE id=0x%lx gle=0x%lx",
              (unsigned long)r_bad_async, (unsigned long)pGle());
        pUnbind(ld);
    }

    /* 2. Reachable loopback TCP listener: unknown method connects then returns 0x07 (LDAP_AUTH_METHOD_NOT_SUPPORTED) */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in lsa;
    memset(&lsa, 0, sizeof lsa);
    lsa.sin_family = AF_INET;
    lsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    lsa.sin_port = 0;
    int llen = sizeof lsa;
    if (ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&lsa, sizeof lsa) == 0 &&
        listen(ls, 2) == 0 && getsockname(ls, (struct sockaddr *)&lsa, &llen) == 0) {
        HANDLE th = CreateThread(NULL, 0, dummy_accept_thread, (LPVOID)(uintptr_t)ls, 0, NULL);
        void *ld2 = pInitA("127.0.0.1", ntohs(lsa.sin_port));
        CHECK(ld2 != NULL, "#130 ldap_initA listening port");
        if (ld2) {
            ULONG r_ok_unkA = pBindSA(ld2, "cn=u", NULL, 0x9999);
            CHECK(r_ok_unkA == 0x07u, "#130 connected bind_sA(0x9999) rc=0x%lx (want 0x07)", (unsigned long)r_ok_unkA);
            ULONG r_ok_unkW = pBindSW(ld2, L"cn=u", NULL, 0x9999);
            CHECK(r_ok_unkW == 0x07u, "#130 connected bind_sW(0x9999) rc=0x%lx (want 0x07)", (unsigned long)r_ok_unkW);
            ULONG r_ok_bad = pBindSA(ld2, "cn=u", (char *)(uintptr_t)0x1234, 0x0486);
            CHECK(r_ok_bad == 0x34u, "#130 connected bad cred rc=0x%lx (want 0x34)", (unsigned long)r_ok_bad);
            pUnbind(ld2);
        }
        closesocket(ls);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    } else if (ls != INVALID_SOCKET) {
        closesocket(ls);
    }
}

/* ==================================================================
 * #122b: PSDispatch iMethod==6 BE NdrConvert + deferred correlation
 * ================================================================== */
static const GUID kCLSID_PSDispatch  = { 0x00020420, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_IPSFactoryBuf = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };
static const GUID kIID_IRpcChanBuf   = { 0xD5F56B60, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };

typedef struct { const IRpcChannelBufferVtbl *lpVtbl; LONG refs; } MiniChan;
static HRESULT WINAPI ch_qi(IRpcChannelBuffer *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IRpcChanBuf)) { *o = t; ((MiniChan *)t)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ch_ar(IRpcChannelBuffer *t) { return (ULONG)InterlockedIncrement(&((MiniChan *)t)->refs); }
static ULONG WINAPI ch_rl(IRpcChannelBuffer *t) { return (ULONG)InterlockedDecrement(&((MiniChan *)t)->refs); }
static HRESULT WINAPI ch_getbuf(IRpcChannelBuffer *t, RPCOLEMESSAGE *m, REFIID r)
{
    (void)t; (void)r;
    m->Buffer = CoTaskMemAlloc(m->cbBuffer ? m->cbBuffer : 16);
    return m->Buffer ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI ch_send(IRpcChannelBuffer *t, RPCOLEMESSAGE *m, ULONG *st) { (void)t; (void)m; if (st) *st = 0; return E_NOTIMPL; }
static HRESULT WINAPI ch_free(IRpcChannelBuffer *t, RPCOLEMESSAGE *m) { (void)t; if (m->Buffer) { CoTaskMemFree(m->Buffer); m->Buffer = NULL; } return S_OK; }
static HRESULT WINAPI ch_dest(IRpcChannelBuffer *t, DWORD *d, void **p) { (void)t; if (d) *d = MSHCTX_INPROC; if (p) *p = NULL; return S_OK; }
static HRESULT WINAPI ch_conn(IRpcChannelBuffer *t) { (void)t; return S_OK; }
static const IRpcChannelBufferVtbl g_ch_vtbl = { ch_qi, ch_ar, ch_rl, ch_getbuf, ch_send, ch_free, ch_dest, ch_conn };

typedef struct { const IDispatchVtbl *lpVtbl; LONG refs; int invoked; } MiniDisp;
static HRESULT WINAPI d_qi(IDispatch *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) { *o = t; ((MiniDisp *)t)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI d_ar(IDispatch *t) { return (ULONG)InterlockedIncrement(&((MiniDisp *)t)->refs); }
static ULONG WINAPI d_rl(IDispatch *t) { return (ULONG)InterlockedDecrement(&((MiniDisp *)t)->refs); }
static HRESULT WINAPI d_gtic(IDispatch *t, UINT *c) { (void)t; *c = 0; return S_OK; }
static HRESULT WINAPI d_gti(IDispatch *t, UINT i, LCID l, ITypeInfo **p) { (void)t; (void)i; (void)l; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI d_gids(IDispatch *t, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)t; (void)r; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI d_inv(IDispatch *t, DISPID id, REFIID r, LCID l, WORD fl, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)r; (void)l; (void)fl; (void)dp; (void)ei; (void)ae;
    ((MiniDisp *)t)->invoked++;
    if (res) { V_VT(res) = VT_I4; V_I4(res) = (LONG)id + 1; }
    return S_OK;
}
static const IDispatchVtbl g_d_vtbl = { d_qi, d_ar, d_rl, d_gtic, d_gti, d_gids, d_inv };

static jmp_buf g_jb;
static volatile DWORD g_exc = 0;
static volatile LONG g_armed = 0;
static LONG CALLBACK psoa_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_armed && (c == 1783u || c == 1734u || c == 1733u || c == 1780u)) {
        g_armed = 0;
        g_exc = c;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD invoke_stub(IRpcStubBuffer *stub, IRpcChannelBuffer *ch, ULONG drep, BYTE *buf, ULONG len, HRESULT *out_hr)
{
    RPCOLEMESSAGE msg;
    memset(&msg, 0, sizeof msg);
    msg.dataRepresentation = drep;
    msg.Buffer = buf;
    msg.cbBuffer = len;
    msg.iMethod = 6;
    PVOID vh = AddVectoredExceptionHandler(1, psoa_veh);
    g_exc = 0;
    HRESULT hr = S_OK;
    if (setjmp(g_jb) == 0) {
        g_armed = 1;
        hr = IRpcStubBuffer_Invoke(stub, &msg, ch);
        g_armed = 0;
    }
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (msg.Buffer && msg.Buffer != buf) CoTaskMemFree(msg.Buffer);
    if (out_hr) *out_hr = hr;
    return g_exc;
}

static void test_122b_psdispatch_ndr(void)
{
    IPSFactoryBuffer *psf = NULL;
    HRESULT hr = CoGetClassObject(&kCLSID_PSDispatch, CLSCTX_INPROC_SERVER, NULL, &kIID_IPSFactoryBuf, (void **)&psf);
    CHECK(hr == S_OK && psf, "#122b CoGetClassObject PSDispatch hr=0x%lx", (unsigned long)hr);
    if (!psf) return;

    MiniDisp srv = { &g_d_vtbl, 1, 0 };
    MiniChan ch  = { &g_ch_vtbl, 1 };
    IRpcStubBuffer *stub = NULL;
    hr = IPSFactoryBuffer_CreateStub(psf, &IID_IDispatch, (IUnknown *)&srv, &stub);
    CHECK(hr == S_OK && stub, "#122b CreateStub hr=0x%lx", (unsigned long)hr);
    if (!stub) { IPSFactoryBuffer_Release(psf); return; }

    HRESULT out_hr = S_OK;
    BYTE buf[104];

    /* 1. Big-endian (dataRepresentation=0), rgv_max=0, BE idx_max<0, BE ref_max<0 -> 1734 (p8s4 s=6 & s=16) */
    memset(buf, 0, sizeof buf);
    wr32_be(buf + 28, 0x00010000u); /* rgv_ref != 0 */
    wr32_be(buf + 36, 0x00030000u); /* cArgs != rgv_max */
    wr32_be(buf + 44, 0u);          /* rgv_max = 0 */
    wr32_be(buf + 48, 0xEB88359Fu); /* cVarRef */
    wr32_be(buf + 52, 0xDACA484Bu); /* idx_max < 0 */
    wr32_be(buf + 56, 0xA3ED8474u); /* ref_max < 0 */
    DWORD exc = invoke_stub(stub, (IRpcChannelBuffer *)&ch, 0u, buf, 104, &out_hr);
    CHECK(exc == 1734u, "#122b BE neg idx_max + neg ref_max -> 1734 (got %lu hr=0x%lx)", (unsigned long)exc, (unsigned long)out_hr);

    /* 2. Big-endian (dataRepresentation=0), BE idx_max<0, BE ref_max>0 past buf end -> 1783 (p8s4 s=15) */
    wr32_be(buf + 52, 0xB3D59ED6u); /* idx_max < 0 */
    wr32_be(buf + 56, 0x296A66ABu); /* ref_max > 0 -> NdrConvert hits BufferEnd -> 1783 */
    exc = invoke_stub(stub, (IRpcChannelBuffer *)&ch, 0u, buf, 68, &out_hr);
    CHECK(exc == 1783u, "#122b BE neg idx_max + pos OOB ref_max -> 1783 (got %lu)", (unsigned long)exc);

    /* 3. Big-endian (dataRepresentation=0), BE idx_max>0 past buf end -> 1783 (p8s4 s=7,9,11,14) */
    wr32_be(buf + 52, 0x53E0536Fu); /* idx_max > 0 -> 1783 */
    exc = invoke_stub(stub, (IRpcChannelBuffer *)&ch, 0u, buf, 89, &out_hr);
    CHECK(exc == 1783u, "#122b BE pos OOB idx_max -> 1783 (got %lu)", (unsigned long)exc);

    /* 4. Big-endian truncated 48B buffer (missing cVarRef) -> 1783 (p8s4 s=1..5) */
    exc = invoke_stub(stub, (IRpcChannelBuffer *)&ch, 0u, buf, 48, &out_hr);
    CHECK(exc == 1783u, "#122b BE truncated 48B -> 1783 (got %lu)", (unsigned long)exc);

    /* 5. Little-endian (NDR_LOCAL_DATA_REPRESENTATION): deferred correlation lets neg idx_max raise 1734 */
    memset(buf, 0, sizeof buf);
    wr32_le(buf + 28, 0x00020000u); /* rgv_ref */
    wr32_le(buf + 36, 1u);          /* cArgs = 1 != rgv_max(0) */
    wr32_le(buf + 44, 0u);          /* rgv_max = 0 */
    wr32_le(buf + 48, 1u);          /* cVarRef */
    wr32_le(buf + 52, 0x80000001u); /* idx_max < 0 -> 1734 */
    exc = invoke_stub(stub, (IRpcChannelBuffer *)&ch, NDR_LOCAL_DATA_REPRESENTATION, buf, 64, &out_hr);
    CHECK(exc == 1734u, "#122b LE deferred corr neg idx_max -> 1734 (got %lu)", (unsigned long)exc);

    /* 6. Little-endian: neg ref_max -> 1734 */
    wr32_le(buf + 52, 0u);          /* idx_max = 0 */
    wr32_le(buf + 56, 0x80000002u); /* ref_max < 0 -> 1734 */
    exc = invoke_stub(stub, (IRpcChannelBuffer *)&ch, NDR_LOCAL_DATA_REPRESENTATION, buf, 64, &out_hr);
    CHECK(exc == 1734u, "#122b LE neg ref_max -> 1734 (got %lu)", (unsigned long)exc);

    /* 7. Little-endian: mismatched cArgs=1 vs rgv_max=0 with valid remaining counts -> deferred corr 1783 */
    wr32_le(buf + 48, 0u);          /* cVarRef = 0 */
    wr32_le(buf + 52, 0u);          /* idx_max = 0 */
    wr32_le(buf + 56, 0u);          /* ref_max = 0 */
    exc = invoke_stub(stub, (IRpcChannelBuffer *)&ch, NDR_LOCAL_DATA_REPRESENTATION, buf, 64, &out_hr);
    CHECK(exc == 1783u, "#122b LE deferred corr mismatch -> 1783 (got %lu)", (unsigned long)exc);

    /* 8. Valid little-endian 0-arg Invoke succeeds (S_OK, calls server IDispatch::Invoke) */
    memset(buf, 0, sizeof buf);
    wr32_le(buf + 0, 77u);          /* dispId = 77 */
    wr32_le(buf + 24, DISPATCH_METHOD | 0x000C0000u); /* want result, no EXCEPINFO/pArgErr */
    exc = invoke_stub(stub, (IRpcChannelBuffer *)&ch, NDR_LOCAL_DATA_REPRESENTATION, buf, 56, &out_hr);
    CHECK(exc == 0u && out_hr == S_OK && srv.invoked == 1,
          "#122b LE valid 0-arg Invoke exc=%lu hr=0x%lx invoked=%d", (unsigned long)exc, (unsigned long)out_hr, srv.invoked);

    IRpcStubBuffer_Disconnect(stub);
    IRpcStubBuffer_Release(stub);
    IPSFactoryBuffer_Release(psf);
}

/* ==================================================================
 * #97: utildll!CompareElapsedTime bCompareSeconds & signed diff
 * ================================================================== */
typedef struct { USHORT days, hours, minutes, seconds; } ELAPSED_T;

static void test_97_utildll_compare_elapsed(void)
{
    HMODULE hm = LoadLibraryA("utildll.dll");
    CHECK(hm != NULL, "#97 LoadLibrary utildll");
    if (!hm) return;

    typedef INT (WINAPI *cmp_t)(const ELAPSED_T *, const ELAPSED_T *, BOOL);
    cmp_t pCmp = (cmp_t)(void *)GetProcAddress(hm, "CompareElapsedTime");
    CHECK(pCmp != NULL, "#97 GetProcAddress CompareElapsedTime");
    if (!pCmp) return;

    ELAPSED_T e1 = { 1, 2, 3, 4 }, e2 = { 1, 2, 3, 59 };
    CHECK(pCmp(&e1, &e2, FALSE) == 0,   "#97 FALSE ignores seconds: got %d", (int)pCmp(&e1, &e2, FALSE));
    CHECK(pCmp(&e1, &e2, TRUE)  == -55, "#97 TRUE returns 4-59=-55: got %d", (int)pCmp(&e1, &e2, TRUE));
    CHECK(pCmp(&e2, &e1, TRUE)  == 55,  "#97 TRUE returns 59-4=+55: got %d", (int)pCmp(&e2, &e1, TRUE));
    CHECK(pCmp(&e1, &e1, FALSE) == 0 && pCmp(&e1, &e1, TRUE) == 0, "#97 equal -> 0");

    ELAPSED_T d1 = { 3, 0, 0, 0 }, d2 = { 1, 23, 59, 59 };
    CHECK(pCmp(&d1, &d2, FALSE) == 2 && pCmp(&d1, &d2, TRUE) == 2, "#97 days diff=+2");
    CHECK(pCmp(&d2, &d1, FALSE) == -2, "#97 days diff=-2");

    ELAPSED_T h1 = { 1, 2, 0, 0 }, h2 = { 1, 7, 0, 0 };
    CHECK(pCmp(&h1, &h2, FALSE) == -5 && pCmp(&h2, &h1, TRUE) == 5, "#97 hours diff=+-5");

    ELAPSED_T m1 = { 1, 2, 10, 0 }, m2 = { 1, 2, 3, 59 };
    CHECK(pCmp(&m1, &m2, FALSE) == 7 && pCmp(&m2, &m1, TRUE) == -7, "#97 minutes diff=+-7");

    SetLastError(0);
    CHECK(pCmp(NULL, &e1, TRUE) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "#97 NULL pTime1 safe");
    SetLastError(0);
    CHECK(pCmp(&e1, NULL, FALSE) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "#97 NULL pTime2 safe");
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_129_wmi_isa();
    test_130_wldap_bounds();
    test_122b_psdispatch_ndr();
    test_97_utildll_compare_elapsed();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_F35_R21_1440 FAILED: %d passed, %d failed\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_FUZZ_F35_R21_1440 OK (%d checks)\n", g_pass);
    return 0;
}
