/* rpcrt4's NDR engine and plain RPC runtime (tests/rpcndr_test.idl, stubs by widl -Oif):
 *  - a stubless proxy and an interpreted stub in one process over a loopback channel, every type class;
 *  - hostile messages to the stub (IRpcStubBuffer::Invoke) and hostile replies to the proxy: refused with
 *    RPC_X_BAD_STUB_DATA, nothing reaches the object or past the caller's memory;
 *  - plain RPC between two processes over ncalrpc and ncacn_np (string bindings, the endpoint mapper, context
 *    handles and their rundown when a client dies, impersonation);
 *  - the object interface across processes through out-of-process COM (the proxy/stub DLL rpcndr_ps.dll).
 * "rpcndr.exe cross": the server is the other architecture's build. */
#define COBJMACROS
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stddef.h>
#include "rpcndr_test.h"

static int fails;
#define CHECK(c) do { if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
#define CHECK_EQ(a, b) do { long long _a = (long long)(a), _b = (long long)(b); if (_a != _b) { fails++; printf("FAIL %s:%d: %s = %lld, expected %lld\n", __FILE__, __LINE__, #a, _a, _b); } } while (0)

static const CLSID CLSID_NdrTest = { 0x5d2f6a43, 0x8b1c, 0x4e7a, { 0x9c, 0x3d, 0x2e, 0x1f, 0x0a, 0x9b, 0x8c, 0x71 } };
static const CLSID CLSID_NdrTestPS = { 0x5d2f6a44, 0x8b1c, 0x4e7a, { 0x9c, 0x3d, 0x2e, 0x1f, 0x0a, 0x9b, 0x8c, 0x71 } };
#define HR_BAD_STUB_DATA ((HRESULT)0x800706F7)

void *__RPC_USER MIDL_user_allocate(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n); }
void __RPC_USER MIDL_user_free(void *p) { HeapFree(GetProcessHeap(), 0, p); }

/* ======================================================================== the object (both processes) */

typedef struct { INdrObj2 iface; LONG refs; LONG calls; INdrDual dual; } Obj;
static Obj *impl(INdrObj2 *i) { return (Obj *)i; }
static HRESULT WINAPI obj_qi(INdrObj2 *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_INdrObj) || IsEqualIID(iid, &IID_INdrObj2)) {
        *out = This; INdrObj2_AddRef(This); return S_OK;
    }
    if (IsEqualIID(iid, &IID_INdrDual) || IsEqualIID(iid, &IID_IDispatch)) { *out = &impl(This)->dual; INdrObj2_AddRef(This); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI obj_addref(INdrObj2 *This) { return InterlockedIncrement(&impl(This)->refs); }
static ULONG WINAPI obj_release(INdrObj2 *This)
{
    LONG r = InterlockedDecrement(&impl(This)->refs);
    if (!r) HeapFree(GetProcessHeap(), 0, impl(This));
    return r;
}
static HRESULT WINAPI obj_sum(INdrObj2 *This, LONG n, LONG *a, LONG *r)
{
    impl(This)->calls++;
    LONG s = 0;
    for (LONG i = 0; i < n; i++) s += a[i];
    *r = s;
    return n == 3 ? S_FALSE : S_OK;
}
static HRESULT WINAPI obj_echo(INdrObj2 *This, IUnknown *in, IUnknown **out)
{
    impl(This)->calls++;
    *out = NULL;
    if (!in) return E_INVALIDARG;
    /* a call back into the caller's object (in another process: a callback) */
    INdrObj *o = NULL;
    if (SUCCEEDED(IUnknown_QueryInterface(in, &IID_INdrObj, (void **)&o))) {
        LONG v[2] = { 20, 22 }, r = 0;
        HRESULT hr = INdrObj_Sum(o, 2, v, &r);
        INdrObj_Release(o);
        if (hr != S_OK || r != 42) return E_FAIL;
    }
    IUnknown_AddRef(in);
    *out = in;
    IUnknown *id = NULL, *mine = NULL;
    IUnknown_QueryInterface(in, &IID_IUnknown, (void **)&id);
    INdrObj2_QueryInterface(This, &IID_IUnknown, (void **)&mine);
    HRESULT hr = id && id == mine ? S_FALSE : S_OK;   /* S_FALSE: our own object came back */
    if (id) IUnknown_Release(id);
    if (mine) IUnknown_Release(mine);
    return hr;
}
static HRESULT WINAPI obj_cplx(INdrObj2 *This, cplx_t *c, float f, double *d)
{
    impl(This)->calls++;
    LONG s = 0;
    for (LONG i = 0; i < c->n; i++) { s += c->p[i]; c->p[i] *= 2; }
    *d = c->d + f + s;
    if (c->name && !strcmp(c->name, "in")) {
        CoTaskMemFree(c->name);   /* object interfaces: the stub's memory is CoTaskMem (NdrOleAllocate) */
        c->name = CoTaskMemAlloc(4);
        strcpy(c->name, "out");
    }
    return S_OK;
}
static HRESULT WINAPI obj_iid(INdrObj2 *This, REFIID riid, void **pv) { impl(This)->calls++; return INdrObj2_QueryInterface(This, riid, pv); }
static HRESULT WINAPI obj_fill(INdrObj2 *This, LONG n, LONG *buf, LONG *got)
{
    impl(This)->calls++;
    LONG k = n / 2;
    for (LONG i = 0; i < k; i++) buf[i] = 100 + i;
    *got = k;
    return S_OK;
}
static HRESULT WINAPI obj_name(INdrObj2 *This, BSTR *s, BSTR in)
{
    impl(This)->calls++;
    WCHAR b[64];
    swprintf(b, 64, L"hello %s", in ? in : L"(null)");
    *s = SysAllocString(b);
    return S_OK;
}
static HRESULT WINAPI obj_uni(INdrObj2 *This, LONG k, nu_t *u, LONG *r)
{
    impl(This)->calls++;
    *r = k == 1 ? u->l : k == 2 ? (LONG)u->d : k == 3 ? (LONG)wcslen(u->s) : -1;
    return S_OK;
}
static HRESULT WINAPI obj_more(INdrObj2 *This, LONG a, LONG *b)
{
    impl(This)->calls++;
    if (a == 0x5E40001) RaiseException(RPC_S_CALL_FAILED, 0, 0, NULL);
    *b = a * 3;
    return S_OK;
}
static HRESULT WINAPI obj_inc(INdrObj2 *This, LONG *v, hyper h, double d, hyper *r) { impl(This)->calls++; *v += 1; *r = h + (hyper)d; return S_OK; }
static HRESULT WINAPI obj_bcnf(INdrObj2 *This, bc_t *b, LONG *r)
{
    impl(This)->calls++;
    LONG s = 0;
    for (LONG i = 0; i < b->c.n; i++) s += b->c.a[i];
    *r = s + (b->s ? (LONG)strlen(b->s) * 1000 : -1);
    return S_OK;
}
static HRESULT WINAPI obj_big(INdrObj2 *This, LONG n, big_t *a, LONG *r) { impl(This)->calls++; *r = n; return S_OK; }
static HRESULT WINAPI obj_deep(INdrObj2 *This, node_t *l, LONG *n) { impl(This)->calls++; *n = 0; for (; l; l = l->next) ++*n; return S_OK; }
static HRESULT WINAPI obj_fullmix(INdrObj2 *This, LONG *a, simple_t *s, LONG *r) { impl(This)->calls++; *r = (a ? *a : 0) + (s ? s->l : 0); return S_OK; }
static INdrObj2Vtbl obj_vtbl = { obj_qi, obj_addref, obj_release, obj_sum, obj_echo, obj_cplx, obj_iid, obj_fill, obj_name, obj_uni, obj_more, obj_inc,
                                 obj_bcnf, obj_big, obj_deep, obj_fullmix };
/* the dual interface (a tear-off of the same object): Twice through the proxy/stub DLL, IDispatch through the base */
static Obj *dimpl(INdrDual *d) { return (Obj *)((char *)d - offsetof(Obj, dual)); }
static HRESULT WINAPI dual_qi(INdrDual *This, REFIID iid, void **out) { return obj_qi(&dimpl(This)->iface, iid, out); }
static ULONG WINAPI dual_addref(INdrDual *This) { return obj_addref(&dimpl(This)->iface); }
static ULONG WINAPI dual_release(INdrDual *This) { return obj_release(&dimpl(This)->iface); }
static HRESULT WINAPI dual_count(INdrDual *This, UINT *n) { *n = 0; return S_OK; }
static HRESULT WINAPI dual_typeinfo(INdrDual *This, UINT i, LCID lcid, ITypeInfo **ti) { *ti = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dual_ids(INdrDual *This, REFIID riid, LPOLESTR *names, UINT n, LCID lcid, DISPID *ids)
{
    if (n == 1 && !wcscmp(names[0], L"Twice")) { ids[0] = 7; return S_OK; }
    for (UINT i = 0; i < n; i++) ids[i] = DISPID_UNKNOWN;
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI dual_invoke(INdrDual *This, DISPID id, REFIID riid, LCID lcid, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    dimpl(This)->calls++;
    if (id == 999) RaiseException(RPC_S_CALL_FAILED, 0, 0, NULL);
    if (id != 7) return DISP_E_MEMBERNOTFOUND;
    if (!dp || dp->cArgs != 1) return DISP_E_BADPARAMCOUNT;
    if (V_VT(&dp->rgvarg[0]) != VT_I4) return DISP_E_TYPEMISMATCH;
    if (res) { V_VT(res) = VT_I4; V_I4(res) = 2 * V_I4(&dp->rgvarg[0]); }
    return S_OK;
}
static HRESULT WINAPI dual_twice(INdrDual *This, LONG a, LONG *r) { dimpl(This)->calls++; *r = 2 * a; return S_OK; }
static INdrDualVtbl dual_vtbl = { dual_qi, dual_addref, dual_release, dual_count, dual_typeinfo, dual_ids, dual_invoke, dual_twice };
static Obj *new_obj(void)
{
    Obj *o = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *o);
    o->iface.lpVtbl = &obj_vtbl;
    o->dual.lpVtbl = &dual_vtbl;
    o->refs = 1;
    return o;
}

/* ======================================================================== the plain RPC server */

static LONG rundowns;
static LONG s_last_pid;
LONG __cdecl s_Add(handle_t h, LONG a, LONG b) { return a + b; }
LONG __cdecl s_Str(handle_t h, const char *s, const wchar_t *w, LONG *len) { *len = (LONG)strlen(s) * 100 + (w ? (LONG)wcslen(w) : -1); return 1; }
LONG __cdecl s_Simple(handle_t h, simple_t *s, float f, double d, short sh, hyper hy, en_t e)
{
    LONG ok = s->s == 7 && s->l == -8 && s->h == 0x123456789abcdefLL && f == 1.5f && d == 2.25 && sh == -3 && hy == -5 && e == E_TWO;
    s->s++; s->l--; s->h <<= 4;
    return ok;
}
LONG __cdecl s_Conf(handle_t h, conf_t *c, cv_t *v, LONG *sum)
{
    LONG s = 0;
    for (LONG i = 0; i < c->n; i++) s += c->a[i];
    for (LONG i = 0; i < v->k; i++) s += 1000 * v->a[i];
    *sum = s;
    return c->n + v->n * 10 + v->k * 100;
}
LONG __cdecl s_Cplx(handle_t h, cplx_t *c)
{
    LONG s = 0;
    for (LONG i = 0; i < c->n; i++) { s += c->p[i]; c->p[i] = -c->p[i]; }
    c->d *= 2;
    return s + (c->name ? (LONG)strlen(c->name) * 1000 : -1);
}
LONG __cdecl s_BConf(handle_t h, bconf_t *c, fixarr_t *f)
{
    LONG s = 0;
    for (LONG i = 0; i < c->n; i++) s += c->a[i];
    LONG names = (f->a ? (LONG)wcslen(f->a) : 100) + (f->b ? (LONG)wcslen(f->b) : 100) + f->v[0] + f->v[2];
    return s + (LONG)strlen(c->p) * 1000 + names * 100000 + f->x;
}
LONG __cdecl s_Arr(handle_t h, LONG n, LONG *a, LONG *o)
{
    LONG s = 0;
    for (LONG i = 0; i < n / 2; i++) s += a[i];
    for (LONG i = 0; i < n; i++) o[i] = i * i;
    return s;
}
LONG __cdecl s_Uni(handle_t h, eu_t *e, su_t *s)
{
    LONG r = (e->k == 1 ? e->tagged_union.l : (LONG)e->tagged_union.h) * 1000;
    if (e->k == 1) { e->k = 2; e->tagged_union.h = 0x100000000LL; }
    r += s->k == 3 ? (LONG)wcslen(s->u.s) * 1000000 : s->u.l * 1000000;
    return r;
}
LONG __cdecl s_Full(handle_t h, LONG *a, LONG *b) { return a == b ? (a ? *a : -1) : -2; }
LONG __cdecl s_Rng(handle_t h, LONG n) { return n * 2; }
LONG __cdecl s_Bytes(handle_t h, LONG n, byte *buf, LONG *got) { for (LONG i = 0; i < n; i++) buf[i] = (byte)(i ^ 0x5a); *got = n; return 0; }
LONG __cdecl s_List(handle_t h, node_t *list, node_t **rev)
{
    LONG n = 0;
    *rev = NULL;
    for (node_t *p = list; p; p = p->next) {
        node_t *c = MIDL_user_allocate(sizeof *c);
        c->v = p->v; c->next = *rev; *rev = c;
        n++;
    }
    return n;
}
LONG __cdecl s_Strs(handle_t h, LONG *n, char ***out)
{
    static const char *src[3] = { "a", "bb", "ccc" };
    *n = 3;
    *out = MIDL_user_allocate(3 * sizeof(char *));
    for (int i = 0; i < 3; i++) { (*out)[i] = MIDL_user_allocate(8); strcpy((*out)[i], src[i]); }
    return 0;
}
typedef struct { LONG v; } CtxData;
void __cdecl s_Open(handle_t h, ctx_t *c, LONG v)
{
    CtxData *d = MIDL_user_allocate(sizeof *d);
    d->v = v;
    *c = d;
}
LONG __cdecl s_Get(ctx_t c) { return c ? ((CtxData *)c)->v : -1; }
static LONG in_slow, overlaps;
void __cdecl s_Close(ctx_t *c) { if (in_slow) InterlockedIncrement(&overlaps); MIDL_user_free(*c); *c = NULL; }
LONG __cdecl s_Slow(ctx_t c, LONG ms)
{
    InterlockedIncrement(&in_slow);
    Sleep((DWORD)ms);
    LONG v = ((CtxData *)c)->v;
    InterlockedDecrement(&in_slow);
    return v;
}
LONG __cdecl s_Overlaps(handle_t h) { return overlaps; }
void __RPC_USER ctx_t_rundown(ctx_t c) { MIDL_user_free(c); InterlockedIncrement(&rundowns); }
LONG __cdecl s_Rundowns(handle_t h) { return rundowns; }
LONG __cdecl s_ClientPid(handle_t h)
{
    ULONG pid = 0;
    HANDLE t = NULL;
    if (I_RpcBindingInqLocalClientPID(h, &pid)) return -1;
    /* an earlier call that did not revert left nothing behind: the runtime reverts at the end of a call */
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t)) { CloseHandle(t); return -4; }
    if (GetLastError() != ERROR_NO_TOKEN) return -7;
    if (RpcImpersonateClient(h) != RPC_S_OK) return -2;
    /* bug (review 153 M5): RpcImpersonateClient only set a flag, the thread had no token */
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t)) return -5;
    CloseHandle(t);
    if (RpcRevertToSelf() != RPC_S_OK) return -3;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t)) { CloseHandle(t); return -6; }
    RpcImpersonateClient(h);   /* still impersonating when the call ends */
    return (LONG)pid;
}
LONG __cdecl s_Stop(handle_t h) { return RpcMgmtStopServerListening(NULL); }

/* the COM class object */
static HRESULT WINAPI cf_qi(IClassFactory *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { *out = This; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *This) { return 2; }
static ULONG WINAPI cf_release(IClassFactory *This) { return 1; }
static HRESULT WINAPI cf_create(IClassFactory *This, IUnknown *outer, REFIID iid, void **out)
{
    Obj *o = new_obj();
    HRESULT hr = INdrObj2_QueryInterface(&o->iface, iid, out);
    INdrObj2_Release(&o->iface);
    return hr;
}
static HRESULT WINAPI cf_lock(IClassFactory *This, BOOL l) { return S_OK; }
static IClassFactoryVtbl cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory cf = { &cf_vtbl };

static int server(const char *name)
{
    char ep[128];
    snprintf(ep, sizeof ep, "\\pipe\\%s", name);
    CHECK_EQ(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)name, NULL), RPC_S_OK);
    CHECK_EQ(RpcServerUseProtseqEpA((RPC_CSTR)"ncacn_np", 10, (RPC_CSTR)ep, NULL), RPC_S_OK);
    CHECK_EQ(RpcServerUseProtseqA((RPC_CSTR)"ncalrpc", 10, NULL), RPC_S_OK);   /* has an endpoint already: no second one */
    CHECK_EQ(RpcServerRegisterIf(s_rpcndr_plain_v1_0_s_ifspec, NULL, NULL), RPC_S_OK);
    RPC_BINDING_VECTOR *v = NULL;
    CHECK_EQ(RpcServerInqBindings(&v), RPC_S_OK);
    CHECK(v && v->Count == 2);
    CHECK_EQ(RpcEpRegisterA(s_rpcndr_plain_v1_0_s_ifspec, v, NULL, (RPC_CSTR)"rpcndr test"), RPC_S_OK);
    CHECK_EQ(RpcBindingVectorFree(&v), RPC_S_OK);
    CHECK(!v);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    DWORD cookie = 0;
    CHECK_EQ(CoRegisterClassObject(&CLSID_NdrTest, (IUnknown *)&cf, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie), S_OK);
    CHECK_EQ(RpcServerListen(1, 20, TRUE), RPC_S_OK);   /* returns at once; RpcMgmtWaitServerListen waits */
    CHECK_EQ(RpcServerListen(1, 20, TRUE), RPC_S_ALREADY_LISTENING);
    CHECK_EQ(RpcMgmtIsServerListening(NULL), RPC_S_OK);
    /* ready: a file, not a named event (32- and 64-bit processes do not share named events' state yet) */
    char ready[MAX_PATH + 64];
    GetTempPathA(MAX_PATH, ready);
    strcat(ready, "rpcndr-ready-"); strcat(ready, name);
    HANDLE f = CreateFileA(ready, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    CHECK_EQ(RpcMgmtWaitServerListen(), RPC_S_OK);   /* until Stop */
    CloseHandle(f);
    CHECK_EQ(RpcMgmtIsServerListening(NULL), RPC_S_NOT_LISTENING);
    CHECK_EQ(RpcServerUnregisterIf(s_rpcndr_plain_v1_0_s_ifspec, NULL, TRUE), RPC_S_OK);
    CHECK_EQ(RpcServerUnregisterIf(s_rpcndr_plain_v1_0_s_ifspec, NULL, TRUE), RPC_S_UNKNOWN_IF);
    CoRevokeClassObject(cookie);
    return fails ? 1 : 0;
}

/* a client that opens context handles and dies without closing them */
static int opener(const char *name)
{
    RPC_CSTR sb = NULL;
    RPC_BINDING_HANDLE h = NULL;
    RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)name, NULL, &sb);
    RpcBindingFromStringBindingA(sb, &h);
    RpcStringFreeA(&sb);
    ctx_t c1 = NULL, c2 = NULL;
    Open(h, &c1, 1);
    Open(h, &c2, 2);
    RpcBindingFree(&h);   /* the context handles keep the association */
    printf("opener: %ld %ld\n", Get(c1), Get(c2));
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), Get(c1) == 1 && Get(c2) == 2 ? 7 : 1);
    return 1;
}

/* a registrant of the endpoint mapper that dies: its registration must not be what clients resolve to */
static int epdie(void)
{
    RPC_BINDING_VECTOR *v = NULL;
    if (RpcServerUseProtseqA((RPC_CSTR)"ncalrpc", 10, NULL) || RpcServerUseProtseqA((RPC_CSTR)"ncacn_np", 10, NULL)) return 1;
    if (RpcServerRegisterIf(s_rpcndr_plain_v1_0_s_ifspec, NULL, NULL) || RpcServerInqBindings(&v)) return 1;
    if (RpcEpRegisterA(s_rpcndr_plain_v1_0_s_ifspec, v, NULL, NULL)) return 1;
    TerminateProcess(GetCurrentProcess(), 5);
    return 1;
}

/* ======================================================================== channels for the in-process tests */

typedef struct Chan { IRpcChannelBuffer iface; LONG refs; IRpcStubBuffer *stub; int mode; BYTE *reply; ULONG reply_len; } Chan;
static Chan *chan_of(IRpcChannelBuffer *i) { return (Chan *)i; }
static HRESULT WINAPI ch_qi(IRpcChannelBuffer *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRpcChannelBuffer)) { *out = This; IRpcChannelBuffer_AddRef(This); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ch_addref(IRpcChannelBuffer *This) { return InterlockedIncrement(&chan_of(This)->refs); }
static ULONG WINAPI ch_release(IRpcChannelBuffer *This) { return InterlockedDecrement(&chan_of(This)->refs); }
static HRESULT WINAPI ch_getbuffer(IRpcChannelBuffer *This, RPCOLEMESSAGE *m, REFIID iid)
{
    m->Buffer = CoTaskMemAlloc(m->cbBuffer ? m->cbBuffer : 1);
    return m->Buffer ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI ch_freebuffer(IRpcChannelBuffer *This, RPCOLEMESSAGE *m) { CoTaskMemFree(m->Buffer); m->Buffer = NULL; return S_OK; }
static HRESULT WINAPI ch_getdestctx(IRpcChannelBuffer *This, DWORD *ctx, void **pv) { *ctx = MSHCTX_LOCAL; if (pv) *pv = NULL; return S_OK; }
static HRESULT WINAPI ch_isconnected(IRpcChannelBuffer *This) { return S_OK; }
static IRpcChannelBufferVtbl srv_chan_vtbl;
/* loopback: the request goes to the stub's Invoke; mode 1: the canned reply instead */
static HRESULT WINAPI ch_sendreceive(IRpcChannelBuffer *This, RPCOLEMESSAGE *m, ULONG *status)
{
    Chan *c = chan_of(This);
    *status = 0;
    if (c->mode == 1) {
        CoTaskMemFree(m->Buffer);
        m->Buffer = CoTaskMemAlloc(c->reply_len);
        memcpy(m->Buffer, c->reply, c->reply_len);
        m->cbBuffer = c->reply_len;
        return S_OK;
    }
    Chan srv = { { &srv_chan_vtbl }, 1 };
    RPCOLEMESSAGE s = *m;
    HRESULT hr = IRpcStubBuffer_Invoke(c->stub, &s, &srv.iface);
    CoTaskMemFree(m->Buffer);
    if (FAILED(hr)) { m->Buffer = NULL; *status = hr; return RPC_E_FAULT; }
    *m = s;
    return S_OK;
}
static IRpcChannelBufferVtbl chan_vtbl = { ch_qi, ch_addref, ch_release, ch_getbuffer, ch_sendreceive, ch_freebuffer, ch_getdestctx, ch_isconnected };
static IRpcChannelBufferVtbl srv_chan_vtbl = { ch_qi, ch_addref, ch_release, ch_getbuffer, NULL, ch_freebuffer, ch_getdestctx, ch_isconnected };

static IPSFactoryBuffer *ps_factory(void)
{
    HMODULE m = LoadLibraryA("rpcndr_ps.dll");
    CHECK(m != NULL);
    HRESULT (WINAPI *gco)(REFCLSID, REFIID, void **) = (void *)GetProcAddress(m, "DllGetClassObject");
    IPSFactoryBuffer *f = NULL;
    CHECK(gco && gco(&CLSID_NdrTestPS, &IID_IPSFactoryBuffer, (void **)&f) == S_OK);
    return f;
}

/* ======================================================================== the object's calls (any channel) */

static void object_calls(INdrObj2 *p, BOOL remote)
{
    LONG a[3] = { 1, 2, 3 }, r = 0;
    CHECK_EQ(INdrObj2_Sum(p, 3, a, &r), S_FALSE);   /* success codes other than S_OK come through */
    CHECK_EQ(r, 6);
    r = -1;
    CHECK_EQ(INdrObj2_Sum(p, 0, a, &r), S_OK);
    CHECK_EQ(r, 0);
    /* a null [in] reference pointer and a null [out] one fail before anything is sent */
    CHECK_EQ(INdrObj2_Sum(p, 1, NULL, &r), HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER));
    CHECK_EQ(INdrObj2_Sum(p, 1, a, NULL), HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER));

    LONG pv[2] = { 5, 7 };
    char nb[3] = "in";   /* [in,out] strings are overwritten in place when the reply fits: writable */
    cplx_t c = { 2, pv, nb, 1.25 };
    char *orig = c.name;
    double d = 0;
    CHECK_EQ(INdrObj2_Cplx(p, &c, 0.5f, &d), S_OK);
    CHECK(d == 1.25 + 0.5 + 12);
    CHECK_EQ(pv[0], 10); CHECK_EQ(pv[1], 14);   /* [in,out] embedded pointers write into the caller's memory */
    CHECK(c.name && !strcmp(c.name, "out"));
    CHECK(c.name != orig);   /* "out" does not fit the caller's 3 bytes: a new string, the caller's is untouched */
    CHECK(!strcmp(nb, "in"));
    if (c.name != orig) CoTaskMemFree(c.name);

    INdrObj *same = NULL;
    CHECK_EQ(INdrObj2_Iid(p, &IID_INdrObj, (void **)&same), S_OK);
    CHECK(same != NULL);
    if (same) {
        CHECK_EQ(INdrObj_Sum(same, 2, a, &r), S_OK);
        CHECK_EQ(r, 3);
        INdrObj_Release(same);
    }
    IUnknown *none = (IUnknown *)(ULONG_PTR)1;
    CHECK_EQ(INdrObj2_Iid(p, &IID_IStream, (void **)&none), E_NOINTERFACE);
    CHECK(none == NULL);

    LONG buf[9] = { 0 }, got = -1;
    buf[8] = 0x7777;
    CHECK_EQ(INdrObj2_Fill(p, 8, buf, &got), S_OK);
    CHECK_EQ(got, 4);
    CHECK_EQ(buf[0], 100); CHECK_EQ(buf[3], 103);
    CHECK_EQ(buf[8], 0x7777);

    BSTR in = SysAllocString(L"you"), out = NULL;
    CHECK_EQ(INdrObj2_Name(p, &out, in), S_OK);
    CHECK(out && !wcscmp(out, L"hello you"));
    SysFreeString(out); SysFreeString(in);

    nu_t u;
    u.l = 77;
    CHECK_EQ(INdrObj2_Uni(p, 1, &u, &r), S_OK); CHECK_EQ(r, 77);
    u.d = 9.75;
    CHECK_EQ(INdrObj2_Uni(p, 2, &u, &r), S_OK); CHECK_EQ(r, 9);
    u.s = (wchar_t *)L"four";
    CHECK_EQ(INdrObj2_Uni(p, 3, &u, &r), S_OK); CHECK_EQ(r, 4);
    CHECK_EQ(INdrObj2_Uni(p, 9, &u, &r), S_OK); CHECK_EQ(r, -1);   /* the empty default arm */

    CHECK_EQ(INdrObj2_More(p, 14, &r), S_OK);   /* a method of the derived interface */
    CHECK_EQ(r, 42);
    /* SEH containment (Topic 401): server-side RaiseException caught cleanly by stub/ORPC without leaking or hanging */
    r = 99;
    CHECK_EQ(INdrObj2_More(p, 0x5E40001, &r), HRESULT_FROM_WIN32(RPC_S_CALL_FAILED));
    CHECK_EQ(r, 0);
    CHECK_EQ(INdrObj2_More(p, 7, &r), S_OK);
    CHECK_EQ(r, 21);
    /* bug (comlocal): an [in,out] reference to a base type had no memory in the stub: RPC_X_NULL_REF_POINTER */
    LONG v = 41;
    hyper hr64 = 0;
    CHECK_EQ(INdrObj2_Inc(p, &v, 0x100000000LL, 2.0, &hr64), S_OK);
    CHECK_EQ(v, 42);
    CHECK(hr64 == 0x100000002LL);
    CHECK_EQ(INdrObj2_Inc(p, NULL, 0, 0, &hr64), HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER));

    /* an interface pointer there and back; the server calls it first (a callback when remote) */
    Obj *mine = new_obj();
    IUnknown *back = NULL;
    CHECK_EQ(INdrObj2_Echo(p, (IUnknown *)&mine->iface, &back), S_OK);
    CHECK(back != NULL);
    if (back) {
        IUnknown *id = NULL;
        IUnknown_QueryInterface(back, &IID_IUnknown, (void **)&id);
        CHECK(id == (IUnknown *)&mine->iface);   /* our own object comes back, not a proxy of it */
        if (id) IUnknown_Release(id);
        IUnknown_Release(back);
    }
    CHECK_EQ(mine->calls, 1);
    if (remote) {
        /* bug: a proxy/stub DLL's proxy was marshalled as a new object of this process (a proxy of a proxy):
         * it must reach the server as a reference to the server's own object */
        IUnknown *b2 = NULL;
        CHECK_EQ(INdrObj2_Echo(p, (IUnknown *)p, &b2), S_FALSE);
        if (b2) IUnknown_Release(b2);
    }
    CHECK_EQ(INdrObj2_Echo(p, NULL, &back), E_INVALIDARG);
    CHECK(back == NULL);
    INdrObj2_Release(&mine->iface);

    /* a conformant structure in a bogus one: one count, before the outer structure (review 153 H4) */
    bc_t *b = calloc(1, sizeof(bc_t) + 3 * sizeof(LONG));
    b->s = (char *)"xyz"; b->c.n = 3; b->c.a[0] = 1; b->c.a[1] = 2; b->c.a[2] = 3;
    r = 0;
    CHECK_EQ(INdrObj2_BCnf(p, b, &r), S_OK);
    CHECK_EQ(r, 3006);
    free(b);
    /* a list of 2000 nodes (each a level of recursion in the engine) */
    node_t *nodes = calloc(2000, sizeof *nodes);
    for (int i = 0; i < 2000; i++) nodes[i].next = i + 1 < 2000 ? &nodes[i + 1] : NULL;
    CHECK_EQ(INdrObj2_Deep(p, nodes, &r), S_OK);
    CHECK_EQ(r, 2000);
    free(nodes);
    LONG fa = 40;
    simple_t fs = { 1, 2, 3 };
    CHECK_EQ(INdrObj2_FullMix(p, &fa, &fs, &r), S_OK);
    CHECK_EQ(r, 42);
}

/* ======================================================================== hostile messages (in process) */

static HRESULT invoke_raw(IRpcStubBuffer *stub, ULONG method, const void *data, ULONG len)
{
    Chan srv = { { &srv_chan_vtbl }, 1 };
    RPCOLEMESSAGE m;
    memset(&m, 0, sizeof m);
    void *b = CoTaskMemAlloc(len + 8);
    memcpy(b, data, len);
    m.Buffer = b;
    m.cbBuffer = len;
    m.iMethod = method;
    m.dataRepresentation = NDR_LOCAL_DATA_REPRESENTATION;
    HRESULT hr = IRpcStubBuffer_Invoke(stub, &m, &srv.iface);
    if (m.Buffer != b) CoTaskMemFree(m.Buffer);
    CoTaskMemFree(b);
    return hr;
}
static void test_hostile_requests(IRpcStubBuffer *stub, Obj *o)
{
    LONG before = o->calls;
    /* Sum(n, size_is(n) a, out r): n, then max count, elements */
    LONG ok[5] = { 2, 2, 20, 22, 0 };
    CHECK_EQ(invoke_raw(stub, 3, ok, 16), S_OK);
    CHECK_EQ(o->calls, before + 1);
    before = o->calls;
    LONG truncated[4] = { 4, 4, 1, 2 };   /* 4 elements announced, 2 sent */
    CHECK_EQ(invoke_raw(stub, 3, truncated, sizeof truncated), HR_BAD_STUB_DATA);
    LONG mismatch[6] = { 2, 4, 1, 2, 3, 4 };   /* size_is(n) says 2, the wire 4 */
    CHECK_EQ(invoke_raw(stub, 3, mismatch, sizeof mismatch), HR_BAD_STUB_DATA);
    LONG huge[2] = { 0x10000000, 0x10000000 };   /* 1 GB announced in 8 bytes: never allocated */
    CHECK_EQ(invoke_raw(stub, 3, huge, sizeof huge), HR_BAD_STUB_DATA);
    LONG neg[3] = { -1, -1, 0 };
    HRESULT hr = invoke_raw(stub, 3, neg, sizeof neg);
    CHECK(hr == HR_BAD_STUB_DATA || hr == HRESULT_FROM_WIN32(RPC_X_INVALID_BOUND));
    LONG trailing[5] = { 1, 1, 9, 0x41414141, 0 };   /* bytes no parameter accounts for */
    CHECK_EQ(invoke_raw(stub, 3, trailing, 16), HR_BAD_STUB_DATA);
    CHECK_EQ(invoke_raw(stub, 3, ok, 3), HR_BAD_STUB_DATA);   /* not even n */
    CHECK_EQ(invoke_raw(stub, 3, ok, 0), HR_BAD_STUB_DATA);
    CHECK_EQ(invoke_raw(stub, 99, ok, 16), HRESULT_FROM_WIN32(RPC_S_PROCNUM_OUT_OF_RANGE));
    /* Uni(k, switch_is(k) u, out r): the union's own tag must be k */
    LONG uni_bad[3] = { 1, 2, 5 };
    CHECK_EQ(invoke_raw(stub, 9, uni_bad, sizeof uni_bad), HR_BAD_STUB_DATA);
    LONG uni_ok[3] = { 1, 1, 5 };
    CHECK_EQ(invoke_raw(stub, 9, uni_ok, sizeof uni_ok), S_OK);
    before = o->calls;
    /* Uni(3, s = string): a string without its terminator, and one longer than its max (Win11 26100: RPC_S_INVALID_BOUND) */
    struct { LONG k, tag, ref, max, off, act; WCHAR s[4]; } str = { 3, 3, 0x20000, 4, 0, 4, { 'a', 'b', 'c', 'd' } };
    CHECK_EQ(invoke_raw(stub, 9, &str, sizeof str), HRESULT_FROM_WIN32(RPC_X_INVALID_BOUND));
    str.s[3] = 0; str.act = 5;
    CHECK_EQ(invoke_raw(stub, 9, &str, sizeof str), HRESULT_FROM_WIN32(RPC_X_INVALID_BOUND));
    str.act = 4; str.off = 1;
    CHECK_EQ(invoke_raw(stub, 9, &str, sizeof str), HRESULT_FROM_WIN32(RPC_X_INVALID_BOUND));
    str.off = 0;
    CHECK_EQ(invoke_raw(stub, 9, &str, sizeof str), S_OK);
    CHECK_EQ(o->calls, before + 1);

    /* bug (review 153 H2): Uni(k = 3, tag 2 = double): refused, then the free pass took the string arm (k) and freed the
     * double's bits as a pointer. Only what the unmarshalling allocated may be freed. */
    IMalloc *im = NULL;
    CoGetMalloc(1, &im);
    void *x = CoTaskMemAlloc(64);
    struct { LONG k, tag; ULONGLONG bits; } uni_x = { 3, 2, (ULONGLONG)(ULONG_PTR)x };
    before = o->calls;
    CHECK_EQ(invoke_raw(stub, 9, &uni_x, sizeof uni_x), HR_BAD_STUB_DATA);
    CHECK_EQ(IMalloc_GetSize(im, x), 64);   /* still allocated */
    void *y = CoTaskMemAlloc(64);
    CHECK(y != x);
    CoTaskMemFree(y); CoTaskMemFree(x);
    IMalloc_Release(im);
    CHECK_EQ(o->calls, before);

    /* BCnf(bc_t { char *s; conf_t c }): NDR has one count, before the outer structure (review 153 H4: two were read) */
    BYTE bm[64];
    LONG bw[8] = { 2, 0x20000, 2, 10, 20, 3, 0, 3 };
    memcpy(bm, bw, sizeof bw); memcpy(bm + 32, "ab", 3);
    CHECK_EQ(invoke_raw(stub, 12, bm, 35), S_OK);
    CHECK_EQ(o->calls, before + 1);
    bw[2] = 5;   /* n is not the count */
    memcpy(bm, bw, sizeof bw);
    CHECK_EQ(invoke_raw(stub, 12, bm, 35), HR_BAD_STUB_DATA);

    /* Big(n, size_is(n) 4 KB elements): 2^20 of them are 4 GB, 0 in a 32-bit size_t (bug, review 153 H3: a 1-byte block
     * got the elements). 1 MB of message: each element needs a byte on the wire at least. */
    ULONG blen = 8 + 0x100000;
    LONG *big = calloc(1, blen);
    big[0] = big[1] = 0x100000;
    before = o->calls;
    CHECK_EQ(invoke_raw(stub, 13, big, blen), E_OUTOFMEMORY);
    CHECK_EQ(o->calls, before);
    free(big);

    /* a list deeper than the stack takes (review 153 M1: the thread's stack overflowed): refused, the nodes freed */
    enum { DEEP = 300000 };
    LONG *dl = malloc((2 * DEEP + 1) * sizeof(LONG));
    dl[0] = 0x20000;
    for (LONG i = 0; i < DEEP; i++) { dl[1 + 2 * i] = i; dl[2 + 2 * i] = i + 1 < DEEP ? 0x20000 + 4 * (i + 1) : 0; }
    CHECK_EQ(invoke_raw(stub, 14, dl, (2 * DEEP + 1) * sizeof(LONG)), HR_BAD_STUB_DATA);
    CHECK_EQ(o->calls, before);
    CHECK_EQ(invoke_raw(stub, 14, dl + 2 * (DEEP - 100), 201 * sizeof(LONG)), S_OK);   /* 100 nodes */
    free(dl);

    /* FullMix([ptr] long *a, [ptr] simple_t *s): one referent id for both (review 153 M2: s got the long's 4 bytes) */
    LONG fm[3] = { 1, 42, 1 };
    before = o->calls;
    CHECK_EQ(invoke_raw(stub, 15, fm, sizeof fm), HR_BAD_STUB_DATA);
    CHECK_EQ(o->calls, before);
    LONG fm2[8] = { 1, 42, 2, 0, 7, 5, 0, 0 };
    CHECK_EQ(invoke_raw(stub, 15, fm2, sizeof fm2), S_OK);
    CHECK_EQ(o->calls, before + 1);
}
/* a reply under construction (NDR: little-endian, aligned to the item's size) */
typedef struct { BYTE b[512]; ULONG n; } Wire;
static void w_align(Wire *w, ULONG a) { while (w->n % a) w->b[w->n++] = 0; }
static void w_put(Wire *w, const void *p, ULONG n, ULONG a) { w_align(w, a); memcpy(w->b + w->n, p, n); w->n += n; }
static void w_long(Wire *w, LONG v) { w_put(w, &v, 4, 4); }
static void w_double(Wire *w, double v) { w_put(w, &v, 8, 8); }
/* Cplx's reply: [in,out] cplx_t { n, size_is(n) p, string name, d }, [out, retval] double, HRESULT */
static void cplx_reply(Wire *w, LONG n, const char *name, BOOL hr)
{
    w->n = 0;
    w_long(w, n); w_long(w, 0x20000); w_long(w, name ? 0x20004 : 0); w_double(w, 1.5);
    w_long(w, n);
    for (LONG i = 0; i < n; i++) w_long(w, 11 + i);
    if (name) { LONG l = (LONG)strlen(name) + 1; w_long(w, l); w_long(w, 0); w_long(w, l); w_put(w, name, l, 1); }
    w_double(w, 3.0);
    if (hr) w_long(w, S_OK);
}
/* hostile replies: Fill(n = 4) writes at most 4 elements into the caller's buffer */
static void test_hostile_replies(IPSFactoryBuffer *f)
{
    Chan ch = { { &chan_vtbl }, 1, NULL, 1 };
    IRpcProxyBuffer *pb = NULL;
    INdrObj2 *p = NULL;
    CHECK_EQ(IPSFactoryBuffer_CreateProxy(f, NULL, &IID_INdrObj2, &pb, (void **)&p), S_OK);
    if (!pb) return;
    CHECK_EQ(IRpcProxyBuffer_Connect(pb, &ch.iface), S_OK);
    LONG buf[5], got;
    /* max 4, offset 0, actual 8 (more than the buffer holds), elements, got, HRESULT */
    LONG r1[14] = { 4, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, 8, 0 };
    ch.reply = (BYTE *)r1; ch.reply_len = 13 * 4;
    buf[4] = 0x7777; got = -1;
    CHECK_EQ(INdrObj2_Fill(p, 4, buf, &got), HR_BAD_STUB_DATA);
    CHECK_EQ(buf[4], 0x7777);
    CHECK_EQ(got, 0);   /* out parameters are cleared on failure */
    LONG r2[2] = { 4, 0 };   /* truncated */
    ch.reply = (BYTE *)r2; ch.reply_len = sizeof r2;
    CHECK_EQ(INdrObj2_Fill(p, 4, buf, &got), HR_BAD_STUB_DATA);
    LONG r3[9] = { 4, 0, 2, 1, 2, 2, 0 };   /* a good reply */
    ch.reply = (BYTE *)r3; ch.reply_len = 7 * 4;
    CHECK_EQ(INdrObj2_Fill(p, 4, buf, &got), S_OK);
    CHECK_EQ(got, 2); CHECK_EQ(buf[1], 2);
    /* bug (review 153 H1): max = actual = 8 > n = 4 passed (the caller's capacity was not checked for [out] memory):
     * g[4..7] were overwritten before the call failed */
    LONG g[12], r5[16] = { 8, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, 8, 0 };
    for (int i = 0; i < 12; i++) g[i] = 0x7777;
    ch.reply = (BYTE *)r5; ch.reply_len = 13 * 4;
    CHECK_EQ(INdrObj2_Fill(p, 4, g, &got), HR_BAD_STUB_DATA);
    CHECK_EQ(g[4], 0x7777); CHECK_EQ(g[7], 0x7777);
    /* [in,out] cplx_t: the reply's n (8) is not what the caller's p holds (2): the capacity is the request's (bug,
     * review 153 H1: it was read from the n the reply had just written) */
    Wire w;
    LONG pv[4] = { 5, 7, 0x7777, 0x7777 };
    char nb[3] = "in";
    cplx_t c = { 2, pv, nb, 1.25 };
    double d = 0;
    cplx_reply(&w, 2, NULL, TRUE);
    ch.reply = w.b; ch.reply_len = w.n;
    CHECK_EQ(INdrObj2_Cplx(p, &c, 0.5f, &d), S_OK);
    CHECK_EQ(pv[0], 11); CHECK_EQ(pv[1], 12); CHECK(c.name == NULL); CHECK(d == 3.0);
    c.n = 2; c.name = nb;
    cplx_reply(&w, 8, NULL, TRUE);
    ch.reply = w.b; ch.reply_len = w.n;
    CHECK_EQ(INdrObj2_Cplx(p, &c, 0.5f, &d), HR_BAD_STUB_DATA);
    CHECK_EQ(pv[2], 0x7777); CHECK_EQ(pv[3], 0x7777);
    /* a failed reply takes back what it allocated: the caller's string pointer, replaced by a new string that did not
     * fit "in", is the caller's again (review 153 H2: the new one stayed, leaked) */
    c.n = 2; c.name = nb;
    cplx_reply(&w, 2, "longer", FALSE);   /* no HRESULT: truncated */
    ch.reply = w.b; ch.reply_len = w.n;
    CHECK_EQ(INdrObj2_Cplx(p, &c, 0.5f, &d), HR_BAD_STUB_DATA);
    CHECK(c.name == nb);
    CHECK(!strcmp(nb, "in"));
    LONG r4[2] = { 5, 0x80004005 };   /* Sum's r and a failing HRESULT */
    LONG a = 1, r = 0;
    ch.reply = (BYTE *)r4; ch.reply_len = sizeof r4;
    CHECK_EQ(INdrObj2_Sum(p, 1, &a, &r), E_FAIL);
    IRpcProxyBuffer_Disconnect(pb);
    CHECK_EQ(INdrObj2_Sum(p, 1, &a, &r), RPC_E_DISCONNECTED);   /* no channel */
    INdrObj2_Release(p);
    IRpcProxyBuffer_Release(pb);
}

static void test_in_process(void)
{
    IPSFactoryBuffer *f = ps_factory();
    if (!f) return;
    Obj *o = new_obj();
    IRpcStubBuffer *stub = NULL;
    CHECK_EQ(IPSFactoryBuffer_CreateStub(f, &IID_INdrObj2, (IUnknown *)&o->iface, &stub), S_OK);
    Chan ch = { { &chan_vtbl }, 1, stub, 0 };
    IRpcProxyBuffer *pb = NULL;
    INdrObj2 *p = NULL;
    CHECK_EQ(IPSFactoryBuffer_CreateProxy(f, NULL, &IID_INdrObj2, &pb, (void **)&p), S_OK);
    if (pb && stub) {
        CHECK_EQ(IRpcProxyBuffer_Connect(pb, &ch.iface), S_OK);
        object_calls(p, FALSE);
        test_hostile_requests(stub, o);
        INdrObj2_Release(p);
        IRpcProxyBuffer_Release(pb);
    }
    if (stub) IRpcStubBuffer_Release(stub);
    /* a dual interface: its IDispatch base has no MIDL factory (PSDispatch). Bug (review 153 H5): CreateProxy and
     * CreateStub failed; its own methods go through the DLL, the base's to the base interface (remote: below) */
    IRpcStubBuffer *dstub = NULL;
    CHECK_EQ(IPSFactoryBuffer_CreateStub(f, &IID_INdrDual, (IUnknown *)&o->iface, &dstub), S_OK);
    IRpcProxyBuffer *dpb = NULL;
    INdrDual *dp = NULL;
    CHECK_EQ(IPSFactoryBuffer_CreateProxy(f, NULL, &IID_INdrDual, &dpb, (void **)&dp), S_OK);
    if (dstub && dpb) {
        Chan dch = { { &chan_vtbl }, 1, dstub, 0 };
        CHECK_EQ(IRpcProxyBuffer_Connect(dpb, &dch.iface), S_OK);
        LONG tw = 0;
        CHECK_EQ(INdrDual_Twice(dp, 21, &tw), S_OK);
        CHECK_EQ(tw, 42);
        LONG z = 0;   /* a base method's number on the derived interface: no base stub to forward to */
        CHECK_EQ(invoke_raw(dstub, 3, &z, 0), HRESULT_FROM_WIN32(RPC_S_PROCNUM_OUT_OF_RANGE));
        IRpcProxyBuffer_Disconnect(dpb);
    }
    if (dp) INdrDual_Release(dp);
    if (dpb) IRpcProxyBuffer_Release(dpb);
    if (dstub) IRpcStubBuffer_Release(dstub);
    test_hostile_replies(f);
    INdrObj2_Release(&o->iface);
    IPSFactoryBuffer_Release(f);
}

/* ======================================================================== plain RPC (client) */

static RPC_BINDING_HANDLE bind_to(const char *ps, const char *ep)
{
    RPC_CSTR sb = NULL;
    RPC_BINDING_HANDLE h = NULL;
    CHECK_EQ(RpcStringBindingComposeA(NULL, (RPC_CSTR)ps, NULL, (RPC_CSTR)ep, NULL, &sb), RPC_S_OK);
    CHECK_EQ(RpcBindingFromStringBindingA(sb, &h), RPC_S_OK);
    RpcStringFreeA(&sb);
    return h;
}
typedef struct { ctx_t c; LONG r; } SlowArg;
static DWORD WINAPI slow_thread(void *p) { SlowArg *a = p; a->r = Slow(a->c, 400); return 0; }
static void plain_calls(RPC_BINDING_HANDLE h)
{
    CHECK_EQ(RpcMgmtIsServerListening(h), RPC_S_OK);   /* another process's server */
    CHECK_EQ(Add(h, 40, 2), 42);
    CHECK_EQ(Add(h, -5, -6), -11);
    LONG len = 0;
    CHECK_EQ(Str(h, "abcd", L"xyz", &len), 1); CHECK_EQ(len, 403);
    CHECK_EQ(Str(h, "", NULL, &len), 1); CHECK_EQ(len, -1);   /* a null unique string */

    simple_t s = { 7, -8, 0x123456789abcdefLL };
    CHECK_EQ(Simple(h, &s, 1.5f, 2.25, -3, -5, E_TWO), 1);
    CHECK_EQ(s.s, 8); CHECK_EQ(s.l, -9); CHECK(s.h == 0x123456789abcdef0LL);

    char cb[sizeof(conf_t) + 3 * sizeof(LONG)], vb[sizeof(cv_t) + 4 * sizeof(LONG)];
    conf_t *c = (conf_t *)cb; c->n = 3; c->a[0] = 1; c->a[1] = 2; c->a[2] = 3;
    cv_t *v = (cv_t *)vb; v->n = 4; v->k = 2; v->a[0] = 5; v->a[1] = 6; v->a[2] = 99; v->a[3] = 99;
    LONG sum = 0;
    CHECK_EQ(Conf(h, c, v, &sum), 3 + 40 + 200);
    CHECK_EQ(sum, 6 + 11000);

    LONG pv[3] = { 1, 2, 3 };
    char nm[5] = "name";   /* [in,out]: the reply's string is written back in place */
    cplx_t x = { 3, pv, nm, 1.5 };
    CHECK_EQ(Cplx(h, &x), 6 + 4000);
    CHECK_EQ(pv[0], -1); CHECK_EQ(pv[2], -3); CHECK(x.d == 3.0);
    CHECK(x.name == nm && !strcmp(nm, "name"));
    cplx_t x0 = { 0, NULL, NULL, 0 };
    CHECK_EQ(Cplx(h, &x0), -1);   /* null unique pointers */

    char bb[sizeof(bconf_t) + 2 * sizeof(LONG)];
    bconf_t *bc = (bconf_t *)bb; bc->n = 2; bc->p = (char *)"xy"; bc->a[0] = 10; bc->a[1] = 20;
    fixarr_t fa = { 4, { 3, 99, 5 }, (wchar_t *)L"a", NULL };
    CHECK_EQ(BConf(h, bc, &fa), 30 + 2000 + (1 + 100 + 3 + 5) * 100000 + 4);
    fa.b = (wchar_t *)L"ccc";
    CHECK_EQ(BConf(h, bc, &fa), 30 + 2000 + (1 + 3 + 3 + 5) * 100000 + 4);

    LONG a[6] = { 1, 2, 3, 100, 100, 100 }, o[7];
    o[6] = 0x7777;
    CHECK_EQ(Arr(h, 6, a, o), 6);   /* length_is(n / 2): only the first three travel */
    CHECK_EQ(o[5], 25); CHECK_EQ(o[6], 0x7777);

    eu_t e; su_t su;
    e.k = 1; e.tagged_union.l = 3; su.k = 1; su.u.l = 2;
    CHECK_EQ(Uni(h, &e, &su), 3000 + 2000000);
    CHECK_EQ(e.k, 2); CHECK(e.tagged_union.h == 0x100000000LL);   /* [in,out] union with another arm */
    su.k = 3; su.u.s = (wchar_t *)L"xyz"; e.k = 1; e.tagged_union.l = 0;
    CHECK_EQ(Uni(h, &e, &su), 3000000);

    LONG same = 9;
    CHECK_EQ(Full(h, &same, &same), 9);   /* full pointers: one referent, aliasing kept */
    LONG other = 9;
    CHECK_EQ(Full(h, &same, &other), -2);
    CHECK_EQ(Full(h, NULL, NULL), -1);

    CHECK_EQ(Rng(h, 10), 20);

    BYTE by[17];
    LONG got = 0;
    by[16] = 0xEE;
    CHECK_EQ(Bytes(h, 16, by, &got), 0);
    CHECK_EQ(got, 16); CHECK_EQ(by[3], 3 ^ 0x5a); CHECK_EQ(by[16], 0xEE);

    node_t n3 = { 3, NULL }, n2 = { 2, &n3 }, n1 = { 1, &n2 }, *rev = NULL;
    CHECK_EQ(List(h, &n1, &rev), 3);
    CHECK(rev && rev->v == 3 && rev->next && rev->next->v == 2 && rev->next->next && rev->next->next->v == 1 && !rev->next->next->next);
    while (rev) { node_t *nx = rev->next; MIDL_user_free(rev); rev = nx; }

    LONG ns = 0;
    char **strs = NULL;
    CHECK_EQ(Strs(h, &ns, &strs), 0);
    CHECK_EQ(ns, 3);
    CHECK(strs && !strcmp(strs[0], "a") && !strcmp(strs[1], "bb") && !strcmp(strs[2], "ccc"));
    if (strs) { for (int i = 0; i < 3; i++) MIDL_user_free(strs[i]); MIDL_user_free(strs); }

    ctx_t ctx = NULL;
    Open(h, &ctx, 55);
    CHECK(ctx != NULL);
    CHECK_EQ(Get(ctx), 55);
    Close(&ctx);
    CHECK(ctx == NULL);   /* the server closed it: the client handle goes too */

    CHECK_EQ(ClientPid(h), (LONG)GetCurrentProcessId());
    CHECK_EQ(ClientPid(h), (LONG)GetCurrentProcessId());   /* the first left its impersonation on */

    /* a context handle's calls are serialized: a Close from another thread waits for the call using it
     * (it freed the server's context under that call) */
    ctx = NULL;
    Open(h, &ctx, 77);
    SlowArg sa = { ctx, 0 };
    HANDLE t = CreateThread(NULL, 0, slow_thread, &sa, 0, NULL);
    Sleep(100);
    Close(&ctx);
    CHECK_EQ(WaitForSingleObject(t, 10000), WAIT_OBJECT_0);
    CloseHandle(t);
    CHECK_EQ(sa.r, 77);
    CHECK_EQ(Overlaps(h), 0);
}

static void test_bindings(const char *name)
{
    RPC_CSTR sb = NULL, obj, ps, addr, ep, opt;
    CHECK_EQ(RpcStringBindingComposeA((RPC_CSTR)"12345678-1234-1234-1234-123456789abc", (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)"ep", (RPC_CSTR)"opt=1", &sb), RPC_S_OK);
    CHECK(sb && !strcmp((char *)sb, "12345678-1234-1234-1234-123456789abc@ncalrpc:[ep,opt=1]"));
    CHECK_EQ(RpcStringBindingParseA(sb, &obj, &ps, &addr, &ep, &opt), RPC_S_OK);
    CHECK(!strcmp((char *)obj, "12345678-1234-1234-1234-123456789abc") && !strcmp((char *)ps, "ncalrpc") && !*addr && !strcmp((char *)ep, "ep") && !strcmp((char *)opt, "opt=1"));
    RpcStringFreeA(&obj); RpcStringFreeA(&ps); RpcStringFreeA(&addr); RpcStringFreeA(&ep); RpcStringFreeA(&opt);
    RpcStringFreeA(&sb);
    CHECK_EQ(RpcStringBindingComposeA((RPC_CSTR)"not-a-uuid", (RPC_CSTR)"ncalrpc", NULL, NULL, NULL, &sb), RPC_S_INVALID_STRING_UUID);
    RPC_WSTR wsb = NULL;
    CHECK_EQ(RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncacn_np", (RPC_WSTR)L"\\\\.", (RPC_WSTR)L"\\pipe\\x", NULL, &wsb), RPC_S_OK);
    CHECK(wsb && !wcscmp((wchar_t *)wsb, L"ncacn_np:\\\\\\\\.[\\\\pipe\\\\x]"));
    RpcStringFreeW(&wsb);
    CHECK_EQ(RpcStringBindingParseA((RPC_CSTR)"no colon", &obj, &ps, NULL, NULL, NULL), RPC_S_INVALID_STRING_BINDING);

    RPC_BINDING_HANDLE h = NULL;
    CHECK_EQ(RpcBindingFromStringBindingA((RPC_CSTR)"ncadg_ip_udp:host[80]", &h), RPC_S_INVALID_RPC_PROTSEQ);   /* Win11 26100 */
    CHECK_EQ(RpcBindingFromStringBindingA((RPC_CSTR)"bogus:[x]", &h), RPC_S_INVALID_RPC_PROTSEQ);
    CHECK_EQ(RpcBindingFromStringBindingA((RPC_CSTR)"ncalrpc:[x", &h), RPC_S_INVALID_ENDPOINT_FORMAT);
    CHECK_EQ(RpcBindingFree(&h), RPC_S_INVALID_BINDING);
    RPC_BINDING_HANDLE bogus = (RPC_BINDING_HANDLE)&fails;
    CHECK_EQ(RpcBindingFree(&bogus), RPC_S_INVALID_BINDING);
    RPC_BINDING_HANDLE unaligned = (RPC_BINDING_HANDLE)((char *)&fails + 1);
    CHECK_EQ(RpcBindingFree(&unaligned), RPC_S_INVALID_BINDING);
    RPC_BINDING_HANDLE low_addr = (RPC_BINDING_HANDLE)(uintptr_t)8;
    CHECK_EQ(RpcBindingFree(&low_addr), RPC_S_INVALID_BINDING);

    /* no endpoint: resolved through the endpoint mapper */
    CHECK_EQ(RpcBindingFromStringBindingA((RPC_CSTR)"ncalrpc:", &h), RPC_S_OK);
    CHECK_EQ(RpcEpResolveBinding(h, rpcndr_plain_v1_0_c_ifspec), RPC_S_OK);
    CHECK_EQ(RpcBindingToStringBindingA(h, &sb), RPC_S_OK);
    CHECK(sb && !strncmp((char *)sb, "ncalrpc:[", 9));
    RpcStringFreeA(&sb);
    CHECK_EQ(Add(h, 1, 2), 3);
    CHECK_EQ(RpcBindingFree(&h), RPC_S_OK);
    CHECK(h == NULL);

    /* an endpoint nobody listens on: the call raises RPC_S_SERVER_UNAVAILABLE; checked without a call */
    h = bind_to("ncalrpc", "rpcndr-nobody");
    CHECK_EQ(RpcEpResolveBinding(h, rpcndr_plain_v1_0_c_ifspec), RPC_S_OK);   /* has an endpoint already */
    CHECK_EQ(RpcMgmtIsServerListening(h), RPC_S_SERVER_UNAVAILABLE);
    RpcBindingFree(&h);

    CHECK_EQ(RpcImpersonateClient(NULL), RPC_S_NO_CALL_ACTIVE);
    CHECK_EQ(RpcRevertToSelf(), RPC_S_NO_CALL_ACTIVE);
    CHECK_EQ(RpcMgmtStopServerListening(NULL), RPC_S_NOT_LISTENING);
    CHECK_EQ(RpcServerListen(1, 1, TRUE), RPC_S_NO_PROTSEQS_REGISTERED);
    CHECK_EQ(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 1, (RPC_CSTR)name, NULL), RPC_S_DUPLICATE_ENDPOINT);   /* the server's */
    CHECK_EQ(RpcServerUseProtseqEpA((RPC_CSTR)"ncacn_np", 1, (RPC_CSTR)"nopipe", NULL), RPC_S_INVALID_ENDPOINT_FORMAT);
    CHECK_EQ(RpcServerUseProtseqEpA((RPC_CSTR)"ncadg_ip_udp", 1, (RPC_CSTR)"80", NULL), RPC_S_PROTSEQ_NOT_SUPPORTED);
    CHECK_EQ(RpcServerUseProtseqEpA((RPC_CSTR)"ncacn_ip_tcp", 1, (RPC_CSTR)"70000", NULL), RPC_S_INVALID_ENDPOINT_FORMAT);
    /* a backslash quotes in a string binding */
    CHECK_EQ(RpcStringBindingParseA((RPC_CSTR)"ncacn_np:.[\\\\pipe\\\\a]", NULL, NULL, NULL, &ep, NULL), RPC_S_OK);
    CHECK(!strcmp((char *)ep, "\\pipe\\a")); RpcStringFreeA(&ep);
    CHECK_EQ(RpcStringBindingParseA((RPC_CSTR)"ncacn_np:.[\\pipe]", NULL, NULL, NULL, &ep, NULL), RPC_S_OK);
    CHECK(!strcmp((char *)ep, "pipe")); RpcStringFreeA(&ep);
    /* M3: endpoint containing ',' round-trips through Compose -> Parse without splitting into options */
    {
        RPC_CSTR composed = NULL, p_ep = NULL, p_opt = NULL;
        CHECK_EQ(RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", (RPC_CSTR)"", (RPC_CSTR)"ep,comma", (RPC_CSTR)"opt=1", &composed), RPC_S_OK);
        if (composed) {
            CHECK_EQ(RpcStringBindingParseA(composed, NULL, NULL, NULL, &p_ep, &p_opt), RPC_S_OK);
            CHECK(p_ep && !strcmp((char *)p_ep, "ep,comma"));
            CHECK(p_opt && !strcmp((char *)p_opt, "opt=1"));
            if (p_ep) RpcStringFreeA(&p_ep);
            if (p_opt) RpcStringFreeA(&p_opt);
            RpcStringFreeA(&composed);
        }
    }
    /* M2: I_RpcMapWin32Status(0) == STATUS_SUCCESS */
    {
        LONG (WINAPI *map_st)(LONG) = (void *)GetProcAddress(GetModuleHandleA("rpcrt4.dll"), "I_RpcMapWin32Status");
        CHECK(map_st != NULL);
        if (map_st) {
            CHECK_EQ(map_st(0), 0);
            CHECK_EQ((ULONG)map_st(5), 0xC0000022u);
        }
    }
    /* L5: RpcBindingSetAuthInfoA with RPC_C_AUTHN_NONE + RPC_C_AUTHN_LEVEL_DEFAULT succeeds */
    {
        RPC_BINDING_HANDLE ah = bind_to("ncalrpc", name);
        CHECK_EQ(RpcBindingSetAuthInfoA(ah, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_AUTHN_NONE, NULL, 0), RPC_S_OK);
        RpcBindingFree(&ah);
    }
    /* not in mingw's headers: what RpcExcept(RpcExceptionFilter(RpcExceptionCode())) calls */
    static const char *filters[2] = { "RpcExceptionFilter", "I_RpcExceptionFilter" };
    for (int i = 0; i < 2; i++) {
        int (WINAPI *filter)(ULONG) = (void *)GetProcAddress(GetModuleHandleA("rpcrt4.dll"), filters[i]);
        CHECK(filter != NULL);
        if (!filter) continue;
        CHECK_EQ(filter(STATUS_ACCESS_VIOLATION), EXCEPTION_CONTINUE_SEARCH);
        CHECK_EQ(filter(STATUS_BREAKPOINT), EXCEPTION_CONTINUE_SEARCH);
        CHECK_EQ(filter(RPC_S_SERVER_UNAVAILABLE), EXCEPTION_EXECUTE_HANDLER);
    }
}

static PROCESS_INFORMATION spawn(const char *exe, const char *args)
{
    char cmd[MAX_PATH * 2];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    return pi;
}

/* CStdStubBuffer2 binary layout, in-place proxy/stub vtable init, and Release semantics (rpcrt4:cstub) */
static int g_cstub_rel_count, g_cstub_base_connect_count;
static void *g_cstub_base_connect_seen;
static const GUID IID_CstubPlain = { 0x6E310001, 0x1234, 0x4567, { 0x89,0xAB,0xCD,0xEF,0x01,0x23,0x45,0x67 } };
static const GUID IID_CstubDeleg = { 0x6E310002, 0x1234, 0x4567, { 0x89,0xAB,0xCD,0xEF,0x01,0x23,0x45,0x67 } };
static const GUID IID_CstubBase  = { 0x6E310003, 0x1234, 0x4567, { 0x89,0xAB,0xCD,0xEF,0x01,0x23,0x45,0x67 } };

static HRESULT WINAPI cstub_srv_qi(IUnknown *This, REFIID iid, void **out) { *out = This; return S_OK; }
static ULONG WINAPI cstub_srv_addref(IUnknown *This) { (void)This; return 2; }
static ULONG WINAPI cstub_srv_release(IUnknown *This) { (void)This; g_cstub_rel_count++; return 0; }
static IUnknownVtbl g_cstub_srv_vtbl = { cstub_srv_qi, cstub_srv_addref, cstub_srv_release };

static HRESULT WINAPI cstub_base_connect(IRpcStubBuffer *This, IUnknown *obj)
{
    (void)This;
    g_cstub_base_connect_count++;
    g_cstub_base_connect_seen = *(void **)obj;
    return S_OK;
}
static IRpcStubBufferVtbl g_cstub_fake_base_vtbl = {
    NULL, NULL, NULL, cstub_base_connect, NULL, NULL, NULL, NULL, NULL, NULL
};

typedef struct { const void *pInfo; const GUID *piid; void *Vtbl[5]; } CstubProxyVtbl;
typedef struct { const GUID *piid; const void *pServerInfo; ULONG DispatchTableCount; const void *pDispatchTable; } CstubStubHdr;
typedef struct { CstubStubHdr header; IRpcStubBufferVtbl Vtbl; } CstubStubVtbl;
typedef struct {
    void *const *pProxyVtblList;
    CstubStubVtbl *const *pStubVtblList;
    const char *const *pNamesArray;
    const GUID **pDelegatedIIDs;
    void *pIIDLookupRtn;
    USHORT TableSize, TableVersion;
    const GUID **pAsyncIIDLookup;
    LONG_PTR Filler2, Filler3, Filler4;
} CstubProxyFileInfo;
typedef struct { const void *lpVtbl; LONG RefCount; const CstubProxyFileInfo **pProxyFileList; LONG Filler1; } CstubPSFactory;

static CstubPSFactory g_cstub_psf;
static ULONG WINAPI cstub_plain_release(IRpcStubBuffer *This) {
    typedef ULONG (WINAPI *rel_t)(IRpcStubBuffer *, IPSFactoryBuffer *);
    HMODULE h = GetModuleHandleA("rpcrt4.dll");
    return ((rel_t)GetProcAddress(h, "NdrCStdStubBuffer_Release"))(This, (IPSFactoryBuffer *)&g_cstub_psf);
}
static ULONG WINAPI cstub_deleg_release(IRpcStubBuffer *This) {
    typedef ULONG (WINAPI *rel_t)(IRpcStubBuffer *, IPSFactoryBuffer *);
    HMODULE h = GetModuleHandleA("rpcrt4.dll");
    return ((rel_t)GetProcAddress(h, "NdrCStdStubBuffer2_Release"))(This, (IPSFactoryBuffer *)&g_cstub_psf);
}

static void test_cstub_layout(void)
{
    HMODULE rpcrt4 = LoadLibraryA("rpcrt4.dll");
    CHECK(rpcrt4 != NULL);
    if (!rpcrt4) return;
    typedef HRESULT (WINAPI *gco_t)(REFCLSID, REFIID, void **, const CstubProxyFileInfo **, const GUID *, CstubPSFactory *);
    gco_t gco = (gco_t)GetProcAddress(rpcrt4, "NdrDllGetClassObject");
    CHECK(gco != NULL);
    if (!gco) return;

    static CstubProxyVtbl pv0 = { NULL, &IID_CstubPlain, { NULL, NULL, NULL, (void *)(LONG_PTR)-1, NULL } };
    static CstubProxyVtbl pv1 = { NULL, &IID_CstubDeleg, { (void *)(uintptr_t)0x1234, (void *)(uintptr_t)0x1234, (void *)(uintptr_t)0x1234, NULL, NULL } };
    static CstubStubVtbl sv0 = { { &IID_CstubPlain, NULL, 5, NULL }, { NULL, NULL, cstub_plain_release, NULL, NULL, NULL, NULL, NULL, NULL, NULL } };
    static CstubStubVtbl sv1 = { { &IID_CstubDeleg, NULL, 5, NULL }, { NULL, NULL, cstub_deleg_release, NULL, NULL, NULL, NULL, NULL, NULL, NULL } };
    static void *const pvl[2] = { &pv0, &pv1 };
    static CstubStubVtbl *const svl[2] = { &sv0, &sv1 };
    static const char *const names[2] = { "ICstubPlain", "ICstubDeleg" };
    static const GUID *deleg_iids[2] = { NULL, &IID_CstubBase };
    static const CstubProxyFileInfo pfi = { pvl, svl, names, deleg_iids, NULL, 2, 2, NULL, 0, 0, 0 };
    static const CstubProxyFileInfo *pf_list[2] = { &pfi, NULL };

    memset(&g_cstub_psf, 0, sizeof g_cstub_psf);
    IPSFactoryBuffer *psf = NULL;
    CHECK_EQ(gco(&IID_CstubPlain, &IID_IPSFactoryBuffer, (void **)&psf, pf_list, &IID_CstubPlain, &g_cstub_psf), S_OK);
    CHECK(psf != NULL);
    if (!psf) return;

    /* 1. Stub vtable entries match rpcrt4 exports; delegating stub overrides Connect/Disconnect/CountRefs */
    CHECK((void *)sv0.Vtbl.QueryInterface == (void *)GetProcAddress(rpcrt4, "CStdStubBuffer_QueryInterface"));
    CHECK((void *)sv0.Vtbl.Connect == (void *)GetProcAddress(rpcrt4, "CStdStubBuffer_Connect"));
    CHECK((void *)sv1.Vtbl.QueryInterface == (void *)GetProcAddress(rpcrt4, "CStdStubBuffer_QueryInterface"));
    CHECK(sv1.Vtbl.Connect != NULL && (void *)sv1.Vtbl.Connect != (void *)GetProcAddress(rpcrt4, "CStdStubBuffer_Connect"));

    /* 2. Proxy vtables patched in place; CreateProxy returns iface pointing straight at pv.Vtbl */
    CHECK(pv1.Vtbl[0] == GetProcAddress(rpcrt4, "IUnknown_QueryInterface_Proxy"));
    CHECK(pv1.Vtbl[1] == GetProcAddress(rpcrt4, "IUnknown_AddRef_Proxy"));
    CHECK(pv1.Vtbl[2] == GetProcAddress(rpcrt4, "IUnknown_Release_Proxy"));
    CHECK(pv0.Vtbl[3] != NULL && pv0.Vtbl[4] != NULL);
    CHECK(pv1.Vtbl[3] != NULL && pv1.Vtbl[4] != NULL);

    IRpcProxyBuffer *proxy = NULL;
    IUnknown *iface = NULL;
    CHECK_EQ(IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_CstubPlain, &proxy, (void **)&iface), S_OK);
    CHECK(*(void **)iface == (void *)pv0.Vtbl);
    IUnknown_Release(iface);
    IRpcProxyBuffer_Release(proxy);

    /* 3. NdrCStdStubBuffer_Release does not call Disconnect */
    IUnknownVtbl *srv_vtbl = &g_cstub_srv_vtbl;
    IUnknown *srv = (IUnknown *)&srv_vtbl;
    IRpcStubBuffer *stub0 = NULL;
    CHECK_EQ(IPSFactoryBuffer_CreateStub(psf, &IID_CstubPlain, srv, &stub0), S_OK);
    g_cstub_rel_count = 0;
    IRpcStubBuffer_Release(stub0);
    CHECK_EQ(g_cstub_rel_count, 0);

    /* 4. CStdStubBuffer2 binary layout: ((void**)pstub)[-1] = base_stub, ((void**)pstub)[-2] = lpForwardingVtbl */
    IRpcStubBuffer *stub1 = NULL;
    CHECK_EQ(IPSFactoryBuffer_CreateStub(psf, &IID_CstubDeleg, srv, &stub1), S_OK);
    IRpcStubBufferVtbl *fake_base_vtbl = &g_cstub_fake_base_vtbl;
    void *orig_base = ((void **)stub1)[-1];
    void *orig_fwd  = ((void **)stub1)[-2];
    ((void **)stub1)[-1] = &fake_base_vtbl;
    ((void **)stub1)[-2] = (void *)(uintptr_t)0xbeefcafe;
    g_cstub_base_connect_count = 0;
    g_cstub_base_connect_seen = NULL;
    CHECK_EQ(IRpcStubBuffer_Connect(stub1, srv), S_OK);
    CHECK_EQ(g_cstub_base_connect_count, 1);
    CHECK(g_cstub_base_connect_seen == (void *)(uintptr_t)0xbeefcafe);
    ((void **)stub1)[-1] = orig_base;
    ((void **)stub1)[-2] = orig_fwd;
    IRpcStubBuffer_Disconnect(stub1);
    IRpcStubBuffer_Release(stub1);
    IPSFactoryBuffer_Release(psf);

    /* 5. H1 + M7: executable-read-only vtable page preserves PAGE_EXECUTE_READ, and CreateProxy patches slots 0..2 */
    {
        static const GUID IID_CstubRo = { 0x5D2F6A53, 0x8B1C, 0x4E7A, { 0x9C, 0x3D, 0x2E, 0x1F, 0x0A, 0x9B, 0x8C, 0x71 } };
        struct RoPage {
            CstubProxyVtbl pv;
            CstubStubVtbl sv;
            void *pvl[1];
            CstubStubVtbl *svl[1];
            const char *names[1];
            CstubProxyFileInfo pfi;
            const CstubProxyFileInfo *list[2];
        } *pg = (struct RoPage *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL);
        if (pg) {
            pg->pv.pInfo = NULL;
            pg->pv.piid = &IID_CstubRo;
            pg->pv.Vtbl[0] = NULL; pg->pv.Vtbl[1] = NULL; pg->pv.Vtbl[2] = NULL;
            pg->pv.Vtbl[3] = (void *)cstub_plain_release; /* concrete slot 3 so only slots 0..2 need patching (M7) */
            pg->pv.Vtbl[4] = (void *)cstub_plain_release;
            pg->sv.header.piid = &IID_CstubRo;
            pg->sv.header.DispatchTableCount = 5;
            pg->sv.Vtbl.Release = cstub_plain_release;
            pg->pvl[0] = &pg->pv;
            pg->svl[0] = &pg->sv;
            pg->names[0] = "ICstubRo";
            pg->pfi.pProxyVtblList = pg->pvl;
            pg->pfi.pStubVtblList = pg->svl;
            pg->pfi.pNamesArray = pg->names;
            pg->pfi.TableSize = 1;
            pg->pfi.TableVersion = 2;
            pg->list[0] = &pg->pfi;
            pg->list[1] = NULL;

            DWORD oldp = 0;
            CHECK(VirtualProtect(pg, 4096, PAGE_EXECUTE_READ, &oldp));

            /* M7: manually initialized factory (lpVtbl already set) -> CreateProxy must still patch NULL slots 0..2 */
            CstubPSFactory man_psf;
            man_psf.lpVtbl = g_cstub_psf.lpVtbl;
            man_psf.RefCount = 1;
            man_psf.pProxyFileList = pg->list;
            man_psf.Filler1 = 0;
            IRpcProxyBuffer *rp = NULL;
            IUnknown *ri = NULL;
            CHECK_EQ(IPSFactoryBuffer_CreateProxy((IPSFactoryBuffer *)&man_psf, NULL, &IID_CstubRo, &rp, (void **)&ri), S_OK);
            CHECK(pg->pv.Vtbl[0] == GetProcAddress(rpcrt4, "IUnknown_QueryInterface_Proxy"));
            CHECK(pg->pv.Vtbl[1] == GetProcAddress(rpcrt4, "IUnknown_AddRef_Proxy"));
            CHECK(pg->pv.Vtbl[2] == GetProcAddress(rpcrt4, "IUnknown_Release_Proxy"));
            if (ri) IUnknown_Release(ri);
            if (rp) IRpcProxyBuffer_Release(rp);

            /* H1: PAGE_EXECUTE_READ must be preserved after patching */
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof mbi);
            CHECK(VirtualQuery(pg, &mbi, sizeof mbi) != 0);
            CHECK_EQ(mbi.Protect, PAGE_EXECUTE_READ);

            /* H1: NdrDllGetClassObject on PAGE_EXECUTE_READ stub vtable also preserves execute bits */
            CstubPSFactory ro_psf;
            memset(&ro_psf, 0, sizeof ro_psf);
            IPSFactoryBuffer *ropsf = NULL;
            CHECK_EQ(gco(&IID_CstubRo, &IID_IPSFactoryBuffer, (void **)&ropsf, pg->list, &IID_CstubRo, &ro_psf), S_OK);
            CHECK((void *)pg->sv.Vtbl.QueryInterface == (void *)GetProcAddress(rpcrt4, "CStdStubBuffer_QueryInterface"));
            memset(&mbi, 0, sizeof mbi);
            CHECK(VirtualQuery(pg, &mbi, sizeof mbi) != 0);
            CHECK_EQ(mbi.Protect, PAGE_EXECUTE_READ);
            if (ropsf) IPSFactoryBuffer_Release(ropsf);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);   /* the failures before a crash */
    if (argc > 2 && !strcmp(argv[1], "server")) return server(argv[2]);
    if (argc > 2 && !strcmp(argv[1], "opener")) return opener(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "epdie")) return epdie();
    BOOL cross = argc > 1 && !strcmp(argv[1], "cross");
    char self[MAX_PATH], dir[MAX_PATH], exe[MAX_PATH + 40], name[64], key[200];
    GetModuleFileNameA(NULL, self, sizeof self);
    strcpy(dir, self);
    *strrchr(dir, '\\') = 0;
    snprintf(exe, sizeof exe, cross ? "%s\\..\\..\\%s\\tests\\rpcndr.exe" : "%s\\rpcndr.exe", dir, sizeof(void *) == 8 ? "build32" : "build");

    /* the proxy/stub DLL: each process loads its architecture's, next to its program */
    /* in both registry views: the server is the other architecture's with "cross" (CLSID is redirected for 32-bit) */
    HKEY k;
    static const REGSAM views[2] = { KEY_WOW64_64KEY, KEY_WOW64_32KEY };
    for (int v = 0; v < 2; v++) {
        snprintf(key, sizeof key, "Software\\Classes\\CLSID\\{5D2F6A44-8B1C-4E7A-9C3D-2E1F0A9B8C71}\\InprocServer32");
        CHECK(!RegCreateKeyExA(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_WRITE | views[v], NULL, &k, NULL));
        RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)"rpcndr_ps.dll", 14);
        RegCloseKey(k);
        static const char *iids[3] = { "{5D2F6A41-8B1C-4E7A-9C3D-2E1F0A9B8C71}", "{5D2F6A42-8B1C-4E7A-9C3D-2E1F0A9B8C71}",
                                       "{5D2F6A45-8B1C-4E7A-9C3D-2E1F0A9B8C71}" };
        for (int i = 0; i < 3; i++) {
            snprintf(key, sizeof key, "Software\\Classes\\Interface\\%s\\ProxyStubClsid32", iids[i]);
            CHECK(!RegCreateKeyExA(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_WRITE | views[v], NULL, &k, NULL));
            RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)"{5D2F6A44-8B1C-4E7A-9C3D-2E1F0A9B8C71}", 39);
            RegCloseKey(k);
        }
    }
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    if (!cross) { test_in_process(); test_cstub_layout(); }

    /* bug (stale endpoint mapper entries): a dead registrant's entry was used when its process id had been
     * reused (always so in a fresh pid namespace); registered first, so a lookup meets it before the server's */
    PROCESS_INFORMATION dead = spawn(self, "epdie");
    CHECK_EQ(WaitForSingleObject(dead.hProcess, 20000), WAIT_OBJECT_0);
    DWORD dcode = 0;
    GetExitCodeProcess(dead.hProcess, &dcode);
    CHECK_EQ(dcode, 5);
    snprintf(name, sizeof name, "rpcndr-%lu", GetCurrentProcessId());
    char args[128], ready[MAX_PATH + 64];
    GetTempPathA(MAX_PATH, ready);
    strcat(ready, "rpcndr-ready-"); strcat(ready, name);
    DeleteFileA(ready);   /* a server killed in an earlier run left it */
    snprintf(args, sizeof args, "server %s", name);
    PROCESS_INFORMATION srv = spawn(exe, args);
    DWORD t0 = GetTickCount();
    BOOL up = FALSE;
    while (!up && GetTickCount() - t0 < 20000 && WaitForSingleObject(srv.hProcess, 20) == WAIT_TIMEOUT)
        up = GetFileAttributesA(ready) != INVALID_FILE_ATTRIBUTES;
    CHECK(up);

    /* plain RPC over both transports */
    RPC_BINDING_HANDLE h = bind_to("ncalrpc", name);
    plain_calls(h);
    char pipe[128];
    snprintf(pipe, sizeof pipe, "\\pipe\\%s", name);
    RPC_BINDING_HANDLE hp = bind_to("ncacn_np", pipe);
    CHECK_EQ(Add(hp, 2, 3), 5);
    ctx_t pc = NULL;
    Open(hp, &pc, 8);
    CHECK_EQ(Get(pc), 8);
    Close(&pc);
    RpcBindingFree(&hp);
    test_bindings(name);

    /* context handles run down when their client dies */
    LONG before = Rundowns(h);
    snprintf(args, sizeof args, "opener %s", name);
    PROCESS_INFORMATION op = spawn(self, args);
    CHECK_EQ(WaitForSingleObject(op.hProcess, 20000), WAIT_OBJECT_0);
    DWORD code = 0;
    GetExitCodeProcess(op.hProcess, &code);
    CHECK_EQ(code, 7);
    LONG after = before;
    for (int i = 0; i < 200 && after < before + 2; i++) { Sleep(20); after = Rundowns(h); }
    CHECK_EQ(after, before + 2);

    /* the object interface across processes (out-of-process COM through the proxy/stub DLL) */
    INdrObj2 *p = NULL;
    CHECK_EQ(CoCreateInstance(&CLSID_NdrTest, NULL, CLSCTX_LOCAL_SERVER, &IID_INdrObj2, (void **)&p), S_OK);
    if (p) {
        object_calls(p, TRUE);
        INdrObj *base = NULL;
        CHECK_EQ(INdrObj2_QueryInterface(p, &IID_INdrObj, (void **)&base), S_OK);
        if (base) INdrObj_Release(base);
        /* a dual interface registered to the proxy/stub DLL (bug, review 153 H5: E_NOINTERFACE, its IDispatch slots
         * were null): Twice through the DLL, the IDispatch methods forwarded to the base interface's proxy */
        INdrDual *dual = NULL;
        CHECK_EQ(INdrObj2_QueryInterface(p, &IID_INdrDual, (void **)&dual), S_OK);
        if (dual) {
            LONG tw = 0;
            CHECK_EQ(INdrDual_Twice(dual, 21, &tw), S_OK);
            CHECK_EQ(tw, 42);
            UINT cnt = 9;
            CHECK_EQ(INdrDual_GetTypeInfoCount(dual, &cnt), S_OK);
            CHECK_EQ(cnt, 0);
            LPOLESTR nm = (LPOLESTR)L"Twice";
            DISPID id = 0;
            CHECK_EQ(INdrDual_GetIDsOfNames(dual, &IID_NULL, &nm, 1, 0, &id), S_OK);
            CHECK_EQ(id, 7);
            VARIANT arg, res;
            V_VT(&arg) = VT_I4; V_I4(&arg) = 50;
            VariantInit(&res);
            DISPPARAMS dps = { &arg, NULL, 1, 0 };
            CHECK_EQ(INdrDual_Invoke(dual, 7, &IID_NULL, 0, DISPATCH_METHOD, &dps, &res, NULL, NULL), S_OK);
            CHECK_EQ(V_VT(&res), VT_I4); CHECK_EQ(V_I4(&res), 100);
            CHECK_EQ(INdrDual_Invoke(dual, 8, &IID_NULL, 0, DISPATCH_METHOD, &dps, &res, NULL, NULL), DISP_E_MEMBERNOTFOUND);
            /* SEH containment (Topic 401): ORPC exec_call catches server RaiseException and keeps server healthy */
            CHECK_EQ(INdrDual_Invoke(dual, 999, &IID_NULL, 0, DISPATCH_METHOD, &dps, &res, NULL, NULL), HRESULT_FROM_WIN32(RPC_S_CALL_FAILED));
            VariantInit(&res);
            CHECK_EQ(INdrDual_Invoke(dual, 7, &IID_NULL, 0, DISPATCH_METHOD, &dps, &res, NULL, NULL), S_OK);
            CHECK_EQ(V_VT(&res), VT_I4); CHECK_EQ(V_I4(&res), 100);
            INdrDual_Release(dual);
        }
        INdrObj2_Release(p);
    }

    CHECK_EQ(Stop(h), RPC_S_OK);
    RpcBindingFree(&h);
    CHECK_EQ(WaitForSingleObject(srv.hProcess, 20000), WAIT_OBJECT_0);
    GetExitCodeProcess(srv.hProcess, &code);
    CHECK_EQ(code, 0);
    CoUninitialize();
    for (int v = 0; v < 2; v++) {
        HKEY pk = NULL;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID", 0, KEY_ALL_ACCESS | views[v], &pk) == ERROR_SUCCESS) {
            RegDeleteTreeA(pk, "{5D2F6A44-8B1C-4E7A-9C3D-2E1F0A9B8C71}");
            RegCloseKey(pk);
        }
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Classes\\Interface", 0, KEY_ALL_ACCESS | views[v], &pk) == ERROR_SUCCESS) {
            static const char *const del_iids[3] = { "{5D2F6A41-8B1C-4E7A-9C3D-2E1F0A9B8C71}", "{5D2F6A42-8B1C-4E7A-9C3D-2E1F0A9B8C71}",
                                                     "{5D2F6A45-8B1C-4E7A-9C3D-2E1F0A9B8C71}" };
            for (int i = 0; i < 3; i++) RegDeleteTreeA(pk, del_iids[i]);
            RegCloseKey(pk);
        }
    }
    if (fails) { printf("rpcndr: %d failures\n", fails); return 1; }
    printf("RPCNDR OK\n");
    return 0;
}
