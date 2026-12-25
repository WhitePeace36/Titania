/*
 * Regression test for Hunt-13 Wave 8A (COM Runtime, Marshaling & Combase):
 *   1. H13O-3 (src/marshal.cpp):
 *      - Custom IMarshal SEH unwind in CoMarshalInterface (probe + m released),
 *        CoGetMarshalSizeMax (custom released), CoDisconnectObject (m released),
 *        CoMarshalInterThreadInterfaceInStream (stream + probe + m released),
 *        CoGetInterfaceAndReleaseStream (stream released on IStream::Read SEH)
 *      - Missing out/st probes & sparse-vtable slot probes in CoUnmarshalInterface,
 *        CoReleaseMarshalData, CoCreateFreeThreadedMarshaler,
 *        CoMarshalInterThreadInterfaceInStream, CoGetInterfaceAndReleaseStream,
 *        Ole32PSFactoryBuffer::QueryInterface
 *      - DispatchExProxy::InvokeEx NX pfnDeferredFillIn rejection + args_copy SEH unwind
 *      - DataObjectProxy::GetDataHere unprobed f/m/local.u rejection + local.u SEH unwind
 *   2. H13O-7 (src/com_runtime.cpp):
 *      - CoGetClassObject unprobed clsid/iid/out + IGlobalOptions::Query unprobed out
 *      - tt_co_get_class_object (reg->QI) & create_instance (cf->CreateInstance) SEH unwind
 *      - CoCreateInstanceEx MULTI_QI SEH unwind (releases obj + prior r[0..i-1].itf),
 *        MULTI_QI pIID TOCTOU snapshot before create_instance, and r[0] guest-mutation safety
 *   3. H13O-11 (src/combase_internal_ext.cpp):
 *      - InternalCAggIdSetHandler SEH unwind (agg pin released when pHandler->AddRef throws)
 *      - InternalCAggIdRelease 4-thread race stress (3x Release + SetHandler, no UAF)
 *      - InternalCStdIdentityGetIProxyManager SEH unwind (h pin released when outer->AddRef throws)
 *   4. H13O-14 (src/combase_winrt_co_ext.cpp):
 *      - GetFuncDescs SEH unwind (prior FUNCDESC released + CoTaskMemFree(arr))
 *      - ReleaseFuncDescs SEH unwind (CoTaskMemFree(ppFuncDescs) via IMallocSpy)
 *      - RoGetMatchingRestrictedErrorInfo SEH unwind (cur released)
 *      - RoInspectCapturedStackBackTrace / RoInspectThreadErrorInfo SEH unwind
 */
#define _WIN32_WINNT 0x0602
#include <windows.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE0138A01u

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *g_noaccess = NULL;
static void *g_ro_page  = NULL;

static const GUID kIID_IUnknown          = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IClassFactory     = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IMarshal          = { 0x00000003, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IStream           = { 0x0000000C, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDataObject       = { 0x0000010E, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IGlobalOptions    = { 0x0000015B, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_GlobalOptions   = { 0x0000034B, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_PSFactoryBuffer = { 0x00000320, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDispatch         = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDispatchEx       = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93,0x37,0x00,0xA0,0xC9,0x0D,0xCA,0xA9 } };
static const GUID kIID_IMallocSpy        = { 0x0000001D, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IRestrictedErr    = { 0x82BA7092, 0x4C88, 0x427D, { 0xA7,0xBC,0x16,0xDD,0x93,0xFE,0xB6,0x7E } };

static const GUID kCLSID_CustomTest1     = { 0x138A0001, 0x1440, 0x48A0, { 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x00,0x01 } };
static const GUID kCLSID_CustomTest2     = { 0x138A0002, 0x1440, 0x48A0, { 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x00,0x02 } };
static const GUID kCLSID_CustomTest3     = { 0x138A0003, 0x1440, 0x48A0, { 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x00,0x03 } };
static const GUID kIID_Dummy1            = { 0x138A0011, 0x1440, 0x48A0, { 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x00,0x11 } };
static const GUID kIID_Dummy2            = { 0x138A0012, 0x1440, 0x48A0, { 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x00,0x12 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnkVtbl_t;
typedef struct { const IUnkVtbl_t *vt; } IUnk_t;
static void com_rel(void *p) { if (p) ((IUnk_t *)p)->vt->Release(p); }

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Set)(void *, DWORD, ULONG_PTR);
    HRESULT (WINAPI *Query)(void *, DWORD, ULONG_PTR *);
} IGlobalOptionsVtbl_t;
typedef struct { const IGlobalOptionsVtbl_t *vt; } IGlobalOptions_t;

typedef struct { const GUID *pIID; void *pItf; HRESULT hr; } MQI_t;

/* ole32/combase function pointers */
static HRESULT (WINAPI *pCoInitializeEx)(void *, DWORD);
static void    (WINAPI *pCoUninitialize)(void);
static HRESULT (WINAPI *pCoGetClassObject)(const GUID *, DWORD, void *, const GUID *, void **);
static HRESULT (WINAPI *pCoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
static HRESULT (WINAPI *pCoCreateInstanceEx)(const GUID *, void *, DWORD, void *, DWORD, MQI_t *);
static HRESULT (WINAPI *pCoRegisterClassObject)(const GUID *, void *, DWORD, DWORD, DWORD *);
static HRESULT (WINAPI *pCoRevokeClassObject)(DWORD);
static HRESULT (WINAPI *pCoGetMarshalSizeMax)(ULONG *, const GUID *, void *, DWORD, void *, DWORD);
static HRESULT (WINAPI *pCoMarshalInterface)(void *, const GUID *, void *, DWORD, void *, DWORD);
static HRESULT (WINAPI *pCoUnmarshalInterface)(void *, const GUID *, void **);
static HRESULT (WINAPI *pCoReleaseMarshalData)(void *);
static HRESULT (WINAPI *pCoCreateFreeThreadedMarshaler)(void *, void **);
static HRESULT (WINAPI *pCoDisconnectObject)(void *, DWORD);
static HRESULT (WINAPI *pCoMarshalInterThreadInterfaceInStream)(const GUID *, void *, void **);
static HRESULT (WINAPI *pCoGetInterfaceAndReleaseStream)(void *, const GUID *, void **);
static HRESULT (WINAPI *pCreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);
static HRESULT (WINAPI *pCoRegisterMallocSpy)(void *);
static HRESULT (WINAPI *pCoRevokeMallocSpy)(void);

static HRESULT (WINAPI *pInternalCreateCAggId)(const GUID *, DWORD, void *, const GUID *, void **);
static ULONG   (WINAPI *pInternalCAggIdRelease)(void *);
static HRESULT (WINAPI *pInternalCAggIdSetHandler)(void *, void *);
static HRESULT (WINAPI *pInternalCreateIdentityHandler)(void *, DWORD, void *, DWORD, const GUID *, void **);
static HRESULT (WINAPI *pInternalCStdIdentityGetIProxyManager)(void *, void **);

static HRESULT (WINAPI *pSetRestrictedErrorInfo)(void *);
static HRESULT (WINAPI *pRoGetMatchingRestrictedErrorInfo)(HRESULT, void **);
static HRESULT (WINAPI *pRoInspectCapturedStackBackTrace)(UINT_PTR, USHORT, void *, void *, UINT32 *, UINT_PTR *);
static HRESULT (WINAPI *pRoInspectThreadErrorInfo)(UINT_PTR, USHORT, void *, void *, UINT_PTR *);
static HRESULT (WINAPI *pGetFuncDescs)(void *, FUNCDESC ***);
static HRESULT (WINAPI *pReleaseFuncDescs)(void *, FUNCDESC **);

static int guid_eq(const GUID *a, const GUID *b) { return memcmp(a, b, sizeof(GUID)) == 0; }

/* ---- Simple refcounted IUnknown helper ---- */
typedef struct {
    const IUnkVtbl_t *vt;
    volatile LONG refs;
    int throw_on_addref;
} SimpleUnk;

static HRESULT WINAPI simple_qi(void *self, const GUID *iid, void **out)
{
    SimpleUnk *u = (SimpleUnk *)self;
    if (guid_eq(iid, &kIID_IUnknown)) {
        InterlockedIncrement(&u->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI simple_addref(void *self)
{
    SimpleUnk *u = (SimpleUnk *)self;
    if (u->throw_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI simple_release(void *self)
{
    SimpleUnk *u = (SimpleUnk *)self;
    return (ULONG)InterlockedDecrement(&u->refs);
}
static const IUnkVtbl_t g_simple_vt = { simple_qi, simple_addref, simple_release };

/* ==================================================================
 * 1. H13O-3 (src/marshal.cpp)
 * ================================================================== */

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetUnmarshalClass)(void *, const GUID *, void *, DWORD, void *, DWORD, GUID *);
    HRESULT (WINAPI *GetMarshalSizeMax)(void *, const GUID *, void *, DWORD, void *, DWORD, DWORD *);
    HRESULT (WINAPI *MarshalInterface)(void *, void *, const GUID *, void *, DWORD, void *, DWORD);
    HRESULT (WINAPI *UnmarshalInterface)(void *, void *, const GUID *, void **);
    HRESULT (WINAPI *ReleaseMarshalData)(void *, void *);
    HRESULT (WINAPI *DisconnectObject)(void *, DWORD);
} IMarshalVtbl_t;

typedef struct {
    const IMarshalVtbl_t *vt;
    volatile LONG refs;
    int mode; /* 1=throw MarshalInterface, 2=throw GetMarshalSizeMax, 3=throw DisconnectObject */
} ThrowMarshalObj;

static HRESULT WINAPI tm_qi(void *self, const GUID *iid, void **out)
{
    ThrowMarshalObj *o = (ThrowMarshalObj *)self;
    if (guid_eq(iid, &kIID_IUnknown) || guid_eq(iid, &kIID_IMarshal)) {
        InterlockedIncrement(&o->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tm_addref(void *self) { return (ULONG)InterlockedIncrement(&((ThrowMarshalObj *)self)->refs); }
static ULONG WINAPI tm_release(void *self) { return (ULONG)InterlockedDecrement(&((ThrowMarshalObj *)self)->refs); }
static HRESULT WINAPI tm_get_unmarshal_class(void *self, const GUID *iid, void *pv, DWORD ctx, void *pvctx, DWORD fl, GUID *clsid)
{
    (void)self; (void)iid; (void)pv; (void)ctx; (void)pvctx; (void)fl;
    *clsid = kCLSID_CustomTest1;
    return S_OK;
}
static HRESULT WINAPI tm_get_size(void *self, const GUID *iid, void *pv, DWORD ctx, void *pvctx, DWORD fl, DWORD *sz)
{
    ThrowMarshalObj *o = (ThrowMarshalObj *)self;
    (void)iid; (void)pv; (void)ctx; (void)pvctx; (void)fl;
    if (o->mode == 2) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *sz = 16;
    return S_OK;
}
static HRESULT WINAPI tm_marshal(void *self, void *st, const GUID *iid, void *pv, DWORD ctx, void *pvctx, DWORD fl)
{
    ThrowMarshalObj *o = (ThrowMarshalObj *)self;
    (void)st; (void)iid; (void)pv; (void)ctx; (void)pvctx; (void)fl;
    if (o->mode == 1) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tm_unmarshal(void *self, void *st, const GUID *iid, void **out)
{
    (void)self; (void)st; (void)iid; *out = NULL; return E_NOTIMPL;
}
static HRESULT WINAPI tm_rel_data(void *self, void *st) { (void)self; (void)st; return S_OK; }
static HRESULT WINAPI tm_disconnect(void *self, DWORD r)
{
    ThrowMarshalObj *o = (ThrowMarshalObj *)self;
    (void)r;
    if (o->mode == 3) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}

static const IMarshalVtbl_t g_tm_vt = {
    tm_qi, tm_addref, tm_release,
    tm_get_unmarshal_class, tm_get_size, tm_marshal, tm_unmarshal, tm_rel_data, tm_disconnect
};
static const IMarshalVtbl_t g_tm_null_slots_vt = {
    tm_qi, tm_addref, tm_release,
    tm_get_unmarshal_class, NULL, NULL, NULL, NULL, NULL
};

/* Custom throwing IStream */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
} IStreamMinVtbl_t;

typedef struct {
    const IStreamMinVtbl_t *vt;
    volatile LONG refs;
} ThrowStreamObj;

static HRESULT WINAPI ts_qi(void *self, const GUID *iid, void **out)
{
    ThrowStreamObj *s = (ThrowStreamObj *)self;
    if (guid_eq(iid, &kIID_IUnknown) || guid_eq(iid, &kIID_IStream)) {
        InterlockedIncrement(&s->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(void *self) { return (ULONG)InterlockedIncrement(&((ThrowStreamObj *)self)->refs); }
static ULONG WINAPI ts_release(void *self) { return (ULONG)InterlockedDecrement(&((ThrowStreamObj *)self)->refs); }
static HRESULT WINAPI ts_read(void *self, void *pv, ULONG cb, ULONG *got)
{
    (void)self; (void)pv; (void)cb; (void)got;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI ts_write(void *self, const void *pv, ULONG cb, ULONG *put)
{
    (void)self; (void)pv; (void)cb; if (put) *put = 0; return E_NOTIMPL;
}
static const IStreamMinVtbl_t g_ts_vt = { ts_qi, ts_addref, ts_release, ts_read, ts_write };

struct marshal_seh_ctx {
    void *st;
    void *obj;
    int which;
};
static void marshal_seh_call(void *p)
{
    struct marshal_seh_ctx *c = (struct marshal_seh_ctx *)p;
    ULONG sz = 0;
    void *out = NULL;
    if (c->which == 1)
        pCoMarshalInterface(c->st, &kIID_IUnknown, c->obj, 3 /* MSHCTX_INPROC */, NULL, 0);
    else if (c->which == 2)
        pCoGetMarshalSizeMax(&sz, &kIID_IUnknown, c->obj, 3, NULL, 0);
    else if (c->which == 3)
        pCoDisconnectObject(c->obj, 0);
    else if (c->which == 4)
        pCoMarshalInterThreadInterfaceInStream(&kIID_IUnknown, c->obj, &out);
    else if (c->which == 5)
        pCoGetInterfaceAndReleaseStream(c->st, &kIID_IUnknown, &out);
}

/* IDispatchEx + IDataObject cross-apartment proxy tests */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, const GUID *, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDispID)(void *, BSTR, DWORD, DISPID *);
    HRESULT (WINAPI *InvokeEx)(void *, DISPID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, void *);
    HRESULT (WINAPI *DeleteMemberByName)(void *, BSTR, DWORD);
    HRESULT (WINAPI *DeleteMemberByDispID)(void *, DISPID);
    HRESULT (WINAPI *GetMemberProperties)(void *, DISPID, DWORD, DWORD *);
    HRESULT (WINAPI *GetMemberName)(void *, DISPID, BSTR *);
    HRESULT (WINAPI *GetNextDispID)(void *, DWORD, DISPID, DISPID *);
    HRESULT (WINAPI *GetNameSpaceParent)(void *, void **);
} IDispExVtbl_t;

typedef struct {
    const IDispExVtbl_t *vt;
    volatile LONG refs;
    int mode; /* 1=non-exec pfnDeferredFillIn, 2=throw SEH */
    void *non_exec_fn;
} MockDispEx;

static HRESULT WINAPI mde_qi(void *self, const GUID *iid, void **out)
{
    MockDispEx *d = (MockDispEx *)self;
    if (guid_eq(iid, &kIID_IUnknown) || guid_eq(iid, &kIID_IDispatch) || guid_eq(iid, &kIID_IDispatchEx)) {
        InterlockedIncrement(&d->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mde_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockDispEx *)self)->refs); }
static ULONG WINAPI mde_release(void *self) { return (ULONG)InterlockedDecrement(&((MockDispEx *)self)->refs); }
static HRESULT WINAPI mde_stub0(void *self, UINT *p) { (void)self; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI mde_stub1(void *self, UINT a, LCID b, void **c) { (void)self;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mde_stub2(void *self, const GUID *a, LPOLESTR *b, UINT c, LCID d, DISPID *e) { (void)self;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI mde_stub3(void *self, DISPID a, const GUID *b, LCID c, WORD d, DISPPARAMS *e, VARIANT *f, EXCEPINFO *g, UINT *h) { (void)self;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; return E_NOTIMPL; }
static HRESULT WINAPI mde_get_dispid(void *self, BSTR a, DWORD b, DISPID *c) { (void)self;(void)a;(void)b; if (c) *c = 1; return S_OK; }
static HRESULT WINAPI mde_invoke_ex(void *self, DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp, VARIANT *res, EXCEPINFO *pei, void *psp)
{
    MockDispEx *d = (MockDispEx *)self;
    (void)id; (void)lcid; (void)wFlags; (void)pdp; (void)res; (void)psp;
    if (d->mode == 1) {
        if (pei) pei->pfnDeferredFillIn = (HRESULT (WINAPI *)(EXCEPINFO *))d->non_exec_fn;
        return DISP_E_EXCEPTION;
    }
    if (d->mode == 2) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI mde_del_name(void *self, BSTR a, DWORD b) { (void)self;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI mde_del_id(void *self, DISPID a) { (void)self;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI mde_props(void *self, DISPID a, DWORD b, DWORD *c) { (void)self;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mde_name(void *self, DISPID a, BSTR *b) { (void)self;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI mde_next(void *self, DWORD a, DISPID b, DISPID *c) { (void)self;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mde_parent(void *self, void **a) { (void)self;(void)a; return E_NOTIMPL; }

static const IDispExVtbl_t g_mde_vt = {
    mde_qi, mde_addref, mde_release,
    mde_stub0, mde_stub1, mde_stub2, mde_stub3,
    mde_get_dispid, mde_invoke_ex, mde_del_name, mde_del_id, mde_props, mde_name, mde_next, mde_parent
};

typedef struct { WORD cfFormat; void *ptd; DWORD dwAspect; LONG lindex; DWORD tymed; } FMTETC_t;
typedef struct { DWORD tymed; union { HANDLE h; void *u; }; void *pUnkForRelease; } STGMED_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetData)(void *, FMTETC_t *, STGMED_t *);
    HRESULT (WINAPI *GetDataHere)(void *, FMTETC_t *, STGMED_t *);
    HRESULT (WINAPI *QueryGetData)(void *, FMTETC_t *);
    HRESULT (WINAPI *GetCanonicalFormatEtc)(void *, FMTETC_t *, FMTETC_t *);
    HRESULT (WINAPI *SetData)(void *, FMTETC_t *, STGMED_t *, BOOL);
    HRESULT (WINAPI *EnumFormatEtc)(void *, DWORD, void **);
    HRESULT (WINAPI *DAdvise)(void *, FMTETC_t *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *DUnadvise)(void *, DWORD);
    HRESULT (WINAPI *EnumDAdvise)(void *, void **);
} IDataObjVtbl_t;

typedef struct {
    const IDataObjVtbl_t *vt;
    volatile LONG refs;
    int throw_get_data_here;
} MockDataObj;

static HRESULT WINAPI mdo_qi(void *self, const GUID *iid, void **out)
{
    MockDataObj *d = (MockDataObj *)self;
    if (guid_eq(iid, &kIID_IUnknown) || guid_eq(iid, &kIID_IDataObject)) {
        InterlockedIncrement(&d->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdo_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockDataObj *)self)->refs); }
static ULONG WINAPI mdo_release(void *self) { return (ULONG)InterlockedDecrement(&((MockDataObj *)self)->refs); }
static HRESULT WINAPI mdo_getdata(void *s, FMTETC_t *f, STGMED_t *m) { (void)s;(void)f;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI mdo_getdatahere(void *s, FMTETC_t *f, STGMED_t *m)
{
    MockDataObj *d = (MockDataObj *)s;
    (void)f; (void)m;
    if (d->throw_get_data_here) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mdo_qgd(void *s, FMTETC_t *f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI mdo_canon(void *s, FMTETC_t *a, FMTETC_t *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI mdo_setdata(void *s, FMTETC_t *f, STGMED_t *m, BOOL r) { (void)s;(void)f;(void)m;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI mdo_enum(void *s, DWORD d, void **o) { (void)s;(void)d;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mdo_adv(void *s, FMTETC_t *f, DWORD a, void *sk, DWORD *c) { (void)s;(void)f;(void)a;(void)sk;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mdo_unadv(void *s, DWORD c) { (void)s;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mdo_enumadv(void *s, void **o) { (void)s;(void)o; return E_NOTIMPL; }
static const IDataObjVtbl_t g_mdo_vt = {
    mdo_qi, mdo_addref, mdo_release, mdo_getdata, mdo_getdatahere, mdo_qgd,
    mdo_canon, mdo_setdata, mdo_enum, mdo_adv, mdo_unadv, mdo_enumadv
};

struct sta_marshal_req {
    HANDLE ready_ev;
    HANDLE stop_ev;
    void *dispex_obj;
    void *data_obj;
    void *dispex_stm;
    void *data_stm;
};
static DWORD WINAPI sta_marshal_thread(void *arg)
{
    struct sta_marshal_req *r = (struct sta_marshal_req *)arg;
    pCoInitializeEx(NULL, 2 /* COINIT_APARTMENTTHREADED */);
    pCoMarshalInterThreadInterfaceInStream(&kIID_IDispatchEx, r->dispex_obj, &r->dispex_stm);
    pCoMarshalInterThreadInterfaceInStream(&kIID_IDataObject, r->data_obj, &r->data_stm);
    SetEvent(r->ready_ev);
    for (;;) {
        DWORD w = MsgWaitForMultipleObjects(1, &r->stop_ev, FALSE, INFINITE, QS_ALLINPUT);
        if (w == WAIT_OBJECT_0) break;
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    pCoUninitialize();
    return 0;
}

struct dispex_seh_ctx {
    void *proxy;
    DISPPARAMS *dp;
    VARIANT *res;
    EXCEPINFO *ei;
};
static void dispex_seh_call(void *p)
{
    struct dispex_seh_ctx *c = (struct dispex_seh_ctx *)p;
    typedef struct { const IDispExVtbl_t *vt; } DispExObj_t;
    ((DispExObj_t *)c->proxy)->vt->InvokeEx(c->proxy, 1, 0, DISPATCH_METHOD, c->dp, c->res, c->ei, NULL);
}

struct dataobj_seh_ctx {
    void *proxy;
    FMTETC_t *fe;
    STGMED_t *med;
};
static void dataobj_seh_call(void *p)
{
    struct dataobj_seh_ctx *c = (struct dataobj_seh_ctx *)p;
    typedef struct { const IDataObjVtbl_t *vt; } DataObj_t;
    ((DataObj_t *)c->proxy)->vt->GetDataHere(c->proxy, c->fe, c->med);
}

static void test_h13o3_marshal(void)
{
    /* 1a. Custom IMarshal SEH unwind tests */
    void *mem_st = NULL;
    HRESULT hr = pCreateStreamOnHGlobal(NULL, TRUE, &mem_st);
    CHECK(hr == S_OK && mem_st, "CreateStreamOnHGlobal hr=0x%08lx", (unsigned long)hr);

    ThrowMarshalObj tm = { &g_tm_vt, 1, 1 };
    struct seh_node sn = { 0, 0 };
    struct marshal_seh_ctx mc = { mem_st, &tm, 1 };
    int caught = seh_call(marshal_seh_call, &mc, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-3 CoMarshalInterface SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
    CHECK(tm.refs == 1, "H13O-3 CoMarshalInterface unwind leaked refs (refs=%ld, expected 1)", (long)tm.refs);

    tm.mode = 2; tm.refs = 1;
    sn.asked = 0; sn.code = 0;
    mc.which = 2;
    caught = seh_call(marshal_seh_call, &mc, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-3 CoGetMarshalSizeMax SEH caught=%d", caught);
    CHECK(tm.refs == 1, "H13O-3 CoGetMarshalSizeMax unwind leaked refs (refs=%ld, expected 1)", (long)tm.refs);

    tm.mode = 3; tm.refs = 1;
    sn.asked = 0; sn.code = 0;
    mc.which = 3;
    caught = seh_call(marshal_seh_call, &mc, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-3 CoDisconnectObject SEH caught=%d", caught);
    CHECK(tm.refs == 1, "H13O-3 CoDisconnectObject unwind leaked refs (refs=%ld, expected 1)", (long)tm.refs);

    tm.mode = 1; tm.refs = 1;
    sn.asked = 0; sn.code = 0;
    mc.which = 4;
    caught = seh_call(marshal_seh_call, &mc, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-3 CoMarshalInterThreadInterfaceInStream SEH caught=%d", caught);
    CHECK(tm.refs == 1, "H13O-3 CoMarshalInterThreadInterfaceInStream unwind leaked refs (refs=%ld, expected 1)", (long)tm.refs);

    ThrowStreamObj ts = { &g_ts_vt, 1 };
    sn.asked = 0; sn.code = 0;
    mc.st = &ts; mc.which = 5;
    caught = seh_call(marshal_seh_call, &mc, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-3 CoGetInterfaceAndReleaseStream SEH caught=%d", caught);
    CHECK(ts.refs == 0, "H13O-3 CoGetInterfaceAndReleaseStream unwind leaked stream (refs=%ld, expected 0)", (long)ts.refs);

    /* 1b. Sparse null-slot IMarshal rejection (must not crash, must release) */
    ThrowMarshalObj tm_null = { &g_tm_null_slots_vt, 1, 0 };
    ULONG sz = 0;
    hr = pCoGetMarshalSizeMax(&sz, &kIID_IUnknown, &tm_null, 3, NULL, 0);
    CHECK(hr == E_INVALIDARG && tm_null.refs == 1, "H13O-3 null-slot CoGetMarshalSizeMax hr=0x%08lx refs=%ld", (unsigned long)hr, (long)tm_null.refs);
    hr = pCoMarshalInterface(mem_st, &kIID_IUnknown, &tm_null, 3, NULL, 0);
    CHECK(hr == E_INVALIDARG && tm_null.refs == 1, "H13O-3 null-slot CoMarshalInterface hr=0x%08lx refs=%ld", (unsigned long)hr, (long)tm_null.refs);
    hr = pCoDisconnectObject(&tm_null, 0);
    CHECK(hr == E_INVALIDARG && tm_null.refs == 1, "H13O-3 null-slot CoDisconnectObject hr=0x%08lx refs=%ld", (unsigned long)hr, (long)tm_null.refs);

    /* 1c. Missing pointer probes on marshaling APIs */
    hr = pCoUnmarshalInterface(mem_st, &kIID_IUnknown, (void **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "H13O-3 CoUnmarshalInterface ro out hr=0x%08lx", (unsigned long)hr);
    hr = pCoReleaseMarshalData(g_noaccess);
    CHECK(hr == E_INVALIDARG, "H13O-3 CoReleaseMarshalData bad st hr=0x%08lx", (unsigned long)hr);
    hr = pCoCreateFreeThreadedMarshaler(NULL, (void **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "H13O-3 CoCreateFreeThreadedMarshaler ro out hr=0x%08lx", (unsigned long)hr);
    hr = pCoMarshalInterThreadInterfaceInStream(&kIID_IUnknown, &tm_null, (void **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "H13O-3 CoMarshalInterThreadInterfaceInStream ro out hr=0x%08lx", (unsigned long)hr);
    void *dummy_out = (void *)0x1234;
    hr = pCoGetInterfaceAndReleaseStream(NULL, &kIID_IUnknown, (void **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "H13O-3 CoGetInterfaceAndReleaseStream null st + ro out hr=0x%08lx", (unsigned long)hr);
    hr = pCoGetInterfaceAndReleaseStream(g_noaccess, &kIID_IUnknown, &dummy_out);
    CHECK(hr == E_INVALIDARG && dummy_out == NULL, "H13O-3 CoGetInterfaceAndReleaseStream bad st hr=0x%08lx out=%p", (unsigned long)hr, dummy_out);

    /* Ole32PSFactoryBuffer::QueryInterface unwritable out */
    IUnk_t *psf = NULL;
    hr = pCoGetClassObject(&kCLSID_PSFactoryBuffer, 1, NULL, &kIID_IUnknown, (void **)&psf);
    CHECK(hr == S_OK && psf, "CoGetClassObject PSFactoryBuffer hr=0x%08lx", (unsigned long)hr);
    if (psf) {
        hr = psf->vt->QueryInterface(psf, &kIID_IUnknown, (void **)g_ro_page);
        CHECK(hr == E_POINTER, "H13O-3 Ole32PSFactoryBuffer::QI ro out hr=0x%08lx", (unsigned long)hr);
        com_rel(psf);
    }

    /* 1d. DispatchExProxy::InvokeEx NX pfnDeferredFillIn + args_copy SEH unwind
     *     and DataObjectProxy::GetDataHere probes + local.u SEH unwind */
    static unsigned char non_exec_buf[16] = { 0xC3 };
    MockDispEx mde = { &g_mde_vt, 1, 1, non_exec_buf };
    MockDataObj mdo = { &g_mdo_vt, 1, 0 };

    /* Marshal from STA thread, unmarshal on current MTA thread -> gets DispatchExProxy & DataObjectProxy */
    struct sta_marshal_req req = { 0 };
    req.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    req.stop_ev  = CreateEventW(NULL, TRUE, FALSE, NULL);
    req.dispex_obj = &mde;
    req.data_obj   = &mdo;
    HANDLE th = CreateThread(NULL, 0, sta_marshal_thread, &req, 0, NULL);
    WaitForSingleObject(req.ready_ev, 5000);

    typedef struct { const IDispExVtbl_t *vt; } DispExObj_t;
    typedef struct { const IDataObjVtbl_t *vt; } DataObj_t;
    DispExObj_t *de_proxy = NULL;
    DataObj_t *do_proxy = NULL;
    hr = pCoGetInterfaceAndReleaseStream(req.dispex_stm, &kIID_IDispatchEx, (void **)&de_proxy);
    CHECK(hr == S_OK && de_proxy, "Unmarshal IDispatchEx proxy hr=0x%08lx", (unsigned long)hr);
    hr = pCoGetInterfaceAndReleaseStream(req.data_stm, &kIID_IDataObject, (void **)&do_proxy);
    CHECK(hr == S_OK && do_proxy, "Unmarshal IDataObject proxy hr=0x%08lx", (unsigned long)hr);

    if (de_proxy) {
        /* NX pfnDeferredFillIn must NOT be called (must not crash with NX SIGSEGV) */
        EXCEPINFO ei = { 0 };
        VARIANT res; VariantInit(&res);
        hr = de_proxy->vt->InvokeEx(de_proxy, 1, 0, DISPATCH_METHOD, NULL, &res, &ei, NULL);
        CHECK(hr == DISP_E_EXCEPTION, "H13O-3 DispatchExProxy NX pfnDeferredFillIn hr=0x%08lx", (unsigned long)hr);
        com_rel(de_proxy);
    }

    if (do_proxy) {
        FMTETC_t fe = { 1, NULL, 1, -1, 4 /* TYMED_ISTREAM */ };
        STGMED_t med = { 4, { .u = g_noaccess }, NULL };
        hr = do_proxy->vt->GetDataHere(do_proxy, (FMTETC_t *)g_noaccess, &med);
        CHECK(hr == E_INVALIDARG, "H13O-3 DataObjectProxy bad f hr=0x%08lx", (unsigned long)hr);
        hr = do_proxy->vt->GetDataHere(do_proxy, &fe, (STGMED_t *)g_noaccess);
        CHECK(hr == E_INVALIDARG, "H13O-3 DataObjectProxy bad m hr=0x%08lx", (unsigned long)hr);
        hr = do_proxy->vt->GetDataHere(do_proxy, &fe, &med);
        CHECK(hr == E_INVALIDARG, "H13O-3 DataObjectProxy bad local.u hr=0x%08lx", (unsigned long)hr);
        com_rel(do_proxy);
    }

    SetEvent(req.stop_ev);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(req.ready_ev);
    CloseHandle(req.stop_ev);

    com_rel(mem_st);
}

/* Helper thread for inline proxy SEH unwind (DispatchExProxy args_copy & DataObjectProxy local.u) */
struct inline_proxy_ctx {
    HANDLE marshaled_ev;
    HANDLE unmarshaled_ev;
    void *dispex_stm;
    void *data_stm;
    void *dispex_proxy;
    void *data_proxy;
    MockDispEx *mde;
    MockDataObj *mdo;
    int ok_dispex;
    int ok_dataobj;
};

static DWORD WINAPI sta_inline_proxy_thread(void *arg)
{
    struct inline_proxy_ctx *c = (struct inline_proxy_ctx *)arg;
    pCoInitializeEx(NULL, 2 /* COINIT_APARTMENTTHREADED */);
    pCoMarshalInterThreadInterfaceInStream(&kIID_IDispatchEx, c->mde, &c->dispex_stm);
    pCoMarshalInterThreadInterfaceInStream(&kIID_IDataObject, c->mdo, &c->data_stm);
    SetEvent(c->marshaled_ev);
    WaitForSingleObject(c->unmarshaled_ev, 5000);

    /* Now invoke the proxies ON their source STA thread so marshal_apt_invoke runs inline and SEH unwinds! */
    if (c->dispex_proxy) {
        SimpleUnk arg_unk = { &g_simple_vt, 1, 0 };
        VARIANT varg; VariantInit(&varg);
        varg.vt = VT_UNKNOWN;
        varg.punkVal = (IUnknown *)&arg_unk;
        DISPPARAMS dp = { &varg, NULL, 1, 0 };
        VARIANT res; VariantInit(&res);
        EXCEPINFO ei = { 0 };
        struct dispex_seh_ctx dc = { c->dispex_proxy, &dp, &res, &ei };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(dispex_seh_call, &dc, &sn);
        c->ok_dispex = (caught == 1 && sn.code == TEST_SEH_CODE && arg_unk.refs == 1);
        if (!c->ok_dispex)
            fprintf(stderr, "FAIL: H13O-3 DispatchExProxy args_copy unwind caught=%d code=0x%08lx refs=%ld\n",
                    caught, (unsigned long)sn.code, (long)arg_unk.refs);
    }
    if (c->data_proxy) {
        SimpleUnk st_unk = { &g_simple_vt, 1, 0 };
        FMTETC_t fe = { 1, NULL, 1, -1, 4 /* TYMED_ISTREAM */ };
        STGMED_t med = { 4, { .u = &st_unk }, NULL };
        struct dataobj_seh_ctx dc = { c->data_proxy, &fe, &med };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(dataobj_seh_call, &dc, &sn);
        c->ok_dataobj = (caught == 1 && sn.code == TEST_SEH_CODE && st_unk.refs == 1);
        if (!c->ok_dataobj)
            fprintf(stderr, "FAIL: H13O-3 DataObjectProxy local.u unwind caught=%d code=0x%08lx refs=%ld\n",
                    caught, (unsigned long)sn.code, (long)st_unk.refs);
    }

    pCoUninitialize();
    return 0;
}

static void test_h13o3_proxy_unwind(void)
{
    IGlobalOptions_t *gopt = NULL;
    HRESULT hr = pCoCreateInstance(&kCLSID_GlobalOptions, NULL, 1, &kIID_IGlobalOptions, (void **)&gopt);
    if (hr != S_OK || !gopt) { CHECK(0, "GlobalOptions unavailable"); return; }
    gopt->vt->Set(gopt, 1, 2 /* COMGLB_EXCEPTION_DONOT_HANDLE_ANY */);

    MockDispEx mde = { &g_mde_vt, 1, 2, NULL };
    MockDataObj mdo = { &g_mdo_vt, 1, 1 };
    struct inline_proxy_ctx c = { 0 };
    c.marshaled_ev   = CreateEventW(NULL, TRUE, FALSE, NULL);
    c.unmarshaled_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    c.mde = &mde;
    c.mdo = &mdo;

    HANDLE th = CreateThread(NULL, 0, sta_inline_proxy_thread, &c, 0, NULL);
    WaitForSingleObject(c.marshaled_ev, 5000);
    pCoGetInterfaceAndReleaseStream(c.dispex_stm, &kIID_IDispatchEx, &c.dispex_proxy);
    pCoGetInterfaceAndReleaseStream(c.data_stm, &kIID_IDataObject, &c.data_proxy);
    SetEvent(c.unmarshaled_ev);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    if (c.dispex_proxy) com_rel(c.dispex_proxy);
    if (c.data_proxy) com_rel(c.data_proxy);
    CloseHandle(c.marshaled_ev);
    CloseHandle(c.unmarshaled_ev);

    gopt->vt->Set(gopt, 1, 0);
    com_rel(gopt);

    CHECK(c.ok_dispex, "H13O-3 DispatchExProxy args_copy SEH unwind failed");
    CHECK(c.ok_dataobj, "H13O-3 DataObjectProxy local.u SEH unwind failed");
}

/* ==================================================================
 * 2. H13O-7 (src/com_runtime.cpp)
 * ================================================================== */

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateInstance)(void *, void *, const GUID *, void **);
    HRESULT (WINAPI *LockServer)(void *, BOOL);
} ICFVtbl_t;

typedef struct {
    const IUnkVtbl_t *vt;
    volatile LONG refs;
    int throw_second_qi;
    int qi_calls;
    int mutate_r0_mode; /* 1=zero r[0].itf after success, 2=forge r[0]={S_OK,self} after fail */
    MQI_t *mqi_ptr;
} MqiTestObj;

static HRESULT WINAPI mqi_obj_qi(void *self, const GUID *iid, void **out)
{
    MqiTestObj *o = (MqiTestObj *)self;
    o->qi_calls++;
    if (o->throw_second_qi && guid_eq(iid, &kIID_Dummy2))
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (o->mutate_r0_mode == 1 && guid_eq(iid, &kIID_Dummy2) && o->mqi_ptr) {
        /* Overwrite succeeded r[0].pItf = NULL during QI(1) to test guest-r[i] TOCTOU */
        o->mqi_ptr[0].pItf = NULL;
        *out = NULL;
        return E_NOINTERFACE;
    }
    if (o->mutate_r0_mode == 2 && guid_eq(iid, &kIID_Dummy1)) {
        *out = NULL;
        return E_NOINTERFACE;
    }
    if (o->mutate_r0_mode == 2 && guid_eq(iid, &kIID_Dummy2) && o->mqi_ptr) {
        /* Forge failed r[0] to {S_OK, self} during QI(1) to verify obj's own CallRefs entry is NOT stolen */
        o->mqi_ptr[0].hr = S_OK;
        o->mqi_ptr[0].pItf = self;
        *out = NULL;
        return E_NOINTERFACE;
    }
    if (guid_eq(iid, &kIID_IUnknown) || guid_eq(iid, &kIID_Dummy1) || guid_eq(iid, &kIID_Dummy2)) {
        InterlockedIncrement(&o->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mqi_obj_addref(void *self) { return (ULONG)InterlockedIncrement(&((MqiTestObj *)self)->refs); }
static ULONG WINAPI mqi_obj_release(void *self) { return (ULONG)InterlockedDecrement(&((MqiTestObj *)self)->refs); }
static const IUnkVtbl_t g_mqi_obj_vt = { mqi_obj_qi, mqi_obj_addref, mqi_obj_release };

typedef struct {
    const ICFVtbl_t *vt;
    volatile LONG refs;
    int mode; /* 1=throw QI(ICF), 2=throw CreateInstance, 3=return obj(throw 2nd QI), 4=clobber MQI->pIID */
    MqiTestObj *obj;
    MQI_t *clobber_mqi;
} TestCF;

static HRESULT WINAPI tcf_qi(void *self, const GUID *iid, void **out)
{
    TestCF *cf = (TestCF *)self;
    if (cf->mode == 1 && guid_eq(iid, &kIID_IClassFactory))
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (guid_eq(iid, &kIID_IUnknown) || guid_eq(iid, &kIID_IClassFactory)) {
        InterlockedIncrement(&cf->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tcf_addref(void *self) { return (ULONG)InterlockedIncrement(&((TestCF *)self)->refs); }
static ULONG WINAPI tcf_release(void *self) { return (ULONG)InterlockedDecrement(&((TestCF *)self)->refs); }
static HRESULT WINAPI tcf_create(void *self, void *outer, const GUID *iid, void **out)
{
    TestCF *cf = (TestCF *)self;
    (void)outer;
    if (cf->mode == 2) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (cf->mode == 4 && cf->clobber_mqi) {
        /* Mutate guest MULTI_QI pIID pointers to PAGE_NOACCESS during CreateInstance */
        cf->clobber_mqi[0].pIID = (const GUID *)g_noaccess;
        cf->clobber_mqi[1].pIID = (const GUID *)g_noaccess;
    }
    if (cf->obj && guid_eq(iid, &kIID_IUnknown)) {
        InterlockedIncrement(&cf->obj->refs);
        *out = cf->obj;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI tcf_lock(void *self, BOOL lock) { (void)self; (void)lock; return S_OK; }
static const ICFVtbl_t g_tcf_vt = { tcf_qi, tcf_addref, tcf_release, tcf_create, tcf_lock };

struct comrt_seh_ctx {
    int which;
    const GUID *clsid;
    MQI_t *mqi;
};
static void comrt_seh_call(void *p)
{
    struct comrt_seh_ctx *c = (struct comrt_seh_ctx *)p;
    void *out = NULL;
    if (c->which == 1)
        pCoGetClassObject(c->clsid, 1, NULL, &kIID_IClassFactory, &out);
    else if (c->which == 2)
        pCoCreateInstance(c->clsid, NULL, 1, &kIID_IUnknown, &out);
    else if (c->which == 3)
        pCoCreateInstanceEx(c->clsid, NULL, 1, NULL, 2, c->mqi);
}

static void test_h13o7_com_runtime(void)
{
    /* 2a. CoGetClassObject unprobed clsid/iid/out */
    void *out = NULL;
    HRESULT hr = pCoGetClassObject((const GUID *)g_noaccess, 1, NULL, &kIID_IClassFactory, &out);
    CHECK(hr == E_INVALIDARG, "H13O-7 CoGetClassObject bad clsid hr=0x%08lx", (unsigned long)hr);
    hr = pCoGetClassObject(&kCLSID_GlobalOptions, 1, NULL, (const GUID *)g_noaccess, &out);
    CHECK(hr == E_INVALIDARG, "H13O-7 CoGetClassObject bad iid hr=0x%08lx", (unsigned long)hr);
    hr = pCoGetClassObject(&kCLSID_GlobalOptions, 1, NULL, &kIID_IClassFactory, (void **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "H13O-7 CoGetClassObject ro out hr=0x%08lx", (unsigned long)hr);

    /* 2b. IGlobalOptions::Query unprobed out */
    IGlobalOptions_t *gopt = NULL;
    hr = pCoCreateInstance(&kCLSID_GlobalOptions, NULL, 1, &kIID_IGlobalOptions, (void **)&gopt);
    CHECK(hr == S_OK && gopt, "GlobalOptions create hr=0x%08lx", (unsigned long)hr);
    if (gopt) {
        hr = gopt->vt->Query(gopt, 1, (ULONG_PTR *)g_ro_page);
        CHECK(hr == E_INVALIDARG, "H13O-7 IGlobalOptions::Query ro out hr=0x%08lx", (unsigned long)hr);
        com_rel(gopt);
    }

    /* 2c. Registered class factory SEH unwind: reg->QI and cf->CreateInstance */
    TestCF cf = { &g_tcf_vt, 1, 1, NULL, NULL };
    DWORD cookie = 0;
    hr = pCoRegisterClassObject(&kCLSID_CustomTest2, &cf, 1 /* CLSCTX_INPROC_SERVER */, 1 /* REGCLS_MULTIPLEUSE */, &cookie);
    CHECK(hr == S_OK && cookie != 0, "CoRegisterClassObject hr=0x%08lx", (unsigned long)hr);
    LONG base_refs = cf.refs; /* registration ref + our local ref */

    struct seh_node sn = { 0, 0 };
    struct comrt_seh_ctx cc = { 1, &kCLSID_CustomTest2, NULL };
    int caught = seh_call(comrt_seh_call, &cc, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-7 CoGetClassObject reg->QI SEH caught=%d", caught);
    CHECK(cf.refs == base_refs, "H13O-7 tt_co_get_class_object leaked reg ref (refs=%ld, base=%ld)", (long)cf.refs, (long)base_refs);

    cf.mode = 2;
    sn.asked = 0; sn.code = 0;
    cc.which = 2;
    caught = seh_call(comrt_seh_call, &cc, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-7 CoCreateInstance cf->CreateInstance SEH caught=%d", caught);
    CHECK(cf.refs == base_refs, "H13O-7 create_instance leaked cf ref (refs=%ld, base=%ld)", (long)cf.refs, (long)base_refs);

    /* 2d. CoCreateInstanceEx MULTI_QI SEH unwind (must release obj AND r[0].itf!) */
    MqiTestObj obj = { &g_mqi_obj_vt, 0, 1, 0, 0, NULL };
    cf.mode = 3;
    cf.obj = &obj;
    MQI_t mqi[2] = {
        { &kIID_Dummy1, NULL, E_FAIL },
        { &kIID_Dummy2, NULL, E_FAIL },
    };
    sn.asked = 0; sn.code = 0;
    cc.which = 3; cc.mqi = mqi;
    caught = seh_call(comrt_seh_call, &cc, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-7 CoCreateInstanceEx MULTI_QI SEH caught=%d", caught);
    CHECK(obj.refs == 0, "H13O-7 CoCreateInstanceEx leaked obj/r[0].itf (refs=%ld, expected 0)", (long)obj.refs);

    /* 2e. CoCreateInstanceEx MULTI_QI pIID TOCTOU snapshot */
    obj.refs = 0; obj.throw_second_qi = 0; obj.qi_calls = 0;
    cf.mode = 4;
    cf.clobber_mqi = mqi;
    mqi[0].pIID = &kIID_Dummy1; mqi[0].pItf = NULL; mqi[0].hr = E_FAIL;
    mqi[1].pIID = &kIID_Dummy2; mqi[1].pItf = NULL; mqi[1].hr = E_FAIL;
    hr = pCoCreateInstanceEx(&kCLSID_CustomTest2, NULL, 1, NULL, 2, mqi);
    CHECK(hr == S_OK && mqi[0].hr == S_OK && mqi[1].hr == S_OK && mqi[0].pItf == &obj && mqi[1].pItf == &obj,
          "H13O-7 CoCreateInstanceEx MULTI_QI TOCTOU hr=0x%08lx r0=0x%08lx r1=0x%08lx",
          (unsigned long)hr, (unsigned long)mqi[0].hr, (unsigned long)mqi[1].hr);
    if (mqi[0].pItf) com_rel(mqi[0].pItf);
    if (mqi[1].pItf) com_rel(mqi[1].pItf);
    CHECK(obj.refs == 0, "H13O-7 CoCreateInstanceEx TOCTOU obj refs=%ld expected 0", (long)obj.refs);

    /* 2f. CoCreateInstanceEx guest r[0] mutation during QI(1): zeroing r[0].itf & forging r[0]={S_OK,obj} */
    cf.mode = 3;
    cf.clobber_mqi = NULL;
    obj.refs = 0; obj.throw_second_qi = 0; obj.mutate_r0_mode = 1; obj.mqi_ptr = mqi;
    mqi[0].pIID = &kIID_Dummy1; mqi[0].pItf = NULL; mqi[0].hr = E_FAIL;
    mqi[1].pIID = &kIID_Dummy2; mqi[1].pItf = NULL; mqi[1].hr = E_FAIL;
    hr = pCoCreateInstanceEx(&kCLSID_CustomTest2, NULL, 1, NULL, 2, mqi);
    CHECK(hr == (HRESULT)0x00080012 /* CO_S_NOTALLINTERFACES */ && obj.refs == 1,
          "H13O-7 CoCreateInstanceEx clobber r[0].itf=NULL hr=0x%08lx refs=%ld (expected 1)", (unsigned long)hr, (long)obj.refs);
    if (obj.refs > 0) com_rel(&obj);
    CHECK(obj.refs == 0, "H13O-7 clobber r[0].itf final refs=%ld", (long)obj.refs);

    obj.refs = 0; obj.mutate_r0_mode = 2; obj.mqi_ptr = mqi;
    mqi[0].pIID = &kIID_Dummy1; mqi[0].pItf = NULL; mqi[0].hr = E_FAIL;
    mqi[1].pIID = &kIID_Dummy2; mqi[1].pItf = NULL; mqi[1].hr = E_FAIL;
    hr = pCoCreateInstanceEx(&kCLSID_CustomTest2, NULL, 1, NULL, 2, mqi);
    CHECK(hr == E_NOINTERFACE && obj.refs == 0,
          "H13O-7 CoCreateInstanceEx forge r[0]={S_OK,obj} hr=0x%08lx refs=%ld (expected 0)", (unsigned long)hr, (long)obj.refs);
    obj.mutate_r0_mode = 0; obj.mqi_ptr = NULL;

    pCoRevokeClassObject(cookie);
    CHECK(cf.refs == 1, "H13O-7 revoked cf refs=%ld expected 1", (long)cf.refs);
}

/* ==================================================================
 * 3. H13O-11 (src/combase_internal_ext.cpp)
 * ================================================================== */

struct agg_seh_ctx { void *agg; void *handler; };
static void agg_set_handler_seh(void *p)
{
    struct agg_seh_ctx *c = (struct agg_seh_ctx *)p;
    pInternalCAggIdSetHandler(c->agg, c->handler);
}
static void stdid_get_pm_seh(void *p)
{
    void *pm = NULL;
    pInternalCStdIdentityGetIProxyManager(p, &pm);
}

struct agg_race_ctx {
    void *volatile agg;
    void *handler;
    volatile LONG ready;
    volatile LONG go;
};
static DWORD WINAPI agg_race_worker(void *arg)
{
    struct agg_race_ctx *r = (struct agg_race_ctx *)arg;
    InterlockedIncrement(&r->ready);
    while (!InterlockedCompareExchange(&r->go, 0, 0)) {}
    pInternalCAggIdRelease(r->agg);
    return 0;
}
static DWORD WINAPI agg_sethandler_worker(void *arg)
{
    struct agg_race_ctx *r = (struct agg_race_ctx *)arg;
    InterlockedIncrement(&r->ready);
    while (!InterlockedCompareExchange(&r->go, 0, 0)) {}
    pInternalCAggIdSetHandler(r->agg, r->handler);
    return 0;
}
static DWORD WINAPI agg_direct_release_worker(void *arg)
{
    struct agg_race_ctx *r = (struct agg_race_ctx *)arg;
    InterlockedIncrement(&r->ready);
    while (!InterlockedCompareExchange(&r->go, 0, 0)) {}
    ((IUnk_t *)r->agg)->vt->Release(r->agg);
    return 0;
}

static void test_h13o11_combase_internal(void)
{
    /* 3a. InternalCAggIdSetHandler SEH unwind leak (pin must drop so ~AggIdHandler runs and releases good_h) */
    void *agg = NULL;
    HRESULT hr = pInternalCreateCAggId(&kCLSID_CustomTest3, 0, NULL, &kIID_IUnknown, &agg);
    CHECK(hr == S_OK && agg, "InternalCreateCAggId hr=0x%08lx", (unsigned long)hr);
    if (agg) {
        SimpleUnk good_h = { &g_simple_vt, 1, 0 };
        hr = pInternalCAggIdSetHandler(agg, &good_h);
        CHECK(hr == S_OK && good_h.refs == 2, "InternalCAggIdSetHandler(good) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)good_h.refs);
        SimpleUnk bad_h = { &g_simple_vt, 1, 1 /* throw_on_addref */ };
        struct agg_seh_ctx ac = { agg, &bad_h };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(agg_set_handler_seh, &ac, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-11 InternalCAggIdSetHandler SEH caught=%d", caught);
        ULONG rem = pInternalCAggIdRelease(agg);
        CHECK(rem == 0, "H13O-11 InternalCAggIdSetHandler Release=%lu, expected 0", (unsigned long)rem);
        /* ~AggIdHandler() only runs if pin dropped to 0 on unwind; it releases good_h back to refs==1 */
        CHECK(good_h.refs == 1, "H13O-11 InternalCAggIdSetHandler leaked agg pin (good_h.refs=%ld, expected 1)", (long)good_h.refs);
    }

    /* 3b. InternalCStdIdentityGetIProxyManager SEH unwind leak (sibling) */
    SimpleUnk outer = { &g_simple_vt, 1, 0 };
    void *stdid = NULL;
    hr = pInternalCreateIdentityHandler(&outer, 0, NULL, 0, &kIID_IUnknown, &stdid);
    CHECK(hr == S_OK && stdid, "InternalCreateIdentityHandler hr=0x%08lx", (unsigned long)hr);
    if (stdid) {
        outer.throw_on_addref = 1;
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(stdid_get_pm_seh, stdid, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-11 InternalCStdIdentityGetIProxyManager SEH caught=%d", caught);
        outer.throw_on_addref = 0;
        ULONG rem = ((IUnk_t *)stdid)->vt->Release(stdid);
        CHECK(rem == 0, "H13O-11 InternalCStdIdentityGetIProxyManager leaked h pin (Release=%lu, expected 0)", (unsigned long)rem);
    }

    /* 3c. InternalCAggIdRelease 4-thread race stress (3x Release + 1x SetHandler on refcount-1 AggId, no UAF) */
    SimpleUnk race_h = { &g_simple_vt, 1, 0 };
    for (int iter = 0; iter < 64; iter++) {
        void *a = NULL;
        hr = pInternalCreateCAggId(&kCLSID_CustomTest3, 0, NULL, &kIID_IUnknown, &a);
        if (hr != S_OK || !a) { CHECK(0, "InternalCreateCAggId iter=%d", iter); break; }
        struct agg_race_ctx rc = { a, &race_h, 0, 0 };
        HANDLE ths[4];
        ths[0] = CreateThread(NULL, 0, agg_race_worker, &rc, 0, NULL);
        ths[1] = CreateThread(NULL, 0, agg_race_worker, &rc, 0, NULL);
        ths[2] = CreateThread(NULL, 0, agg_race_worker, &rc, 0, NULL);
        ths[3] = CreateThread(NULL, 0, agg_sethandler_worker, &rc, 0, NULL);
        while (InterlockedCompareExchange(&rc.ready, 0, 0) < 4) Sleep(0);
        InterlockedExchange(&rc.go, 1);
        WaitForMultipleObjects(4, ths, TRUE, 5000);
        for (int k = 0; k < 4; k++) CloseHandle(ths[k]);
    }
    CHECK(race_h.refs == 1, "H13O-11 4-thread race leaked handler ref (refs=%ld, expected 1)", (long)race_h.refs);

    /* 3d. Direct AggIdHandler::Release() racing 2x InternalCAggIdSetHandler (exercises Release <-> unpin_agg_id dead flag) */
    for (int iter = 0; iter < 64; iter++) {
        void *a = NULL;
        hr = pInternalCreateCAggId(&kCLSID_CustomTest3, 0, NULL, &kIID_IUnknown, &a);
        if (hr != S_OK || !a) { CHECK(0, "InternalCreateCAggId direct iter=%d", iter); break; }
        struct agg_race_ctx rc = { a, &race_h, 0, 0 };
        HANDLE ths[3];
        ths[0] = CreateThread(NULL, 0, agg_direct_release_worker, &rc, 0, NULL);
        ths[1] = CreateThread(NULL, 0, agg_sethandler_worker, &rc, 0, NULL);
        ths[2] = CreateThread(NULL, 0, agg_sethandler_worker, &rc, 0, NULL);
        while (InterlockedCompareExchange(&rc.ready, 0, 0) < 3) Sleep(0);
        InterlockedExchange(&rc.go, 1);
        WaitForMultipleObjects(3, ths, TRUE, 5000);
        for (int k = 0; k < 3; k++) CloseHandle(ths[k]);
    }
    CHECK(race_h.refs == 1, "H13O-11 direct Release <-> SetHandler race leaked handler ref (refs=%ld, expected 1)", (long)race_h.refs);
}

/* ==================================================================
 * 4. H13O-14 (src/combase_winrt_co_ext.cpp)
 * ================================================================== */

/* IMallocSpy to verify CoTaskMemFree(arr) on ReleaseFuncDescs SEH unwind */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    SIZE_T  (WINAPI *PreAlloc)(void *, SIZE_T);
    void *  (WINAPI *PostAlloc)(void *, void *);
    void *  (WINAPI *PreFree)(void *, void *, BOOL);
    void    (WINAPI *PostFree)(void *, BOOL);
    SIZE_T  (WINAPI *PreRealloc)(void *, void *, SIZE_T, void **, BOOL);
    void *  (WINAPI *PostRealloc)(void *, void *, BOOL);
    void *  (WINAPI *PreGetSize)(void *, void *, BOOL);
    SIZE_T  (WINAPI *PostGetSize)(void *, SIZE_T, BOOL);
    void *  (WINAPI *PreDidAlloc)(void *, void *, BOOL);
    int     (WINAPI *PostDidAlloc)(void *, void *, BOOL, int);
    void    (WINAPI *PreHeapMinimize)(void *);
    void    (WINAPI *PostHeapMinimize)(void *);
} IMallocSpyVtbl_t;

typedef struct {
    const IMallocSpyVtbl_t *vt;
    volatile LONG refs;
    void *watch_ptr;
    volatile LONG watch_freed;
} TestMallocSpy;

static HRESULT WINAPI spy_qi(void *self, const GUID *iid, void **out)
{
    TestMallocSpy *s = (TestMallocSpy *)self;
    if (guid_eq(iid, &kIID_IUnknown) || guid_eq(iid, &kIID_IMallocSpy)) {
        InterlockedIncrement(&s->refs); *out = self; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG  WINAPI spy_addref(void *s) { return (ULONG)InterlockedIncrement(&((TestMallocSpy *)s)->refs); }
static ULONG  WINAPI spy_release(void *s) { return (ULONG)InterlockedDecrement(&((TestMallocSpy *)s)->refs); }
static SIZE_T WINAPI spy_pre_alloc(void *s, SIZE_T cb) { (void)s; return cb; }
static void * WINAPI spy_post_alloc(void *s, void *p) { (void)s; return p; }
static void * WINAPI spy_pre_free(void *s, void *p, BOOL spyed)
{
    TestMallocSpy *sp = (TestMallocSpy *)s;
    (void)spyed;
    if (sp->watch_ptr && p == sp->watch_ptr) InterlockedIncrement(&sp->watch_freed);
    return p;
}
static void   WINAPI spy_post_free(void *s, BOOL f) { (void)s;(void)f; }
static SIZE_T WINAPI spy_pre_realloc(void *s, void *p, SIZE_T cb, void **np, BOOL f) { (void)s;(void)f; *np = p; return cb; }
static void * WINAPI spy_post_realloc(void *s, void *p, BOOL f) { (void)s;(void)f; return p; }
static void * WINAPI spy_pre_gs(void *s, void *p, BOOL f) { (void)s;(void)f; return p; }
static SIZE_T WINAPI spy_post_gs(void *s, SIZE_T cb, BOOL f) { (void)s;(void)f; return cb; }
static void * WINAPI spy_pre_da(void *s, void *p, BOOL f) { (void)s;(void)f; return p; }
static int    WINAPI spy_post_da(void *s, void *p, BOOL f, int r) { (void)s;(void)p;(void)f; return r; }
static void   WINAPI spy_pre_hm(void *s) { (void)s; }
static void   WINAPI spy_post_hm(void *s) { (void)s; }
static const IMallocSpyVtbl_t g_spy_vt = {
    spy_qi, spy_addref, spy_release,
    spy_pre_alloc, spy_post_alloc, spy_pre_free, spy_post_free,
    spy_pre_realloc, spy_post_realloc, spy_pre_gs, spy_post_gs,
    spy_pre_da, spy_post_da, spy_pre_hm, spy_post_hm
};

/* Custom guest ITypeInfo (22 slots) */
typedef struct {
    void *slots[22];
} ITypeInfoRawVtbl_t;

typedef struct {
    const ITypeInfoRawVtbl_t *vt;
    volatile LONG refs;
    int throw_get_idx;
    int throw_rel_idx;
    volatile LONG live_fds;
    volatile LONG rel_calls;
    TYPEATTR ta;
    FUNCDESC fds[4];
} MockTypeInfo;

static HRESULT WINAPI mti_qi(void *self, const GUID *iid, void **out)
{
    MockTypeInfo *t = (MockTypeInfo *)self;
    if (guid_eq(iid, &kIID_IUnknown)) { InterlockedIncrement(&t->refs); *out = self; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mti_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockTypeInfo *)s)->refs); }
static ULONG WINAPI mti_release(void *s) { return (ULONG)InterlockedDecrement(&((MockTypeInfo *)s)->refs); }
static HRESULT WINAPI mti_get_ta(void *s, TYPEATTR **pp) { MockTypeInfo *t = (MockTypeInfo *)s; *pp = &t->ta; return S_OK; }
static HRESULT WINAPI mti_get_fd(void *s, UINT i, FUNCDESC **pp)
{
    MockTypeInfo *t = (MockTypeInfo *)s;
    if ((int)i == t->throw_get_idx) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    InterlockedIncrement(&t->live_fds);
    *pp = &t->fds[i & 3u];
    return S_OK;
}
static void WINAPI mti_rel_ta(void *s, TYPEATTR *p) { (void)s; (void)p; }
static void WINAPI mti_rel_fd(void *s, FUNCDESC *p)
{
    MockTypeInfo *t = (MockTypeInfo *)s;
    (void)p;
    LONG n = InterlockedIncrement(&t->rel_calls);
    InterlockedDecrement(&t->live_fds);
    if (t->throw_rel_idx >= 0 && (n - 1) == t->throw_rel_idx)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
}
static HRESULT WINAPI mti_dummy(void *s) { (void)s; return E_NOTIMPL; }

static const ITypeInfoRawVtbl_t g_mti_vt = {{
    (void *)mti_qi, (void *)mti_addref, (void *)mti_release,
    (void *)mti_get_ta, (void *)mti_dummy, (void *)mti_get_fd,
    (void *)mti_dummy, (void *)mti_dummy, (void *)mti_dummy, (void *)mti_dummy,
    (void *)mti_dummy, (void *)mti_dummy, (void *)mti_dummy, (void *)mti_dummy,
    (void *)mti_dummy, (void *)mti_dummy, (void *)mti_dummy, (void *)mti_dummy,
    (void *)mti_dummy, (void *)mti_rel_ta, (void *)mti_rel_fd, (void *)mti_dummy
}};

/* Custom guest IRestrictedErrorInfo (5 slots) */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetErrorDetails)(void *, BSTR *, HRESULT *, BSTR *, BSTR *);
    HRESULT (WINAPI *GetReference)(void *, BSTR *);
} IReiVtbl_t;

typedef struct {
    const IReiVtbl_t *vt;
    volatile LONG refs;
} ThrowRei;

static HRESULT WINAPI trei_qi(void *self, const GUID *iid, void **out)
{
    ThrowRei *r = (ThrowRei *)self;
    if (guid_eq(iid, &kIID_IUnknown) || guid_eq(iid, &kIID_IRestrictedErr)) {
        InterlockedIncrement(&r->refs); *out = self; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI trei_addref(void *s) { return (ULONG)InterlockedIncrement(&((ThrowRei *)s)->refs); }
static ULONG WINAPI trei_release(void *s) { return (ULONG)InterlockedDecrement(&((ThrowRei *)s)->refs); }
static HRESULT WINAPI trei_details(void *s, BSTR *d, HRESULT *hr, BSTR *r, BSTR *sid)
{
    (void)s; (void)d; (void)hr; (void)r; (void)sid;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI trei_ref(void *s, BSTR *r) { (void)s; *r = NULL; return S_OK; }
static const IReiVtbl_t g_trei_vt = { trei_qi, trei_addref, trei_release, trei_details, trei_ref };

static HRESULT WINAPI throwing_read_mem_cb(void *ctx, UINT_PTR addr, UINT32 len, BYTE *buf)
{
    (void)ctx; (void)addr; (void)len; (void)buf;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}

struct cb_seh_ctx {
    int which;
    void *ti;
    FUNCDESC **fds;
};
static void cb_seh_call(void *p)
{
    struct cb_seh_ctx *c = (struct cb_seh_ctx *)p;
    if (c->which == 1) {
        FUNCDESC **out = NULL;
        pGetFuncDescs(c->ti, &out);
    } else if (c->which == 2) {
        pReleaseFuncDescs(c->ti, c->fds);
    } else if (c->which == 3) {
        void *out = NULL;
        pRoGetMatchingRestrictedErrorInfo(E_FAIL, &out);
    } else if (c->which == 4) {
        UINT32 fc = 0; UINT_PTR bt = 0;
        pRoInspectCapturedStackBackTrace((UINT_PTR)0x10000,
#ifdef __x86_64__
            0x8664 /* IMAGE_FILE_MACHINE_AMD64 */,
#else
            0x014C /* IMAGE_FILE_MACHINE_I386 */,
#endif
            (void *)throwing_read_mem_cb, NULL, &fc, &bt);
    } else if (c->which == 5) {
        UINT_PTR err_addr = 0;
        pRoInspectThreadErrorInfo((UINT_PTR)0x10000,
#ifdef __x86_64__
            0x8664,
#else
            0x014C,
#endif
            (void *)throwing_read_mem_cb, NULL, &err_addr);
    }
}

static void test_h13o14_combase_winrt(void)
{
    /* 4a. GetFuncDescs SEH unwind: must release fd[0] and CoTaskMemFree(arr) */
    MockTypeInfo ti = { 0 };
    ti.vt = &g_mti_vt;
    ti.refs = 1;
    ti.ta.cFuncs = 3;
    ti.throw_get_idx = 1;
    ti.throw_rel_idx = -1;

    struct seh_node sn = { 0, 0 };
    struct cb_seh_ctx cc = { 1, &ti, NULL };
    int caught = seh_call(cb_seh_call, &cc, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-14 GetFuncDescs SEH caught=%d", caught);
    CHECK(ti.live_fds == 0, "H13O-14 GetFuncDescs leaked FUNCDESC on SEH unwind (live=%ld, expected 0)", (long)ti.live_fds);

    /* 4b. ReleaseFuncDescs SEH unwind: must CoTaskMemFree(ppFuncDescs) even when ReleaseFuncDesc throws */
    TestMallocSpy spy = { &g_spy_vt, 1, NULL, 0 };
    HRESULT hr = pCoRegisterMallocSpy(&spy);
    CHECK(hr == S_OK, "CoRegisterMallocSpy hr=0x%08lx", (unsigned long)hr);

    ti.throw_get_idx = -1;
    ti.throw_rel_idx = 0;
    ti.live_fds = 0;
    ti.rel_calls = 0;
    FUNCDESC **fds = NULL;
    hr = pGetFuncDescs(&ti, &fds);
    CHECK(hr == S_OK && fds != NULL, "GetFuncDescs normal hr=0x%08lx fds=%p", (unsigned long)hr, (void *)fds);
    if (fds) {
        spy.watch_ptr = fds;
        spy.watch_freed = 0;
        sn.asked = 0; sn.code = 0;
        cc.which = 2; cc.fds = fds;
        caught = seh_call(cb_seh_call, &cc, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-14 ReleaseFuncDescs SEH caught=%d", caught);
        CHECK(spy.watch_freed == 1, "H13O-14 ReleaseFuncDescs leaked ppFuncDescs on SEH unwind (freed=%ld, expected 1)", (long)spy.watch_freed);
        spy.watch_ptr = NULL;
    }
    pCoRevokeMallocSpy();

    /* 4c. RoGetMatchingRestrictedErrorInfo SEH unwind: must release cur */
    ThrowRei rei = { &g_trei_vt, 1 };
    hr = pSetRestrictedErrorInfo(&rei);
    CHECK(hr == S_OK && rei.refs == 2, "SetRestrictedErrorInfo hr=0x%08lx refs=%ld", (unsigned long)hr, (long)rei.refs);
    sn.asked = 0; sn.code = 0;
    cc.which = 3;
    caught = seh_call(cb_seh_call, &cc, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-14 RoGetMatchingRestrictedErrorInfo SEH caught=%d", caught);
    CHECK(rei.refs == 1, "H13O-14 RoGetMatchingRestrictedErrorInfo leaked cur (refs=%ld, expected 1)", (long)rei.refs);

    /* 4d. RoInspectCapturedStackBackTrace & RoInspectThreadErrorInfo SEH unwind */
    sn.asked = 0; sn.code = 0;
    cc.which = 4;
    caught = seh_call(cb_seh_call, &cc, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-14 RoInspectCapturedStackBackTrace SEH caught=%d", caught);

    sn.asked = 0; sn.code = 0;
    cc.which = 5;
    caught = seh_call(cb_seh_call, &cc, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13O-14 RoInspectThreadErrorInfo SEH caught=%d", caught);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (!g_noaccess || !g_ro_page) { fprintf(stderr, "VirtualAlloc failed\n"); return 1; }

    HMODULE ole32 = LoadLibraryA("ole32.dll");
    HMODULE combase = LoadLibraryA("combase.dll");
    if (!ole32 || !combase) { fprintf(stderr, "LoadLibrary ole32/combase failed\n"); return 1; }

#define LOAD(mod, fn) p##fn = (void *)GetProcAddress(mod, #fn); CHECK(p##fn != NULL, "GetProcAddress " #fn)
    LOAD(ole32, CoInitializeEx);
    LOAD(ole32, CoUninitialize);
    LOAD(ole32, CoGetClassObject);
    LOAD(ole32, CoCreateInstance);
    LOAD(ole32, CoCreateInstanceEx);
    LOAD(ole32, CoRegisterClassObject);
    LOAD(ole32, CoRevokeClassObject);
    LOAD(ole32, CoGetMarshalSizeMax);
    LOAD(ole32, CoMarshalInterface);
    LOAD(ole32, CoUnmarshalInterface);
    LOAD(ole32, CoReleaseMarshalData);
    LOAD(ole32, CoCreateFreeThreadedMarshaler);
    LOAD(ole32, CoDisconnectObject);
    LOAD(ole32, CoMarshalInterThreadInterfaceInStream);
    LOAD(ole32, CoGetInterfaceAndReleaseStream);
    LOAD(ole32, CreateStreamOnHGlobal);
    LOAD(ole32, CoRegisterMallocSpy);
    LOAD(ole32, CoRevokeMallocSpy);

    LOAD(combase, InternalCreateCAggId);
    LOAD(combase, InternalCAggIdRelease);
    LOAD(combase, InternalCAggIdSetHandler);
    LOAD(combase, InternalCreateIdentityHandler);
    LOAD(combase, InternalCStdIdentityGetIProxyManager);
    LOAD(combase, SetRestrictedErrorInfo);
    LOAD(combase, RoGetMatchingRestrictedErrorInfo);
    LOAD(combase, RoInspectCapturedStackBackTrace);
    LOAD(combase, RoInspectThreadErrorInfo);
    LOAD(combase, GetFuncDescs);
    LOAD(combase, ReleaseFuncDescs);
#undef LOAD

    if (g_fails) return 1;

    HRESULT hr = pCoInitializeEx(NULL, 0 /* COINIT_MULTITHREADED */);
    CHECK(hr == S_OK, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_h13o3_marshal();
    test_h13o3_proxy_unwind();
    test_h13o7_com_runtime();
    test_h13o11_combase_internal();
    test_h13o14_combase_winrt();

    pCoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H13_W8A_COM_MAR_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H13_W8A_COM_MAR_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
