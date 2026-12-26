/*
 * Hunt-15 P5 Sibling Fix Worker A regression test (sib-scan-h15-p5.md):
 *   1. src/upnp.cpp                  (SIB-H15P5-6):  CreateAsyncFind SelfPin + post-AppCall out-ptr poke
 *   2. src/wgi_ff.cpp                (SIB-H15P5-6):  AsyncOp::put_Completed SelfPin before AddRef + get_Completed poke
 *   3. src/activeds.cpp              (SIB-H15P5-11): Post-AppCall out-ptr poke (get_DiscretionaryAcl, get_SystemAcl,
 *                                                    ConvertSecurityDescriptorToSecDes, ADsBuildEnumerator)
 *   4. src/ole32_propset.cpp         (SIB-H15P5-14): PropStg ctor guest AddRef SEH unwind (no stm/this leak)
 *   5. src/oleaut32_record.cpp       (SIB-H15P5-8):  RecordInfo::PutField/PutFieldNoCopy unprobed VT_BYREF
 *   6. src/combase_winrt_co_ext.cpp  (SIB-H15P5-14): DeactivationCookieImpl ctor guest AddRef SEH unwind + out poke
 *   7. src/mfbuffer.cpp              (SIB-H15P5-4, SIB-H15P5-11): SetDirectXManager/SetCallback/init SelfPin,
 *                                                    post-AppCall out-ptr poke (Lock2D/Lock/ContiguousCopyTo/
 *                                                    MFCreateDXSurfaceBuffer/MFCreateMediaBufferFromMediaType),
 *                                                    preserving Win11 AV parity in D3D9SurfaceBuffer::Lock
 *   8. src/d2d1_clip.cpp & d2d1_mesh.cpp (SIB-H15P5-13): NaN/Inf/extreme-float-to-int safety
 *   9. src/d2d1_ink.cpp              (SIB-H15P5-15): ImageSource ctor guest AddRef SEH unwind (no dev/this leak) + poke
 */
#define _WIN32_WINNT 0x0A00
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define WIDL_using_Windows_Foundation
#define WIDL_using_Windows_Foundation_Collections
#define WIDL_using_Windows_Gaming_Input
#define WIDL_using_Windows_Gaming_Input_ForceFeedback
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <oaidl.h>
#include <propidl.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.gaming.input.h>
#include <windows.gaming.input.forcefeedback.h>
#undef Size
#include <d3d11.h>
#include <dxgi.h>
#include <wincodec.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <float.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define SLOT(o, i) ((*(void ***)(o))[i])
#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)
#define TEST_SEH_CODE 0xE015440Au

static ULONG get_refcount(void *unk)
{
    IUnknown_AddRef((IUnknown *)unk);
    return IUnknown_Release((IUnknown *)unk);
}

/* ---- Dual-arch true SEH helper (Phase-2 RtlUnwindEx / RtlUnwind) ---- */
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

static void *alloc_rw_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}
static void protect_noaccess(void *page)
{
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_NOACCESS, &old);
}
static void protect_rw(void *page)
{
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
}

/* =========================================================================
 * 1. src/upnp.cpp (SIB-H15P5-6): CreateAsyncFind SelfPin + post-AppCall poke
 * ========================================================================= */
static const GUID kCLSID_UPnPDeviceFinder =
    { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8, 0xe7, 0xe6, 0x59, 0xbd, 0xea, 0xaa, 0x02 } };
static const GUID kIID_IUPnPDeviceFinder =
    { 0xadda3d55, 0x6f72, 0x4319, { 0xbf, 0xf9, 0x18, 0x60, 0x0a, 0x53, 0x9b, 0x10 } };
static const GUID kIID_IUPnPDeviceFinderCallback =
    { 0x415a984a, 0x88b3, 0x49f3, { 0x92, 0xaf, 0x05, 0x08, 0xbe, 0xdf, 0x0d, 0x6c } };

typedef struct UpnpCbMock {
    void **vtbl;
    LONG refs;
    IUnknown *drop_finder;
    void *protect_page;
} UpnpCbMock;

static HRESULT WINAPI upnp_cb_qi(UpnpCbMock *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (self->drop_finder) {
        IUnknown *f = self->drop_finder;
        self->drop_finder = NULL;
        IUnknown_Release(f);
    }
    if (self->protect_page) {
        void *p = self->protect_page;
        self->protect_page = NULL;
        protect_noaccess(p);
    }
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IUPnPDeviceFinderCallback)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI upnp_cb_addref(UpnpCbMock *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI upnp_cb_release(UpnpCbMock *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI upnp_cb_added(UpnpCbMock *self, LONG id, void *dev) { (void)self; (void)id; (void)dev; return S_OK; }
static HRESULT WINAPI upnp_cb_removed(UpnpCbMock *self, LONG id, BSTR udn) { (void)self; (void)id; (void)udn; return S_OK; }
static HRESULT WINAPI upnp_cb_complete(UpnpCbMock *self, LONG id) { (void)self; (void)id; return S_OK; }
static void *g_upnp_cb_vtbl[6] = {
    (void *)upnp_cb_qi, (void *)upnp_cb_addref, (void *)upnp_cb_release,
    (void *)upnp_cb_added, (void *)upnp_cb_removed, (void *)upnp_cb_complete
};

typedef HRESULT (WINAPI *upnp_create_async_t)(void *, BSTR, DWORD, IUnknown *, LONG *);

typedef struct {
    void *finder;
    BSTR uri;
    IUnknown *cb;
    LONG *out_id;
    HRESULT hr;
} UpnpCallArg;
static void call_upnp_create(void *p)
{
    UpnpCallArg *a = (UpnpCallArg *)p;
    a->hr = ((upnp_create_async_t)SLOT(a->finder, 8))(a->finder, a->uri, 0, a->cb, a->out_id);
}

static void test_upnp(void)
{
    BSTR uri = SysAllocString(L"upnp:rootdevice");
    void *finder = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_UPnPDeviceFinder, NULL, CLSCTX_INPROC_SERVER, &kIID_IUPnPDeviceFinder, &finder);
    CHECK(hr == S_OK && finder != NULL, "upnp CoCreateInstance hr=%#lx", (unsigned long)hr);
    if (finder) {
        /* 1a: Drop caller's last ref on finder inside punkCb->QueryInterface -> SelfPin keeps finder alive,
         * then ~UPnPDeviceFinderImpl runs on return and releases cb (cb.refs drops to 0). */
        UpnpCbMock cb = { g_upnp_cb_vtbl, 0, (IUnknown *)finder, NULL };
        LONG find_id = -1;
        UpnpCallArg arg = { finder, uri, (IUnknown *)&cb, &find_id, E_FAIL };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_upnp_create, &arg, &sn);
        CHECK(!caught && arg.hr == S_OK && find_id > 0,
              "upnp CreateAsyncFind self-pin: caught=%d code=%#lx hr=%#lx id=%ld",
              caught, (unsigned long)sn.code, (unsigned long)arg.hr, (long)find_id);
        CHECK(cb.refs == 0, "upnp CreateAsyncFind self-pin: cb.refs=%ld (want 0, no UAF leak)", (long)cb.refs);
    }

    /* 1b: Post-AppCall unmap of plFindData -> returns E_POINTER cleanly and releases cb */
    finder = NULL;
    hr = CoCreateInstance(&kCLSID_UPnPDeviceFinder, NULL, CLSCTX_INPROC_SERVER, &kIID_IUPnPDeviceFinder, &finder);
    if (finder) {
        LONG *out_page = (LONG *)alloc_rw_page();
        UpnpCbMock cb = { g_upnp_cb_vtbl, 0, NULL, out_page };
        UpnpCallArg arg = { finder, uri, (IUnknown *)&cb, out_page, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_upnp_create, &arg, &sn);
        CHECK(!caught && arg.hr == E_POINTER && cb.refs == 0,
              "upnp CreateAsyncFind post-AppCall poke: caught=%d code=%#lx hr=%#lx cb.refs=%ld",
              caught, (unsigned long)sn.code, (unsigned long)arg.hr, (long)cb.refs);
        REL(finder);
        VirtualFree(out_page, 0, MEM_RELEASE);
    }
    SysFreeString(uri);
}

/* =========================================================================
 * 2. src/wgi_ff.cpp (SIB-H15P5-6): AsyncOp::put_Completed SelfPin & get_Completed poke
 * ========================================================================= */
typedef struct WgiHandlerMock {
    void **vtbl;
    LONG refs;
    int invoked;
    int addref_calls;
    IUnknown *drop_op_on_addref;
    void *protect_page_on_addref_n;
    int protect_trigger_n;
} WgiHandlerMock;

static HRESULT WINAPI wgi_h_qi(WgiHandlerMock *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    (void)riid;
    InterlockedIncrement(&s->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI wgi_h_addref(WgiHandlerMock *s)
{
    int n = ++s->addref_calls;
    if (s->drop_op_on_addref) {
        IUnknown *op = s->drop_op_on_addref;
        s->drop_op_on_addref = NULL;
        IUnknown_Release(op);
    }
    if (s->protect_page_on_addref_n && n == s->protect_trigger_n) {
        void *p = s->protect_page_on_addref_n;
        s->protect_page_on_addref_n = NULL;
        protect_noaccess(p);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI wgi_h_release(WgiHandlerMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI wgi_h_invoke(WgiHandlerMock *s, IAsyncOperation_boolean *op, AsyncStatus st)
{
    (void)op; (void)st;
    s->invoked++;
    return S_OK;
}
static void *g_wgi_h_vtbl[4] = {
    (void *)wgi_h_qi, (void *)wgi_h_addref, (void *)wgi_h_release, (void *)wgi_h_invoke
};

typedef struct {
    IAsyncOperation_boolean *op;
    IAsyncOperationCompletedHandler_boolean *h;
    IAsyncOperationCompletedHandler_boolean **out_h;
    HRESULT hr;
} WgiOpCallArg;
static void call_wgi_put(void *p)
{
    WgiOpCallArg *a = (WgiOpCallArg *)p;
    a->hr = IAsyncOperation_boolean_put_Completed(a->op, a->h);
}
static void call_wgi_get(void *p)
{
    WgiOpCallArg *a = (WgiOpCallArg *)p;
    a->hr = IAsyncOperation_boolean_get_Completed(a->op, a->out_h);
}

static void test_wgi_ff(void)
{
    HSTRING cls = NULL;
    const WCHAR *name = L"Windows.Gaming.Input.RawGameController";
    HRESULT hr = WindowsCreateString(name, (UINT32)wcslen(name), &cls);
    IRawGameControllerStatics *raw_stat = NULL;
    if (SUCCEEDED(hr)) {
        hr = RoGetActivationFactory(cls, &IID_IRawGameControllerStatics, (void **)&raw_stat);
        WindowsDeleteString(cls);
    }
    CHECK(SUCCEEDED(hr) && raw_stat != NULL, "wgi RawGameController factory hr=%#lx", (unsigned long)hr);
    if (!raw_stat) return;

    IVectorView_RawGameController *rv = NULL;
    UINT32 rcount = 0;
    for (int t = 0; t < 100; t++) {
        if (rv) { IVectorView_RawGameController_Release(rv); rv = NULL; }
        if (SUCCEEDED(IRawGameControllerStatics_get_RawGameControllers(raw_stat, &rv)) && rv) {
            IVectorView_RawGameController_get_Size(rv, &rcount);
            if (rcount >= 1) break;
        }
        Sleep(10);
    }
    CHECK(rcount >= 1, "wgi saw synthetic FF stick (rcount=%u)", (unsigned)rcount);
    IForceFeedbackMotor *motor = NULL;
    if (rv && rcount >= 1) {
        IRawGameController *rc = NULL;
        if (SUCCEEDED(IVectorView_RawGameController_GetAt(rv, 0, &rc)) && rc) {
            IVectorView_ForceFeedbackMotor *mv = NULL;
            if (SUCCEEDED(IRawGameController_get_ForceFeedbackMotors(rc, &mv)) && mv) {
                UINT32 mc = 0;
                IVectorView_ForceFeedbackMotor_get_Size(mv, &mc);
                if (mc >= 1) IVectorView_ForceFeedbackMotor_GetAt(mv, 0, &motor);
                IVectorView_ForceFeedbackMotor_Release(mv);
            }
            IRawGameController_Release(rc);
        }
    }
    CHECK(motor != NULL, "wgi got ForceFeedbackMotor");
    if (motor) {
        /* 2a: Drop caller's last ref on AsyncOp inside h->AddRef() BEFORE lock_ */
        IAsyncOperation_boolean *op1 = NULL;
        hr = IForceFeedbackMotor_TryEnableAsync(motor, &op1);
        CHECK(SUCCEEDED(hr) && op1 != NULL, "wgi TryEnableAsync #1 hr=%#lx", (unsigned long)hr);
        if (op1) {
            WgiHandlerMock h = { g_wgi_h_vtbl, 0, 0, 0, (IUnknown *)op1, NULL, 0 };
            WgiOpCallArg arg = { op1, (IAsyncOperationCompletedHandler_boolean *)&h, NULL, E_FAIL };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(call_wgi_put, &arg, &sn);
            CHECK(!caught && arg.hr == S_OK && h.invoked == 1 && h.refs == 0,
                  "wgi put_Completed SelfPin before AddRef: caught=%d code=%#lx hr=%#lx inv=%d refs=%ld",
                  caught, (unsigned long)sn.code, (unsigned long)arg.hr, h.invoked, (long)h.refs);
        }

        /* 2b: get_Completed post-AppCall out-ptr poke */
        IAsyncOperation_boolean *op2 = NULL;
        hr = IForceFeedbackMotor_TryEnableAsync(motor, &op2);
        CHECK(SUCCEEDED(hr) && op2 != NULL, "wgi TryEnableAsync #2 hr=%#lx", (unsigned long)hr);
        if (op2) {
            void **out_page = (void **)alloc_rw_page();
            /* put_Completed calls AddRef twice (store + call); 3rd AddRef is inside get_Completed */
            WgiHandlerMock h = { g_wgi_h_vtbl, 0, 0, 0, NULL, out_page, 3 };
            hr = IAsyncOperation_boolean_put_Completed(op2, (IAsyncOperationCompletedHandler_boolean *)&h);
            CHECK(hr == S_OK && h.refs == 1, "wgi put_Completed #2 hr=%#lx refs=%ld", (unsigned long)hr, (long)h.refs);
            WgiOpCallArg arg = { op2, NULL, (IAsyncOperationCompletedHandler_boolean **)out_page, S_OK };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(call_wgi_get, &arg, &sn);
            CHECK(!caught && arg.hr == E_POINTER && h.refs == 1,
                  "wgi get_Completed post-AppCall poke: caught=%d code=%#lx hr=%#lx refs=%ld",
                  caught, (unsigned long)sn.code, (unsigned long)arg.hr, (long)h.refs);
            IAsyncOperation_boolean_Release(op2);
            CHECK(h.refs == 0, "wgi op2 release dropped handler refs=%ld", (long)h.refs);
            VirtualFree(out_page, 0, MEM_RELEASE);
        }
        IForceFeedbackMotor_Release(motor);
    }
    if (rv) IVectorView_RawGameController_Release(rv);
    IRawGameControllerStatics_Release(raw_stat);
}

/* =========================================================================
 * 3. src/activeds.cpp (SIB-H15P5-11): Post-AppCall raw *out writes
 * ========================================================================= */
static const GUID kIID_IADsSecurityDescriptor =
    { 0xb8c787ca, 0x9bdd, 0x11d0, { 0x85, 0x2c, 0x00, 0xc0, 0x4f, 0xd8, 0xd5, 0x03 } };

typedef struct AdsAclMock {
    void **vtbl;
    LONG refs;
    void *protect_page;
    int addref_count;
    int trigger_on;
} AdsAclMock;

static HRESULT WINAPI ads_acl_qi(AdsAclMock *s, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&s->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI ads_acl_addref(AdsAclMock *s)
{
    int n = ++s->addref_count;
    if (s->protect_page && n == s->trigger_on) {
        void *p = s->protect_page;
        s->protect_page = NULL;
        protect_noaccess(p);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI ads_acl_release(AdsAclMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ads_acl_gtic(AdsAclMock *s, UINT *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI ads_acl_gti(AdsAclMock *s, UINT i, LCID l, void **p) { (void)s; (void)i; (void)l; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ads_acl_gids(AdsAclMock *s, REFIID r, WCHAR **n, UINT c, LCID l, DISPID *d)
{ (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI ads_acl_inv(AdsAclMock *s, DISPID d, REFIID r, LCID l, WORD w, void *dp, void *vr, void *ei, UINT *ae)
{ (void)s; (void)d; (void)r; (void)l; (void)w; (void)dp; (void)vr; (void)ei; (void)ae; return E_NOTIMPL; }
static void *g_ads_acl_vtbl[7] = {
    (void *)ads_acl_qi, (void *)ads_acl_addref, (void *)ads_acl_release,
    (void *)ads_acl_gtic, (void *)ads_acl_gti, (void *)ads_acl_gids, (void *)ads_acl_inv
};

typedef struct AdsWrapMock {
    void **vtbl;
    LONG refs;
    IUnknown *real_sd;
    void *protect_page;
} AdsWrapMock;

static HRESULT WINAPI ads_wrap_qi(AdsWrapMock *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (s->protect_page) {
        void *p = s->protect_page;
        s->protect_page = NULL;
        protect_noaccess(p);
    }
    if (IsEqualGUID(riid, &kIID_IADsSecurityDescriptor) && s->real_sd) {
        IUnknown_AddRef(s->real_sd);
        *out = s->real_sd;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ads_wrap_addref(AdsWrapMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ads_wrap_release(AdsWrapMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static void *g_ads_wrap_vtbl[3] = { (void *)ads_wrap_qi, (void *)ads_wrap_addref, (void *)ads_wrap_release };

typedef struct AdsEnumMock {
    void **vtbl;
    LONG refs;
} AdsEnumMock;
static HRESULT WINAPI ads_enum_qi(AdsEnumMock *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IEnumVARIANT) || IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ads_enum_addref(AdsEnumMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ads_enum_release(AdsEnumMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static void *g_ads_enum_vtbl[3] = { (void *)ads_enum_qi, (void *)ads_enum_addref, (void *)ads_enum_release };

typedef struct AdsContMock {
    void **vtbl;
    LONG refs;
    AdsEnumMock *en;
    void *protect_page;
} AdsContMock;
static HRESULT WINAPI ads_cont_qi(AdsContMock *s, REFIID riid, void **out)
{ (void)s; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ads_cont_addref(AdsContMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ads_cont_release(AdsContMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ads_cont_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ads_cont_newenum(AdsContMock *s, IUnknown **out)
{
    if (s->protect_page) {
        void *p = s->protect_page;
        s->protect_page = NULL;
        protect_noaccess(p);
    }
    InterlockedIncrement(&s->en->refs);
    *out = (IUnknown *)s->en;
    return S_OK;
}
static void *g_ads_cont_vtbl[9] = {
    (void *)ads_cont_qi, (void *)ads_cont_addref, (void *)ads_cont_release,
    (void *)ads_cont_stub, (void *)ads_cont_stub, (void *)ads_cont_stub,
    (void *)ads_cont_stub, (void *)ads_cont_stub, (void *)ads_cont_newenum
};

typedef HRESULT (WINAPI *pConvertSecDescToVar)(const WCHAR *, void *, DWORD, BYTE *, DWORD, VARIANT *);
typedef HRESULT (WINAPI *pConvertSecDescToSecDes)(const WCHAR *, void *, DWORD, void *, BYTE **, DWORD *, DWORD);
typedef HRESULT (WINAPI *pADsBuildEnumerator)(void *, void **);
typedef HRESULT (WINAPI *ads_get_acl_t)(void *, void **);
typedef HRESULT (WINAPI *ads_put_acl_t)(void *, void *);

typedef struct {
    void *obj;
    int slot;
    void **out_p;
    HRESULT hr;
} AdsGetAclArg;
static void call_ads_get_acl(void *p)
{
    AdsGetAclArg *a = (AdsGetAclArg *)p;
    a->hr = ((ads_get_acl_t)SLOT(a->obj, a->slot))(a->obj, a->out_p);
}

typedef struct {
    pConvertSecDescToSecDes fn;
    void *obj;
    BYTE **out_sd;
    DWORD *out_len;
    HRESULT hr;
} AdsToSdArg;
static void call_ads_to_sd(void *p)
{
    AdsToSdArg *a = (AdsToSdArg *)p;
    a->hr = a->fn(NULL, NULL, 0, a->obj, a->out_sd, a->out_len, 0);
}

typedef struct {
    pADsBuildEnumerator fn;
    void *cont;
    void **out;
    HRESULT hr;
} AdsEnumArg;
static void call_ads_enum(void *p)
{
    AdsEnumArg *a = (AdsEnumArg *)p;
    a->hr = a->fn(a->cont, a->out);
}

static void test_activeds(void)
{
    HMODULE m = LoadLibraryA("activeds.dll");
    pConvertSecDescToVar fn_to_var = m ? (pConvertSecDescToVar)(void *)GetProcAddress(m, "ConvertSecDescriptorToVariant") : NULL;
    pConvertSecDescToSecDes fn_to_sd = m ? (pConvertSecDescToSecDes)(void *)GetProcAddress(m, "ConvertSecurityDescriptorToSecDes") : NULL;
    pADsBuildEnumerator fn_enum = m ? (pADsBuildEnumerator)(void *)GetProcAddress(m, "ADsBuildEnumerator") : NULL;
    CHECK(fn_to_var && fn_to_sd && fn_enum, "activeds exports loaded");
    if (!fn_to_var || !fn_to_sd || !fn_enum) return;

    BYTE raw_sd[20];
    memset(raw_sd, 0, sizeof raw_sd);
    raw_sd[0] = 1;       /* Revision = 1 */
    raw_sd[2] = 0x00;
    raw_sd[3] = 0x80;    /* SE_SELF_RELATIVE */
    VARIANT var;
    VariantInit(&var);
    HRESULT hr = fn_to_var(NULL, NULL, 0, raw_sd, sizeof raw_sd, &var);
    CHECK(hr == S_OK && var.vt == VT_DISPATCH && var.pdispVal != NULL,
          "ConvertSecDescriptorToVariant hr=%#lx vt=%u", (unsigned long)hr, (unsigned)var.vt);
    if (hr == S_OK && var.pdispVal) {
        void *sd_obj = var.pdispVal;
        void **out_page = (void **)alloc_rw_page();

        /* 3a: get_DiscretionaryAcl (slot 19, put = 20) & get_SystemAcl (slot 23, put = 24)
         * Slots: 0..2 IUnk, 3..6 IDisp, 7/8 Rev, 9/10 Ctrl, 11/12 Owner, 13/14 OwnerDef,
         * 15/16 Group, 17/18 GroupDef, 19/20 DACL, 21/22 DaclDef, 23/24 SACL */
        AdsAclMock dacl = { g_ads_acl_vtbl, 0, out_page, 0, 2 }; /* 1st AddRef in put, 2nd in get */
        hr = ((ads_put_acl_t)SLOT(sd_obj, 20))(sd_obj, &dacl);
        CHECK(hr == S_OK && dacl.refs == 1, "put_DiscretionaryAcl hr=%#lx refs=%ld", (unsigned long)hr, (long)dacl.refs);
        AdsGetAclArg ga = { sd_obj, 19, out_page, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_ads_get_acl, &ga, &sn);
        CHECK(!caught && ga.hr == E_POINTER && dacl.refs == 1,
              "get_DiscretionaryAcl post-AppCall poke: caught=%d code=%#lx hr=%#lx refs=%ld",
              caught, (unsigned long)sn.code, (unsigned long)ga.hr, (long)dacl.refs);

        protect_rw(out_page);
        AdsAclMock sacl = { g_ads_acl_vtbl, 0, out_page, 0, 2 };
        hr = ((ads_put_acl_t)SLOT(sd_obj, 24))(sd_obj, &sacl);
        CHECK(hr == S_OK && sacl.refs == 1, "put_SystemAcl hr=%#lx refs=%ld", (unsigned long)hr, (long)sacl.refs);
        AdsGetAclArg sa = { sd_obj, 23, out_page, S_OK };
        memset(&sn, 0, sizeof sn);
        caught = seh_call(call_ads_get_acl, &sa, &sn);
        CHECK(!caught && sa.hr == E_POINTER && sacl.refs == 1,
              "get_SystemAcl post-AppCall poke: caught=%d code=%#lx hr=%#lx refs=%ld",
              caught, (unsigned long)sn.code, (unsigned long)sa.hr, (long)sacl.refs);

        /* 3b: ConvertSecurityDescriptorToSecDes post-AppCall out_sd poke */
        protect_rw(out_page);
        DWORD out_len = 0;
        AdsWrapMock wrap = { g_ads_wrap_vtbl, 1, (IUnknown *)sd_obj, out_page };
        AdsToSdArg tsd = { fn_to_sd, &wrap, (BYTE **)out_page, &out_len, S_OK };
        memset(&sn, 0, sizeof sn);
        caught = seh_call(call_ads_to_sd, &tsd, &sn);
        CHECK(!caught && tsd.hr == E_POINTER,
              "ConvertSecurityDescriptorToSecDes post-AppCall poke: caught=%d code=%#lx hr=%#lx",
              caught, (unsigned long)sn.code, (unsigned long)tsd.hr);

        /* 3c: ADsBuildEnumerator post-AppCall out poke */
        protect_rw(out_page);
        AdsEnumMock en = { g_ads_enum_vtbl, 0 };
        AdsContMock cont = { g_ads_cont_vtbl, 1, &en, out_page };
        AdsEnumArg ea = { fn_enum, &cont, out_page, S_OK };
        memset(&sn, 0, sizeof sn);
        caught = seh_call(call_ads_enum, &ea, &sn);
        CHECK(!caught && ea.hr == E_POINTER && en.refs == 0,
              "ADsBuildEnumerator post-AppCall poke: caught=%d code=%#lx hr=%#lx en.refs=%ld",
              caught, (unsigned long)sn.code, (unsigned long)ea.hr, (long)en.refs);

        VariantClear(&var);
        CHECK(dacl.refs == 0 && sacl.refs == 0, "activeds SD release dropped ACL refs (%ld, %ld)",
              (long)dacl.refs, (long)sacl.refs);
        VirtualFree(out_page, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 4. src/ole32_propset.cpp (SIB-H15P5-14): PropStg ctor guest AddRef SEH unwind
 * ========================================================================= */
typedef struct PropStmMock {
    void **vtbl;
    LONG refs;
} PropStmMock;
static HRESULT WINAPI pstm_qi(PropStmMock *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI pstm_addref(PropStmMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI pstm_release(PropStmMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI pstm_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_pstm_vtbl[14] = {
    (void *)pstm_qi, (void *)pstm_addref, (void *)pstm_release,
    (void *)pstm_stub, (void *)pstm_stub, (void *)pstm_stub, (void *)pstm_stub,
    (void *)pstm_stub, (void *)pstm_stub, (void *)pstm_stub, (void *)pstm_stub,
    (void *)pstm_stub, (void *)pstm_stub, (void *)pstm_stub
};

typedef struct PropStgMock {
    void **vtbl;
    LONG refs;
    PropStmMock *stm;
    int throw_addref;
} PropStgMock;
static HRESULT WINAPI pstg_qi(PropStgMock *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IStorage) || IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pstg_addref(PropStgMock *s)
{
    if (s->throw_addref) {
        s->throw_addref = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI pstg_release(PropStgMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI pstg_openstream(PropStgMock *s, const WCHAR *name, void *res1, DWORD mode, DWORD res2, IStream **out)
{
    (void)name; (void)res1; (void)mode; (void)res2;
    InterlockedIncrement(&s->stm->refs);
    *out = (IStream *)s->stm;
    return S_OK;
}
static HRESULT WINAPI pstg_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_pstg_vtbl[18] = {
    (void *)pstg_qi, (void *)pstg_addref, (void *)pstg_release,
    (void *)pstg_stub, (void *)pstg_openstream, (void *)pstg_stub, (void *)pstg_stub,
    (void *)pstg_stub, (void *)pstg_stub, (void *)pstg_stub, (void *)pstg_stub,
    (void *)pstg_stub, (void *)pstg_stub, (void *)pstg_stub, (void *)pstg_stub,
    (void *)pstg_stub, (void *)pstg_stub, (void *)pstg_stub
};

typedef HRESULT (WINAPI *pStgOpenPropStg)(IUnknown *, const GUID *, DWORD, DWORD, void **);
typedef struct {
    pStgOpenPropStg fn;
    IUnknown *unk;
    const GUID *fmtid;
    void *out;
    HRESULT hr;
} OpenPropStgArg;
static void call_open_propstg(void *p)
{
    OpenPropStgArg *a = (OpenPropStgArg *)p;
    a->hr = a->fn(a->unk, a->fmtid, 1 /* PROPSETFLAG_NONSIMPLE */, 0, &a->out);
}

static void test_ole32_propset(void)
{
    HMODULE m = LoadLibraryA("ole32.dll");
    pStgOpenPropStg fn = m ? (pStgOpenPropStg)(void *)GetProcAddress(m, "StgOpenPropStg") : NULL;
    CHECK(fn != NULL, "StgOpenPropStg loaded");
    if (!fn) return;

    PropStmMock stm = { g_pstm_vtbl, 0 };
    PropStgMock stg = { g_pstg_vtbl, 0, &stm, 1 };
    static const GUID fmt = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
    OpenPropStgArg arg = { fn, (IUnknown *)&stg, &fmt, NULL, S_OK };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_open_propstg, &arg, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE, "StgOpenPropStg SEH raised: caught=%d code=%#lx", caught, (unsigned long)sn.code);
    CHECK(stm.refs == 0 && stg.refs == 0,
          "PropStg ctor SEH unwind no ref leak: stm.refs=%ld stg.refs=%ld (want 0, 0)",
          (long)stm.refs, (long)stg.refs);
}

/* =========================================================================
 * 5. src/oleaut32_record.cpp (SIB-H15P5-8): RecordInfo::put unprobed VT_BYREF
 * ========================================================================= */
typedef struct RecTypeInfoMock {
    void **vtbl;
    LONG refs;
    TYPEATTR ta;
    VARDESC vd[2];
} RecTypeInfoMock;

static const GUID kRecGuid = { 0x44556677, 0x1122, 0x3344, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11 } };

static HRESULT WINAPI rti_qi(RecTypeInfoMock *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_ITypeInfo) || IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rti_addref(RecTypeInfoMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI rti_release(RecTypeInfoMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI rti_get_ta(RecTypeInfoMock *s, TYPEATTR **out) { *out = &s->ta; return S_OK; }
static HRESULT WINAPI rti_get_vd(RecTypeInfoMock *s, UINT i, VARDESC **out)
{
    if (i >= 2) return TYPE_E_ELEMENTNOTFOUND;
    *out = &s->vd[i];
    return S_OK;
}
static HRESULT WINAPI rti_get_names(RecTypeInfoMock *s, MEMBERID id, BSTR *out, UINT max, UINT *got)
{
    (void)s;
    if (!max || !out || !got) return E_INVALIDARG;
    *out = SysAllocString(id == 1 ? L"x" : L"v");
    *got = 1;
    return S_OK;
}
static HRESULT WINAPI rti_get_doc(RecTypeInfoMock *s, MEMBERID id, BSTR *name, BSTR *doc, DWORD *ctx, BSTR *help)
{
    (void)s; (void)id;
    if (name) *name = SysAllocString(L"TestRec");
    if (doc) *doc = NULL;
    if (ctx) *ctx = 0;
    if (help) *help = NULL;
    return S_OK;
}
static void WINAPI rti_rel_ta(RecTypeInfoMock *s, TYPEATTR *p) { (void)s; (void)p; }
static void WINAPI rti_rel_vd(RecTypeInfoMock *s, VARDESC *p) { (void)s; (void)p; }
static HRESULT WINAPI rti_stub(void *s) { (void)s; return E_NOTIMPL; }

static void *g_rti_vtbl[22] = {
    (void *)rti_qi,        /* 0 */
    (void *)rti_addref,    /* 1 */
    (void *)rti_release,   /* 2 */
    (void *)rti_get_ta,    /* 3 GetTypeAttr */
    (void *)rti_stub,      /* 4 GetTypeComp */
    (void *)rti_stub,      /* 5 GetFuncDesc */
    (void *)rti_get_vd,    /* 6 GetVarDesc */
    (void *)rti_get_names, /* 7 GetNames */
    (void *)rti_stub,      /* 8 GetRefTypeOfImplType */
    (void *)rti_stub,      /* 9 GetImplTypeFlags */
    (void *)rti_stub,      /* 10 GetIDsOfNames */
    (void *)rti_stub,      /* 11 Invoke */
    (void *)rti_get_doc,   /* 12 GetDocumentation */
    (void *)rti_stub,      /* 13 GetDllEntry */
    (void *)rti_stub,      /* 14 GetRefTypeInfo */
    (void *)rti_stub,      /* 15 AddressOfMember */
    (void *)rti_stub,      /* 16 CreateInstance */
    (void *)rti_stub,      /* 17 GetMops */
    (void *)rti_stub,      /* 18 GetContainingTypeLib */
    (void *)rti_rel_ta,    /* 19 ReleaseTypeAttr */
    (void *)rti_stub,      /* 20 ReleaseFuncDesc */
    (void *)rti_rel_vd     /* 21 ReleaseVarDesc */
};

typedef struct {
    IRecordInfo *ri;
    void *data;
    const WCHAR *name;
    VARIANT *v;
    int nocopy;
    HRESULT hr;
} RecPutArg;
static void call_rec_put(void *p)
{
    RecPutArg *a = (RecPutArg *)p;
    a->hr = a->nocopy
        ? IRecordInfo_PutFieldNoCopy(a->ri, INVOKE_PROPERTYPUT, a->data, a->name, a->v)
        : IRecordInfo_PutField(a->ri, INVOKE_PROPERTYPUT, a->data, a->name, a->v);
}

static void test_oleaut32_record(void)
{
    RecTypeInfoMock rti;
    memset(&rti, 0, sizeof rti);
    rti.vtbl = g_rti_vtbl;
    rti.refs = 1;
    rti.ta.guid = kRecGuid;
    rti.ta.typekind = TKIND_RECORD;
    rti.ta.cVars = 2;
    rti.ta.cbSizeInstance = 32;
    rti.ta.cbAlignment = 8;
    rti.vd[0].memid = 1;
    rti.vd[0].varkind = VAR_PERINSTANCE;
    rti.vd[0].oInst = 0;
    rti.vd[0].elemdescVar.tdesc.vt = VT_I4;
    rti.vd[1].memid = 2;
    rti.vd[1].varkind = VAR_PERINSTANCE;
    rti.vd[1].oInst = 8;
    rti.vd[1].elemdescVar.tdesc.vt = VT_VARIANT;

    IRecordInfo *ri = NULL;
    HRESULT hr = GetRecordInfoFromTypeInfo((ITypeInfo *)&rti, &ri);
    CHECK(hr == S_OK && ri != NULL, "GetRecordInfoFromTypeInfo hr=%#lx", (unsigned long)hr);
    if (!ri) return;

    void *rec = IRecordInfo_RecordCreate(ri);
    CHECK(rec != NULL, "RecordCreate");
    if (rec) {
        VARIANT bad;
        VariantInit(&bad);
        bad.vt = VT_VARIANT | VT_BYREF;
        bad.pvarVal = (VARIANT *)g_noaccess;

        RecPutArg a1 = { ri, rec, L"x", &bad, 0, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_rec_put, &a1, &sn);
        CHECK(!caught && a1.hr == E_INVALIDARG,
              "RecordInfo::PutField unprobed VT_BYREF: caught=%d code=%#lx hr=%#lx",
              caught, (unsigned long)sn.code, (unsigned long)a1.hr);

        RecPutArg a2 = { ri, rec, L"v", &bad, 1, S_OK };
        memset(&sn, 0, sizeof sn);
        caught = seh_call(call_rec_put, &a2, &sn);
        CHECK(!caught && a2.hr == E_INVALIDARG,
              "RecordInfo::PutFieldNoCopy unprobed VT_BYREF: caught=%d code=%#lx hr=%#lx",
              caught, (unsigned long)sn.code, (unsigned long)a2.hr);

        /* Valid VT_VARIANT | VT_BYREF still succeeds */
        VARIANT inner, outer;
        VariantInit(&inner); VariantInit(&outer);
        inner.vt = VT_I4; inner.lVal = 12345;
        outer.vt = VT_VARIANT | VT_BYREF; outer.pvarVal = &inner;
        hr = IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, rec, L"x", &outer);
        VARIANT got; VariantInit(&got);
        if (SUCCEEDED(hr)) hr = IRecordInfo_GetField(ri, rec, L"x", &got);
        CHECK(hr == S_OK && got.vt == VT_I4 && got.lVal == 12345,
              "RecordInfo::PutField valid VT_BYREF: hr=%#lx val=%ld", (unsigned long)hr, (long)got.lVal);
        VariantClear(&got);
        IRecordInfo_RecordDestroy(ri, rec);
    }
    IRecordInfo_Release(ri);
}

/* =========================================================================
 * 6. src/combase_winrt_co_ext.cpp (SIB-H15P5-14): DeactivationCookieImpl
 * ========================================================================= */
typedef struct CoDeactMock {
    void **vtbl;
    LONG refs;
    int throw_addref;
    void *protect_page;
} CoDeactMock;

static HRESULT WINAPI cd_qi(CoDeactMock *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cd_addref(CoDeactMock *s)
{
    if (s->throw_addref) {
        s->throw_addref = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (s->protect_page) {
        void *p = s->protect_page;
        s->protect_page = NULL;
        protect_noaccess(p);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI cd_release(CoDeactMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static void *g_cd_vtbl[3] = { (void *)cd_qi, (void *)cd_addref, (void *)cd_release };

typedef HRESULT (WINAPI *pCoDeactivateObject)(IUnknown *, IUnknown **);
typedef HRESULT (WINAPI *pCoReactivateObject)(IUnknown *, IUnknown *);

typedef struct {
    pCoDeactivateObject fn;
    IUnknown *unk;
    IUnknown **out;
    HRESULT hr;
} CoDeactArg;
static void call_co_deact(void *p)
{
    CoDeactArg *a = (CoDeactArg *)p;
    a->hr = a->fn(a->unk, a->out);
}

static void test_combase_deactivate(void)
{
    HMODULE m = LoadLibraryA("combase.dll");
    pCoDeactivateObject fn_deact = m ? (pCoDeactivateObject)(void *)GetProcAddress(m, "CoDeactivateObject") : NULL;
    pCoReactivateObject fn_react = m ? (pCoReactivateObject)(void *)GetProcAddress(m, "CoReactivateObject") : NULL;
    CHECK(fn_deact && fn_react, "combase CoDeactivateObject/CoReactivateObject loaded");
    if (!fn_deact || !fn_react) return;

    /* 6a: SEH unwind out of guest AddRef -> no leak */
    CoDeactMock u1 = { g_cd_vtbl, 0, 1, NULL };
    IUnknown *cookie = NULL;
    CoDeactArg a1 = { fn_deact, (IUnknown *)&u1, &cookie, S_OK };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_co_deact, &a1, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE && u1.refs == 0 && cookie == NULL,
          "CoDeactivateObject SEH unwind: caught=%d code=%#lx refs=%ld",
          caught, (unsigned long)sn.code, (long)u1.refs);

    /* 6b: Post-AppCall unmap of ppCookie -> returns E_POINTER and releases cookie + target */
    IUnknown **out_page = (IUnknown **)alloc_rw_page();
    CoDeactMock u2 = { g_cd_vtbl, 0, 0, out_page };
    CoDeactArg a2 = { fn_deact, (IUnknown *)&u2, out_page, S_OK };
    memset(&sn, 0, sizeof sn);
    caught = seh_call(call_co_deact, &a2, &sn);
    CHECK(!caught && a2.hr == E_POINTER && u2.refs == 0,
          "CoDeactivateObject post-AppCall poke: caught=%d code=%#lx hr=%#lx refs=%ld",
          caught, (unsigned long)sn.code, (unsigned long)a2.hr, (long)u2.refs);
    VirtualFree(out_page, 0, MEM_RELEASE);

    /* 6c: Normal round-trip */
    CoDeactMock u3 = { g_cd_vtbl, 0, 0, NULL };
    cookie = NULL;
    HRESULT hr = fn_deact((IUnknown *)&u3, &cookie);
    CHECK(hr == S_OK && cookie != NULL && u3.refs == 1,
          "CoDeactivateObject normal hr=%#lx refs=%ld", (unsigned long)hr, (long)u3.refs);
    if (cookie) {
        hr = fn_react((IUnknown *)&u3, cookie);
        CHECK(hr == S_OK, "CoReactivateObject normal hr=%#lx", (unsigned long)hr);
        IUnknown_Release(cookie);
        CHECK(u3.refs == 0, "CoDeactivateObject cookie release refs=%ld", (long)u3.refs);
    }
}

/* =========================================================================
 * 7. src/mfbuffer.cpp (SIB-H15P5-4 SelfPin + SIB-H15P5-11 post-AppCall poke)
 * ========================================================================= */
static const GUID kIID_IMFVideoSampleAllocatorEx =
    { 0x545b3a48, 0x3283, 0x4f62, { 0x86, 0x6f, 0xa6, 0x2d, 0x8f, 0x59, 0x8f, 0x9f } };
static const GUID kIID_IMFVideoSampleAllocatorCallback =
    { 0x992388b4, 0x3372, 0x4f67, { 0x8b, 0x6f, 0xc8, 0x4c, 0x07, 0x1f, 0x47, 0x51 } };
static const GUID kIID_IMFDXGIDeviceManager =
    { 0xeb533d5d, 0x2db6, 0x40f8, { 0x97, 0xa9, 0x49, 0x46, 0x92, 0x01, 0x4f, 0x07 } };
static const GUID kIID_IDirect3DSurface9 =
    { 0x0cfbaf3a, 0x9ff6, 0x429a, { 0x99, 0xb3, 0xa2, 0x79, 0x6a, 0xf8, 0xb8, 0x9b } };
static const GUID kIID_IMF2DBuffer =
    { 0x7dc9d5f9, 0x9ed9, 0x44ec, { 0x9b, 0xbf, 0x06, 0x00, 0xbb, 0x58, 0x9f, 0xbb } };
static const GUID kMFMediaType_Audio =
    { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

typedef struct MfMgrMock {
    void **vtbl;
    LONG refs;
    IUnknown *drop_alloc;
} MfMgrMock;
static HRESULT WINAPI mfmgr_qi(MfMgrMock *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (s->drop_alloc) {
        IUnknown *a = s->drop_alloc;
        s->drop_alloc = NULL;
        IUnknown_Release(a);
    }
    if (IsEqualGUID(riid, &kIID_IMFDXGIDeviceManager) || IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mfmgr_addref(MfMgrMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mfmgr_release(MfMgrMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mfmgr_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_mfmgr_vtbl[10] = {
    (void *)mfmgr_qi, (void *)mfmgr_addref, (void *)mfmgr_release,
    (void *)mfmgr_stub, (void *)mfmgr_stub, (void *)mfmgr_stub, (void *)mfmgr_stub,
    (void *)mfmgr_stub, (void *)mfmgr_stub, (void *)mfmgr_stub
};

typedef struct MfNotifyMock {
    void **vtbl;
    LONG refs;
    IUnknown *drop_alloc;
} MfNotifyMock;
static HRESULT WINAPI mfnot_qi(MfNotifyMock *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mfnot_addref(MfNotifyMock *s)
{
    if (s->drop_alloc) {
        IUnknown *a = s->drop_alloc;
        s->drop_alloc = NULL;
        IUnknown_Release(a);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI mfnot_release(MfNotifyMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mfnot_rel(MfNotifyMock *s) { (void)s; return S_OK; }
static void *g_mfnot_vtbl[4] = { (void *)mfnot_qi, (void *)mfnot_addref, (void *)mfnot_release, (void *)mfnot_rel };

typedef struct { DWORD Format, Type, Usage, Pool, MSType, MSQual; UINT Width, Height; } D3D9_DESC_T;
typedef struct { INT Pitch; void *pBits; } D3D9_LOCK_T;
typedef struct D3D9SurfMock {
    void **vtbl;
    LONG refs;
    BYTE pixels[64];
    void *protect_on_desc;
    void *protect_on_lock;
    int bad_bits_on_lock;
    int unlock_count;
} D3D9SurfMock;

static HRESULT WINAPI d3d9s_qi(D3D9SurfMock *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_IDirect3DSurface9) || IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI d3d9s_addref(D3D9SurfMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI d3d9s_release(D3D9SurfMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI d3d9s_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI d3d9s_getdesc(D3D9SurfMock *s, D3D9_DESC_T *d)
{
    if (s->protect_on_desc) {
        void *p = s->protect_on_desc;
        s->protect_on_desc = NULL;
        protect_noaccess(p);
    }
    memset(d, 0, sizeof *d);
    d->Format = 21; /* D3DFMT_A8R8G8B8 */
    d->Width = 4;
    d->Height = 4;
    return S_OK;
}
static HRESULT WINAPI d3d9s_lockrect(D3D9SurfMock *s, D3D9_LOCK_T *r, const RECT *rc, DWORD fl)
{
    (void)rc; (void)fl;
    if (s->protect_on_lock) {
        void *p = s->protect_on_lock;
        s->protect_on_lock = NULL;
        protect_noaccess(p);
    }
    r->Pitch = 16;
    r->pBits = s->bad_bits_on_lock ? g_noaccess : (void *)s->pixels;
    return S_OK;
}
static HRESULT WINAPI d3d9s_unlockrect(D3D9SurfMock *s) { s->unlock_count++; return S_OK; }
static void *g_d3d9s_vtbl[17] = {
    (void *)d3d9s_qi, (void *)d3d9s_addref, (void *)d3d9s_release,
    (void *)d3d9s_stub, (void *)d3d9s_stub, (void *)d3d9s_stub, (void *)d3d9s_stub,
    (void *)d3d9s_stub, (void *)d3d9s_stub, (void *)d3d9s_stub, (void *)d3d9s_stub,
    (void *)d3d9s_stub, (void *)d3d9s_getdesc, (void *)d3d9s_lockrect, (void *)d3d9s_unlockrect,
    (void *)d3d9s_stub, (void *)d3d9s_stub
};

/* Minimal IMFMediaType mock (slots 7 GetUINT32, 8 GetUINT64, 10 GetGUID, 33 GetMajorType) */
typedef struct MfTypeMock {
    void **vtbl;
    LONG refs;
    void *protect_page;
} MfTypeMock;
static HRESULT WINAPI mft_qi(MfTypeMock *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mft_addref(MfTypeMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mft_release(MfTypeMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mft_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mft_getu32(MfTypeMock *s, const GUID *k, UINT32 *v) { (void)s; (void)k; *v = 4; return S_OK; }
static HRESULT WINAPI mft_getu64(MfTypeMock *s, const GUID *k, UINT64 *v) { (void)s; (void)k; *v = 0; return E_FAIL; }
static HRESULT WINAPI mft_getguid(MfTypeMock *s, const GUID *k, GUID *v) { (void)s; (void)k; *v = kMFMediaType_Audio; return S_OK; }
static HRESULT WINAPI mft_major(MfTypeMock *s, GUID *v)
{
    if (s->protect_page) {
        void *p = s->protect_page;
        s->protect_page = NULL;
        protect_noaccess(p);
    }
    *v = kMFMediaType_Audio;
    return S_OK;
}
static void *g_mft_vtbl[34];

typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pMFShutdown)(void);
typedef HRESULT (WINAPI *pMFCreateVideoSampleAllocatorEx)(const GUID *, void **);
typedef HRESULT (WINAPI *pMFCreateDXSurfaceBuffer)(const GUID *, IUnknown *, BOOL, void **);
typedef HRESULT (WINAPI *pMFCreateMediaBufferFromMediaType)(void *, LONGLONG, DWORD, DWORD, void **);
typedef HRESULT (WINAPI *mf_set_dxmgr_t)(void *, IUnknown *);
typedef HRESULT (WINAPI *mf_set_cb_t)(void *, void *);
typedef HRESULT (WINAPI *mf_lock_t)(void *, BYTE **, DWORD *, DWORD *);
typedef HRESULT (WINAPI *mf_lock2d_t)(void *, BYTE **, LONG *);
typedef HRESULT (WINAPI *mf_unlock2d_t)(void *);
typedef HRESULT (WINAPI *mf_copy_to_t)(void *, BYTE *, DWORD);

typedef struct { void *obj; void *arg1; void *arg2; void *arg3; HRESULT hr; } MfCallArg;
static void call_mf_set_dxmgr(void *p) { MfCallArg *a = (MfCallArg *)p; a->hr = ((mf_set_dxmgr_t)SLOT(a->obj, 3))(a->obj, (IUnknown *)a->arg1); }
static void call_mf_set_cb(void *p) { MfCallArg *a = (MfCallArg *)p; a->hr = ((mf_set_cb_t)SLOT(a->obj, 3))(a->obj, a->arg1); }
static void call_mf_create_dx(void *p) { MfCallArg *a = (MfCallArg *)p; a->hr = ((pMFCreateDXSurfaceBuffer)a->obj)(&kIID_IDirect3DSurface9, (IUnknown *)a->arg1, FALSE, (void **)a->arg2); }
static void call_mf_lock2d(void *p) { MfCallArg *a = (MfCallArg *)p; a->hr = ((mf_lock2d_t)SLOT(a->obj, 3))(a->obj, (BYTE **)a->arg1, (LONG *)a->arg2); }
static void call_mf_lock(void *p) { MfCallArg *a = (MfCallArg *)p; a->hr = ((mf_lock_t)SLOT(a->obj, 3))(a->obj, (BYTE **)a->arg1, (DWORD *)a->arg2, (DWORD *)a->arg3); }
static void call_mf_copyto(void *p) { MfCallArg *a = (MfCallArg *)p; a->hr = ((mf_copy_to_t)SLOT(a->obj, 8))(a->obj, (BYTE *)a->arg1, 64); }
static void call_mf_from_mt(void *p) { MfCallArg *a = (MfCallArg *)p; a->hr = ((pMFCreateMediaBufferFromMediaType)a->obj)(a->arg1, 0, 64, 16, (void **)a->arg2); }

static void test_mfbuffer(void)
{
    HMODULE m = LoadLibraryA("mfplat.dll");
    pMFStartup fn_start = m ? (pMFStartup)(void *)GetProcAddress(m, "MFStartup") : NULL;
    pMFShutdown fn_stop = m ? (pMFShutdown)(void *)GetProcAddress(m, "MFShutdown") : NULL;
    pMFCreateVideoSampleAllocatorEx fn_alloc = m ? (pMFCreateVideoSampleAllocatorEx)(void *)GetProcAddress(m, "MFCreateVideoSampleAllocatorEx") : NULL;
    pMFCreateDXSurfaceBuffer fn_dxbuf = m ? (pMFCreateDXSurfaceBuffer)(void *)GetProcAddress(m, "MFCreateDXSurfaceBuffer") : NULL;
    pMFCreateMediaBufferFromMediaType fn_from_mt = m ? (pMFCreateMediaBufferFromMediaType)(void *)GetProcAddress(m, "MFCreateMediaBufferFromMediaType") : NULL;
    CHECK(fn_start && fn_stop && fn_alloc && fn_dxbuf && fn_from_mt, "mfplat exports loaded");
    if (!fn_start || !fn_stop || !fn_alloc || !fn_dxbuf || !fn_from_mt) return;
    fn_start(0x00020070, 0);

    /* 7a: Allocator::SetDirectXManager SelfPin */
    void *alloc = NULL;
    HRESULT hr = fn_alloc(&kIID_IMFVideoSampleAllocatorEx, &alloc);
    CHECK(hr == S_OK && alloc != NULL, "MFCreateVideoSampleAllocatorEx #1 hr=%#lx", (unsigned long)hr);
    if (alloc) {
        MfMgrMock mgr = { g_mfmgr_vtbl, 0, (IUnknown *)alloc };
        MfCallArg arg = { alloc, &mgr, NULL, NULL, E_FAIL };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_mf_set_dxmgr, &arg, &sn);
        CHECK(!caught && arg.hr == S_OK && mgr.refs == 0,
              "mf SetDirectXManager SelfPin: caught=%d code=%#lx hr=%#lx mgr.refs=%ld",
              caught, (unsigned long)sn.code, (unsigned long)arg.hr, (long)mgr.refs);
    }

    /* 7b: AllocCallback::SetCallback SelfPin */
    alloc = NULL;
    hr = fn_alloc(&kIID_IMFVideoSampleAllocatorEx, &alloc);
    if (alloc) {
        void *cb_if = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)alloc, &kIID_IMFVideoSampleAllocatorCallback, &cb_if);
        IUnknown_Release((IUnknown *)alloc); /* cb_if holds the only ref now */
        if (cb_if) {
            MfNotifyMock not_m = { g_mfnot_vtbl, 0, (IUnknown *)cb_if };
            MfCallArg arg = { cb_if, &not_m, NULL, NULL, E_FAIL };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(call_mf_set_cb, &arg, &sn);
            CHECK(!caught && arg.hr == S_OK && not_m.refs == 0,
                  "mf SetCallback SelfPin: caught=%d code=%#lx hr=%#lx not.refs=%ld",
                  caught, (unsigned long)sn.code, (unsigned long)arg.hr, (long)not_m.refs);
        }
    }

    /* 7c: MFCreateDXSurfaceBuffer post-AppCall *out poke */
    void **out_page = (void **)alloc_rw_page();
    D3D9SurfMock surf;
    memset(&surf, 0, sizeof surf);
    surf.vtbl = g_d3d9s_vtbl;
    surf.protect_on_desc = out_page;
    {
        MfCallArg arg = { (void *)fn_dxbuf, &surf, out_page, NULL, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_mf_create_dx, &arg, &sn);
        CHECK(!caught && arg.hr == E_POINTER && surf.refs == 0,
              "MFCreateDXSurfaceBuffer post-AppCall poke: caught=%d code=%#lx hr=%#lx surf.refs=%ld",
              caught, (unsigned long)sn.code, (unsigned long)arg.hr, (long)surf.refs);
    }

    /* 7d: D3D9SurfaceBuffer Lock2D, Lock, ContiguousCopyTo post-AppCall poke + Win11 AV parity */
    protect_rw(out_page);
    void *dxbuf = NULL;
    hr = fn_dxbuf(&kIID_IDirect3DSurface9, (IUnknown *)&surf, FALSE, &dxbuf);
    CHECK(hr == S_OK && dxbuf != NULL, "MFCreateDXSurfaceBuffer normal hr=%#lx", (unsigned long)hr);
    if (dxbuf) {
        void *twod = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)dxbuf, &kIID_IMF2DBuffer, &twod);
        CHECK(hr == S_OK && twod != NULL, "QI IMF2DBuffer hr=%#lx", (unsigned long)hr);
        if (twod) {
            /* Lock2D post-AppCall poke */
            LONG pitch = 0;
            surf.unlock_count = 0;
            surf.protect_on_lock = out_page;
            MfCallArg a_l2d = { twod, out_page, &pitch, NULL, S_OK };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(call_mf_lock2d, &a_l2d, &sn);
            CHECK(!caught && a_l2d.hr == E_POINTER && surf.unlock_count == 1,
                  "D3D9SurfaceBuffer::Lock2D post-AppCall poke: caught=%d code=%#lx hr=%#lx unlocks=%d",
                  caught, (unsigned long)sn.code, (unsigned long)a_l2d.hr, surf.unlock_count);

            /* ContiguousCopyTo post-AppCall poke */
            protect_rw(out_page);
            surf.unlock_count = 0;
            surf.protect_on_lock = out_page;
            MfCallArg a_ct = { twod, out_page, NULL, NULL, S_OK };
            memset(&sn, 0, sizeof sn);
            caught = seh_call(call_mf_copyto, &a_ct, &sn);
            CHECK(!caught && a_ct.hr == E_POINTER && surf.unlock_count == 1,
                  "D3D9SurfaceBuffer::ContiguousCopyTo post-AppCall poke: caught=%d code=%#lx hr=%#lx unlocks=%d",
                  caught, (unsigned long)sn.code, (unsigned long)a_ct.hr, surf.unlock_count);

            /* Follow-up normal Lock2D/Unlock2D works (not wedged) */
            BYTE *s0 = NULL;
            pitch = 0;
            hr = ((mf_lock2d_t)SLOT(twod, 3))(twod, &s0, &pitch);
            CHECK(hr == S_OK && s0 == surf.pixels && pitch == 16, "D3D9SurfaceBuffer follow-up Lock2D hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) ((mf_unlock2d_t)SLOT(twod, 4))(twod);
            REL(twod);
        }

        /* Lock post-AppCall poke */
        protect_rw(out_page);
        DWORD mx = 0, cur = 0;
        surf.unlock_count = 0;
        surf.protect_on_lock = out_page;
        MfCallArg a_lk = { dxbuf, out_page, &mx, &cur, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_mf_lock, &a_lk, &sn);
        CHECK(!caught && a_lk.hr == E_POINTER && surf.unlock_count >= 2,
              "D3D9SurfaceBuffer::Lock post-AppCall poke: caught=%d code=%#lx hr=%#lx unlocks=%d",
              caught, (unsigned long)sn.code, (unsigned long)a_lk.hr, surf.unlock_count);

        /* Win11 AV parity preserved in D3D9SurfaceBuffer::Lock when r.pBits is unmapped */
        BYTE *dptr = NULL;
        surf.unlock_count = 0;
        surf.bad_bits_on_lock = 1;
        MfCallArg a_av = { dxbuf, &dptr, &mx, &cur, S_OK };
        memset(&sn, 0, sizeof sn);
        caught = seh_call(call_mf_lock, &a_av, &sn);
        surf.bad_bits_on_lock = 0;
        CHECK(caught && sn.code == STATUS_ACCESS_VIOLATION && surf.unlock_count == 1,
              "D3D9SurfaceBuffer::Lock Win11 AV parity: caught=%d code=%#lx unlocks=%d",
              caught, (unsigned long)sn.code, surf.unlock_count);

        REL(dxbuf);
        CHECK(surf.refs == 0, "D3D9SurfaceBuffer release dropped surf.refs=%ld", (long)surf.refs);
    }

    /* 7e: MFCreateMediaBufferFromMediaType post-AppCall *out poke */
    for (int i = 0; i < 34; i++) g_mft_vtbl[i] = (void *)mft_stub;
    g_mft_vtbl[0] = (void *)mft_qi; g_mft_vtbl[1] = (void *)mft_addref; g_mft_vtbl[2] = (void *)mft_release;
    g_mft_vtbl[7] = (void *)mft_getu32; g_mft_vtbl[8] = (void *)mft_getu64; g_mft_vtbl[10] = (void *)mft_getguid;
    g_mft_vtbl[33] = (void *)mft_major;
    protect_rw(out_page);
    MfTypeMock mt = { g_mft_vtbl, 1, out_page };
    {
        MfCallArg arg = { (void *)fn_from_mt, &mt, out_page, NULL, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_mf_from_mt, &arg, &sn);
        CHECK(!caught && arg.hr == E_POINTER,
              "MFCreateMediaBufferFromMediaType post-AppCall poke: caught=%d code=%#lx hr=%#lx",
              caught, (unsigned long)sn.code, (unsigned long)arg.hr);
    }
    VirtualFree(out_page, 0, MEM_RELEASE);
    fn_stop();
}

/* =========================================================================
 * 8 & 9. d2d1_clip.cpp, d2d1_mesh.cpp (SIB-H15P5-13), d2d1_ink.cpp (SIB-H15P5-15)
 * ========================================================================= */
static const GUID kIID_ID2D1Factory1 =
    { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID kIID_ID2D1DeviceContext2 =
    { 0x394ea6a3, 0x0c34, 0x4321, { 0x95, 0x0b, 0x6c, 0xa2, 0x0f, 0x0b, 0xe6, 0xc7 } };
#define DC2_CREATE_IMAGE_SOURCE_WIC ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)) + 3 + 3)
typedef HRESULT (WINAPI *dc2_create_img_src_t)(void *, IWICBitmapSource *, UINT32, UINT32, void **);

typedef struct WicSrcMock {
    void **vtbl;
    LONG refs;
    int throw_addref;
    void *protect_page;
} WicSrcMock;
static HRESULT WINAPI wic_qi(WicSrcMock *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI wic_addref(WicSrcMock *s)
{
    if (s->throw_addref) {
        s->throw_addref = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (s->protect_page) {
        void *p = s->protect_page;
        s->protect_page = NULL;
        protect_noaccess(p);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI wic_release(WicSrcMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI wic_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_wic_vtbl[8] = {
    (void *)wic_qi, (void *)wic_addref, (void *)wic_release,
    (void *)wic_stub, (void *)wic_stub, (void *)wic_stub, (void *)wic_stub, (void *)wic_stub
};

typedef struct {
    void *dc2;
    IWICBitmapSource *src;
    void **out;
    HRESULT hr;
} ImgSrcCallArg;
static void call_create_img_src(void *p)
{
    ImgSrcCallArg *a = (ImgSrcCallArg *)p;
    a->hr = ((dc2_create_img_src_t)SLOT(a->dc2, DC2_CREATE_IMAGE_SOURCE_WIC))(a->dc2, a->src, 2 /* CACHE_ON_DEMAND */, 0, a->out);
}

static void test_d2d1(void)
{
    ID2D1Factory1 *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &kIID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* 8a: d2d1_clip.cpp CombineWithGeometry with FLT_MAX, subnormals, and NaN */
    ID2D1RectangleGeometry *r1 = NULL, *r2 = NULL, *r_nan = NULL;
    ID2D1PathGeometry *out_pg = NULL;
    ID2D1GeometrySink *sink = NULL;
    D2D1_RECT_F rc_huge = { -FLT_MAX, -FLT_MAX, FLT_MAX, FLT_MAX };
    D2D1_RECT_F rc_sub  = { 1e-40f, 1e-40f, 10.0f, 10.0f };
    D2D1_RECT_F rc_nan  = { NAN, 0.0f, 10.0f, 10.0f };
    ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac, &rc_huge, &r1);
    ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac, &rc_sub, &r2);
    ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac, &rc_nan, &r_nan);
    ID2D1Factory_CreatePathGeometry((ID2D1Factory *)fac, &out_pg);
    if (r1 && r2 && out_pg && SUCCEEDED(ID2D1PathGeometry_Open(out_pg, &sink))) {
        hr = ID2D1Geometry_CombineWithGeometry((ID2D1Geometry *)r1, (ID2D1Geometry *)r2,
                                               D2D1_COMBINE_MODE_INTERSECT, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)sink);
        ID2D1GeometrySink_Close(sink);
        REL(sink);
        CHECK(hr == S_OK, "d2d1_clip CombineWithGeometry FLT_MAX/subnormal hr=%#lx", (unsigned long)hr);
    }
    REL(out_pg);
    ID2D1Factory_CreatePathGeometry((ID2D1Factory *)fac, &out_pg);
    if (r_nan && r2 && out_pg && SUCCEEDED(ID2D1PathGeometry_Open(out_pg, &sink))) {
        hr = ID2D1Geometry_CombineWithGeometry((ID2D1Geometry *)r_nan, (ID2D1Geometry *)r2,
                                               D2D1_COMBINE_MODE_UNION, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)sink);
        ID2D1GeometrySink_Close(sink);
        REL(sink);
        CHECK(hr == (HRESULT)0x88990011u /* D2DERR_BAD_NUMBER */, "d2d1_clip CombineWithGeometry NaN hr=%#lx", (unsigned long)hr);
    }
    REL(out_pg); REL(r_nan); REL(r2); REL(r1);

    /* 8b & 9: D3D11 + ID2D1Device + ID2D1DeviceContext2 for d2d1_mesh and d2d1_ink */
    HMODULE d3d11_mod = LoadLibraryA("d3d11.dll");
    typedef HRESULT (WINAPI *pD3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
        const D3D_FEATURE_LEVEL *, UINT, UINT, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    pD3D11CreateDevice fn_d3d11 = d3d11_mod ? (pD3D11CreateDevice)(void *)GetProcAddress(d3d11_mod, "D3D11CreateDevice") : NULL;
    ID3D11Device *d3d_dev = NULL;
    ID3D11DeviceContext *d3d_ctx = NULL;
    IDXGIDevice *dxgi_dev = NULL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    hr = fn_d3d11 ? fn_d3d11(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                             &fl, 1, D3D11_SDK_VERSION, &d3d_dev, NULL, &d3d_ctx) : E_FAIL;
    CHECK(hr == S_OK && d3d_dev != NULL, "D3D11CreateDevice hr=%#lx", (unsigned long)hr);
    if (d3d_dev && SUCCEEDED(IUnknown_QueryInterface((IUnknown *)d3d_dev, &IID_IDXGIDevice, (void **)&dxgi_dev)) && dxgi_dev) {
        ID2D1Device *d2d_dev = NULL;
        ID2D1DeviceContext *dc = NULL;
        void *dc2 = NULL;
        hr = ID2D1Factory1_CreateDevice(fac, dxgi_dev, &d2d_dev);
        CHECK(hr == S_OK && d2d_dev != NULL, "D2D1 CreateDevice hr=%#lx", (unsigned long)hr);
        if (d2d_dev && SUCCEEDED(ID2D1Device_CreateDeviceContext(d2d_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc)) && dc) {
            /* 8b: d2d1_mesh.cpp FillMesh with extreme FLT_MAX + NaN triangles */
            D2D1_BITMAP_PROPERTIES1 bp = {};
            bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
            bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
            bp.dpiX = 96.0f; bp.dpiY = 96.0f;
            bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
            D2D1_SIZE_U sz = { 16, 16 };
            ID2D1Bitmap1 *tgt = NULL;
            ID2D1SolidColorBrush *br = NULL;
            ID2D1Mesh *mesh = NULL;
            ID2D1TessellationSink *ts = NULL;
            D2D1_COLOR_F white = { 1, 1, 1, 1 };
            (void)dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &tgt);
            ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &white, NULL, &br);
            ID2D1RenderTarget_CreateMesh((ID2D1RenderTarget *)dc, &mesh);
            if (tgt && br && mesh && SUCCEEDED(ID2D1Mesh_Open(mesh, &ts))) {
                D2D1_TRIANGLE tris[2] = {
                    { { -FLT_MAX, -FLT_MAX }, { FLT_MAX, 0.0f }, { 0.0f, FLT_MAX } },
                    { { NAN, 0.0f }, { 10.0f, 0.0f }, { 0.0f, 10.0f } }
                };
                ID2D1TessellationSink_AddTriangles(ts, tris, 2);
                ID2D1TessellationSink_Close(ts);
                REL(ts);
                ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                ID2D1RenderTarget_SetAntialiasMode((ID2D1RenderTarget *)dc, D2D1_ANTIALIAS_MODE_ALIASED);
                ID2D1RenderTarget_FillMesh((ID2D1RenderTarget *)dc, mesh, (ID2D1Brush *)br);
                hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                CHECK(hr == S_OK, "d2d1_mesh FillMesh extreme/NaN hr=%#lx", (unsigned long)hr);
                ID2D1DeviceContext_SetTarget(dc, NULL);
            }
            REL(mesh); REL(br); REL(tgt);

            /* 9: d2d1_ink.cpp ImageSource ctor guest AddRef SEH unwind -> no d2d_dev ref leak */
            hr = IUnknown_QueryInterface((IUnknown *)dc, &kIID_ID2D1DeviceContext2, &dc2);
            CHECK(hr == S_OK && dc2 != NULL, "QI ID2D1DeviceContext2 hr=%#lx", (unsigned long)hr);
            if (dc2) {
                ULONG dev_refs_before = get_refcount(d2d_dev);
                WicSrcMock w1 = { g_wic_vtbl, 0, 1, NULL };
                void *out_is = NULL;
                ImgSrcCallArg a1 = { dc2, (IWICBitmapSource *)&w1, &out_is, S_OK };
                struct seh_node sn = { 0, 0 };
                int caught = seh_call(call_create_img_src, &a1, &sn);
                ULONG dev_refs_after = get_refcount(d2d_dev);
                CHECK(caught && sn.code == TEST_SEH_CODE,
                      "d2d1_ink ImageSource SEH raised: caught=%d code=%#lx", caught, (unsigned long)sn.code);
                CHECK(dev_refs_after == dev_refs_before && w1.refs == 0,
                      "d2d1_ink ImageSource ctor SEH unwind no dev leak: before=%lu after=%lu w1.refs=%ld",
                      (unsigned long)dev_refs_before, (unsigned long)dev_refs_after, (long)w1.refs);

                /* 9b: Post-AppCall unmap of out -> returns E_POINTER with no leaks */
                void **out_page = (void **)alloc_rw_page();
                WicSrcMock w2 = { g_wic_vtbl, 0, 0, out_page };
                ImgSrcCallArg a2 = { dc2, (IWICBitmapSource *)&w2, out_page, S_OK };
                memset(&sn, 0, sizeof sn);
                caught = seh_call(call_create_img_src, &a2, &sn);
                ULONG dev_refs_after2 = get_refcount(d2d_dev);
                CHECK(!caught && a2.hr == E_POINTER && w2.refs == 0 && dev_refs_after2 == dev_refs_before,
                      "d2d1_ink ImageSource post-AppCall poke: caught=%d code=%#lx hr=%#lx w2.refs=%ld dev=%lu/%lu",
                      caught, (unsigned long)sn.code, (unsigned long)a2.hr, (long)w2.refs,
                      (unsigned long)dev_refs_after2, (unsigned long)dev_refs_before);
                VirtualFree(out_page, 0, MEM_RELEASE);
                REL(dc2);
            }
            REL(dc);
        }
        REL(d2d_dev);
        REL(dxgi_dev);
    }
    REL(d3d_ctx);
    REL(d3d_dev);
    REL(fac);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_upnp();
    test_wgi_ff();
    test_activeds();
    test_ole32_propset();
    test_oleaut32_record();
    test_combase_deactivate();
    test_mfbuffer();
    test_d2d1();

    CoUninitialize();
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_SIB_H15_P5A_1440 FAILED (%d pass, %d fail)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_SIB_H15_P5A_1440 OK (%d checks)\n", g_pass);
    return 0;
}
