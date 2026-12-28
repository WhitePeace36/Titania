/*
 * Regression test for Hunt-16 P6 COM/Satellites worker (h16-fix-p6-com):
 *   1. usrmarshal.cpp  (H16N-7, SIB-H16IO-1): multi-dim SAFEARRAY / psa / pvData / negative prefix probes
 *   2. orpc_types.cpp  (H16N-7, SIB-H16IO-4): put_sa cDims == 0 over-read, multi-dim / pvData probes, mul overflow
 *   3. winsqlite3.cpp  (H16N-5): tt_code_callable checks on callbacks/dtors/vtabs + sqlite3_exec post-AppCall errmsg
 *   4. rtworkq.cpp     (H16N-6, SIB-H16IO-25, TT_LEAF): add_periodic_callback NX check, EndRegister post-AppCall write,
 *                      unprobed out-params, TT_LEAF exports sanity
 *   5. opcservices.cpp (H16N-2, SIB-H16IO-23): SelfPin UAFs, GetTargetUri/CreateRelationship/ReadPackageFromStream
 *                      post-AppCall writes, stream_write_all guest-visible buffer
 *   6. hnetcfg.cpp     (H16N-3, SIB-H16CB-31): SelfPin UAFs (FwRules::Add, NATEventManager::replace),
 *                      FwProducts::Register post-AppCall write, unprobed BSTRs, OwnedVariant SEH unwind
 *   7. taskschd.cpp    (H16O-12): Disp & EnumVariant unprobed pointers + post-AppCall writes
 *   8. hlink.cpp       (H16P-4, SIB-H16IO-23): StdHlinkBrowseContext SelfPin + Register/GetObject post-AppCall writes,
 *                      IsEqual slot probe, HlinkClone post-AppCall riid/ppvObj
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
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

#define TEST_SEH_CODE 0xE0161440u

/* ---- Dual-arch SEH harness ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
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

static uint8_t *g_two_pages = NULL; /* page 0 RW, page 1 PAGE_NOACCESS */
static uint8_t *g_ro_page   = NULL; /* PAGE_READONLY */
static uint8_t *g_nx_page   = NULL; /* PAGE_READWRITE (non-executable) */

/* ================================================================== 1. usrmarshal */
typedef ULONG (WINAPI *pfn_LPSAFEARRAY_UserSize)(ULONG *, ULONG, SAFEARRAY **);
typedef unsigned char *(WINAPI *pfn_LPSAFEARRAY_UserMarshal)(ULONG *, unsigned char *, SAFEARRAY **);
typedef unsigned char *(WINAPI *pfn_LPSAFEARRAY_UserUnmarshal)(ULONG *, unsigned char *, SAFEARRAY **);

struct sa_call_ctx {
    pfn_LPSAFEARRAY_UserSize sz_fn;
    pfn_LPSAFEARRAY_UserMarshal mar_fn;
    ULONG flags;
    SAFEARRAY **psa;
    unsigned char buf[256];
};

static void call_sa_size(void *p)
{
    struct sa_call_ctx *c = (struct sa_call_ctx *)p;
    c->sz_fn(&c->flags, 0, c->psa);
}

static void call_sa_marshal(void *p)
{
    struct sa_call_ctx *c = (struct sa_call_ctx *)p;
    c->mar_fn(&c->flags, c->buf, c->psa);
}

static void test_usrmarshal(void)
{
    HMODULE h = LoadLibraryW(L"oleaut32.dll");
    CHECK(h != NULL, "load oleaut32.dll");
    if (!h) return;
    pfn_LPSAFEARRAY_UserSize sz_fn = (pfn_LPSAFEARRAY_UserSize)GetProcAddress(h, "LPSAFEARRAY_UserSize");
    pfn_LPSAFEARRAY_UserMarshal mar_fn = (pfn_LPSAFEARRAY_UserMarshal)GetProcAddress(h, "LPSAFEARRAY_UserMarshal");
    CHECK(sz_fn && mar_fn, "LPSAFEARRAY_User* exports");
    if (!sz_fn || !mar_fn) return;

    /* (a) Bad psa pointer (PAGE_NOACCESS) -> must raise catchable SEH, not host SIGSEGV */
    {
        struct sa_call_ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.sz_fn = sz_fn;
        ctx.flags = 3; /* MSHCTX_INPROC */
        ctx.psa = (SAFEARRAY **)(g_two_pages + 4096);
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_sa_size, &ctx, &n);
        CHECK(caught == 1, "usrmarshal bad psa should raise catchable SEH (caught=%d code=0x%lx)", caught, (unsigned long)n.code);
    }

    /* (b) Multi-dim SAFEARRAY spilling rgsabound[1..3] into PAGE_NOACCESS page 1 */
    {
        SAFEARRAY *sa = (SAFEARRAY *)(g_two_pages + 4096 - sizeof(SAFEARRAY));
        memset(sa, 0, sizeof(SAFEARRAY));
        sa->cDims = 4;
        sa->fFeatures = 0;
        sa->cbElements = 4;
        sa->pvData = g_nx_page;
        sa->rgsabound[0].cElements = 2;
        sa->rgsabound[0].lLbound = 0;

        struct sa_call_ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.sz_fn = sz_fn;
        ctx.mar_fn = mar_fn;
        ctx.flags = 3;
        ctx.psa = &sa;
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_sa_size, &ctx, &n);
        CHECK(caught == 1, "usrmarshal multi-dim boundary SAFEARRAY UserSize caught=%d code=0x%lx", caught, (unsigned long)n.code);

        memset(&n, 0, sizeof n);
        caught = seh_call(call_sa_marshal, &ctx, &n);
        CHECK(caught == 1, "usrmarshal multi-dim boundary SAFEARRAY UserMarshal caught=%d code=0x%lx", caught, (unsigned long)n.code);
    }

    /* (c) Valid 1-dim header but pvData points to PAGE_NOACCESS */
    {
        SAFEARRAY sa;
        memset(&sa, 0, sizeof sa);
        sa.cDims = 1;
        sa.fFeatures = 0;
        sa.cbElements = 4;
        sa.pvData = g_two_pages + 4096;
        sa.rgsabound[0].cElements = 4;
        SAFEARRAY *psa = &sa;

        struct sa_call_ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.sz_fn = sz_fn;
        ctx.mar_fn = mar_fn;
        ctx.flags = 3;
        ctx.psa = &psa;
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_sa_marshal, &ctx, &n);
        CHECK(caught == 1, "usrmarshal bad pvData UserMarshal caught=%d code=0x%lx", caught, (unsigned long)n.code);
    }
}

/* ================================================================== 2. orpc_types */
typedef struct DummyDisp {
    IDispatchVtbl *lpVtbl;
    LONG refs;
} DummyDisp;

static HRESULT WINAPI dd_qi(IDispatch *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch)) {
        self->lpVtbl->AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dd_addref(IDispatch *self) { return (ULONG)InterlockedIncrement(&((DummyDisp *)self)->refs); }
static ULONG WINAPI dd_release(IDispatch *self) { return (ULONG)InterlockedDecrement(&((DummyDisp *)self)->refs); }
static HRESULT WINAPI dd_gtic(IDispatch *self, UINT *n) { (void)self; *n = 0; return S_OK; }
static HRESULT WINAPI dd_gti(IDispatch *self, UINT i, LCID l, ITypeInfo **out) { (void)self; (void)i; (void)l; *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dd_gid(IDispatch *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *ids) { (void)self; (void)r; (void)n; (void)c; (void)l; (void)ids; return E_NOTIMPL; }
static HRESULT WINAPI dd_inv(IDispatch *self, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)self; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae;
    return S_OK;
}
static IDispatchVtbl g_dd_vtbl = { dd_qi, dd_addref, dd_release, dd_gtic, dd_gti, dd_gid, dd_inv };

struct orpc_thr_arg {
    IStream *stm;
    HANDLE ready;
    HANDLE done;
};

static DWORD WINAPI orpc_mta_thread(void *p)
{
    struct orpc_thr_arg *a = (struct orpc_thr_arg *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IDispatch *proxy = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(a->stm, &IID_IDispatch, (void **)&proxy);
    CHECK(SUCCEEDED(hr) && proxy != NULL, "orpc CoGetInterfaceAndReleaseStream hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && proxy) {
        /* (a) 0-dim SAFEARRAY with pvData in PAGE_NOACCESS (old put_sa read 1 element -> host SIGSEGV) */
        uint8_t s0_buf[16 + sizeof(SAFEARRAY)];
        memset(s0_buf, 0, sizeof s0_buf);
        SAFEARRAY *sa0 = (SAFEARRAY *)(s0_buf + 16);
        ((DWORD *)sa0)[-1] = VT_I4;
        sa0->cDims = 0;
        sa0->fFeatures = FADF_HAVEVARTYPE;
        sa0->cbElements = 4;
        sa0->pvData = g_two_pages + 4096;

        VARIANT arg;
        VariantInit(&arg);
        arg.vt = VT_ARRAY | VT_I4;
        arg.parray = sa0;
        DISPPARAMS dp = { &arg, NULL, 1, 0 };
        HRESULT ihr = proxy->lpVtbl->Invoke(proxy, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
        CHECK(FAILED(ihr), "orpc 0-dim SAFEARRAY with bad pvData should fail cleanly (hr=0x%08lx)", (unsigned long)ihr);

        /* (b) 1-dim SAFEARRAY with unmapped pvData -> must fail cleanly instead of host SIGSEGV */
        sa0->cDims = 1;
        sa0->rgsabound[0].cElements = 4;
        ihr = proxy->lpVtbl->Invoke(proxy, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
        CHECK(FAILED(ihr), "orpc 1-dim SAFEARRAY with bad pvData should fail cleanly (hr=0x%08lx)", (unsigned long)ihr);

        /* (c) Multi-dim SAFEARRAY spilling rgsabound into PAGE_NOACCESS */
        SAFEARRAY *sa_bnd = (SAFEARRAY *)(g_two_pages + 4096 - sizeof(SAFEARRAY));
        ((DWORD *)sa_bnd)[-1] = VT_I4;
        memset(sa_bnd, 0, sizeof(SAFEARRAY));
        sa_bnd->cDims = 4;
        sa_bnd->fFeatures = FADF_HAVEVARTYPE;
        sa_bnd->cbElements = 4;
        sa_bnd->pvData = g_nx_page;
        sa_bnd->rgsabound[0].cElements = 2;
        arg.parray = sa_bnd;
        ihr = proxy->lpVtbl->Invoke(proxy, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
        CHECK(FAILED(ihr), "orpc multi-dim boundary SAFEARRAY should fail cleanly (hr=0x%08lx)", (unsigned long)ihr);

        proxy->lpVtbl->Release(proxy);
    }
    CoUninitialize();
    SetEvent(a->done);
    return 0;
}

static void test_orpc_types(void)
{
    DummyDisp dd = { &g_dd_vtbl, 1 };
    IStream *stm = NULL;
    HRESULT hr = CoMarshalInterThreadInterfaceInStream(&IID_IDispatch, (IUnknown *)&dd, &stm);
    CHECK(SUCCEEDED(hr) && stm != NULL, "CoMarshalInterThreadInterfaceInStream hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !stm) return;

    struct orpc_thr_arg a = { stm, NULL, CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, orpc_mta_thread, &a, 0, NULL);
    CHECK(th != NULL, "create orpc thread");
    if (th) {
        MSG msg;
        while (MsgWaitForMultipleObjects(1, &a.done, FALSE, 5000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(a.done);
}

/* ================================================================== 3. winsqlite3 */
static char **g_sql_errmsg_slot = NULL;
static int WINAPI sql_abort_and_protect_cb(void *arg, int cols, char **vals, char **names)
{
    (void)arg; (void)cols; (void)vals; (void)names;
    DWORD old = 0;
    VirtualProtect(g_sql_errmsg_slot, 4096, PAGE_READONLY, &old);
    return 1; /* SQLITE_ABORT -> forces sqlite3_exec to write *errmsg */
}

static void test_winsqlite3(void)
{
    HMODULE h = LoadLibraryW(L"winsqlite3.dll");
    CHECK(h != NULL, "load winsqlite3.dll");
    if (!h) return;

    typedef int (WINAPI *pfn_open)(const char *, void **);
    typedef int (WINAPI *pfn_close)(void *);
    typedef int (WINAPI *pfn_exec)(void *, const char *, void *, void *, char **);
    typedef int (WINAPI *pfn_busy)(void *, void *, void *);
    typedef int (WINAPI *pfn_auth)(void *, void *, void *);
    typedef int (WINAPI *pfn_func)(void *, const char *, int, int, void *, void *, void *, void *);
    typedef int (WINAPI *pfn_coll)(void *, const char *, int, void *, void *);
    typedef int (WINAPI *pfn_mod)(void *, const char *, const void *, void *);
    typedef int (WINAPI *pfn_prep)(void *, const char *, int, void **, const char **);
    typedef int (WINAPI *pfn_bind_text)(void *, int, const char *, int, void *);
    typedef int (WINAPI *pfn_fin)(void *);
    typedef int (WINAPI *pfn_trace_v2)(void *, unsigned, void *, void *);
    typedef int (WINAPI *pfn_auto_ext)(void *);

    pfn_open      s_open = (pfn_open)GetProcAddress(h, "sqlite3_open");
    pfn_close     s_close = (pfn_close)GetProcAddress(h, "sqlite3_close");
    pfn_exec      s_exec = (pfn_exec)GetProcAddress(h, "sqlite3_exec");
    pfn_busy      s_busy = (pfn_busy)GetProcAddress(h, "sqlite3_busy_handler");
    pfn_auth      s_auth = (pfn_auth)GetProcAddress(h, "sqlite3_set_authorizer");
    pfn_func      s_func = (pfn_func)GetProcAddress(h, "sqlite3_create_function");
    pfn_coll      s_coll = (pfn_coll)GetProcAddress(h, "sqlite3_create_collation");
    pfn_mod       s_mod = (pfn_mod)GetProcAddress(h, "sqlite3_create_module");
    pfn_prep      s_prep = (pfn_prep)GetProcAddress(h, "sqlite3_prepare_v2");
    pfn_bind_text s_bind = (pfn_bind_text)GetProcAddress(h, "sqlite3_bind_text");
    pfn_fin       s_fin = (pfn_fin)GetProcAddress(h, "sqlite3_finalize");
    pfn_trace_v2  s_tv2 = (pfn_trace_v2)GetProcAddress(h, "sqlite3_trace_v2");
    pfn_auto_ext  s_auto = (pfn_auto_ext)GetProcAddress(h, "sqlite3_auto_extension");

    void *db = NULL;
    int rc = s_open(":memory:", &db);
    CHECK(rc == 0 && db != NULL, "sqlite3_open rc=%d", rc);
    if (rc != 0 || !db) return;

    /* (a) NX callbacks must be rejected with SQLITE_MISUSE (21) */
    CHECK(s_exec(db, "SELECT 1;", g_nx_page, NULL, NULL) == 21, "sqlite3_exec NX cb");
    CHECK(s_busy(db, g_nx_page, NULL) == 21, "sqlite3_busy_handler NX cb");
    CHECK(s_auth(db, g_nx_page, NULL) == 21, "sqlite3_set_authorizer NX cb");
    CHECK(s_func(db, "badfn", 1, 1, NULL, g_nx_page, NULL, NULL) == 21, "sqlite3_create_function NX cb");
    CHECK(s_coll(db, "badcoll", 1, NULL, g_nx_page) == 21, "sqlite3_create_collation NX cb");
    CHECK(s_tv2(db, 1, g_nx_page, NULL) == 21, "sqlite3_trace_v2 NX cb");
    CHECK(s_auto(g_nx_page) == 21, "sqlite3_auto_extension NX cb");

    /* Vtab module with NX xCreate */
    struct { int ver; void *fns[24]; } bad_mod;
    memset(&bad_mod, 0, sizeof bad_mod);
    bad_mod.ver = 1;
    bad_mod.fns[0] = g_nx_page;
    CHECK(s_mod(db, "badmod", &bad_mod, NULL) == 21, "sqlite3_create_module NX xCreate");

    /* bind_text with NX xDel */
    void *stmt = NULL;
    CHECK(s_prep(db, "SELECT ?1;", -1, &stmt, NULL) == 0 && stmt != NULL, "sqlite3_prepare_v2");
    if (stmt) {
        CHECK(s_bind(stmt, 1, "abc", 3, g_nx_page) == 21, "sqlite3_bind_text NX xDel");
        s_fin(stmt);
    }

    /* (b) Post-AppCall errmsg write protection during sqlite3_exec */
    char **err_page = (char **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(err_page != NULL, "alloc err_page");
    if (err_page) {
        *err_page = NULL;
        g_sql_errmsg_slot = err_page;
        rc = s_exec(db, "SELECT 1;", (void *)sql_abort_and_protect_cb, NULL, err_page);
        CHECK(rc == 21, "sqlite3_exec post-AppCall RO errmsg rc=%d", rc);
        VirtualFree(err_page, 0, MEM_RELEASE);
    }
    s_close(db);
}

/* ================================================================== 4. rtworkq */
typedef struct FakeAsyncResVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetState)(void *, IUnknown **);
    HRESULT (WINAPI *GetStatus)(void *);
    HRESULT (WINAPI *SetStatus)(void *, HRESULT);
    HRESULT (WINAPI *GetObject)(void *, IUnknown **);
    IUnknown *(WINAPI *GetStateNoAddRef)(void *);
} FakeAsyncResVtbl;

typedef struct FakeAsyncRes {
    FakeAsyncResVtbl *lpVtbl;
    LONG refs;
    IUnknown *real_obj;
    DWORD *taskid_page;
} FakeAsyncRes;

static HRESULT WINAPI far_qi(void *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI far_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeAsyncRes *)s)->refs); }
static ULONG WINAPI far_rel(void *s) { return (ULONG)InterlockedDecrement(&((FakeAsyncRes *)s)->refs); }
static HRESULT WINAPI far_gs(void *s, IUnknown **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI far_gst(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI far_sst(void *s, HRESULT hr) { (void)s; (void)hr; return S_OK; }
static HRESULT WINAPI far_go(void *s, IUnknown **o)
{
    FakeAsyncRes *f = (FakeAsyncRes *)s;
    DWORD old = 0;
    VirtualProtect(f->taskid_page, 4096, PAGE_READONLY, &old);
    f->real_obj->lpVtbl->AddRef(f->real_obj);
    *o = f->real_obj;
    return S_OK;
}
static IUnknown *WINAPI far_gsna(void *s) { (void)s; return NULL; }
static FakeAsyncResVtbl g_far_vtbl = { far_qi, far_ar, far_rel, far_gs, far_gst, far_sst, far_go, far_gsna };

typedef struct MmcssCbVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetParameters)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *Invoke)(void *, void *);
} MmcssCbVtbl;

typedef struct MmcssCb {
    MmcssCbVtbl *lpVtbl;
    LONG refs;
    HANDLE ev;
    void *res;
} MmcssCb;

static HRESULT WINAPI mcb_qi(void *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mcb_ar(void *s) { return (ULONG)InterlockedIncrement(&((MmcssCb *)s)->refs); }
static ULONG WINAPI mcb_rel(void *s) { return (ULONG)InterlockedDecrement(&((MmcssCb *)s)->refs); }
static HRESULT WINAPI mcb_gp(void *s, DWORD *f, DWORD *q) { (void)s; *f = 0; *q = 1; return S_OK; }
static HRESULT WINAPI mcb_inv(void *s, void *res)
{
    MmcssCb *c = (MmcssCb *)s;
    ((IUnknown *)res)->lpVtbl->AddRef((IUnknown *)res);
    c->res = res;
    SetEvent(c->ev);
    return S_OK;
}
static MmcssCbVtbl g_mcb_vtbl = { mcb_qi, mcb_ar, mcb_rel, mcb_gp, mcb_inv };

struct rtwq_av_ctx {
    HRESULT (WINAPI *alloc_q)(int, DWORD *);
    HRESULT (WINAPI *lock_sh)(const WCHAR *, LONG, DWORD *, DWORD *);
    const WCHAR *str;
    DWORD *taskid;
    DWORD *queue;
};
static void call_rtwq_aq(void *p) { struct rtwq_av_ctx *c = (struct rtwq_av_ctx *)p; c->alloc_q(0, c->queue); }
static void call_rtwq_lsh(void *p) { struct rtwq_av_ctx *c = (struct rtwq_av_ctx *)p; c->lock_sh(c->str, 0, c->taskid, c->queue); }

static void test_rtworkq(void)
{
    HMODULE h = LoadLibraryW(L"rtworkq.dll");
    CHECK(h != NULL, "load rtworkq.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *pfn_startup)(void);
    typedef HRESULT (WINAPI *pfn_shutdown)(void);
    typedef DWORD   (WINAPI *pfn_getplat)(void);
    typedef HRESULT (WINAPI *pfn_add_per)(void *, IUnknown *, DWORD *);
    typedef HRESULT (WINAPI *pfn_alloc_q)(int, DWORD *);
    typedef HRESULT (WINAPI *pfn_lock_sh)(const WCHAR *, LONG, DWORD *, DWORD *);
    typedef HRESULT (WINAPI *pfn_set_dl)(DWORD, LONGLONG, HANDLE *);
    typedef HRESULT (WINAPI *pfn_begin_mmcss)(DWORD, const WCHAR *, DWORD, LONG, void *, IUnknown *);
    typedef HRESULT (WINAPI *pfn_end_mmcss)(void *, DWORD *);
    typedef HRESULT (WINAPI *pfn_create_ar)(IUnknown *, void *, IUnknown *, void **);

    pfn_startup     r_start = (pfn_startup)GetProcAddress(h, "RtwqStartup");
    pfn_shutdown    r_shut = (pfn_shutdown)GetProcAddress(h, "RtwqShutdown");
    pfn_getplat     r_plat = (pfn_getplat)GetProcAddress(h, "RtwqGetPlatform");
    pfn_add_per     r_per = (pfn_add_per)GetProcAddress(h, "RtwqAddPeriodicCallback");
    pfn_alloc_q     r_aq = (pfn_alloc_q)GetProcAddress(h, "RtwqAllocateWorkQueue");
    pfn_lock_sh     r_lsh = (pfn_lock_sh)GetProcAddress(h, "RtwqLockSharedWorkQueue");
    pfn_set_dl      r_dl = (pfn_set_dl)GetProcAddress(h, "RtwqSetDeadline");
    pfn_begin_mmcss r_bm = (pfn_begin_mmcss)GetProcAddress(h, "RtwqBeginRegisterWorkQueueWithMMCSS");
    pfn_end_mmcss   r_em = (pfn_end_mmcss)GetProcAddress(h, "RtwqEndRegisterWorkQueueWithMMCSS");
    pfn_create_ar   r_car = (pfn_create_ar)GetProcAddress(h, "RtwqCreateAsyncResult");

    CHECK(r_plat && r_plat() == 2, "RtwqGetPlatform == 2");
    CHECK(SUCCEEDED(r_start()), "RtwqStartup");

    /* (a) NX periodic callback rejected with E_INVALIDARG */
    DWORD key = 0;
    HRESULT hr = r_per(g_nx_page, NULL, &key);
    CHECK(hr == E_INVALIDARG, "RtwqAddPeriodicCallback NX cb hr=0x%08lx", (unsigned long)hr);

    /* (b) Unprobed out-params / input strings (Win11 26100 sweep122: AllocateWorkQueue / LockSharedWorkQueue raise C0000005 on non-NULL bad ptrs, E_POINTER on NULL) */
    {
        struct rtwq_av_ctx av = { r_aq, r_lsh, NULL, NULL, (DWORD *)g_ro_page };
        struct seh_node sn = { 0, 0 };
        CHECK(r_aq(0, NULL) == E_POINTER, "RtwqAllocateWorkQueue NULL out");
        CHECK(seh_call(call_rtwq_aq, &av, &sn) == 1 && sn.code == STATUS_ACCESS_VIOLATION, "RtwqAllocateWorkQueue RO out -> C0000005");
        CHECK(r_dl(1, 1000, (HANDLE *)g_ro_page) == E_POINTER, "RtwqSetDeadline RO out");
        DWORD qid = 0;
        CHECK(r_lsh(NULL, 0, NULL, &qid) == E_POINTER, "RtwqLockSharedWorkQueue NULL str");
        av.str = (const WCHAR *)(g_two_pages + 4096); av.taskid = NULL; av.queue = &qid;
        sn.asked = 0; sn.code = 0;
        CHECK(seh_call(call_rtwq_lsh, &av, &sn) == 1 && sn.code == STATUS_ACCESS_VIOLATION, "RtwqLockSharedWorkQueue bad str -> C0000005");
        av.str = L"Audio"; av.taskid = (DWORD *)g_ro_page; av.queue = &qid;
        sn.asked = 0; sn.code = 0;
        CHECK(seh_call(call_rtwq_lsh, &av, &sn) == 1 && sn.code == STATUS_ACCESS_VIOLATION, "RtwqLockSharedWorkQueue RO taskid -> C0000005");
    }

    /* (c) AsyncResult TT_LEAF sanity */
    void *ar = NULL;
    if (r_car && SUCCEEDED(r_car(NULL, NULL, NULL, &ar)) && ar) {
        FakeAsyncResVtbl *vt = *(FakeAsyncResVtbl **)ar;
        CHECK(vt->AddRef(ar) == 2, "AsyncResult::AddRef");
        CHECK(vt->SetStatus(ar, S_FALSE) == S_OK, "AsyncResult::SetStatus");
        CHECK(vt->GetStatus(ar) == S_FALSE, "AsyncResult::GetStatus");
        CHECK(vt->GetStateNoAddRef(ar) == NULL, "AsyncResult::GetStateNoAddRef");
        vt->Release(ar);
        vt->Release(ar);
    }

    /* (d) Post-AppCall raw write in RtwqEndRegisterWorkQueueWithMMCSS */
    MmcssCb cb = { &g_mcb_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
    hr = r_bm(1, L"Audio", 0, 0, &cb, NULL);
    CHECK(SUCCEEDED(hr), "RtwqBeginRegisterWorkQueueWithMMCSS hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0 && cb.res) {
        FakeAsyncResVtbl *rvt = *(FakeAsyncResVtbl **)cb.res;
        IUnknown *mmcss_obj = NULL;
        if (SUCCEEDED(rvt->GetObject(cb.res, &mmcss_obj)) && mmcss_obj) {
            DWORD *tid_page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            FakeAsyncRes fake = { &g_far_vtbl, 1, mmcss_obj, tid_page };
            HRESULT ehr = r_em(&fake, tid_page);
            CHECK(ehr == E_POINTER, "RtwqEndRegisterWorkQueueWithMMCSS post-AppCall RO taskid hr=0x%08lx", (unsigned long)ehr);
            VirtualFree(tid_page, 0, MEM_RELEASE);
            mmcss_obj->lpVtbl->Release(mmcss_obj);
        }
        ((IUnknown *)cb.res)->lpVtbl->Release((IUnknown *)cb.res);
    }
    CloseHandle(cb.ev);

    r_shut();
}

/* ================================================================== 5. opcservices */
static const GUID kCLSID_OpcFactory  = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID kIID_IOpcFactory   = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

typedef struct OpcFactoryVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreatePackageRootUri)(void *, void **);
    HRESULT (WINAPI *CreatePartUri)(void *, const WCHAR *, void **);
    HRESULT (WINAPI *CreateStreamOnFile)(void *, const WCHAR *, DWORD, void *, DWORD, IStream **);
    HRESULT (WINAPI *CreatePackage)(void *, void **);
    HRESULT (WINAPI *ReadPackageFromStream)(void *, IStream *, DWORD, void **);
    HRESULT (WINAPI *WritePackageToStream)(void *, void *, DWORD, IStream *);
} OpcFactoryVtbl;

typedef struct OpcPkgVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPartSet)(void *, void **);
    HRESULT (WINAPI *GetRelationshipSet)(void *, void **);
} OpcPkgVtbl;

typedef struct OpcPartSetVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPart)(void *, void *, void **);
    HRESULT (WINAPI *CreatePart)(void *, void *, const WCHAR *, int32_t, void **);
} OpcPartSetVtbl;

typedef struct OpcPartVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetRelationshipSet)(void *, void **);
    HRESULT (WINAPI *GetContentStream)(void *, IStream **);
} OpcPartVtbl;

typedef struct OpcRelSetVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetRelationship)(void *, const WCHAR *, void **);
    HRESULT (WINAPI *CreateRelationship)(void *, const WCHAR *, const WCHAR *, void *, DWORD, void **);
    HRESULT (WINAPI *DeleteRelationship)(void *, const WCHAR *);
    HRESULT (WINAPI *RelationshipExists)(void *, const WCHAR *, BOOL *);
} OpcRelSetVtbl;

typedef struct OpcRelVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetId)(void *, WCHAR **);
    HRESULT (WINAPI *GetRelationshipType)(void *, WCHAR **);
    HRESULT (WINAPI *GetSourceUri)(void *, void **);
    HRESULT (WINAPI *GetTargetUri)(void *, void **);
} OpcRelVtbl;

/* Custom guest IStream that releases PartContentStream during CopyTo, and checks guest buffer address */
typedef struct OpcTestStream {
    IStreamVtbl *lpVtbl;
    LONG refs;
    IStream *drop_on_write;
    int saw_non_guest_ptr;
    int write_calls;
    uint8_t *zip_buf;
    ULONG zip_len;
    ULONG zip_pos;
    void **protect_on_eof;
} OpcTestStream;

static HRESULT WINAPI ots_qi(IStream *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ots_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((OpcTestStream *)s)->refs); }
static ULONG WINAPI ots_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((OpcTestStream *)s)->refs); }
static HRESULT WINAPI ots_rd(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    OpcTestStream *t = (OpcTestStream *)s;
    ULONG avail = t->zip_len - t->zip_pos;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, t->zip_buf + t->zip_pos, n);
    t->zip_pos += n;
    if (pcbRead) *pcbRead = n;
    if (n == 0 && t->protect_on_eof) {
        DWORD old = 0;
        VirtualProtect(t->protect_on_eof, 4096, PAGE_READONLY, &old);
        t->protect_on_eof = NULL;
    }
    return S_OK;
}
static HRESULT WINAPI ots_wr(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    OpcTestStream *t = (OpcTestStream *)s;
    t->write_calls++;
    if (cb && pv) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(pv, &mbi, sizeof mbi) || mbi.State != MEM_COMMIT)
            t->saw_non_guest_ptr = 1;
#ifndef __x86_64__
        if ((uintptr_t)pv >= 0x7FFE0000u)
            t->saw_non_guest_ptr = 1;
#endif
    }
    if (t->zip_buf && t->zip_pos + cb <= t->zip_len) {
        memcpy(t->zip_buf + t->zip_pos, pv, cb);
        t->zip_pos += cb;
    }
    if (t->drop_on_write) {
        IStream *d = t->drop_on_write;
        t->drop_on_write = NULL;
        d->lpVtbl->Release(d);
    }
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static IStreamVtbl g_ots_vtbl = { ots_qi, ots_ar, ots_rel, ots_rd, ots_wr, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };

/* Custom guest IUri for CreateRelationship SelfPin + post-AppCall RO out + GetTargetUri post-AppCall RO out */
typedef struct OpcFakeUriVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPropertyBSTR)(void *, DWORD, BSTR *, DWORD);
    HRESULT (WINAPI *GetPropertyLength)(void *, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *GetPropertyDWORD)(void *, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *HasProperty)(void *, DWORD, BOOL *);
} OpcFakeUriVtbl;

typedef struct OpcFakeUri {
    OpcFakeUriVtbl *lpVtbl;
    LONG refs;
    IUnknown *drop_in_hasprop;
    void **protect_in_hasprop;
    void **protect_in_addref;
} OpcFakeUri;

static HRESULT WINAPI ofu_qi(void *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ofu_ar(void *s)
{
    OpcFakeUri *u = (OpcFakeUri *)s;
    if (u->protect_in_addref) {
        DWORD old = 0;
        VirtualProtect(u->protect_in_addref, 4096, PAGE_READONLY, &old);
        u->protect_in_addref = NULL;
    }
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI ofu_rel(void *s) { return (ULONG)InterlockedDecrement(&((OpcFakeUri *)s)->refs); }
static HRESULT WINAPI ofu_gp1(void *s, DWORD p, BSTR *b, DWORD f) { (void)s; (void)p; (void)b; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ofu_gp2(void *s, DWORD p, DWORD *l, DWORD f) { (void)s; (void)p; (void)l; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ofu_gp3(void *s, DWORD p, DWORD *v, DWORD f) { (void)s; (void)p; (void)v; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ofu_hp(void *s, DWORD p, BOOL *has)
{
    (void)p;
    OpcFakeUri *u = (OpcFakeUri *)s;
    if (u->drop_in_hasprop) {
        IUnknown *d = u->drop_in_hasprop;
        u->drop_in_hasprop = NULL;
        d->lpVtbl->Release(d);
    }
    if (u->protect_in_hasprop) {
        DWORD old = 0;
        VirtualProtect(u->protect_in_hasprop, 4096, PAGE_READONLY, &old);
        u->protect_in_hasprop = NULL;
    }
    *has = FALSE;
    return S_OK;
}
static OpcFakeUriVtbl g_ofu_vtbl = { ofu_qi, ofu_ar, ofu_rel, ofu_gp1, ofu_gp2, ofu_gp3, ofu_hp };

static void test_opcservices(void)
{
    void *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance IOpcFactory hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;
    OpcFactoryVtbl *fvt = *(OpcFactoryVtbl **)fac;

    void *pkg = NULL;
    hr = fvt->CreatePackage(fac, &pkg);
    CHECK(SUCCEEDED(hr) && pkg != NULL, "CreatePackage hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !pkg) { fvt->Release(fac); return; }
    OpcPkgVtbl *pvt = *(OpcPkgVtbl **)pkg;

    /* (a) PartContentStream::CopyTo SelfPin UAF test */
    void *parts = NULL, *puri = NULL, *part = NULL;
    IStream *cstm = NULL;
    CHECK(SUCCEEDED(pvt->GetPartSet(pkg, &parts)), "GetPartSet");
    CHECK(SUCCEEDED(fvt->CreatePartUri(fac, L"/hello.txt", &puri)), "CreatePartUri");
    if (parts && puri) {
        OpcPartSetVtbl *psvt = *(OpcPartSetVtbl **)parts;
        CHECK(SUCCEEDED(psvt->CreatePart(parts, puri, L"text/plain", -1, &part)), "CreatePart");
        if (part) {
            OpcPartVtbl *ptvt = *(OpcPartVtbl **)part;
            CHECK(SUCCEEDED(ptvt->GetContentStream(part, &cstm)) && cstm, "GetContentStream");
            if (cstm) {
                const char data[6000] = "hello opc world";
                ULONG wr = 0;
                cstm->lpVtbl->Write(cstm, data, sizeof data, &wr);
                LARGE_INTEGER z = {{ 0, 0 }};
                cstm->lpVtbl->Seek(cstm, z, STREAM_SEEK_SET, NULL);
                OpcTestStream dst;
                memset(&dst, 0, sizeof dst);
                dst.lpVtbl = &g_ots_vtbl;
                dst.refs = 1;
                dst.drop_on_write = cstm; /* drops caller's last ref on 1st 4096B chunk, 2nd chunk would UAF */
                ULARGE_INTEGER cb = {{ sizeof data, 0 }}, r64 = {{ 0, 0 }}, w64 = {{ 0, 0 }};
                hr = cstm->lpVtbl->CopyTo(cstm, (IStream *)&dst, cb, &r64, &w64);
                CHECK(SUCCEEDED(hr) && w64.QuadPart == sizeof data, "PartContentStream::CopyTo SelfPin hr=0x%08lx w=%llu",
                      (unsigned long)hr, (unsigned long long)w64.QuadPart);
            }
            ptvt->Release(part);
        }
        ((IUnknown *)puri)->lpVtbl->Release((IUnknown *)puri);
        psvt->Release(parts);
    }

    /* (b) WritePackageToStream -> stream_write_all must pass guest-accessible buffer */
    uint8_t *zip_buf = (uint8_t *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    OpcTestStream wdst;
    memset(&wdst, 0, sizeof wdst);
    wdst.lpVtbl = &g_ots_vtbl;
    wdst.refs = 1;
    wdst.zip_buf = zip_buf;
    wdst.zip_len = 65536;
    hr = fvt->WritePackageToStream(fac, pkg, 0, (IStream *)&wdst);
    CHECK(SUCCEEDED(hr) && wdst.zip_pos > 22, "WritePackageToStream hr=0x%08lx bytes=%lu", (unsigned long)hr, (unsigned long)wdst.zip_pos);
    CHECK(wdst.saw_non_guest_ptr == 0, "stream_write_all passed non-guest/host-malloc buffer");

    /* (c) ReadPackageFromStream post-AppCall RO *package */
    void **pkg_out_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    OpcTestStream rsrc;
    memset(&rsrc, 0, sizeof rsrc);
    rsrc.lpVtbl = &g_ots_vtbl;
    rsrc.refs = 1;
    rsrc.zip_buf = zip_buf;
    rsrc.zip_len = wdst.zip_pos;
    rsrc.protect_on_eof = pkg_out_page;
    hr = fvt->ReadPackageFromStream(fac, (IStream *)&rsrc, 1 /* OPC_VALIDATE_ON_LOAD */, pkg_out_page);
    CHECK(hr == E_POINTER, "ReadPackageFromStream post-AppCall RO out hr=0x%08lx", (unsigned long)hr);
    VirtualFree(pkg_out_page, 0, MEM_RELEASE);
    VirtualFree(zip_buf, 0, MEM_RELEASE);

    /* (d) OpcRelationshipSet::CreateRelationship post-AppCall RO out + rollback + GetTargetUri post-AppCall RO out */
    void *relset = NULL;
    CHECK(SUCCEEDED(pvt->GetRelationshipSet(pkg, &relset)) && relset, "GetRelationshipSet");
    if (relset) {
        OpcRelSetVtbl *rsvt = *(OpcRelSetVtbl **)relset;
        void **rel_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        OpcFakeUri uri = { &g_ofu_vtbl, 1, NULL, rel_page, NULL };
        hr = rsvt->CreateRelationship(relset, L"R1", L"http://example.com/rel", &uri, 0, rel_page);
        CHECK(hr == E_POINTER, "CreateRelationship post-AppCall RO out hr=0x%08lx", (unsigned long)hr);
        BOOL exists = TRUE;
        CHECK(SUCCEEDED(rsvt->RelationshipExists(relset, L"R1", &exists)) && !exists,
              "CreateRelationship failed poke must roll back R1 (exists=%d)", (int)exists);
        CHECK(uri.refs == 1, "CreateRelationship rollback leaked IUri ref (refs=%ld)", (long)uri.refs);
        VirtualFree(rel_page, 0, MEM_RELEASE);

        /* Valid CreateRelationship then GetTargetUri post-AppCall RO out */
        void *rel = NULL;
        hr = rsvt->CreateRelationship(relset, L"R2", L"http://example.com/rel", &uri, 0, &rel);
        CHECK(SUCCEEDED(hr) && rel != NULL, "CreateRelationship R2 hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && rel) {
            OpcRelVtbl *rvt = *(OpcRelVtbl **)rel;
            void **tgt_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            uri.protect_in_addref = tgt_page;
            hr = rvt->GetTargetUri(rel, tgt_page);
            CHECK(hr == E_POINTER, "GetTargetUri post-AppCall RO out hr=0x%08lx", (unsigned long)hr);
            VirtualFree(tgt_page, 0, MEM_RELEASE);
            rvt->Release(rel);
        }
        rsvt->Release(relset);
    }

    pvt->Release(pkg);
    fvt->Release(fac);
}

/* ================================================================== 6. hnetcfg */
static const GUID kCLSID_NetFwPolicy2 = { 0xe2b3c97f, 0x6ae1, 0x41ac, { 0x81,0x7a,0xf6,0xf9,0x21,0x66,0xd7,0xdd } };
static const GUID kIID_INetFwPolicy2  = { 0x98325047, 0xc671, 0x4174, { 0x8d,0x81,0xde,0xfc,0xd3,0xf0,0x31,0x86 } };
static const GUID kCLSID_NetFwRule    = { 0x2c5bc43e, 0x3369, 0x4c33, { 0xab,0x0c,0xbe,0x94,0x69,0x67,0x7a,0xf4 } };
static const GUID kIID_INetFwRule     = { 0xaf230d27, 0xbaba, 0x4e42, { 0xac,0xed,0xf5,0x24,0xf2,0x2c,0xfc,0xe2 } };
static const GUID kCLSID_NetFwProducts= { 0xcc19079b, 0x8272, 0x4d73, { 0xbb,0x70,0xcd,0xb5,0x33,0x52,0x7b,0x61 } };
static const GUID kIID_INetFwProducts = { 0x39eb36e0, 0x2097, 0x40bd, { 0x8a,0xf2,0x63,0xa1,0x3b,0x52,0x53,0x62 } };
static const GUID kCLSID_UPnPNAT      = { 0xae1e00aa, 0x3fd5, 0x403c, { 0x8a,0x27,0x2b,0xbd,0xc3,0x0c,0xd0,0xe1 } };
static const GUID kIID_IUPnPNAT       = { 0xb171c812, 0xcc76, 0x485a, { 0x94,0xd8,0xb6,0xb3,0xa2,0x79,0x4e,0x99 } };

typedef struct FwPolicy2Vtbl {
    void *disp[7];
    void *m[11]; /* slots 7..17 */
    HRESULT (WINAPI *get_Rules)(void *, void **); /* slot 18 */
} FwPolicy2Vtbl;

typedef struct FwRulesVtbl {
    void *disp[7];
    HRESULT (WINAPI *get_Count)(void *, LONG *);
    HRESULT (WINAPI *Add)(void *, void *);
    HRESULT (WINAPI *Remove)(void *, BSTR);
    HRESULT (WINAPI *Item)(void *, BSTR, void **);
} FwRulesVtbl;

typedef struct FwRuleVtbl {
    void *disp[7];
    HRESULT (WINAPI *get_Name)(void *, BSTR *);
    HRESULT (WINAPI *put_Name)(void *, BSTR);
    void *skip[12];
    HRESULT (WINAPI *get_LocalAddresses)(void *, BSTR *);
    HRESULT (WINAPI *put_LocalAddresses)(void *, BSTR);
    void *skip2[6];
    HRESULT (WINAPI *get_Interfaces)(void *, VARIANT *);
    HRESULT (WINAPI *put_Interfaces)(void *, VARIANT);
} FwRuleVtbl;

typedef struct FwProductsVtbl {
    void *disp[7];
    HRESULT (WINAPI *get_Count)(void *, LONG *);
    HRESULT (WINAPI *Register)(void *, void *, IUnknown **);
} FwProductsVtbl;

typedef struct UpnpNatVtbl {
    void *disp[7];
    void *get_Static;
    void *get_Dynamic;
    HRESULT (WINAPI *get_NATEventManager)(void *, void **);
} UpnpNatVtbl;

typedef struct NatEvMgrVtbl {
    void *disp[7];
    HRESULT (WINAPI *put_ExternalIPAddressCallback)(void *, IUnknown *);
} NatEvMgrVtbl;

/* Fake IUnknown that drops INATEventManager on AddRef (SelfPin UAF test) or raises SEH */
typedef struct FwFakeUnk {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    IUnknown *drop_on_addref;
    int raise_on_addref;
} FwFakeUnk;

static HRESULT WINAPI ffu_qi(IUnknown *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ffu_ar(IUnknown *s)
{
    FwFakeUnk *u = (FwFakeUnk *)s;
    if (u->drop_on_addref) {
        IUnknown *d = u->drop_on_addref;
        u->drop_on_addref = NULL;
        d->lpVtbl->Release(d);
    }
    if (u->raise_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI ffu_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((FwFakeUnk *)s)->refs); }
static IUnknownVtbl g_ffu_vtbl = { ffu_qi, ffu_ar, ffu_rel };

/* Fake INetFwProduct whose get_RuleCategories write-protects *registration page */
typedef struct FakeFwProdVtbl {
    void *disp[7];
    HRESULT (WINAPI *get_RuleCategories)(void *, VARIANT *);
    void *put_RuleCategories;
    HRESULT (WINAPI *get_DisplayName)(void *, BSTR *);
} FakeFwProdVtbl;

typedef struct FakeFwProd {
    FakeFwProdVtbl *lpVtbl;
    LONG refs;
    IUnknown **reg_page;
} FakeFwProd;

static HRESULT WINAPI ffp_qi(void *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ffp_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeFwProd *)s)->refs); }
static ULONG WINAPI ffp_rel(void *s) { return (ULONG)InterlockedDecrement(&((FakeFwProd *)s)->refs); }
static HRESULT WINAPI ffp_get_cats(void *s, VARIANT *v)
{
    FakeFwProd *p = (FakeFwProd *)s;
    DWORD old = 0;
    VirtualProtect(p->reg_page, 4096, PAGE_READONLY, &old);
    VariantInit(v);
    return S_OK;
}
static HRESULT WINAPI ffp_get_name(void *s, BSTR *b)
{
    (void)s;
    *b = SysAllocString(L"TestProd");
    return S_OK;
}
static FakeFwProdVtbl g_ffp_vtbl = { { (void *)ffp_qi, (void *)ffp_ar, (void *)ffp_rel, NULL, NULL, NULL, NULL }, ffp_get_cats, NULL, ffp_get_name };

struct hnet_seh_ctx {
    void *rule;
    VARIANT v;
};
static void call_put_interfaces(void *p)
{
    struct hnet_seh_ctx *c = (struct hnet_seh_ctx *)p;
    FwRuleVtbl *vt = *(FwRuleVtbl **)c->rule;
    vt->put_Interfaces(c->rule, c->v);
}

static void test_hnetcfg(void)
{
    /* (a) Unprobed BSTR deref in FwRule & FwRules */
    void *pol = NULL, *rules = NULL, *rule = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &kIID_INetFwPolicy2, &pol);
    CHECK(SUCCEEDED(hr) && pol, "CoCreateInstance INetFwPolicy2 hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && pol) {
        FwPolicy2Vtbl *pvt = *(FwPolicy2Vtbl **)pol;
        hr = pvt->get_Rules(pol, &rules);
        CHECK(SUCCEEDED(hr) && rules, "get_Rules hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && rules) {
            FwRulesVtbl *rvt = *(FwRulesVtbl **)rules;
            hr = rvt->Remove(rules, (BSTR)(g_two_pages + 4096));
            CHECK(hr == E_INVALIDARG, "FwRules::Remove bad BSTR hr=0x%08lx", (unsigned long)hr);

            /* Bound FwRule::put_Name with bad BSTR must return E_INVALIDARG, not crash */
            void *tmp_rule = NULL, *bound_rule = NULL;
            if (SUCCEEDED(CoCreateInstance(&kCLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &kIID_INetFwRule, &tmp_rule)) && tmp_rule) {
                FwRuleVtbl *trvt = *(FwRuleVtbl **)tmp_rule;
                BSTR rname = SysAllocString(L"H16BoundRuleTest");
                if (rname && SUCCEEDED(trvt->put_Name(tmp_rule, rname)) && SUCCEEDED(rvt->Add(rules, tmp_rule))) {
                    hr = rvt->Item(rules, rname, &bound_rule);
                    CHECK(SUCCEEDED(hr) && bound_rule, "FwRules::Item bound rule hr=0x%08lx", (unsigned long)hr);
                    if (SUCCEEDED(hr) && bound_rule) {
                        FwRuleVtbl *brvt = *(FwRuleVtbl **)bound_rule;
                        hr = brvt->put_Name(bound_rule, (BSTR)(g_two_pages + 4096));
                        CHECK(hr == E_INVALIDARG, "bound FwRule::put_Name bad BSTR hr=0x%08lx", (unsigned long)hr);
                        ((IUnknown *)bound_rule)->lpVtbl->Release((IUnknown *)bound_rule);
                    }
                    rvt->Remove(rules, rname);
                }
                if (rname) SysFreeString(rname);
                ((IUnknown *)tmp_rule)->lpVtbl->Release((IUnknown *)tmp_rule);
            }
            ((IUnknown *)rules)->lpVtbl->Release((IUnknown *)rules);
        }
        ((IUnknown *)pol)->lpVtbl->Release((IUnknown *)pol);
    }

    hr = CoCreateInstance(&kCLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &kIID_INetFwRule, &rule);
    CHECK(SUCCEEDED(hr) && rule, "CoCreateInstance INetFwRule hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && rule) {
        FwRuleVtbl *rvt = *(FwRuleVtbl **)rule;
        CHECK(rvt->put_Name(rule, (BSTR)(g_two_pages + 4096)) == E_INVALIDARG, "FwRule::put_Name bad BSTR");
        CHECK(rvt->put_LocalAddresses(rule, (BSTR)(g_two_pages + 4096)) == E_INVALIDARG, "FwRule::put_LocalAddresses bad BSTR");

        /* SIB-H16CB-31: SEH unwind out of put_Interfaces -> OwnedVariant */
        FwFakeUnk bad_u = { &g_ffu_vtbl, 1, NULL, 1 };
        struct hnet_seh_ctx sctx;
        sctx.rule = rule;
        VariantInit(&sctx.v);
        sctx.v.vt = VT_UNKNOWN;
        sctx.v.punkVal = (IUnknown *)&bad_u;
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_put_interfaces, &sctx, &n);
        CHECK(caught == 1 && n.code == TEST_SEH_CODE, "FwRule::put_Interfaces SEH caught=%d code=0x%lx", caught, (unsigned long)n.code);
        ((IUnknown *)rule)->lpVtbl->Release((IUnknown *)rule);
    }

    /* (b) FwProducts::Register post-AppCall RO *registration -> E_POINTER and 0 leaked entries */
    void *prods = NULL;
    hr = CoCreateInstance(&kCLSID_NetFwProducts, NULL, CLSCTX_INPROC_SERVER, &kIID_INetFwProducts, &prods);
    CHECK(SUCCEEDED(hr) && prods, "CoCreateInstance INetFwProducts hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && prods) {
        FwProductsVtbl *pvt = *(FwProductsVtbl **)prods;
        LONG before = -1, after = -1;
        pvt->get_Count(prods, &before);
        IUnknown **reg_page = (IUnknown **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        FakeFwProd fp = { &g_ffp_vtbl, 1, reg_page };
        hr = pvt->Register(prods, &fp, reg_page);
        CHECK(hr == E_POINTER, "FwProducts::Register post-AppCall RO out hr=0x%08lx", (unsigned long)hr);
        pvt->get_Count(prods, &after);
        CHECK(after == before, "FwProducts::Register rollback count before=%ld after=%ld", (long)before, (long)after);
        VirtualFree(reg_page, 0, MEM_RELEASE);
        ((IUnknown *)prods)->lpVtbl->Release((IUnknown *)prods);
    }

    /* (c) NATEventManager::replace SelfPin UAF test */
    void *nat = NULL, *em = NULL;
    hr = CoCreateInstance(&kCLSID_UPnPNAT, NULL, CLSCTX_INPROC_SERVER, &kIID_IUPnPNAT, &nat);
    CHECK(SUCCEEDED(hr) && nat, "CoCreateInstance IUPnPNAT hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && nat) {
        UpnpNatVtbl *nvt = *(UpnpNatVtbl **)nat;
        hr = nvt->get_NATEventManager(nat, &em);
        CHECK(SUCCEEDED(hr) && em, "get_NATEventManager hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && em) {
            NatEvMgrVtbl *evt = *(NatEvMgrVtbl **)em;
            FwFakeUnk cb = { &g_ffu_vtbl, 1, (IUnknown *)em, 0 }; /* drops last caller ref on em during AddRef */
            hr = evt->put_ExternalIPAddressCallback(em, (IUnknown *)&cb);
            CHECK(SUCCEEDED(hr), "NATEventManager SelfPin hr=0x%08lx", (unsigned long)hr);
            CHECK(cb.refs == 1, "NATEventManager freed cleanly after SelfPin release (cb.refs=%ld)", (long)cb.refs);
        }
        ((IUnknown *)nat)->lpVtbl->Release((IUnknown *)nat);
    }
}

/* ================================================================== 7. taskschd */
static const GUID kCLSID_TaskScheduler = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd,0x3e,0x73,0xe6,0x15,0x45,0x72,0xdd } };
static const GUID kIID_ITaskService    = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96,0x97,0x20,0xcc,0x3f,0xd4,0x0f,0x85 } };

typedef struct TaskSvcVtbl {
    IDispatchVtbl d;
    HRESULT (WINAPI *GetFolder)(void *, BSTR, void **);
    HRESULT (WINAPI *GetRunningTasks)(void *, LONG, void **);
    HRESULT (WINAPI *NewTask)(void *, DWORD, void **);
} TaskSvcVtbl;

typedef struct TaskDefVtbl {
    IDispatchVtbl d;
    HRESULT (WINAPI *get_RegistrationInfo)(void *, void **);
    HRESULT (WINAPI *put_RegistrationInfo)(void *, void *);
    HRESULT (WINAPI *get_Triggers)(void *, void **);
} TaskDefVtbl;

typedef struct TrigCollVtbl {
    IDispatchVtbl d;
    HRESULT (WINAPI *get_Count)(void *, LONG *);
    HRESULT (WINAPI *get_Item)(void *, LONG, IDispatch **);
    HRESULT (WINAPI *get__NewEnum)(void *, IUnknown **);
    HRESULT (WINAPI *Create)(void *, int, IDispatch **);
} TrigCollVtbl;

static void test_taskschd(void)
{
    void *svc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &kIID_ITaskService, &svc);
    CHECK(SUCCEEDED(hr) && svc, "CoCreateInstance ITaskService hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !svc) return;
    TaskSvcVtbl *svt = *(TaskSvcVtbl **)svc;

    /* (a) Disp unprobed n/out/iid */
    CHECK(svt->d.GetTypeInfoCount((IDispatch *)svc, (UINT *)g_ro_page) == E_POINTER, "Disp::GetTypeInfoCount RO");
    CHECK(svt->d.GetTypeInfo((IDispatch *)svc, 0, 0, (ITypeInfo **)g_ro_page) == E_POINTER, "Disp::GetTypeInfo RO");
    DISPID dispid = 0;
    LPOLESTR nm = (LPOLESTR)L"NewTask";
    CHECK(svt->d.GetIDsOfNames((IDispatch *)svc, (REFIID)(g_two_pages + 4096), &nm, 1, 0, &dispid) == E_POINTER,
          "Disp::GetIDsOfNames bad iid");
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    CHECK(svt->d.Invoke((IDispatch *)svc, 1, (REFIID)(g_two_pages + 4096), 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL) == E_POINTER,
          "Disp::Invoke bad iid");

    /* (b) EnumVariant unprobed v/got/out */
    void *td = NULL, *tc = NULL;
    CHECK(SUCCEEDED(svt->NewTask(svc, 0, &td)) && td, "NewTask");
    if (td) {
        TaskDefVtbl *tdvt = *(TaskDefVtbl **)td;
        CHECK(SUCCEEDED(tdvt->get_Triggers(td, &tc)) && tc, "get_Triggers");
        if (tc) {
            TrigCollVtbl *tcvt = *(TrigCollVtbl **)tc;
            IDispatch *trig = NULL;
            CHECK(SUCCEEDED(tcvt->Create(tc, 1 /* TT_TIME */, &trig)) && trig, "TriggerCollection::Create");
            if (trig) trig->lpVtbl->Release(trig);
            IUnknown *enu = NULL;
            CHECK(SUCCEEDED(tcvt->get__NewEnum(tc, &enu)) && enu, "TriggerCollection::get__NewEnum");
            if (enu) {
                IEnumVARIANT *ev = NULL;
                CHECK(SUCCEEDED(enu->lpVtbl->QueryInterface(enu, &IID_IEnumVARIANT, (void **)&ev)) && ev, "QI IEnumVARIANT");
                if (ev) {
                    ULONG got = 0;
                    CHECK(ev->lpVtbl->Next(ev, 1, (VARIANT *)g_ro_page, &got) == E_POINTER, "EnumVariant::Next RO v");
                    VARIANT v; VariantInit(&v);
                    CHECK(ev->lpVtbl->Next(ev, 1, &v, (ULONG *)g_ro_page) == E_POINTER, "EnumVariant::Next RO got");
                    CHECK(ev->lpVtbl->Clone(ev, (IEnumVARIANT **)g_ro_page) == E_POINTER, "EnumVariant::Clone RO out");
                    ev->lpVtbl->Release(ev);
                }
                enu->lpVtbl->Release(enu);
            }
            ((IUnknown *)tc)->lpVtbl->Release((IUnknown *)tc);
        }
        ((IUnknown *)td)->lpVtbl->Release((IUnknown *)td);
    }
    ((IUnknown *)svc)->lpVtbl->Release((IUnknown *)svc);
}

/* ================================================================== 8. hlink */
static const GUID kCLSID_StdHlinkBrowseCtx = { 0x79EAC9D1, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IHlinkBrowseContext = { 0x79EAC9C7, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IHlink              = { 0x79EAC9C3, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };

typedef struct HlBcVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Register)(void *, DWORD, IUnknown *, IMoniker *, DWORD *);
    HRESULT (WINAPI *GetObject)(void *, IMoniker *, BOOL, IUnknown **);
    HRESULT (WINAPI *Revoke)(void *, DWORD);
} HlBcVtbl;

typedef struct HlFakeUnk {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    IUnknown *drop_bc;
    DWORD *reg_page;
} HlFakeUnk;

static HRESULT WINAPI hfu_qi(IUnknown *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI hfu_ar(IUnknown *s)
{
    HlFakeUnk *u = (HlFakeUnk *)s;
    if (u->drop_bc) {
        IUnknown *d = u->drop_bc;
        u->drop_bc = NULL;
        d->lpVtbl->Release(d);
    }
    if (u->reg_page) {
        DWORD old = 0;
        VirtualProtect(u->reg_page, 4096, PAGE_READONLY, &old);
        u->reg_page = NULL;
    }
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI hfu_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((HlFakeUnk *)s)->refs); }
static IUnknownVtbl g_hfu_vtbl = { hfu_qi, hfu_ar, hfu_rel };

typedef struct HlFakeMk {
    void **lpVtbl;
    LONG refs;
    IUnknown **out_page;
} HlFakeMk;

static HRESULT WINAPI hfm_qi(void *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI hfm_ar(void *s) { return (ULONG)InterlockedIncrement(&((HlFakeMk *)s)->refs); }
static ULONG WINAPI hfm_rel(void *s) { return (ULONG)InterlockedDecrement(&((HlFakeMk *)s)->refs); }
static HRESULT WINAPI hfm_iseq(void *s, IMoniker *other)
{
    (void)other;
    HlFakeMk *m = (HlFakeMk *)s;
    if (m->out_page) {
        DWORD old = 0;
        VirtualProtect(m->out_page, 4096, PAGE_READONLY, &old);
        m->out_page = NULL;
    }
    return S_OK;
}
static void *g_hfm_vtbl_good[16] = { (void *)hfm_qi, (void *)hfm_ar, (void *)hfm_rel, NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL, (void *)hfm_iseq, NULL, NULL };
static void *g_hfm_vtbl_nx[16]   = { (void *)hfm_qi, (void *)hfm_ar, (void *)hfm_rel, NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL, NULL, NULL, NULL };

/* Custom IHlink for HlinkClone post-AppCall riid & ppvObj protection */
typedef struct HlFakeLink {
    void **lpVtbl;
    LONG refs;
    GUID *riid_page;
    void **ppv_page;
} HlFakeLink;

static HRESULT WINAPI hfl_qi(void *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI hfl_ar(void *s) { return (ULONG)InterlockedIncrement(&((HlFakeLink *)s)->refs); }
static ULONG WINAPI hfl_rel(void *s) { return (ULONG)InterlockedDecrement(&((HlFakeLink *)s)->refs); }
static HRESULT WINAPI hfl_gmr(void *s, DWORD w, IMoniker **mk, WCHAR **loc) { (void)s; (void)w; *mk = NULL; *loc = NULL; return S_OK; }
static HRESULT WINAPI hfl_gfn(void *s, DWORD f, WCHAR **fn)
{
    (void)f;
    HlFakeLink *l = (HlFakeLink *)s;
    DWORD old = 0;
    if (l->riid_page) { VirtualProtect(l->riid_page, 4096, PAGE_NOACCESS, &old); l->riid_page = NULL; }
    if (l->ppv_page)  { VirtualProtect(l->ppv_page, 4096, PAGE_READONLY, &old);  l->ppv_page = NULL; }
    *fn = NULL;
    return S_OK;
}
static HRESULT WINAPI hfl_gtfn(void *s, WCHAR **p) { (void)s; *p = NULL; return S_OK; }
static HRESULT WINAPI hfl_gap(void *s, WCHAR **p)  { (void)s; *p = NULL; return S_OK; }
static void *g_hfl_vtbl[18] = {
    (void *)hfl_qi, (void *)hfl_ar, (void *)hfl_rel,
    NULL, NULL, NULL, (void *)hfl_gmr,
    NULL, NULL, NULL, (void *)hfl_gfn,
    NULL, (void *)hfl_gtfn, NULL, NULL, NULL, (void *)hfl_gap, NULL
};

static void test_hlink(void)
{
    void *bc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_StdHlinkBrowseCtx, NULL, CLSCTX_INPROC_SERVER, &kIID_IHlinkBrowseContext, &bc);
    CHECK(SUCCEEDED(hr) && bc, "CoCreateInstance IHlinkBrowseContext hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && bc) {
        HlBcVtbl *vt = *(HlBcVtbl **)bc;

        /* (a) Register SelfPin + post-AppCall RO pdwRegister */
        DWORD *reg_page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        HlFakeUnk u1 = { &g_hfu_vtbl, 1, (IUnknown *)bc, reg_page };
        HlFakeMk m1 = { g_hfm_vtbl_good, 1, NULL };
        vt->AddRef(bc); /* keep 1 extra ref so we can check bc still works after u1 drops 1 */
        hr = vt->Register(bc, 0, (IUnknown *)&u1, (IMoniker *)&m1, reg_page);
        CHECK(hr == E_POINTER, "BrowseContext::Register post-AppCall RO out hr=0x%08lx", (unsigned long)hr);
        CHECK(u1.refs == 1 && m1.refs == 1, "BrowseContext::Register rollback refs u1=%ld m1=%ld", (long)u1.refs, (long)m1.refs);
        VirtualFree(reg_page, 0, MEM_RELEASE);

        /* (b) GetObject with NX IsEqual vtable slot -> skipped safely; and good IsEqual with post-AppCall RO ppiunk */
        g_hfm_vtbl_nx[13] = g_nx_page;
        HlFakeUnk u2 = { &g_hfu_vtbl, 1, NULL, NULL };
        HlFakeMk m_nx = { g_hfm_vtbl_nx, 1, NULL };
        DWORD c_nx = 0, c_ok = 0;
        CHECK(SUCCEEDED(vt->Register(bc, 0, (IUnknown *)&u2, (IMoniker *)&m_nx, &c_nx)), "Register m_nx");
        IUnknown *got = (IUnknown *)0x1;
        hr = vt->GetObject(bc, (IMoniker *)&m1, FALSE, &got);
        CHECK(hr == (HRESULT)0x800401E3 && got == NULL, "GetObject skips NX IsEqual slot hr=0x%08lx", (unsigned long)hr);

        IUnknown **out_page = (IUnknown **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        m1.out_page = out_page;
        CHECK(SUCCEEDED(vt->Register(bc, 0, (IUnknown *)&u2, (IMoniker *)&m1, &c_ok)), "Register m1");
        hr = vt->GetObject(bc, (IMoniker *)&m1, FALSE, out_page);
        CHECK(hr == E_POINTER, "GetObject post-AppCall RO ppiunk hr=0x%08lx", (unsigned long)hr);
        VirtualFree(out_page, 0, MEM_RELEASE);
        vt->Revoke(bc, c_nx);
        vt->Revoke(bc, c_ok);
        vt->Release(bc);
    }

    /* (c) HlinkClone post-AppCall NOACCESS riid + RO ppvObj */
    HMODULE hhl = LoadLibraryW(L"hlink.dll");
    CHECK(hhl != NULL, "load hlink.dll");
    if (hhl) {
        typedef HRESULT (WINAPI *pfn_HlinkClone)(void *, REFIID, void *, DWORD, void **);
        pfn_HlinkClone pClone = (pfn_HlinkClone)GetProcAddress(hhl, "HlinkClone");
        CHECK(pClone != NULL, "GetProcAddress HlinkClone");
        if (pClone) {
            GUID *riid_page = (GUID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            void **ppv_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            *riid_page = kIID_IHlink;
            *ppv_page = NULL;
            HlFakeLink fl = { g_hfl_vtbl, 1, riid_page, ppv_page };
            hr = pClone(&fl, riid_page, NULL, 0, ppv_page);
            CHECK(hr == E_POINTER, "HlinkClone post-AppCall NOACCESS riid + RO ppvObj hr=0x%08lx", (unsigned long)hr);
            VirtualFree(riid_page, 0, MEM_RELEASE);
            VirtualFree(ppv_page, 0, MEM_RELEASE);
        }
    }
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    g_two_pages = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_ro_page   = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_nx_page   = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old = 0;
    VirtualProtect(g_two_pages + 4096, 4096, PAGE_NOACCESS, &old);

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    if (!only || strcmp(only, "usrmarshal") == 0) test_usrmarshal();
    if (!only || strcmp(only, "orpc") == 0)       test_orpc_types();
    if (!only || strcmp(only, "sqlite") == 0)     test_winsqlite3();
    if (!only || strcmp(only, "rtworkq") == 0)    test_rtworkq();
    if (!only || strcmp(only, "opc") == 0)        test_opcservices();
    if (!only || strcmp(only, "hnetcfg") == 0)    test_hnetcfg();
    if (!only || strcmp(only, "taskschd") == 0)   test_taskschd();
    if (!only || strcmp(only, "hlink") == 0)      test_hlink();

    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H16NOP_COM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16NOP_COM_1440 OK\n");
    return 0;
}
