/*
 * Bug Hunt 91 P2 H91-DLK-13 Batch 3 regression test:
 *   - com_runtime.cpp: RunningObjectTable::GetObject/IsRunning/GetTimeOfLastChange & GetActiveObject
 *                      boxed comp/c across rot_get / com_release_safe SEH unwind
 *   - shell_ext.cpp:   AccWindow::accHitTest & AccEnumVariantTearOff::Next
 *                      boxed kids/staged across WM_GETOBJECT SEH unwind
 *   - dplay.cpp:       dp4_enum_sessions_impl swap-cleared pw_u16/pkt across callback SEH unwind
 *   - activeds.cpp:    ADsOpenObject / ADsGetObject sanity + XMM6-15 preservation
 *   - x64 XMM6-15 callee-saved preservation across touched APIs
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0, g_fail = 0;
static volatile const char *g_stage = "init";

#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d [%s]: %s: " fmt "\n", __LINE__, g_stage, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static DWORD WINAPI watchdog_thread(void *arg)
{
    (void)arg;
    Sleep(15000);
    fprintf(stderr, "WATCHDOG TIMEOUT at stage=%s (pass=%ld fail=%ld)\n",
            g_stage, (long)g_pass, (long)g_fail);
    fflush(stderr);
    ExitProcess(99);
}

/* ---- Cross-arch real SEH helper ---- */
#define H91_SEH_CODE 0xE0009113u

struct seh_ctx {
    DWORD code;
};

#ifdef __x86_64__
extern int h91_seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char h91_seh_call_land[];
__asm__(
    ".text\n.globl h91_seh_call\n.def h91_seh_call; .scl 2; .type 32; .endef\n.seh_proc h91_seh_call\nh91_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h91_seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h91_seh_call_land\nh91_seh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h91_seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, h91_seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}

typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x9113000012345606ULL, 0xaaaaaaa000000006ULL },
    { 0x9113000012345607ULL, 0xbbbbbbb000000007ULL },
    { 0x9113000012345608ULL, 0xccccccc000000008ULL },
    { 0x9113000012345609ULL, 0xddddddd000000009ULL },
    { 0x911300001234560aULL, 0xeeeeeee00000000aULL },
    { 0x911300001234560bULL, 0xfffffff00000000bULL },
    { 0x911300001234560cULL, 0x123456700000000cULL },
    { 0x911300001234560dULL, 0x234567800000000dULL },
    { 0x911300001234560eULL, 0x345678900000000eULL },
    { 0x911300001234560fULL, 0x456789a00000000fULL },
};
static xmm128_t g_xmm_saved[10];
static __attribute__((noinline)) void xmm_seed_and_save(void)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(g_xmm_saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int xmm_check_preserved(void)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(g_xmm_saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
static __attribute__((noinline, optimize("O0"))) int xmm_run_checked(void (*fn)(void *), void *arg)
{
    xmm_seed_and_save();
    fn(arg);
    return xmm_check_preserved();
}
#else
struct h91_seh_frame32 {
    struct h91_seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl h91_seh_call_handler(
    EXCEPTION_RECORD *r, struct h91_seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h91_seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    struct h91_seh_frame32 f;
    int caught = 0;
    f.handler = (void *)h91_seh_call_handler;
    f.ctx = ctx;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.prev));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    if (setjmp(f.jb) == 0) {
        fn(arg);
    } else {
        caught = 1;
    }
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.prev) : "memory");
    return caught;
}
static int xmm_run_checked(void (*fn)(void *), void *arg) { fn(arg); return 1; }
#endif

/* ================================================================ 1. ROT::GetObject & GetActiveObject */

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int throw_addref;
    int throw_release;
    void *protect_page;
} RotObj;

static HRESULT WINAPI rot_obj_qi(IUnknown *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        RotObj *o = (RotObj *)self;
        InterlockedIncrement(&o->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG WINAPI rot_obj_addref(IUnknown *self)
{
    RotObj *o = (RotObj *)self;
    if (o->throw_addref)
        RaiseException(H91_SEH_CODE, 0, 0, NULL);
    ULONG r = (ULONG)InterlockedIncrement(&o->refs);
    if (o->protect_page) {
        DWORD old = 0;
        VirtualProtect(o->protect_page, 4096, PAGE_READONLY, &old);
    }
    return r;
}

static ULONG WINAPI rot_obj_release(IUnknown *self)
{
    RotObj *o = (RotObj *)self;
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (o->throw_release)
        RaiseException(H91_SEH_CODE, 0, 0, NULL);
    return r;
}

static const IUnknownVtbl g_rot_obj_vtbl = {
    rot_obj_qi,
    rot_obj_addref,
    rot_obj_release
};

struct rot_get_ctx {
    IRunningObjectTable *rot;
    IMoniker *mk;
    const GUID *clsid;
    IUnknown **out;
    HRESULT hr;
};

static void call_rot_get_object(void *vp)
{
    struct rot_get_ctx *c = (struct rot_get_ctx *)vp;
    c->hr = IRunningObjectTable_GetObject(c->rot, c->mk, c->out);
}

static void call_get_active_object(void *vp)
{
    struct rot_get_ctx *c = (struct rot_get_ctx *)vp;
    c->hr = GetActiveObject(c->clsid, NULL, c->out);
}

struct rot_reg_ctx {
    IRunningObjectTable *rot;
    IUnknown *obj;
    IMoniker *mk;
    const GUID *clsid;
    DWORD cookie;
    HRESULT hr;
};

static void call_rot_register(void *vp)
{
    struct rot_reg_ctx *c = (struct rot_reg_ctx *)vp;
    c->hr = IRunningObjectTable_Register(c->rot, 0, c->obj, c->mk, &c->cookie);
}

static void call_register_active_object(void *vp)
{
    struct rot_reg_ctx *c = (struct rot_reg_ctx *)vp;
    c->hr = RegisterActiveObject(c->obj, c->clsid, ACTIVEOBJECT_WEAK, &c->cookie);
}

static void test_rot_and_active_object(void)
{
    g_stage = "rot_get_object";
    IRunningObjectTable *rot = NULL;
    HRESULT hr = GetRunningObjectTable(0, &rot);
    CHECK(hr == S_OK && rot != NULL, "GetRunningObjectTable hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !rot) return;

    IMoniker *mk = NULL;
    hr = CreateItemMoniker(L"!", L"H91_P2_DLK3_TEST_ITEM_MONIKER_LONG_NAME_1440", &mk);
    CHECK(hr == S_OK && mk != NULL, "CreateItemMoniker hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !mk) { IRunningObjectTable_Release(rot); return; }

    RotObj obj = { &g_rot_obj_vtbl, 1, 0, 0, NULL };

    /* SEH unwind inside rot_register -> obj->AddRef() (boxed comp via pointer) */
    obj.throw_addref = 1;
    for (int i = 0; i < 8; i++) {
        struct rot_reg_ctx rctx = { rot, (IUnknown *)&obj, mk, NULL, 0, E_FAIL };
        struct seh_ctx sctx = { 0 };
        int caught = h91_seh_call(call_rot_register, &rctx, &sctx);
        CHECK(caught == 1 && sctx.code == H91_SEH_CODE, "ROT::Register AddRef SEH iter %d caught=%d code=0x%lx", i, caught, (unsigned long)sctx.code);
    }
    obj.throw_addref = 0;
    CHECK(obj.refs == 1, "ROT::Register SEH ref balance %ld != 1", (long)obj.refs);

    DWORD cookie = 0;
    hr = IRunningObjectTable_Register(rot, 0, (IUnknown *)&obj, mk, &cookie);
    CHECK(hr == S_OK && cookie != 0, "ROT::Register hr=0x%lx cookie=%lu", (unsigned long)hr, (unsigned long)cookie);
    LONG base_refs = obj.refs;

    /* Normal ROT::GetObject + XMM6-15 check */
    IUnknown *got = NULL;
    {
        struct rot_get_ctx ctx = { rot, mk, NULL, &got, E_FAIL };
        CHECK(xmm_run_checked(call_rot_get_object, &ctx), "XMM6-15 clobbered by ROT::GetObject");
        hr = ctx.hr;
    }
    CHECK(hr == S_OK && got == (IUnknown *)&obj, "ROT::GetObject hr=0x%lx", (unsigned long)hr);
    if (got) IUnknown_Release(got);
    CHECK(obj.refs == base_refs, "ROT::GetObject normal ref balance %ld != %ld", (long)obj.refs, (long)base_refs);

    /* SEH unwind inside rot_get -> obj->AddRef() */
    obj.throw_addref = 1;
    for (int i = 0; i < 16; i++) {
        IUnknown *out_u = NULL;
        struct rot_get_ctx ctx = { rot, mk, NULL, &out_u, E_FAIL };
        struct seh_ctx sctx = { 0 };
        int caught = h91_seh_call(call_rot_get_object, &ctx, &sctx);
        CHECK(caught == 1 && sctx.code == H91_SEH_CODE, "ROT::GetObject AddRef SEH iter %d caught=%d code=0x%lx", i, caught, (unsigned long)sctx.code);
    }
    obj.throw_addref = 0;
    CHECK(obj.refs == base_refs, "ROT::GetObject AddRef SEH ref balance %ld != %ld", (long)obj.refs, (long)base_refs);

    /* SEH unwind inside com_release_safe(got) when out becomes read-only after com_clear */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc failed");
    if (page) {
        obj.protect_page = page;
        obj.throw_release = 1;
        for (int i = 0; i < 8; i++) {
            DWORD old = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &old);
            struct rot_get_ctx ctx = { rot, mk, NULL, (IUnknown **)page, E_FAIL };
            struct seh_ctx sctx = { 0 };
            int caught = h91_seh_call(call_rot_get_object, &ctx, &sctx);
            CHECK(caught == 1 && sctx.code == H91_SEH_CODE, "ROT::GetObject Release SEH iter %d caught=%d code=0x%lx", i, caught, (unsigned long)sctx.code);
        }
        obj.protect_page = NULL;
        obj.throw_release = 0;
        CHECK(obj.refs == base_refs, "ROT::GetObject Release SEH ref balance %ld != %ld", (long)obj.refs, (long)base_refs);
    }

    /* Post-SEH sanity check */
    got = NULL;
    hr = IRunningObjectTable_GetObject(rot, mk, &got);
    CHECK(hr == S_OK && got == (IUnknown *)&obj, "ROT::GetObject post-SEH hr=0x%lx", (unsigned long)hr);
    if (got) IUnknown_Release(got);
    hr = IRunningObjectTable_Revoke(rot, cookie);
    CHECK(hr == S_OK, "ROT::Revoke hr=0x%lx", (unsigned long)hr);
    CHECK(obj.refs == 1, "ROT::Revoke ref balance %ld != 1", (long)obj.refs);

    /* GetActiveObject SEH unwind */
    g_stage = "get_active_object";
    static const GUID kClsid = { 0x9113a001, 0x1440, 0x4b91, { 0x81,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
    /* SEH unwind inside RegisterActiveObject -> rot_register -> obj->AddRef() */
    obj.throw_addref = 1;
    for (int i = 0; i < 8; i++) {
        struct rot_reg_ctx rctx = { NULL, (IUnknown *)&obj, NULL, &kClsid, 0, E_FAIL };
        struct seh_ctx sctx = { 0 };
        int caught = h91_seh_call(call_register_active_object, &rctx, &sctx);
        CHECK(caught == 1 && sctx.code == H91_SEH_CODE, "RegisterActiveObject AddRef SEH iter %d caught=%d", i, caught);
    }
    obj.throw_addref = 0;
    CHECK(obj.refs == 1, "RegisterActiveObject SEH ref balance %ld != 1", (long)obj.refs);

    DWORD reg_id = 0;
    hr = RegisterActiveObject((IUnknown *)&obj, &kClsid, ACTIVEOBJECT_WEAK, &reg_id);
    CHECK(hr == S_OK && reg_id != 0, "RegisterActiveObject hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK && reg_id != 0) {
        LONG ao_base = obj.refs;
        got = NULL;
        {
            struct rot_get_ctx ctx = { NULL, NULL, &kClsid, &got, E_FAIL };
            CHECK(xmm_run_checked(call_get_active_object, &ctx), "XMM6-15 clobbered by GetActiveObject");
            hr = ctx.hr;
        }
        CHECK(hr == S_OK && got == (IUnknown *)&obj, "GetActiveObject hr=0x%lx", (unsigned long)hr);
        if (got) IUnknown_Release(got);

        obj.throw_addref = 1;
        for (int i = 0; i < 16; i++) {
            IUnknown *out_u = NULL;
            struct rot_get_ctx ctx = { NULL, NULL, &kClsid, &out_u, E_FAIL };
            struct seh_ctx sctx = { 0 };
            int caught = h91_seh_call(call_get_active_object, &ctx, &sctx);
            CHECK(caught == 1 && sctx.code == H91_SEH_CODE, "GetActiveObject AddRef SEH iter %d caught=%d", i, caught);
        }
        obj.throw_addref = 0;

        if (page) {
            obj.protect_page = page;
            obj.throw_release = 1;
            for (int i = 0; i < 8; i++) {
                DWORD old = 0;
                VirtualProtect(page, 4096, PAGE_READWRITE, &old);
                struct rot_get_ctx ctx = { NULL, NULL, &kClsid, (IUnknown **)page, E_FAIL };
                struct seh_ctx sctx = { 0 };
                int caught = h91_seh_call(call_get_active_object, &ctx, &sctx);
                CHECK(caught == 1 && sctx.code == H91_SEH_CODE, "GetActiveObject Release SEH iter %d caught=%d", i, caught);
            }
            obj.protect_page = NULL;
            obj.throw_release = 0;
        }
        CHECK(obj.refs == ao_base, "GetActiveObject SEH ref balance %ld != %ld", (long)obj.refs, (long)ao_base);

        got = NULL;
        hr = GetActiveObject(&kClsid, NULL, &got);
        CHECK(hr == S_OK && got == (IUnknown *)&obj, "GetActiveObject post-SEH hr=0x%lx", (unsigned long)hr);
        if (got) IUnknown_Release(got);
        hr = RevokeActiveObject(reg_id, NULL);
        CHECK(hr == S_OK, "RevokeActiveObject hr=0x%lx", (unsigned long)hr);
        CHECK(obj.refs == 1, "RevokeActiveObject ref balance %ld != 1", (long)obj.refs);
    }

    if (page) VirtualFree(page, 0, MEM_RELEASE);
    IMoniker_Release(mk);
    IRunningObjectTable_Release(rot);
}

/* ================================================================ 2. AccEnum::Next & AccWindow::accHitTest */

static const GUID kIID_IAccessible = { 0x618736e0, 0x3c3d, 0x11cf, { 0x81,0x0c,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kIID_IEnumVARIANT = { 0x00020404, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef HRESULT (WINAPI *pAccessibleObjectFromWindow_t)(HWND, DWORD, REFIID, void **);
typedef LRESULT (WINAPI *pLresultFromObject_t)(REFIID, WPARAM, IUnknown *);

/* Minimal IAccessible vtable layout up to accHitTest (slot 24) */
typedef struct H91AccVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad[21]; /* slots 3..23 */
    HRESULT (WINAPI *accHitTest)(void *, LONG, LONG, VARIANT *); /* slot 24 */
} H91AccVtbl;

typedef struct {
    const IDispatchVtbl *lpVtbl;
    LONG refs;
    int can_throw_qi;
} FakeChildDisp;

static volatile int g_acc_throw = 0;
static volatile int g_in_wm_getobject = 0;
static void *volatile g_acc_ro_page = NULL;

static HRESULT WINAPI fake_disp_qi(IDispatch *self, REFIID riid, void **out)
{
    FakeChildDisp *d = (FakeChildDisp *)self;
    if (d->can_throw_qi && !g_in_wm_getobject) {
        if (g_acc_throw)
            RaiseException(H91_SEH_CODE, 0, 0, NULL);
        if (g_acc_ro_page) {
            DWORD old = 0;
            VirtualProtect(g_acc_ro_page, 4096, PAGE_READONLY, &old);
        }
    }
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&d->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_disp_addref(IDispatch *self)
{
    return (ULONG)InterlockedIncrement(&((FakeChildDisp *)self)->refs);
}
static ULONG WINAPI fake_disp_release(IDispatch *self)
{
    return (ULONG)InterlockedDecrement(&((FakeChildDisp *)self)->refs);
}
static HRESULT WINAPI fake_disp_gtic(IDispatch *s, UINT *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fake_disp_gti(IDispatch *s, UINT a, LCID b, ITypeInfo **c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fake_disp_gid(IDispatch *s, REFIID a, LPOLESTR *b, UINT c, LCID d, DISPID *e) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI fake_disp_inv(IDispatch *s, DISPID a, REFIID b, LCID c, WORD d, DISPPARAMS *e, VARIANT *f, EXCEPINFO *g, UINT *h) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; return E_NOTIMPL; }

static const IDispatchVtbl g_fake_disp_vtbl = {
    fake_disp_qi, fake_disp_addref, fake_disp_release,
    fake_disp_gtic, fake_disp_gti, fake_disp_gid, fake_disp_inv
};

static FakeChildDisp g_child1_disp = { &g_fake_disp_vtbl, 1, 0 };
static FakeChildDisp g_child2_disp = { &g_fake_disp_vtbl, 1, 1 };
static pLresultFromObject_t g_pLresultFromObject = NULL;

static LRESULT CALLBACK acc_child1_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x003Du /* WM_GETOBJECT */ && (DWORD)lp == 0x00000000u /* OBJID_WINDOW */ && g_pLresultFromObject) {
        return g_pLresultFromObject(&IID_IDispatch, wp, (IUnknown *)&g_child1_disp);
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static LRESULT CALLBACK acc_child2_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x003Du /* WM_GETOBJECT */ && (DWORD)lp == 0x00000000u /* OBJID_WINDOW */ && g_pLresultFromObject) {
        g_in_wm_getobject = 1;
        LRESULT lr = g_pLresultFromObject(&IID_IDispatch, wp, (IUnknown *)&g_child2_disp);
        g_in_wm_getobject = 0;
        return lr;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

struct acc_next_ctx {
    IEnumVARIANT *en;
    VARIANT vars[4];
    ULONG fetched;
    HRESULT hr;
};

static void call_acc_next(void *vp)
{
    struct acc_next_ctx *c = (struct acc_next_ctx *)vp;
    c->hr = IEnumVARIANT_Next(c->en, 2, c->vars, &c->fetched);
}

struct acc_hit_ctx {
    void *acc;
    LONG x, y;
    VARIANT var;
    HRESULT hr;
};

static void call_acc_hittest(void *vp)
{
    struct acc_hit_ctx *c = (struct acc_hit_ctx *)vp;
    const H91AccVtbl *vt = *(const H91AccVtbl **)c->acc;
    c->hr = vt->accHitTest(c->acc, c->x, c->y, &c->var);
}

static void test_acc_enum_and_hittest(void)
{
    g_stage = "acc_enum_next";
    HMODULE oleacc = LoadLibraryA("oleacc.dll");
    CHECK(oleacc != NULL, "LoadLibrary(oleacc.dll) failed");
    if (!oleacc) return;

    pAccessibleObjectFromWindow_t pAofw = (pAccessibleObjectFromWindow_t)GetProcAddress(oleacc, "AccessibleObjectFromWindow");
    g_pLresultFromObject = (pLresultFromObject_t)GetProcAddress(oleacc, "LresultFromObject");
    CHECK(pAofw != NULL && g_pLresultFromObject != NULL, "oleacc exports missing");
    if (!pAofw || !g_pLresultFromObject) { FreeLibrary(oleacc); return; }

    WNDCLASSW wc = { 0 };
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpfnWndProc = DefWindowProcW;
    wc.lpszClassName = L"H91AccParentCls";
    RegisterClassW(&wc);

    wc.lpfnWndProc = acc_child1_proc;
    wc.lpszClassName = L"H91AccChild1Cls";
    RegisterClassW(&wc);

    wc.lpfnWndProc = acc_child2_proc;
    wc.lpszClassName = L"H91AccChild2Cls";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"H91AccParentCls", L"Parent",
                                  WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  10, 10, 300, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindow(parent) failed");
    if (!parent) { FreeLibrary(oleacc); return; }

    HWND c1 = CreateWindowExW(0, L"H91AccChild1Cls", L"Child1",
                              WS_CHILD | WS_VISIBLE, 0, 0, 80, 80, parent, NULL, wc.hInstance, NULL);
    HWND c2 = CreateWindowExW(0, L"H91AccChild2Cls", L"Child2",
                              WS_CHILD | WS_VISIBLE, 100, 0, 80, 80, parent, NULL, wc.hInstance, NULL);
    CHECK(c1 != NULL && c2 != NULL, "CreateWindow(children) failed");
    if (!c1 || !c2) { DestroyWindow(parent); FreeLibrary(oleacc); return; }

    void *acc = NULL;
    HRESULT hr = pAofw(parent, 0xFFFFFFFCu /* OBJID_CLIENT */, &kIID_IAccessible, &acc);
    CHECK(hr == S_OK && acc != NULL, "AccessibleObjectFromWindow hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !acc) { DestroyWindow(parent); FreeLibrary(oleacc); return; }

    IEnumVARIANT *en = NULL;
    const H91AccVtbl *avt = *(const H91AccVtbl **)acc;
    hr = avt->QueryInterface(acc, &kIID_IEnumVARIANT, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "QI(IEnumVARIANT) hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK && en) {
        /* SEH unwind inside AccEnum::Next after child 1 is staged and child 2 raises SEH */
        LONG c1_base = g_child1_disp.refs;
        g_acc_throw = 1;
        for (int i = 0; i < 16; i++) {
            IEnumVARIANT_Reset(en);
            struct acc_next_ctx ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.en = en;
            ctx.hr = E_FAIL;
            struct seh_ctx sctx = { 0 };
            int caught = h91_seh_call(call_acc_next, &ctx, &sctx);
            CHECK(caught == 1 && sctx.code == H91_SEH_CODE, "AccEnum::Next SEH iter %d caught=%d code=0x%lx", i, caught, (unsigned long)sctx.code);
        }
        g_acc_throw = 0;
        CHECK(g_child1_disp.refs == c1_base, "AccEnum::Next SEH leaked child1 disp ref: %ld != %ld", (long)g_child1_disp.refs, (long)c1_base);

        /* Normal AccEnum::Next + XMM6-15 check */
        IEnumVARIANT_Reset(en);
        VARIANT vars[2];
        memset(vars, 0, sizeof(vars));
        ULONG fetched = 0;
        {
            struct acc_next_ctx nctx;
            memset(&nctx, 0, sizeof(nctx));
            nctx.en = en;
            nctx.hr = E_FAIL;
            CHECK(xmm_run_checked(call_acc_next, &nctx), "XMM6-15 clobbered by AccEnum::Next");
            hr = nctx.hr;
            fetched = nctx.fetched;
            memcpy(vars, nctx.vars, sizeof(vars));
        }
        CHECK(hr == S_OK && fetched == 2, "AccEnum::Next post-SEH hr=0x%lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
        for (ULONG j = 0; j < fetched; j++) {
            if (vars[j].vt == VT_DISPATCH && vars[j].pdispVal)
                IDispatch_Release(vars[j].pdispVal);
        }
        CHECK(g_child1_disp.refs == c1_base, "AccEnum::Next post-SEH ref balance %ld != %ld", (long)g_child1_disp.refs, (long)c1_base);

        /* Multi-page rgVar rollback tests (staging unwritable + publish poke fault) */
        g_stage = "acc_enum_multipage_rollback";
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL, "VirtualAlloc 2 pages failed");
        if (pages) {
            VARIANT *mp_vars = (VARIANT *)(pages + 4096 - sizeof(VARIANT));
            LONG c2_base = g_child2_disp.refs;

            /* A: staging fails on unwritable rgVar[1] after staging child 1 */
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            memset(&mp_vars[0], 0xA5, sizeof(VARIANT));
            IEnumVARIANT_Reset(en);
            fetched = 99;
            hr = IEnumVARIANT_Next(en, 2, mp_vars, &fetched);
            CHECK(hr == E_POINTER && fetched == 0, "AccEnum staging E_POINTER hr=0x%lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
            CHECK(g_child1_disp.refs == c1_base, "AccEnum staging rollback leaked child1 ref %ld != %ld", (long)g_child1_disp.refs, (long)c1_base);
            /* Verify enum_idx was restored to 0 by fetching both children without Reset() */
            memset(vars, 0, sizeof(vars));
            fetched = 0;
            hr = IEnumVARIANT_Next(en, 2, vars, &fetched);
            CHECK(hr == S_OK && fetched == 2, "AccEnum idx restore after staging fail hr=0x%lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
            for (ULONG j = 0; j < fetched; j++)
                if (vars[j].vt == VT_DISPATCH && vars[j].pdispVal) IDispatch_Release(vars[j].pdispVal);

            /* B: publish poke fails on rgVar[1] (page 2 flips READONLY inside child 2 QI) */
            VirtualProtect(pages + 4096, 4096, PAGE_READWRITE, &oldp);
            memset(&mp_vars[0], 0x5A, sizeof(VARIANT));
            IEnumVARIANT_Reset(en);
            g_acc_ro_page = pages + 4096;
            fetched = 77;
            hr = IEnumVARIANT_Next(en, 2, mp_vars, &fetched);
            g_acc_ro_page = NULL;
            CHECK(hr == E_POINTER && fetched == 0, "AccEnum publish E_POINTER hr=0x%lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
            VARIANT zero_v;
            memset(&zero_v, 0, sizeof(zero_v));
            CHECK(memcmp(&mp_vars[0], &zero_v, sizeof(VARIANT)) == 0, "AccEnum publish rollback did not wipe rgVar[0]");
            CHECK(g_child1_disp.refs == c1_base && g_child2_disp.refs == c2_base,
                  "AccEnum publish rollback leaked refs c1=%ld/%ld c2=%ld/%ld",
                  (long)g_child1_disp.refs, (long)c1_base, (long)g_child2_disp.refs, (long)c2_base);
            /* Verify enum_idx was restored to 0 by fetching both children without Reset() */
            memset(vars, 0, sizeof(vars));
            fetched = 0;
            hr = IEnumVARIANT_Next(en, 2, vars, &fetched);
            CHECK(hr == S_OK && fetched == 2, "AccEnum idx restore after publish fail hr=0x%lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
            for (ULONG j = 0; j < fetched; j++)
                if (vars[j].vt == VT_DISPATCH && vars[j].pdispVal) IDispatch_Release(vars[j].pdispVal);

            VirtualFree(pages, 0, MEM_RELEASE);
        }
        IEnumVARIANT_Release(en);
    }

    /* AccWindow::accHitTest SEH unwind + normal check */
    g_stage = "acc_hittest";
    RECT crc = { 0 };
    if (GetWindowRect(c2, &crc) && crc.right > crc.left && crc.bottom > crc.top) {
        LONG hx = (crc.left + crc.right) / 2;
        LONG hy = (crc.top + crc.bottom) / 2;
        g_acc_throw = 1;
        for (int i = 0; i < 16; i++) {
            struct acc_hit_ctx hctx;
            memset(&hctx, 0, sizeof(hctx));
            hctx.acc = acc;
            hctx.x = hx;
            hctx.y = hy;
            hctx.hr = E_FAIL;
            struct seh_ctx sctx = { 0 };
            int caught = h91_seh_call(call_acc_hittest, &hctx, &sctx);
            CHECK(caught == 1 && sctx.code == H91_SEH_CODE, "accHitTest SEH iter %d caught=%d code=0x%lx", i, caught, (unsigned long)sctx.code);
        }
        g_acc_throw = 0;

        VARIANT hv;
        memset(&hv, 0, sizeof(hv));
        {
            struct acc_hit_ctx hctx;
            memset(&hctx, 0, sizeof(hctx));
            hctx.acc = acc;
            hctx.x = hx;
            hctx.y = hy;
            hctx.hr = E_FAIL;
            CHECK(xmm_run_checked(call_acc_hittest, &hctx), "XMM6-15 clobbered by accHitTest");
            hr = hctx.hr;
            hv = hctx.var;
        }
        CHECK(hr == S_OK && hv.vt == VT_DISPATCH && hv.pdispVal != NULL, "accHitTest post-SEH hr=0x%lx vt=%u", (unsigned long)hr, (unsigned)hv.vt);
        if (hv.vt == VT_DISPATCH && hv.pdispVal)
            IDispatch_Release(hv.pdispVal);
    }

    avt->Release(acc);
    DestroyWindow(parent);
    FreeLibrary(oleacc);
}

/* ================================================================ 3. dp4_enum_sessions */

static const GUID kCLSID_DirectPlay  = { 0xd1eb6d20, 0x8923, 0x11d0, { 0x9d,0x97,0x00,0xa0,0xc9,0x0a,0x43,0xcb } };
static const GUID kIID_IDirectPlay4  = { 0x0ab1c530, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID kDPSPGUID_TCPIP    = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
static const GUID kH91AppGuid        = { 0x9113d001, 0x1440, 0x4d91, { 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x11,0x22 } };

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    GUID  guidInstance;
    GUID  guidApplication;
    DWORD dwMaxPlayers;
    DWORD dwCurrentPlayers;
    WCHAR *lpszSessionName;
    WCHAR *lpszPassword;
    DWORD dwReserved1;
    DWORD dwReserved2;
    DWORD dwUser1;
    DWORD dwUser2;
    DWORD dwUser3;
    DWORD dwUser4;
} H91_DPSESSIONDESC2;

typedef BOOL (WINAPI *H91_DP_ENUM_CB)(const H91_DPSESSIONDESC2 *, DWORD *, DWORD, void *);

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad1[10]; /* slots 3..12 */
    HRESULT (WINAPI *EnumSessions)(void *, H91_DPSESSIONDESC2 *, DWORD, H91_DP_ENUM_CB, void *, DWORD); /* slot 13 */
    void   *pad2[9];  /* slots 14..22 */
    HRESULT (WINAPI *Initialize)(void *, const GUID *); /* slot 23 */
} H91DP4Vtbl;

static volatile int g_dp_cb_calls = 0;
static volatile int g_dp_cb_throw = 0;

static BOOL WINAPI dp4_test_cb(const H91_DPSESSIONDESC2 *sd, DWORD *timeout, DWORD flags, void *ctx)
{
    (void)sd; (void)timeout; (void)flags; (void)ctx;
    InterlockedIncrement((volatile LONG *)&g_dp_cb_calls);
    if (g_dp_cb_throw)
        RaiseException(H91_SEH_CODE, 0, 0, NULL);
    return FALSE;
}

struct dp4_enum_ctx {
    void *dp;
    H91_DPSESSIONDESC2 *sd;
    DWORD timeout;
    DWORD flags;
    HRESULT hr;
};

static void call_dp4_enum(void *vp)
{
    struct dp4_enum_ctx *c = (struct dp4_enum_ctx *)vp;
    const H91DP4Vtbl *vt = *(const H91DP4Vtbl **)c->dp;
    c->hr = vt->EnumSessions(c->dp, c->sd, c->timeout, dp4_test_cb, NULL, c->flags);
}

static void test_dplay_enum_sessions(void)
{
    g_stage = "dp4_enum_sessions";
    HMODULE dpx = LoadLibraryA("dplayx.dll");
    CHECK(dpx != NULL, "LoadLibrary(dplayx.dll) failed");
    if (!dpx) return;

    void *dp = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DirectPlay, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectPlay4, &dp);
    CHECK(hr == S_OK && dp != NULL, "CoCreateInstance(IDirectPlay4) hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !dp) { FreeLibrary(dpx); return; }

    const H91DP4Vtbl *vt = *(const H91DP4Vtbl **)dp;
    hr = vt->Initialize(dp, &kDPSPGUID_TCPIP);
    CHECK(hr == S_OK, "IDirectPlay4::Initialize hr=0x%lx", (unsigned long)hr);

    WCHAR long_pw[] = L"H91_P2_DLK3_LONG_PASSWORD_FOR_HEAP_VECTOR_UNWIND_CHECK_1440";
    H91_DPSESSIONDESC2 sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.guidApplication = kH91AppGuid;
    sd.lpszPassword = long_pw;

    /* Sync EnumSessions SEH unwind across callback (pw_u16 + pkt swap-cleared before cb) */
    g_dp_cb_calls = 0;
    g_dp_cb_throw = 1;
    for (int i = 0; i < 6; i++) {
        struct dp4_enum_ctx ctx = { dp, &sd, 5, 0, E_FAIL };
        struct seh_ctx sctx = { 0 };
        int caught = h91_seh_call(call_dp4_enum, &ctx, &sctx);
        CHECK(caught == 1 && sctx.code == H91_SEH_CODE, "DP4 sync EnumSessions SEH iter %d caught=%d code=0x%lx", i, caught, (unsigned long)sctx.code);
    }
    CHECK(g_dp_cb_calls == 6, "DP4 sync cb calls %d != 6", (int)g_dp_cb_calls);

    /* Async EnumSessions SEH unwind across callback (pw_u16 swap-cleared before cb) */
    g_dp_cb_calls = 0;
    for (int i = 0; i < 4; i++) {
        struct dp4_enum_ctx ctx = { dp, &sd, 50, 0x10u /* DPENUMSESSIONS_ASYNC */, E_FAIL };
        struct seh_ctx sctx = { 0 };
        int caught = h91_seh_call(call_dp4_enum, &ctx, &sctx);
        CHECK(caught == 1 && sctx.code == H91_SEH_CODE, "DP4 async EnumSessions SEH iter %d caught=%d code=0x%lx", i, caught, (unsigned long)sctx.code);
        g_dp_cb_throw = 0;
        hr = vt->EnumSessions(dp, &sd, 0, NULL, NULL, 0x20u /* DPENUMSESSIONS_STOPASYNC */);
        CHECK(hr == S_OK, "DP4 STOPASYNC hr=0x%lx", (unsigned long)hr);
        g_dp_cb_throw = 1;
    }
    CHECK(g_dp_cb_calls == 4, "DP4 async cb calls %d != 4", (int)g_dp_cb_calls);

    /* Post-SEH normal sync EnumSessions + XMM6-15 check */
    g_dp_cb_throw = 0;
    g_dp_cb_calls = 0;
    {
        struct dp4_enum_ctx ctx = { dp, &sd, 5, 0, E_FAIL };
        CHECK(xmm_run_checked(call_dp4_enum, &ctx), "XMM6-15 clobbered by DP4::EnumSessions");
        hr = ctx.hr;
    }
    CHECK(hr == S_OK && g_dp_cb_calls >= 1, "DP4 post-SEH EnumSessions hr=0x%lx calls=%d", (unsigned long)hr, (int)g_dp_cb_calls);

    ULONG rem = vt->Release(dp);
    CHECK(rem == 0, "IDirectPlay4::Release remaining=%lu", (unsigned long)rem);
    FreeLibrary(dpx);
}

/* ================================================================ 4. activeds smoke + XMM6-15 */

typedef HRESULT (WINAPI *pADsOpenObject_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, REFIID, void **);
typedef HRESULT (WINAPI *pADsGetObject_t)(LPCWSTR, REFIID, void **);

struct ads_call_ctx {
    pADsOpenObject_t pOpen;
    pADsGetObject_t pGet;
    void *out;
    HRESULT hr;
};
static void call_ads_open(void *vp)
{
    struct ads_call_ctx *c = (struct ads_call_ctx *)vp;
    c->hr = c->pOpen(L"NoSuchProviderLongName1440://host/obj", L"LongUserName1440",
                     L"LongSecretPassword1440", 0, &IID_IUnknown, &c->out);
}
static void call_ads_get(void *vp)
{
    struct ads_call_ctx *c = (struct ads_call_ctx *)vp;
    c->hr = c->pGet(L"NoSuchProviderLongName1440://host/obj", &IID_IUnknown, &c->out);
}

static void test_activeds_smoke(void)
{
    g_stage = "activeds_smoke";
    HMODULE ads = LoadLibraryA("activeds.dll");
    CHECK(ads != NULL, "LoadLibrary(activeds.dll) failed");
    if (!ads) return;

    pADsOpenObject_t pOpen = (pADsOpenObject_t)GetProcAddress(ads, "ADsOpenObject");
    pADsGetObject_t pGet = (pADsGetObject_t)GetProcAddress(ads, "ADsGetObject");
    CHECK(pOpen != NULL && pGet != NULL, "activeds exports missing");
    if (pOpen && pGet) {
        struct ads_call_ctx actx = { pOpen, pGet, (void *)(uintptr_t)0xDEADBEEFu, S_OK };
        CHECK(xmm_run_checked(call_ads_open, &actx), "XMM6-15 clobbered by ADsOpenObject");
        CHECK(actx.hr == E_FAIL && actx.out == NULL, "ADsOpenObject unknown provider hr=0x%lx out=%p", (unsigned long)actx.hr, actx.out);

        actx.out = (void *)(uintptr_t)0xDEADBEEFu;
        actx.hr = S_OK;
        CHECK(xmm_run_checked(call_ads_get, &actx), "XMM6-15 clobbered by ADsGetObject");
        CHECK(actx.hr == E_FAIL && actx.out == NULL, "ADsGetObject unknown provider hr=0x%lx out=%p", (unsigned long)actx.hr, actx.out);
    }
    FreeLibrary(ads);
}

int main(void)
{
    HANDLE wd = CreateThread(NULL, 0, watchdog_thread, NULL, 0, NULL);
    if (wd) CloseHandle(wd);

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hr == S_OK || hr == S_FALSE, "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_rot_and_active_object();
    test_acc_enum_and_hittest();
    test_dplay_enum_sessions();
    test_activeds_smoke();

    CoUninitialize();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_H91_P2_DLK3_1440 FAILED: pass=%ld fail=%ld\n", (long)g_pass, (long)g_fail);
        return 1;
    }
    printf("TEST_H91_P2_DLK3_1440 OK (pass=%ld)\n", (long)g_pass);
    return 0;
}
