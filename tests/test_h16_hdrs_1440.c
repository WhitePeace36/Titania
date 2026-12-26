/*
 * Hunt-16 Sibling Header Fixes Regression Test:
 *   1. SIB-H16CB2-19 (src/xaudio2_internal.h): deferred OP_FX_PARAMS stages p.bbuf & p.bbig in guest heap (tt_heap_alloc + UnwindUndo)
 *   2. SIB-H16CB-4   (src/d2d1_internal.h):    StateBlock::SetTextRenderingParams SelfPin + GetTextRenderingParams UnwindUndo & tt_poke
 *   3. SIB-H16CB-32  (src/util/disp_table.h):  DispArg SEH unwind cleanup across Invoke arg coercion & method calls + default-member Invoke
 *   4. SIB-H16IO-13  (src/mf_ext.h):           ActivateBase condwait recovery on TerminateThread, SEH unwind, and ExitProcess (tt_process_only_exiter)
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <mmreg.h>
#include <d2d1.h>

static volatile LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { InterlockedIncrement(&g_fail); fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define SLOT(o, i) ((*(void ***)(o))[i])

/* ---- Dual-arch SEH harness ---- */
struct seh_node { volatile LONG asked; DWORD code; };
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

/* =========================================================================
 * 1. SIB-H16CB2-19: xaudio2_internal.h deferred OP_FX_PARAMS guest buffer
 * ========================================================================= */
DEFINE_GUID(IID_IXAPO_L,           0xA410B984, 0x9839, 0x4819, 0xA0, 0xBE, 0x28, 0x56, 0xAE, 0x6B, 0x3A, 0xDB);
DEFINE_GUID(IID_IXAPOParameters_L, 0x26D95C66, 0x80F2, 0x499A, 0xAD, 0x54, 0x5A, 0xE7, 0xF0, 0x1C, 0x6D, 0x98);
DEFINE_GUID(CLSID_MockXapo_L,      0x99161440, 0x1111, 0x4222, 0x83, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99);

#pragma pack(push, 1)
typedef struct {
    IUnknown *pEffect;
    BOOL InitialState;
    UINT32 OutputChannels;
} XA2_EFFECT_DESC;
typedef struct {
    UINT32 EffectCount;
    XA2_EFFECT_DESC *pEffectDescriptors;
} XA2_EFFECT_CHAIN;
#pragma pack(pop)

typedef struct {
    GUID clsid;
    WCHAR FriendlyName[256];
    WCHAR CopyrightInfo[256];
    UINT32 MajorVersion, MinorVersion, Flags;
    UINT32 MinInputBufferCount, MaxInputBufferCount, MinOutputBufferCount, MaxOutputBufferCount;
} XAPO_REG_PROPS;

typedef struct MockXapo MockXapo;
typedef struct { void **vtbl; MockXapo *owner; } MockXapoParams;
struct MockXapo {
    void **vtbl;
    MockXapoParams params_iface;
    LONG refs;
    int calls;
    int heap_valid;
    int bytes_ok;
    int raise_next;
    UINT32 last_size;
    const void *last_ptr;
    BYTE expected[512];
    UINT32 expected_size;
};

static HRESULT WINAPI mx_qi(MockXapo *s, REFIID r, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IXAPO_L)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    if (IsEqualGUID(r, &IID_IXAPOParameters_L)) {
        InterlockedIncrement(&s->refs); *out = &s->params_iface; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mx_addref(MockXapo *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mx_release(MockXapo *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mx_get_reg(MockXapo *s, XAPO_REG_PROPS **pp)
{
    (void)s;
    XAPO_REG_PROPS *p = (XAPO_REG_PROPS *)CoTaskMemAlloc(sizeof *p);
    if (!p) return E_OUTOFMEMORY;
    memset(p, 0, sizeof *p);
    p->clsid = CLSID_MockXapo_L;
    p->MajorVersion = 1;
    p->Flags = 0x17; /* INPLACE_SUPPORTED | CHANNELS/FRAMERATE/BPS_MUST_MATCH */
    p->MinInputBufferCount = p->MaxInputBufferCount = 1;
    p->MinOutputBufferCount = p->MaxOutputBufferCount = 1;
    *pp = p;
    return S_OK;
}
static HRESULT WINAPI mx_fmt_ok(MockXapo *s, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **sup)
{ (void)s; (void)a; (void)b; if (sup) *sup = NULL; return S_OK; }
static HRESULT WINAPI mx_init(MockXapo *s, const void *d, UINT32 n) { (void)s; (void)d; (void)n; return S_OK; }
static void WINAPI mx_reset(MockXapo *s) { (void)s; }
static HRESULT WINAPI mx_lock(MockXapo *s, UINT32 a, const void *b, UINT32 c, const void *d)
{ (void)s; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static void WINAPI mx_unlock(MockXapo *s) { (void)s; }
static void WINAPI mx_process(MockXapo *s, UINT32 a, const void *b, UINT32 c, void *d, BOOL e)
{ (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; }
static UINT32 WINAPI mx_frames(MockXapo *s, UINT32 n) { (void)s; return n; }

static HRESULT WINAPI mxp_qi(MockXapoParams *p, REFIID r, void **out) { return mx_qi(p->owner, r, out); }
static ULONG WINAPI mxp_addref(MockXapoParams *p) { return mx_addref(p->owner); }
static ULONG WINAPI mxp_release(MockXapoParams *p) { return mx_release(p->owner); }
static void WINAPI mxp_set_params(MockXapoParams *p, const void *data, UINT32 sz)
{
    MockXapo *s = p->owner;
    s->calls++;
    s->last_ptr = data;
    s->last_size = sz;
    s->heap_valid = (data != NULL && HeapValidate(GetProcessHeap(), 0, data) != 0);
#ifndef __x86_64__
    if ((uintptr_t)data >= 0x7FFF0000u) s->heap_valid = 0;
#endif
    s->bytes_ok = (sz == s->expected_size && (!sz || (data && memcmp(data, s->expected, sz) == 0)));
    if (s->raise_next) {
        s->raise_next = 0;
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
}
static void WINAPI mxp_get_params(MockXapoParams *p, void *data, UINT32 sz)
{ (void)p; if (data && sz) memset(data, 0, sz); }

static void *g_mx_vtbl[] = {
    mx_qi, mx_addref, mx_release, mx_get_reg, mx_fmt_ok, mx_fmt_ok,
    mx_init, mx_reset, mx_lock, mx_unlock, mx_process, mx_frames, mx_frames
};
static void *g_mxp_vtbl[] = {
    mxp_qi, mxp_addref, mxp_release, mxp_set_params, mxp_get_params
};

typedef struct { void *xa2; UINT32 opset; } Xa2CommitCtx;
static void xa2_commit_thunk(void *p)
{
    Xa2CommitCtx *c = (Xa2CommitCtx *)p;
    typedef HRESULT (WINAPI *CommitFn)(void *, UINT32);
    ((CommitFn)SLOT(c->xa2, 10))(c->xa2, c->opset);
}

static void test_xaudio2_fx_params(void)
{
    HMODULE hm = LoadLibraryA("xaudio2_9.dll");
    CHECK(hm != NULL, "LoadLibraryA(xaudio2_9.dll)");
    if (!hm) return;
    typedef HRESULT (WINAPI *XA2CreateFn)(void **, UINT32, UINT32);
    XA2CreateFn create_fn = (XA2CreateFn)(void *)GetProcAddress(hm, "XAudio2Create");
    CHECK(create_fn != NULL, "GetProcAddress(XAudio2Create)");
    if (!create_fn) return;

    void *xa2 = NULL;
    HRESULT hr = create_fn(&xa2, 0, 0);
    CHECK(hr == S_OK && xa2 != NULL, "XAudio2Create hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !xa2) return;

    /* CreateMasteringVoice (slot 7): (this, &mv, ch, rate, flags, dev, chain, cat) */
    void *mv = NULL;
    typedef HRESULT (WINAPI *CreateMVFn)(void *, void **, UINT32, UINT32, UINT32, LPCWSTR, const void *, int);
    hr = ((CreateMVFn)SLOT(xa2, 7))(xa2, &mv, 2, 48000, 0, NULL, NULL, 0);
    CHECK(hr == S_OK && mv != NULL, "CreateMasteringVoice hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !mv) { ((ULONG (WINAPI *)(void *))SLOT(xa2, 2))(xa2); return; }

    MockXapo xapo;
    memset(&xapo, 0, sizeof xapo);
    xapo.vtbl = g_mx_vtbl;
    xapo.params_iface.vtbl = g_mxp_vtbl;
    xapo.params_iface.owner = &xapo;
    xapo.refs = 1;

    XA2_EFFECT_DESC desc = { (IUnknown *)&xapo, TRUE, 2 };
    XA2_EFFECT_CHAIN chain = { 1, &desc };
    /* IXAudio2Voice::SetEffectChain (slot 2) */
    hr = ((HRESULT (WINAPI *)(void *, const XA2_EFFECT_CHAIN *))SLOT(mv, 2))(mv, &chain);
    CHECK(hr == S_OK, "SetEffectChain hr=%#lx", (unsigned long)hr);

    typedef HRESULT (WINAPI *SetFxParamsFn)(void *, UINT32, const void *, UINT32, UINT32);
    typedef HRESULT (WINAPI *CommitFn)(void *, UINT32);
    SetFxParamsFn set_fx = (SetFxParamsFn)SLOT(mv, 6);
    CommitFn commit_fn = (CommitFn)SLOT(xa2, 10);

    /* Case 1a: small deferred payload (<= 256B, previously p.bbuf) */
    BYTE small_buf[16];
    for (int i = 0; i < 16; i++) small_buf[i] = (BYTE)(0xA0 + i);
    memcpy(xapo.expected, small_buf, 16);
    xapo.expected_size = 16;
    hr = set_fx(mv, 0, small_buf, 16, 1);
    CHECK(hr == S_OK, "SetEffectParameters(small, deferred) hr=%#lx", (unsigned long)hr);
    hr = commit_fn(xa2, 1);
    CHECK(hr == S_OK && xapo.calls == 1, "CommitChanges(small) hr=%#lx calls=%d", (unsigned long)hr, xapo.calls);
    CHECK(xapo.heap_valid == 1, "SIB-H16CB2-19 small deferred SetParameters ptr=%p must be guest heap", xapo.last_ptr);
    CHECK(xapo.bytes_ok == 1, "small deferred payload bytes match");

    /* Case 1b: large deferred payload (> 256B, previously p.bbig.data()) */
    BYTE big_buf[512];
    for (int i = 0; i < 512; i++) big_buf[i] = (BYTE)((i * 7 + 3) & 0xFF);
    memcpy(xapo.expected, big_buf, 512);
    xapo.expected_size = 512;
    hr = set_fx(mv, 0, big_buf, 512, 2);
    CHECK(hr == S_OK, "SetEffectParameters(big, deferred) hr=%#lx", (unsigned long)hr);
    hr = commit_fn(xa2, 2);
    CHECK(hr == S_OK && xapo.calls == 2, "CommitChanges(big) hr=%#lx calls=%d", (unsigned long)hr, xapo.calls);
    CHECK(xapo.heap_valid == 1, "SIB-H16CB2-19 big deferred SetParameters ptr=%p must be guest heap", xapo.last_ptr);
    CHECK(xapo.bytes_ok == 1, "big deferred payload bytes match");

    /* Case 1c: SEH unwind inside deferred SetParameters must not leak FxParamsBox or gbuf */
    xapo.expected_size = 16;
    memcpy(xapo.expected, small_buf, 16);
    xapo.raise_next = 1;
    hr = set_fx(mv, 0, small_buf, 16, 3);
    CHECK(hr == S_OK, "SetEffectParameters(seh) hr=%#lx", (unsigned long)hr);
    struct seh_node sn = { 0, 0 };
    Xa2CommitCtx cctx = { xa2, 3 };
    int caught = seh_call(xa2_commit_thunk, &cctx, &sn);
    CHECK(caught == 1 && sn.code == 0xE0001440u, "deferred SetParameters SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);

    /* DestroyVoice (slot 18) & Release engine -> verify XAPO refs return cleanly to 1 */
    ((void (WINAPI *)(void *))SLOT(mv, 18))(mv);
    ((ULONG (WINAPI *)(void *))SLOT(xa2, 2))(xa2);
    CHECK(xapo.refs == 1, "XAPO refcount after unwind + teardown=%ld (expected 1)", xapo.refs);
}

/* =========================================================================
 * 2. SIB-H16CB-4: d2d1_internal.h StateBlock SelfPin / ComBox / tt_poke
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *release_on_addref;
    LONG rem_after_rel;
    int raise_on_addref;
    void *ro_page_on_addref;
} MockParams;

static HRESULT WINAPI mp_qi(MockParams *s, REFIID r, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown)) { InterlockedIncrement(&s->refs); *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mp_addref(MockParams *s)
{
    ULONG n = (ULONG)InterlockedIncrement(&s->refs);
    if (s->release_on_addref) {
        IUnknown *u = s->release_on_addref;
        s->release_on_addref = NULL;
        s->rem_after_rel = (LONG)IUnknown_Release(u);
    }
    if (s->ro_page_on_addref) {
        void *pg = s->ro_page_on_addref;
        s->ro_page_on_addref = NULL;
        DWORD oldp = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &oldp);
    }
    if (s->raise_on_addref) {
        s->raise_on_addref = 0;
        InterlockedDecrement(&s->refs);
        RaiseException(0xE0001441u, 0, 0, NULL);
    }
    return n;
}
static ULONG WINAPI mp_release(MockParams *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static float WINAPI mp_f0(MockParams *s) { (void)s; return 1.0f; }
static UINT32 WINAPI mp_u0(MockParams *s) { (void)s; return 0; }

static void *g_mp_vtbl[] = { mp_qi, mp_addref, mp_release, mp_f0, mp_f0, mp_f0, mp_u0, mp_u0 };

typedef struct { ID2D1DrawingStateBlock *sb; IDWriteRenderingParams **out; } SbGetCtx;
static void sb_get_thunk(void *p)
{
    SbGetCtx *c = (SbGetCtx *)p;
    ID2D1DrawingStateBlock_GetTextRenderingParams(c->sb, c->out);
}

static void test_d2d1_stateblock(void)
{
    HMODULE hm = LoadLibraryA("d2d1.dll");
    CHECK(hm != NULL, "LoadLibraryA(d2d1.dll)");
    if (!hm) return;
    typedef HRESULT (WINAPI *D2DCreateFn)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    D2DCreateFn create_fn = (D2DCreateFn)(void *)GetProcAddress(hm, "D2D1CreateFactory");
    CHECK(create_fn != NULL, "GetProcAddress(D2D1CreateFactory)");
    if (!create_fn) return;

    ID2D1Factory *fac = NULL;
    HRESULT hr = create_fn(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !fac) return;

    /* 2a: SelfPin in StateBlock::SetTextRenderingParams */
    ID2D1DrawingStateBlock *sb = NULL;
    hr = ID2D1Factory_CreateDrawingStateBlock(fac, NULL, NULL, &sb);
    CHECK(hr == S_OK && sb != NULL, "CreateDrawingStateBlock(2a) hr=%#lx", (unsigned long)hr);
    if (sb) {
        MockParams mp = { g_mp_vtbl, 1, (IUnknown *)sb, -1, 0, NULL };
        ID2D1DrawingStateBlock_SetTextRenderingParams(sb, (IDWriteRenderingParams *)&mp);
        CHECK(mp.rem_after_rel == 1, "SIB-H16CB-4 StateBlock::SetTextRenderingParams must SelfPin (rem=%ld, expected 1)", mp.rem_after_rel);
        CHECK(mp.refs == 1, "StateBlock destroyed cleanly on return, releasing mp (refs=%ld)", mp.refs);
    }

    /* 2b: SEH unwind in StateBlock::GetTextRenderingParams must not leak ComBox */
    sb = NULL;
    hr = ID2D1Factory_CreateDrawingStateBlock(fac, NULL, NULL, &sb);
    CHECK(hr == S_OK && sb != NULL, "CreateDrawingStateBlock(2b) hr=%#lx", (unsigned long)hr);
    if (sb) {
        MockParams mp = { g_mp_vtbl, 1, NULL, 0, 0, NULL };
        ID2D1DrawingStateBlock_SetTextRenderingParams(sb, (IDWriteRenderingParams *)&mp);
        CHECK(mp.refs == 2, "mp refs after SetTextRenderingParams=%ld", mp.refs);

        mp.raise_on_addref = 1;
        IDWriteRenderingParams *out = NULL;
        SbGetCtx gctx = { sb, &out };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(sb_get_thunk, &gctx, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001441u, "GetTextRenderingParams SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);

        ID2D1DrawingStateBlock_SetTextRenderingParams(sb, NULL);
        CHECK(mp.refs == 1, "SIB-H16CB-4 GetTextRenderingParams SEH unwind leaked ComBox (mp.refs=%ld, expected 1)", mp.refs);

        /* 2c: Post-AppCall VirtualProtect(PAGE_READONLY) on out ptr in GetTextRenderingParams */
        void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc out page");
        if (pg) {
            ID2D1DrawingStateBlock_SetTextRenderingParams(sb, (IDWriteRenderingParams *)&mp);
            CHECK(mp.refs == 2, "mp refs before 2c=%ld", mp.refs);
            mp.ro_page_on_addref = pg;
            ID2D1DrawingStateBlock_GetTextRenderingParams(sb, (IDWriteRenderingParams **)pg);
            CHECK(mp.refs == 2, "SIB-H16CB-4 GetTextRenderingParams tt_poke rollback (mp.refs=%ld, expected 2)", mp.refs);
            ID2D1DrawingStateBlock_SetTextRenderingParams(sb, NULL);
            CHECK(mp.refs == 1, "mp refs after 2c cleanup=%ld", mp.refs);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
        ID2D1DrawingStateBlock_Release(sb);
    }

    ID2D1Factory_Release(fac);
}

/* =========================================================================
 * 3. SIB-H16CB-32: util/disp_table.h DispArg SEH unwind cleanup
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    int raise_on_release;
} MockUnk;
static HRESULT WINAPI mu_qi(MockUnk *s, REFIID r, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown)) { InterlockedIncrement(&s->refs); *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mu_addref(MockUnk *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mu_release(MockUnk *s)
{
    ULONG n = (ULONG)InterlockedDecrement(&s->refs);
    if (s->raise_on_release) {
        s->raise_on_release = 0;
        RaiseException(0xE0001444u, 0, 0, NULL);
    }
    return n;
}
static void *g_mu_vtbl[] = { mu_qi, mu_addref, mu_release };

typedef struct {
    void **vtbl;
    LONG refs;
} ThrowingDisp;
static HRESULT WINAPI td_qi(ThrowingDisp *s, REFIID r, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI td_addref(ThrowingDisp *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI td_release(ThrowingDisp *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI td_gtic(ThrowingDisp *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI td_gti(ThrowingDisp *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI td_gid(ThrowingDisp *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id)
{ (void)s; (void)r; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI td_invoke(ThrowingDisp *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)s; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae;
    RaiseException(0xE0001442u, 0, 0, NULL);
    return E_FAIL;
}
static void *g_td_vtbl[] = { td_qi, td_addref, td_release, td_gtic, td_gti, td_gid, td_invoke };

typedef struct { IDispatch *disp; DISPID id; DISPPARAMS dp; } DispInvokeCtx;
static void disp_invoke_thunk(void *p)
{
    DispInvokeCtx *c = (DispInvokeCtx *)p;
    VARIANT res;
    VariantInit(&res);
    IDispatch_Invoke(c->disp, c->id, &IID_NULL, 0, DISPATCH_METHOD, &c->dp, &res, NULL, NULL);
    VariantClear(&res);
}

static void test_disp_table_seh(void)
{
    CLSID clsid;
    HRESULT hr = CLSIDFromProgID(L"ADODB.Stream", &clsid);
    CHECK(hr == S_OK, "CLSIDFromProgID(ADODB.Stream) hr=%#lx", (unsigned long)hr);
    if (hr != S_OK) return;

    IDispatch *stm = NULL;
    hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&stm);
    CHECK(hr == S_OK && stm != NULL, "CoCreateInstance(ADODB.Stream) hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !stm) return;

    LPOLESTR nm = (LPOLESTR)L"Open";
    DISPID id_open = -1;
    hr = IDispatch_GetIDsOfNames(stm, &IID_NULL, &nm, 1, 0, &id_open);
    CHECK(hr == S_OK && id_open == 10, "GetIDsOfNames(Open) hr=%#lx id=%ld", (unsigned long)hr, (long)id_open);

    /* Open(Source, Mode): arg0 = VT_UNKNOWN (MockUnk), arg1 = VT_DISPATCH (ThrowingDisp coerced to LONG) */
    MockUnk arg0 = { g_mu_vtbl, 1, 0 };
    ThrowingDisp arg1 = { g_td_vtbl, 1 };
    VARIANT argv[2];
    VariantInit(&argv[0]);
    VariantInit(&argv[1]);
    argv[1].vt = VT_UNKNOWN;
    argv[1].punkVal = (IUnknown *)&arg0;
    argv[0].vt = VT_DISPATCH;
    argv[0].pdispVal = (IDispatch *)&arg1;

    DispInvokeCtx ictx;
    ictx.disp = stm;
    ictx.id = id_open;
    ictx.dp.rgvarg = argv;
    ictx.dp.rgdispidNamedArgs = NULL;
    ictx.dp.cArgs = 2;
    ictx.dp.cNamedArgs = 0;

    struct seh_node sn = { 0, 0 };
    int caught = seh_call(disp_invoke_thunk, &ictx, &sn);
    CHECK(caught == 1 && sn.code == 0xE0001442u, "disp_table Invoke SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
    CHECK(arg0.refs == 1, "SIB-H16CB-32 DispArg[0] leaked on arg[1] SEH unwind (arg0.refs=%ld, expected 1)", arg0.refs);
    CHECK(arg1.refs == 1, "SIB-H16CB-32 DispArg[1] leaked on SEH unwind (arg1.refs=%ld, expected 1)", arg1.refs);

    IDispatch_Release(stm);

    /* R2 regression: method returning owned COM object (ADODB.Command::CreateParameter) must not leak *res
     * when input DispArg Release() raises SEH during DispVarBox::clear_slots(). */
    CLSID cmd_clsid;
    hr = CLSIDFromProgID(L"ADODB.Command", &cmd_clsid);
    CHECK(hr == S_OK, "CLSIDFromProgID(ADODB.Command) hr=%#lx", (unsigned long)hr);
    if (hr != S_OK) return;
    IDispatch *cmd = NULL;
    hr = CoCreateInstance(&cmd_clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&cmd);
    CHECK(hr == S_OK && cmd != NULL, "CoCreateInstance(ADODB.Command) hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !cmd) return;

    LPOLESTR nm_cp = (LPOLESTR)L"CreateParameter";
    DISPID id_cp = -1;
    hr = IDispatch_GetIDsOfNames(cmd, &IID_NULL, &nm_cp, 1, 0, &id_cp);
    CHECK(hr == S_OK && id_cp == 6, "GetIDsOfNames(CreateParameter) hr=%#lx id=%ld", (unsigned long)hr, (long)id_cp);

    /* CreateParameter(Name, Type, Direction, Size, Value) in reverse order in rgvarg[0..4] */
    MockUnk val_unk = { g_mu_vtbl, 1, 1 };
    BSTR pname = SysAllocString(L"p0");
    VARIANT cpv[5];
    for (int i = 0; i < 5; i++) VariantInit(&cpv[i]);
    cpv[4].vt = VT_BSTR;    cpv[4].bstrVal = pname;
    cpv[3].vt = VT_I4;      cpv[3].lVal = 12; /* adVariant */
    cpv[2].vt = VT_I4;      cpv[2].lVal = 1;  /* adParamInput */
    cpv[1].vt = VT_I4;      cpv[1].lVal = 0;
    cpv[0].vt = VT_UNKNOWN; cpv[0].punkVal = (IUnknown *)&val_unk;

    DispInvokeCtx cctx;
    cctx.disp = cmd;
    cctx.id = id_cp;
    cctx.dp.rgvarg = cpv;
    cctx.dp.rgdispidNamedArgs = NULL;
    cctx.dp.cArgs = 5;
    cctx.dp.cNamedArgs = 0;

    struct seh_node sn2 = { 0, 0 };
    caught = seh_call(disp_invoke_thunk, &cctx, &sn2);
    CHECK(caught == 1 && sn2.code == 0xE0001444u, "CreateParameter clear_slots SEH caught=%d code=%#lx", caught, (unsigned long)sn2.code);
    /* If returned ADOParameterObj leaked, it would keep val_unk.refs == 2 instead of 1 */
    CHECK(val_unk.refs == 1, "SIB-H16CB-32 disp_run leaked *res on input-arg Release SEH (val_unk.refs=%ld, expected 1)", val_unk.refs);

    SysFreeString(pname);
    IDispatch_Release(cmd);
}

/* =========================================================================
 * 4. SIB-H16IO-13: mf_ext.h ActivateBase condwait recovery
 * ========================================================================= */
DEFINE_GUID(MF_ACTIVATE_MFT_CLSID_L, 0x6821c42b, 0x65a4, 0x4e82, 0x99, 0xbc, 0x9a, 0x88, 0x20, 0x5e, 0xcd, 0x0c);
DEFINE_GUID(CLSID_MockMfObj_L,       0x99161440, 0x4444, 0x4555, 0x86, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc);

static HANDLE g_mf_entered = NULL;
static HANDLE g_mf_block = NULL;
static HANDLE g_mf_b_entered = NULL;
static HANDLE g_mf_b_block = NULL;
static volatile LONG g_mf_mode = 0; /* 0 = block, 1 = raise SEH, 2 = succeed, 3 = serialized race check */
static volatile LONG g_mf_active_creates = 0;
static volatile LONG g_mf_max_concurrent = 0;
static volatile LONG g_mf_race_calls = 0;
static void *g_exit_act = NULL;
static volatile LONG g_exit_tls_done = 0;

typedef struct { void **vtbl; LONG refs; } MockCf;
static MockUnk g_mf_created_obj = { g_mu_vtbl, 1, 0 };

static HRESULT WINAPI mcf_qi(MockCf *s, REFIID r, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IClassFactory)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mcf_addref(MockCf *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mcf_release(MockCf *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mcf_create(MockCf *s, IUnknown *outer, REFIID riid, void **out)
{
    (void)s; (void)outer; (void)riid;
    if (!out) return E_POINTER;
    *out = NULL;
    LONG m = InterlockedCompareExchange(&g_mf_mode, 0, 0);
    if (m == 0) {
        if (g_mf_entered) SetEvent(g_mf_entered);
        if (g_mf_block) WaitForSingleObject(g_mf_block, INFINITE);
        return E_FAIL;
    }
    if (m == 1) {
        RaiseException(0xE0001443u, 0, 0, NULL);
        return E_FAIL;
    }
    if (m == 3) {
        LONG cur = InterlockedIncrement(&g_mf_active_creates);
        LONG prev = g_mf_max_concurrent;
        while (cur > prev) {
            LONG old = InterlockedCompareExchange(&g_mf_max_concurrent, cur, prev);
            if (old == prev) break;
            prev = old;
        }
        InterlockedIncrement(&g_mf_race_calls);
        if (g_mf_b_entered) SetEvent(g_mf_b_entered);
        if (g_mf_b_block) WaitForSingleObject(g_mf_b_block, 1500);
        InterlockedDecrement(&g_mf_active_creates);
        InterlockedIncrement(&g_mf_created_obj.refs);
        *out = &g_mf_created_obj;
        return S_OK;
    }
    InterlockedIncrement(&g_mf_created_obj.refs);
    *out = &g_mf_created_obj;
    return S_OK;
}
static HRESULT WINAPI mcf_lock(MockCf *s, BOOL f) { (void)s; (void)f; return S_OK; }
static void *g_mcf_vtbl[] = { mcf_qi, mcf_addref, mcf_release, mcf_create, mcf_lock };
static MockCf g_mf_cf = { g_mcf_vtbl, 1 };

/* IMFAttributes::SetGUID is slot 24; IMFActivate::ActivateObject=33, ShutdownObject=34, DetachObject=35 */
static HRESULT mf_act_set_guid(void *act, const GUID *k, const GUID *v)
{ return ((HRESULT (WINAPI *)(void *, const GUID *, const GUID *))SLOT(act, 24))(act, k, v); }
static HRESULT mf_act_activate(void *act, const GUID *iid, void **out)
{ return ((HRESULT (WINAPI *)(void *, const GUID *, void **))SLOT(act, 33))(act, iid, out); }
static HRESULT mf_act_shutdown(void *act)
{ return ((HRESULT (WINAPI *)(void *))SLOT(act, 34))(act); }

static DWORD WINAPI mf_creator_thread(void *arg)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *obj = NULL;
    mf_act_activate(arg, &IID_IUnknown, &obj);
    if (obj) IUnknown_Release((IUnknown *)obj);
    CoUninitialize();
    return 0;
}

static void mf_act_thunk(void *arg)
{
    void *obj = NULL;
    mf_act_activate(arg, &IID_IUnknown, &obj);
    if (obj) IUnknown_Release((IUnknown *)obj);
}

static void NTAPI mf_exit_tls_cb(PVOID dll, DWORD reason, PVOID res)
{
    (void)dll; (void)res;
    if (reason == DLL_PROCESS_DETACH && g_exit_act) {
        void *act = g_exit_act;
        g_exit_act = NULL;
        /* Both must break out immediately under tt_process_only_exiter() without hanging */
        mf_act_shutdown(act);
        void *obj = NULL;
        HRESULT hr = mf_act_activate(act, &IID_IUnknown, &obj);
        if (hr < 0 && !obj) InterlockedExchange(&g_exit_tls_done, 1);
    }
}
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK g_mf_exit_tls_reg = mf_exit_tls_cb;

static int run_mf_child(const char *mode)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE hm = LoadLibraryA("mfplat.dll");
    if (!hm) return 2;
    typedef HRESULT (WINAPI *CreateActFn)(void **);
    CreateActFn mk = (CreateActFn)(void *)GetProcAddress(hm, "MFCreateByteStreamHandlerInprocActivate");
    if (!mk) return 3;

    DWORD cookie = 0;
    if (CoRegisterClassObject(&CLSID_MockMfObj_L, (IUnknown *)&g_mf_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie) != S_OK)
        return 4;

    void *act = NULL;
    if (mk(&act) != S_OK || !act) return 5;
    if (mf_act_set_guid(act, &MF_ACTIVATE_MFT_CLSID_L, &CLSID_MockMfObj_L) != S_OK) return 6;

    if (strcmp(mode, "--mf-term") == 0) {
        g_mf_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_mf_block = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_mf_mode = 0;
        HANDLE th = CreateThread(NULL, 0, mf_creator_thread, act, 0, NULL);
        if (!th || WaitForSingleObject(g_mf_entered, 2000) != WAIT_OBJECT_0) return 10;
        TerminateThread(th, 0);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        /* Must NOT hang on creating_ after creator was terminated */
        if (mf_act_shutdown(act) != S_OK) return 11;
        /* Retry activation must now succeed */
        g_mf_mode = 2;
        void *obj = NULL;
        HRESULT hr = mf_act_activate(act, &IID_IUnknown, &obj);
        if (hr != S_OK || obj != &g_mf_created_obj) return 12;
        IUnknown_Release((IUnknown *)obj);
        mf_act_shutdown(act);
        IUnknown_Release((IUnknown *)act);
        CoRevokeClassObject(cookie);
        return 0;
    }
    if (strcmp(mode, "--mf-seh") == 0) {
        g_mf_mode = 1;
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(mf_act_thunk, act, &sn);
        if (caught != 1 || sn.code != 0xE0001443u) return 20;
        /* Must NOT hang on creating_ after creator unwound via SEH */
        if (mf_act_shutdown(act) != S_OK) return 21;
        g_mf_mode = 2;
        void *obj = NULL;
        HRESULT hr = mf_act_activate(act, &IID_IUnknown, &obj);
        if (hr != S_OK || obj != &g_mf_created_obj) return 22;
        IUnknown_Release((IUnknown *)obj);
        mf_act_shutdown(act);
        IUnknown_Release((IUnknown *)act);
        CoRevokeClassObject(cookie);
        return 0;
    }
    if (strcmp(mode, "--mf-race") == 0) {
        /* R2 regression: waiter B + third activator D after TerminateThread(A) must serialize create() with zero leak */
        g_mf_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_mf_block = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_mf_b_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_mf_b_block = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_mf_mode = 0;
        g_mf_active_creates = 0;
        g_mf_max_concurrent = 0;
        g_mf_race_calls = 0;
        g_mf_created_obj.refs = 1;
        HANDLE tA = CreateThread(NULL, 0, mf_creator_thread, act, 0, NULL);
        if (!tA || WaitForSingleObject(g_mf_entered, 2000) != WAIT_OBJECT_0) return 40;
        /* Switch mode to 3 BEFORE starting waiter B so once A dies, B runs mode 3 */
        InterlockedExchange(&g_mf_mode, 3);
        HANDLE tB = CreateThread(NULL, 0, mf_creator_thread, act, 0, NULL);
        if (!tB) return 41;
        Sleep(20);
        TerminateThread(tA, 0);
        WaitForSingleObject(tA, 2000);
        CloseHandle(tA);
        if (WaitForSingleObject(g_mf_b_entered, 2000) != WAIT_OBJECT_0) return 42;
        /* Start thread D while B is inside create() -> D must block until B finishes */
        HANDLE tD = CreateThread(NULL, 0, mf_creator_thread, act, 0, NULL);
        if (!tD) return 43;
        Sleep(40);
        SetEvent(g_mf_b_block);
        if (WaitForSingleObject(tB, 2000) != WAIT_OBJECT_0) return 44;
        if (WaitForSingleObject(tD, 2000) != WAIT_OBJECT_0) return 45;
        CloseHandle(tB);
        CloseHandle(tD);
        if (g_mf_max_concurrent != 1 || g_mf_race_calls != 1) return 46;
        if (mf_act_shutdown(act) != S_OK) return 47;
        IUnknown_Release((IUnknown *)act);
        if (g_mf_created_obj.refs != 1) return 48;
        CoRevokeClassObject(cookie);
        return 0;
    }
    if (strcmp(mode, "--mf-exit") == 0) {
        g_mf_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_mf_block = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_mf_mode = 0;
        HANDLE th = CreateThread(NULL, 0, mf_creator_thread, act, 0, NULL);
        if (!th || WaitForSingleObject(g_mf_entered, 2000) != WAIT_OBJECT_0) return 30;
        g_exit_act = act;
        /* ExitProcess freezes th while creating_==true, then invokes mf_exit_tls_cb(DLL_PROCESS_DETACH) */
        ExitProcess(0);
    }
    return 99;
}

static void run_mf_subcase(const char *flag, const char *label)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" %hs", exe, flag);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok != 0, "spawn %s failed err=%lu", label, (unsigned long)GetLastError());
    if (!ok) return;
    DWORD w = WaitForSingleObject(pi.hProcess, 3000);
    if (w != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 98);
        WaitForSingleObject(pi.hProcess, 1000);
        CHECK(0, "SIB-H16IO-13 %s HUNG (>3s timeout)", label);
    } else {
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "SIB-H16IO-13 %s child exit=%lu (expected 0)", label, (unsigned long)ec);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static void test_mf_activate(void)
{
    run_mf_subcase("--mf-term", "ActivateBase TerminateThread");
    run_mf_subcase("--mf-seh",  "ActivateBase SEH unwind");
    run_mf_subcase("--mf-race", "ActivateBase TerminateThread successor race");
    run_mf_subcase("--mf-exit", "ActivateBase ExitProcess only_exiter");
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strncmp(argv[1], "--mf-", 5) == 0)
        return run_mf_child(argv[1]);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (argc >= 2) {
        if (strcmp(argv[1], "--xa2") == 0) test_xaudio2_fx_params();
        else if (strcmp(argv[1], "--d2d") == 0) test_d2d1_stateblock();
        else if (strcmp(argv[1], "--disp") == 0) test_disp_table_seh();
        else if (strcmp(argv[1], "--mf") == 0) test_mf_activate();
        else { fprintf(stderr, "unknown flag: %s\n", argv[1]); return 2; }
    } else {
        test_xaudio2_fx_params();
        test_d2d1_stateblock();
        test_disp_table_seh();
        test_mf_activate();
    }
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H16_HDRS_1440 OK (%ld checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H16_HDRS_1440 FAILED (%ld passed, %ld failed)\n", g_pass, g_fail);
    return 1;
}
