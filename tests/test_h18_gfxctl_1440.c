/*
 * Regression tests for Bug Hunt 18 Slice 6 (D3D10 / DWrite / WIC / ComCtl32 / D2D1 / DirectML):
 *   1. H18F-1 (src/d3d10.cpp): BlendView/get_simple_state SelfPin UAF, dev1 SEH leak,
 *      re-entrant overwrite COM leak, guest-staged &descs[pos] and IID_ID3D10Device1_.
 *   2. H18F-2 & H18F-14 (src/dwrite_fontset.cpp): FontSet SelfPin across guest AppCalls,
 *      stack STL/ComPtr SEH leak, probed 2-arg GetPropertyValues *values, uncapped GetFilteredFonts.
 *   3. H18F-10 & H18F-14 (src/dwrite_text.cpp): TextAnalyzer SEH unwind across CallOuts
 *      (AnalyzeScript, AnalyzeBidi, AnalyzeNumberSubstitution, AnalyzeLineBreakpoints) +
 *      uncapped feature ranges (>65536).
 *   4. H18F-5 (src/wic.cpp, src/wic_meta.cpp): WICConvertBitmapSource / WICCreateBitmapFromSectionEx
 *      probe/poke/SEH leak, WICStream SelfPin on SetSize/Commit/Revert/LockRegion/UnlockRegion/Stat,
 *      wic_create_metadata_reader_from_container SEH leak + tt_poke.
 *   5. H18F-6 & H18F-14 (src/comctl32.cpp): ImageList_Write/Read guest-heap 64 KiB staging,
 *      stack row SEH unwind, BITMAPFILEHEADER.bfSize == total_size, uncapped MRU_MAX_DATA_.
 *   6. H18F-7 & H18F-14 (src/d2d1_list.cpp, src/d2d1_svg.cpp): CommandList::Stream guest-staged
 *      pointers & stack IIDs, d2d1_svg qi_svg_stream stack IIDs & 64 KiB guest-staged Serialize,
 *      uncapped SetTextValue (>1 MiB).
 *   7. H18F-12 & H18F-13 (src/directml.cpp): stack IID in DMLCreateDevice /
 *      DMLCreateDeviceFromD3D12CommandQueue, parse_bindings_state no silent wipe on invalid/huge count.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
static int g_pass = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } else { \
        g_pass++; \
    } \
} while (0)

#define SLOT(obj, idx) (((void **)(*(void **)(obj)))[(idx)])

/* On i386 non-LAA, guest addresses must be < 0x80000000 (host .rodata/glibc heap are >= 0x80000000). */
static int ptr_is_guest_laa_safe(const void *p)
{
    if (!p) return 1;
#ifdef __i386__
    return ((uintptr_t)p) < 0x80000000u;
#else
    return 1;
#endif
}

/* ---- Portable SEH wrapper (x64 & i386 MinGW) ---- */
struct seh_node {
    int (*filter)(struct seh_node *, EXCEPTION_RECORD *);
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
    if (!n->filter || !n->filter(n, r)) return ExceptionContinueSearch;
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
    if (!f->n->filter || !f->n->filter(f->n, r)) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0); f.handler = seh_call_handler; f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

#define TEST_SEH_CODE 0xE0001818u
static int seh_filter_custom(struct seh_node *n, EXCEPTION_RECORD *r)
{
    (void)n;
    return r->ExceptionCode == TEST_SEH_CODE;
}

static void *g_noacc = NULL;
static void *g_ro = NULL;

/* =========================================================================
 * 1. H18F-1 (src/d3d10.cpp)
 * ========================================================================= */
static const GUID L_IID_ID3D10Device1 = { 0x9b7e4c8f, 0x342c, 0x4106, { 0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0 } };

typedef struct MockStateObj {
    void **vtbl;
    LONG refs;
} MockStateObj;

static HRESULT WINAPI ms_qi(void *s, const GUID *riid, void **out)
{
    (void)riid;
    if (out) *out = NULL;
    (void)s;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockStateObj *)s)->refs); }
static ULONG WINAPI ms_release(void *s) { return (ULONG)InterlockedDecrement(&((MockStateObj *)s)->refs); }
static void *g_ms_vtbl[3] = { (void *)ms_qi, (void *)ms_addref, (void *)ms_release };

typedef struct MockD3D10Dev {
    void **vtbl;
    LONG refs;
    LONG dev1_refs;
    int qi_bad_ptr;
    int desc_bad_ptr;
    int support_dev1;
    int raise_in_create_bs1;
    int release_fx_on_bs;
    int release_fx_on_ds;
    int reenter_on_bs;
    int reenter_on_rs;
    void *fx_to_release;
    void *var_to_reenter;
    MockStateObj *bs_outer;
    MockStateObj *bs_inner;
    MockStateObj *ds_obj;
    MockStateObj *rs_outer;
    MockStateObj *rs_inner;
    MockStateObj *samp_obj;
    int bs_calls;
    int rs_calls;
} MockD3D10Dev;

typedef struct MockD3D10Dev1 {
    void **vtbl;
    MockD3D10Dev *parent;
} MockD3D10Dev1;

static HRESULT WINAPI d10_qi(void *self, const GUID *riid, void **out);
static ULONG WINAPI d10_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3D10Dev *)self)->refs); }
static ULONG WINAPI d10_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD3D10Dev *)self)->refs); }

static HRESULT WINAPI d10_stub_hr(void *self) { (void)self; return E_NOTIMPL; }

static HRESULT WINAPI d10_create_bs(void *self, const void *desc, void **out)
{
    MockD3D10Dev *d = (MockD3D10Dev *)self;
    if (!ptr_is_guest_laa_safe(desc)) d->desc_bad_ptr++;
    int c = ++d->bs_calls;
    if (d->reenter_on_bs && c == 1 && d->var_to_reenter) {
        typedef HRESULT (WINAPI *pGetBS)(void *, UINT, void **);
        void *inner_out = NULL;
        HRESULT hr = ((pGetBS)SLOT(d->var_to_reenter, 25))(d->var_to_reenter, 0, &inner_out);
        if (SUCCEEDED(hr) && inner_out) ((ULONG (WINAPI *)(void *))SLOT(inner_out, 2))(inner_out);
        InterlockedIncrement(&d->bs_outer->refs);
        *out = d->bs_outer;
        return S_OK;
    }
    if (d->reenter_on_bs && c == 2) {
        InterlockedIncrement(&d->bs_inner->refs);
        *out = d->bs_inner;
        return S_OK;
    }
    if (d->release_fx_on_bs && d->fx_to_release) {
        void *fx = d->fx_to_release;
        d->fx_to_release = NULL;
        ((ULONG (WINAPI *)(void *))SLOT(fx, 2))(fx);
    }
    InterlockedIncrement(&d->bs_outer->refs);
    *out = d->bs_outer;
    return S_OK;
}

static HRESULT WINAPI d10_create_ds(void *self, const void *desc, void **out)
{
    MockD3D10Dev *d = (MockD3D10Dev *)self;
    if (!ptr_is_guest_laa_safe(desc)) d->desc_bad_ptr++;
    if (d->release_fx_on_ds && d->fx_to_release) {
        void *fx = d->fx_to_release;
        d->fx_to_release = NULL;
        ((ULONG (WINAPI *)(void *))SLOT(fx, 2))(fx);
    }
    InterlockedIncrement(&d->ds_obj->refs);
    *out = d->ds_obj;
    return S_OK;
}

static HRESULT WINAPI d10_create_rs(void *self, const void *desc, void **out)
{
    MockD3D10Dev *d = (MockD3D10Dev *)self;
    if (!ptr_is_guest_laa_safe(desc)) d->desc_bad_ptr++;
    int c = ++d->rs_calls;
    if (d->reenter_on_rs && c == 1 && d->var_to_reenter) {
        typedef HRESULT (WINAPI *pGetRS)(void *, UINT, void **);
        void *inner_out = NULL;
        HRESULT hr = ((pGetRS)SLOT(d->var_to_reenter, 25))(d->var_to_reenter, 0, &inner_out);
        if (SUCCEEDED(hr) && inner_out) ((ULONG (WINAPI *)(void *))SLOT(inner_out, 2))(inner_out);
        InterlockedIncrement(&d->rs_outer->refs);
        *out = d->rs_outer;
        return S_OK;
    }
    if (d->reenter_on_rs && c == 2) {
        InterlockedIncrement(&d->rs_inner->refs);
        *out = d->rs_inner;
        return S_OK;
    }
    InterlockedIncrement(&d->rs_outer->refs);
    *out = d->rs_outer;
    return S_OK;
}

static HRESULT WINAPI d10_create_samp(void *self, const void *desc, void **out)
{
    MockD3D10Dev *d = (MockD3D10Dev *)self;
    if (!ptr_is_guest_laa_safe(desc)) d->desc_bad_ptr++;
    InterlockedIncrement(&d->samp_obj->refs);
    *out = d->samp_obj;
    return S_OK;
}

static HRESULT WINAPI d10_1_qi(void *self, const GUID *riid, void **out)
{
    MockD3D10Dev1 *d1 = (MockD3D10Dev1 *)self;
    if (!ptr_is_guest_laa_safe(riid)) d1->parent->qi_bad_ptr++;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI d10_1_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3D10Dev1 *)self)->parent->dev1_refs); }
static ULONG WINAPI d10_1_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD3D10Dev1 *)self)->parent->dev1_refs); }
static HRESULT WINAPI d10_1_create_bs1(void *self, const void *desc, void **out)
{
    MockD3D10Dev1 *d1 = (MockD3D10Dev1 *)self;
    if (!ptr_is_guest_laa_safe(desc)) d1->parent->desc_bad_ptr++;
    if (d1->parent->raise_in_create_bs1) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    InterlockedIncrement(&d1->parent->bs_outer->refs);
    *out = d1->parent->bs_outer;
    return S_OK;
}
static UINT WINAPI d10_1_get_fl(void *self) { (void)self; return 0xa100u; }

static void *g_d10_vtbl[104];
static void *g_d10_1_vtbl[104];
static MockD3D10Dev1 g_d10_1;

static HRESULT WINAPI d10_qi(void *self, const GUID *riid, void **out)
{
    MockD3D10Dev *d = (MockD3D10Dev *)self;
    if (!ptr_is_guest_laa_safe(riid)) d->qi_bad_ptr++;
    if (!out) return E_POINTER;
    *out = NULL;
    if (d->support_dev1 && memcmp(riid, &L_IID_ID3D10Device1, 16) == 0) {
        g_d10_1.vtbl = g_d10_1_vtbl;
        g_d10_1.parent = d;
        InterlockedIncrement(&d->dev1_refs);
        *out = &g_d10_1;
        return S_OK;
    }
    return E_NOINTERFACE;
}

/* Build minimal DXBC with an FX10 chunk containing 4 global state objects:
 * BlendState ("bs"), DepthStencilState ("ds"), RasterizerState ("rs"), SamplerState ("ss"). */
static size_t build_fx10_states_blob(uint8_t *buf, size_t cap, int is_fx41)
{
    memset(buf, 0, cap);
    /* Unstructured block:
     * 0: "\0" (4B)
     * 4: "bs\0\0" (4B), 8: "ds\0\0" (4B), 12: "rs\0\0" (4B), 16: "ss\0\0" (4B)
     * 20: Type BlendState (28B): name_off=4, base_ty=2(object), elems=0, total_sz=0, stride=0, packed_sz=0, raw_obj_type=20(Blend)
     * 48: Type DS (28B): name_off=8, base_ty=2, raw_obj_type=19(DS)
     * 76: Type RS (28B): name_off=12, base_ty=2, raw_obj_type=18(RS)
     * 104: Type Sampler (28B): name_off=16, base_ty=2, raw_obj_type=17(Sampler)
     */
    uint8_t unstruct[132];
    memset(unstruct, 0, sizeof(unstruct));
    memcpy(unstruct + 4, "bs", 3);
    memcpy(unstruct + 8, "ds", 3);
    memcpy(unstruct + 12, "rs", 3);
    memcpy(unstruct + 16, "ss", 3);
    uint32_t obj_types[4] = { 2u /* Blend */, 3u /* DS */, 4u /* RS */, 21u /* Sampler */ };
    uint32_t name_offs[4] = { 4u, 8u, 12u, 16u };
    uint32_t type_offs[4] = { 20u, 48u, 76u, 104u };
    for (int i = 0; i < 4; i++) {
        uint32_t *t = (uint32_t *)(unstruct + type_offs[i]);
        t[0] = name_offs[i];
        t[1] = 2u; /* object */
        t[6] = obj_types[i];
    }

    /* Structured block: 4 objects, each = { name_off, type_off, sem_off=0, bind_point=0xffffffff, nac=0, oac=0 } = 24 bytes */
    uint32_t structured[4 * 6];
    for (int i = 0; i < 4; i++) {
        structured[i * 6 + 0] = name_offs[i];
        structured[i * 6 + 1] = type_offs[i];
        structured[i * 6 + 2] = 0u;
        structured[i * 6 + 3] = 0xffffffffu;
        structured[i * 6 + 4] = 0u; /* nac */
        structured[i * 6 + 5] = 0u; /* oac */
    }

    uint32_t fx_hdr[19];
    memset(fx_hdr, 0, sizeof(fx_hdr));
    fx_hdr[0] = is_fx41 ? 0xfeff1011u : 0xfeff1001u;
    fx_hdr[3] = 4u; /* obj_count */
    fx_hdr[8] = sizeof(unstruct);

    uint32_t fx_size = (uint32_t)(sizeof(fx_hdr) + sizeof(unstruct) + sizeof(structured));
    uint32_t total = 32u + 4u + 8u + fx_size;
    if (total > cap) return 0;

    memcpy(buf, "DXBC", 4);
    uint32_t one = 1u, chunk_off = 36u;
    memcpy(buf + 24, &total, 4);
    memcpy(buf + 28, &one, 4);
    memcpy(buf + 32, &chunk_off, 4);
    memcpy(buf + 36, "FX10", 4);
    memcpy(buf + 40, &fx_size, 4);
    memcpy(buf + 44, fx_hdr, sizeof(fx_hdr));
    memcpy(buf + 44 + sizeof(fx_hdr), unstruct, sizeof(unstruct));
    memcpy(buf + 44 + sizeof(fx_hdr) + sizeof(unstruct), structured, sizeof(structured));
    return total;
}

struct d3d10_seh_ctx {
    void *bs_var;
};
static void d3d10_seh_call(void *arg)
{
    struct d3d10_seh_ctx *c = (struct d3d10_seh_ctx *)arg;
    typedef HRESULT (WINAPI *pGetBS)(void *, UINT, void **);
    void *out = NULL;
    (void)((pGetBS)SLOT(c->bs_var, 25))(c->bs_var, 0, &out);
}

static void test_h18f1_d3d10(void)
{
    for (int i = 0; i < 104; i++) {
        g_d10_vtbl[i] = (void *)d10_stub_hr;
        g_d10_1_vtbl[i] = (void *)d10_stub_hr;
    }
    g_d10_vtbl[0] = (void *)d10_qi;
    g_d10_vtbl[1] = (void *)d10_addref;
    g_d10_vtbl[2] = (void *)d10_release;
    g_d10_vtbl[83] = (void *)d10_create_bs;
    g_d10_vtbl[84] = (void *)d10_create_ds;
    g_d10_vtbl[85] = (void *)d10_create_rs;
    g_d10_vtbl[86] = (void *)d10_create_samp;

    g_d10_1_vtbl[0] = (void *)d10_1_qi;
    g_d10_1_vtbl[1] = (void *)d10_1_addref;
    g_d10_1_vtbl[2] = (void *)d10_1_release;
    g_d10_1_vtbl[99] = (void *)d10_1_create_bs1;
    g_d10_1_vtbl[100] = (void *)d10_1_get_fl;

    HMODULE h10 = LoadLibraryA("d3d10.dll");
    HMODULE h10_1 = LoadLibraryA("d3d10_1.dll");
    CHECK(h10 != NULL && h10_1 != NULL, "LoadLibrary d3d10/d3d10_1");
    if (!h10 || !h10_1) return;

    typedef HRESULT (WINAPI *pCreateFx)(void *, SIZE_T, UINT, void *, void *, void **);
    typedef const char *(WINAPI *pGetProf)(void *);
    pCreateFx create_fx = (pCreateFx)(void *)GetProcAddress(h10, "D3D10CreateEffectFromMemory");
    pCreateFx create_fx1 = (pCreateFx)(void *)GetProcAddress(h10_1, "D3D10CreateEffectFromMemory");
    pGetProf get_vs_prof = (pGetProf)(void *)GetProcAddress(h10, "D3D10GetVertexShaderProfile");
    CHECK(create_fx && create_fx1 && get_vs_prof, "d3d10 exports resolved");
    if (!create_fx || !create_fx1 || !get_vs_prof) return;

    /* 1a: D3D10GetVertexShaderProfile stack IID */
    MockD3D10Dev dev;
    memset(&dev, 0, sizeof(dev));
    dev.vtbl = g_d10_vtbl;
    dev.refs = 1;
    dev.support_dev1 = 1;
    const char *prof = get_vs_prof(&dev);
    CHECK(prof && strcmp(prof, "vs_4_1") == 0 && dev.qi_bad_ptr == 0 && dev.dev1_refs == 0,
          "H18F-1a GetVertexShaderProfile prof=%s qi_bad=%d dev1_refs=%ld",
          prof ? prof : "(null)", dev.qi_bad_ptr, dev.dev1_refs);

    uint8_t fx40[1024], fx41[1024];
    size_t sz40 = build_fx10_states_blob(fx40, sizeof(fx40), 0);
    size_t sz41 = build_fx10_states_blob(fx41, sizeof(fx41), 1);
    CHECK(sz40 > 0 && sz41 > 0, "built FX10 blobs");

    typedef void *(WINAPI *pGetVarByName)(void *, const char *);
    typedef void *(WINAPI *pAsView)(void *);
    typedef HRESULT (WINAPI *pGetState)(void *, UINT, void **);

    /* 1b: i386 non-LAA guest-staged &descs[pos] + IID_ID3D10Device1_ + dev1 SEH leak */
    MockStateObj bs_o = { g_ms_vtbl, 1 }, bs_i = { g_ms_vtbl, 1 }, ds_o = { g_ms_vtbl, 1 };
    MockStateObj rs_o = { g_ms_vtbl, 1 }, rs_i = { g_ms_vtbl, 1 }, ss_o = { g_ms_vtbl, 1 };
    dev.bs_outer = &bs_o; dev.bs_inner = &bs_i; dev.ds_obj = &ds_o;
    dev.rs_outer = &rs_o; dev.rs_inner = &rs_i; dev.samp_obj = &ss_o;

    void *fx = NULL;
    HRESULT hr = create_fx1(fx41, sz41, 0, &dev, NULL, &fx);
    CHECK(hr == S_OK && fx != NULL && dev.qi_bad_ptr == 0 && dev.dev1_refs == 0,
          "H18F-1b CreateEffectFromMemory(fx41) hr=0x%08lx qi_bad=%d dev1_refs=%ld",
          (unsigned long)hr, dev.qi_bad_ptr, dev.dev1_refs);
    if (fx) {
        /* Slot 10 of ID3D10Effect: GetVariableByName; Slots 19..22 of EffectVariable: AsBlend/AsDepthStencil/AsRasterizer/AsSampler */
        void *v_bs = ((pGetVarByName)SLOT(fx, 10))(fx, "bs");
        void *v_ds = ((pGetVarByName)SLOT(fx, 10))(fx, "ds");
        void *v_rs = ((pGetVarByName)SLOT(fx, 10))(fx, "rs");
        void *v_ss = ((pGetVarByName)SLOT(fx, 10))(fx, "ss");
        void *bs_v = v_bs ? ((pAsView)SLOT(v_bs, 19))(v_bs) : NULL; /* AsBlend */
        void *ds_v = v_ds ? ((pAsView)SLOT(v_ds, 20))(v_ds) : NULL; /* AsDepthStencil */
        void *rs_v = v_rs ? ((pAsView)SLOT(v_rs, 21))(v_rs) : NULL; /* AsRasterizer */
        void *ss_v = v_ss ? ((pAsView)SLOT(v_ss, 22))(v_ss) : NULL; /* AsSampler */

        /* Test SEH unwind in CreateBlendState1: dev1 must NOT leak! */
        dev.raise_in_create_bs1 = 1;
        struct d3d10_seh_ctx ctx = { bs_v };
        struct seh_node sn = { seh_filter_custom, 0 };
        CHECK(seh_call(d3d10_seh_call, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
              "H18F-1c CreateBlendState1 SEH caught");
        CHECK(dev.dev1_refs == 0 && dev.qi_bad_ptr == 0 && dev.desc_bad_ptr == 0,
              "H18F-1c dev1 not leaked on SEH: dev1_refs=%ld qi_bad=%d desc_bad=%d",
              dev.dev1_refs, dev.qi_bad_ptr, dev.desc_bad_ptr);
        dev.raise_in_create_bs1 = 0;

        /* Test GetDepthStencilState, GetRasterizerState, GetSampler desc pointer LAA safety */
        void *st = NULL;
        hr = ((pGetState)SLOT(ds_v, 25))(ds_v, 0, &st);
        CHECK(hr == S_OK && st == &ds_o, "H18F-1b GetDepthStencilState hr=0x%08lx", (unsigned long)hr);
        if (st) ((ULONG (WINAPI *)(void *))SLOT(st, 2))(st);
        st = NULL;
        hr = ((pGetState)SLOT(rs_v, 25))(rs_v, 0, &st);
        CHECK(hr == S_OK && st == &rs_o, "H18F-1b GetRasterizerState hr=0x%08lx", (unsigned long)hr);
        if (st) ((ULONG (WINAPI *)(void *))SLOT(st, 2))(st);
        st = NULL;
        hr = ((pGetState)SLOT(ss_v, 25))(ss_v, 0, &st);
        CHECK(hr == S_OK && st == &ss_o, "H18F-1b GetSampler hr=0x%08lx", (unsigned long)hr);
        if (st) ((ULONG (WINAPI *)(void *))SLOT(st, 2))(st);
        CHECK(dev.desc_bad_ptr == 0, "H18F-1b get_simple_state desc ptrs guest-staged (bad=%d)", dev.desc_bad_ptr);
        ((ULONG (WINAPI *)(void *))SLOT(fx, 2))(fx);
    }

    /* 1d: Re-entrant overwrite COM leak on BlendState and RasterizerState */
    dev.support_dev1 = 0;
    dev.bs_calls = 0; dev.rs_calls = 0;
    bs_o.refs = 1; bs_i.refs = 1; rs_o.refs = 1; rs_i.refs = 1;
    fx = NULL;
    hr = create_fx(fx40, sz40, 0, &dev, NULL, &fx);
    CHECK(hr == S_OK && fx != NULL, "H18F-1d create fx40 hr=0x%08lx", (unsigned long)hr);
    if (fx) {
        void *v_bs = ((pGetVarByName)SLOT(fx, 10))(fx, "bs");
        void *v_rs = ((pGetVarByName)SLOT(fx, 10))(fx, "rs");
        void *bs_v = ((pAsView)SLOT(v_bs, 19))(v_bs);
        void *rs_v = ((pAsView)SLOT(v_rs, 21))(v_rs);
        dev.reenter_on_bs = 1;
        dev.var_to_reenter = bs_v;
        void *st = NULL;
        hr = ((pGetState)SLOT(bs_v, 25))(bs_v, 0, &st);
        dev.reenter_on_bs = 0;
        CHECK(hr == S_OK && st == &bs_o && bs_i.refs == 1,
              "H18F-1d BlendState re-entrant overwrite released inner: hr=0x%08lx bs_i.refs=%ld",
              (unsigned long)hr, bs_i.refs);
        if (st) ((ULONG (WINAPI *)(void *))SLOT(st, 2))(st);

        dev.reenter_on_rs = 1;
        dev.var_to_reenter = rs_v;
        st = NULL;
        hr = ((pGetState)SLOT(rs_v, 25))(rs_v, 0, &st);
        dev.reenter_on_rs = 0;
        CHECK(hr == S_OK && st == &rs_o && rs_i.refs == 1,
              "H18F-1d RasterizerState re-entrant overwrite released inner: hr=0x%08lx rs_i.refs=%ld",
              (unsigned long)hr, rs_i.refs);
        if (st) ((ULONG (WINAPI *)(void *))SLOT(st, 2))(st);
        ((ULONG (WINAPI *)(void *))SLOT(fx, 2))(fx);
        CHECK(bs_o.refs == 1 && bs_i.refs == 1 && rs_o.refs == 1 && rs_i.refs == 1,
              "H18F-1d all state refs clean after fx release: %ld %ld %ld %ld",
              bs_o.refs, bs_i.refs, rs_o.refs, rs_i.refs);
    }

    /* 1e: SelfPin UAF when CreateBlendState / CreateDepthStencilState releases last fx ref */
    dev.bs_calls = 0;
    bs_o.refs = 1; ds_o.refs = 1;
    fx = NULL;
    hr = create_fx(fx40, sz40, 0, &dev, NULL, &fx);
    if (hr == S_OK && fx) {
        void *v_bs = ((pGetVarByName)SLOT(fx, 10))(fx, "bs");
        void *bs_v = ((pAsView)SLOT(v_bs, 19))(v_bs);
        dev.release_fx_on_bs = 1;
        dev.fx_to_release = fx;
        void *st = NULL;
        hr = ((pGetState)SLOT(bs_v, 25))(bs_v, 0, &st);
        dev.release_fx_on_bs = 0;
        CHECK(hr == S_OK && st == &bs_o && bs_o.refs == 2,
              "H18F-1e BlendView SelfPin survived last-ref release: hr=0x%08lx refs=%ld",
              (unsigned long)hr, bs_o.refs);
        if (st) ((ULONG (WINAPI *)(void *))SLOT(st, 2))(st);
        CHECK(bs_o.refs == 1, "H18F-1e BlendState ref clean after caller release: %ld", bs_o.refs);
    }

    fx = NULL;
    hr = create_fx(fx40, sz40, 0, &dev, NULL, &fx);
    if (hr == S_OK && fx) {
        void *v_ds = ((pGetVarByName)SLOT(fx, 10))(fx, "ds");
        void *ds_v = ((pAsView)SLOT(v_ds, 20))(v_ds);
        dev.release_fx_on_ds = 1;
        dev.fx_to_release = fx;
        void *st = NULL;
        hr = ((pGetState)SLOT(ds_v, 25))(ds_v, 0, &st);
        dev.release_fx_on_ds = 0;
        CHECK(hr == S_OK && st == &ds_o && ds_o.refs == 2,
              "H18F-1e DsView SelfPin survived last-ref release: hr=0x%08lx refs=%ld",
              (unsigned long)hr, ds_o.refs);
        if (st) ((ULONG (WINAPI *)(void *))SLOT(st, 2))(st);
        CHECK(ds_o.refs == 1, "H18F-1e DS ref clean after caller release: %ld", ds_o.refs);
    }
}

/* =========================================================================
 * 2. H18F-2 & H18F-14 (src/dwrite_fontset.cpp) + 3. H18F-10 (src/dwrite_text.cpp)
 * ========================================================================= */
static const GUID L_IID_IDWriteFactory3 = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };
static const GUID L_IID_IDWriteFontSet1 = { 0x7e9fda85, 0x6c92, 0x4053, { 0xbc, 0x47, 0x7a, 0xe3, 0x53, 0x0d, 0xb4, 0xd3 } };

typedef struct MockDwFile {
    void **vtbl;
    LONG refs;
    void *fs_to_release;
    int get_loader_calls;
} MockDwFile;

static HRESULT WINAPI mdwf_qi(void *s, const GUID *riid, void **o) { (void)s; (void)riid; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mdwf_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockDwFile *)s)->refs); }
static ULONG WINAPI mdwf_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockDwFile *)s)->refs); }
static HRESULT WINAPI mdwf_refkey(void *s, const void **k, UINT32 *sz)
{
    static const uint32_t key = 0x12345678u;
    (void)s;
    *k = &key;
    *sz = sizeof(key);
    return S_OK;
}
static HRESULT WINAPI mdwf_loader(void *s, void **out)
{
    MockDwFile *f = (MockDwFile *)s;
    f->get_loader_calls++;
    if (f->fs_to_release) {
        void *fs = f->fs_to_release;
        f->fs_to_release = NULL;
        ((ULONG (WINAPI *)(void *))SLOT(fs, 2))(fs);
    }
    *out = NULL;
    return E_FAIL;
}
static void *g_mdwf_vtbl[6] = { (void *)mdwf_qi, (void *)mdwf_ar, (void *)mdwf_rel, (void *)mdwf_refkey, (void *)mdwf_loader, (void *)d10_stub_hr };

typedef struct MockDwRef {
    void **vtbl;
    LONG refs;
    MockDwFile *file;
    void *fs_to_release;
} MockDwRef;

static HRESULT WINAPI mdwr_qi(void *s, const GUID *riid, void **o) { (void)s; (void)riid; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mdwr_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockDwRef *)s)->refs); }
static ULONG WINAPI mdwr_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockDwRef *)s)->refs); }
static UINT32 WINAPI mdwr_idx(void *s) { (void)s; return 0; }
static int WINAPI mdwr_sims(void *s) { (void)s; return 0; }
static HRESULT WINAPI mdwr_getfile(void *s, void **out)
{
    MockDwRef *r = (MockDwRef *)s;
    if (r->fs_to_release) {
        void *fs = r->fs_to_release;
        r->fs_to_release = NULL;
        ((ULONG (WINAPI *)(void *))SLOT(fs, 2))(fs);
    }
    InterlockedIncrement(&r->file->refs);
    *out = r->file;
    return S_OK;
}
static void *g_mdwr_vtbl[14] = {
    (void *)mdwr_qi, (void *)mdwr_ar, (void *)mdwr_rel,
    (void *)d10_stub_hr, (void *)d10_stub_hr, (void *)d10_stub_hr,
    (void *)mdwr_idx, (void *)mdwr_sims, (void *)mdwr_getfile,
    (void *)d10_stub_hr, (void *)d10_stub_hr, (void *)d10_stub_hr, (void *)d10_stub_hr, (void *)d10_stub_hr
};

typedef struct MockDwFace {
    void **vtbl;
    LONG refs;
    MockDwFile *file;
    int raise_in_idx;
} MockDwFace;

static HRESULT WINAPI mdwfc_qi(void *s, const GUID *riid, void **o) { (void)s; (void)riid; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mdwfc_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockDwFace *)s)->refs); }
static ULONG WINAPI mdwfc_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockDwFace *)s)->refs); }
static int WINAPI mdwfc_type(void *s) { (void)s; return 0; }
static HRESULT WINAPI mdwfc_getfiles(void *s, UINT32 *n, void **files)
{
    MockDwFace *fc = (MockDwFace *)s;
    if (!files) { *n = 1; return S_OK; }
    *n = 1;
    InterlockedIncrement(&fc->file->refs);
    files[0] = fc->file;
    return S_OK;
}
static UINT32 WINAPI mdwfc_idx(void *s)
{
    MockDwFace *fc = (MockDwFace *)s;
    if (fc->raise_in_idx) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return 0;
}
static int WINAPI mdwfc_sims(void *s) { (void)s; return 0; }
static void *g_mdwfc_vtbl[18] = {
    (void *)mdwfc_qi, (void *)mdwfc_ar, (void *)mdwfc_rel,
    (void *)mdwfc_type, (void *)mdwfc_getfiles, (void *)mdwfc_idx, (void *)mdwfc_sims,
    (void *)d10_stub_hr, (void *)d10_stub_hr, (void *)d10_stub_hr, (void *)d10_stub_hr,
    (void *)d10_stub_hr, (void *)d10_stub_hr, (void *)d10_stub_hr, (void *)d10_stub_hr,
    (void *)d10_stub_hr, (void *)d10_stub_hr, (void *)d10_stub_hr
};

struct dw_findface_ctx { void *fs; void *face; };
static void dw_findface_call(void *arg)
{
    struct dw_findface_ctx *c = (struct dw_findface_ctx *)arg;
    typedef HRESULT (WINAPI *pFindFace)(void *, void *, UINT32 *, BOOL *);
    UINT32 idx = 0; BOOL ex = FALSE;
    (void)((pFindFace)SLOT(c->fs, 6))(c->fs, c->face, &idx, &ex);
}

/* TextAnalyzer source/sink mocks for H18F-10 SEH unwind */
typedef struct MockTaSrc {
    void **vtbl;
    LONG refs;
    int raise_in_para;
    int raise_in_loc;
    int raise_in_ns;
    HRESULT ns_hr;
    const WCHAR *text;
    UINT32 text_len;
} MockTaSrc;

static HRESULT WINAPI mtas_qi(void *s, const GUID *r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mtas_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockTaSrc *)s)->refs); }
static ULONG WINAPI mtas_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockTaSrc *)s)->refs); }
static HRESULT WINAPI mtas_text_at(void *s, UINT32 pos, const WCHAR **p, UINT32 *n)
{
    MockTaSrc *m = (MockTaSrc *)s;
    if (pos >= m->text_len) { *p = NULL; *n = 0; return S_OK; }
    *p = m->text + pos;
    *n = m->text_len - pos;
    return S_OK;
}
static HRESULT WINAPI mtas_text_before(void *s, UINT32 pos, const WCHAR **p, UINT32 *n)
{ (void)s; (void)pos; *p = NULL; *n = 0; return S_OK; }
static int WINAPI mtas_para(void *s)
{
    MockTaSrc *m = (MockTaSrc *)s;
    if (m->raise_in_para) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return 0;
}
static HRESULT WINAPI mtas_loc(void *s, UINT32 pos, UINT32 *n, const WCHAR **l)
{
    MockTaSrc *m = (MockTaSrc *)s;
    (void)pos;
    if (m->raise_in_loc) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *n = m->text_len;
    *l = L"en-US";
    return S_OK;
}
static HRESULT WINAPI mtas_ns(void *s, UINT32 pos, UINT32 *n, void **ns)
{
    MockTaSrc *m = (MockTaSrc *)s;
    (void)pos;
    if (m->raise_in_ns) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *n = m->text_len;
    *ns = NULL;
    return m->ns_hr;
}
static void *g_mtas_vtbl[8] = {
    (void *)mtas_qi, (void *)mtas_ar, (void *)mtas_rel,
    (void *)mtas_text_at, (void *)mtas_text_before, (void *)mtas_para, (void *)mtas_loc, (void *)mtas_ns
};

typedef struct MockTaSink {
    void **vtbl;
    LONG refs;
    int raise_mode; /* 1=script, 2=bp, 3=bidi, 4=ns */
    HRESULT ok_hr;
} MockTaSink;

static HRESULT WINAPI mtak_qi(void *s, const GUID *r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mtak_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockTaSink *)s)->refs); }
static ULONG WINAPI mtak_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockTaSink *)s)->refs); }
static HRESULT WINAPI mtak_script(void *s, UINT32 p, UINT32 n, const void *sa)
{ (void)p; (void)n; (void)sa; if (((MockTaSink *)s)->raise_mode == 1) RaiseException(TEST_SEH_CODE, 0, 0, NULL); return ((MockTaSink *)s)->ok_hr; }
static HRESULT WINAPI mtak_bp(void *s, UINT32 p, UINT32 n, const void *bp)
{ (void)p; (void)n; (void)bp; if (((MockTaSink *)s)->raise_mode == 2) RaiseException(TEST_SEH_CODE, 0, 0, NULL); return ((MockTaSink *)s)->ok_hr; }
static HRESULT WINAPI mtak_bidi(void *s, UINT32 p, UINT32 n, UINT8 ex, UINT8 res)
{ (void)p; (void)n; (void)ex; (void)res; if (((MockTaSink *)s)->raise_mode == 3) RaiseException(TEST_SEH_CODE, 0, 0, NULL); return ((MockTaSink *)s)->ok_hr; }
static HRESULT WINAPI mtak_ns(void *s, UINT32 p, UINT32 n, void *ns)
{ (void)p; (void)n; (void)ns; if (((MockTaSink *)s)->raise_mode == 4) RaiseException(TEST_SEH_CODE, 0, 0, NULL); return ((MockTaSink *)s)->ok_hr; }
static void *g_mtak_vtbl[7] = {
    (void *)mtak_qi, (void *)mtak_ar, (void *)mtak_rel,
    (void *)mtak_script, (void *)mtak_bp, (void *)mtak_bidi, (void *)mtak_ns
};

struct ta_seh_ctx { void *ta; void *src; void *sink; int slot; UINT32 len; };
static void ta_seh_call(void *arg)
{
    struct ta_seh_ctx *c = (struct ta_seh_ctx *)arg;
    typedef HRESULT (WINAPI *pAnalyze)(void *, void *, UINT32, UINT32, void *);
    (void)((pAnalyze)SLOT(c->ta, c->slot))(c->ta, c->src, 0, c->len, c->sink);
}

static void test_h18f2_h18f10_dwrite(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary dwrite.dll");
    if (!hdw) return;
    typedef HRESULT (WINAPI *pDWriteCreateFactory)(int, const GUID *, void **);
    pDWriteCreateFactory create_fac = (pDWriteCreateFactory)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(create_fac != NULL, "DWriteCreateFactory");
    if (!create_fac) return;

    void *f3 = NULL;
    HRESULT hr = create_fac(0 /* SHARED */, &L_IID_IDWriteFactory3, &f3);
    CHECK(hr == S_OK && f3 != NULL, "DWriteCreateFactory(Factory3) hr=0x%08lx", (unsigned long)hr);
    if (!f3) return;

    /* 2a: 2-arg FontSet::GetPropertyValues with unwritable *values must return E_INVALIDARG */
    typedef HRESULT (WINAPI *pGetSysFontSet)(void *, void **);
    typedef HRESULT (WINAPI *pGetPropVals2)(void *, int, void **);
    typedef HRESULT (WINAPI *pFindRef)(void *, void *, UINT32 *, BOOL *);
    typedef HRESULT (WINAPI *pCreateBuilder)(void *, void **);
    typedef HRESULT (WINAPI *pAddRefProps)(void *, void *, const void *, UINT32);
    typedef HRESULT (WINAPI *pCreateSet)(void *, void **);
    typedef HRESULT (WINAPI *pGetFirstRes)(void *, void **);
    typedef HRESULT (WINAPI *pGetFiltered)(void *, const UINT32 *, UINT32, void **);
    typedef UINT32 (WINAPI *pGetCount)(void *);

    void *sys_fs = NULL;
    /* IDWriteFactory3 slot 35 = GetSystemFontSet, slot 36 = CreateFontSetBuilder */
    hr = ((pGetSysFontSet)SLOT(f3, 35))(f3, &sys_fs);
    CHECK(hr == S_OK && sys_fs != NULL, "GetSystemFontSet hr=0x%08lx", (unsigned long)hr);
    if (sys_fs) {
        /* Slot 7 of IDWriteFontSet: 2-arg GetPropertyValues(id, values) */
        hr = ((pGetPropVals2)SLOT(sys_fs, 7))(sys_fs, 1 /* FAMILY_NAME */, (void **)g_ro);
        CHECK(hr == E_INVALIDARG, "H18F-2a 2-arg GetPropertyValues(RO) expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);

        /* H18F-2c: FindFontFace SEH unwind must NOT leak ofile */
        MockDwFile mf = { g_mdwf_vtbl, 1, NULL, 0 };
        MockDwFace mfc = { g_mdwfc_vtbl, 1, &mf, 1 };
        struct dw_findface_ctx fctx = { sys_fs, &mfc };
        struct seh_node sn = { seh_filter_custom, 0 };
        CHECK(seh_call(dw_findface_call, &fctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
              "H18F-2c FindFontFace SEH caught");
        CHECK(mf.refs == 1, "H18F-2c FindFontFace SEH did not leak ofile (refs=%ld)", mf.refs);

        /* H18F-14: GetFilteredFonts with 65537 indices (> old 65536 cap) */
        void *fs1 = NULL;
        if (SUCCEEDED(((HRESULT (WINAPI *)(void *, const GUID *, void **))SLOT(sys_fs, 0))(sys_fs, &L_IID_IDWriteFontSet1, &fs1)) && fs1) {
            UINT32 sys_cnt = ((pGetCount)SLOT(sys_fs, 3))(sys_fs);
            if (sys_cnt > 0) {
                UINT32 big_n = 65537u;
                UINT32 *idxs = (UINT32 *)calloc(big_n, sizeof(UINT32));
                if (idxs) {
                    void *filt = NULL;
                    /* IDWriteFontSet1 slot 15 = GetFilteredFonts(indices, count, fontset) */
                    hr = ((pGetFiltered)SLOT(fs1, 15))(fs1, idxs, big_n, &filt);
                    CHECK(hr == S_OK && filt != NULL && ((pGetCount)SLOT(filt, 3))(filt) == big_n,
                          "H18F-14 GetFilteredFonts(65537) hr=0x%08lx cnt=%u",
                          (unsigned long)hr, filt ? ((pGetCount)SLOT(filt, 3))(filt) : 0u);
                    if (filt) ((ULONG (WINAPI *)(void *))SLOT(filt, 2))(filt);
                    free(idxs);
                }
            }
            ((ULONG (WINAPI *)(void *))SLOT(fs1, 2))(fs1);
        }
        ((ULONG (WINAPI *)(void *))SLOT(sys_fs, 2))(sys_fs);
    }

    /* H18F-2b & 2d: SelfPin in FindFontFaceReference and GetFirstFontResources */
    void *builder = NULL;
    hr = ((pCreateBuilder)SLOT(f3, 36))(f3, &builder);
    CHECK(hr == S_OK && builder != NULL, "CreateFontSetBuilder hr=0x%08lx", (unsigned long)hr);
    if (builder) {
        MockDwFile custom_file = { g_mdwf_vtbl, 1, NULL, 0 };
        MockDwRef custom_ref = { g_mdwr_vtbl, 1, &custom_file, NULL };
        struct { int id; const WCHAR *val; const WCHAR *loc; } fprop = { 1 /* FAMILY_NAME */, L"H18Test", L"en-US" };
        /* IDWriteFontSetBuilder slot 3 = AddFontFaceReference(ref, props, count), slot 6 = CreateFontSet */
        hr = ((pAddRefProps)SLOT(builder, 3))(builder, &custom_ref, &fprop, 1);
        CHECK(hr == S_OK, "AddFontFaceReference hr=0x%08lx", (unsigned long)hr);
        void *fs = NULL;
        hr = ((pCreateSet)SLOT(builder, 6))(builder, &fs);
        CHECK(hr == S_OK && fs != NULL, "CreateFontSet hr=0x%08lx", (unsigned long)hr);
        if (fs) {
            /* 2b: FindFontFaceReference releases last external ref to fs inside GetFontFile */
            MockDwFile probe_file = { g_mdwf_vtbl, 1, NULL, 0 };
            MockDwRef probe_ref = { g_mdwr_vtbl, 1, &probe_file, fs };
            UINT32 idx = 99; BOOL ex = FALSE;
            hr = ((pFindRef)SLOT(fs, 5))(fs, &probe_ref, &idx, &ex);
            CHECK(hr == S_OK && probe_ref.fs_to_release == NULL && probe_file.refs == 1,
                  "H18F-2b FindFontFaceReference SelfPin hr=0x%08lx probe_file.refs=%ld",
                  (unsigned long)hr, probe_file.refs);
        }
        /* 2d: GetFirstFontResources releases last external ref to fs inside custom_file::GetLoader */
        void *fs2 = NULL;
        hr = ((pCreateSet)SLOT(builder, 6))(builder, &fs2);
        if (hr == S_OK && fs2) {
            void *fs2_1 = NULL;
            if (SUCCEEDED(((HRESULT (WINAPI *)(void *, const GUID *, void **))SLOT(fs2, 0))(fs2, &L_IID_IDWriteFontSet1, &fs2_1)) && fs2_1) {
                ((ULONG (WINAPI *)(void *))SLOT(fs2, 2))(fs2); /* fs2_1 holds the only ref */
                custom_file.fs_to_release = fs2_1;
                void *first_out = NULL;
                /* IDWriteFontSet1 slot 14 = GetFirstFontResources */
                hr = ((pGetFirstRes)SLOT(fs2_1, 14))(fs2_1, &first_out);
                CHECK(hr == S_OK && first_out != NULL && custom_file.fs_to_release == NULL,
                      "H18F-2d GetFirstFontResources SelfPin hr=0x%08lx out=%p", (unsigned long)hr, first_out);
                if (first_out) ((ULONG (WINAPI *)(void *))SLOT(first_out, 2))(first_out);
            } else {
                ((ULONG (WINAPI *)(void *))SLOT(fs2, 2))(fs2);
            }
        }
        ((ULONG (WINAPI *)(void *))SLOT(builder, 2))(builder);
    }

    /* H18F-10: TextAnalyzer SEH unwind across CallOuts */
    typedef HRESULT (WINAPI *pCreateTA)(void *, void **);
    void *ta = NULL;
    /* IDWriteFactory slot 21 = CreateTextAnalyzer */
    hr = ((pCreateTA)SLOT(f3, 21))(f3, &ta);
    CHECK(hr == S_OK && ta != NULL, "CreateTextAnalyzer hr=0x%08lx", (unsigned long)hr);
    if (ta) {
        static const WCHAR sample[] = L"Hello 12345 world!";
        UINT32 slen = (UINT32)(sizeof(sample) / sizeof(WCHAR) - 1);
        MockTaSrc src = { g_mtas_vtbl, 1, 0, 0, 0, S_OK, sample, slen };
        MockTaSink sink = { g_mtak_vtbl, 1, 0, S_OK };
        struct seh_node sn = { seh_filter_custom, 0 };

        /* S_FALSE callback parity: Analyze{Script,Bidi,NumberSubstitution} must return S_OK */
        typedef HRESULT (WINAPI *pAnalyze)(void *, void *, UINT32, UINT32, void *);
        sink.ok_hr = S_FALSE;
        src.ns_hr = S_FALSE;
        CHECK(((pAnalyze)SLOT(ta, 3))(ta, &src, 0, slen, &sink) == S_OK, "R1 AnalyzeScript S_FALSE callback -> S_OK");
        CHECK(((pAnalyze)SLOT(ta, 4))(ta, &src, 0, slen, &sink) == S_OK, "R1 AnalyzeBidi S_FALSE callback -> S_OK");
        CHECK(((pAnalyze)SLOT(ta, 5))(ta, &src, 0, slen, &sink) == S_OK, "R1 AnalyzeNumberSubstitution S_FALSE callback -> S_OK");
        sink.ok_hr = S_OK;
        src.ns_hr = S_OK;

        /* AnalyzeScript (slot 3) */
        sink.raise_mode = 1;
        struct ta_seh_ctx c1 = { ta, &src, &sink, 3, slen };
        CHECK(seh_call(ta_seh_call, &c1, &sn) == 1 && sn.code == TEST_SEH_CODE, "H18F-10 AnalyzeScript SEH");

        /* AnalyzeBidi (slot 4) */
        sink.raise_mode = 3;
        struct ta_seh_ctx c2 = { ta, &src, &sink, 4, slen };
        CHECK(seh_call(ta_seh_call, &c2, &sn) == 1 && sn.code == TEST_SEH_CODE, "H18F-10 AnalyzeBidi SEH");

        /* AnalyzeNumberSubstitution (slot 5) */
        sink.raise_mode = 0; src.raise_in_ns = 1;
        struct ta_seh_ctx c3 = { ta, &src, &sink, 5, slen };
        CHECK(seh_call(ta_seh_call, &c3, &sn) == 1 && sn.code == TEST_SEH_CODE, "H18F-10 AnalyzeNumberSubstitution SEH");
        src.raise_in_ns = 0;

        /* AnalyzeLineBreakpoints (slot 6) */
        sink.raise_mode = 2;
        struct ta_seh_ctx c4 = { ta, &src, &sink, 6, slen };
        CHECK(seh_call(ta_seh_call, &c4, &sn) == 1 && sn.code == TEST_SEH_CODE, "H18F-10 AnalyzeLineBreakpoints SEH");

        /* H18F-14: GetGlyphs with 65537 empty feature ranges (> old DWRITE_MAX_FEATURE_RANGES) */
        if (1) {
            typedef HRESULT (WINAPI *pGetSysFC)(void *, void **, BOOL);
            void *fc = NULL;
            if (SUCCEEDED(((pGetSysFC)SLOT(f3, 3))(f3, &fc, FALSE)) && fc) {
                void *fam = NULL, *font = NULL, *face = NULL;
                typedef HRESULT (WINAPI *pGetFam)(void *, UINT32, void **);
                typedef HRESULT (WINAPI *pGetFont)(void *, UINT32, void **);
                typedef HRESULT (WINAPI *pCreateFace)(void *, void **);
                if (SUCCEEDED(((pGetFam)SLOT(fc, 4))(fc, 0, &fam)) && fam &&
                    SUCCEEDED(((pGetFont)SLOT(fam, 5))(fam, 0, &font)) && font &&
                    SUCCEEDED(((pCreateFace)SLOT(font, 13))(font, &face)) && face) {
                    UINT32 nr = 65537u;
                    const void **feats = (const void **)calloc(nr, sizeof(void *));
                    UINT32 *flens = (UINT32 *)calloc(nr, sizeof(UINT32));
                    if (feats && flens) {
                        struct { UINT16 script; UINT32 shapes; } sa = { 0, 0 };
                        UINT16 cl[4] = {0}, gl[16] = {0};
                        UINT16 tp[4] = {0}, gp[16] = {0};
                        UINT32 gc = 0;
                        typedef HRESULT (WINAPI *pGetGlyphs)(void *, const WCHAR *, UINT32, void *, BOOL, BOOL, const void *,
                            const WCHAR *, void *, const void **, const UINT32 *, UINT32, UINT32, UINT16 *, void *, UINT16 *, void *, UINT32 *);
                        hr = ((pGetGlyphs)SLOT(ta, 7))(ta, L"AB", 2, face, FALSE, FALSE, &sa, NULL, NULL,
                            feats, flens, nr, 16, cl, tp, gl, gp, &gc);
                        CHECK(hr == S_OK && gc >= 2, "H18F-14 GetGlyphs(65537 feature ranges) hr=0x%08lx gc=%u",
                              (unsigned long)hr, gc);
                    }
                    free(feats); free(flens);
                } else {
                    CHECK(0, "H18F-14 failed to acquire system font face for GetGlyphs");
                }
                if (face) ((ULONG (WINAPI *)(void *))SLOT(face, 2))(face);
                if (font) ((ULONG (WINAPI *)(void *))SLOT(font, 2))(font);
                if (fam) ((ULONG (WINAPI *)(void *))SLOT(fam, 2))(fam);
                ((ULONG (WINAPI *)(void *))SLOT(fc, 2))(fc);
            }
        }
        ((ULONG (WINAPI *)(void *))SLOT(ta, 2))(ta);
    }
    ((ULONG (WINAPI *)(void *))SLOT(f3, 2))(f3);
}

/* =========================================================================
 * 4. H18F-5 (src/wic.cpp & src/wic_meta.cpp)
 * ========================================================================= */
static const GUID L_GUID_WICPixelFormat32bppBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };
static const GUID L_GUID_WICPixelFormat24bppRGB  = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0d } };
static const GUID L_CLSID_WICImagingFactory      = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID L_IID_IWICComponentFactory     = { 0x412d0c3a, 0x9650, 0x44fa, { 0xaf, 0x5b, 0xdd, 0x2a, 0x06, 0xc8, 0xe8, 0xfb } };
static const GUID L_GUID_ContainerFormatPng      = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb, 0xcd, 0x61, 0x37, 0x42, 0x5f, 0xae, 0xaf } };

typedef struct MockWicSrc {
    void **vtbl;
    LONG refs;
    GUID fmt;
    void *protect_page;
    int raise_on_getfmt_call;
    int getfmt_calls;
} MockWicSrc;

static HRESULT WINAPI mws_qi(void *s, const GUID *r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mws_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockWicSrc *)s)->refs); }
static ULONG WINAPI mws_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockWicSrc *)s)->refs); }
static HRESULT WINAPI mws_getsize(void *s, UINT *w, UINT *h)
{ (void)s; *w = 2; *h = 2; return S_OK; }
static HRESULT WINAPI mws_getfmt(void *s, GUID *g)
{
    MockWicSrc *m = (MockWicSrc *)s;
    int c = ++m->getfmt_calls;
    if (m->raise_on_getfmt_call > 0 && c == m->raise_on_getfmt_call)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *g = m->fmt;
    if (m->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(m->protect_page, 4096, PAGE_READONLY, &oldp);
    }
    return S_OK;
}
static HRESULT WINAPI mws_getres(void *s, double *x, double *y) { (void)s; *x = 96; *y = 96; return S_OK; }
static HRESULT WINAPI mws_copypal(void *s, void *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mws_copypx(void *s, const void *r, UINT st, UINT sz, BYTE *b)
{ (void)s; (void)r; (void)st; memset(b, 0, sz); return S_OK; }
static void *g_mws_vtbl[8] = {
    (void *)mws_qi, (void *)mws_ar, (void *)mws_rel,
    (void *)mws_getsize, (void *)mws_getfmt, (void *)mws_getres, (void *)mws_copypal, (void *)mws_copypx
};

struct wic_conv_ctx { HRESULT (WINAPI *fn)(const GUID *, void *, void **); const GUID *dst; void *src; void **out; };
static void wic_conv_call(void *arg)
{
    struct wic_conv_ctx *c = (struct wic_conv_ctx *)arg;
    (void)c->fn(c->dst, c->src, c->out);
}

/* Mock IStream for WICStream SelfPin + wic_meta post-AppCall / SEH tests */
typedef struct MockWicStm {
    void **vtbl;
    LONG refs;
    void *wic_stm_to_release;
    int saw_zero_refs;
    void *protect_page;
    int raise_in_read;
    int read_calls;
} MockWicStm;

static void mwst_trigger_release(MockWicStm *m)
{
    if (m->wic_stm_to_release) {
        void *ws = m->wic_stm_to_release;
        m->wic_stm_to_release = NULL;
        ((ULONG (WINAPI *)(void *))SLOT(ws, 2))(ws);
        if (InterlockedCompareExchange(&m->refs, 0, 0) <= 0) m->saw_zero_refs++;
    }
}
static HRESULT WINAPI mwst_qi(void *s, const GUID *r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mwst_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockWicStm *)s)->refs); }
static ULONG WINAPI mwst_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockWicStm *)s)->refs); }
static HRESULT WINAPI mwst_read(void *s, void *pv, ULONG cb, ULONG *got)
{
    MockWicStm *m = (MockWicStm *)s;
    m->read_calls++;
    if (m->raise_in_read && m->read_calls >= 2) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (m->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(m->protect_page, 4096, PAGE_READONLY, &oldp);
    }
    (void)pv; (void)cb;
    if (got) *got = 0;
    return S_FALSE;
}
static HRESULT WINAPI mwst_write(void *s, const void *pv, ULONG cb, ULONG *put)
{ (void)s; (void)pv; if (put) *put = cb; return S_OK; }
static HRESULT WINAPI mwst_seek(void *s, LARGE_INTEGER mv, DWORD org, ULARGE_INTEGER *np)
{ (void)s; (void)mv; (void)org; if (np) np->QuadPart = 0; return S_OK; }
static HRESULT WINAPI mwst_setsize(void *s, ULARGE_INTEGER n) { (void)n; mwst_trigger_release((MockWicStm *)s); return S_OK; }
static HRESULT WINAPI mwst_copyto(void *s, void *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI mwst_commit(void *s, DWORD f) { (void)f; mwst_trigger_release((MockWicStm *)s); return S_OK; }
static HRESULT WINAPI mwst_revert(void *s) { mwst_trigger_release((MockWicStm *)s); return S_OK; }
static HRESULT WINAPI mwst_lock(void *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD t)
{ (void)a; (void)b; (void)t; mwst_trigger_release((MockWicStm *)s); return S_OK; }
static HRESULT WINAPI mwst_unlock(void *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD t)
{ (void)a; (void)b; (void)t; mwst_trigger_release((MockWicStm *)s); return S_OK; }
static HRESULT WINAPI mwst_stat(void *s, STATSTG *st, DWORD f)
{ (void)f; mwst_trigger_release((MockWicStm *)s); if (st) memset(st, 0, sizeof(*st)); return S_OK; }
static HRESULT WINAPI mwst_clone(void *s, void **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static void *g_mwst_vtbl[14] = {
    (void *)mwst_qi, (void *)mwst_ar, (void *)mwst_rel,
    (void *)mwst_read, (void *)mwst_write, (void *)mwst_seek,
    (void *)mwst_setsize, (void *)mwst_copyto, (void *)mwst_commit,
    (void *)mwst_revert, (void *)mwst_lock, (void *)mwst_unlock, (void *)mwst_stat, (void *)mwst_clone
};

/* Mock IWICMetadataReader + IWICMetadataBlockReader for nested QueryReader::GetEnumerator OOM check */
static const GUID L_GUID_MetaFmtIfd = { 0x537396c6, 0x2d8a, 0x4bb6, { 0x9b, 0xf8, 0x2f, 0x0a, 0x8e, 0x2a, 0x3a, 0xdf } };
typedef struct MockHugeMetaReader {
    void **vtbl;
    LONG refs;
    int getval_calls;
} MockHugeMetaReader;
static HRESULT WINAPI mhmr_qi(void *s, const GUID *r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mhmr_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockHugeMetaReader *)s)->refs); }
static ULONG WINAPI mhmr_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockHugeMetaReader *)s)->refs); }
static HRESULT WINAPI mhmr_fmt(void *s, GUID *g) { (void)s; *g = L_GUID_MetaFmtIfd; return S_OK; }
static HRESULT WINAPI mhmr_info(void *s, void **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mhmr_cnt(void *s, UINT *n) { (void)s; *n = 0xFFFFFFFFu; return S_OK; }
static HRESULT WINAPI mhmr_val_idx(void *s, UINT i, void *sc, void *id, void *v)
{ (void)i; (void)sc; (void)id; (void)v; ((MockHugeMetaReader *)s)->getval_calls++; return E_FAIL; }
static HRESULT WINAPI mhmr_val(void *s, const void *sc, const void *id, void *v)
{ (void)s; (void)sc; (void)id; (void)v; return E_FAIL; }
static HRESULT WINAPI mhmr_enum(void *s, void **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static void *g_mhmr_vtbl[9] = {
    (void *)mhmr_qi, (void *)mhmr_ar, (void *)mhmr_rel,
    (void *)mhmr_fmt, (void *)mhmr_info, (void *)mhmr_cnt,
    (void *)mhmr_val_idx, (void *)mhmr_val, (void *)mhmr_enum
};

typedef struct MockSingleBlockReader {
    void **vtbl;
    LONG refs;
    MockHugeMetaReader *child;
} MockSingleBlockReader;
static HRESULT WINAPI msbr_qi(void *s, const GUID *r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI msbr_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockSingleBlockReader *)s)->refs); }
static ULONG WINAPI msbr_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockSingleBlockReader *)s)->refs); }
static HRESULT WINAPI msbr_fmt(void *s, GUID *g) { (void)s; *g = L_GUID_ContainerFormatPng; return S_OK; }
static HRESULT WINAPI msbr_cnt(void *s, UINT *n) { (void)s; *n = 1; return S_OK; }
static HRESULT WINAPI msbr_get(void *s, UINT i, void **o)
{
    MockSingleBlockReader *b = (MockSingleBlockReader *)s;
    if (i != 0) { *o = NULL; return E_INVALIDARG; }
    InterlockedIncrement(&b->child->refs);
    *o = b->child;
    return S_OK;
}
static HRESULT WINAPI msbr_enum(void *s, void **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static void *g_msbr_vtbl[7] = {
    (void *)msbr_qi, (void *)msbr_ar, (void *)msbr_rel,
    (void *)msbr_fmt, (void *)msbr_cnt, (void *)msbr_get, (void *)msbr_enum
};

struct meta_seh_ctx { void *cf; void *stm; };
static void meta_seh_call(void *arg)
{
    struct meta_seh_ctx *c = (struct meta_seh_ctx *)arg;
    typedef HRESULT (WINAPI *pCreateMR)(void *, const GUID *, const GUID *, DWORD, void *, void **);
    void *mr = NULL;
    /* IWICComponentFactory slot 29 = CreateMetadataReaderFromContainer */
    (void)((pCreateMR)SLOT(c->cf, 29))(c->cf, &L_GUID_ContainerFormatPng, NULL, 0, c->stm, &mr);
}

static void test_h18f5_wic(void)
{
    HMODULE hwic = LoadLibraryA("windowscodecs.dll");
    CHECK(hwic != NULL, "LoadLibrary windowscodecs.dll");
    if (!hwic) return;
    typedef HRESULT (WINAPI *pConvert)(const GUID *, void *, void **);
    typedef HRESULT (WINAPI *pFromSecEx)(UINT, UINT, const GUID *, HANDLE, UINT, UINT, DWORD, void **);
    pConvert pConv = (pConvert)(void *)GetProcAddress(hwic, "WICConvertBitmapSource");
    pFromSecEx pSecEx = (pFromSecEx)(void *)GetProcAddress(hwic, "WICCreateBitmapFromSectionEx");
    CHECK(pConv && pSecEx, "WIC exports resolved");
    if (!pConv || !pSecEx) return;

    MockWicSrc src = { g_mws_vtbl, 1, L_GUID_WICPixelFormat32bppBGRA, NULL, 0, 0 };
    void *out = NULL;
    /* 4a: unprobed out / dst */
    HRESULT hr = pConv(&L_GUID_WICPixelFormat32bppBGRA, &src, (void **)g_ro);
    CHECK(hr == E_INVALIDARG, "H18F-5a WICConvertBitmapSource(RO out) hr=0x%08lx", (unsigned long)hr);
    hr = pConv((const GUID *)g_noacc, &src, &out);
    CHECK(hr == E_INVALIDARG && out == NULL, "H18F-5a WICConvertBitmapSource(NOACC dst) hr=0x%08lx", (unsigned long)hr);

    /* Post-AppCall remapped out page (same format path: must not leak src ref) */
    void **dyn_out = (void **)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(dyn_out != NULL, "alloc dyn_out");
    if (dyn_out) {
        src.protect_page = dyn_out;
        src.refs = 1;
        hr = pConv(&L_GUID_WICPixelFormat32bppBGRA, &src, dyn_out);
        CHECK(hr == E_INVALIDARG && src.refs == 1,
              "H18F-5a WICConvertBitmapSource post-AppCall RO out: hr=0x%08lx src.refs=%ld",
              (unsigned long)hr, src.refs);
        DWORD oldp = 0;
        VirtualProtect(dyn_out, 4096, PAGE_READWRITE, &oldp);

        /* Different format path + SEH inside c->Initialize (2nd GetPixelFormat call) */
        src.protect_page = NULL;
        src.getfmt_calls = 0;
        src.raise_on_getfmt_call = 2;
        struct wic_conv_ctx cctx = { pConv, &L_GUID_WICPixelFormat24bppRGB, &src, dyn_out };
        struct seh_node sn = { seh_filter_custom, 0 };
        CHECK(seh_call(wic_conv_call, &cctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
              "H18F-5a WICConvertBitmapSource SEH unwind caught");
        src.raise_on_getfmt_call = 0;
        VirtualFree(dyn_out, 0, MEM_RELEASE);
    }

    /* 4b: WICCreateBitmapFromSectionEx unprobed out / fmt */
    hr = pSecEx(4, 4, &L_GUID_WICPixelFormat32bppBGRA, (HANDLE)(uintptr_t)1, 16, 0, 0, (void **)g_ro);
    CHECK(hr == E_INVALIDARG, "H18F-5b WICCreateBitmapFromSectionEx(RO out) hr=0x%08lx", (unsigned long)hr);
    hr = pSecEx(4, 4, (const GUID *)g_noacc, (HANDLE)(uintptr_t)1, 16, 0, 0, &out);
    CHECK(hr == E_INVALIDARG, "H18F-5b WICCreateBitmapFromSectionEx(NOACC fmt) hr=0x%08lx", (unsigned long)hr);

    /* 4c: WICStream SelfPin across SetSize / Commit / Revert / LockRegion / UnlockRegion / Stat */
    void *cf = NULL;
    hr = CoCreateInstance(&L_CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &L_IID_IWICComponentFactory, &cf);
    CHECK(hr == S_OK && cf != NULL, "CoCreateInstance IWICComponentFactory hr=0x%08lx", (unsigned long)hr);
    if (cf) {
        typedef HRESULT (WINAPI *pCreateStm)(void *, void **);
        typedef HRESULT (WINAPI *pInitStm)(void *, void *);
        for (int op = 0; op < 6; op++) {
            void *ws = NULL;
            /* IWICImagingFactory slot 14 = CreateStream */
            hr = ((pCreateStm)SLOT(cf, 14))(cf, &ws);
            if (SUCCEEDED(hr) && ws) {
                MockWicStm inner = { g_mwst_vtbl, 0, NULL, 0, NULL, 0, 0 };
                /* IWICStream slot 14 = InitializeFromIStream */
                hr = ((pInitStm)SLOT(ws, 14))(ws, &inner);
                CHECK(hr == S_OK && inner.refs == 1, "WICStream init op=%d hr=0x%08lx refs=%ld", op, (unsigned long)hr, inner.refs);
                inner.wic_stm_to_release = ws;
                ULARGE_INTEGER u0 = { { 0, 0 } };
                STATSTG st = { 0 };
                if (op == 0) hr = ((HRESULT (WINAPI *)(void *, ULARGE_INTEGER))SLOT(ws, 6))(ws, u0); /* SetSize */
                else if (op == 1) hr = ((HRESULT (WINAPI *)(void *, DWORD))SLOT(ws, 8))(ws, 0); /* Commit */
                else if (op == 2) hr = ((HRESULT (WINAPI *)(void *))SLOT(ws, 9))(ws); /* Revert */
                else if (op == 3) hr = ((HRESULT (WINAPI *)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD))SLOT(ws, 10))(ws, u0, u0, 1); /* LockRegion */
                else if (op == 4) hr = ((HRESULT (WINAPI *)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD))SLOT(ws, 11))(ws, u0, u0, 1); /* UnlockRegion */
                else hr = ((HRESULT (WINAPI *)(void *, STATSTG *, DWORD))SLOT(ws, 12))(ws, &st, 1); /* Stat */
                CHECK(hr == S_OK && inner.saw_zero_refs == 0 && inner.refs == 0,
                      "H18F-5c WICStream SelfPin op=%d hr=0x%08lx zero_refs=%d final_refs=%ld",
                      op, (unsigned long)hr, inner.saw_zero_refs, inner.refs);
            }
        }

        /* 4d: wic_create_metadata_reader_from_container post-AppCall RO out & SEH unwind */
        void **mr_out = (void **)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (mr_out) {
            MockWicStm mstm = { g_mwst_vtbl, 1, NULL, 0, mr_out, 0, 0 };
            typedef HRESULT (WINAPI *pCreateMR)(void *, const GUID *, const GUID *, DWORD, void *, void **);
            hr = ((pCreateMR)SLOT(cf, 29))(cf, &L_GUID_ContainerFormatPng, NULL, 0, &mstm, mr_out);
            CHECK(hr == E_INVALIDARG, "H18F-5d CreateMetadataReaderFromContainer post-AppCall RO out hr=0x%08lx", (unsigned long)hr);
            VirtualFree(mr_out, 0, MEM_RELEASE);
        }
        MockWicStm sstm = { g_mwst_vtbl, 1, NULL, 0, NULL, 1, 0 };
        struct meta_seh_ctx mctx = { cf, &sstm };
        struct seh_node sn = { seh_filter_custom, 0 };
        CHECK(seh_call(meta_seh_call, &mctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
              "H18F-5d CreateMetadataReaderFromContainer SEH caught");

        /* R1: nested QueryReader::GetEnumerator on 0xFFFFFFFF GetCount must return E_OUTOFMEMORY + *e == NULL */
        {
            MockHugeMetaReader hmr = { g_mhmr_vtbl, 1, 0 };
            MockSingleBlockReader sbr = { g_msbr_vtbl, 1, &hmr };
            void *root_qr = NULL;
            /* IWICComponentFactory slot 32 = CreateQueryReaderFromBlockReader */
            hr = ((HRESULT (WINAPI *)(void *, void *, void **))SLOT(cf, 32))(cf, &sbr, &root_qr);
            CHECK(hr == S_OK && root_qr != NULL, "R1 CreateQueryReaderFromBlockReader hr=0x%08lx", (unsigned long)hr);
            if (root_qr) {
                PROPVARIANT nv; PropVariantInit(&nv);
                /* IWICMetadataQueryReader slot 5 = GetMetadataByName */
                hr = ((HRESULT (WINAPI *)(void *, LPCWSTR, PROPVARIANT *))SLOT(root_qr, 5))(root_qr, L"/ifd", &nv);
                CHECK(hr == S_OK && nv.vt == VT_UNKNOWN && nv.punkVal != NULL,
                      "R1 nested QueryReader via /ifd hr=0x%08lx vt=%u", (unsigned long)hr, nv.vt);
                if (hr == S_OK && nv.vt == VT_UNKNOWN && nv.punkVal) {
                    void *en = (void *)(uintptr_t)0x1234;
                    /* IWICMetadataQueryReader slot 6 = GetEnumerator */
                    hr = ((HRESULT (WINAPI *)(void *, void **))SLOT(nv.punkVal, 6))(nv.punkVal, &en);
                    CHECK(hr == E_OUTOFMEMORY && en == NULL && hmr.getval_calls == 0,
                          "R1 nested QueryReader::GetEnumerator(0xFFFFFFFF) hr=0x%08lx en=%p calls=%d",
                          (unsigned long)hr, en, hmr.getval_calls);
                    if (en) ((ULONG (WINAPI *)(void *))SLOT(en, 2))(en);
                    ((ULONG (WINAPI *)(void *))SLOT(nv.punkVal, 2))(nv.punkVal);
                }
                ((ULONG (WINAPI *)(void *))SLOT(root_qr, 2))(root_qr);
            }
        }
        ((ULONG (WINAPI *)(void *))SLOT(cf, 2))(cf);
    }
}

/* =========================================================================
 * 5. H18F-6 & H18F-14 (src/comctl32.cpp)
 * ========================================================================= */
typedef struct IlMemStream {
    void **vtbl;
    LONG refs;
    uint8_t *buf;
    size_t len, cap, pos;
    int bad_ptr_seen;
    int over_64k_seen;
    int raise_after_writes;
    int write_calls;
} IlMemStream;

static HRESULT WINAPI ilms_qi(void *s, const GUID *r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ilms_ar(void *s) { return (ULONG)InterlockedIncrement(&((IlMemStream *)s)->refs); }
static ULONG WINAPI ilms_rel(void *s) { return (ULONG)InterlockedDecrement(&((IlMemStream *)s)->refs); }
static HRESULT WINAPI ilms_read(void *s, void *pv, ULONG cb, ULONG *rd)
{
    IlMemStream *m = (IlMemStream *)s;
    if (!ptr_is_guest_laa_safe(pv)) m->bad_ptr_seen++;
    if (cb > 65536u) m->over_64k_seen++;
    size_t avail = m->pos < m->len ? m->len - m->pos : 0;
    ULONG take = (ULONG)(cb < avail ? cb : avail);
    if (take) { memcpy(pv, m->buf + m->pos, take); m->pos += take; }
    if (rd) *rd = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI ilms_write(void *s, const void *pv, ULONG cb, ULONG *wr)
{
    IlMemStream *m = (IlMemStream *)s;
    m->write_calls++;
    if (!ptr_is_guest_laa_safe(pv)) m->bad_ptr_seen++;
    if (cb > 65536u) m->over_64k_seen++;
    if (m->raise_after_writes > 0 && m->write_calls >= m->raise_after_writes)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (m->pos + cb > m->cap) {
        size_t ncap = (m->pos + cb) * 2 + 4096;
        uint8_t *nb = (uint8_t *)realloc(m->buf, ncap);
        if (!nb) return E_OUTOFMEMORY;
        m->buf = nb; m->cap = ncap;
    }
    if (cb) { memcpy(m->buf + m->pos, pv, cb); m->pos += cb; if (m->pos > m->len) m->len = m->pos; }
    if (wr) *wr = cb;
    return S_OK;
}
static void *g_ilms_vtbl[5] = { (void *)ilms_qi, (void *)ilms_ar, (void *)ilms_rel, (void *)ilms_read, (void *)ilms_write };

struct il_write_ctx { BOOL (WINAPI *fn)(void *, void *); void *himl; void *stm; };
static void il_write_seh_call(void *arg)
{
    struct il_write_ctx *c = (struct il_write_ctx *)arg;
    (void)c->fn(c->himl, c->stm);
}

static void test_h18f6_comctl32(void)
{
    HMODULE hcc = LoadLibraryA("comctl32.dll");
    CHECK(hcc != NULL, "LoadLibrary comctl32.dll");
    if (!hcc) return;

    typedef void *(WINAPI *pILCreate)(int, int, UINT, int, int);
    typedef BOOL (WINAPI *pILDestroy)(void *);
    typedef int (WINAPI *pILAdd)(void *, HBITMAP, HBITMAP);
    typedef BOOL (WINAPI *pILWrite)(void *, void *);
    typedef void *(WINAPI *pILRead)(void *);
    pILCreate pCreate = (pILCreate)(void *)GetProcAddress(hcc, "ImageList_Create");
    pILDestroy pDestroy = (pILDestroy)(void *)GetProcAddress(hcc, "ImageList_Destroy");
    pILAdd pAdd = (pILAdd)(void *)GetProcAddress(hcc, "ImageList_Add");
    pILWrite pWrite = (pILWrite)(void *)GetProcAddress(hcc, "ImageList_Write");
    pILRead pRead = (pILRead)(void *)GetProcAddress(hcc, "ImageList_Read");
    CHECK(pCreate && pDestroy && pAdd && pWrite && pRead, "ImageList exports resolved");
    if (!pCreate || !pDestroy || !pAdd || !pWrite || !pRead) return;

    /* Test 24bpp + mask (exercises row buffer AND mask row buffer AND palette/DIB headers) */
    void *himl = pCreate(16, 16, 0x0018u /* ILC_COLOR24 */ | 0x0001u /* ILC_MASK */, 1, 1);
    CHECK(himl != NULL, "ImageList_Create(24bpp|MASK)");
    if (himl) {
        HBITMAP hb = CreateBitmap(16, 16, 1, 32, NULL);
        HBITMAP hm = CreateBitmap(16, 16, 1, 1, NULL);
        CHECK(pAdd(himl, hb, hm) == 0, "ImageList_Add");
        DeleteObject(hb); DeleteObject(hm);

        IlMemStream stm = { g_ilms_vtbl, 1, NULL, 0, 0, 0, 0, 0, 0, 0 };
        BOOL ok_w = pWrite(himl, &stm);
        CHECK(ok_w && stm.bad_ptr_seen == 0 && stm.over_64k_seen == 0,
              "H18F-6a ImageList_Write(24bpp) ok=%d bad_ptr=%d over64k=%d len=%zu",
              ok_w, stm.bad_ptr_seen, stm.over_64k_seen, stm.len);

        /* Verify BITMAPFILEHEADER.bfSize == bfOffBits + biSizeImage for BOTH color & mask DIBs! */
        if (stm.len >= 28 + 54) {
            const uint8_t *cb = stm.buf + 28;
            uint16_t bfType = 0; uint32_t bfSize = 0, bfOff = 0, biSizeImg = 0;
            memcpy(&bfType, cb + 0, 2);
            memcpy(&bfSize, cb + 2, 4);
            memcpy(&bfOff, cb + 10, 4);
            memcpy(&biSizeImg, cb + 14 + 20, 4);
            CHECK(bfType == 0x4D42u && biSizeImg > 0 && bfSize == bfOff + biSizeImg,
                  "H18F-6b color BITMAPFILEHEADER.bfSize=%u expected %u (off=%u + img=%u)",
                  bfSize, bfOff + biSizeImg, bfOff, biSizeImg);
            if (28 + bfSize + 54 <= stm.len) {
                const uint8_t *mb = stm.buf + 28 + bfSize;
                uint16_t mType = 0; uint32_t mSize = 0, mOff = 0, mImg = 0;
                memcpy(&mType, mb + 0, 2);
                memcpy(&mSize, mb + 2, 4);
                memcpy(&mOff, mb + 10, 4);
                memcpy(&mImg, mb + 14 + 20, 4);
                CHECK(mType == 0x4D42u && mImg > 0 && mSize == mOff + mImg,
                      "H18F-6b mask BITMAPFILEHEADER.bfSize=%u expected %u (off=%u + img=%u)",
                      mSize, mOff + mImg, mOff, mImg);
            }
        }

        /* Read back and verify all Read pointers are guest-staged <= 64 KiB */
        stm.pos = 0;
        void *iml_out = pRead(&stm);
        CHECK(iml_out != NULL && stm.bad_ptr_seen == 0 && stm.over_64k_seen == 0,
              "H18F-6c ImageList_Read out=%p bad_ptr=%d over64k=%d",
              iml_out, stm.bad_ptr_seen, stm.over_64k_seen);
        if (iml_out) pDestroy(iml_out);
        free(stm.buf);

        /* SEH unwind inside 24bpp row write (must not leak row buffer) */
        IlMemStream sstm = { g_ilms_vtbl, 1, NULL, 0, 0, 0, 0, 0, 5, 0 };
        struct il_write_ctx wctx = { pWrite, himl, &sstm };
        struct seh_node sn = { seh_filter_custom, 0 };
        CHECK(seh_call(il_write_seh_call, &wctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
              "H18F-6d ImageList_Write 24bpp row SEH caught");
        free(sstm.buf);
        pDestroy(himl);
    }

    /* H18F-14: MRU_MAX_DATA_ (> 1 MiB binary MRU entry must succeed) */
    typedef HANDLE (WINAPI *pCreateMRU)(const void *);
    typedef int (WINAPI *pFreeMRU)(HANDLE);
    typedef int (WINAPI *pAddMRUData)(HANDLE, const void *, UINT);
    pCreateMRU pCreateMru = (pCreateMRU)(void *)GetProcAddress(hcc, (LPCSTR)400);
    pFreeMRU pFreeMru = (pFreeMRU)(void *)GetProcAddress(hcc, (LPCSTR)152);
    pAddMRUData pAddMru = (pAddMRUData)(void *)GetProcAddress(hcc, (LPCSTR)167);
    if (pCreateMru && pFreeMru && pAddMru) {
        static const WCHAR mru_sub[] = L"Software\\TitaniaTestH18MRU";
        struct { DWORD cbSize; UINT uMax; UINT fFlags; HKEY hKey; LPCWSTR sub; void *cmp; } mi = {
            sizeof(mi), 4, 1u /* MRU_BINARY */, HKEY_CURRENT_USER, mru_sub, NULL
        };
        HANDLE hm = pCreateMru(&mi);
        CHECK(hm != NULL, "CreateMRUListW");
        if (hm) {
            UINT big_cb = 1024u * 1024u + 64u;
            BYTE *big = (BYTE *)calloc(1, big_cb);
            if (big) {
                big[0] = 0xAB; big[big_cb - 1] = 0xCD;
                int slot = pAddMru(hm, big, big_cb);
                CHECK(slot >= 0, "H18F-14 AddMRUData(>1 MiB) expected >= 0, got %d", slot);
                free(big);
            }
            pFreeMru(hm);
            RegDeleteKeyW(HKEY_CURRENT_USER, mru_sub);
        }
    }
}

/* =========================================================================
 * 6. H18F-7 & H18F-14 (src/d2d1_list.cpp & src/d2d1_svg.cpp)
 * ========================================================================= */
static const GUID L_IID_ID2D1Factory1        = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID L_IID_ID2D1DeviceContext5  = { 0x7836d248, 0x68cc, 0x4df6, { 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7 } };
static const GUID L_IID_IWICImagingFactory   = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID L_GUID_WICPixelFormat32bppPBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10 } };
static const GUID L_IID_ISeqStream           = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };

typedef struct MockD2DSink {
    void **vtbl;
    LONG refs;
    int bad_ptrs;
    int qi_calls;
    int xf_calls;
    int clr_calls;
    int rect_calls;
    int fill_calls;
    int clip_calls;
    int layer_calls;
} MockD2DSink;

static HRESULT WINAPI d2s_qi(void *s, const GUID *riid, void **o)
{
    MockD2DSink *m = (MockD2DSink *)s;
    m->qi_calls++;
    if (!ptr_is_guest_laa_safe(riid)) m->bad_ptrs++;
    if (o) *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI d2s_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockD2DSink *)s)->refs); }
static ULONG WINAPI d2s_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockD2DSink *)s)->refs); }
static HRESULT WINAPI d2s_ok0(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI d2s_ok1(void *s, ULONG_PTR a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI d2s_tags(void *s, uint64_t a, uint64_t b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI d2s_xf(void *s, const float *m)
{
    MockD2DSink *k = (MockD2DSink *)s;
    k->xf_calls++;
    if (!ptr_is_guest_laa_safe(m)) k->bad_ptrs++;
    return S_OK;
}
static HRESULT WINAPI d2s_clr(void *s, const float *c)
{
    MockD2DSink *k = (MockD2DSink *)s;
    k->clr_calls++;
    if (!ptr_is_guest_laa_safe(c)) k->bad_ptrs++;
    return S_OK;
}
static HRESULT WINAPI d2s_glyphs(void *s, float x, float y, const void *r, const void *d, void *b, UINT32 m)
{
    MockD2DSink *k = (MockD2DSink *)s;
    (void)x; (void)y; (void)b; (void)m;
    if (!ptr_is_guest_laa_safe(r) || !ptr_is_guest_laa_safe(d)) k->bad_ptrs++;
    return S_OK;
}
static HRESULT WINAPI d2s_line(void *s, float x0, float y0, float x1, float y1, void *b, float w, void *st)
{ (void)s; (void)x0; (void)y0; (void)x1; (void)y1; (void)b; (void)w; (void)st; return S_OK; }
static HRESULT WINAPI d2s_geom(void *s, void *g, void *b, float w, void *st)
{ (void)s; (void)g; (void)b; (void)w; (void)st; return S_OK; }
static HRESULT WINAPI d2s_rect(void *s, const float *r, void *b, float w, void *st)
{
    MockD2DSink *k = (MockD2DSink *)s;
    (void)b; (void)w; (void)st;
    k->rect_calls++;
    if (!ptr_is_guest_laa_safe(r)) k->bad_ptrs++;
    return S_OK;
}
static HRESULT WINAPI d2s_bmp(void *s, void *bmp, const void *dst, float op, UINT32 im, const void *src, const void *persp)
{
    MockD2DSink *k = (MockD2DSink *)s;
    (void)bmp; (void)op; (void)im;
    if (!ptr_is_guest_laa_safe(dst) || !ptr_is_guest_laa_safe(src) || !ptr_is_guest_laa_safe(persp)) k->bad_ptrs++;
    return S_OK;
}
static HRESULT WINAPI d2s_img(void *s, void *img, const void *off, const void *rc, UINT32 im, UINT32 cm)
{
    MockD2DSink *k = (MockD2DSink *)s;
    (void)img; (void)im; (void)cm;
    if (!ptr_is_guest_laa_safe(off) || !ptr_is_guest_laa_safe(rc)) k->bad_ptrs++;
    return S_OK;
}
static HRESULT WINAPI d2s_ok2(void *s, void *a, void *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI d2s_opm(void *s, void *m, void *b, const void *d, const void *sr)
{ (void)s; (void)m; (void)b; (void)d; (void)sr; return S_OK; }
static HRESULT WINAPI d2s_fgeom(void *s, void *g, void *b, void *o) { (void)s; (void)g; (void)b; (void)o; return S_OK; }
static HRESULT WINAPI d2s_frect(void *s, const float *r, void *b)
{
    MockD2DSink *k = (MockD2DSink *)s;
    (void)b;
    k->fill_calls++;
    if (!ptr_is_guest_laa_safe(r)) k->bad_ptrs++;
    return S_OK;
}
static HRESULT WINAPI d2s_pclip(void *s, const float *r, UINT32 aa)
{
    MockD2DSink *k = (MockD2DSink *)s;
    (void)aa;
    k->clip_calls++;
    if (!ptr_is_guest_laa_safe(r)) k->bad_ptrs++;
    return S_OK;
}
static HRESULT WINAPI d2s_player(void *s, const void *p, void *l)
{
    MockD2DSink *k = (MockD2DSink *)s;
    (void)l;
    k->layer_calls++;
    if (!ptr_is_guest_laa_safe(p)) k->bad_ptrs++;
    return S_OK;
}

static void *g_d2s_vtbl[28] = {
    (void *)d2s_qi, (void *)d2s_ar, (void *)d2s_rel,
    (void *)d2s_ok0, (void *)d2s_ok0,
    (void *)d2s_ok1, (void *)d2s_tags, (void *)d2s_ok1, (void *)d2s_ok1,
    (void *)d2s_xf, (void *)d2s_ok1, (void *)d2s_ok1, (void *)d2s_clr,
    (void *)d2s_glyphs, (void *)d2s_line, (void *)d2s_geom, (void *)d2s_rect,
    (void *)d2s_bmp, (void *)d2s_img, (void *)d2s_ok2, (void *)d2s_ok2,
    (void *)d2s_opm, (void *)d2s_fgeom, (void *)d2s_frect,
    (void *)d2s_pclip, (void *)d2s_player, (void *)d2s_ok0, (void *)d2s_ok0
};

typedef struct SvgMemStream {
    void **vtbl;
    LONG refs;
    int qi_bad_ptr;
    int write_bad_ptr;
    int over_64k;
    size_t total_written;
} SvgMemStream;

static HRESULT WINAPI svgs_qi(void *s, const GUID *riid, void **o)
{
    SvgMemStream *m = (SvgMemStream *)s;
    if (!ptr_is_guest_laa_safe(riid)) m->qi_bad_ptr++;
    if (memcmp(riid, &L_IID_ISeqStream, 16) == 0) {
        InterlockedIncrement(&m->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI svgs_ar(void *s) { return (ULONG)InterlockedIncrement(&((SvgMemStream *)s)->refs); }
static ULONG WINAPI svgs_rel(void *s) { return (ULONG)InterlockedDecrement(&((SvgMemStream *)s)->refs); }
static HRESULT WINAPI svgs_read(void *s, void *pv, ULONG cb, ULONG *got) { (void)s; (void)pv; (void)cb; if (got) *got = 0; return S_FALSE; }
static HRESULT WINAPI svgs_write(void *s, const void *pv, ULONG cb, ULONG *put)
{
    SvgMemStream *m = (SvgMemStream *)s;
    if (!ptr_is_guest_laa_safe(pv)) m->write_bad_ptr++;
    if (cb > 65536u) m->over_64k++;
    m->total_written += cb;
    if (put) *put = cb;
    return S_OK;
}
static void *g_svgs_vtbl[5] = { (void *)svgs_qi, (void *)svgs_ar, (void *)svgs_rel, (void *)svgs_read, (void *)svgs_write };

static void test_h18f7_d2d1(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibrary d2d1.dll");
    if (!hd2d) return;
    typedef HRESULT (WINAPI *pD2D1CreateFactory)(int, const GUID *, const void *, void **);
    pD2D1CreateFactory create_d2f = (pD2D1CreateFactory)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(create_d2f != NULL, "D2D1CreateFactory");
    if (!create_d2f) return;

    void *wic = NULL, *wbmp = NULL, *d2f = NULL, *rt = NULL, *dc5 = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &L_IID_IWICImagingFactory, &wic);
    if (SUCCEEDED(hr) && wic) {
        typedef HRESULT (WINAPI *pCreateBmp)(void *, UINT, UINT, const GUID *, UINT, void **);
        hr = ((pCreateBmp)SLOT(wic, 17))(wic, 32, 32, &L_GUID_WICPixelFormat32bppPBGRA, 2, &wbmp);
    }
    hr = create_d2f(0, &L_IID_ID2D1Factory1, NULL, &d2f);
    if (SUCCEEDED(hr) && d2f && wbmp) {
        struct { UINT32 type; UINT32 fmt; UINT32 alpha; float dx, dy; UINT32 usage; UINT32 minfl; } rtp = {
            0, 87 /* B8G8R8A8_UNORM */, 1 /* PREMULTIPLIED */, 0, 0, 0, 0
        };
        typedef HRESULT (WINAPI *pCreateWicRT)(void *, void *, const void *, void **);
        hr = ((pCreateWicRT)SLOT(d2f, 13))(d2f, wbmp, &rtp, &rt);
    }
    if (rt) hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))SLOT(rt, 0))(rt, &L_IID_ID2D1DeviceContext5, &dc5);
    CHECK(dc5 != NULL, "ID2D1DeviceContext5 created");
    if (!dc5) goto cleanup;

    /* 6a: CommandList::Stream guest-staged pointers & stack IIDs */
    {
        void *cl = NULL;
        /* ID2D1DeviceContext slot 67 = CreateCommandList */
        hr = ((HRESULT (WINAPI *)(void *, void **))SLOT(dc5, 67))(dc5, &cl);
        CHECK(hr == S_OK && cl != NULL, "CreateCommandList hr=0x%08lx", (unsigned long)hr);
        if (cl) {
            void *prev_tgt = NULL;
            ((void (WINAPI *)(void *, void **))SLOT(dc5, 75))(dc5, &prev_tgt); /* GetTarget */
            ((void (WINAPI *)(void *, void *))SLOT(dc5, 74))(dc5, cl);         /* SetTarget */

            float col[4] = { 0.25f, 0.5f, 0.75f, 1.0f };
            void *br = NULL;
            /* ID2D1RenderTarget slot 8 = CreateSolidColorBrush */
            hr = ((HRESULT (WINAPI *)(void *, const float *, const void *, void **))SLOT(dc5, 8))(dc5, col, NULL, &br);
            if (SUCCEEDED(hr) && br) {
                float rc[4] = { 1.0f, 2.0f, 10.0f, 12.0f };
                float xf[6] = { 1, 0, 0, 1, 2, 3 };
                struct {
                    float bounds[4];
                    void *mask;
                    UINT32 mask_aa;
                    float mask_xf[6];
                    float opacity;
                    void *op_brush;
                    UINT32 opts;
                } lp;
                memset(&lp, 0, sizeof(lp));
                lp.bounds[2] = 16.0f; lp.bounds[3] = 16.0f;
                lp.mask_xf[0] = 1.0f; lp.mask_xf[3] = 1.0f;
                lp.opacity = 1.0f;

                ((void (WINAPI *)(void *))SLOT(dc5, 48))(dc5); /* BeginDraw */
                ((void (WINAPI *)(void *, const float *))SLOT(dc5, 30))(dc5, xf); /* SetTransform */
                ((void (WINAPI *)(void *, UINT32))SLOT(dc5, 78))(dc5, 2 /* ADD -> QI Sink1 */); /* SetPrimitiveBlend */
                ((void (WINAPI *)(void *, const float *))SLOT(dc5, 47))(dc5, col); /* Clear */
                ((void (WINAPI *)(void *, const float *, UINT32))SLOT(dc5, 45))(dc5, rc, 0); /* PushAxisAlignedClip */
                ((void (WINAPI *)(void *, const void *, void *))SLOT(dc5, 40))(dc5, &lp, NULL); /* PushLayer */
                ((void (WINAPI *)(void *, const float *, void *, float, void *))SLOT(dc5, 16))(dc5, rc, br, 1.0f, NULL); /* DrawRectangle */
                ((void (WINAPI *)(void *, const float *, void *))SLOT(dc5, 17))(dc5, rc, br); /* FillRectangle */
                ((void (WINAPI *)(void *))SLOT(dc5, 41))(dc5); /* PopLayer */
                ((void (WINAPI *)(void *))SLOT(dc5, 46))(dc5); /* PopAxisAlignedClip */
                ((HRESULT (WINAPI *)(void *, void *, void *))SLOT(dc5, 49))(dc5, NULL, NULL); /* EndDraw */
                ((ULONG (WINAPI *)(void *))SLOT(br, 2))(br);
            }
            ((HRESULT (WINAPI *)(void *))SLOT(cl, 5))(cl); /* Close */
            ((void (WINAPI *)(void *, void *))SLOT(dc5, 74))(dc5, prev_tgt);
            if (prev_tgt) ((ULONG (WINAPI *)(void *))SLOT(prev_tgt, 2))(prev_tgt);

            MockD2DSink sink;
            memset(&sink, 0, sizeof(sink));
            sink.vtbl = g_d2s_vtbl;
            sink.refs = 1;
            hr = ((HRESULT (WINAPI *)(void *, void *))SLOT(cl, 4))(cl, &sink); /* Stream */
            CHECK(hr == S_OK && sink.bad_ptrs == 0 && sink.qi_calls >= 1 &&
                  sink.xf_calls >= 1 && sink.clr_calls >= 1 && sink.rect_calls >= 1 &&
                  sink.fill_calls >= 1 && sink.clip_calls >= 1 && sink.layer_calls >= 1,
                  "H18F-7a CommandList::Stream hr=0x%08lx bad=%d qi=%d xf=%d clr=%d r=%d fr=%d cl=%d ly=%d",
                  (unsigned long)hr, sink.bad_ptrs, sink.qi_calls, sink.xf_calls, sink.clr_calls,
                  sink.rect_calls, sink.fill_calls, sink.clip_calls, sink.layer_calls);
            ((ULONG (WINAPI *)(void *))SLOT(cl, 2))(cl);
        }
    }

    /* 6b: d2d1_svg Doc::Serialize guest-staged 64 KiB writes + stack IID + uncapped SetTextValue (>1 MiB) */
    {
        typedef struct { float w, h; } D2DSizeF_;
        D2DSizeF_ vp = { 64.0f, 64.0f };
        void *doc = NULL;
        /* ID2D1DeviceContext5 slot 115 = CreateSvgDocument (DC1_BASE=92 + 23 = 115) */
        hr = ((HRESULT (WINAPI *)(void *, void *, D2DSizeF_, void **))SLOT(dc5, 115))(dc5, NULL, vp, &doc);
        CHECK(hr == S_OK && doc != NULL, "CreateSvgDocument hr=0x%08lx", (unsigned long)hr);
        if (doc) {
            /* Create a <title> text element and set > 1 MiB text (tests both H18F-14 > MAX_STR and > 64 KiB Serialize chunking) */
            void *root = NULL;
            ((void (WINAPI *)(void *, void **))SLOT(doc, 7))(doc, &root); /* GetRoot */
            if (root) {
                void *child = NULL;
                /* ID2D1SvgElement slot 18 = CreateChild */
                hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, void **))SLOT(root, 18))(root, L"title", &child);
                if (SUCCEEDED(hr) && child) {
                    UINT32 big_len = (1024u * 1024u) + 128u;
                    WCHAR *big_txt = (WCHAR *)malloc(big_len * sizeof(WCHAR));
                    if (big_txt) {
                        for (UINT32 i = 0; i < big_len; i++) big_txt[i] = L'A';
                        /* ID2D1SvgElement slot 24 = SetTextValue */
                        hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, UINT32))SLOT(child, 24))(child, big_txt, big_len);
                        CHECK(hr == S_OK, "H18F-14 SvgElement::SetTextValue(>1 MiB) hr=0x%08lx", (unsigned long)hr);
                        free(big_txt);
                    }
                    ((ULONG (WINAPI *)(void *))SLOT(child, 2))(child);
                }
                ((ULONG (WINAPI *)(void *))SLOT(root, 2))(root);
            }
            SvgMemStream svgs = { g_svgs_vtbl, 1, 0, 0, 0, 0 };
            /* ID2D1SvgDocument slot 9 = Serialize */
            hr = ((HRESULT (WINAPI *)(void *, void *, void *))SLOT(doc, 9))(doc, &svgs, NULL);
            CHECK(hr == S_OK && svgs.qi_bad_ptr == 0 && svgs.write_bad_ptr == 0 && svgs.over_64k == 0 && svgs.total_written > 1024u * 1024u,
                  "H18F-7b SvgDoc::Serialize hr=0x%08lx qi_bad=%d wr_bad=%d over64k=%d written=%zu",
                  (unsigned long)hr, svgs.qi_bad_ptr, svgs.write_bad_ptr, svgs.over_64k, svgs.total_written);
            ((ULONG (WINAPI *)(void *))SLOT(doc, 2))(doc);
        }
    }

cleanup:
    if (dc5) ((ULONG (WINAPI *)(void *))SLOT(dc5, 2))(dc5);
    if (rt) ((ULONG (WINAPI *)(void *))SLOT(rt, 2))(rt);
    if (d2f) ((ULONG (WINAPI *)(void *))SLOT(d2f, 2))(d2f);
    if (wbmp) ((ULONG (WINAPI *)(void *))SLOT(wbmp, 2))(wbmp);
    if (wic) ((ULONG (WINAPI *)(void *))SLOT(wic, 2))(wic);
}

/* =========================================================================
 * 7. H18F-12 & H18F-13 (src/directml.cpp)
 * ========================================================================= */
static const GUID L_IID_ID3D12Device = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID L_IID_IDMLDevice   = { 0x6dbd6437, 0x96fd, 0x423f, { 0xa9, 0x8c, 0xae, 0x5e, 0x7c, 0x2a, 0x57, 0x3f } };
static const GUID L_IID_IDMLBT       = { 0x29c687dc, 0xde74, 0x4e3b, { 0xab, 0x00, 0x11, 0x68, 0xf2, 0xfc, 0x3c, 0xfc } };

typedef struct MockD3D12Dev {
    void **vtbl;
    LONG refs;
    int qi_bad_ptr;
} MockD3D12Dev;

static HRESULT WINAPI md12_qi(void *s, const GUID *riid, void **o)
{
    MockD3D12Dev *d = (MockD3D12Dev *)s;
    if (!ptr_is_guest_laa_safe(riid)) d->qi_bad_ptr++;
    if (memcmp(riid, &L_IID_ID3D12Device, 16) == 0) {
        InterlockedIncrement(&d->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI md12_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockD3D12Dev *)s)->refs); }
static ULONG WINAPI md12_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockD3D12Dev *)s)->refs); }
static void *g_md12_vtbl[3] = { (void *)md12_qi, (void *)md12_ar, (void *)md12_rel };

typedef struct MockD3D12Queue {
    void **vtbl;
    LONG refs;
    MockD3D12Dev *dev;
    int getdev_bad_ptr;
} MockD3D12Queue;

static HRESULT WINAPI md12q_qi(void *s, const GUID *r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI md12q_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockD3D12Queue *)s)->refs); }
static ULONG WINAPI md12q_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockD3D12Queue *)s)->refs); }
static HRESULT WINAPI md12q_getdev(void *s, const GUID *riid, void **o)
{
    MockD3D12Queue *q = (MockD3D12Queue *)s;
    if (!ptr_is_guest_laa_safe(riid)) q->getdev_bad_ptr++;
    InterlockedIncrement(&q->dev->refs);
    *o = q->dev;
    return S_OK;
}
static void *g_md12q_vtbl[8] = {
    (void *)md12q_qi, (void *)md12q_ar, (void *)md12q_rel,
    (void *)d10_stub_hr, (void *)d10_stub_hr, (void *)d10_stub_hr, (void *)d10_stub_hr,
    (void *)md12q_getdev
};

typedef struct MockDmlBuf {
    void **vtbl;
    LONG refs;
} MockDmlBuf;
static void *g_mdmlb_vtbl[3] = { (void *)ms_qi, (void *)ms_addref, (void *)ms_release };

static void test_h18f12_h18f13_directml(void)
{
    HMODULE hdml = LoadLibraryA("DirectML.dll");
    CHECK(hdml != NULL, "LoadLibrary DirectML.dll");
    if (!hdml) return;

    typedef HRESULT (WINAPI *pDmlCreate)(void *, UINT32, const GUID *, void **);
    pDmlCreate pCreate = (pDmlCreate)(void *)GetProcAddress(hdml, "DMLCreateDevice");
    pDmlCreate pCreateQ = (pDmlCreate)(void *)GetProcAddress(hdml, "DMLCreateDeviceFromD3D12CommandQueue");
    CHECK(pCreate && pCreateQ, "DirectML exports resolved");
    if (!pCreate || !pCreateQ) return;

    /* 7a: stack IID in DMLCreateDevice & DMLCreateDeviceFromD3D12CommandQueue */
    MockD3D12Dev d12 = { g_md12_vtbl, 1, 0 };
    void *dev = NULL;
    HRESULT hr = pCreate(&d12, 0, &L_IID_IDMLDevice, &dev);
    CHECK(hr == S_OK && dev != NULL && d12.qi_bad_ptr == 0,
          "H18F-12a DMLCreateDevice hr=0x%08lx qi_bad=%d", (unsigned long)hr, d12.qi_bad_ptr);

    MockD3D12Queue q12 = { g_md12q_vtbl, 1, &d12, 0 };
    void *dev2 = NULL;
    hr = pCreateQ(&q12, 0, &L_IID_IDMLDevice, &dev2);
    CHECK(hr == S_OK && dev2 != NULL && q12.getdev_bad_ptr == 0 && d12.qi_bad_ptr == 0,
          "H18F-12b DMLCreateDeviceFromD3D12CommandQueue hr=0x%08lx q_bad=%d d_bad=%d",
          (unsigned long)hr, q12.getdev_bad_ptr, d12.qi_bad_ptr);
    if (dev2) ((ULONG (WINAPI *)(void *))SLOT(dev2, 2))(dev2);

    /* 7b: H18F-13 parse_bindings_state must NOT silently wipe existing bindings on bad/unreadable non-zero input */
    if (dev) {
        typedef HRESULT (WINAPI *pCreateBT)(void *, const void *, const GUID *, void **);
        typedef void (WINAPI *pBind)(void *, UINT32, const void *);
        void *bt = NULL;
        hr = ((pCreateBT)SLOT(dev, 12))(dev, NULL, &L_IID_IDMLBT, &bt);
        CHECK(hr == S_OK && bt != NULL, "CreateBindingTable hr=0x%08lx", (unsigned long)hr);
        if (bt) {
            MockDmlBuf buf = { g_mdmlb_vtbl, 1 };
            struct { void *Buffer; UINT64 Offset; UINT64 SizeInBytes; } bb = { &buf, 0, 64 };
            struct { UINT32 Type; const void *Desc; } bd = { 1 /* BUFFER */, &bb };
            ((pBind)SLOT(bt, 8))(bt, 1, &bd); /* BindInputs */
            CHECK(buf.refs == 2, "H18F-13 initial BindInputs retained buf (refs=%ld)", buf.refs);

            /* Pass unreadable descs with non-zero count: must NOT wipe existing binding! */
            ((pBind)SLOT(bt, 8))(bt, 1, g_noacc);
            CHECK(buf.refs == 2, "H18F-13 BindInputs(1, NOACC) preserved existing binding (refs=%ld)", buf.refs);

            /* Pass count=70000 (> old 65536 cap) with unreadable tail: must NOT wipe! */
            ((pBind)SLOT(bt, 8))(bt, 70000u, &bd);
            CHECK(buf.refs == 2, "H18F-13 BindInputs(70000, short) preserved existing binding (refs=%ld)", buf.refs);

            /* Valid count=0 MUST clear bindings cleanly */
            ((pBind)SLOT(bt, 8))(bt, 0, NULL);
            CHECK(buf.refs == 1, "H18F-13 BindInputs(0, NULL) cleared binding (refs=%ld)", buf.refs);

            ((ULONG (WINAPI *)(void *))SLOT(bt, 2))(bt);
        }
        ((ULONG (WINAPI *)(void *))SLOT(dev, 2))(dev);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    g_noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    g_ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD oldp = 0;
    if (g_ro) VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp);
    CHECK(g_noacc != NULL && g_ro != NULL, "guard pages allocated");

    test_h18f1_d3d10();
    test_h18f2_h18f10_dwrite();
    test_h18f5_wic();
    test_h18f6_comctl32();
    test_h18f7_d2d1();
    test_h18f12_h18f13_directml();

    if (g_ro) VirtualFree(g_ro, 0, MEM_RELEASE);
    if (g_noacc) VirtualFree(g_noacc, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H18_GFXCTL_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_H18_GFXCTL_1440 OK (%d checks)\n", g_pass);
    return 0;
}
