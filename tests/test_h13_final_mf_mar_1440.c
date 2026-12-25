/*
 * Regression test for Hunt-13 Final MF / Marshal / VariantClear / COM Runtime pack:
 *   1. H13P-5 (src/mfreader.cpp):
 *      - GenericSourceReader::init truncated/NULL-slot IMFStreamDescriptor,
 *        IMFMediaTypeHandler, and IMFMediaType vtables -> clean E_INVALIDARG, no crash, no leaks
 *      - GenericSourceReader::init SEH unwind in sd->GetMediaTypeHandler,
 *        mth->GetCurrentMediaType, and mt->GetGUID -> ms/pd/sd/mth/mt refs all return to 1
 *      - SourceReader::AddTransformForStream SEH unwind in IMFActivate::ActivateObject -> act ref returns to 1
 *      - SourceReader::GetTransformForStream SEH unwind in IMFTransform::AddRef -> mft ref returns to 1 after Release
 *   2. MARSHAL-UNWIND-1 + StdMarshal::MarshalInterface sibling (src/marshal.cpp):
 *      - Custom IMarshal::GetUnmarshalClass SEH unwind -> probe + m refs return to 1
 *      - StdMarshal::MarshalInterface IStdMarshalInfo::GetClassForHandler SEH unwind -> obj + smi refs return to 1
 *      - StdMarshal::MarshalInterface truncated/NULL-slot IStdMarshalInfo -> no crash, refs return to 1
 *   3. H13V-SIB1 (src/oleaut32.cpp):
 *      - VariantClear(VT_UNKNOWN) SEH unwind in Release -> vt == VT_EMPTY, punkVal preserved (Win11),
 *        2nd VariantClear is a no-op (no double-Release UAF)
 *      - VariantClear(VT_DISPATCH) re-entrant VariantClear inside Release -> single Release, no recursion
 *      - VariantClear(VT_RECORD) SEH unwind in IRecordInfo::RecordClear -> vt == VT_EMPTY,
 *        IRecordInfo released (no leak), 2nd VariantClear is a no-op
 *      - VariantClear(VT_ARRAY) locked array returns DISP_E_ARRAYISLOCKED leaving vt & parray intact
 *   4. COMRT-PROBE-1 (src/com_runtime.cpp):
 *      - DefaultHandlerFactory::CreateInstance & QueryInterface with unmapped/read-only out and unmapped riid
 *        -> E_POINTER (no AV), plus normal CreateInstance success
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

#define TEST_SEH_CODE 0xE013F501u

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
static const GUID kIID_IStdMarshalInfo   = { 0x00000018, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IMFMediaSource    = { 0x279a808d, 0xaec7, 0x40c8, { 0x9c,0x6b,0xa6,0xb4,0x92,0xc7,0x8a,0x66 } };
static const GUID kIID_IMFSourceReaderEx = { 0x7b981cf0, 0x560e, 0x4116, { 0x98,0x75,0xb0,0x99,0x89,0x5f,0x23,0xd7 } };
static const GUID kIID_IMFActivate       = { 0x7fee9e9a, 0x4a89, 0x47a6, { 0x89,0x9c,0xb6,0xa5,0x3a,0x70,0xfb,0x67 } };
static const GUID kIID_IMFTransform      = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80,0x00,0xba,0x59,0x89,0x61,0x41,0x4d } };
static const GUID kMF_MT_MAJOR_TYPE      = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f } };
static const GUID kMFMediaType_Audio     = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMF_SR_ASYNC_CALLBACK  = { 0x1e3dbeac, 0xbb43, 0x4c35, { 0xb5,0x07,0xcd,0x64,0x44,0x64,0xc9,0x65 } };
static const GUID kIID_IMFSourceReaderCb = { 0xdeec8d99, 0xfa1d, 0x4d82, { 0x84,0xc2,0x2c,0x89,0x69,0x94,0x48,0x67 } };
static const GUID kIID_TearOffDummy      = { 0x13F50099, 0x4440, 0x4F50, { 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x00,0x99 } };
static const GUID kCLSID_TestDefHandler  = { 0x13F51440, 0x4440, 0x4F50, { 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x14,0x40 } };

static HRESULT WINAPI stub_notimpl(void *self) { (void)self; return E_NOTIMPL; }

/* =========================================================================
 * 1. H13P-5 (src/mfreader.cpp)
 * ========================================================================= */
typedef HRESULT (WINAPI *fn_mf_startup_t)(ULONG, DWORD);
typedef HRESULT (WINAPI *fn_mf_shutdown_t)(void);
typedef HRESULT (WINAPI *fn_mf_create_sr_ms_t)(void *, void *, void **);
typedef HRESULT (WINAPI *fn_mf_create_sr_bs_t)(void *, void *, void **);
typedef HRESULT (WINAPI *fn_mf_create_bs_t)(const BYTE *, DWORD, void **);

struct mock_mt {
    void **vtbl;
    LONG refs;
    int throw_getguid;
};
static HRESULT WINAPI mt_qi(void *self, const GUID *iid, void **out)
{
    (void)iid;
    *out = self;
    InterlockedIncrement(&((struct mock_mt *)self)->refs);
    return S_OK;
}
static ULONG WINAPI mt_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_mt *)self)->refs); }
static ULONG WINAPI mt_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_mt *)self)->refs); }
static HRESULT WINAPI mt_getguid(void *self, const GUID *key, GUID *val)
{
    struct mock_mt *m = (struct mock_mt *)self;
    if (m->throw_getguid) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (IsEqualGUID(key, &kMF_MT_MAJOR_TYPE)) { *val = kMFMediaType_Audio; return S_OK; }
    return E_FAIL;
}
static HRESULT WINAPI mt_copyall(void *self, void *dst) { (void)self; (void)dst; return S_OK; }

struct mock_mth {
    void **vtbl;
    LONG refs;
    struct mock_mt *mt;
    int throw_getcur;
};
static HRESULT WINAPI mth_qi(void *self, const GUID *iid, void **out)
{
    (void)iid;
    *out = self;
    InterlockedIncrement(&((struct mock_mth *)self)->refs);
    return S_OK;
}
static ULONG WINAPI mth_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_mth *)self)->refs); }
static ULONG WINAPI mth_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_mth *)self)->refs); }
static HRESULT WINAPI mth_get_by_idx(void *self, DWORD idx, void **out)
{
    (void)self; (void)idx; *out = NULL; return E_FAIL;
}
static HRESULT WINAPI mth_get_cur(void *self, void **out)
{
    struct mock_mth *h = (struct mock_mth *)self;
    if (h->throw_getcur) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *out = h->mt;
    if (h->mt) InterlockedIncrement(&h->mt->refs);
    return h->mt ? S_OK : E_FAIL;
}

struct mock_sd {
    void **vtbl;
    LONG refs;
    struct mock_mth *mth;
    int throw_getmth;
};
static HRESULT WINAPI sd_qi(void *self, const GUID *iid, void **out)
{
    (void)iid;
    *out = self;
    InterlockedIncrement(&((struct mock_sd *)self)->refs);
    return S_OK;
}
static ULONG WINAPI sd_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_sd *)self)->refs); }
static ULONG WINAPI sd_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_sd *)self)->refs); }
static HRESULT WINAPI sd_get_id(void *self, DWORD *id) { (void)self; *id = 0; return S_OK; }
static HRESULT WINAPI sd_get_mth(void *self, void **out)
{
    struct mock_sd *s = (struct mock_sd *)self;
    if (s->throw_getmth) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *out = s->mth;
    if (s->mth) InterlockedIncrement(&s->mth->refs);
    return s->mth ? S_OK : E_FAIL;
}

struct mock_pd {
    void **vtbl;
    LONG refs;
    struct mock_sd *sd;
};
static HRESULT WINAPI pd_qi(void *self, const GUID *iid, void **out)
{
    (void)iid;
    *out = self;
    InterlockedIncrement(&((struct mock_pd *)self)->refs);
    return S_OK;
}
static ULONG WINAPI pd_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_pd *)self)->refs); }
static ULONG WINAPI pd_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_pd *)self)->refs); }
static HRESULT WINAPI pd_get_count(void *self, DWORD *n) { (void)self; *n = 1; return S_OK; }
static HRESULT WINAPI pd_get_by_idx(void *self, DWORD i, BOOL *sel, void **out)
{
    struct mock_pd *p = (struct mock_pd *)self;
    (void)i;
    *sel = TRUE;
    *out = p->sd;
    if (p->sd) InterlockedIncrement(&p->sd->refs);
    return p->sd ? S_OK : E_FAIL;
}

struct mock_ms {
    void **vtbl;
    LONG refs;
    struct mock_pd *pd;
};
static HRESULT WINAPI ms_qi(void *self, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IMFMediaSource)) {
        *out = self;
        InterlockedIncrement(&((struct mock_ms *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_ms *)self)->refs); }
static ULONG WINAPI ms_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_ms *)self)->refs); }
static HRESULT WINAPI ms_get_chars(void *self, DWORD *c) { (void)self; *c = 0; return S_OK; }
static HRESULT WINAPI ms_create_pd(void *self, void **out)
{
    struct mock_ms *m = (struct mock_ms *)self;
    *out = m->pd;
    if (m->pd) InterlockedIncrement(&m->pd->refs);
    return m->pd ? S_OK : E_FAIL;
}
static HRESULT WINAPI ms_ok(void *self) { (void)self; return S_OK; }

struct mf_call_ctx {
    fn_mf_create_sr_ms_t fn;
    void *ms;
    void *attrs;
    void *reader;
    HRESULT hr;
};
static void call_create_sr_ms(void *p)
{
    struct mf_call_ctx *c = (struct mf_call_ctx *)p;
    c->hr = c->fn(c->ms, c->attrs, &c->reader);
}

/* Mock truncated IMFSourceReaderCallback whose Release() raises SEH (R1 #3) */
struct mock_bad_cb {
    void **vtbl;
    LONG refs;
    LONG release_calls;
    int throw_on_release;
};
static HRESULT WINAPI bcb_qi(void *self, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IMFSourceReaderCb)) {
        *out = self;
        InterlockedIncrement(&((struct mock_bad_cb *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bcb_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_bad_cb *)self)->refs); }
static ULONG WINAPI bcb_release(void *self)
{
    struct mock_bad_cb *b = (struct mock_bad_cb *)self;
    LONG n = InterlockedIncrement(&b->release_calls);
    LONG r = InterlockedDecrement(&b->refs);
    if (b->throw_on_release && n == 1) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)r;
}

/* Mock IMFActivate + IMFTransform for SourceReader AddTransformForStream / GetTransformForStream */
struct mock_act {
    void **vtbl;
    LONG refs;
    int throw_activate;
    int throw_release;
    void *ret_mft;
};
static HRESULT WINAPI act_qi(void *self, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IMFActivate)) {
        *out = self;
        InterlockedIncrement(&((struct mock_act *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI act_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_act *)self)->refs); }
static ULONG WINAPI act_release(void *self)
{
    struct mock_act *a = (struct mock_act *)self;
    LONG r = InterlockedDecrement(&a->refs);
    if (a->throw_release) {
        a->throw_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI act_activate(void *self, const GUID *iid, void **out)
{
    struct mock_act *a = (struct mock_act *)self;
    (void)iid; *out = NULL;
    if (a->throw_activate) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (a->ret_mft) {
        *out = a->ret_mft;
        ((IUnknown *)a->ret_mft)->lpVtbl->AddRef((IUnknown *)a->ret_mft);
        return S_OK;
    }
    return E_NOTIMPL;
}

struct mock_mft {
    void **vtbl;
    LONG refs;
    int throw_addref;
};
static HRESULT WINAPI mft_qi(void *self, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IMFTransform)) {
        *out = self;
        InterlockedIncrement(&((struct mock_mft *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mft_addref(void *self)
{
    struct mock_mft *m = (struct mock_mft *)self;
    if (m->throw_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mft_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_mft *)self)->refs); }

typedef HRESULT (WINAPI *fn_add_xf_t)(void *, DWORD, void *);
typedef HRESULT (WINAPI *fn_get_xf_t)(void *, DWORD, DWORD, GUID *, void **);

struct add_xf_ctx { void *srex; void *xf; HRESULT hr; };
static void call_add_xf(void *p)
{
    struct add_xf_ctx *c = (struct add_xf_ctx *)p;
    void **vt = *(void ***)c->srex;
    c->hr = ((fn_add_xf_t)vt[14])(c->srex, 0, c->xf);
}

struct get_xf_ctx { void *srex; DWORD idx; GUID cat; void *out; HRESULT hr; };
static void call_get_xf(void *p)
{
    struct get_xf_ctx *c = (struct get_xf_ctx *)p;
    void **vt = *(void ***)c->srex;
    c->hr = ((fn_get_xf_t)vt[16])(c->srex, 0, c->idx, &c->cat, &c->out);
}

/* Minimal valid PCM WAV in memory (44-byte header + 16 bytes of silence) */
static void build_tiny_wav(BYTE *buf, DWORD *out_len)
{
    static const BYTE hdr[44] = {
        'R','I','F','F', 52,0,0,0, 'W','A','V','E',
        'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x44,0xAC,0,0, 0x88,0x58,1,0, 2,0, 16,0,
        'd','a','t','a', 16,0,0,0
    };
    memcpy(buf, hdr, 44);
    memset(buf + 44, 0, 16);
    *out_len = 60;
}

static void test_h13p5_mfreader(void)
{
    HMODULE h_mfp = LoadLibraryA("mfplat.dll");
    HMODULE h_mfrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(h_mfp && h_mfrw, "LoadLibrary mfplat/mfreadwrite failed");
    if (!h_mfp || !h_mfrw) return;

    fn_mf_startup_t pStartup = (fn_mf_startup_t)(void *)GetProcAddress(h_mfp, "MFStartup");
    fn_mf_shutdown_t pShutdown = (fn_mf_shutdown_t)(void *)GetProcAddress(h_mfp, "MFShutdown");
    fn_mf_create_sr_ms_t pCreateFromMS = (fn_mf_create_sr_ms_t)(void *)GetProcAddress(h_mfrw, "MFCreateSourceReaderFromMediaSource");
    fn_mf_create_sr_bs_t pCreateFromBS = (fn_mf_create_sr_bs_t)(void *)GetProcAddress(h_mfrw, "MFCreateSourceReaderFromByteStream");
    CHECK(pStartup && pShutdown && pCreateFromMS && pCreateFromBS, "MF exports missing");
    if (!pStartup || !pShutdown || !pCreateFromMS || !pCreateFromBS) return;

    CHECK(pStartup(0x00020070u, 0) == S_OK, "MFStartup failed");

    /* Build full vtables for mock MS / PD / SD / MTH / MT */
    static void *ms_vt[13], *pd_vt[38], *sd_vt[35], *mth_vt[9], *mt_vt[38];
    for (int i = 0; i < 13; i++) ms_vt[i] = (void *)stub_notimpl;
    ms_vt[0] = (void *)ms_qi; ms_vt[1] = (void *)ms_addref; ms_vt[2] = (void *)ms_release;
    ms_vt[7] = (void *)ms_get_chars; ms_vt[8] = (void *)ms_create_pd;
    ms_vt[9] = (void *)ms_ok; ms_vt[10] = (void *)ms_ok; ms_vt[11] = (void *)ms_ok; ms_vt[12] = (void *)ms_ok;

    for (int i = 0; i < 38; i++) pd_vt[i] = (void *)stub_notimpl;
    pd_vt[0] = (void *)pd_qi; pd_vt[1] = (void *)pd_addref; pd_vt[2] = (void *)pd_release;
    pd_vt[33] = (void *)pd_get_count; pd_vt[34] = (void *)pd_get_by_idx;

    for (int i = 0; i < 35; i++) sd_vt[i] = (void *)stub_notimpl;
    sd_vt[0] = (void *)sd_qi; sd_vt[1] = (void *)sd_addref; sd_vt[2] = (void *)sd_release;
    sd_vt[33] = (void *)sd_get_id; sd_vt[34] = (void *)sd_get_mth;

    for (int i = 0; i < 9; i++) mth_vt[i] = (void *)stub_notimpl;
    mth_vt[0] = (void *)mth_qi; mth_vt[1] = (void *)mth_addref; mth_vt[2] = (void *)mth_release;
    mth_vt[5] = (void *)mth_get_by_idx; mth_vt[7] = (void *)mth_get_cur;

    for (int i = 0; i < 38; i++) mt_vt[i] = (void *)stub_notimpl;
    mt_vt[0] = (void *)mt_qi; mt_vt[1] = (void *)mt_addref; mt_vt[2] = (void *)mt_release;
    mt_vt[10] = (void *)mt_getguid; mt_vt[32] = (void *)mt_copyall;

    /* 1a: Truncated / NULL-slot IMFStreamDescriptor -> E_INVALIDARG, no crash, no ref leak */
    static void *sd_bad_vt[35];
    memcpy(sd_bad_vt, sd_vt, sizeof(sd_vt));
    sd_bad_vt[34] = NULL; /* NULL GetMediaTypeHandler */
    struct mock_mt mt = { mt_vt, 1, 0 };
    struct mock_mth mth = { mth_vt, 1, &mt, 0 };
    struct mock_sd sd = { sd_bad_vt, 1, &mth, 0 };
    struct mock_pd pd = { pd_vt, 1, &sd };
    struct mock_ms ms = { ms_vt, 1, &pd };
    void *reader = NULL;
    HRESULT hr = pCreateFromMS(&ms, NULL, &reader);
    CHECK(hr == E_INVALIDARG && reader == NULL, "H13P-5 bad SD vtable hr=0x%08lx reader=%p", (unsigned long)hr, reader);
    CHECK(ms.refs == 1 && pd.refs == 1 && sd.refs == 1, "H13P-5 bad SD refs ms=%ld pd=%ld sd=%ld",
          (long)ms.refs, (long)pd.refs, (long)sd.refs);

    /* 1b: NULL-slot IMFMediaTypeHandler & IMFMediaType -> E_INVALIDARG, no ref leak */
    static void *mth_bad_vt[9];
    memcpy(mth_bad_vt, mth_vt, sizeof(mth_vt));
    mth_bad_vt[7] = NULL; /* NULL GetCurrentMediaType */
    sd.vtbl = sd_vt;
    mth.vtbl = mth_bad_vt;
    hr = pCreateFromMS(&ms, NULL, &reader);
    CHECK(hr == E_INVALIDARG && reader == NULL, "H13P-5 bad MTH vtable hr=0x%08lx", (unsigned long)hr);
    CHECK(ms.refs == 1 && pd.refs == 1 && sd.refs == 1 && mth.refs == 1,
          "H13P-5 bad MTH refs ms=%ld pd=%ld sd=%ld mth=%ld",
          (long)ms.refs, (long)pd.refs, (long)sd.refs, (long)mth.refs);

    static void *mt_bad_vt[38];
    memcpy(mt_bad_vt, mt_vt, sizeof(mt_vt));
    mt_bad_vt[10] = NULL; /* NULL GetGUID */
    mth.vtbl = mth_vt;
    mt.vtbl = mt_bad_vt;
    hr = pCreateFromMS(&ms, NULL, &reader);
    CHECK(hr == E_INVALIDARG && reader == NULL, "H13P-5 bad MT vtable hr=0x%08lx", (unsigned long)hr);
    CHECK(ms.refs == 1 && pd.refs == 1 && sd.refs == 1 && mth.refs == 1 && mt.refs == 1,
          "H13P-5 bad MT refs ms=%ld pd=%ld sd=%ld mth=%ld mt=%ld",
          (long)ms.refs, (long)pd.refs, (long)sd.refs, (long)mth.refs, (long)mt.refs);

    /* 1c: SEH unwind in sd->GetMediaTypeHandler, mth->GetCurrentMediaType, mt->GetGUID */
    mt.vtbl = mt_vt;
    sd.throw_getmth = 1;
    struct mf_call_ctx ctx = { pCreateFromMS, &ms, NULL, NULL, S_OK };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_create_sr_ms, &ctx, &sn);
    sd.throw_getmth = 0;
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13P-5 SEH in GetMediaTypeHandler caught=%d code=0x%08lx",
          caught, (unsigned long)sn.code);
    CHECK(ms.refs == 1 && pd.refs == 1 && sd.refs == 1,
          "H13P-5 SEH GetMediaTypeHandler leaked refs ms=%ld pd=%ld sd=%ld",
          (long)ms.refs, (long)pd.refs, (long)sd.refs);

    mth.throw_getcur = 1;
    memset(&sn, 0, sizeof(sn));
    caught = seh_call(call_create_sr_ms, &ctx, &sn);
    mth.throw_getcur = 0;
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13P-5 SEH in GetCurrentMediaType caught=%d", caught);
    CHECK(ms.refs == 1 && pd.refs == 1 && sd.refs == 1 && mth.refs == 1,
          "H13P-5 SEH GetCurrentMediaType leaked refs ms=%ld pd=%ld sd=%ld mth=%ld",
          (long)ms.refs, (long)pd.refs, (long)sd.refs, (long)mth.refs);

    mt.throw_getguid = 1;
    memset(&sn, 0, sizeof(sn));
    caught = seh_call(call_create_sr_ms, &ctx, &sn);
    mt.throw_getguid = 0;
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13P-5 SEH in MT::GetGUID caught=%d", caught);
    CHECK(ms.refs == 1 && pd.refs == 1 && sd.refs == 1 && mth.refs == 1 && mt.refs == 1,
          "H13P-5 SEH MT::GetGUID leaked refs ms=%ld pd=%ld sd=%ld mth=%ld mt=%ld",
          (long)ms.refs, (long)pd.refs, (long)sd.refs, (long)mth.refs, (long)mt.refs);

    /* 1c-R1 (#3): Truncated IMFSourceReaderCallback whose Release() throws SEH -> single Release, no double-Release UAF */
    typedef HRESULT (WINAPI *fn_mf_create_attrs_t)(void **, UINT32);
    fn_mf_create_attrs_t pCreateAttrs = (fn_mf_create_attrs_t)(void *)GetProcAddress(h_mfp, "MFCreateAttributes");
    if (pCreateAttrs) {
        void *attrs = NULL;
        if (pCreateAttrs(&attrs, 2) == S_OK && attrs) {
            static void *bcb_vt[6] = { (void *)bcb_qi, (void *)bcb_addref, (void *)bcb_release, NULL, NULL, NULL };
            struct mock_bad_cb bcb = { bcb_vt, 1, 0, 0 };
            typedef HRESULT (WINAPI *fn_set_unk_t)(void *, const GUID *, void *);
            void **avt = *(void ***)attrs;
            ((fn_set_unk_t)avt[27])(attrs, &kMF_SR_ASYNC_CALLBACK, &bcb);
            bcb.throw_on_release = 1;
            struct mf_call_ctx ctx_cb = { pCreateFromMS, &ms, attrs, NULL, S_OK };
            memset(&sn, 0, sizeof(sn));
            caught = seh_call(call_create_sr_ms, &ctx_cb, &sn);
            bcb.throw_on_release = 0;
            CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13P-5 R1#3 bad callback Release SEH caught=%d", caught);
            CHECK(bcb.release_calls == 1, "H13P-5 R1#3 bad callback double-released! calls=%ld (expected 1)",
                  (long)bcb.release_calls);
            CHECK(ms.refs == 1, "H13P-5 R1#3 ms leaked (refs=%ld)", (long)ms.refs);
            ((IUnknown *)attrs)->lpVtbl->Release((IUnknown *)attrs);
            CHECK(bcb.refs == 1, "H13P-5 R1#3 bcb final refs=%ld (expected 1)", (long)bcb.refs);
        }
    }

    /* Normal path still succeeds */
    hr = pCreateFromMS(&ms, NULL, &reader);
    CHECK(hr == S_OK && reader != NULL, "H13P-5 normal CreateFromMS hr=0x%08lx", (unsigned long)hr);
    if (reader) ((IUnknown *)reader)->lpVtbl->Release((IUnknown *)reader);
    CHECK(ms.refs == 1 && pd.refs == 1 && sd.refs == 1 && mth.refs == 1 && mt.refs == 1,
          "H13P-5 normal release refs ms=%ld pd=%ld sd=%ld mth=%ld mt=%ld",
          (long)ms.refs, (long)pd.refs, (long)sd.refs, (long)mth.refs, (long)mt.refs);

    /* 1d: SourceReader::AddTransformForStream (act SEH) + GetTransformForStream (ref->drop SEH) */
    BYTE wav[64];
    DWORD wav_len = 0;
    build_tiny_wav(wav, &wav_len);
    char tmp_dir[MAX_PATH], wav_path[MAX_PATH];
    WCHAR wav_wpath[MAX_PATH];
    if (GetTempPathA(MAX_PATH, tmp_dir) && GetTempFileNameA(tmp_dir, "mfr", 0, wav_path)) {
        HANDLE hf = CreateFileA(wav_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, wav, wav_len, &wr, NULL);
            CloseHandle(hf);
            MultiByteToWideChar(CP_ACP, 0, wav_path, -1, wav_wpath, MAX_PATH);
            typedef HRESULT (WINAPI *fn_mf_create_sr_url_t)(const WCHAR *, void *, void **);
            fn_mf_create_sr_url_t pCreateFromURL = (fn_mf_create_sr_url_t)(void *)GetProcAddress(h_mfrw, "MFCreateSourceReaderFromURL");
            void *sr = NULL;
            if (pCreateFromURL && pCreateFromURL(wav_wpath, NULL, &sr) == S_OK && sr) {
                void *srex = NULL;
                if (((IUnknown *)sr)->lpVtbl->QueryInterface((IUnknown *)sr, &kIID_IMFSourceReaderEx, &srex) == S_OK && srex) {
                    static void *act_vt[36];
                    for (int i = 0; i < 36; i++) act_vt[i] = (void *)stub_notimpl;
                    act_vt[0] = (void *)act_qi; act_vt[1] = (void *)act_addref; act_vt[2] = (void *)act_release;
                    act_vt[33] = (void *)act_activate;
                    struct mock_act act = { act_vt, 1, 1, 0, NULL };
                    struct add_xf_ctx axc = { srex, &act, S_OK };
                    memset(&sn, 0, sizeof(sn));
                    caught = seh_call(call_add_xf, &axc, &sn);
                    CHECK(caught == 1 && sn.code == TEST_SEH_CODE,
                          "H13P-5 AddTransformForStream act SEH caught=%d", caught);
                    CHECK(act.refs == 1, "H13P-5 AddTransformForStream act leaked (refs=%ld)", (long)act.refs);

                    static void *mft_vt[26];
                    for (int i = 0; i < 26; i++) mft_vt[i] = (void *)stub_notimpl;
                    mft_vt[0] = (void *)mft_qi; mft_vt[1] = (void *)mft_addref; mft_vt[2] = (void *)mft_release;
                    struct mock_mft mft = { mft_vt, 1, 0 };

                    /* 1d-R1 (#6): ActivateObject returns mft, then act->Release() raises SEH -> mft must NOT leak */
                    struct mock_act act_rel = { act_vt, 1, 0, 1, &mft };
                    struct add_xf_ctx axc2 = { srex, &act_rel, S_OK };
                    memset(&sn, 0, sizeof(sn));
                    caught = seh_call(call_add_xf, &axc2, &sn);
                    CHECK(caught == 1 && sn.code == TEST_SEH_CODE,
                          "H13P-5 R1#6 act->Release SEH caught=%d", caught);
                    CHECK(act_rel.refs == 1 && mft.refs == 1,
                          "H13P-5 R1#6 act->Release leaked mft (act=%ld mft=%ld, expected 1/1)",
                          (long)act_rel.refs, (long)mft.refs);

                    void **vt = *(void ***)srex;
                    hr = ((fn_add_xf_t)vt[14])(srex, 0, &mft);
                    CHECK(hr == S_OK, "H13P-5 AddTransformForStream(mft) hr=0x%08lx", (unsigned long)hr);
                    if (hr == S_OK) {
                        /* Locate our MFT's index (0 if no decoder MFT, 1 if decoder MFT is at 0) */
                        DWORD target_idx = 0;
                        GUID cat;
                        void *got = NULL;
                        for (DWORD idx = 0; idx < 2; idx++) {
                            got = NULL;
                            if (((fn_get_xf_t)vt[16])(srex, 0, idx, &cat, &got) == S_OK && got) {
                                int match = (got == (void *)&mft);
                                ((IUnknown *)got)->lpVtbl->Release((IUnknown *)got);
                                if (match) { target_idx = idx; break; }
                            }
                        }
                        mft.throw_addref = 1;
                        struct get_xf_ctx gxc = { srex, target_idx, {0}, NULL, S_OK };
                        memset(&sn, 0, sizeof(sn));
                        caught = seh_call(call_get_xf, &gxc, &sn);
                        mft.throw_addref = 0;
                        CHECK(caught == 1 && sn.code == TEST_SEH_CODE,
                              "H13P-5 GetTransformForStream AddRef SEH caught=%d", caught);
                    }
                    ((IUnknown *)srex)->lpVtbl->Release((IUnknown *)srex);
                    ((IUnknown *)sr)->lpVtbl->Release((IUnknown *)sr);
                    sr = NULL;
                    CHECK(mft.refs == 1, "H13P-5 GetTransformForStream leaked ComRef (mft.refs=%ld, expected 1)", (long)mft.refs);
                }
                if (sr) ((IUnknown *)sr)->lpVtbl->Release((IUnknown *)sr);
            }
            DeleteFileA(wav_path);
        }
    }

    pShutdown();
}

/* =========================================================================
 * 2. MARSHAL-UNWIND-1 + StdMarshal::MarshalInterface sibling (src/marshal.cpp)
 * ========================================================================= */
struct mock_smi_obj {
    void **unk_vtbl;
    void **smi_vtbl;
    LONG refs;
    LONG smi_refs;
    int throw_gch;
};
static HRESULT WINAPI smi_unk_qi(void *self, const GUID *iid, void **out)
{
    struct mock_smi_obj *o = (struct mock_smi_obj *)self;
    if (IsEqualGUID(iid, &kIID_IUnknown)) {
        *out = &o->unk_vtbl;
        InterlockedIncrement(&o->refs);
        return S_OK;
    }
    if (IsEqualGUID(iid, &kIID_IStdMarshalInfo)) {
        *out = &o->smi_vtbl;
        InterlockedIncrement(&o->smi_refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI smi_unk_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_smi_obj *)self)->refs); }
static ULONG WINAPI smi_unk_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_smi_obj *)self)->refs); }

static struct mock_smi_obj *smi_from_iface(void *iface)
{
    return (struct mock_smi_obj *)((char *)iface - offsetof(struct mock_smi_obj, smi_vtbl));
}
static HRESULT WINAPI smi_qi(void *iface, const GUID *iid, void **out) { return smi_unk_qi(smi_from_iface(iface), iid, out); }
static ULONG WINAPI smi_addref(void *iface) { return (ULONG)InterlockedIncrement(&smi_from_iface(iface)->smi_refs); }
static ULONG WINAPI smi_release(void *iface) { return (ULONG)InterlockedDecrement(&smi_from_iface(iface)->smi_refs); }
static HRESULT WINAPI smi_get_class_for_handler(void *iface, DWORD ctx, void *pv, GUID *clsid)
{
    struct mock_smi_obj *o = smi_from_iface(iface);
    (void)ctx; (void)pv; (void)clsid;
    if (o->throw_gch) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_NOTIMPL;
}

typedef HRESULT (WINAPI *fn_create_stream_t)(HGLOBAL, BOOL, void **);
typedef HRESULT (WINAPI *fn_co_marshal_t)(void *, const GUID *, void *, DWORD, void *, DWORD);
typedef HRESULT (WINAPI *fn_co_release_mdata_t)(void *);

struct marshal_ctx {
    fn_co_marshal_t fn;
    void *st;
    const GUID *iid;
    void *obj;
    HRESULT hr;
};
static void call_co_marshal(void *p)
{
    struct marshal_ctx *c = (struct marshal_ctx *)p;
    c->hr = c->fn(c->st, c->iid, c->obj, 3 /* MSHCTX_INPROC */, NULL, 0);
}

/* Custom IStream whose Write() raises SEH (R1 #1) */
struct mock_throw_stream {
    void **vtbl;
    LONG refs;
};
static HRESULT WINAPI tst_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tst_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_throw_stream *)self)->refs); }
static ULONG WINAPI tst_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_throw_stream *)self)->refs); }
static HRESULT WINAPI tst_write(void *self, const void *pv, ULONG cb, ULONG *written)
{
    (void)self; (void)pv; (void)cb; (void)written;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}

/* Tear-off secondary interface for R1 #2 (NULL QI slot & throwing QI(IUnknown)) */
struct mock_tearoff {
    void **vtbl;
    LONG refs;
    int throw_qi;
};
static HRESULT WINAPI to_qi(void *self, const GUID *iid, void **out)
{
    struct mock_tearoff *t = (struct mock_tearoff *)self;
    (void)iid; *out = NULL;
    if (t->throw_qi) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_NOINTERFACE;
}
static ULONG WINAPI to_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_tearoff *)self)->refs); }
static ULONG WINAPI to_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_tearoff *)self)->refs); }

struct mock_src_tearoff {
    void **vtbl;
    LONG refs;
    struct mock_tearoff *to;
};
static HRESULT WINAPI sto_qi(void *self, const GUID *iid, void **out)
{
    struct mock_src_tearoff *s = (struct mock_src_tearoff *)self;
    if (IsEqualGUID(iid, &kIID_IUnknown)) {
        *out = s;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    if (IsEqualGUID(iid, &kIID_TearOffDummy)) {
        *out = s->to;
        InterlockedIncrement(&s->to->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sto_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_src_tearoff *)self)->refs); }
static ULONG WINAPI sto_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_src_tearoff *)self)->refs); }

static void test_marshal_unwind(void)
{
    HMODULE h_ole32 = LoadLibraryA("ole32.dll");
    CHECK(h_ole32 != NULL, "LoadLibrary ole32 failed");
    if (!h_ole32) return;
    fn_create_stream_t pCreateStream = (fn_create_stream_t)(void *)GetProcAddress(h_ole32, "CreateStreamOnHGlobal");
    fn_co_marshal_t pMarshal = (fn_co_marshal_t)(void *)GetProcAddress(h_ole32, "CoMarshalInterface");
    fn_co_release_mdata_t pRelData = (fn_co_release_mdata_t)(void *)GetProcAddress(h_ole32, "CoReleaseMarshalData");
    CHECK(pCreateStream && pMarshal && pRelData, "ole32 marshal exports missing");
    if (!pCreateStream || !pMarshal || !pRelData) return;

    void *st = NULL;
    CHECK(pCreateStream(NULL, TRUE, &st) == S_OK && st != NULL, "CreateStreamOnHGlobal failed");
    if (!st) return;

    static void *unk_vt[3] = { (void *)smi_unk_qi, (void *)smi_unk_addref, (void *)smi_unk_release };
    static void *smi_vt[4] = { (void *)smi_qi, (void *)smi_addref, (void *)smi_release, (void *)smi_get_class_for_handler };
    static void *smi_null_vt[4] = { (void *)smi_qi, (void *)smi_addref, (void *)smi_release, NULL };

    /* 2a: StdMarshal::MarshalInterface SEH unwind in IStdMarshalInfo::GetClassForHandler */
    struct mock_smi_obj o = { unk_vt, smi_vt, 1, 1, 1 };
    struct marshal_ctx mc = { pMarshal, st, &kIID_IUnknown, &o, S_OK };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_co_marshal, &mc, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "MARSHAL-UNWIND-1 StdMarshal SMI SEH caught=%d", caught);
    CHECK(o.refs == 1 && o.smi_refs == 1,
          "MARSHAL-UNWIND-1 StdMarshal SMI SEH leaked refs (obj=%ld smi=%ld, expected 1/1)",
          (long)o.refs, (long)o.smi_refs);

    /* 2b: StdMarshal::MarshalInterface NULL GetClassForHandler slot -> no crash, refs balanced */
    struct mock_smi_obj o2 = { unk_vt, smi_null_vt, 1, 1, 0 };
    HRESULT hr = pMarshal(st, &kIID_IUnknown, &o2, 3 /* MSHCTX_INPROC */, NULL, 0);
    CHECK(hr == S_OK, "MARSHAL-UNWIND-1 NULL SMI slot hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK) {
        /* Reset stream to 0 and release marshal data so StubMgr drops its ref on o2 */
        LARGE_INTEGER zero = { { 0, 0 } };
        typedef HRESULT (WINAPI *fn_seek_t)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
        void **svt = *(void ***)st;
        ((fn_seek_t)svt[5])(st, zero, 0, NULL);
        pRelData(st);
    }
    CHECK(o2.refs == 1 && o2.smi_refs == 1,
          "MARSHAL-UNWIND-1 NULL SMI slot refs obj=%ld smi=%ld", (long)o2.refs, (long)o2.smi_refs);

    /* 2c-R1 (#1): StdMarshal::MarshalInterface SEH in IStream::Write rolls back table entry + StubMgr + identity ref */
    static void *tst_vt[5] = { (void *)tst_qi, (void *)tst_addref, (void *)tst_release, (void *)stub_notimpl, (void *)tst_write };
    struct mock_throw_stream tst = { tst_vt, 1 };
    struct mock_smi_obj o3 = { unk_vt, smi_vt, 1, 1, 0 };
    struct marshal_ctx mc3 = { pMarshal, &tst, &kIID_IUnknown, &o3, S_OK };
    memset(&sn, 0, sizeof(sn));
    caught = seh_call(call_co_marshal, &mc3, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "MARSHAL-UNWIND-1 R1#1 IStream::Write SEH caught=%d", caught);
    CHECK(o3.refs == 1 && o3.smi_refs == 1,
          "MARSHAL-UNWIND-1 R1#1 IStream::Write SEH leaked StubMgr/obj (obj=%ld smi=%ld, expected 1/1)",
          (long)o3.refs, (long)o3.smi_refs);

    /* 2d-R1 (#2): Tear-off itf with NULL QI slot -> E_INVALIDARG (no crash) and throwing QI(IUnknown) -> caught, no leak */
    static void *to_null_vt[3] = { NULL, (void *)to_addref, (void *)to_release };
    static void *to_vt[3] = { (void *)to_qi, (void *)to_addref, (void *)to_release };
    static void *sto_vt[3] = { (void *)sto_qi, (void *)sto_addref, (void *)sto_release };
    struct mock_tearoff to = { to_null_vt, 1, 0 };
    struct mock_src_tearoff sto = { sto_vt, 1, &to };
    hr = pMarshal(st, &kIID_TearOffDummy, &sto, 3 /* MSHCTX_INPROC */, NULL, 0);
    CHECK(hr == E_INVALIDARG && sto.refs == 1 && to.refs == 1,
          "MARSHAL-UNWIND-1 R1#2 NULL tearoff QI hr=0x%08lx sto=%ld to=%ld",
          (unsigned long)hr, (long)sto.refs, (long)to.refs);

    to.vtbl = to_vt;
    to.throw_qi = 1;
    struct marshal_ctx mc4 = { pMarshal, st, &kIID_TearOffDummy, &sto, S_OK };
    memset(&sn, 0, sizeof(sn));
    caught = seh_call(call_co_marshal, &mc4, &sn);
    to.throw_qi = 0;
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "MARSHAL-UNWIND-1 R1#2 tearoff QI SEH caught=%d", caught);
    CHECK(sto.refs == 1 && to.refs == 1,
          "MARSHAL-UNWIND-1 R1#2 tearoff QI SEH leaked refs (sto=%ld to=%ld, expected 1/1)",
          (long)sto.refs, (long)to.refs);

    ((IUnknown *)st)->lpVtbl->Release((IUnknown *)st);
}

/* =========================================================================
 * 3. H13V-SIB1 (src/oleaut32.cpp)
 * ========================================================================= */
struct mock_var_unk {
    void **vtbl;
    LONG refs;
    LONG release_calls;
    int throw_on_first;
    VARIANT *reenter_v;
};
static HRESULT WINAPI vu_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI vu_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_var_unk *)self)->refs); }
static ULONG WINAPI vu_release(void *self)
{
    struct mock_var_unk *u = (struct mock_var_unk *)self;
    LONG n = InterlockedIncrement(&u->release_calls);
    LONG r = InterlockedDecrement(&u->refs);
    if (u->reenter_v && n == 1) {
        VariantClear(u->reenter_v);
    }
    if (u->throw_on_first && n == 1) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}

struct mock_recinfo {
    void **vtbl;
    LONG refs;
    LONG recordclear_calls;
    int throw_on_first;
};
static HRESULT WINAPI ri_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ri_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_recinfo *)self)->refs); }
static ULONG WINAPI ri_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_recinfo *)self)->refs); }
static HRESULT WINAPI ri_record_clear(void *self, void *data)
{
    struct mock_recinfo *r = (struct mock_recinfo *)self;
    (void)data;
    LONG n = InterlockedIncrement(&r->recordclear_calls);
    if (r->throw_on_first && n == 1) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}

static void call_variant_clear(void *p)
{
    VariantClear((VARIANT *)p);
}

static void test_h13v_sib1_variantclear(void)
{
    static void *vu_vt[3] = { (void *)vu_qi, (void *)vu_addref, (void *)vu_release };

    /* 3a: VT_UNKNOWN SEH unwind -> vt == VT_EMPTY before Release, punkVal preserved (Win11), 2nd VariantClear no-op */
    struct mock_var_unk u = { vu_vt, 2, 0, 1, NULL };
    VARIANT v;
    VariantInit(&v);
    V_VT(&v) = VT_UNKNOWN;
    V_UNKNOWN(&v) = (IUnknown *)&u;
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_variant_clear, &v, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13V-SIB1 VT_UNKNOWN SEH caught=%d", caught);
    CHECK(V_VT(&v) == VT_EMPTY, "H13V-SIB1 VT_UNKNOWN vt=%u (expected VT_EMPTY)", (unsigned)V_VT(&v));
    CHECK(V_UNKNOWN(&v) == (IUnknown *)&u, "H13V-SIB1 VT_UNKNOWN punkVal changed (Win11 parity)");
    CHECK(u.release_calls == 1 && u.refs == 1, "H13V-SIB1 VT_UNKNOWN calls=%ld refs=%ld",
          (long)u.release_calls, (long)u.refs);
    HRESULT hr = VariantClear(&v);
    CHECK(hr == S_OK && u.release_calls == 1 && u.refs == 1,
          "H13V-SIB1 2nd VariantClear double-released! calls=%ld refs=%ld",
          (long)u.release_calls, (long)u.refs);

    /* 3b: VT_DISPATCH re-entrant VariantClear inside Release -> single Release */
    struct mock_var_unk d = { vu_vt, 2, 0, 0, &v };
    VariantInit(&v);
    V_VT(&v) = VT_DISPATCH;
    V_DISPATCH(&v) = (IDispatch *)&d;
    hr = VariantClear(&v);
    CHECK(hr == S_OK && V_VT(&v) == VT_EMPTY && V_DISPATCH(&v) == (IDispatch *)&d,
          "H13V-SIB1 VT_DISPATCH re-entrant hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)V_VT(&v));
    CHECK(d.release_calls == 1 && d.refs == 1,
          "H13V-SIB1 VT_DISPATCH re-entrant calls=%ld refs=%ld (expected 1/1)",
          (long)d.release_calls, (long)d.refs);

    /* 3c: VT_RECORD SEH unwind in RecordClear -> vt == VT_EMPTY, IRecordInfo released, 2nd VariantClear no-op */
    static void *ri_vt[9];
    for (int i = 0; i < 9; i++) ri_vt[i] = (void *)stub_notimpl;
    ri_vt[0] = (void *)ri_qi; ri_vt[1] = (void *)ri_addref; ri_vt[2] = (void *)ri_release;
    ri_vt[4] = (void *)ri_record_clear;
    struct mock_recinfo ri = { ri_vt, 2, 0, 1 };
    void *rec_mem = CoTaskMemAlloc(16);
    CHECK(rec_mem != NULL, "CoTaskMemAlloc failed");
    VariantInit(&v);
    V_VT(&v) = VT_RECORD;
    V_RECORDINFO(&v) = (IRecordInfo *)&ri;
    V_RECORD(&v) = rec_mem;
    memset(&sn, 0, sizeof(sn));
    caught = seh_call(call_variant_clear, &v, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13V-SIB1 VT_RECORD SEH caught=%d", caught);
    CHECK(V_VT(&v) == VT_EMPTY, "H13V-SIB1 VT_RECORD vt=%u (expected VT_EMPTY)", (unsigned)V_VT(&v));
    CHECK(ri.recordclear_calls == 1 && ri.refs == 1,
          "H13V-SIB1 VT_RECORD calls=%ld refs=%ld (expected 1/1)",
          (long)ri.recordclear_calls, (long)ri.refs);
    hr = VariantClear(&v);
    CHECK(hr == S_OK && ri.recordclear_calls == 1 && ri.refs == 1,
          "H13V-SIB1 VT_RECORD 2nd clear calls=%ld refs=%ld",
          (long)ri.recordclear_calls, (long)ri.refs);

    /* 3d: VT_ARRAY locked stays intact with DISP_E_ARRAYISLOCKED */
    SAFEARRAYBOUND sb = { 1, 0 };
    SAFEARRAY *psa = SafeArrayCreate(VT_I4, 1, &sb);
    CHECK(psa != NULL, "SafeArrayCreate failed");
    if (psa) {
        CHECK(SafeArrayLock(psa) == S_OK, "SafeArrayLock failed");
        VariantInit(&v);
        V_VT(&v) = VT_ARRAY | VT_I4;
        V_ARRAY(&v) = psa;
        hr = VariantClear(&v);
        CHECK(hr == DISP_E_ARRAYISLOCKED && V_VT(&v) == (VT_ARRAY | VT_I4) && V_ARRAY(&v) == psa,
              "H13V-SIB1 locked VT_ARRAY hr=0x%08lx vt=0x%x", (unsigned long)hr, (unsigned)V_VT(&v));
        CHECK(SafeArrayUnlock(psa) == S_OK, "SafeArrayUnlock failed");
        hr = VariantClear(&v);
        CHECK(hr == S_OK && V_VT(&v) == VT_EMPTY, "H13V-SIB1 unlocked VT_ARRAY hr=0x%08lx", (unsigned long)hr);
    }
}

/* =========================================================================
 * 4. COMRT-PROBE-1 (src/com_runtime.cpp: DefaultHandlerFactory)
 * ========================================================================= */
typedef HRESULT (WINAPI *fn_cf_qi_t)(void *, const GUID *, void **);
typedef HRESULT (WINAPI *fn_cf_ci_t)(void *, void *, const GUID *, void **);

static void test_comrt_probe1_defhandler(void)
{
    static const char kSubKey[] = "Software\\Classes\\CLSID\\{13F51440-4440-4F50-A1B2-C3D4E5F61440}\\InprocHandler32";
    static const char kClsidKey[] = "Software\\Classes\\CLSID\\{13F51440-4440-4F50-A1B2-C3D4E5F61440}";
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExA(HKEY_CURRENT_USER, kSubKey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExA InprocHandler32 rc=%ld", (long)rc);
    if (rc != ERROR_SUCCESS || !hk) return;
    static const char kOle32[] = "ole32.dll";
    rc = RegSetValueExA(hk, NULL, 0, REG_SZ, (const BYTE *)kOle32, (DWORD)sizeof(kOle32));
    RegCloseKey(hk);
    CHECK(rc == ERROR_SUCCESS, "RegSetValueExA rc=%ld", (long)rc);

    void *cf = NULL;
    HRESULT hr = CoGetClassObject(&kCLSID_TestDefHandler, CLSCTX_INPROC_HANDLER, NULL, &kIID_IClassFactory, &cf);
    CHECK(hr == S_OK && cf != NULL, "COMRT-PROBE-1 CoGetClassObject hr=0x%08lx cf=%p", (unsigned long)hr, cf);
    if (hr == S_OK && cf) {
        void **vt = *(void ***)cf;
        fn_cf_qi_t pQI = (fn_cf_qi_t)vt[0];
        fn_cf_ci_t pCI = (fn_cf_ci_t)vt[3];
        void *obj = (void *)(uintptr_t)0x1234;

        /* Unmapped / read-only out & unmapped riid on CreateInstance */
        hr = pCI(cf, NULL, &kIID_IUnknown, (void **)g_noaccess);
        CHECK(hr == E_POINTER, "COMRT-PROBE-1 CreateInstance(noaccess out) hr=0x%08lx", (unsigned long)hr);

        hr = pCI(cf, NULL, &kIID_IUnknown, (void **)g_ro_page);
        CHECK(hr == E_POINTER, "COMRT-PROBE-1 CreateInstance(ro out) hr=0x%08lx", (unsigned long)hr);

        obj = (void *)(uintptr_t)0x1234;
        hr = pCI(cf, NULL, (const GUID *)g_noaccess, &obj);
        CHECK(hr == E_POINTER && obj == NULL, "COMRT-PROBE-1 CreateInstance(noaccess riid) hr=0x%08lx obj=%p",
              (unsigned long)hr, obj);

        /* Unmapped out & riid on QueryInterface */
        hr = pQI(cf, &kIID_IClassFactory, (void **)g_noaccess);
        CHECK(hr == E_POINTER, "COMRT-PROBE-1 QueryInterface(noaccess out) hr=0x%08lx", (unsigned long)hr);

        obj = (void *)(uintptr_t)0x1234;
        hr = pQI(cf, (const GUID *)g_noaccess, &obj);
        CHECK(hr == E_POINTER && obj == NULL, "COMRT-PROBE-1 QueryInterface(noaccess riid) hr=0x%08lx obj=%p",
              (unsigned long)hr, obj);

        /* Valid CreateInstance still works */
        obj = NULL;
        hr = pCI(cf, NULL, &kIID_IUnknown, &obj);
        CHECK(hr == S_OK && obj != NULL, "COMRT-PROBE-1 valid CreateInstance hr=0x%08lx obj=%p",
              (unsigned long)hr, obj);
        if (obj) ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);

        ((IUnknown *)cf)->lpVtbl->Release((IUnknown *)cf);
    }

    RegDeleteKeyA(HKEY_CURRENT_USER, kSubKey);
    RegDeleteKeyA(HKEY_CURRENT_USER, kClsidKey);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noaccess && g_ro_page, "VirtualAlloc guard pages failed");
    if (!g_noaccess || !g_ro_page) return 1;

    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInitializeEx failed");

    test_h13p5_mfreader();
    test_marshal_unwind();
    test_h13v_sib1_variantclear();
    test_comrt_probe1_defhandler();

    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H13_FINAL_MF_MAR_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_FINAL_MF_MAR_1440 OK\n");
    return 0;
}
