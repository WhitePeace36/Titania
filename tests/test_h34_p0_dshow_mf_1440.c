/*
 * Regression test for Bug Hunt 34 + 35 P0/P1/P2 fixes in dshow_classes.cpp and mf_ext.cpp:
 *   - H35-AV-01 (mf_ext.cpp): TranscodeProfile::set SelfPin across hostile CopyAllItems
 *     releasing caller's last ref + TranscodeProfile::get NULL/RO probes & round-trip.
 *   - H34-AV-06 (mf_ext.cpp): MFSerializePresentationDescriptor BoxVec across SEH unwind
 *     in guest IMFMediaTypeHandler::GetMediaTypeByIndex (zero refcount leaks) + round-trip.
 *   - H35-AV-01 + H34-SC-08 (dshow_classes.cpp): DeviceMonikerImpl::Save SelfPin across
 *     hostile IStream::Write releasing last ref; DeviceMonikerImpl::Load >2047-char name
 *     (no artificial cap) and SEH unwind during stm->Read.
 *   - H34-UNIFY-05 (dshow_classes.cpp): read_byte_safearray / try_buf_from via IPropertyBag
 *     round-trip and unreadable pvData handling.
 *   - H34-AV-01 (dshow_classes.cpp): AviDestFilter::Stop & Run SelfPin + AppCall + CallRefs
 *     across hostile downstream IMemInputPin::QI(IStream) and upstream IMediaSeeking::GetPositions.
 *   - H35-AV-04 (dshow_classes.cpp): FileWriterFilter::receive guest sample snapshot off-lock
 *     (valid write + PAGE_NOACCESS buffer returns E_POINTER without deadlock/fatal fault).
 *   - H35-UNIFY-05 (dshow_classes.cpp): WmpOleObjectTearOff::Advise TOCTOU PAGE_READONLY
 *     cookie writeback rollback (returns E_POINTER, drops sink ref) + valid Advise/Unadvise.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <strmif.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ================================================================== Dual-arch SEH helper */
struct seh_node {
    volatile DWORD code;
    volatile LONG asked;
};
#ifdef __x86_64__
int seh_run(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_run_land[];
__asm__(
    ".text\n.globl seh_run\n.def seh_run; .scl 2; .type 32; .endef\n.seh_proc seh_run\nseh_run:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_run_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_run_land\nseh_run_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_run_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_run_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_run_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_run(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_run_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ================================================================== GUIDs */
static const GUID kCLSID_DeviceMoniker = { 0x4315d437, 0x5b8c, 0x11d0, { 0xbd,0x3b,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID kCLSID_AviDest       = { 0xe2510970, 0xf137, 0x11ce, { 0x8b,0x67,0x00,0xaa,0x00,0xa3,0xf1,0xa6 } };
static const GUID kCLSID_FileWriter    = { 0x8596e5f0, 0x0da5, 0x11d0, { 0xbd,0x21,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID kCLSID_WMP           = { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1,0x53,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };
static const GUID kCLSID_LegacyAmCat   = { 0x083863f1, 0x70de, 0x11d0, { 0xbd,0x40,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID kMEDIATYPE_Stream    = { 0xe436eb83, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kMEDIASUBTYPE_Avi    = { 0xe436eb88, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kMEDIATYPE_Audio     = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMEDIASUBTYPE_PCM    = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kIID_IMFAttributes   = { 0x2cd2d921, 0xc447, 0x44a7, { 0xa1,0x3c,0x4a,0xda,0xbf,0xc2,0x47,0xe3 } };
static const GUID kIID_IPropertyBag    = { 0x55272a00, 0x42cb, 0x11ce, { 0x81,0x35,0x00,0xaa,0x00,0x4b,0xb8,0x51 } };
static const GUID kIID_IPersistStream  = { 0x00000109, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IParseDisplayName = { 0x0000011a, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ISequentialStream = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad,0xe5,0x00,0xaa,0x00,0x44,0x77,0x3d } };
static const GUID kIID_IFileSinkFilter = { 0xa2104830, 0x7c70, 0x11cf, { 0x8b,0xce,0x00,0xaa,0x00,0xa3,0xf1,0xa6 } };
static const GUID kIID_IBaseFilter     = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IPin            = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IMemInputPin    = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IMediaSeeking   = { 0x36b73880, 0xc2c8, 0x11cf, { 0x8b,0x46,0x00,0x80,0x5f,0x6c,0xef,0x60 } };
static const GUID kIID_IOleObject      = { 0x00000112, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kTestAttrKey         = { 0x12345678, 0x9abc, 0xdef0, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };

/* ================================================================== 1. mf_ext TranscodeProfile H35-AV-01 */
typedef struct HostileAttr HostileAttr;
struct HostileAttr {
    void **vtbl;
    LONG refs;
    IUnknown *victim;
    int released_victim;
};
static HRESULT WINAPI ha_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IMFAttributes)) {
        InterlockedIncrement(&((HostileAttr *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ha_addref(void *self) { return InterlockedIncrement(&((HostileAttr *)self)->refs); }
static ULONG WINAPI ha_release(void *self) { return InterlockedDecrement(&((HostileAttr *)self)->refs); }
static HRESULT WINAPI ha_stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI ha_copy_all(void *self, void *dst)
{
    HostileAttr *h = (HostileAttr *)self;
    (void)dst;
    if (h->victim && !h->released_victim) {
        h->released_victim = 1;
        IUnknown_Release(h->victim);
    }
    return S_OK;
}

typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateTranscodeProfile)(void **);
typedef HRESULT (WINAPI *pfn_MFCreateAttributes)(void **, UINT32);
typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(void **);
typedef HRESULT (WINAPI *pfn_MFCreateStreamDescriptor)(DWORD, DWORD, void **, void **);
typedef HRESULT (WINAPI *pfn_MFCreatePresentationDescriptor)(DWORD, void **, void **);
typedef HRESULT (WINAPI *pfn_MFSerializePresentationDescriptor)(void *, DWORD *, BYTE **);
typedef HRESULT (WINAPI *pfn_MFDeserializePresentationDescriptor)(DWORD, const BYTE *, void **);

typedef struct TranscodeProfileVtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetAudioAttributes)(void *, void *);
    HRESULT (WINAPI *GetAudioAttributes)(void *, void **);
    HRESULT (WINAPI *SetVideoAttributes)(void *, void *);
    HRESULT (WINAPI *GetVideoAttributes)(void *, void **);
    HRESULT (WINAPI *SetContainerAttributes)(void *, void *);
    HRESULT (WINAPI *GetContainerAttributes)(void *, void **);
} TranscodeProfileVtbl;

typedef struct MFAttributesVtbl {
    void *slots[33];
} MFAttributesVtbl;

static void test_mf_transcode_profile(HMODULE hmf, HMODULE hmfplat)
{
    pfn_MFCreateTranscodeProfile fn_create =
        (pfn_MFCreateTranscodeProfile)GetProcAddress(hmf, "MFCreateTranscodeProfile");
    pfn_MFCreateAttributes fn_attrs =
        (pfn_MFCreateAttributes)GetProcAddress(hmfplat, "MFCreateAttributes");
    CHECK(fn_create != NULL && fn_attrs != NULL, "MFCreateTranscodeProfile / MFCreateAttributes present");
    if (!fn_create || !fn_attrs) return;

    /* 1a. Hostile CopyAllItems releases last reference to TranscodeProfile mid-call */
    void *prof = NULL;
    HRESULT hr = fn_create(&prof);
    CHECK(SUCCEEDED(hr) && prof != NULL, "MFCreateTranscodeProfile succeeded: 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && prof) {
        static void *ha_vtbl[34];
        ha_vtbl[0] = (void *)ha_qi;
        ha_vtbl[1] = (void *)ha_addref;
        ha_vtbl[2] = (void *)ha_release;
        for (int i = 3; i < 32; i++) ha_vtbl[i] = (void *)ha_stub;
        ha_vtbl[32] = (void *)ha_copy_all;
        ha_vtbl[33] = (void *)ha_stub;

        HostileAttr ha = { ha_vtbl, 1, (IUnknown *)prof, 0 };
        TranscodeProfileVtbl *vt = *(TranscodeProfileVtbl **)prof;
        hr = vt->SetAudioAttributes(prof, &ha);
        CHECK(hr == S_OK && ha.released_victim == 1,
              "TranscodeProfile::SetAudioAttributes survived last-ref release: hr=0x%08lx rel=%d",
              (unsigned long)hr, ha.released_victim);
    }

    /* 1b. GetAudioAttributes NULL / PAGE_READONLY probe + valid round-trip */
    prof = NULL;
    hr = fn_create(&prof);
    CHECK(SUCCEEDED(hr) && prof != NULL, "MFCreateTranscodeProfile #2 succeeded");
    if (SUCCEEDED(hr) && prof) {
        TranscodeProfileVtbl *vt = *(TranscodeProfileVtbl **)prof;
        hr = vt->GetAudioAttributes(prof, NULL);
        CHECK(hr == E_POINTER, "GetAudioAttributes(NULL) -> E_POINTER (got 0x%08lx)", (unsigned long)hr);

        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "VirtualAlloc RO page");
        if (ro) {
            hr = vt->GetAudioAttributes(prof, (void **)ro);
            CHECK(hr == E_POINTER, "GetAudioAttributes(RO) -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
            VirtualFree(ro, 0, MEM_RELEASE);
        }

        void *a = NULL;
        hr = fn_attrs(&a, 2);
        CHECK(SUCCEEDED(hr) && a != NULL, "MFCreateAttributes succeeded");
        if (SUCCEEDED(hr) && a) {
            typedef HRESULT (WINAPI *setu32_t)(void *, REFGUID, UINT32);
            typedef HRESULT (WINAPI *getu32_t)(void *, REFGUID, UINT32 *);
            void **av = *(void ***)a;
            hr = ((setu32_t)av[21])(a, &kTestAttrKey, 0x13572468u); /* SetUINT32 = slot 21 */
            CHECK(SUCCEEDED(hr), "SetUINT32 succeeded: 0x%08lx", (unsigned long)hr);
            hr = vt->SetAudioAttributes(prof, a);
            CHECK(hr == S_OK, "SetAudioAttributes valid succeeded: 0x%08lx", (unsigned long)hr);
            void *got = NULL;
            hr = vt->GetAudioAttributes(prof, &got);
            CHECK(hr == S_OK && got != NULL, "GetAudioAttributes valid succeeded: 0x%08lx", (unsigned long)hr);
            if (got) {
                UINT32 v = 0;
                void **gv = *(void ***)got;
                hr = ((getu32_t)gv[7])(got, &kTestAttrKey, &v); /* GetUINT32 = slot 7 */
                CHECK(hr == S_OK && v == 0x13572468u, "GetAudioAttributes value preserved: 0x%08lx", (unsigned long)v);
                IUnknown_Release((IUnknown *)got);
            }
            IUnknown_Release((IUnknown *)a);
        }
        IUnknown_Release((IUnknown *)prof);
    }
}

/* ================================================================== 2. mf_ext MFSerializePresentationDescriptor H34-AV-06 */
#define CUSTOM_SEH_CODE 0xE0001440u

typedef struct MockMT {
    void **vtbl;
    LONG refs;
} MockMT;
static HRESULT WINAPI mmt_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mmt_addref(void *s) { return InterlockedIncrement(&((MockMT *)s)->refs); }
static ULONG WINAPI mmt_release(void *s) { return InterlockedDecrement(&((MockMT *)s)->refs); }
static HRESULT WINAPI mmt_ok(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mmt_getcount(void *s, UINT32 *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI mmt_stub(void *s) { (void)s; return E_NOTIMPL; }

typedef struct MockMTH {
    void **vtbl;
    LONG refs;
    MockMT *mt0;
    int raised;
} MockMTH;
static HRESULT WINAPI mmth_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mmth_addref(void *s) { return InterlockedIncrement(&((MockMTH *)s)->refs); }
static ULONG WINAPI mmth_release(void *s) { return InterlockedDecrement(&((MockMTH *)s)->refs); }
static HRESULT WINAPI mmth_get_count(void *s, DWORD *c) { (void)s; *c = 2; return S_OK; }
static HRESULT WINAPI mmth_get_by_idx(void *s, DWORD idx, void **out)
{
    MockMTH *h = (MockMTH *)s;
    if (idx == 0) {
        InterlockedIncrement(&h->mt0->refs);
        *out = h->mt0;
        return S_OK;
    }
    h->raised = 1;
    RaiseException(CUSTOM_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI mmth_get_cur(void *s, void **out) { (void)s; *out = NULL; return E_FAIL; }

typedef struct MockSD {
    void **vtbl;
    LONG refs;
    MockMTH *mth;
} MockSD;
static HRESULT WINAPI msd_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI msd_addref(void *s) { return InterlockedIncrement(&((MockSD *)s)->refs); }
static ULONG WINAPI msd_release(void *s) { return InterlockedDecrement(&((MockSD *)s)->refs); }
static HRESULT WINAPI msd_get_id(void *s, DWORD *id) { (void)s; *id = 7; return S_OK; }
static HRESULT WINAPI msd_get_mth(void *s, void **out)
{
    MockSD *sd = (MockSD *)s;
    InterlockedIncrement(&sd->mth->refs);
    *out = sd->mth;
    return S_OK;
}

typedef struct MockPD {
    void **vtbl;
    LONG refs;
    MockSD *sd;
} MockPD;
static HRESULT WINAPI mpd_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mpd_addref(void *s) { return InterlockedIncrement(&((MockPD *)s)->refs); }
static ULONG WINAPI mpd_release(void *s) { return InterlockedDecrement(&((MockPD *)s)->refs); }
static HRESULT WINAPI mpd_get_count(void *s, DWORD *c) { (void)s; *c = 1; return S_OK; }
static HRESULT WINAPI mpd_get_by_idx(void *s, DWORD idx, BOOL *sel, void **out)
{
    MockPD *pd = (MockPD *)s;
    (void)idx;
    *sel = TRUE;
    InterlockedIncrement(&pd->sd->refs);
    *out = pd->sd;
    return S_OK;
}

struct ser_pd_ctx {
    pfn_MFSerializePresentationDescriptor fn;
    void *pd;
    DWORD cb;
    BYTE *data;
    HRESULT hr;
};
static void run_ser_pd(void *arg)
{
    struct ser_pd_ctx *c = (struct ser_pd_ctx *)arg;
    c->hr = c->fn(c->pd, &c->cb, &c->data);
}

static void test_mf_serialize_pd(HMODULE hmfplat)
{
    pfn_MFSerializePresentationDescriptor fn_ser =
        (pfn_MFSerializePresentationDescriptor)GetProcAddress(hmfplat, "MFSerializePresentationDescriptor");
    pfn_MFDeserializePresentationDescriptor fn_deser =
        (pfn_MFDeserializePresentationDescriptor)GetProcAddress(hmfplat, "MFDeserializePresentationDescriptor");
    pfn_MFCreateMediaType fn_mt =
        (pfn_MFCreateMediaType)GetProcAddress(hmfplat, "MFCreateMediaType");
    pfn_MFCreateStreamDescriptor fn_sd =
        (pfn_MFCreateStreamDescriptor)GetProcAddress(hmfplat, "MFCreateStreamDescriptor");
    pfn_MFCreatePresentationDescriptor fn_pd =
        (pfn_MFCreatePresentationDescriptor)GetProcAddress(hmfplat, "MFCreatePresentationDescriptor");
    CHECK(fn_ser && fn_deser && fn_mt && fn_sd && fn_pd, "MF presentation descriptor exports present");
    if (!fn_ser || !fn_deser || !fn_mt || !fn_sd || !fn_pd) return;

    /* 2a. SEH unwind inside GetMediaTypeByIndex releases all refs and frees BoxVec */
    static void *mt_vtbl[37];
    mt_vtbl[0] = (void *)mmt_qi;
    mt_vtbl[1] = (void *)mmt_addref;
    mt_vtbl[2] = (void *)mmt_release;
    for (int i = 3; i < 37; i++) mt_vtbl[i] = (void *)mmt_stub;
    mt_vtbl[28] = (void *)mmt_ok;       /* LockStore */
    mt_vtbl[29] = (void *)mmt_ok;       /* UnlockStore */
    mt_vtbl[30] = (void *)mmt_getcount; /* GetCount */

    static void *mth_vtbl[10];
    mth_vtbl[0] = (void *)mmth_qi;
    mth_vtbl[1] = (void *)mmth_addref;
    mth_vtbl[2] = (void *)mmth_release;
    for (int i = 3; i < 10; i++) mth_vtbl[i] = (void *)mmt_stub;
    mth_vtbl[4] = (void *)mmth_get_count;  /* GetMediaTypeCount */
    mth_vtbl[5] = (void *)mmth_get_by_idx; /* GetMediaTypeByIndex */
    mth_vtbl[7] = (void *)mmth_get_cur;    /* GetCurrentMediaType */

    static void *sd_vtbl[36];
    sd_vtbl[0] = (void *)msd_qi;
    sd_vtbl[1] = (void *)msd_addref;
    sd_vtbl[2] = (void *)msd_release;
    for (int i = 3; i < 36; i++) sd_vtbl[i] = (void *)mmt_stub;
    sd_vtbl[28] = (void *)mmt_ok;
    sd_vtbl[29] = (void *)mmt_ok;
    sd_vtbl[30] = (void *)mmt_getcount;
    sd_vtbl[33] = (void *)msd_get_id;  /* GetStreamIdentifier */
    sd_vtbl[34] = (void *)msd_get_mth; /* GetMediaTypeHandler */

    static void *pd_vtbl[36];
    pd_vtbl[0] = (void *)mpd_qi;
    pd_vtbl[1] = (void *)mpd_addref;
    pd_vtbl[2] = (void *)mpd_release;
    for (int i = 3; i < 36; i++) pd_vtbl[i] = (void *)mmt_stub;
    pd_vtbl[28] = (void *)mmt_ok;
    pd_vtbl[29] = (void *)mmt_ok;
    pd_vtbl[30] = (void *)mmt_getcount;
    pd_vtbl[33] = (void *)mpd_get_count;  /* GetStreamDescriptorCount */
    pd_vtbl[34] = (void *)mpd_get_by_idx; /* GetStreamDescriptorByIndex */

    MockMT mt0 = { mt_vtbl, 1 };
    MockMTH mth = { mth_vtbl, 1, &mt0, 0 };
    MockSD sd = { sd_vtbl, 1, &mth };
    MockPD pd = { pd_vtbl, 1, &sd };
    struct ser_pd_ctx ctx = { fn_ser, &pd, 0, NULL, S_OK };
    struct seh_node sn = { 0, 0 };
    int caught = seh_run(run_ser_pd, &ctx, &sn);
    CHECK(caught == 1 && sn.code == CUSTOM_SEH_CODE && mth.raised == 1,
          "MFSerializePresentationDescriptor SEH unwind caught: caught=%d code=0x%08lx",
          caught, (unsigned long)sn.code);
    CHECK(mt0.refs == 1 && mth.refs == 1 && sd.refs == 1,
          "MFSerializePresentationDescriptor SEH unwind released refs: mt=%ld mth=%ld sd=%ld",
          mt0.refs, mth.refs, sd.refs);

    /* 2b. Normal round-trip */
    void *rmt = NULL, *rsd = NULL, *rpd = NULL;
    HRESULT hr = fn_mt(&rmt);
    if (SUCCEEDED(hr) && rmt) hr = fn_sd(42, 1, &rmt, &rsd);
    if (SUCCEEDED(hr) && rsd) hr = fn_pd(1, &rsd, &rpd);
    CHECK(SUCCEEDED(hr) && rpd != NULL, "created MF presentation descriptor for round-trip");
    if (SUCCEEDED(hr) && rpd) {
        DWORD cb = 0;
        BYTE *blob = NULL;
        hr = fn_ser(rpd, &cb, &blob);
        CHECK(hr == S_OK && cb > 0 && blob != NULL, "MFSerializePresentationDescriptor round-trip ok");
        if (hr == S_OK && blob) {
            void *rpd2 = NULL;
            hr = fn_deser(cb, blob, &rpd2);
            CHECK(hr == S_OK && rpd2 != NULL, "MFDeserializePresentationDescriptor round-trip ok");
            if (rpd2) IUnknown_Release((IUnknown *)rpd2);
            CoTaskMemFree(blob);
        }
        IUnknown_Release((IUnknown *)rpd);
    }
    if (rsd) IUnknown_Release((IUnknown *)rsd);
    if (rmt) IUnknown_Release((IUnknown *)rmt);
}

/* ================================================================== 3. DeviceMoniker Save SelfPin + Load >2047 + PropertyBag SafeArray */
typedef struct HostileSeqStream {
    void **vtbl;
    LONG refs;
    IUnknown *victim;
    int released_victim;
    int raise_on_read;
    const BYTE *rdata;
    size_t rlen;
    size_t rpos;
    size_t written;
    WCHAR first_char;
} HostileSeqStream;

static HRESULT WINAPI hss_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_ISequentialStream) || IsEqualGUID(r, &IID_IStream)) {
        InterlockedIncrement(&((HostileSeqStream *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hss_addref(void *s) { return InterlockedIncrement(&((HostileSeqStream *)s)->refs); }
static ULONG WINAPI hss_release(void *s) { return InterlockedDecrement(&((HostileSeqStream *)s)->refs); }
static HRESULT WINAPI hss_read(void *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    HostileSeqStream *st = (HostileSeqStream *)s;
    if (st->raise_on_read && st->rpos >= 64) {
        RaiseException(CUSTOM_SEH_CODE, 0, 0, NULL);
    }
    size_t avail = st->rpos < st->rlen ? st->rlen - st->rpos : 0;
    ULONG take = (ULONG)(avail < cb ? avail : cb);
    if (take) memcpy(pv, st->rdata + st->rpos, take);
    st->rpos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI hss_write(void *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    HostileSeqStream *st = (HostileSeqStream *)s;
    if (st->victim && !st->released_victim) {
        st->released_victim = 1;
        IUnknown_Release(st->victim);
    }
    /* Read pv AFTER releasing caller's last ref on DeviceMoniker (would UAF without SelfPin!) */
    if (pv && cb >= sizeof(WCHAR)) {
        st->first_char = *(const WCHAR *)pv;
    }
    st->written += cb;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}

typedef struct ParseDNVtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *ParseDisplayName)(void *, void *, LPOLESTR, ULONG *, IMoniker **);
} ParseDNVtbl;

typedef struct PersistStmVtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, void *);
    HRESULT (WINAPI *Save)(void *, void *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(void *, ULARGE_INTEGER *);
} PersistStmVtbl;

typedef struct PropBagVtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, LPCOLESTR, VARIANT *, void *);
    HRESULT (WINAPI *Write)(void *, LPCOLESTR, VARIANT *);
} PropBagVtbl;

struct dm_load_ctx {
    void *ps;
    void *stm;
    HRESULT hr;
};
static void run_dm_load(void *arg)
{
    struct dm_load_ctx *c = (struct dm_load_ctx *)arg;
    PersistStmVtbl *vt = *(PersistStmVtbl **)c->ps;
    c->hr = vt->Load(c->ps, c->stm);
}

static void test_device_moniker_and_safearray(void)
{
    static void *hss_vtbl[5];
    hss_vtbl[0] = (void *)hss_qi;
    hss_vtbl[1] = (void *)hss_addref;
    hss_vtbl[2] = (void *)hss_release;
    hss_vtbl[3] = (void *)hss_read;
    hss_vtbl[4] = (void *)hss_write;

    void *pdn = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DeviceMoniker, NULL, CLSCTX_INPROC_SERVER, &kIID_IParseDisplayName, &pdn);
    CHECK(SUCCEEDED(hr) && pdn != NULL, "CoCreateInstance(CLSID_DeviceMoniker) succeeded: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !pdn) return;

    /* 3a. Parse a moniker, then call IPersistStream::Save with hostile IStream releasing last ref */
    WCHAR disp[] = L"@device:sw:{083863F1-70DE-11D0-BD40-00A0C911CE86}\\{8596E5F0-0DA5-11D0-BD21-00A0C911CE86}";
    IMoniker *mk = NULL;
    ULONG eaten = 0;
    hr = (*(ParseDNVtbl **)pdn)->ParseDisplayName(pdn, NULL, disp, &eaten, &mk);
    CHECK(SUCCEEDED(hr) && mk != NULL, "DeviceMoniker::ParseDisplayName succeeded: 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && mk) {
        void *ps = NULL;
        hr = IMoniker_QueryInterface(mk, &kIID_IPersistStream, &ps);
        IMoniker_Release(mk); /* ps holds the ONLY remaining reference on DeviceMoniker! */
        CHECK(SUCCEEDED(hr) && ps != NULL, "DeviceMoniker QI IPersistStream ok");
        if (SUCCEEDED(hr) && ps) {
            HostileSeqStream hss = { hss_vtbl, 1, (IUnknown *)ps, 0, 0, NULL, 0, 0, 0, 0 };
            hr = (*(PersistStmVtbl **)ps)->Save(ps, &hss, FALSE);
            CHECK(hr == S_OK && hss.released_victim == 1 && hss.first_char == L'@',
                  "DeviceMonikerImpl::Save survived last-ref release: hr=0x%08lx rel=%d ch=0x%x",
                  (unsigned long)hr, hss.released_victim, (unsigned)hss.first_char);
            CHECK(hss.refs == 1, "DeviceMonikerImpl::Save stream refcount clean: %ld", hss.refs);
        }
    }

    /* 3b. DeviceMonikerImpl::Load with >2047-char display name (H34-SC-08 artificial cap removed) */
    size_t long_chars = 2200;
    WCHAR *long_name = (WCHAR *)calloc(long_chars + 1, sizeof(WCHAR));
    CHECK(long_name != NULL, "alloc long moniker name");
    if (long_name) {
        const WCHAR *prefix = L"@device:sw:{083863F1-70DE-11D0-BD40-00A0C911CE86}\\";
        size_t plen = wcslen(prefix);
        memcpy(long_name, prefix, plen * sizeof(WCHAR));
        for (size_t i = plen; i < long_chars; i++) long_name[i] = L'A';
        long_name[long_chars] = 0;

        void *ps2 = NULL;
        hr = CoCreateInstance(&kCLSID_DeviceMoniker, NULL, CLSCTX_INPROC_SERVER, &kIID_IPersistStream, &ps2);
        CHECK(SUCCEEDED(hr) && ps2 != NULL, "CoCreateInstance(DeviceMoniker IPersistStream) #2 ok");
        if (SUCCEEDED(hr) && ps2) {
            HostileSeqStream hss = { hss_vtbl, 1, NULL, 0, 0, (const BYTE *)long_name, (long_chars + 1) * sizeof(WCHAR), 0, 0, 0 };
            hr = (*(PersistStmVtbl **)ps2)->Load(ps2, &hss);
            CHECK(hr == S_OK, "DeviceMonikerImpl::Load accepted >2047-char name: hr=0x%08lx", (unsigned long)hr);
            IUnknown_Release((IUnknown *)ps2);
        }

        /* 3c. SEH unwind during DeviceMonikerImpl::Load stm->Read cleans up Box<u16string> + stream ref */
        void *ps3 = NULL;
        hr = CoCreateInstance(&kCLSID_DeviceMoniker, NULL, CLSCTX_INPROC_SERVER, &kIID_IPersistStream, &ps3);
        if (SUCCEEDED(hr) && ps3) {
            HostileSeqStream hss = { hss_vtbl, 1, NULL, 0, 1, (const BYTE *)long_name, (long_chars + 1) * sizeof(WCHAR), 0, 0, 0 };
            struct dm_load_ctx lctx = { ps3, &hss, S_OK };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(run_dm_load, &lctx, &sn);
            CHECK(caught == 1 && sn.code == CUSTOM_SEH_CODE && hss.refs == 1,
                  "DeviceMonikerImpl::Load SEH unwind clean: caught=%d refs=%ld", caught, hss.refs);
            IUnknown_Release((IUnknown *)ps3);
        }
        free(long_name);
    }

    /* 3d. H34-UNIFY-05: read_byte_safearray via DeviceMoniker BindToStorage(IPropertyBag) */
    IMoniker *mk2 = NULL;
    hr = (*(ParseDNVtbl **)pdn)->ParseDisplayName(pdn, NULL, disp, &eaten, &mk2);
    if (SUCCEEDED(hr) && mk2) {
        void *bag = NULL;
        hr = IMoniker_BindToStorage(mk2, NULL, NULL, &kIID_IPropertyBag, &bag);
        CHECK(SUCCEEDED(hr) && bag != NULL, "DeviceMoniker BindToStorage(IPropertyBag) ok: 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && bag) {
            SAFEARRAY *psa = SafeArrayCreateVector(VT_UI1, 0, 5000);
            CHECK(psa != NULL, "SafeArrayCreateVector(5000) ok");
            if (psa) {
                BYTE *p = NULL;
                if (SUCCEEDED(SafeArrayAccessData(psa, (void **)&p)) && p) {
                    for (int i = 0; i < 5000; i++) p[i] = (BYTE)((i * 37 + 11) & 0xFF);
                    SafeArrayUnaccessData(psa);
                }
                VARIANT vw;
                VariantInit(&vw);
                vw.vt = VT_ARRAY | VT_UI1;
                vw.parray = psa;
                hr = (*(PropBagVtbl **)bag)->Write(bag, L"TestBlob", &vw);
                CHECK(SUCCEEDED(hr), "PropertyBag::Write(VT_ARRAY|VT_UI1) ok: 0x%08lx", (unsigned long)hr);

                VARIANT vr;
                VariantInit(&vr);
                vr.vt = VT_ARRAY | VT_UI1;
                hr = (*(PropBagVtbl **)bag)->Read(bag, L"TestBlob", &vr, NULL);
                CHECK(SUCCEEDED(hr) && vr.vt == (VT_ARRAY | VT_UI1) && vr.parray != NULL,
                      "PropertyBag::Read(VT_ARRAY|VT_UI1) ok: 0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && vr.parray) {
                    BYTE *q = NULL;
                    int match = 1;
                    if (SUCCEEDED(SafeArrayAccessData(vr.parray, (void **)&q)) && q) {
                        for (int i = 0; i < 5000; i++) {
                            if (q[i] != (BYTE)((i * 37 + 11) & 0xFF)) { match = 0; break; }
                        }
                        SafeArrayUnaccessData(vr.parray);
                    } else {
                        match = 0;
                    }
                    CHECK(match == 1, "PropertyBag SafeArray round-trip bytes matched");
                }
                VariantClear(&vr);
                VariantClear(&vw);
            }
            IUnknown_Release((IUnknown *)bag);
        }
        IMoniker_Release(mk2);
    }

    IUnknown_Release((IUnknown *)pdn);
}

/* ================================================================== 4. AviDestFilter Stop & Run SelfPin (H34-AV-01) */
typedef struct HostileDownPin {
    void **pin_vtbl;
    void **mip_vtbl;
    LONG refs;
    IUnknown *victim;
    int released_victim;
    int qi_stream_called;
} HostileDownPin;

static HostileDownPin *hdp_from_mip(void *mip)
{
    return (HostileDownPin *)((char *)mip - offsetof(HostileDownPin, mip_vtbl));
}
static HRESULT WINAPI hdp_pin_qi(void *s, REFIID r, void **o)
{
    HostileDownPin *d = (HostileDownPin *)s;
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IPin)) {
        InterlockedIncrement(&d->refs);
        *o = &d->pin_vtbl;
        return S_OK;
    }
    if (IsEqualGUID(r, &kIID_IMemInputPin)) {
        InterlockedIncrement(&d->refs);
        *o = &d->mip_vtbl;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hdp_pin_addref(void *s) { return InterlockedIncrement(&((HostileDownPin *)s)->refs); }
static ULONG WINAPI hdp_pin_release(void *s) { return InterlockedDecrement(&((HostileDownPin *)s)->refs); }
static HRESULT WINAPI hdp_pin_recv_conn(void *s, IPin *conn, const AM_MEDIA_TYPE *mt)
{
    (void)s; (void)conn; (void)mt;
    return S_OK;
}
static HRESULT WINAPI hdp_pin_dir(void *s, PIN_DIRECTION *dir) { (void)s; *dir = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI hdp_pin_ok(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI hdp_pin_notimpl(void *s) { (void)s; return E_NOTIMPL; }

static HRESULT WINAPI hdp_mip_qi(void *s, REFIID r, void **o)
{
    HostileDownPin *d = hdp_from_mip(s);
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IStream)) {
        d->qi_stream_called = 1;
        if (d->victim && !d->released_victim) {
            d->released_victim = 1;
            IUnknown_Release(d->victim);
        }
        *o = NULL;
        return E_NOINTERFACE;
    }
    return hdp_pin_qi(d, r, o);
}
static ULONG WINAPI hdp_mip_addref(void *s) { return InterlockedIncrement(&hdp_from_mip(s)->refs); }
static ULONG WINAPI hdp_mip_release(void *s) { return InterlockedDecrement(&hdp_from_mip(s)->refs); }
static HRESULT WINAPI hdp_mip_get_alloc(void *s, IMemAllocator **a) { (void)s; if (a) *a = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI hdp_mip_notify_alloc(void *s, IMemAllocator *a, BOOL ro) { (void)s; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI hdp_mip_get_props(void *s, ALLOCATOR_PROPERTIES *p)
{
    (void)s;
    if (p) { p->cBuffers = 1; p->cbBuffer = 4096; p->cbAlign = 1; p->cbPrefix = 0; }
    return S_OK;
}
static HRESULT WINAPI hdp_mip_recv(void *s, IMediaSample *ms) { (void)s; (void)ms; return S_OK; }

static void test_avidest_stop_selfpin(void)
{
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_AviDest, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreateInstance(CLSID_AviDest) ok: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !flt) return;

    IPin *out_pin = NULL;
    hr = IBaseFilter_FindPin(flt, L"AVI Out", &out_pin);
    CHECK(SUCCEEDED(hr) && out_pin != NULL, "AviDest FindPin(AVI Out) ok: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !out_pin) { IBaseFilter_Release(flt); return; }

    static void *pin_vtbl[18];
    pin_vtbl[0] = (void *)hdp_pin_qi;
    pin_vtbl[1] = (void *)hdp_pin_addref;
    pin_vtbl[2] = (void *)hdp_pin_release;
    for (int i = 3; i < 18; i++) pin_vtbl[i] = (void *)hdp_pin_notimpl;
    pin_vtbl[4] = (void *)hdp_pin_recv_conn; /* ReceiveConnection */
    pin_vtbl[5] = (void *)hdp_pin_ok;        /* Disconnect */
    pin_vtbl[9] = (void *)hdp_pin_dir;       /* QueryDirection */

    static void *mip_vtbl[9];
    mip_vtbl[0] = (void *)hdp_mip_qi;
    mip_vtbl[1] = (void *)hdp_mip_addref;
    mip_vtbl[2] = (void *)hdp_mip_release;
    mip_vtbl[3] = (void *)hdp_mip_get_alloc;
    mip_vtbl[4] = (void *)hdp_mip_notify_alloc;
    mip_vtbl[5] = (void *)hdp_mip_get_props;
    mip_vtbl[6] = (void *)hdp_mip_recv;
    mip_vtbl[7] = (void *)hdp_pin_notimpl;
    mip_vtbl[8] = (void *)hdp_pin_ok;

    HostileDownPin hdp = { pin_vtbl, mip_vtbl, 1, (IUnknown *)flt, 0, 0 };
    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof(mt));
    mt.majortype = kMEDIATYPE_Stream;
    mt.subtype = kMEDIASUBTYPE_Avi;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 1;

    hr = IPin_Connect(out_pin, (IPin *)&hdp.pin_vtbl, &mt);
    IPin_Release(out_pin); /* flt now holds the ONLY caller reference! */
    CHECK(SUCCEEDED(hr), "AviDest out_pin->Connect(hostile) ok: 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        hr = IBaseFilter_Stop(flt);
        CHECK(hr == S_OK && hdp.qi_stream_called == 1 && hdp.released_victim == 1,
              "AviDestFilter::Stop survived last-ref release in IMemInputPin::QI(IStream): hr=0x%08lx qi=%d rel=%d",
              (unsigned long)hr, hdp.qi_stream_called, hdp.released_victim);
        CHECK(hdp.refs == 1, "AviDestFilter::Stop released downstream pin cleanly: refs=%ld", hdp.refs);
    } else {
        IBaseFilter_Release(flt);
    }
}

/* ================================================================== 5. FileWriterFilter::receive H35-AV-04 */
typedef struct MockSample {
    void **vtbl;
    LONG refs;
    BYTE *buf;
    LONG size;
    LONG actual;
} MockSample;
static HRESULT WINAPI ms_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ms_addref(void *s) { return InterlockedIncrement(&((MockSample *)s)->refs); }
static ULONG WINAPI ms_release(void *s) { return InterlockedDecrement(&((MockSample *)s)->refs); }
static HRESULT WINAPI ms_get_ptr(void *s, BYTE **p) { *p = ((MockSample *)s)->buf; return S_OK; }
static LONG WINAPI ms_get_size(void *s) { return ((MockSample *)s)->size; }
static HRESULT WINAPI ms_get_time(void *s, REFERENCE_TIME *t0, REFERENCE_TIME *t1) { (void)s; (void)t0; (void)t1; return E_FAIL; }
static LONG WINAPI ms_get_actual(void *s) { return ((MockSample *)s)->actual; }
static HRESULT WINAPI ms_stub(void *s) { (void)s; return E_NOTIMPL; }

typedef struct FileSinkVtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetFileName)(void *, LPCOLESTR, const AM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetCurFile)(void *, LPOLESTR *, AM_MEDIA_TYPE *);
} FileSinkVtbl;

static void test_filewriter_receive(void)
{
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FileWriter, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreateInstance(CLSID_FileWriter) ok: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !flt) return;

    void *fsf = NULL;
    hr = IBaseFilter_QueryInterface(flt, &kIID_IFileSinkFilter, &fsf);
    CHECK(SUCCEEDED(hr) && fsf != NULL, "FileWriter QI IFileSinkFilter ok");
    if (FAILED(hr) || !fsf) { IBaseFilter_Release(flt); return; }

    WCHAR tmp_dir[MAX_PATH] = { 0 }, tmp_path[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"h34", 0, tmp_path);

    hr = (*(FileSinkVtbl **)fsf)->SetFileName(fsf, tmp_path, NULL);
    CHECK(SUCCEEDED(hr), "FileWriter SetFileName ok: 0x%08lx", (unsigned long)hr);

    IPin *in_pin = NULL;
    IMemInputPin *mip = NULL;
    hr = IBaseFilter_FindPin(flt, L"in", &in_pin);
    if (SUCCEEDED(hr) && in_pin) {
        static void *up_vtbl[18];
        up_vtbl[0] = (void *)hdp_pin_qi;
        up_vtbl[1] = (void *)hdp_pin_addref;
        up_vtbl[2] = (void *)hdp_pin_release;
        for (int i = 3; i < 18; i++) up_vtbl[i] = (void *)hdp_pin_notimpl;
        up_vtbl[5] = (void *)hdp_pin_ok;
        HostileDownPin mock_up = { up_vtbl, NULL, 1, NULL, 0, 0 };
        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = kMEDIATYPE_Stream;
        mt.subtype = kMEDIASUBTYPE_Avi;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = 1;
        hr = IPin_ReceiveConnection(in_pin, (IPin *)&mock_up.pin_vtbl, &mt);
        CHECK(SUCCEEDED(hr), "FileWriter in_pin ReceiveConnection ok: 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) hr = IPin_QueryInterface(in_pin, &kIID_IMemInputPin, (void **)&mip);
        if (SUCCEEDED(hr) && mip) {
            hr = IBaseFilter_Pause(flt);
            CHECK(SUCCEEDED(hr), "FileWriter Pause ok: 0x%08lx", (unsigned long)hr);

            static void *ms_vtbl[18];
            ms_vtbl[0] = (void *)ms_qi;
            ms_vtbl[1] = (void *)ms_addref;
            ms_vtbl[2] = (void *)ms_release;
            for (int i = 3; i < 18; i++) ms_vtbl[i] = (void *)ms_stub;
            ms_vtbl[3] = (void *)ms_get_ptr;    /* GetPointer */
            ms_vtbl[4] = (void *)ms_get_size;   /* GetSize */
            ms_vtbl[5] = (void *)ms_get_time;   /* GetTime */
            ms_vtbl[11] = (void *)ms_get_actual;/* GetActualDataLength */

            const char payload[] = "Hunt35-FileWriter-Snapshot-Payload-OK!";
            MockSample s_ok = { ms_vtbl, 1, (BYTE *)payload, (LONG)sizeof(payload) - 1, (LONG)sizeof(payload) - 1 };
            hr = IMemInputPin_Receive(mip, (IMediaSample *)&s_ok);
            CHECK(hr == S_OK, "FileWriter Receive(valid) -> S_OK (got 0x%08lx)", (unsigned long)hr);

            void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
            if (noacc) {
                MockSample s_bad = { ms_vtbl, 1, (BYTE *)noacc, 256, 256 };
                hr = IMemInputPin_Receive(mip, (IMediaSample *)&s_bad);
                CHECK(hr == E_POINTER, "FileWriter Receive(PAGE_NOACCESS) -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
                VirtualFree(noacc, 0, MEM_RELEASE);
            }

            IBaseFilter_Stop(flt);
            IPin_Disconnect(in_pin);
            IMemInputPin_Release(mip);

            /* Verify written bytes on disk */
            HANDLE hf = CreateFileW(tmp_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "open FileWriter output file");
            if (hf != INVALID_HANDLE_VALUE) {
                char rbuf[128] = { 0 };
                DWORD rd = 0;
                BOOL ok = ReadFile(hf, rbuf, sizeof(rbuf), &rd, NULL);
                CloseHandle(hf);
                CHECK(ok && rd == sizeof(payload) - 1 && memcmp(rbuf, payload, sizeof(payload) - 1) == 0,
                      "FileWriter wrote exact snapshotted payload (%lu bytes)", (unsigned long)rd);
            }
        }
        IPin_Release(in_pin);
    }

    DeleteFileW(tmp_path);
    IUnknown_Release((IUnknown *)fsf);
    IBaseFilter_Release(flt);
}

/* ================================================================== 6. WmpOleObjectTearOff::Advise H35-UNIFY-05 */
typedef struct HostileAdvSink {
    void **vtbl;
    LONG refs;
    void *cookie_page;
    int flip_ro;
} HostileAdvSink;

static HRESULT WINAPI has_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown)) {
        InterlockedIncrement(&((HostileAdvSink *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI has_addref(void *s)
{
    HostileAdvSink *a = (HostileAdvSink *)s;
    if (a->flip_ro && a->cookie_page) {
        DWORD old = 0;
        VirtualProtect(a->cookie_page, 4096, PAGE_READONLY, &old);
    }
    return InterlockedIncrement(&a->refs);
}
static ULONG WINAPI has_release(void *s) { return InterlockedDecrement(&((HostileAdvSink *)s)->refs); }

typedef struct OleObjVtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[16];
    HRESULT (WINAPI *Advise)(void *, void *, DWORD *);
    HRESULT (WINAPI *Unadvise)(void *, DWORD);
} OleObjVtbl;

static void test_wmp_ole_advise_toctou(void)
{
    void *ole = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WMP, NULL, CLSCTX_INPROC_SERVER, &kIID_IOleObject, &ole);
    CHECK(SUCCEEDED(hr) && ole != NULL, "CoCreateInstance(CLSID_WMP, IOleObject) ok: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !ole) return;

    static void *has_vtbl[3];
    has_vtbl[0] = (void *)has_qi;
    has_vtbl[1] = (void *)has_addref;
    has_vtbl[2] = (void *)has_release;

    DWORD *cpage = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(cpage != NULL, "VirtualAlloc cookie page");
    if (cpage) {
        /* 6a. Hostile AddRef flips cookie page to PAGE_READONLY before Advise writes *c */
        HostileAdvSink sink = { has_vtbl, 1, cpage, 1 };
        hr = (*(OleObjVtbl **)ole)->Advise(ole, &sink, cpage);
        CHECK(hr == E_POINTER && sink.refs == 1,
              "WmpOleObjectTearOff::Advise TOCTOU RO -> E_POINTER + rollback: hr=0x%08lx refs=%ld",
              (unsigned long)hr, sink.refs);

        /* 6b. Normal Advise + Unadvise */
        DWORD old = 0;
        VirtualProtect(cpage, 4096, PAGE_READWRITE, &old);
        sink.flip_ro = 0;
        *cpage = 0;
        hr = (*(OleObjVtbl **)ole)->Advise(ole, &sink, cpage);
        CHECK(hr == S_OK && *cpage != 0 && sink.refs == 2,
              "WmpOleObjectTearOff::Advise valid ok: hr=0x%08lx cookie=%lu refs=%ld",
              (unsigned long)hr, (unsigned long)*cpage, sink.refs);
        if (hr == S_OK) {
            hr = (*(OleObjVtbl **)ole)->Unadvise(ole, *cpage);
            CHECK(hr == S_OK && sink.refs == 1,
                  "WmpOleObjectTearOff::Unadvise ok: hr=0x%08lx refs=%ld", (unsigned long)hr, sink.refs);
        }
        VirtualFree(cpage, 0, MEM_RELEASE);
    }

    IUnknown_Release((IUnknown *)ole);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx ok");

    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmfplat != NULL && hmf != NULL, "LoadLibrary mfplat.dll & mf.dll ok");
    if (hmfplat && hmf) {
        pfn_MFStartup fn_start = (pfn_MFStartup)GetProcAddress(hmfplat, "MFStartup");
        pfn_MFShutdown fn_shut = (pfn_MFShutdown)GetProcAddress(hmfplat, "MFShutdown");
        if (fn_start) fn_start(0x00020070u, 0);
        test_mf_transcode_profile(hmf, hmfplat);
        test_mf_serialize_pd(hmfplat);
        if (fn_shut) fn_shut();
    }

    test_device_moniker_and_safearray();
    test_avidest_stop_selfpin();
    test_filewriter_receive();
    test_wmp_ole_advise_toctou();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H34_P0_DSHOW_MF_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H34_P0_DSHOW_MF_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
