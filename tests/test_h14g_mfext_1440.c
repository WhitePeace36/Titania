/*
 * Regression test for Hunt-14 P4A Media Foundation format/dxva/video/ext/asf fixes:
 *   H14G-2  (mfformat.cpp): MFGetAttributesAsBlob* LockStore unwind, off-lock writes,
 *           uninit pv, NULL pwszVal/puuid/pBlobData, scalar overflow, (n+1)*2 wrap.
 *   H14G-3  (mf_ext_asf.cpp): AsfSink::drain/BeginFinalize/write_sample AddRef pin on
 *           this & bs_ across guest callbacks + at_end unwind_writing safe cleanup.
 *   H14G-13 (mf_dxva_ifaces.cpp, mf_ext.cpp, mf_ext_asf.cpp): dirty *out not adopted
 *           or released when guest COM call returns FAILED(hr).
 *   H14G-15 (mf_dxva_ifaces.cpp): SourceBuffer::Append/Remove updating_ SEH lockout.
 *   H14G-16 (mfformat.cpp, mf_dxva_ifaces.cpp, mf_ext.cpp): guest pointer probes & TOCTOU.
 *   H14G-17 (mfformat.cpp): raw guest COM probes & AppCall.
 *   H14G-35 (mf_ext_asf.cpp): IndexerByteStream::GetCapabilities READABLE|SEEKABLE + probe.
 *   H14G-36 (mf_ext.cpp): MFCreateAlignedSharedMemoryBuffer align==0 -> 15u.
 *   H14G-37 (mf_ext.cpp): MFCreateWICBitmapBuffer CurrentLength & CopyPixels SEH cleanup.
 *   H14G-39 (mf_ext.cpp): PmpServer/PmpHost probes & MFSplitSample tt_code_callable + sub SEH.
 *   H14G-50 (mf_ext_asf.cpp): Splitter::ParseData checked_add pointer wrap on i386.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mferror.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
static const char *volatile g_step = "init";
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL %s:%d (%s): ", __FILE__, __LINE__, g_step); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH __try/__except helper ---- */
struct seh_node {
    volatile DWORD code;
    volatile LONG caught;
};
#ifdef __x86_64__
int mfext_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char mfext_seh_land[];
__asm__(
    ".text\n.globl mfext_seh_call\n.def mfext_seh_call; .scl 2; .type 32; .endef\n.seh_proc mfext_seh_call\nmfext_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler mfext_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl mfext_seh_land\nmfext_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION mfext_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    n->caught = 1;
    RtlUnwindEx(frame, mfext_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct mfext_seh_frame {
    struct mfext_seh_frame *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl mfext_seh_handler(
    EXCEPTION_RECORD *r, struct mfext_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    f->n->caught = 1;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int mfext_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct mfext_seh_frame f;
    f.prev = (struct mfext_seh_frame *)__readfsdword(0);
    f.handler = (void *)mfext_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static DWORD WINAPI watchdog_proc(void *ev)
{
    if (WaitForSingleObject((HANDLE)ev, 4500) == WAIT_OBJECT_0) return 0;
    printf("FAIL: timeout/hang in step \"%s\"\n", g_step);
    fflush(stdout);
    ExitProcess(3);
}

/* ---- Spy COM object that records unexpected Release/method calls ---- */
typedef struct SpyObj {
    void **vtbl;
    volatile LONG qi_calls;
    volatile LONG addref_calls;
    volatile LONG release_calls;
    volatile LONG extra_calls;
} SpyObj;

static HRESULT WINAPI spy_qi(SpyObj *s, REFIID riid, void **out)
{
    (void)riid;
    InterlockedIncrement(&s->qi_calls);
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(SpyObj *s) { return (ULONG)InterlockedIncrement(&s->addref_calls); }
static ULONG WINAPI spy_release(SpyObj *s) { return (ULONG)InterlockedIncrement(&s->release_calls); }
static HRESULT WINAPI spy_extra(SpyObj *s) { InterlockedIncrement(&s->extra_calls); return E_FAIL; }
static void *g_spy_vtbl[48];
static void init_spy(SpyObj *s)
{
    static int inited = 0;
    if (!inited) {
        g_spy_vtbl[0] = (void *)spy_qi;
        g_spy_vtbl[1] = (void *)spy_addref;
        g_spy_vtbl[2] = (void *)spy_release;
        for (int i = 3; i < 48; i++) g_spy_vtbl[i] = (void *)spy_extra;
        inited = 1;
    }
    memset(s, 0, sizeof(*s));
    s->vtbl = g_spy_vtbl;
}

/* ---- Module function pointers ---- */
static HMODULE g_mfplat, g_mf, g_mfme;

typedef HRESULT (WINAPI *pfn_MFCreateAlignedSharedMemoryBuffer)(HANDLE, DWORD, DWORD, DWORD, void **);
typedef HRESULT (WINAPI *pfn_MFCreateWICBitmapBuffer)(const GUID *, void *, void **);
typedef HRESULT (WINAPI *pfn_MFCreateMediaTypeFromProperties)(void *, void **);
typedef HRESULT (WINAPI *pfn_MFAppendCollection)(void *, void *);
typedef HRESULT (WINAPI *pfn_MFSerializePresentationDescriptor)(void *, DWORD *, BYTE **);
typedef HRESULT (WINAPI *pfn_MFSplitSample)(void *, void *, DWORD, void *);
typedef HRESULT (WINAPI *pfn_MFCreatePMPServer)(DWORD, void **);
typedef HRESULT (WINAPI *pfn_MFCreateASFIndexer)(void **);
typedef HRESULT (WINAPI *pfn_MFCreateASFIndexerByteStream)(void *, UINT64, void **);
typedef HRESULT (WINAPI *pfn_MFCreateASFProfileFromPresentationDescriptor)(void *, void **);
typedef HRESULT (WINAPI *pfn_MFCreateASFMediaSink)(void *, void **);
typedef HRESULT (WINAPI *pfn_MFCreateASFContentInfo)(void **);
typedef HRESULT (WINAPI *pfn_MFCreateASFProfile)(void **);
typedef HRESULT (WINAPI *pfn_MFCreateASFSplitter)(void **);
typedef HRESULT (WINAPI *pfn_MFGetAttributesAsBlobSize)(IMFAttributes *, UINT32 *);
typedef HRESULT (WINAPI *pfn_MFGetAttributesAsBlob)(IMFAttributes *, UINT8 *, UINT32);
typedef HRESULT (WINAPI *pfn_MFInitAttributesFromBlob)(IMFAttributes *, const UINT8 *, UINT32);
typedef HRESULT (WINAPI *pfn_MFWrapMediaType)(IMFMediaType *, const GUID *, const GUID *, IMFMediaType **);
typedef HRESULT (WINAPI *pfn_MFUnwrapMediaType)(IMFMediaType *, IMFMediaType **);
typedef BOOL    (WINAPI *pfn_MFCompareFullToPartialMediaType)(IMFMediaType *, IMFMediaType *);
typedef HRESULT (WINAPI *pfn_MFCreateMediaTypeFromRepresentation)(GUID, void *, IMFMediaType **);
typedef HRESULT (WINAPI *pfn_MFCreateMFVideoFormatFromMFMediaType)(IMFMediaType *, void **, UINT32 *);
typedef HRESULT (WINAPI *pfn_MFCreateAMMediaTypeFromMFMediaType)(IMFMediaType *, GUID, void **);

/* ============================================================================
 * 1. H14G-36: MFCreateAlignedSharedMemoryBuffer(align == 0)
 * ============================================================================ */
static void test_h14g36_aligned_shared_buf(void)
{
    g_step = "H14G-36";
    pfn_MFCreateAlignedSharedMemoryBuffer fn =
        (pfn_MFCreateAlignedSharedMemoryBuffer)GetProcAddress(g_mfplat, "MFCreateAlignedSharedMemoryBuffer");
    CHECK(fn != NULL, "MFCreateAlignedSharedMemoryBuffer missing");
    if (!fn) return;
    IMFMediaBuffer *buf = NULL;
    HRESULT hr = fn(NULL, 64, 0, 0, (void **)&buf);
    CHECK(hr == S_OK && buf != NULL, "align=0 failed hr=0x%08lx buf=%p", (unsigned long)hr, (void *)buf);
    if (buf) IMFMediaBuffer_Release(buf);
}

/* ============================================================================
 * 2. H14G-35: IndexerByteStream::GetCapabilities READABLE|SEEKABLE + probe
 * ============================================================================ */
static void test_h14g35_indexer_bs_caps(void)
{
    g_step = "H14G-35";
    pfn_MFCreateASFIndexerByteStream fn =
        (pfn_MFCreateASFIndexerByteStream)GetProcAddress(g_mf, "MFCreateASFIndexerByteStream");
    CHECK(fn != NULL, "MFCreateASFIndexerByteStream missing");
    if (!fn) return;
    IStream *stm = NULL;
    IMFByteStream *base_bs = NULL, *idx_bs = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm, "CreateStreamOnHGlobal failed");
    if (hr != S_OK || !stm) return;
    typedef HRESULT (WINAPI *pfn_BSOnStm)(IStream *, IMFByteStream **);
    pfn_BSOnStm fn_bs = (pfn_BSOnStm)GetProcAddress(g_mfplat, "MFCreateMFByteStreamOnStream");
    hr = fn_bs ? fn_bs(stm, &base_bs) : E_FAIL;
    IStream_Release(stm);
    CHECK(hr == S_OK && base_bs, "MFCreateMFByteStreamOnStream failed");
    if (hr != S_OK || !base_bs) return;
    hr = fn(base_bs, 0, (void **)&idx_bs);
    IMFByteStream_Release(base_bs);
    CHECK(hr == S_OK && idx_bs, "MFCreateASFIndexerByteStream failed hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !idx_bs) return;
    DWORD caps = 0;
    hr = IMFByteStream_GetCapabilities(idx_bs, &caps);
    CHECK(hr == S_OK && caps == (MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE),
          "expected caps=0x5 (READABLE|SEEKABLE), got hr=0x%08lx caps=0x%lx",
          (unsigned long)hr, (unsigned long)caps);
    hr = IMFByteStream_GetCapabilities(idx_bs, (DWORD *)(uintptr_t)0x1234);
    CHECK(hr == E_POINTER, "bad caps ptr expected E_POINTER got 0x%08lx", (unsigned long)hr);
    IMFByteStream_Release(idx_bs);
}

/* ============================================================================
 * 3. H14G-37: MFCreateWICBitmapBuffer CurrentLength + CopyPixels SEH cleanup
 * ============================================================================ */
static const GUID MY_IID_IWICBitmapSource = { 0x00000120, 0xa8f2, 0x4877, { 0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94 } };
static const GUID MY_WICPixelFormat32bppBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };

typedef struct MockWic {
    void **vtbl;
    volatile LONG refs;
    int raise_seh;
} MockWic;

static HRESULT WINAPI wic_qi(MockWic *w, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &MY_IID_IWICBitmapSource)) {
        InterlockedIncrement(&w->refs);
        *out = w;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wic_addref(MockWic *w) { return (ULONG)InterlockedIncrement(&w->refs); }
static ULONG WINAPI wic_release(MockWic *w) { return (ULONG)InterlockedDecrement(&w->refs); }
static HRESULT WINAPI wic_getsize(MockWic *w, UINT *pw, UINT *ph) { (void)w; *pw = 4; *ph = 4; return S_OK; }
static HRESULT WINAPI wic_getpf(MockWic *w, GUID *pf) { (void)w; *pf = MY_WICPixelFormat32bppBGRA; return S_OK; }
static HRESULT WINAPI wic_getres(MockWic *w, double *x, double *y) { (void)w; *x = 96; *y = 96; return S_OK; }
static HRESULT WINAPI wic_copypal(MockWic *w, void *p) { (void)w; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI wic_copypixels(MockWic *w, const void *rc, UINT stride, UINT cb, BYTE *buf)
{
    (void)rc; (void)stride;
    if (w->raise_seh) RaiseException(0xE0001437u, 0, 0, NULL);
    if (buf && cb) memset(buf, 0xAB, cb);
    return S_OK;
}
static void *g_wic_vtbl[8] = {
    (void *)wic_qi, (void *)wic_addref, (void *)wic_release,
    (void *)wic_getsize, (void *)wic_getpf, (void *)wic_getres,
    (void *)wic_copypal, (void *)wic_copypixels
};

struct wic_seh_arg {
    pfn_MFCreateWICBitmapBuffer fn;
    MockWic *w;
};
static void call_wic_seh(void *p)
{
    struct wic_seh_arg *a = (struct wic_seh_arg *)p;
    void *out = NULL;
    a->fn(&MY_IID_IWICBitmapSource, a->w, &out);
}

static void test_h14g37_wic_bitmap_buffer(void)
{
    g_step = "H14G-37";
    pfn_MFCreateWICBitmapBuffer fn =
        (pfn_MFCreateWICBitmapBuffer)GetProcAddress(g_mfplat, "MFCreateWICBitmapBuffer");
    CHECK(fn != NULL, "MFCreateWICBitmapBuffer missing");
    if (!fn) return;
    MockWic w = { g_wic_vtbl, 1, 0 };
    IMFMediaBuffer *buf = NULL;
    HRESULT hr = fn(&MY_IID_IWICBitmapSource, &w, (void **)&buf);
    CHECK(hr == S_OK && buf != NULL, "MFCreateWICBitmapBuffer failed hr=0x%08lx", (unsigned long)hr);
    if (buf) {
        DWORD cur = 0;
        hr = IMFMediaBuffer_GetCurrentLength(buf, &cur);
        IMF2DBuffer *b2d = NULL;
        LONG pitch = 0;
        if (IMFMediaBuffer_QueryInterface(buf, &IID_IMF2DBuffer, (void **)&b2d) == S_OK && b2d) {
            BYTE *s0 = NULL;
            if (IMF2DBuffer_Lock2D(b2d, &s0, &pitch) == S_OK) IMF2DBuffer_Unlock2D(b2d);
            IMF2DBuffer_Release(b2d);
        }
        CHECK(hr == S_OK && pitch >= 16 && cur == (DWORD)(pitch * 4),
              "expected CurrentLength==pitch*4 (%ld), got hr=0x%08lx cur=%lu",
              (long)(pitch * 4), (unsigned long)hr, (unsigned long)cur);
        BYTE *px = NULL;
        DWORD mx = 0, cl = 0;
        if (IMFMediaBuffer_Lock(buf, &px, &mx, &cl) == S_OK) {
            CHECK(cl == 64 && px[0] == 0xAB && px[63] == 0xAB,
                  "pixels mismatch cl=%lu p0=0x%02x",
                  (unsigned long)cl, px ? px[0] : 0);
            IMFMediaBuffer_Unlock(buf);
        }
        IMFMediaBuffer_Release(buf);
    }
    CHECK(w.refs == 1, "mock wic refs after normal call=%ld (expected 1)", (long)w.refs);

    w.raise_seh = 1;
    struct seh_node sn = { 0, 0 };
    struct wic_seh_arg arg = { fn, &w };
    int caught = mfext_seh_call(call_wic_seh, &arg, &sn);
    CHECK(caught && sn.code == 0xE0001437u, "expected SEH from CopyPixels caught=%d code=0x%08lx",
          caught, (unsigned long)sn.code);
    CHECK(w.refs == 1, "mock wic leaked ref on CopyPixels SEH: refs=%ld", (long)w.refs);
}

/* ============================================================================
 * 4. H14G-13: Dirty *out COM pointers on FAILED(hr)
 * ============================================================================ */
typedef struct DirtyUnk {
    void **vtbl;
    SpyObj *spy;
} DirtyUnk;
static HRESULT WINAPI dirty_qi(DirtyUnk *d, REFIID riid, void **out)
{
    (void)riid;
    if (out) *out = d->spy; /* dirty non-null *out on failure! */
    return E_NOINTERFACE;
}
static ULONG WINAPI dirty_addref(DirtyUnk *d) { (void)d; return 2; }
static ULONG WINAPI dirty_release(DirtyUnk *d) { (void)d; return 1; }
static void *g_dirty_unk_vtbl[3] = { (void *)dirty_qi, (void *)dirty_addref, (void *)dirty_release };

/* Dirty IMFCollection */
typedef struct DirtyColl {
    void **vtbl;
    SpyObj *spy;
} DirtyColl;
static HRESULT WINAPI dcoll_qi(DirtyColl *c, REFIID r, void **o) { (void)c; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dcoll_ar(DirtyColl *c) { (void)c; return 2; }
static ULONG WINAPI dcoll_rel(DirtyColl *c) { (void)c; return 1; }
static HRESULT WINAPI dcoll_cnt(DirtyColl *c, DWORD *n) { (void)c; *n = 1; return S_OK; }
static HRESULT WINAPI dcoll_get(DirtyColl *c, DWORD i, IUnknown **o) { (void)i; *o = (IUnknown *)c->spy; return E_FAIL; }
static void *g_dirty_coll_vtbl[8] = {
    (void *)dcoll_qi, (void *)dcoll_ar, (void *)dcoll_rel,
    (void *)dcoll_cnt, (void *)dcoll_get, (void *)dcoll_qi, (void *)dcoll_qi, (void *)dcoll_qi
};

/* Dirty IMFPresentationDescriptor (also used as dirty IMFAttributes for MSE) */
typedef struct DirtyPd {
    void **vtbl;
    SpyObj *spy;
    int fail_get_sd;
    int fail_cur_mt_only;
} DirtyPd;
static HRESULT WINAPI dpd_ok(void *x) { (void)x; return S_OK; }
static HRESULT WINAPI dpd_fail(void *x) { (void)x; return E_FAIL; }
static ULONG WINAPI dpd_ar(void *x) { (void)x; return 2; }
static ULONG WINAPI dpd_rel(void *x) { (void)x; return 1; }
static HRESULT WINAPI dpd_get_unk(DirtyPd *p, REFGUID k, REFIID riid, void **out)
{
    (void)k; (void)riid;
    *out = p->spy; /* dirty non-null *out on MF_E_ATTRIBUTENOTFOUND */
    return MF_E_ATTRIBUTENOTFOUND;
}
static HRESULT WINAPI dpd_get_count(DirtyPd *p, UINT32 *c) { (void)p; *c = 0; return S_OK; }
static HRESULT WINAPI dpd_copy_all(DirtyPd *p, IMFAttributes *d) { (void)p; (void)d; return S_OK; }
static HRESULT WINAPI dpd_sd_count(DirtyPd *p, DWORD *c) { (void)p; *c = 1; return S_OK; }
static HRESULT WINAPI dpd_sd_by_idx(DirtyPd *p, DWORD i, BOOL *sel, void **sd)
{
    (void)i;
    *sel = TRUE;
    *sd = p->spy; /* dirty *out on failure */
    return E_FAIL;
}
static void *g_dirty_pd_vtbl[38];

static void test_h14g13_dirty_out(void)
{
    g_step = "H14G-13";
    SpyObj spy;

    /* 4a: MFCreateMediaTypeFromProperties (mf_ext.cpp:4190-4209) */
    pfn_MFCreateMediaTypeFromProperties fn_mtp =
        (pfn_MFCreateMediaTypeFromProperties)GetProcAddress(g_mfplat, "MFCreateMediaTypeFromProperties");
    if (fn_mtp) {
        init_spy(&spy);
        DirtyUnk du = { g_dirty_unk_vtbl, &spy };
        IMFMediaType *mt = NULL;
        HRESULT hr = fn_mtp(&du, (void **)&mt);
        CHECK(hr == S_OK && mt != NULL, "MFCreateMediaTypeFromProperties hr=0x%08lx", (unsigned long)hr);
        CHECK(spy.release_calls == 0 && spy.extra_calls == 0,
              "MFCreateMediaTypeFromProperties touched dirty *out (rel=%ld extra=%ld)",
              (long)spy.release_calls, (long)spy.extra_calls);
        if (mt) IMFMediaType_Release(mt);
    }

    /* 4b: MFAppendCollection (mf_ext.cpp:887-890) */
    pfn_MFAppendCollection fn_ac =
        (pfn_MFAppendCollection)GetProcAddress(g_mfplat, "MFAppendCollection");
    if (fn_ac) {
        init_spy(&spy);
        DirtyColl dc = { g_dirty_coll_vtbl, &spy };
        IMFCollection *dst = NULL;
        typedef HRESULT (WINAPI *pfn_CreateColl)(IMFCollection **);
        pfn_CreateColl fn_cc = (pfn_CreateColl)GetProcAddress(g_mfplat, "MFCreateCollection");
        if (fn_cc && fn_cc(&dst) == S_OK && dst) {
            HRESULT hr = fn_ac(dst, &dc);
            CHECK(hr == E_FAIL, "MFAppendCollection expected E_FAIL got 0x%08lx", (unsigned long)hr);
            CHECK(spy.release_calls == 0, "MFAppendCollection released dirty *out (rel=%ld)", (long)spy.release_calls);
            IMFCollection_Release(dst);
        }
    }

    /* Build dirty PD/Attrs vtable */
    for (int i = 0; i < 38; i++) g_dirty_pd_vtbl[i] = (void *)dpd_fail;
    g_dirty_pd_vtbl[0] = (void *)dpd_fail;
    g_dirty_pd_vtbl[1] = (void *)dpd_ar;
    g_dirty_pd_vtbl[2] = (void *)dpd_rel;
    g_dirty_pd_vtbl[17] = (void *)dpd_get_unk;   /* IMFAttributes::GetUnknown */
    g_dirty_pd_vtbl[28] = (void *)dpd_ok;        /* LockStore */
    g_dirty_pd_vtbl[29] = (void *)dpd_ok;        /* UnlockStore */
    g_dirty_pd_vtbl[30] = (void *)dpd_get_count; /* GetCount */
    g_dirty_pd_vtbl[32] = (void *)dpd_copy_all;  /* CopyAllItems */
    g_dirty_pd_vtbl[33] = (void *)dpd_sd_count;  /* GetStreamDescriptorCount */
    g_dirty_pd_vtbl[34] = (void *)dpd_sd_by_idx; /* GetStreamDescriptorByIndex */

    /* 4c: MFSerializePresentationDescriptor (mf_ext.cpp:613-658) */
    pfn_MFSerializePresentationDescriptor fn_spd =
        (pfn_MFSerializePresentationDescriptor)GetProcAddress(g_mfplat, "MFSerializePresentationDescriptor");
    if (fn_spd) {
        init_spy(&spy);
        DirtyPd pd = { g_dirty_pd_vtbl, &spy, 1, 0 };
        DWORD cb = 0; BYTE *data = NULL;
        HRESULT hr = fn_spd(&pd, &cb, &data);
        CHECK(FAILED(hr), "MFSerializePresentationDescriptor expected fail got 0x%08lx", (unsigned long)hr);
        CHECK(spy.release_calls == 0, "MFSerializePresentationDescriptor released dirty sd (rel=%ld)", (long)spy.release_calls);
        if (data) CoTaskMemFree(data);
    }

    /* 4d: MFCreateASFProfileFromPresentationDescriptor (mf_ext_asf.cpp:3614-3646) */
    pfn_MFCreateASFProfileFromPresentationDescriptor fn_ap =
        (pfn_MFCreateASFProfileFromPresentationDescriptor)GetProcAddress(g_mf, "MFCreateASFProfileFromPresentationDescriptor");
    if (fn_ap) {
        init_spy(&spy);
        DirtyPd pd = { g_dirty_pd_vtbl, &spy, 1, 0 };
        void *prof = NULL;
        HRESULT hr = fn_ap(&pd, &prof);
        CHECK(FAILED(hr) && prof == NULL, "MFCreateASFProfileFromPD expected fail got 0x%08lx", (unsigned long)hr);
        CHECK(spy.release_calls == 0, "MFCreateASFProfileFromPD released dirty sd (rel=%ld)", (long)spy.release_calls);
    }

    /* 4e: create_media_source_extension (mf_dxva_ifaces.cpp:3292-3301) */
    if (g_mfme) {
        typedef HRESULT (WINAPI *pfn_DGCO)(REFCLSID, REFIID, void **);
        pfn_DGCO dgco = (pfn_DGCO)GetProcAddress(g_mfme, "DllGetClassObject");
        static const GUID MY_CLSID_MFMediaEngineClassFactory =
            { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } };
        static const GUID MY_IID_IMFMediaEngineClassFactory =
            { 0x4d645ace, 0x26aa, 0x4688, { 0x9b, 0xe1, 0xdf, 0x35, 0x16, 0x99, 0x0b, 0x93 } };
        static const GUID MY_IID_IMFMediaEngineClassFactoryEx =
            { 0xc56156c6, 0xea5b, 0x48a5, { 0x9d, 0xf8, 0xfb, 0xe0, 0x35, 0xd0, 0x92, 0x9e } };
        IClassFactory *cf = NULL;
        if (dgco && dgco(&MY_CLSID_MFMediaEngineClassFactory, &IID_IClassFactory, (void **)&cf) == S_OK && cf) {
            IUnknown *fac = NULL;
            if (IClassFactory_CreateInstance(cf, NULL, &MY_IID_IMFMediaEngineClassFactoryEx, (void **)&fac) == S_OK && fac) {
                /* IMFMediaEngineClassFactoryEx slot 6 = CreateMediaSourceExtension(flags, attrs, out) */
                typedef HRESULT (WINAPI *pfn_CreateMSE)(void *, DWORD, void *, void **);
                void **vt = *(void ***)fac;
                pfn_CreateMSE create_mse = (pfn_CreateMSE)vt[6];
                init_spy(&spy);
                DirtyPd attrs = { g_dirty_pd_vtbl, &spy, 0, 0 };
                IUnknown *mse = NULL;
                HRESULT hr = create_mse(fac, 0, &attrs, (void **)&mse);
                CHECK(hr == S_OK && mse != NULL, "CreateMediaSourceExtension hr=0x%08lx", (unsigned long)hr);
                CHECK(spy.addref_calls == 0 && spy.release_calls == 0 && spy.extra_calls == 0,
                      "CreateMediaSourceExtension touched dirty notify (ar=%ld rel=%ld extra=%ld)",
                      (long)spy.addref_calls, (long)spy.release_calls, (long)spy.extra_calls);
                if (mse) IUnknown_Release(mse);
                IUnknown_Release(fac);
            } else {
                (void)MY_IID_IMFMediaEngineClassFactory;
                CHECK(0, "CreateInstance IMFMediaEngineClassFactoryEx failed");
            }
            IClassFactory_Release(cf);
        }
    }
}

/* ============================================================================
 * 5. H14G-15: SourceBuffer::Append / Remove updating_ SEH lockout
 * ============================================================================ */
typedef struct SehSbNotify {
    void **vtbl;
    volatile LONG refs;
    int throw_on_start;
} SehSbNotify;
static HRESULT WINAPI sbn_qi(SehSbNotify *n, REFIID r, void **o) { (void)n; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI sbn_ar(SehSbNotify *n) { return (ULONG)InterlockedIncrement(&n->refs); }
static ULONG WINAPI sbn_rel(SehSbNotify *n) { return (ULONG)InterlockedDecrement(&n->refs); }
static void WINAPI sbn_start(SehSbNotify *n)
{
    if (n->throw_on_start) {
        n->throw_on_start = 0;
        RaiseException(0xE0001415u, 0, 0, NULL);
    }
}
static void WINAPI sbn_noop(SehSbNotify *n) { (void)n; }
static void WINAPI sbn_err(SehSbNotify *n, HRESULT hr) { (void)n; (void)hr; }
static void *g_sbn_vtbl[8] = {
    (void *)sbn_qi, (void *)sbn_ar, (void *)sbn_rel,
    (void *)sbn_start, (void *)sbn_noop, (void *)sbn_err, (void *)sbn_noop, (void *)sbn_noop
};

struct sb_call_arg {
    void *sb;
    int is_remove;
};
static void call_sb_op(void *p)
{
    struct sb_call_arg *a = (struct sb_call_arg *)p;
    void **vt = *(void ***)a->sb;
    if (!a->is_remove) {
        typedef HRESULT (WINAPI *pfn_Append)(void *, const BYTE *, DWORD);
        static const BYTE data[16] = { 1, 2, 3, 4 };
        ((pfn_Append)vt[11])(a->sb, data, sizeof(data));
    } else {
        typedef HRESULT (WINAPI *pfn_Remove)(void *, double, double);
        ((pfn_Remove)vt[14])(a->sb, 0.0, 1.0);
    }
}

static void test_h14g15_source_buffer_seh(void)
{
    g_step = "H14G-15";
    if (!g_mfme) return;
    typedef HRESULT (WINAPI *pfn_DGCO)(REFCLSID, REFIID, void **);
    pfn_DGCO dgco = (pfn_DGCO)GetProcAddress(g_mfme, "DllGetClassObject");
    static const GUID MY_CLSID_MFMediaEngineClassFactory =
        { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } };
    static const GUID MY_IID_IMFMediaEngineClassFactoryEx =
        { 0xc56156c6, 0xea5b, 0x48a5, { 0x9d, 0xf8, 0xfb, 0xe0, 0x35, 0xd0, 0x92, 0x9e } };
    IClassFactory *cf = NULL;
    if (!dgco || dgco(&MY_CLSID_MFMediaEngineClassFactory, &IID_IClassFactory, (void **)&cf) != S_OK || !cf) return;
    IUnknown *fac = NULL;
    if (IClassFactory_CreateInstance(cf, NULL, &MY_IID_IMFMediaEngineClassFactoryEx, (void **)&fac) == S_OK && fac) {
        typedef HRESULT (WINAPI *pfn_CreateMSE)(void *, DWORD, void *, void **);
        typedef HRESULT (WINAPI *pfn_AddSB)(void *, BSTR, void *, void **);
        typedef BOOL    (WINAPI *pfn_GetUpd)(void *);
        typedef HRESULT (WINAPI *pfn_Append)(void *, const BYTE *, DWORD);
        typedef HRESULT (WINAPI *pfn_Remove)(void *, double, double);
        void **fvt = *(void ***)fac;
        IUnknown *mse = NULL;
        if (((pfn_CreateMSE)fvt[6])(fac, 0, NULL, (void **)&mse) == S_OK && mse) {
            void **mvt = *(void ***)mse;
            SehSbNotify notify = { g_sbn_vtbl, 1, 1 };
            BSTR mime = SysAllocString(L"video/mp4");
            IUnknown *sb = NULL;
            HRESULT hr = ((pfn_AddSB)mvt[8])(mse, mime, &notify, (void **)&sb);
            SysFreeString(mime);
            CHECK(hr == S_OK && sb != NULL, "AddSourceBuffer failed hr=0x%08lx", (unsigned long)hr);
            if (sb) {
                void **svt = *(void ***)sb;
                struct seh_node sn = { 0, 0 };
                struct sb_call_arg arg = { sb, 0 };
                int caught = mfext_seh_call(call_sb_op, &arg, &sn);
                CHECK(caught && sn.code == 0xE0001415u, "Append SEH not caught");
                BOOL upd = ((pfn_GetUpd)svt[3])(sb);
                CHECK(upd == FALSE, "SourceBuffer stuck updating_=TRUE after Append SEH");
                static const BYTE data[16] = { 5, 6, 7, 8 };
                hr = ((pfn_Append)svt[11])(sb, data, sizeof(data));
                CHECK(hr == S_OK, "SourceBuffer::Append after SEH failed hr=0x%08lx", (unsigned long)hr);

                notify.throw_on_start = 1;
                sn.caught = 0; sn.code = 0;
                arg.is_remove = 1;
                caught = mfext_seh_call(call_sb_op, &arg, &sn);
                CHECK(caught && sn.code == 0xE0001415u, "Remove SEH not caught");
                upd = ((pfn_GetUpd)svt[3])(sb);
                CHECK(upd == FALSE, "SourceBuffer stuck updating_=TRUE after Remove SEH");
                hr = ((pfn_Remove)svt[14])(sb, 0.0, 1.0);
                CHECK(hr == S_OK, "SourceBuffer::Remove after SEH failed hr=0x%08lx", (unsigned long)hr);
                IUnknown_Release(sb);
            }
            IUnknown_Release(mse);
        }
        IUnknown_Release(fac);
    }
    IClassFactory_Release(cf);
}

/* ============================================================================
 * 6. H14G-39: MFSplitSample NX callback + SEH sub leak & PmpServer probes
 * ============================================================================ */
static HRESULT WINAPI split_cb_seh(IMFSample *sub, void *ctx)
{
    (void)sub; (void)ctx;
    RaiseException(0xE0001439u, 0, 0, NULL);
    return S_OK;
}
struct split_arg { pfn_MFSplitSample fn; IMFSample *s; };
static void call_split_seh(void *p)
{
    struct split_arg *a = (struct split_arg *)p;
    a->fn(a->s, (void *)split_cb_seh, 0, NULL);
}

static void test_h14g39_split_and_pmp(void)
{
    g_step = "H14G-39";
    pfn_MFSplitSample fn_split = (pfn_MFSplitSample)GetProcAddress(g_mfplat, "MFSplitSample");
    if (fn_split) {
        IMFSample *s = NULL;
        IMFMediaBuffer *b = NULL;
        if (MFCreateSample(&s) == S_OK && MFCreateMemoryBuffer(16, &b) == S_OK) {
            IMFSample_AddBuffer(s, b);
            /* NX buffer must be rejected with E_INVALIDARG, never jumped to */
            BYTE *nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (nx) {
                nx[0] = 0xC3; /* ret */
                HRESULT hr = fn_split(s, nx, 0, NULL);
                CHECK(hr == E_INVALIDARG, "MFSplitSample NX callback expected E_INVALIDARG got 0x%08lx",
                      (unsigned long)hr);
                VirtualFree(nx, 0, MEM_RELEASE);
            }
            /* SEH inside callback must not leak sub (which holds a ref on b) */
            IMFMediaBuffer_AddRef(b);
            ULONG refs_before = IMFMediaBuffer_Release(b);
            struct seh_node sn = { 0, 0 };
            struct split_arg arg = { fn_split, s };
            int caught = mfext_seh_call(call_split_seh, &arg, &sn);
            CHECK(caught && sn.code == 0xE0001439u, "MFSplitSample SEH not caught");
            IMFMediaBuffer_AddRef(b);
            ULONG refs_after = IMFMediaBuffer_Release(b);
            CHECK(refs_after == refs_before, "MFSplitSample leaked sub on SEH (refs %lu -> %lu)",
                  (unsigned long)refs_before, (unsigned long)refs_after);
            IMFMediaBuffer_Release(b);
            IMFSample_Release(s);
        }
    }

    pfn_MFCreatePMPServer fn_pmp = (pfn_MFCreatePMPServer)GetProcAddress(g_mf, "MFCreatePMPServer");
    if (fn_pmp) {
        IUnknown *pmp = NULL;
        HRESULT hr = fn_pmp(0, (void **)&pmp);
        CHECK(hr == S_OK && pmp != NULL, "MFCreatePMPServer failed hr=0x%08lx", (unsigned long)hr);
        if (pmp) {
            typedef HRESULT (WINAPI *pfn_CreateObj)(void *, const GUID *, const GUID *, void **);
            void **vt = *(void ***)pmp;
            pfn_CreateObj create_obj = (pfn_CreateObj)vt[5];
            void *out = NULL;
            hr = create_obj(pmp, (const GUID *)(uintptr_t)0x1234, &IID_IUnknown, &out);
            CHECK(FAILED(hr), "PmpServer bad clsid expected fail got 0x%08lx", (unsigned long)hr);
            static const GUID zero_g = { 0 };
            hr = create_obj(pmp, &zero_g, (const GUID *)(uintptr_t)0x1234, &out);
            CHECK(FAILED(hr), "PmpServer bad iid expected fail got 0x%08lx", (unsigned long)hr);
            hr = create_obj(pmp, &zero_g, &IID_IUnknown, (void **)(uintptr_t)0x1234);
            CHECK(hr == E_POINTER, "PmpServer bad out expected E_POINTER got 0x%08lx", (unsigned long)hr);
            IUnknown_Release(pmp);
        }
    }
}

/* ============================================================================
 * 7. H14G-2: MFGetAttributesAsBlob* (mfformat.cpp)
 * ============================================================================ */
typedef struct FakeAttrs {
    void **vtbl;
    volatile LONG lock_count;
    volatile LONG unlock_count;
    int mode; /* 1=str_wrap, 2=scalar_grow, 3=null_pwsz, 4=uninit_pv, 5=seh_item */
    int get_count_calls;
} FakeAttrs;

static HRESULT WINAPI fa_fail(void *x) { (void)x; return E_NOTIMPL; }
static ULONG WINAPI fa_ar(void *x) { (void)x; return 2; }
static ULONG WINAPI fa_rel(void *x) { (void)x; return 1; }
static HRESULT WINAPI fa_lock(FakeAttrs *a) { InterlockedIncrement(&a->lock_count); return S_OK; }
static HRESULT WINAPI fa_unlock(FakeAttrs *a) { InterlockedIncrement(&a->unlock_count); return S_OK; }
static HRESULT WINAPI fa_get_count(FakeAttrs *a, UINT32 *c)
{
    a->get_count_calls++;
    if (a->mode == 2 && a->get_count_calls >= 2) *c = 10; /* grows after blob_size_locked! */
    else *c = 1;
    return S_OK;
}
static HRESULT WINAPI fa_get_item_type(FakeAttrs *a, REFGUID k, MF_ATTRIBUTE_TYPE *t)
{
    (void)k;
    if (a->mode == 1 || a->mode == 3) *t = MF_ATTRIBUTE_STRING;
    else *t = MF_ATTRIBUTE_UINT32;
    return S_OK;
}
static HRESULT WINAPI fa_get_strlen(FakeAttrs *a, REFGUID k, UINT32 *n)
{
    (void)k;
    if (a->mode == 1) *n = 0xFFFFFFFFu; /* (n+1)*2 wraps to 0 in 32-bit! */
    else *n = 4;
    return S_OK;
}
static HRESULT WINAPI fa_get_item_by_idx(FakeAttrs *a, UINT32 idx, GUID *key, PROPVARIANT *pv)
{
    memset(key, (int)(idx + 1), sizeof(*key));
    if (!pv) return S_OK;
    if (a->mode == 5) RaiseException(0xE0001402u, 0, 0, NULL);
    if (a->mode == 4) return S_OK; /* leaves pv untouched -> relies on caller zero-init */
    if (a->mode == 3) { pv->vt = VT_LPWSTR; pv->pwszVal = NULL; return S_OK; }
    pv->vt = VT_UI4;
    pv->ulVal = 0x11223344u + idx;
    return S_OK;
}
static void *g_fa_vtbl[33];

struct fa_seh_arg {
    pfn_MFGetAttributesAsBlob fn;
    IMFAttributes *a;
    BYTE buf[128];
};
static void call_blob_seh(void *p)
{
    struct fa_seh_arg *a = (struct fa_seh_arg *)p;
    a->fn(a->a, a->buf, sizeof(a->buf));
}

static DWORD WINAPI lock_probe_thread(void *p)
{
    IMFAttributes *a = (IMFAttributes *)p;
    if (IMFAttributes_LockStore(a) == S_OK) {
        IMFAttributes_UnlockStore(a);
        return 0;
    }
    return 1;
}

static void test_h14g2_attrs_blob(void)
{
    g_step = "H14G-2";
    pfn_MFGetAttributesAsBlobSize fn_sz =
        (pfn_MFGetAttributesAsBlobSize)GetProcAddress(g_mfplat, "MFGetAttributesAsBlobSize");
    pfn_MFGetAttributesAsBlob fn_bl =
        (pfn_MFGetAttributesAsBlob)GetProcAddress(g_mfplat, "MFGetAttributesAsBlob");
    CHECK(fn_sz && fn_bl, "MFGetAttributesAsBlob* missing");
    if (!fn_sz || !fn_bl) return;

    for (int i = 0; i < 33; i++) g_fa_vtbl[i] = (void *)fa_fail;
    g_fa_vtbl[1] = (void *)fa_ar;
    g_fa_vtbl[2] = (void *)fa_rel;
    g_fa_vtbl[4] = (void *)fa_get_item_type;
    g_fa_vtbl[11] = (void *)fa_get_strlen;
    g_fa_vtbl[28] = (void *)fa_lock;
    g_fa_vtbl[29] = (void *)fa_unlock;
    g_fa_vtbl[30] = (void *)fa_get_count;
    g_fa_vtbl[31] = (void *)fa_get_item_by_idx;

    /* 7a: 32-bit (n+1)*2 string length wrap */
    FakeAttrs fa = { g_fa_vtbl, 0, 0, 1, 0 };
    UINT32 sz = 0;
    HRESULT hr = fn_sz((IMFAttributes *)&fa, &sz);
    CHECK(hr == (HRESULT)0x80070216u, "string len 0xFFFFFFFF expected 0x80070216 got 0x%08lx (sz=%u)",
          (unsigned long)hr, sz);
    CHECK(fa.lock_count == fa.unlock_count && fa.lock_count == 1, "str_wrap lock mismatch %ld/%ld",
          (long)fa.lock_count, (long)fa.unlock_count);

    /* 7b: foreign GetCount growing on scalar items must not overflow buf */
    memset(&fa, 0, sizeof(fa));
    fa.vtbl = g_fa_vtbl; fa.mode = 2;
    BYTE buf[64];
    memset(buf, 0xCC, sizeof(buf));
    hr = fn_bl((IMFAttributes *)&fa, buf, 40);
    CHECK(hr == MF_E_BUFFERTOOSMALL, "scalar grow expected MF_E_BUFFERTOOSMALL got 0x%08lx", (unsigned long)hr);
    int canary_ok = 1;
    for (int i = 40; i < 64; i++) if (buf[i] != 0xCC) canary_ok = 0;
    CHECK(canary_ok, "scalar grow overflowed past buf[40]");
    CHECK(fa.lock_count == fa.unlock_count, "scalar grow lock mismatch %ld/%ld",
          (long)fa.lock_count, (long)fa.unlock_count);

    /* 7c: NULL pwszVal must not SIGSEGV */
    memset(&fa, 0, sizeof(fa));
    fa.vtbl = g_fa_vtbl; fa.mode = 3;
    hr = fn_bl((IMFAttributes *)&fa, buf, sizeof(buf));
    CHECK(FAILED(hr), "NULL pwszVal expected failure got 0x%08lx", (unsigned long)hr);
    CHECK(fa.lock_count == fa.unlock_count, "NULL pwszVal lock mismatch %ld/%ld",
          (long)fa.lock_count, (long)fa.unlock_count);

    /* 7d: GetItemByIndex returning S_OK without writing pv (must be zero-inited) */
    memset(&fa, 0, sizeof(fa));
    fa.vtbl = g_fa_vtbl; fa.mode = 4;
    hr = fn_bl((IMFAttributes *)&fa, buf, sizeof(buf));
    CHECK(hr == S_OK, "uninit pv (zero-inited VT_EMPTY) expected S_OK got 0x%08lx", (unsigned long)hr);
    CHECK(fa.lock_count == fa.unlock_count, "uninit pv lock mismatch %ld/%ld",
          (long)fa.lock_count, (long)fa.unlock_count);

    /* 7e: SEH inside GetItemByIndex must call UnlockStore on unwind */
    memset(&fa, 0, sizeof(fa));
    fa.vtbl = g_fa_vtbl; fa.mode = 5;
    struct seh_node sn = { 0, 0 };
    struct fa_seh_arg arg;
    arg.fn = fn_bl; arg.a = (IMFAttributes *)&fa;
    int caught = mfext_seh_call(call_blob_seh, &arg, &sn);
    CHECK(caught && sn.code == 0xE0001402u, "blob SEH not caught");
    CHECK(fa.lock_count == fa.unlock_count && fa.unlock_count == 1,
          "blob SEH leaked LockStore (%ld/%ld)", (long)fa.lock_count, (long)fa.unlock_count);

    /* 7f: Faulting output pointer on Titania IMFAttributes must not deadlock store */
    IMFAttributes *real_a = NULL;
    if (MFCreateAttributes(&real_a, 2) == S_OK && real_a) {
        IMFAttributes_SetUINT32(real_a, &MF_MT_SAMPLE_SIZE, 1234);
        hr = fn_sz(real_a, (UINT32 *)(uintptr_t)0x1234);
        CHECK(hr == E_POINTER, "bad size ptr expected E_POINTER got 0x%08lx", (unsigned long)hr);
        hr = fn_bl(real_a, (UINT8 *)(uintptr_t)0x1234, 4096);
        CHECK(hr == E_POINTER, "bad buf ptr expected E_POINTER got 0x%08lx", (unsigned long)hr);
        HANDLE th = CreateThread(NULL, 0, lock_probe_thread, real_a, 0, NULL);
        CHECK(th != NULL, "CreateThread failed");
        if (th) {
            DWORD w = WaitForSingleObject(th, 1500);
            CHECK(w == WAIT_OBJECT_0, "IMFAttributes deadlocked after bad-pointer blob call");
            CloseHandle(th);
        }
        IMFAttributes_Release(real_a);
    }
}

/* ============================================================================
 * 8. H14G-3: AsfSink::drain / BeginFinalize / write_sample UAF + SEH unwind
 * ============================================================================ */
typedef struct ReentBs {
    void **vtbl;
    volatile LONG refs;
    IMFMediaSink *sink_to_drop;
    int drop_on_write;
    int seh_on_write;
    int writes;
} ReentBs;

static HRESULT WINAPI rbs_qi(ReentBs *b, REFIID r, void **o) { (void)b; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI rbs_ar(ReentBs *b) { return (ULONG)InterlockedIncrement(&b->refs); }
static ULONG WINAPI rbs_rel(ReentBs *b) { return (ULONG)InterlockedDecrement(&b->refs); }
static HRESULT WINAPI rbs_caps(ReentBs *b, DWORD *c) { (void)b; *c = 7; return S_OK; }
static HRESULT WINAPI rbs_getlen(ReentBs *b, QWORD *l) { (void)b; *l = 0; return S_OK; }
static HRESULT WINAPI rbs_setlen(ReentBs *b, QWORD l) { (void)b; (void)l; return S_OK; }
static HRESULT WINAPI rbs_getpos(ReentBs *b, QWORD *p) { (void)b; *p = 0; return S_OK; }
static HRESULT WINAPI rbs_setpos(ReentBs *b, QWORD p) { (void)b; (void)p; return S_OK; }
static HRESULT WINAPI rbs_iseos(ReentBs *b, BOOL *e) { (void)b; *e = FALSE; return S_OK; }
static HRESULT WINAPI rbs_read(ReentBs *b, BYTE *p, ULONG n, ULONG *r) { (void)b; (void)p; (void)n; *r = 0; return S_OK; }
static HRESULT WINAPI rbs_notimpl(void *b) { (void)b; return E_NOTIMPL; }
static HRESULT WINAPI rbs_write(ReentBs *b, const BYTE *p, ULONG n, ULONG *w)
{
    (void)p;
    b->writes++;
    if (b->drop_on_write && b->sink_to_drop) {
        IMFMediaSink *s = b->sink_to_drop;
        b->sink_to_drop = NULL;
        b->drop_on_write = 0;
        IMFMediaSink_Release(s); /* drops last external ref to AsfSink mid-drain! */
    }
    if (b->seh_on_write) {
        b->seh_on_write = 0;
        RaiseException(0xE0001403u, 0, 0, NULL);
    }
    if (w) *w = n;
    return S_OK;
}
static HRESULT WINAPI rbs_flush(ReentBs *b) { (void)b; return S_OK; }
static HRESULT WINAPI rbs_close(ReentBs *b) { (void)b; return S_OK; }
static void *g_rbs_vtbl[18] = {
    (void *)rbs_qi, (void *)rbs_ar, (void *)rbs_rel,
    (void *)rbs_caps, (void *)rbs_getlen, (void *)rbs_setlen,
    (void *)rbs_getpos, (void *)rbs_setpos, (void *)rbs_iseos,
    (void *)rbs_read, (void *)rbs_notimpl, (void *)rbs_notimpl,
    (void *)rbs_write, (void *)rbs_notimpl, (void *)rbs_notimpl,
    (void *)rbs_notimpl, (void *)rbs_flush, (void *)rbs_close
};

static IMFMediaSink *make_asf_sink_with_bs(ReentBs *bs)
{
    pfn_MFCreateASFMediaSink fn_sink = (pfn_MFCreateASFMediaSink)GetProcAddress(g_mf, "MFCreateASFMediaSink");
    pfn_MFCreateASFProfile fn_prof = (pfn_MFCreateASFProfile)GetProcAddress(g_mf, "MFCreateASFProfile");
    if (!fn_sink || !fn_prof) return NULL;
    IMFMediaSink *sink = NULL;
    if (fn_sink(bs, (void **)&sink) != S_OK || !sink) return NULL;
    static const GUID MY_IID_IMFASFContentInfo =
        { 0xb1dca5cd, 0xd5da, 0x4451, { 0x8e, 0x9e, 0xdb, 0x5c, 0x59, 0x91, 0x4e, 0xad } };
    IUnknown *ci = NULL;
    IUnknown *prof = NULL;
    IMFMediaType *mt = NULL;
    if (IMFMediaSink_QueryInterface(sink, &MY_IID_IMFASFContentInfo, (void **)&ci) == S_OK && ci &&
        fn_prof((void **)&prof) == S_OK && prof && MFCreateMediaType(&mt) == S_OK && mt) {
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 8000);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
        /* IMFASFProfile::CreateStream = slot 38, SetStream = slot 36 */
        typedef HRESULT (WINAPI *pfn_CreateStream)(void *, IMFMediaType *, void **);
        typedef HRESULT (WINAPI *pfn_SetStream)(void *, void *);
        typedef HRESULT (WINAPI *pfn_SetProfile)(void *, void *);
        void **pvt = *(void ***)prof;
        IUnknown *sc = NULL;
        if (((pfn_CreateStream)pvt[38])(prof, mt, (void **)&sc) == S_OK && sc) {
            /* IMFASFStreamConfig::SetStreamNumber = slot 35 */
            typedef HRESULT (WINAPI *pfn_SetNum)(void *, WORD);
            void **svt = *(void ***)sc;
            ((pfn_SetNum)svt[35])(sc, 1);
            ((pfn_SetStream)pvt[36])(prof, sc);
            IUnknown_Release(sc);
        }
        /* IMFASFContentInfo::SetProfile = slot 7 */
        void **cvt = *(void ***)ci;
        ((pfn_SetProfile)cvt[7])(ci, prof);
    }
    if (mt) IMFMediaType_Release(mt);
    if (prof) IUnknown_Release(prof);
    if (ci) IUnknown_Release(ci);
    return sink;
}

struct asf_seh_arg { IMFFinalizableMediaSink *fin; };
static void call_asf_finalize(void *p)
{
    struct asf_seh_arg *a = (struct asf_seh_arg *)p;
    IMFFinalizableMediaSink_BeginFinalize(a->fin, NULL, NULL);
}

static void test_h14g3_asf_sink(void)
{
    g_step = "H14G-3";
    /* 8a: Re-entrant final Release() of AsfSink during BeginFinalize -> drain -> Write() */
    ReentBs bs = { g_rbs_vtbl, 1, NULL, 1, 0, 0 };
    IMFMediaSink *sink = make_asf_sink_with_bs(&bs);
    CHECK(sink != NULL, "make_asf_sink_with_bs failed");
    if (!sink) return;
    IMFFinalizableMediaSink *fin = NULL;
    HRESULT hr = IMFMediaSink_QueryInterface(sink, &IID_IMFFinalizableMediaSink, (void **)&fin);
    IMFMediaSink_Release(sink);
    CHECK(hr == S_OK && fin != NULL, "QI IMFFinalizableMediaSink failed");
    if (fin) {
        bs.sink_to_drop = (IMFMediaSink *)fin; /* drop last ref inside Write()! */
        hr = IMFFinalizableMediaSink_BeginFinalize(fin, NULL, NULL);
        CHECK(hr == S_OK && bs.writes >= 1, "re-entrant finalize failed hr=0x%08lx writes=%d",
              (unsigned long)hr, bs.writes);
        CHECK(bs.refs == 1, "ReentBs leaked refs after re-entrant finalize (%ld)", (long)bs.refs);
    }

    /* 8b: SEH inside Write() during drain() must clear writing_ (no deadlock on second finalize/shutdown) */
    ReentBs bs2 = { g_rbs_vtbl, 1, NULL, 0, 1, 0 };
    sink = make_asf_sink_with_bs(&bs2);
    if (sink) {
        fin = NULL;
        if (IMFMediaSink_QueryInterface(sink, &IID_IMFFinalizableMediaSink, (void **)&fin) == S_OK && fin) {
            struct seh_node sn = { 0, 0 };
            struct asf_seh_arg arg = { fin };
            int caught = mfext_seh_call(call_asf_finalize, &arg, &sn);
            CHECK(caught && sn.code == 0xE0001403u, "AsfSink drain SEH not caught");
            IMFMediaSink_Shutdown(sink);
            IMFFinalizableMediaSink_Release(fin);
        }
        IMFMediaSink_Release(sink);
        CHECK(bs2.refs == 1, "ReentBs2 leaked refs after drain SEH (%ld)", (long)bs2.refs);
    }
}

/* ============================================================================
 * 9. H14G-16 & H14G-17: mfformat.cpp probes & raw COM safety
 * ============================================================================ */
static void test_h14g16_17_mfformat_probes(void)
{
    g_step = "H14G-16/17";
    static const GUID MY_FORMAT_MFVideoFormat =
        { 0xaed4ab2d, 0x7326, 0x43cb, { 0x94, 0x64, 0xc8, 0x79, 0xca, 0xb9, 0xc4, 0x3d } };
    pfn_MFCreateMediaTypeFromRepresentation fn_rep =
        (pfn_MFCreateMediaTypeFromRepresentation)GetProcAddress(g_mfplat, "MFCreateMediaTypeFromRepresentation");
    if (fn_rep) {
        IMFMediaType *mt = NULL;
        HRESULT hr = fn_rep(MY_FORMAT_MFVideoFormat, (void *)(uintptr_t)0x1234, &mt);
        CHECK(FAILED(hr) && mt == NULL, "bad MFVideoFormat data expected fail got 0x%08lx", (unsigned long)hr);
    }
    pfn_MFWrapMediaType fn_wrap = (pfn_MFWrapMediaType)GetProcAddress(g_mfplat, "MFWrapMediaType");
    pfn_MFUnwrapMediaType fn_unwrap = (pfn_MFUnwrapMediaType)GetProcAddress(g_mfplat, "MFUnwrapMediaType");
    pfn_MFCompareFullToPartialMediaType fn_cmp =
        (pfn_MFCompareFullToPartialMediaType)GetProcAddress(g_mfplat, "MFCompareFullToPartialMediaType");
    pfn_MFCreateMFVideoFormatFromMFMediaType fn_vf =
        (pfn_MFCreateMFVideoFormatFromMFMediaType)GetProcAddress(g_mfplat, "MFCreateMFVideoFormatFromMFMediaType");
    pfn_MFCreateAMMediaTypeFromMFMediaType fn_am =
        (pfn_MFCreateAMMediaTypeFromMFMediaType)GetProcAddress(g_mfplat, "MFCreateAMMediaTypeFromMFMediaType");
    IMFMediaType *mt = NULL;
    void *p = NULL;
    UINT32 sz = 0;
    if (fn_wrap) CHECK(FAILED(fn_wrap((IMFMediaType *)(uintptr_t)0x1234, &MFMediaType_Video, &MFVideoFormat_NV12, &mt)), "bad wrap iface");
    if (fn_unwrap) CHECK(FAILED(fn_unwrap((IMFMediaType *)(uintptr_t)0x1234, &mt)), "bad unwrap iface");
    if (fn_cmp) CHECK(fn_cmp((IMFMediaType *)(uintptr_t)0x1234, (IMFMediaType *)(uintptr_t)0x1234) == FALSE, "bad cmp iface");
    if (fn_vf) CHECK(FAILED(fn_vf((IMFMediaType *)(uintptr_t)0x1234, &p, &sz)), "bad vf iface");
    static const GUID zero_g = { 0 };
    if (fn_am) CHECK(FAILED(fn_am((IMFMediaType *)(uintptr_t)0x1234, zero_g, &p)), "bad am iface");
}

/* ============================================================================
 * 10. H14G-50: Splitter::ParseData checked_add pointer wrap (i386)
 * ============================================================================ */
typedef struct WrapBuf {
    void **vtbl;
    BYTE *ptr;
    DWORD cur;
} WrapBuf;
static HRESULT WINAPI wb_qi(WrapBuf *b, REFIID r, void **o) { (void)b; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI wb_ar(WrapBuf *b) { (void)b; return 2; }
static ULONG WINAPI wb_rel(WrapBuf *b) { (void)b; return 1; }
static HRESULT WINAPI wb_lock(WrapBuf *b, BYTE **d, DWORD *mx, DWORD *cur) { *d = b->ptr; if (mx) *mx = b->cur; if (cur) *cur = b->cur; return S_OK; }
static HRESULT WINAPI wb_unlock(WrapBuf *b) { (void)b; return S_OK; }
static HRESULT WINAPI wb_cur(WrapBuf *b, DWORD *l) { *l = b->cur; return S_OK; }
static HRESULT WINAPI wb_set(WrapBuf *b, DWORD l) { (void)b; (void)l; return S_OK; }
static HRESULT WINAPI wb_max(WrapBuf *b, DWORD *l) { *l = b->cur; return S_OK; }
static void *g_wb_vtbl[8] = {
    (void *)wb_qi, (void *)wb_ar, (void *)wb_rel,
    (void *)wb_lock, (void *)wb_unlock, (void *)wb_cur, (void *)wb_set, (void *)wb_max
};

static void test_h14g50_splitter_wrap(void)
{
    g_step = "H14G-50";
    pfn_MFCreateASFSplitter fn_sp = (pfn_MFCreateASFSplitter)GetProcAddress(g_mf, "MFCreateASFSplitter");
    pfn_MFCreateASFContentInfo fn_ci = (pfn_MFCreateASFContentInfo)GetProcAddress(g_mf, "MFCreateASFContentInfo");
    pfn_MFCreateASFProfile fn_pr = (pfn_MFCreateASFProfile)GetProcAddress(g_mf, "MFCreateASFProfile");
    if (!fn_sp || !fn_ci || !fn_pr) return;
    IUnknown *sp = NULL, *ci = NULL, *pr = NULL;
    IMFMediaType *mt = NULL;
    if (fn_sp((void **)&sp) != S_OK || fn_ci((void **)&ci) != S_OK || fn_pr((void **)&pr) != S_OK || MFCreateMediaType(&mt) != S_OK) return;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 8000);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
    typedef HRESULT (WINAPI *pfn_CS)(void *, IMFMediaType *, void **);
    typedef HRESULT (WINAPI *pfn_SN)(void *, WORD);
    typedef HRESULT (WINAPI *pfn_SS)(void *, void *);
    typedef HRESULT (WINAPI *pfn_SP)(void *, void *);
    typedef HRESULT (WINAPI *pfn_Init)(void *, void *);
    typedef HRESULT (WINAPI *pfn_Parse)(void *, void *, DWORD, DWORD);
    IUnknown *sc = NULL;
    void **pvt = *(void ***)pr;
    if (((pfn_CS)pvt[38])(pr, mt, (void **)&sc) == S_OK && sc) {
        ((pfn_SN)(*(void ***)sc)[35])(sc, 1);
        ((pfn_SS)pvt[36])(pr, sc);
        IUnknown_Release(sc);
    }
    ((pfn_SP)(*(void ***)ci)[7])(ci, pr);
    HRESULT hr = ((pfn_Init)(*(void ***)sp)[3])(sp, ci);
    CHECK(hr == S_OK, "Splitter::Initialize failed hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK) {
        static BYTE valid_mem[32];
        /* On i386, choose ptr + offset == (uintptr_t)valid_mem via 32-bit wrap! */
#ifndef __x86_64__
        DWORD off = 0x80000000u;
        BYTE *base = (BYTE *)((uintptr_t)valid_mem - (uintptr_t)off);
        WrapBuf wb = { g_wb_vtbl, base, off + 16u };
        hr = ((pfn_Parse)(*(void ***)sp)[8])(sp, &wb, off, 16u);
        CHECK(hr == E_INVALIDARG, "i386 Splitter::ParseData wrap expected E_INVALIDARG got 0x%08lx",
              (unsigned long)hr);
#else
        (void)valid_mem;
        WrapBuf wb = { g_wb_vtbl, (BYTE *)(uintptr_t)0xFFFFFFFFFFFF0000ULL, 0x20000u };
        hr = ((pfn_Parse)(*(void ***)sp)[8])(sp, &wb, 0x10000u, 16u);
        CHECK(hr == E_INVALIDARG, "x64 Splitter::ParseData wrap expected E_INVALIDARG got 0x%08lx",
              (unsigned long)hr);
#endif
    }
    IMFMediaType_Release(mt);
    IUnknown_Release(pr);
    IUnknown_Release(ci);
    IUnknown_Release(sp);
}

/* ============================================================================
 * 11. Review R1 #3: Small-commit fiber stack guard-page safety for
 *     MFSerializePresentationDescriptor (stm_contents) &
 *     IMFASFIndexer::SetIndexByteStreams (4 KiB stack chunks, no 16/64 KiB jump)
 * ============================================================================ */
struct fiber_ctx {
    void *main_fiber;
    HRESULT hr_pd;
    HRESULT hr_idx;
};
static VOID WINAPI small_stack_fiber_proc(LPVOID param)
{
    struct fiber_ctx *ctx = (struct fiber_ctx *)param;
    ctx->hr_pd = E_FAIL;
    ctx->hr_idx = E_FAIL;

    /* 11a: MFSerializePresentationDescriptor -> stm_contents */
    pfn_MFSerializePresentationDescriptor fn_spd =
        (pfn_MFSerializePresentationDescriptor)GetProcAddress(g_mfplat, "MFSerializePresentationDescriptor");
    IMFPresentationDescriptor *pd = NULL;
    if (fn_spd && MFCreatePresentationDescriptor(0, NULL, &pd) == S_OK && pd) {
        DWORD cb = 0; BYTE *data = NULL;
        ctx->hr_pd = fn_spd(pd, &cb, &data);
        if (data) CoTaskMemFree(data);
        IMFPresentationDescriptor_Release(pd);
    }

    /* 11b: IMFASFIndexer::SetIndexByteStreams */
    pfn_MFCreateASFIndexer fn_ix = (pfn_MFCreateASFIndexer)GetProcAddress(g_mf, "MFCreateASFIndexer");
    pfn_MFCreateASFContentInfo fn_ci = (pfn_MFCreateASFContentInfo)GetProcAddress(g_mf, "MFCreateASFContentInfo");
    pfn_MFCreateASFProfile fn_pr = (pfn_MFCreateASFProfile)GetProcAddress(g_mf, "MFCreateASFProfile");
    typedef HRESULT (WINAPI *pfn_BSOnStm)(IStream *, IMFByteStream **);
    pfn_BSOnStm fn_bs = (pfn_BSOnStm)GetProcAddress(g_mfplat, "MFCreateMFByteStreamOnStream");
    IUnknown *ix = NULL, *ci = NULL, *pr = NULL;
    IMFMediaType *mt = NULL;
    IStream *stm = NULL;
    IMFByteStream *bs = NULL;
    if (fn_ix && fn_ci && fn_pr && fn_bs &&
        fn_ix((void **)&ix) == S_OK && fn_ci((void **)&ci) == S_OK && fn_pr((void **)&pr) == S_OK &&
        MFCreateMediaType(&mt) == S_OK && CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK &&
        fn_bs(stm, &bs) == S_OK) {
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 8000);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
        typedef HRESULT (WINAPI *pfn_CS)(void *, IMFMediaType *, void **);
        typedef HRESULT (WINAPI *pfn_SN)(void *, WORD);
        typedef HRESULT (WINAPI *pfn_SS)(void *, void *);
        typedef HRESULT (WINAPI *pfn_SP)(void *, void *);
        typedef HRESULT (WINAPI *pfn_Init)(void *, void *);
        typedef HRESULT (WINAPI *pfn_SetIdxBs)(void *, IMFByteStream **, DWORD);
        IUnknown *sc = NULL;
        void **pvt = *(void ***)pr;
        if (((pfn_CS)pvt[38])(pr, mt, (void **)&sc) == S_OK && sc) {
            ((pfn_SN)(*(void ***)sc)[35])(sc, 1);
            ((pfn_SS)pvt[36])(pr, sc);
            IUnknown_Release(sc);
        }
        ((pfn_SP)(*(void ***)ci)[7])(ci, pr);
        /* IMFASFIndexer: slot 3=SetFlags, 4=GetFlags, 5=Initialize, 6=GetIndexPosition, 7=SetIndexByteStreams */
        if (((pfn_Init)(*(void ***)ix)[5])(ix, ci) == S_OK) {
            IMFByteStream *arr[1] = { bs };
            ctx->hr_idx = ((pfn_SetIdxBs)(*(void ***)ix)[7])(ix, arr, 1);
        }
    }
    if (bs) IMFByteStream_Release(bs);
    if (stm) IStream_Release(stm);
    if (mt) IMFMediaType_Release(mt);
    if (pr) IUnknown_Release(pr);
    if (ci) IUnknown_Release(ci);
    if (ix) IUnknown_Release(ix);

    SwitchToFiber(ctx->main_fiber);
}

static void test_r1_small_stack_fiber(void)
{
    g_step = "R1-stack-guard";
    void *main_fib = ConvertThreadToFiber(NULL);
    CHECK(main_fib != NULL, "ConvertThreadToFiber failed");
    if (!main_fib) return;
    struct fiber_ctx ctx = { main_fib, E_FAIL, E_FAIL };
    void *fib = CreateFiberEx(4096, 65536, 0, small_stack_fiber_proc, &ctx);
    CHECK(fib != NULL, "CreateFiberEx(4096, 65536) failed");
    if (fib) {
        SwitchToFiber(fib);
        DeleteFiber(fib);
        CHECK(ctx.hr_pd == S_OK, "MFSerializePresentationDescriptor on 4KiB-commit fiber failed hr=0x%08lx",
              (unsigned long)ctx.hr_pd);
        CHECK(ctx.hr_idx == S_OK, "Indexer::SetIndexByteStreams on 4KiB-commit fiber failed hr=0x%08lx",
              (unsigned long)ctx.hr_idx);
    }
    ConvertFiberToThread();
}

int main(void)
{
    HANDLE done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, watchdog_proc, done_ev, 0, NULL);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);
    g_mfplat = LoadLibraryA("mfplat.dll");
    g_mf = LoadLibraryA("mf.dll");
    g_mfme = LoadLibraryA("mfmediaengine.dll");
    CHECK(g_mfplat && g_mf && g_mfme, "LoadLibrary MF DLLs failed");

    if (g_mfplat && g_mf) {
        test_h14g36_aligned_shared_buf();
        test_h14g35_indexer_bs_caps();
        test_h14g37_wic_bitmap_buffer();
        test_h14g13_dirty_out();
        test_h14g15_source_buffer_seh();
        test_h14g39_split_and_pmp();
        test_h14g2_attrs_blob();
        test_h14g3_asf_sink();
        test_h14g16_17_mfformat_probes();
        test_h14g50_splitter_wrap();
        test_r1_small_stack_fiber();
    }

    MFShutdown();
    CoUninitialize();
    SetEvent(done_ev);
    if (wd) { WaitForSingleObject(wd, 1000); CloseHandle(wd); }
    CloseHandle(done_ev);

    if (g_fails) {
        printf("TEST_H14G_MFEXT_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H14G_MFEXT_1440 OK\n");
    return 0;
}
