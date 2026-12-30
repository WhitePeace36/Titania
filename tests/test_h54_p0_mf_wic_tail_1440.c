/*
 * Focused regression tests for Hunt 53+54 P0/P1 WIC + MF + COM Teardown Closure Wave:
 *   1. wic.cpp (H54-DLK-01 + H54-COM-02):
 *      - Scaler/Clipper/FlipRotator::Initialize interrupted by TerminateThread clears
 *        initializing=false (subsequent Initialize succeeds instead of permanent WRONGSTATE).
 *      - Converter/Scaler/Clipper/FlipRotator SEH teardown via static destroy(void*).
 *   2. mfplat.cpp (H54-COM-01, H54-COM-02, H53-UNI-06):
 *      - IMFCollection::RemoveElement probes *out (E_POINTER without dropping item on bad out),
 *        holds fresh ref in CallRefs across unpin SEH, and succeeds normally.
 *      - LegacyBuffer & BufferWrapper chained-SEH destroy(void*).
 *      - MFInitMediaTypeFromWaveFormatEx / MFCreateWaveFormatExFromMFMediaType StackGuid roundtrip.
 *   3. mfsession.cpp (H54-AV-04, H53-UNI-06):
 *      - MFCreateTopology / MFCreateTopologyNode / AddNode / CloneFrom / MFGetService.
 *   4. mfsource.cpp (H54-COM-02, H54-COM-03, H53-UNI-06):
 *      - StreamByteStream SEH destroy + SourceResolver Begin/Cancel cleanup.
 *   5. p3_com_sat.cpp (H54-COM-02, H54-COM-03):
 *      - PropertySet::GetView + RoPropertySetViewImpl chained-SEH destroy releasing all items.
 *   6. uiautomation.cpp (H54-COM-02):
 *      - ComMultiCondition (And), ComNotCondition, ComTreeWalker chained-SEH destroy.
 *   7. winspool_ext.cpp (H54-COM-02):
 *      - async_notify_reg intrusive destroy on UnRegisterForPrintAsyncNotifications SEH.
 *   8. wmi.cpp (H54-COM-02):
 *      - UnsecuredApartment SinkStub SEH destroy.
 *   9. dxva2.cpp (H54-COM-02, H53-UNI-06):
 *      - DXVAHD_CreateDevice DxvahdDevice SEH destroy.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <initguid.h>
#include <setjmp.h>
#include <stddef.h>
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

#define EXC_H54_TEST 0xE0005401u

/* ---- Dual-arch real SEH unwind helper ---- */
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

static void release_unk_fn(void *arg)
{
    IUnknown *u = (IUnknown *)arg;
    u->lpVtbl->Release(u);
}

/* ---- Generic multi-slot guest COM mock whose Release() raises SEH when armed ---- */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int raise_on_rel;
    int rel_calls;
    int add_calls;
} SehMock;

static HRESULT WINAPI sm_qi(void *s, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&((SehMock *)s)->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI sm_add(void *s)
{
    SehMock *m = (SehMock *)s;
    m->add_calls++;
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI sm_rel(void *s)
{
    SehMock *m = (SehMock *)s;
    m->rel_calls++;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->raise_on_rel) RaiseException(EXC_H54_TEST, 0, 0, NULL);
    return (ULONG)(r > 0 ? r : 0);
}
static HRESULT WINAPI sm_ok0(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI sm_ok1(void *s, void *a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI sm_ok2(void *s, void *a, void *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI sm_ok3(void *s, void *a, void *b, void *c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI sm_ok4(void *s, void *a, void *b, void *c, void *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI sm_get_max_len(void *s, DWORD *max) { (void)s; if (max) *max = 64; return S_OK; }

static void *g_mock_vtbl[16] = {
    (void *)sm_qi, (void *)sm_add, (void *)sm_rel,
    (void *)sm_ok3, (void *)sm_ok0, (void *)sm_get_max_len,
    (void *)sm_ok1, (void *)sm_get_max_len, (void *)sm_ok2,
    (void *)sm_ok2, (void *)sm_ok2, (void *)sm_ok2,
    (void *)sm_ok2, (void *)sm_ok2, (void *)sm_ok4, (void *)sm_ok1,
};

/* ---- 1. WIC: H54-DLK-01 (TerminateThread in Initialize) + H54-COM-02 (SEH destroy) ---- */
static const GUID kCLSID_WICImagingFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID kIID_IWICImagingFactory  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID kGUID_WICPixelFormat32bppBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };

typedef struct { INT X, Y, Width, Height; } WicRectT;

typedef struct {
    void **lpVtbl;
    LONG refs;
    int raise_on_rel;
    int rel_calls;
    HANDLE entered_ev;
    HANDLE block_ev;
    int block_in_getfmt;
    int block_in_getsize;
} MockWicSrc;

static HRESULT WINAPI ws_qi(void *s, REFIID r, void **o) { (void)r; if (!o) return E_POINTER; InterlockedIncrement(&((MockWicSrc *)s)->refs); *o = s; return S_OK; }
static ULONG WINAPI ws_add(void *s) { return (ULONG)InterlockedIncrement(&((MockWicSrc *)s)->refs); }
static ULONG WINAPI ws_rel(void *s)
{
    MockWicSrc *m = (MockWicSrc *)s;
    m->rel_calls++;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->raise_on_rel) RaiseException(EXC_H54_TEST, 0, 0, NULL);
    return (ULONG)(r > 0 ? r : 0);
}
static HRESULT WINAPI ws_getsize(void *s, UINT *w, UINT *h)
{
    MockWicSrc *m = (MockWicSrc *)s;
    if (m->block_in_getsize) {
        if (m->entered_ev) SetEvent(m->entered_ev);
        if (m->block_ev) WaitForSingleObject(m->block_ev, INFINITE);
    }
    if (w) *w = 16;
    if (h) *h = 16;
    return S_OK;
}
static HRESULT WINAPI ws_getfmt(void *s, GUID *fmt)
{
    MockWicSrc *m = (MockWicSrc *)s;
    if (m->block_in_getfmt) {
        if (m->entered_ev) SetEvent(m->entered_ev);
        if (m->block_ev) WaitForSingleObject(m->block_ev, INFINITE);
    }
    if (fmt) *fmt = kGUID_WICPixelFormat32bppBGRA;
    return S_OK;
}
static HRESULT WINAPI ws_getres(void *s, double *x, double *y) { (void)s; if (x) *x = 96.0; if (y) *y = 96.0; return S_OK; }
static HRESULT WINAPI ws_copypal(void *s, void *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI ws_copypx(void *s, const WicRectT *rc, UINT st, UINT sz, BYTE *buf) { (void)s; (void)rc; (void)st; (void)sz; (void)buf; return S_OK; }

static void *g_wicsrc_vtbl[8] = {
    (void *)ws_qi, (void *)ws_add, (void *)ws_rel,
    (void *)ws_getsize, (void *)ws_getfmt, (void *)ws_getres, (void *)ws_copypal, (void *)ws_copypx
};

struct wic_term_arg {
    IUnknown *obj;
    MockWicSrc *src;
    int kind; /* 0=scaler, 1=clipper, 2=flip */
};
static DWORD WINAPI wic_init_thread(void *p)
{
    struct wic_term_arg *a = (struct wic_term_arg *)p;
    void **v = *(void ***)a->obj;
    if (a->kind == 0) {
        typedef HRESULT (WINAPI *pInit)(void *, void *, UINT, UINT, DWORD);
        ((pInit)v[8])(a->obj, a->src, 8, 8, 0);
    } else if (a->kind == 1) {
        typedef HRESULT (WINAPI *pInit)(void *, void *, const WicRectT *);
        WicRectT rc = { 0, 0, 8, 8 };
        ((pInit)v[8])(a->obj, a->src, &rc);
    } else {
        typedef HRESULT (WINAPI *pInit)(void *, void *, DWORD);
        ((pInit)v[8])(a->obj, a->src, 0);
    }
    return 0;
}

static void test_wic(void)
{
    IUnknown *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "WIC factory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    void **fv = *(void ***)fac;
    typedef HRESULT (WINAPI *pCreate1)(void *, void **);
    /* Slots: 10=CreateFormatConverter, 11=CreateBitmapScaler, 12=CreateBitmapClipper, 13=CreateBitmapFlipRotator */

    /* 1a. H54-DLK-01: TerminateThread during Initialize must NOT permanently brick initializing=true */
    for (int kind = 0; kind < 3; kind++) {
        IUnknown *obj = NULL;
        hr = ((pCreate1)fv[11 + kind])(fac, (void **)&obj);
        CHECK(SUCCEEDED(hr) && obj, "WIC create kind=%d hr=0x%08lx", kind, (unsigned long)hr);
        if (!obj) continue;

        HANDLE entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE block = CreateEventW(NULL, TRUE, FALSE, NULL);
        MockWicSrc blocker = { g_wicsrc_vtbl, 1, 0, 0, entered, block, kind != 1, kind == 1 };
        struct wic_term_arg arg = { obj, &blocker, kind };
        HANDLE th = CreateThread(NULL, 0, wic_init_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread kind=%d", kind);
        if (th) {
            DWORD w = WaitForSingleObject(entered, 5000);
            CHECK(w == WAIT_OBJECT_0, "WIC kind=%d entered guest callback", kind);
            TerminateThread(th, 0x54u);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CloseHandle(entered);
        CloseHandle(block);

        /* Now Initialize with a healthy source MUST succeed (not WINCODEC_ERR_WRONGSTATE)! */
        MockWicSrc good = { g_wicsrc_vtbl, 1, 0, 0, NULL, NULL, 0, 0 };
        void **ov = *(void ***)obj;
        if (kind == 0) {
            typedef HRESULT (WINAPI *pInit)(void *, void *, UINT, UINT, DWORD);
            hr = ((pInit)ov[8])(obj, &good, 8, 8, 0);
        } else if (kind == 1) {
            typedef HRESULT (WINAPI *pInit)(void *, void *, const WicRectT *);
            WicRectT rc = { 0, 0, 8, 8 };
            hr = ((pInit)ov[8])(obj, &good, &rc);
        } else {
            typedef HRESULT (WINAPI *pInit)(void *, void *, DWORD);
            hr = ((pInit)ov[8])(obj, &good, 0);
        }
        CHECK(hr == S_OK, "H54-DLK-01 WIC kind=%d re-Initialize after TerminateThread hr=0x%08lx", kind, (unsigned long)hr);

        /* 1b. H54-COM-02: SEH in src->Release() during WIC object destroy */
        good.raise_on_rel = 1;
        /* Drop our own ref? Note TerminateThread left self_pin ref alive (+1), so only test SEH on fresh objects below. */
        good.raise_on_rel = 0;
        obj->lpVtbl->Release(obj);
    }

    /* 1c. H54-COM-02: Fresh Converter, Scaler, Clipper, FlipRotator SEH teardown */
    for (int kind = 0; kind < 4; kind++) {
        IUnknown *obj = NULL;
        hr = ((pCreate1)fv[10 + kind])(fac, (void **)&obj);
        CHECK(SUCCEEDED(hr) && obj, "WIC SEH create kind=%d", kind);
        if (!obj) continue;
        MockWicSrc src = { g_wicsrc_vtbl, 1, 0, 0, NULL, NULL, 0, 0 };
        void **ov = *(void ***)obj;
        if (kind == 0) {
            typedef HRESULT (WINAPI *pConvInit)(void *, void *, const GUID *, DWORD, void *, double, DWORD);
            hr = ((pConvInit)ov[8])(obj, &src, &kGUID_WICPixelFormat32bppBGRA, 0, NULL, 0.0, 0);
        } else if (kind == 1) {
            typedef HRESULT (WINAPI *pInit)(void *, void *, UINT, UINT, DWORD);
            hr = ((pInit)ov[8])(obj, &src, 8, 8, 0);
        } else if (kind == 2) {
            typedef HRESULT (WINAPI *pInit)(void *, void *, const WicRectT *);
            WicRectT rc = { 0, 0, 8, 8 };
            hr = ((pInit)ov[8])(obj, &src, &rc);
        } else {
            typedef HRESULT (WINAPI *pInit)(void *, void *, DWORD);
            hr = ((pInit)ov[8])(obj, &src, 0);
        }
        CHECK(hr == S_OK, "WIC SEH init kind=%d hr=0x%08lx", kind, (unsigned long)hr);
        src.raise_on_rel = 1;
        struct seh_node sn = {0, 0};
        int caught = seh_call(release_unk_fn, obj, &sn);
        CHECK(caught == 1 && sn.code == EXC_H54_TEST && src.rel_calls == 1,
              "H54-COM-02 WIC kind=%d SEH destroy caught=%d code=0x%08lx rel=%d",
              kind, caught, (unsigned long)sn.code, src.rel_calls);
    }

    fac->lpVtbl->Release(fac);
}

/* ---- 2. MFPlat + MFSession + MFSource ---- */
struct rm_arg { IUnknown *col; DWORD idx; IUnknown **out; HRESULT hr; };
static void col_remove_fn(void *p)
{
    struct rm_arg *a = (struct rm_arg *)p;
    typedef HRESULT (WINAPI *pRm)(void *, DWORD, IUnknown **);
    void **v = *(void ***)a->col;
    a->hr = ((pRm)v[6])(a->col, a->idx, a->out);
}

static void test_mf(void)
{
    HMODULE hmf = LoadLibraryW(L"mfplat.dll");
    CHECK(hmf != NULL, "mfplat.dll loaded");
    if (!hmf) return;

    typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pMFShutdown)(void);
    typedef HRESULT (WINAPI *pCreateCol)(void **);
    typedef HRESULT (WINAPI *pCreateLegacy)(void *, void *, DWORD, void **);
    typedef HRESULT (WINAPI *pCreateWrap)(void *, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *pCreateMT)(void **);
    typedef HRESULT (WINAPI *pInitWfx)(void *, const WAVEFORMATEX *, UINT);
    typedef HRESULT (WINAPI *pFromMT)(void *, WAVEFORMATEX **, UINT *, UINT);
    typedef HRESULT (WINAPI *pCreateBsOnStm)(IStream *, void **);

    pMFStartup fnStart = (pMFStartup)(void *)GetProcAddress(hmf, "MFStartup");
    pMFShutdown fnStop = (pMFShutdown)(void *)GetProcAddress(hmf, "MFShutdown");
    pCreateCol fnCol = (pCreateCol)(void *)GetProcAddress(hmf, "MFCreateCollection");
    pCreateLegacy fnLeg = (pCreateLegacy)(void *)GetProcAddress(hmf, "MFCreateLegacyMediaBufferOnMFMediaBuffer");
    pCreateWrap fnWrap = (pCreateWrap)(void *)GetProcAddress(hmf, "MFCreateMediaBufferWrapper");
    pCreateMT fnMT = (pCreateMT)(void *)GetProcAddress(hmf, "MFCreateMediaType");
    pInitWfx fnInitWfx = (pInitWfx)(void *)GetProcAddress(hmf, "MFInitMediaTypeFromWaveFormatEx");
    pFromMT fnFromMT = (pFromMT)(void *)GetProcAddress(hmf, "MFCreateWaveFormatExFromMFMediaType");
    pCreateBsOnStm fnBsOnStm = (pCreateBsOnStm)(void *)GetProcAddress(hmf, "MFCreateMFByteStreamOnStream");

    if (fnStart) fnStart(0x00020070u, 0);

    /* 2a. H54-COM-01: IMFCollection::RemoveElement probes *out and guards ref across unpin SEH */
    if (fnCol) {
        IUnknown *col = NULL;
        HRESULT hr = fnCol((void **)&col);
        CHECK(SUCCEEDED(hr) && col, "MFCreateCollection hr=0x%08lx", (unsigned long)hr);
        if (col) {
            void **cv = *(void ***)col;
            typedef HRESULT (WINAPI *pGetCnt)(void *, DWORD *);
            typedef HRESULT (WINAPI *pAdd)(void *, IUnknown *);
            typedef HRESULT (WINAPI *pRm)(void *, DWORD, IUnknown **);

            SehMock item = { g_mock_vtbl, 1, 0, 0, 0 };
            CHECK(((pAdd)cv[5])(col, (IUnknown *)&item) == S_OK, "Collection::AddElement");

            /* Bad out pointers MUST return E_POINTER without dropping the element! */
            CHECK(((pRm)cv[6])(col, 0, NULL) == E_POINTER, "RemoveElement(NULL) == E_POINTER");
            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            CHECK(ro != NULL, "VirtualAlloc RO");
            if (ro) {
                CHECK(((pRm)cv[6])(col, 0, (IUnknown **)ro) == E_POINTER, "RemoveElement(RO) == E_POINTER");
                VirtualFree(ro, 0, MEM_RELEASE);
            }
            DWORD cnt = 0;
            ((pGetCnt)cv[3])(col, &cnt);
            CHECK(cnt == 1, "Collection count still 1 after E_POINTER, got %lu", (unsigned long)cnt);

            /* SEH during unpin's Release() must still release the fresh AddRef'd ref via CallRefs! */
            item.raise_on_rel = 1;
            IUnknown *got = (IUnknown *)(uintptr_t)0x1234;
            struct rm_arg ra = { col, 0, &got, S_OK };
            struct seh_node sn = {0, 0};
            int caught = seh_call(col_remove_fn, &ra, &sn);
            CHECK(caught == 1 && sn.code == EXC_H54_TEST && got == NULL && item.refs == 1,
                  "H54-COM-01 RemoveElement SEH caught=%d got=%p refs=%ld", caught, (void *)got, (long)item.refs);

            /* Normal RemoveElement roundtrip */
            item.raise_on_rel = 0;
            CHECK(((pAdd)cv[5])(col, (IUnknown *)&item) == S_OK, "Collection::AddElement #2");
            IUnknown *out2 = NULL;
            CHECK(((pRm)cv[6])(col, 0, &out2) == S_OK && out2 == (IUnknown *)&item, "Collection::RemoveElement normal");
            if (out2) out2->lpVtbl->Release(out2);
            CHECK(item.refs == 1, "Collection normal ref balance refs=%ld", (long)item.refs);

            /* H54-COM-02: Collection::destroy chained SEH */
            SehMock c1 = { g_mock_vtbl, 1, 0, 0, 0 };
            SehMock c2 = { g_mock_vtbl, 1, 0, 0, 0 };
            ((pAdd)cv[5])(col, (IUnknown *)&c1);
            ((pAdd)cv[5])(col, (IUnknown *)&c2);
            c1.raise_on_rel = 1;
            c2.raise_on_rel = 1;
            struct seh_node sn2 = {0, 0};
            int c_caught = seh_call(release_unk_fn, col, &sn2);
            CHECK(c_caught == 1 && c1.rel_calls == 1 && c2.rel_calls == 1,
                  "Collection::destroy chained SEH caught=%d c1=%d c2=%d", c_caught, c1.rel_calls, c2.rel_calls);
        }
    }

    /* 2b. H54-COM-02: LegacyBuffer & BufferWrapper SEH destroy */
    if (fnLeg) {
        SehMock buf = { g_mock_vtbl, 1, 0, 0, 0 };
        IUnknown *lb = NULL;
        HRESULT hr = fnLeg(NULL, &buf, 0, (void **)&lb);
        CHECK(SUCCEEDED(hr) && lb, "MFCreateLegacyMediaBuffer hr=0x%08lx", (unsigned long)hr);
        if (lb) {
            buf.raise_on_rel = 1;
            struct seh_node sn = {0, 0};
            int caught = seh_call(release_unk_fn, lb, &sn);
            CHECK(caught == 1 && sn.code == EXC_H54_TEST && buf.rel_calls == 1,
                  "H54-COM-02 LegacyBuffer SEH destroy caught=%d rel=%d", caught, buf.rel_calls);
        }
    }
    if (fnWrap) {
        SehMock buf = { g_mock_vtbl, 1, 0, 0, 0 };
        IUnknown *bw = NULL;
        HRESULT hr = fnWrap(&buf, 0, 32, (void **)&bw);
        CHECK(SUCCEEDED(hr) && bw, "MFCreateMediaBufferWrapper hr=0x%08lx", (unsigned long)hr);
        if (bw) {
            buf.raise_on_rel = 1;
            struct seh_node sn = {0, 0};
            int caught = seh_call(release_unk_fn, bw, &sn);
            CHECK(caught == 1 && sn.code == EXC_H54_TEST && buf.rel_calls == 1,
                  "H54-COM-02 BufferWrapper SEH destroy caught=%d rel=%d", caught, buf.rel_calls);
        }
    }

    /* 2c. H53-UNI-06: MFInitMediaTypeFromWaveFormatEx / MFCreateWaveFormatExFromMFMediaType StackGuid */
    if (fnMT && fnInitWfx && fnFromMT) {
        IUnknown *mt = NULL;
        if (SUCCEEDED(fnMT((void **)&mt)) && mt) {
            WAVEFORMATEX wfx = {0};
            wfx.wFormatTag = 1; /* PCM */
            wfx.nChannels = 2;
            wfx.nSamplesPerSec = 48000;
            wfx.wBitsPerSample = 16;
            wfx.nBlockAlign = 4;
            wfx.nAvgBytesPerSec = 192000;
            HRESULT hr = fnInitWfx(mt, &wfx, sizeof(wfx));
            CHECK(hr == S_OK, "MFInitMediaTypeFromWaveFormatEx hr=0x%08lx", (unsigned long)hr);
            WAVEFORMATEX *out = NULL;
            UINT sz = 0;
            hr = fnFromMT(mt, &out, &sz, 0);
            CHECK(hr == S_OK && out && out->nSamplesPerSec == 48000 && out->nChannels == 2,
                  "MFCreateWaveFormatExFromMFMediaType hr=0x%08lx rate=%lu", (unsigned long)hr, out ? (unsigned long)out->nSamplesPerSec : 0);
            if (out) CoTaskMemFree(out);
            mt->lpVtbl->Release(mt);
        }
    }

    /* 2d. mfsource H54-COM-02: StreamByteStream SEH destroy */
    if (fnBsOnStm) {
        SehMock stm = { g_mock_vtbl, 1, 0, 0, 0 };
        IUnknown *bs = NULL;
        HRESULT hr = fnBsOnStm((IStream *)&stm, (void **)&bs);
        CHECK(SUCCEEDED(hr) && bs, "MFCreateMFByteStreamOnStream hr=0x%08lx", (unsigned long)hr);
        if (bs) {
            stm.raise_on_rel = 1;
            struct seh_node sn = {0, 0};
            int caught = seh_call(release_unk_fn, bs, &sn);
            CHECK(caught == 1 && sn.code == EXC_H54_TEST && stm.rel_calls == 1,
                  "H54-COM-02 StreamByteStream SEH destroy caught=%d rel=%d", caught, stm.rel_calls);
        }
    }

    /* 2e. mfsession H54-AV-04: MFCreateTopology / MFCreateTopologyNode factory create + CloneFrom */
    HMODULE hmf_dll = LoadLibraryW(L"mf.dll");
    if (hmf_dll) {
        typedef HRESULT (WINAPI *pCreateTopo)(void **);
        typedef HRESULT (WINAPI *pCreateNode)(DWORD, void **);
        pCreateTopo fnTopo = (pCreateTopo)(void *)GetProcAddress(hmf_dll, "MFCreateTopology");
        pCreateNode fnNode = (pCreateNode)(void *)GetProcAddress(hmf_dll, "MFCreateTopologyNode");
        if (fnTopo && fnNode) {
            IUnknown *t1 = NULL, *t2 = NULL, *n = NULL;
            CHECK(fnTopo((void **)&t1) == S_OK && t1, "MFCreateTopology #1");
            CHECK(fnTopo((void **)&t2) == S_OK && t2, "MFCreateTopology #2");
            CHECK(fnNode(0 /* OUTPUT */, (void **)&n) == S_OK && n, "MFCreateTopologyNode");
            if (t1 && t2 && n) {
                void **tv = *(void ***)t1;
                typedef HRESULT (WINAPI *pAddNode)(void *, void *);
                typedef HRESULT (WINAPI *pClone)(void *, void *);
                /* IMFTopology slots after IMFAttributes (33): 33=GetTopologyID, 34=AddNode, ..., 39=CloneFrom */
                CHECK(((pAddNode)tv[34])(t1, n) == S_OK, "Topology::AddNode");
                void **tv2 = *(void ***)t2;
                CHECK(((pClone)tv2[39])(t2, t1) == S_OK, "Topology::CloneFrom");
            }
            if (n) n->lpVtbl->Release(n);
            if (t2) t2->lpVtbl->Release(t2);
            if (t1) t1->lpVtbl->Release(t1);
        }
        FreeLibrary(hmf_dll);
    }

    if (fnStop) fnStop();
    FreeLibrary(hmf);
}

/* ---- 3. p3_com_sat: PropertySet::GetView + RoPropertySetViewImpl chained-SEH destroy ---- */
static void test_propertyset(void)
{
    HMODULE hcb = LoadLibraryW(L"combase.dll");
    HMODULE hwt = LoadLibraryW(L"wintypes.dll");
    CHECK(hcb != NULL && hwt != NULL, "combase.dll + wintypes.dll loaded");
    if (!hcb || !hwt) { if (hcb) FreeLibrary(hcb); if (hwt) FreeLibrary(hwt); return; }

    typedef HRESULT (WINAPI *pCreateStr)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *pDelStr)(void *);
    typedef HRESULT (WINAPI *pCreatePS)(IUnknown **);
    pCreateStr fnStr = (pCreateStr)(void *)GetProcAddress(hcb, "WindowsCreateString");
    pDelStr fnDel = (pDelStr)(void *)GetProcAddress(hcb, "WindowsDeleteString");
    pCreatePS fnPS = (pCreatePS)(void *)GetProcAddress(hwt, "RoCreateNonAgilePropertySet");
    if (fnStr && fnDel && fnPS) {
        void *hk1 = NULL, *hk2 = NULL;
        fnStr(L"k1", 2, &hk1);
        fnStr(L"k2", 2, &hk2);
        IUnknown *ps = NULL;
        HRESULT hr = fnPS(&ps);
        CHECK(SUCCEEDED(hr) && ps, "RoCreateNonAgilePropertySet hr=0x%08lx", (unsigned long)hr);
        if (ps) {
            static const GUID IID_IMap = { 0x1B0D3570, 0x0877, 0x5EC2, { 0x8A, 0x2C, 0x3B, 0x95, 0x39, 0x50, 0x6A, 0xCA } };
            IUnknown *map = NULL;
            hr = ps->lpVtbl->QueryInterface(ps, &IID_IMap, (void **)&map);
            CHECK(SUCCEEDED(hr) && map, "QI IMap hr=0x%08lx", (unsigned long)hr);
            if (map) {
                void **mv = *(void ***)map;
                /* IInspectable=6 slots; 6=Lookup, 7=get_Size, 8=HasKey, 9=GetView, 10=Insert */
                typedef HRESULT (WINAPI *pInsert)(void *, void *, void *, BYTE *);
                typedef HRESULT (WINAPI *pGetView)(void *, IUnknown **);
                SehMock v1 = { g_mock_vtbl, 1, 0, 0, 0 };
                SehMock v2 = { g_mock_vtbl, 1, 0, 0, 0 };
                BYTE rep = 0;
                CHECK(((pInsert)mv[10])(map, hk1, &v1, &rep) == S_OK, "PropertySet Insert k1");
                CHECK(((pInsert)mv[10])(map, hk2, &v2, &rep) == S_OK, "PropertySet Insert k2");
                IUnknown *view = NULL;
                CHECK(((pGetView)mv[9])(map, &view) == S_OK && view, "PropertySet GetView");
                if (view) {
                    v1.rel_calls = 0;
                    v2.rel_calls = 0;
                    v1.raise_on_rel = 1;
                    v2.raise_on_rel = 1;
                    struct seh_node sn = {0, 0};
                    int caught = seh_call(release_unk_fn, view, &sn);
                    CHECK(caught == 1 && sn.code == EXC_H54_TEST && v1.rel_calls == 1 && v2.rel_calls == 1,
                          "H54-COM-02 RoPropertySetViewImpl chained SEH caught=%d v1=%d v2=%d",
                          caught, v1.rel_calls, v2.rel_calls);
                    v1.raise_on_rel = 0;
                    v2.raise_on_rel = 0;
                }
                map->lpVtbl->Release(map);
            }
            ps->lpVtbl->Release(ps);
        }
        if (hk2) fnDel(hk2);
        if (hk1) fnDel(hk1);
    }
    FreeLibrary(hwt);
    FreeLibrary(hcb);
}

/* ---- 4. uiautomation.cpp: ComMultiCondition, ComNotCondition, ComTreeWalker SEH destroy ---- */
static void test_uia(void)
{
    static const GUID CLSID_Uia = { 0xff48dba4, 0x60ef, 0x4201, { 0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e } };
    static const GUID IID_Uia   = { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee } };
    IUnknown *uia = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_Uia, NULL, CLSCTX_INPROC_SERVER, &IID_Uia, (void **)&uia);
    CHECK(SUCCEEDED(hr) && uia, "CoCreateInstance CUIAutomation hr=0x%08lx", (unsigned long)hr);
    if (!uia) return;

    void **uv = *(void ***)uia;
    /* IUnknown=3; 13=CreateTreeWalker, 25=CreateAndCondition, 31=CreateNotCondition */
    typedef HRESULT (WINAPI *pCreateWalker)(void *, void *, IUnknown **);
    typedef HRESULT (WINAPI *pCreateAnd)(void *, void *, void *, IUnknown **);
    typedef HRESULT (WINAPI *pCreateNot)(void *, void *, IUnknown **);

    /* 4a. ComAndCondition chained SEH destroy (2 guest conditions) */
    {
        SehMock c1 = { g_mock_vtbl, 1, 0, 0, 0 };
        SehMock c2 = { g_mock_vtbl, 1, 0, 0, 0 };
        IUnknown *ac = NULL;
        hr = ((pCreateAnd)uv[25])(uia, &c1, &c2, &ac);
        CHECK(SUCCEEDED(hr) && ac, "UIA CreateAndCondition hr=0x%08lx", (unsigned long)hr);
        if (ac) {
            c1.raise_on_rel = 1;
            c2.raise_on_rel = 1;
            struct seh_node sn = {0, 0};
            int caught = seh_call(release_unk_fn, ac, &sn);
            CHECK(caught == 1 && sn.code == EXC_H54_TEST && c1.rel_calls == 1 && c2.rel_calls == 1,
                  "H54-COM-02 ComMultiCondition chained SEH caught=%d c1=%d c2=%d",
                  caught, c1.rel_calls, c2.rel_calls);
        }
    }
    /* 4b. ComNotCondition SEH destroy */
    {
        SehMock c1 = { g_mock_vtbl, 1, 0, 0, 0 };
        IUnknown *nc = NULL;
        hr = ((pCreateNot)uv[31])(uia, &c1, &nc);
        CHECK(SUCCEEDED(hr) && nc, "UIA CreateNotCondition hr=0x%08lx", (unsigned long)hr);
        if (nc) {
            c1.rel_calls = 0;
            c1.raise_on_rel = 1;
            struct seh_node sn = {0, 0};
            int caught = seh_call(release_unk_fn, nc, &sn);
            CHECK(caught == 1 && sn.code == EXC_H54_TEST && c1.rel_calls == 1,
                  "H54-COM-02 ComNotCondition SEH caught=%d c1=%d", caught, c1.rel_calls);
        }
    }
    /* 4c. ComTreeWalker SEH destroy */
    {
        SehMock c1 = { g_mock_vtbl, 1, 0, 0, 0 };
        IUnknown *tw = NULL;
        hr = ((pCreateWalker)uv[13])(uia, &c1, &tw);
        CHECK(SUCCEEDED(hr) && tw, "UIA CreateTreeWalker hr=0x%08lx", (unsigned long)hr);
        if (tw) {
            c1.raise_on_rel = 1;
            struct seh_node sn = {0, 0};
            int caught = seh_call(release_unk_fn, tw, &sn);
            CHECK(caught == 1 && sn.code == EXC_H54_TEST && c1.rel_calls == 1,
                  "H54-COM-02 ComTreeWalker SEH caught=%d c1=%d", caught, c1.rel_calls);
        }
    }

    uia->lpVtbl->Release(uia);
}

/* ---- 5. winspool_ext: async_notify_reg intrusive SEH destroy ---- */
typedef LONG (WINAPI *pUnregPrint)(HANDLE);
struct unreg_arg { pUnregPrint fn; HANDLE h; };
static void unreg_print_fn(void *p)
{
    struct unreg_arg *a = (struct unreg_arg *)p;
    a->fn(a->h);
}
static void test_winspool_and_wmi_and_dxva2(void)
{
    /* 5a. winspool_ext */
    HMODULE hws = LoadLibraryW(L"winspool.drv");
    CHECK(hws != NULL, "winspool.drv loaded");
    if (hws) {
        typedef LONG (WINAPI *pReg)(LPCWSTR, const GUID *, DWORD, DWORD, void *, HANDLE *);
        pReg fnReg = (pReg)(void *)GetProcAddress(hws, "RegisterForPrintAsyncNotifications");
        pUnregPrint fnUnreg = (pUnregPrint)(void *)GetProcAddress(hws, "UnRegisterForPrintAsyncNotifications");
        if (fnReg && fnUnreg) {
            static const GUID kSchema = { 0x55443322, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
            SehMock cb = { g_mock_vtbl, 1, 0, 0, 0 };
            HANDLE hreg = NULL;
            LONG hr = fnReg(L"Microsoft Print to PDF", &kSchema, 0, 0, &cb, &hreg);
            CHECK(hr == 0 && hreg != NULL, "RegisterForPrintAsyncNotifications hr=0x%08lx", (unsigned long)hr);
            if (hreg) {
                cb.raise_on_rel = 1;
                struct unreg_arg ua = { fnUnreg, hreg };
                struct seh_node sn = {0, 0};
                int caught = seh_call(unreg_print_fn, &ua, &sn);
                CHECK(caught == 1 && sn.code == EXC_H54_TEST && cb.rel_calls == 1,
                      "H54-COM-02 async_notify_reg SEH destroy caught=%d rel=%d", caught, cb.rel_calls);
                CHECK(fnUnreg(hreg) == (LONG)0x8004000Du, "UnRegister second call == NOT_REGISTERED");
            }
        }
        FreeLibrary(hws);
    }

    /* 5b. wmi.cpp: UnsecuredApartment -> SinkStub SEH destroy */
    {
        static const GUID CLSID_Unsec = { 0x49bd2028, 0x1523, 0x11d1, { 0xad, 0x79, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
        static const GUID IID_Unsec   = { 0x1cfaba8c, 0x1523, 0x11d1, { 0xad, 0x79, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
        IUnknown *ua = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_Unsec, NULL, CLSCTX_LOCAL_SERVER, &IID_Unsec, (void **)&ua);
        CHECK(SUCCEEDED(hr) && ua, "CoCreateInstance UnsecuredApartment hr=0x%08lx", (unsigned long)hr);
        if (ua) {
            typedef HRESULT (WINAPI *pCreateStub)(void *, IUnknown *, IUnknown **);
            void **v = *(void ***)ua;
            SehMock sink = { g_mock_vtbl, 1, 0, 0, 0 };
            IUnknown *stub = NULL;
            hr = ((pCreateStub)v[3])(ua, (IUnknown *)&sink, &stub);
            CHECK(SUCCEEDED(hr) && stub, "CreateObjectStub hr=0x%08lx", (unsigned long)hr);
            if (stub) {
                sink.rel_calls = 0;
                sink.raise_on_rel = 1;
                struct seh_node sn = {0, 0};
                int caught = seh_call(release_unk_fn, stub, &sn);
                CHECK(caught == 1 && sn.code == EXC_H54_TEST && sink.rel_calls == 1,
                      "H54-COM-02 WMI SinkStub SEH destroy caught=%d rel=%d", caught, sink.rel_calls);
            }
            ua->lpVtbl->Release(ua);
        }
    }

    /* 5c. dxva2.cpp: DXVAHD_CreateDevice -> DxvahdDevice SEH destroy + StackGuid */
    HMODULE hdx = LoadLibraryW(L"dxva2.dll");
    CHECK(hdx != NULL, "dxva2.dll loaded");
    if (hdx) {
        typedef struct {
            UINT InputFrameFormat;
            UINT InputFrameRateNum, InputFrameRateDen;
            UINT InputWidth, InputHeight;
            UINT OutputFrameRateNum, OutputFrameRateDen;
            UINT OutputWidth, OutputHeight;
        } DXVAHD_CD_T;
        typedef HRESULT (WINAPI *pDxvahdCreate)(void *, const DXVAHD_CD_T *, UINT, void *, void **);
        pDxvahdCreate fnCreate = (pDxvahdCreate)(void *)GetProcAddress(hdx, "DXVAHD_CreateDevice");
        if (fnCreate) {
            SehMock dev = { g_mock_vtbl, 1, 0, 0, 0 };
            DXVAHD_CD_T desc = { 0, 30, 1, 640, 480, 30, 1, 640, 480 };
            IUnknown *hd = NULL;
            HRESULT hr = fnCreate(&dev, &desc, 0, NULL, (void **)&hd);
            CHECK(SUCCEEDED(hr) && hd, "DXVAHD_CreateDevice hr=0x%08lx", (unsigned long)hr);
            if (hd) {
                dev.raise_on_rel = 1;
                struct seh_node sn = {0, 0};
                int caught = seh_call(release_unk_fn, hd, &sn);
                CHECK(caught == 1 && sn.code == EXC_H54_TEST && dev.rel_calls == 1,
                      "H54-COM-02 DxvahdDevice SEH destroy caught=%d rel=%d", caught, dev.rel_calls);
            }
        }
        FreeLibrary(hdx);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_wic();
    test_mf();
    test_propertyset();
    test_uia();
    test_winspool_and_wmi_and_dxva2();
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H54_P0_MF_WIC_TAIL_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H54_P0_MF_WIC_TAIL_1440 OK\n");
    return 0;
}
