/*
 * Dual-arch regression tests for Bug Hunt 45 P1 (H45-DSE-02, H45-MA-07/H45-DSE-08, H45-DSE-06):
 *   1. src/mfplat.cpp (H45-MA-07 + H45-DSE-08):
 *      - Sample::RemoveAllBuffers SEH unwind drain (including nested SEH in Release -> 0 leaked COM refs).
 *      - Sample::GetTotalLength SEH unwind drain (re-arming drain_unkbox_vec across nested SEH -> 0 leaks).
 *      - Sample::ConvertToContiguousBuffer & GetBufferByIndex post-AppCall RO *out rollback (E_POINTER + Release).
 *      - MemoryBuffer::{Lock, GetCurrentLength, GetMaxLength} RO out-pointer -> E_POINTER without SIGSEGV.
 *      - EventQueue::Shutdown SEH unwind drain across nested SEH -> 0 leaked COM refs.
 *   2. src/mfplay.cpp (H45-DSE-06):
 *      - MFPMediaPlayer::RemoveAllEffects SEH unwind drain -> 0 leaked effect refs.
 *      - MFPMediaPlayer::Shutdown re-entrant Release() (PlayerPin prevents UAF) + SEH unwind drain
 *        of effects and callback -> 0 leaked refs.
 *      - MFPMediaPlayer worker exits cleanly on Shutdown() without hanging.
 *   3. src/dshow_render.cpp (H45-DSE-02):
 *      - AudioRenderer (CLSID_DSoundRender & CLSID_AudioRender waveOut): connect, render valid + unmapped
 *        PCM sample (tt_peek_copy fault safety, no AppCall under dev_lock_), SuspendThread responsiveness
 *        while streaming alongside concurrent put_Volume() (no dev_lock_ deadlock), and clean teardown.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <dshow.h>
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

#define EXC_H45_DSE 0xE0004502u

/* ---- Dual-arch SEH unwind helper ---- */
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

struct nested_ctx {
    void (*fn)(void *);
    void *arg;
    struct seh_node *inner_n;
    int inner_caught;
};
static void nested_tramp(void *p)
{
    struct nested_ctx *c = (struct nested_ctx *)p;
    c->inner_caught = seh_call(c->fn, c->arg, c->inner_n);
}
static int seh_call_nested(void (*fn)(void *), void *arg, struct seh_node *outer_n, struct seh_node *inner_n)
{
    struct nested_ctx c = { fn, arg, inner_n, 0 };
    int outer_caught = seh_call(nested_tramp, &c, outer_n);
    return outer_caught || c.inner_caught;
}

/* ============================================================================
 * 1. src/mfplat.cpp (H45-MA-07 + H45-DSE-08)
 * ============================================================================ */
typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateSample)(IMFSample **);
typedef HRESULT (WINAPI *pfn_MFCreateMemoryBuffer)(DWORD, IMFMediaBuffer **);
typedef HRESULT (WINAPI *pfn_MFCreateEventQueue)(IMFMediaEventQueue **);

typedef struct MockBuf {
    IMFMediaBuffer iface;
    LONG refs;
    LONG release_calls;
    int raise_on_release;
    int raise_on_getlen;
    IMFSample *clear_sample_on_getlen;
    void *ro_page_on_addref;
    DWORD len;
    BYTE data[16];
} MockBuf;

static HRESULT STDMETHODCALLTYPE mbuf_qi(IMFMediaBuffer *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaBuffer)) {
        *o = s; IMFMediaBuffer_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mbuf_addref(IMFMediaBuffer *s)
{
    MockBuf *m = (MockBuf *)s;
    LONG r = InterlockedIncrement(&m->refs);
    if (m->ro_page_on_addref) {
        DWORD old = 0;
        VirtualProtect(m->ro_page_on_addref, 4096, PAGE_READONLY, &old);
    }
    return (ULONG)r;
}
static ULONG STDMETHODCALLTYPE mbuf_release(IMFMediaBuffer *s)
{
    MockBuf *m = (MockBuf *)s;
    InterlockedIncrement(&m->release_calls);
    LONG r = InterlockedDecrement(&m->refs);
    if (m->raise_on_release) {
        m->raise_on_release = 0;
        RaiseException(EXC_H45_DSE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE mbuf_lock(IMFMediaBuffer *s, BYTE **p, DWORD *max, DWORD *cur)
{
    MockBuf *m = (MockBuf *)s;
    if (p) *p = m->data;
    if (max) *max = sizeof(m->data);
    if (cur) *cur = m->len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbuf_unlock(IMFMediaBuffer *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbuf_getcur(IMFMediaBuffer *s, DWORD *len)
{
    MockBuf *m = (MockBuf *)s;
    if (m->clear_sample_on_getlen) {
        IMFSample *smp = m->clear_sample_on_getlen;
        m->clear_sample_on_getlen = NULL;
        IMFSample_RemoveAllBuffers(smp);
    }
    if (m->raise_on_getlen) {
        m->raise_on_getlen = 0;
        RaiseException(EXC_H45_DSE, 0, 0, NULL);
    }
    if (len) *len = m->len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbuf_setcur(IMFMediaBuffer *s, DWORD len)
{
    ((MockBuf *)s)->len = len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbuf_getmax(IMFMediaBuffer *s, DWORD *len)
{
    (void)s;
    if (len) *len = 16;
    return S_OK;
}
static IMFMediaBufferVtbl g_mbuf_vtbl = {
    mbuf_qi, mbuf_addref, mbuf_release, mbuf_lock, mbuf_unlock, mbuf_getcur, mbuf_setcur, mbuf_getmax
};

static void init_mbuf(MockBuf *m, int raise_rel)
{
    memset(m, 0, sizeof(*m));
    m->iface.lpVtbl = &g_mbuf_vtbl;
    m->refs = 1;
    m->raise_on_release = raise_rel;
    m->len = 4;
}

static void call_remove_all_buffers(void *arg) { IMFSample_RemoveAllBuffers((IMFSample *)arg); }
static void call_get_total_length(void *arg)
{
    DWORD tot = 0;
    IMFSample_GetTotalLength((IMFSample *)arg, &tot);
}

typedef struct MockEv {
    IMFMediaEvent iface;
    LONG refs;
    LONG release_calls;
    int raise_on_release;
} MockEv;

static HRESULT STDMETHODCALLTYPE mev_qi(IMFMediaEvent *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFAttributes) || IsEqualIID(r, &IID_IMFMediaEvent)) {
        *o = s; IMFMediaEvent_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mev_addref(IMFMediaEvent *s) { return (ULONG)InterlockedIncrement(&((MockEv *)s)->refs); }
static ULONG STDMETHODCALLTYPE mev_release(IMFMediaEvent *s)
{
    MockEv *m = (MockEv *)s;
    InterlockedIncrement(&m->release_calls);
    LONG r = InterlockedDecrement(&m->refs);
    if (m->raise_on_release) {
        m->raise_on_release = 0;
        RaiseException(EXC_H45_DSE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static IMFMediaEventVtbl g_mev_vtbl = {
    .QueryInterface = mev_qi,
    .AddRef = mev_addref,
    .Release = mev_release,
};
static void init_mev(MockEv *m, int raise_rel)
{
    memset(m, 0, sizeof(*m));
    m->iface.lpVtbl = &g_mev_vtbl;
    m->refs = 1;
    m->raise_on_release = raise_rel;
}
static void call_eq_shutdown(void *arg) { IMFMediaEventQueue_Shutdown((IMFMediaEventQueue *)arg); }

static void test_mfplat_h45(HMODULE hmf)
{
    pfn_MFCreateSample pCreateSample = (pfn_MFCreateSample)(void *)GetProcAddress(hmf, "MFCreateSample");
    pfn_MFCreateMemoryBuffer pCreateMemBuf = (pfn_MFCreateMemoryBuffer)(void *)GetProcAddress(hmf, "MFCreateMemoryBuffer");
    pfn_MFCreateEventQueue pCreateEQ = (pfn_MFCreateEventQueue)(void *)GetProcAddress(hmf, "MFCreateEventQueue");
    CHECK(pCreateSample && pCreateMemBuf && pCreateEQ, "mfplat exports missing");
    if (!pCreateSample || !pCreateMemBuf || !pCreateEQ) return;

    /* 1a. Sample::RemoveAllBuffers nested SEH unwind drain */
    IMFSample *s = NULL;
    CHECK(pCreateSample(&s) == S_OK && s, "MFCreateSample failed");
    MockBuf b[3];
    init_mbuf(&b[0], 0);
    init_mbuf(&b[1], 1);
    init_mbuf(&b[2], 1);
    CHECK(IMFSample_AddBuffer(s, &b[0].iface) == S_OK, "AddBuffer 0");
    CHECK(IMFSample_AddBuffer(s, &b[1].iface) == S_OK, "AddBuffer 1");
    CHECK(IMFSample_AddBuffer(s, &b[2].iface) == S_OK, "AddBuffer 2");
    CHECK(b[0].refs == 2 && b[1].refs == 2 && b[2].refs == 2, "refs after AddBuffer");
    struct seh_node n = {0, 0}, n_in = {0, 0};
    int caught = seh_call_nested(call_remove_all_buffers, s, &n, &n_in);
    CHECK(caught == 1 && (n.code == EXC_H45_DSE || n_in.code == EXC_H45_DSE),
          "RemoveAllBuffers SEH caught=%d out=%#lx in=%#lx", caught, (unsigned long)n.code, (unsigned long)n_in.code);
    CHECK(b[0].refs == 1 && b[1].refs == 1 && b[2].refs == 1,
          "RemoveAllBuffers leaked refs: %ld %ld %ld", b[0].refs, b[1].refs, b[2].refs);
    DWORD cnt = 99;
    CHECK(IMFSample_GetBufferCount(s, &cnt) == S_OK && cnt == 0, "GetBufferCount after RemoveAllBuffers=%lu", (unsigned long)cnt);
    IMFSample_Release(s);

    /* 1b. Sample::GetTotalLength SEH unwind drain with nested SEH in unpin:
     * g[0]->GetCurrentLength clears the sample's buffer list first so snap holds the final UnkBox
     * refs, then raises SEH; snap's drain_unkbox_vec releases g[1] (raising nested SEH) and g[0]. */
    s = NULL;
    CHECK(pCreateSample(&s) == S_OK && s, "MFCreateSample 2");
    MockBuf g[2];
    init_mbuf(&g[0], 0);
    init_mbuf(&g[1], 1);
    g[0].clear_sample_on_getlen = s;
    g[0].raise_on_getlen = 1;
    CHECK(IMFSample_AddBuffer(s, &g[0].iface) == S_OK, "AddBuffer g0");
    CHECK(IMFSample_AddBuffer(s, &g[1].iface) == S_OK, "AddBuffer g1");
    memset(&n, 0, sizeof(n));
    memset(&n_in, 0, sizeof(n_in));
    caught = seh_call_nested(call_get_total_length, s, &n, &n_in);
    CHECK(caught == 1 && (n.code == EXC_H45_DSE || n_in.code == EXC_H45_DSE),
          "GetTotalLength SEH caught=%d out=%#lx in=%#lx", caught, (unsigned long)n.code, (unsigned long)n_in.code);
    /* Both snapshot pins (the final UnkBox refs) must be dropped even though g[1]->Release raised inside unwind */
    CHECK(g[0].refs == 1 && g[1].refs == 1, "GetTotalLength leaked snap pins: %ld %ld", g[0].refs, g[1].refs);
    IMFSample_Release(s);

    /* 1c. Post-AppCall RO *out rollback in ConvertToContiguousBuffer & GetBufferByIndex */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc page");
    if (page) {
        s = NULL;
        CHECK(pCreateSample(&s) == S_OK && s, "MFCreateSample 3");
        MockBuf rb;
        init_mbuf(&rb, 0);
        CHECK(IMFSample_AddBuffer(s, &rb.iface) == S_OK, "AddBuffer rb");
        rb.ro_page_on_addref = page;
        DWORD old = 0;
        VirtualProtect(page, 4096, PAGE_READWRITE, &old);
        HRESULT hr = IMFSample_ConvertToContiguousBuffer(s, (IMFMediaBuffer **)page);
        CHECK(hr == E_POINTER, "ConvertToContiguousBuffer RO *out hr=%#lx", (unsigned long)hr);
        CHECK(rb.refs == 2, "ConvertToContiguousBuffer RO rollback refs=%ld (expected 2)", rb.refs);

        VirtualProtect(page, 4096, PAGE_READWRITE, &old);
        hr = IMFSample_GetBufferByIndex(s, 0, (IMFMediaBuffer **)page);
        CHECK(hr == E_POINTER, "GetBufferByIndex RO *out hr=%#lx", (unsigned long)hr);
        CHECK(rb.refs == 2, "GetBufferByIndex RO rollback refs=%ld (expected 2)", rb.refs);

        rb.ro_page_on_addref = NULL;
        IMFSample_Release(s);
        CHECK(rb.refs == 1, "Sample Release dropped rb refs=%ld", rb.refs);

        /* 1d. MemoryBuffer RO out-pointers -> E_POINTER */
        VirtualProtect(page, 4096, PAGE_READONLY, &old);
        IMFMediaBuffer *mb = NULL;
        CHECK(pCreateMemBuf(64, &mb) == S_OK && mb, "MFCreateMemoryBuffer");
        if (mb) {
            BYTE *p = NULL;
            DWORD d = 0;
            CHECK(IMFMediaBuffer_Lock(mb, (BYTE **)page, NULL, NULL) == E_POINTER, "MemoryBuffer::Lock RO data");
            CHECK(IMFMediaBuffer_Lock(mb, &p, (DWORD *)page, NULL) == E_POINTER, "MemoryBuffer::Lock RO max");
            CHECK(IMFMediaBuffer_Lock(mb, &p, NULL, (DWORD *)page) == E_POINTER, "MemoryBuffer::Lock RO cur");
            CHECK(IMFMediaBuffer_GetCurrentLength(mb, (DWORD *)page) == E_POINTER, "MemoryBuffer::GetCurrentLength RO");
            CHECK(IMFMediaBuffer_GetMaxLength(mb, (DWORD *)page) == E_POINTER, "MemoryBuffer::GetMaxLength RO");
            CHECK(IMFMediaBuffer_GetMaxLength(mb, &d) == S_OK && d == 64, "MemoryBuffer::GetMaxLength valid=%lu", (unsigned long)d);
            IMFMediaBuffer_Release(mb);
        }
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* 1e. EventQueue::Shutdown nested SEH unwind drain */
    IMFMediaEventQueue *eq = NULL;
    CHECK(pCreateEQ(&eq) == S_OK && eq, "MFCreateEventQueue");
    if (eq) {
        MockEv ev[3];
        init_mev(&ev[0], 0);
        init_mev(&ev[1], 1);
        init_mev(&ev[2], 1);
        CHECK(IMFMediaEventQueue_QueueEvent(eq, &ev[0].iface) == S_OK, "QueueEvent 0");
        CHECK(IMFMediaEventQueue_QueueEvent(eq, &ev[1].iface) == S_OK, "QueueEvent 1");
        CHECK(IMFMediaEventQueue_QueueEvent(eq, &ev[2].iface) == S_OK, "QueueEvent 2");
        memset(&n, 0, sizeof(n));
        memset(&n_in, 0, sizeof(n_in));
        caught = seh_call_nested(call_eq_shutdown, eq, &n, &n_in);
        CHECK(caught == 1 && (n.code == EXC_H45_DSE || n_in.code == EXC_H45_DSE),
              "EventQueue::Shutdown SEH caught=%d out=%#lx in=%#lx", caught, (unsigned long)n.code, (unsigned long)n_in.code);
        CHECK(ev[0].refs == 1 && ev[1].refs == 1 && ev[2].refs == 1,
              "EventQueue::Shutdown leaked refs: %ld %ld %ld", ev[0].refs, ev[1].refs, ev[2].refs);
        IMFMediaEventQueue_Release(eq);
    }
}

/* ============================================================================
 * 2. src/mfplay.cpp (H45-DSE-06)
 * ============================================================================ */
typedef struct MFPPlayer MFPPlayer;
typedef struct MFPPlayerVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MFPPlayer *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MFPPlayer *);
    ULONG   (STDMETHODCALLTYPE *Release)(MFPPlayer *);
    HRESULT (STDMETHODCALLTYPE *Play)(MFPPlayer *);
    HRESULT (STDMETHODCALLTYPE *Pause)(MFPPlayer *);
    HRESULT (STDMETHODCALLTYPE *Stop)(MFPPlayer *);
    HRESULT (STDMETHODCALLTYPE *FrameStep)(MFPPlayer *);
    HRESULT (STDMETHODCALLTYPE *SetPosition)(MFPPlayer *, const GUID *, const PROPVARIANT *);
    HRESULT (STDMETHODCALLTYPE *GetPosition)(MFPPlayer *, const GUID *, PROPVARIANT *);
    HRESULT (STDMETHODCALLTYPE *GetDuration)(MFPPlayer *, const GUID *, PROPVARIANT *);
    HRESULT (STDMETHODCALLTYPE *SetRate)(MFPPlayer *, float);
    HRESULT (STDMETHODCALLTYPE *GetRate)(MFPPlayer *, float *);
    HRESULT (STDMETHODCALLTYPE *GetSupportedRates)(MFPPlayer *, BOOL, float *, float *);
    HRESULT (STDMETHODCALLTYPE *GetState)(MFPPlayer *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *CreateMediaItemFromURL)(MFPPlayer *, LPCWSTR, BOOL, DWORD_PTR, void **);
    HRESULT (STDMETHODCALLTYPE *CreateMediaItemFromObject)(MFPPlayer *, IUnknown *, BOOL, DWORD_PTR, void **);
    HRESULT (STDMETHODCALLTYPE *SetMediaItem)(MFPPlayer *, void *);
    HRESULT (STDMETHODCALLTYPE *ClearMediaItem)(MFPPlayer *);
    HRESULT (STDMETHODCALLTYPE *GetMediaItem)(MFPPlayer *, void **);
    HRESULT (STDMETHODCALLTYPE *GetVolume)(MFPPlayer *, float *);
    HRESULT (STDMETHODCALLTYPE *SetVolume)(MFPPlayer *, float);
    HRESULT (STDMETHODCALLTYPE *GetBalance)(MFPPlayer *, float *);
    HRESULT (STDMETHODCALLTYPE *SetBalance)(MFPPlayer *, float);
    HRESULT (STDMETHODCALLTYPE *GetMute)(MFPPlayer *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *SetMute)(MFPPlayer *, BOOL);
    HRESULT (STDMETHODCALLTYPE *GetNativeVideoSize)(MFPPlayer *, SIZE *, SIZE *);
    HRESULT (STDMETHODCALLTYPE *GetIdealVideoSize)(MFPPlayer *, SIZE *, SIZE *);
    HRESULT (STDMETHODCALLTYPE *SetVideoSourceRect)(MFPPlayer *, const void *);
    HRESULT (STDMETHODCALLTYPE *GetVideoSourceRect)(MFPPlayer *, void *);
    HRESULT (STDMETHODCALLTYPE *SetAspectRatioMode)(MFPPlayer *, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetAspectRatioMode)(MFPPlayer *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetVideoWindow)(MFPPlayer *, HWND *);
    HRESULT (STDMETHODCALLTYPE *UpdateVideo)(MFPPlayer *);
    HRESULT (STDMETHODCALLTYPE *SetBorderColor)(MFPPlayer *, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetBorderColor)(MFPPlayer *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *InsertEffect)(MFPPlayer *, IUnknown *, BOOL);
    HRESULT (STDMETHODCALLTYPE *RemoveEffect)(MFPPlayer *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *RemoveAllEffects)(MFPPlayer *);
    HRESULT (STDMETHODCALLTYPE *Shutdown)(MFPPlayer *);
} MFPPlayerVtbl;
struct MFPPlayer { const MFPPlayerVtbl *lpVtbl; };

typedef struct MFPCb MFPCb;
typedef struct MFPCbVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MFPCb *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MFPCb *);
    ULONG   (STDMETHODCALLTYPE *Release)(MFPCb *);
    void    (STDMETHODCALLTYPE *OnMediaPlayerEvent)(MFPCb *, void *);
} MFPCbVtbl;
struct MFPCb {
    const MFPCbVtbl *lpVtbl;
    LONG refs;
};
static HRESULT STDMETHODCALLTYPE mfpcb_qi(MFPCb *s, REFIID r, void **o)
{
    (void)r;
    if (!o) return E_POINTER;
    *o = s; InterlockedIncrement(&s->refs); return S_OK;
}
static ULONG STDMETHODCALLTYPE mfpcb_addref(MFPCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE mfpcb_release(MFPCb *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static void STDMETHODCALLTYPE mfpcb_event(MFPCb *s, void *ev) { (void)s; (void)ev; }
static const MFPCbVtbl g_mfpcb_vtbl = { mfpcb_qi, mfpcb_addref, mfpcb_release, mfpcb_event };

typedef struct MockFx {
    IUnknown iface;
    LONG refs;
    int raise_on_release;
    int unwind_worker_on_release;
    MFPPlayer *release_player_on_release;
} MockFx;
static void worker_exit_land(void) { ExitThread(0); }
static void worker_unwind_exit(void)
{
#ifdef __x86_64__
    jmp_buf jb;
    if (setjmp(jb) == 0) {
        uintptr_t *w = (uintptr_t *)(void *)&jb;
        uintptr_t stack_base = (uintptr_t)__readgsqword(0x08);
        w[0] = 0;                                   /* Frame = 0 -> direct unwind of all frames below StackBase */
        w[2] = ((stack_base - 0x40u) & ~(uintptr_t)0xFu) - 8u; /* Rsp (+0x10), 8 mod 16 at fn entry */
        w[10] = (uintptr_t)worker_exit_land;        /* Rip (+0x50) */
        longjmp(jb, 1);
    }
    ExitThread(0);
#else
    RtlUnwind(NULL, NULL, NULL, NULL);
    ExitThread(0);
#endif
}
static HRESULT STDMETHODCALLTYPE mfx_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; IUnknown_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mfx_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockFx *)s)->refs); }
static ULONG STDMETHODCALLTYPE mfx_release(IUnknown *s)
{
    MockFx *m = (MockFx *)s;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->release_player_on_release) {
        MFPPlayer *pl = m->release_player_on_release;
        m->release_player_on_release = NULL;
        pl->lpVtbl->Release(pl);
    }
    if (m->unwind_worker_on_release) {
        m->unwind_worker_on_release = 0;
        worker_unwind_exit();
    }
    if (m->raise_on_release) {
        m->raise_on_release = 0;
        RaiseException(EXC_H45_DSE, 0, 0, NULL);
    }
    return (ULONG)r;
}

typedef struct WorkerUnwindObj {
    IUnknown iface;
    LONG refs;
    HANDLE ev_entered;
    HANDLE ev_go;
    int do_unwind;
} WorkerUnwindObj;
static HRESULT STDMETHODCALLTYPE wuobj_qi(IUnknown *s, REFIID r, void **o)
{
    WorkerUnwindObj *m = (WorkerUnwindObj *)s;
    (void)r;
    if (o) *o = NULL;
    if (m->do_unwind) {
        m->do_unwind = 0;
        if (m->ev_entered) SetEvent(m->ev_entered);
        if (m->ev_go) WaitForSingleObject(m->ev_go, 5000);
        worker_unwind_exit();
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE wuobj_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((WorkerUnwindObj *)s)->refs); }
static ULONG STDMETHODCALLTYPE wuobj_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((WorkerUnwindObj *)s)->refs); }
static IUnknownVtbl g_wuobj_vtbl = { wuobj_qi, wuobj_addref, wuobj_release };
static IUnknownVtbl g_mfx_vtbl = { mfx_qi, mfx_addref, mfx_release };
static void init_mfx(MockFx *m, int raise_rel, MFPPlayer *rel_pl)
{
    memset(m, 0, sizeof(*m));
    m->iface.lpVtbl = &g_mfx_vtbl;
    m->refs = 1;
    m->raise_on_release = raise_rel;
    m->release_player_on_release = rel_pl;
}

static void call_mfp_remove_all(void *arg) { ((MFPPlayer *)arg)->lpVtbl->RemoveAllEffects((MFPPlayer *)arg); }
static void call_mfp_shutdown(void *arg) { ((MFPPlayer *)arg)->lpVtbl->Shutdown((MFPPlayer *)arg); }

typedef HRESULT (WINAPI *pfn_MFPCreateMediaPlayer)(LPCWSTR, BOOL, DWORD, void *, HWND, MFPPlayer **);

static void test_mfplay_h45(void)
{
    HMODULE hmfp = LoadLibraryA("mfplay.dll");
    CHECK(hmfp != NULL, "LoadLibrary mfplay.dll");
    if (!hmfp) return;
    pfn_MFPCreateMediaPlayer pCreate = (pfn_MFPCreateMediaPlayer)(void *)GetProcAddress(hmfp, "MFPCreateMediaPlayer");
    CHECK(pCreate != NULL, "MFPCreateMediaPlayer export");
    if (!pCreate) return;

    /* 2a. RemoveAllEffects nested SEH unwind drain + Shutdown re-entrant Release + SEH unwind */
    MFPCb cb = { &g_mfpcb_vtbl, 1 };
    MFPPlayer *pl = NULL;
    HRESULT hr = pCreate(NULL, FALSE, 1 /* MFP_OPTION_FREE_THREADED_CALLBACK */, &cb, NULL, &pl);
    CHECK(hr == S_OK && pl, "MFPCreateMediaPlayer hr=%#lx", (unsigned long)hr);
    if (!pl) return;

    MockFx fx[3];
    init_mfx(&fx[0], 0, NULL);
    init_mfx(&fx[1], 1, NULL);
    init_mfx(&fx[2], 1, NULL);
    CHECK(pl->lpVtbl->InsertEffect(pl, &fx[0].iface, TRUE) == S_OK, "InsertEffect 0");
    CHECK(pl->lpVtbl->InsertEffect(pl, &fx[1].iface, TRUE) == S_OK, "InsertEffect 1");
    CHECK(pl->lpVtbl->InsertEffect(pl, &fx[2].iface, TRUE) == S_OK, "InsertEffect 2");
    struct seh_node n = {0, 0}, n_in = {0, 0};
    int caught = seh_call_nested(call_mfp_remove_all, pl, &n, &n_in);
    CHECK(caught == 1 && (n.code == EXC_H45_DSE || n_in.code == EXC_H45_DSE),
          "RemoveAllEffects SEH caught=%d out=%#lx in=%#lx", caught, (unsigned long)n.code, (unsigned long)n_in.code);
    CHECK(fx[0].refs == 1 && fx[1].refs == 1 && fx[2].refs == 1,
          "RemoveAllEffects leaked refs: %ld %ld %ld", fx[0].refs, fx[1].refs, fx[2].refs);

    /* Now insert 2 effects where fx2 re-entrantly drops pl's last app ref AND fx1 raises SEH inside Shutdown */
    MockFx sfx[2];
    init_mfx(&sfx[0], 1, NULL);
    init_mfx(&sfx[1], 0, pl);
    CHECK(pl->lpVtbl->InsertEffect(pl, &sfx[0].iface, TRUE) == S_OK, "InsertEffect s0");
    CHECK(pl->lpVtbl->InsertEffect(pl, &sfx[1].iface, TRUE) == S_OK, "InsertEffect s1");
    memset(&n, 0, sizeof(n));
    memset(&n_in, 0, sizeof(n_in));
    caught = seh_call_nested(call_mfp_shutdown, pl, &n, &n_in);
    CHECK(caught == 1 && (n.code == EXC_H45_DSE || n_in.code == EXC_H45_DSE),
          "MFP::Shutdown SEH caught=%d out=%#lx in=%#lx", caught, (unsigned long)n.code, (unsigned long)n_in.code);
    CHECK(sfx[0].refs == 1 && sfx[1].refs == 1,
          "MFP::Shutdown leaked effect refs: %ld %ld", sfx[0].refs, sfx[1].refs);
    /* Wait briefly for worker thread to exit and release its own ref if any */
    for (int i = 0; i < 100 && cb.refs > 1; i++) Sleep(10);
    CHECK(cb.refs == 1, "MFP::Shutdown leaked callback ref: %ld", cb.refs);

    /* 2b. Clean idle worker Shutdown + Release responsiveness */
    MFPCb cb2 = { &g_mfpcb_vtbl, 1 };
    MFPPlayer *pl2 = NULL;
    hr = pCreate(NULL, FALSE, 1, &cb2, NULL, &pl2);
    CHECK(hr == S_OK && pl2, "MFPCreateMediaPlayer 2 hr=%#lx", (unsigned long)hr);
    if (pl2) {
        CHECK(pl2->lpVtbl->Shutdown(pl2) == S_OK, "MFP2 Shutdown");
        CHECK(pl2->lpVtbl->Release(pl2) == 0, "MFP2 Release");
        for (int i = 0; i < 100 && cb2.refs > 1; i++) Sleep(10);
        CHECK(cb2.refs == 1, "MFP2 cb2 refs=%ld", cb2.refs);
    }

    /* 2c. Double-SEH worker unwind: unwind in worker handle_cmd -> unwind_worker_cleanup
     * -> teardown_session(true) -> guest effect Release() unwinds a second time -> cmds_u
     * MUST still drain queued cmds_ (releasing obj2 BEFORE Shutdown/Release). */
    MFPCb cb3 = { &g_mfpcb_vtbl, 1 };
    MFPPlayer *pl3 = NULL;
    hr = pCreate(NULL, FALSE, 1, &cb3, NULL, &pl3);
    CHECK(hr == S_OK && pl3, "MFPCreateMediaPlayer 3 hr=%#lx", (unsigned long)hr);
    if (pl3) {
        MockFx wfx;
        init_mfx(&wfx, 0, NULL);
        wfx.unwind_worker_on_release = 1;
        CHECK(pl3->lpVtbl->InsertEffect(pl3, &wfx.iface, TRUE) == S_OK, "MFP3 InsertEffect");

        HANDLE ev_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE ev_go = CreateEventA(NULL, TRUE, FALSE, NULL);
        WorkerUnwindObj obj1 = { { &g_wuobj_vtbl }, 1, ev_entered, ev_go, 1 };
        WorkerUnwindObj obj2 = { { &g_wuobj_vtbl }, 1, NULL, NULL, 0 };

        CHECK(pl3->lpVtbl->CreateMediaItemFromObject(pl3, &obj1.iface, FALSE, 0, NULL) == S_OK, "MFP3 queue obj1");
        DWORD wr = WaitForSingleObject(ev_entered, 5000);
        CHECK(wr == WAIT_OBJECT_0, "MFP3 worker entered obj1->QI wr=%lu", (unsigned long)wr);
        CHECK(pl3->lpVtbl->CreateMediaItemFromObject(pl3, &obj2.iface, FALSE, 0, NULL) == S_OK, "MFP3 queue obj2");
        CHECK(obj2.refs == 2, "MFP3 obj2 refs after queue=%ld", obj2.refs);
        SetEvent(ev_go);

        /* Wait for worker double-unwind to drain obj2 via cmds_u BEFORE calling Shutdown/Release */
        for (int i = 0; i < 200 && (obj2.refs > 1 || wfx.refs > 1 || obj1.refs > 1); i++) Sleep(10);
        CHECK(obj1.refs == 1, "MFP3 double-unwind obj1 refs=%ld (expected 1)", obj1.refs);
        CHECK(wfx.refs == 1, "MFP3 double-unwind wfx refs=%ld (expected 1)", wfx.refs);
        CHECK(obj2.refs == 1, "MFP3 double-unwind leaked queued obj2 refs=%ld (expected 1)", obj2.refs);

        CHECK(pl3->lpVtbl->Shutdown(pl3) == S_OK, "MFP3 Shutdown");
        CHECK(pl3->lpVtbl->Release(pl3) == 0, "MFP3 Release");
        for (int i = 0; i < 100 && cb3.refs > 1; i++) Sleep(10);
        CHECK(cb3.refs == 1, "MFP3 cb3 refs=%ld", cb3.refs);
        CloseHandle(ev_entered);
        CloseHandle(ev_go);
    }
}

/* ============================================================================
 * 3. src/dshow_render.cpp (H45-DSE-02)
 * ============================================================================ */
static const GUID kCLSID_DSoundRender = {0x79376820, 0x07d0, 0x11cf, {0xa2,0x4d,0x00,0x20,0xaf,0xd7,0x97,0x67}};
static const GUID kCLSID_AudioRender  = {0xe30629d1, 0x27e5, 0x11ce, {0x87,0x5d,0x00,0x60,0x8c,0xb7,0x80,0x66}};
static const GUID kIID_IBaseFilter    = {0x56a86895, 0x0ad4, 0x11ce, {0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kIID_IMemInputPin   = {0x56a8689d, 0x0ad4, 0x11ce, {0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kIID_IBasicAudio    = {0x56a868b3, 0x0ad4, 0x11ce, {0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kMEDIATYPE_Audio    = {0x73647561, 0x0000, 0x0010, {0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kMEDIASUBTYPE_PCM   = {0x00000001, 0x0000, 0x0010, {0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kFORMAT_WaveFormatEx= {0x05589f81, 0xc356, 0x11ce, {0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a}};

typedef struct MockPin {
    IPin iface;
    LONG refs;
} MockPin;
static HRESULT STDMETHODCALLTYPE mpin_qi(IPin *s, REFIID r, void **o)
{
    (void)r;
    if (!o) return E_POINTER;
    *o = s; InterlockedIncrement(&((MockPin *)s)->refs); return S_OK;
}
static ULONG STDMETHODCALLTYPE mpin_addref(IPin *s) { return (ULONG)InterlockedIncrement(&((MockPin *)s)->refs); }
static ULONG STDMETHODCALLTYPE mpin_release(IPin *s) { return (ULONG)InterlockedDecrement(&((MockPin *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mpin_notimpl(IPin *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mpin_qdir(IPin *s, PIN_DIRECTION *d) { (void)s; if (d) *d = PINDIR_OUTPUT; return S_OK; }
static IPinVtbl g_mpin_vtbl = {
    .QueryInterface = mpin_qi,
    .AddRef = mpin_addref,
    .Release = mpin_release,
    .Connect = (void *)mpin_notimpl,
    .ReceiveConnection = (void *)mpin_notimpl,
    .Disconnect = mpin_notimpl,
    .ConnectedTo = (void *)mpin_notimpl,
    .ConnectionMediaType = (void *)mpin_notimpl,
    .QueryPinInfo = (void *)mpin_notimpl,
    .QueryDirection = mpin_qdir,
    .QueryId = (void *)mpin_notimpl,
    .QueryAccept = (void *)mpin_notimpl,
    .EnumMediaTypes = (void *)mpin_notimpl,
    .QueryInternalConnections = (void *)mpin_notimpl,
    .EndOfStream = mpin_notimpl,
    .BeginFlush = mpin_notimpl,
    .EndFlush = mpin_notimpl,
    .NewSegment = (void *)mpin_notimpl,
};

typedef struct MockSample {
    IMediaSample iface;
    LONG refs;
    BYTE *ptr;
    LONG len;
    LONG actual;
} MockSample;
static HRESULT STDMETHODCALLTYPE msmp_qi(IMediaSample *s, REFIID r, void **o)
{
    (void)r;
    if (!o) return E_POINTER;
    *o = s; InterlockedIncrement(&((MockSample *)s)->refs); return S_OK;
}
static ULONG STDMETHODCALLTYPE msmp_addref(IMediaSample *s) { return (ULONG)InterlockedIncrement(&((MockSample *)s)->refs); }
static ULONG STDMETHODCALLTYPE msmp_release(IMediaSample *s) { return (ULONG)InterlockedDecrement(&((MockSample *)s)->refs); }
static HRESULT STDMETHODCALLTYPE msmp_getptr(IMediaSample *s, BYTE **pp)
{
    if (!pp) return E_POINTER;
    *pp = ((MockSample *)s)->ptr;
    return S_OK;
}
static LONG STDMETHODCALLTYPE msmp_getsize(IMediaSample *s) { return ((MockSample *)s)->len; }
static HRESULT STDMETHODCALLTYPE msmp_gettime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b)
{
    (void)s; (void)a; (void)b;
    return VFW_E_SAMPLE_TIME_NOT_SET;
}
static HRESULT STDMETHODCALLTYPE msmp_settime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE msmp_sync(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE msmp_setsync(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT STDMETHODCALLTYPE msmp_preroll(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE msmp_setpreroll(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static LONG STDMETHODCALLTYPE msmp_getactual(IMediaSample *s) { return ((MockSample *)s)->actual; }
static HRESULT STDMETHODCALLTYPE msmp_setactual(IMediaSample *s, LONG n) { ((MockSample *)s)->actual = n; return S_OK; }
static HRESULT STDMETHODCALLTYPE msmp_getmt(IMediaSample *s, AM_MEDIA_TYPE **pp) { (void)s; if (pp) *pp = NULL; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE msmp_setmt(IMediaSample *s, AM_MEDIA_TYPE *p) { (void)s; (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE msmp_discont(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE msmp_setdiscont(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT STDMETHODCALLTYPE msmp_getmtimes(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT STDMETHODCALLTYPE msmp_setmtimes(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return S_OK; }
static IMediaSampleVtbl g_msmp_vtbl = {
    msmp_qi, msmp_addref, msmp_release, msmp_getptr, msmp_getsize, msmp_gettime, msmp_settime,
    msmp_sync, msmp_setsync, msmp_preroll, msmp_setpreroll, msmp_getactual, msmp_setactual,
    msmp_getmt, msmp_setmt, msmp_discont, msmp_setdiscont, msmp_getmtimes, msmp_setmtimes
};

struct StreamCtx {
    IMemInputPin *mip;
    volatile LONG stop;
    volatile LONG delivered;
    BYTE pcm[4096];
};

static DWORD WINAPI stream_thread(void *arg)
{
    struct StreamCtx *ctx = (struct StreamCtx *)arg;
    MockSample smp = { { &g_msmp_vtbl }, 1, ctx->pcm, (LONG)sizeof(ctx->pcm), (LONG)sizeof(ctx->pcm) };
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        IMemInputPin_Receive(ctx->mip, &smp.iface);
        InterlockedIncrement(&ctx->delivered);
    }
    return 0;
}

static void test_audio_renderer_one(const GUID *clsid, const char *label)
{
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt, "%s CoCreateInstance hr=%#lx", label, (unsigned long)hr);
    if (!flt) return;

    IEnumPins *ep = NULL;
    IPin *pin = NULL;
    ULONG got = 0;
    CHECK(IBaseFilter_EnumPins(flt, &ep) == S_OK && ep, "%s EnumPins", label);
    if (ep) {
        CHECK(IEnumPins_Next(ep, 1, &pin, &got) == S_OK && got == 1 && pin, "%s Next pin", label);
        IEnumPins_Release(ep);
    }
    if (!pin) { IBaseFilter_Release(flt); return; }

    WAVEFORMATEX wf = {0};
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 44100;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 44100 * 4;
    AM_MEDIA_TYPE mt = {0};
    mt.majortype = kMEDIATYPE_Audio;
    mt.subtype = kMEDIASUBTYPE_PCM;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 4;
    mt.formattype = kFORMAT_WaveFormatEx;
    mt.cbFormat = sizeof(wf);
    mt.pbFormat = (BYTE *)&wf;

    MockPin src = { { &g_mpin_vtbl }, 1 };
    hr = IPin_ReceiveConnection(pin, &src.iface, &mt);
    CHECK(hr == S_OK, "%s ReceiveConnection hr=%#lx", label, (unsigned long)hr);

    IMemInputPin *mip = NULL;
    IBasicAudio *ba = NULL;
    CHECK(IPin_QueryInterface(pin, &kIID_IMemInputPin, (void **)&mip) == S_OK && mip, "%s QI IMemInputPin", label);
    CHECK(IBaseFilter_QueryInterface(flt, &kIID_IBasicAudio, (void **)&ba) == S_OK && ba, "%s QI IBasicAudio", label);

    if (hr == S_OK && mip && ba) {
        CHECK(IBaseFilter_Run(flt, 0) == S_OK, "%s Run", label);

        /* Faulting PCM buffer must be absorbed via tt_peek_copy without crashing or deadlocking dev_lock_ */
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(noacc != NULL, "%s VirtualAlloc PAGE_NOACCESS", label);
        if (noacc) {
            MockSample bad = { { &g_msmp_vtbl }, 1, (BYTE *)noacc, 4096, 4096 };
            HRESULT rhr = IMemInputPin_Receive(mip, &bad.iface);
            CHECK(rhr == S_OK, "%s Receive(PAGE_NOACCESS) hr=%#lx", label, (unsigned long)rhr);
            VirtualFree(noacc, 0, MEM_RELEASE);
        }

        /* SuspendThread responsiveness under active streaming: dev_lock_ must never be held across AppCall */
        struct StreamCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.mip = mip;
        HANDLE th = CreateThread(NULL, 0, stream_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "%s CreateThread", label);
        if (th) {
            for (int i = 0; i < 40; i++) {
                Sleep(2);
                DWORD sc = SuspendThread(th);
                CHECK(sc != (DWORD)-1, "%s SuspendThread iter=%d", label, i);
                /* Must acquire dev_lock_ without deadlocking the suspended streaming thread */
                CHECK(IBasicAudio_put_Volume(ba, -(i * 10)) == S_OK, "%s put_Volume under SuspendThread iter=%d", label, i);
                ResumeThread(th);
            }
            InterlockedExchange(&ctx.stop, 1);
            IBaseFilter_Stop(flt);
            DWORD wr = WaitForSingleObject(th, 5000);
            CHECK(wr == WAIT_OBJECT_0, "%s stream thread join wr=%lu", label, (unsigned long)wr);
            CloseHandle(th);
            CHECK(ctx.delivered > 0, "%s delivered=%ld", label, ctx.delivered);
        }

        CHECK(IBaseFilter_Stop(flt) == S_OK, "%s Stop", label);
        CHECK(IPin_Disconnect(pin) == S_OK, "%s Disconnect", label);
    }

    if (ba) IBasicAudio_Release(ba);
    if (mip) IMemInputPin_Release(mip);
    IPin_Release(pin);
    CHECK(IBaseFilter_Release(flt) == 0, "%s final Release", label);
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary mfplat.dll");
    if (hmf) {
        pfn_MFStartup pStart = (pfn_MFStartup)(void *)GetProcAddress(hmf, "MFStartup");
        pfn_MFShutdown pShut = (pfn_MFShutdown)(void *)GetProcAddress(hmf, "MFShutdown");
        CHECK(pStart && pShut, "MFStartup/MFShutdown");
        if (pStart && pShut) {
            CHECK(pStart(0x00020070u /* MF_VERSION */, 0) == S_OK, "MFStartup");
            test_mfplat_h45(hmf);
            test_mfplay_h45();
            pShut();
        }
    }
    test_audio_renderer_one(&kCLSID_DSoundRender, "DSoundRender");
    test_audio_renderer_one(&kCLSID_AudioRender, "AudioRender");
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H45_P1_DSH_MF_DSE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H45_P1_DSH_MF_DSE_1440 OK\n");
    return 0;
}
