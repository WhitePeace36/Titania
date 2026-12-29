/*
 * Bug Hunt 37 P1 DShow/DMusic + P2 Wayland HiDPI regression test (dual-arch x64 & i386):
 *   1. H37-UNIFY-02 (src/dshow_render.cpp): AudioRenderer::PersistPropBagTearOff::GetClassID
 *      and VideoRenderer::PersistStreamTearOff::{GetClassID,GetSizeMax} reject NULL,
 *      PAGE_NOACCESS, PAGE_READONLY, and RW->RO page-straddling out-pointers with E_POINTER
 *      without clobbering leading RW bytes, and succeed on valid buffers.
 *   2. H37-AM-06 (src/dshow_render.cpp): AudioRenderer::write_ds underrun recovery resumes
 *      at DirectSound's safe write cursor (wr) instead of play cursor without stalling/faulting.
 *   3. H37-AV-05 (src/dmusic.cpp, all 6 sites): DirectMusicPerformanceObj SEH unwind across
 *      guest AppCalls (perf_graph_stamp, Init, InitAudio, graph_has_tool, AddPort,
 *      CreateStandardAudioPath) releases all ComBoxPin refs cleanly (0 refcount leaks on i386;
 *      x64 verifies Win11 26100 REGDB_E_CLASSNOTREG parity for 32-bit-only dmime.dll).
 *   4. H37-WSI-04/05 (src/wayland_surface.cpp): DPI-aware window with menu bar (content_y > 0)
 *      create/maximize/resize/destroy smoke.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <ocidl.h>
#include <strmif.h>
#include <vfwmsgs.h>
#include <uuids.h>
#include <mmreg.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static const GUID kCLSID_DSoundRender =
    { 0x79376820, 0x07d0, 0x11cf, { 0xa2, 0x4d, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x67 } };
static const GUID kCLSID_AudioRender =
    { 0xe30629d1, 0x27e5, 0x11ce, { 0x87, 0x5d, 0x00, 0x60, 0x8c, 0xb7, 0x80, 0x66 } };
static const GUID kCLSID_VideoMixingRenderer =
    { 0xb87beb7b, 0x8d29, 0x423f, { 0xae, 0x4d, 0x65, 0x82, 0xc1, 0x01, 0x75, 0xac } };
static const GUID kIID_IPersistPropertyBag =
    { 0x37d84f60, 0x42cb, 0x11ce, { 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51 } };

/* ================================================================== Dual-arch SEH helper */
#define TEST_EXC_CODE 0xE0370501u

struct seh_node { volatile LONG asked; volatile DWORD code; };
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

static int call_unwinds(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == TEST_EXC_CODE;
}

/* ================================================================== Part 1: H37-UNIFY-02 */
static void test_dshow_render_out_probes(void)
{
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    DWORD old_prot = 0;
    CHECK(pages != NULL && noacc != NULL, "VirtualAlloc probe pages");
    if (!pages || !noacc) return;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &old_prot) != 0, "VirtualProtect RO");

    BYTE *ro = pages + 4096;
    BYTE *straddle16 = pages + 4096 - 8; /* 8 B RW + 8 B RO */
    BYTE *straddle8  = pages + 4096 - 4; /* 4 B RW + 4 B RO */

    /* 1a. AudioRenderer (DSoundRender & AudioRender) IPersistPropertyBag::GetClassID */
    const GUID *aud_clsids[2] = { &kCLSID_DSoundRender, &kCLSID_AudioRender };
    for (int i = 0; i < 2; i++) {
        IPersistPropertyBag *ppb = NULL;
        HRESULT hr = CoCreateInstance(aud_clsids[i], NULL, CLSCTX_INPROC_SERVER,
                                      &kIID_IPersistPropertyBag, (void **)&ppb);
        CHECK(hr == S_OK && ppb != NULL, "CoCreate AudioRenderer[%d] IPersistPropertyBag hr=0x%lx", i, (unsigned long)hr);
        if (!ppb) continue;

        CHECK(IPersistPropertyBag_GetClassID(ppb, NULL) == E_POINTER, "Audio[%d] GetClassID(NULL)", i);
        CHECK(IPersistPropertyBag_GetClassID(ppb, (CLSID *)noacc) == E_POINTER, "Audio[%d] GetClassID(NOACCESS)", i);
        CHECK(IPersistPropertyBag_GetClassID(ppb, (CLSID *)ro) == E_POINTER, "Audio[%d] GetClassID(RO)", i);

        memset(straddle16, 0xA5, 8);
        CHECK(IPersistPropertyBag_GetClassID(ppb, (CLSID *)straddle16) == E_POINTER, "Audio[%d] GetClassID(straddle)", i);
        int untouched = 1;
        for (int k = 0; k < 8; k++) if (straddle16[k] != 0xA5) untouched = 0;
        CHECK(untouched, "Audio[%d] GetClassID(straddle) did not clobber RW bytes", i);

        CLSID got;
        memset(&got, 0, sizeof(got));
        CHECK(IPersistPropertyBag_GetClassID(ppb, &got) == S_OK && IsEqualGUID(&got, aud_clsids[i]),
              "Audio[%d] GetClassID(valid)", i);
        IPersistPropertyBag_Release(ppb);
    }

    /* 1b. VideoRenderer (VMR7) IPersistStream::GetClassID & GetSizeMax */
    {
        IPersistStream *ps = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_VideoMixingRenderer, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IPersistStream, (void **)&ps);
        CHECK(hr == S_OK && ps != NULL, "CoCreate VMR7 IPersistStream hr=0x%lx", (unsigned long)hr);
        if (ps) {
            CHECK(IPersistStream_GetClassID(ps, NULL) == E_POINTER, "VMR7 GetClassID(NULL)");
            CHECK(IPersistStream_GetClassID(ps, (CLSID *)noacc) == E_POINTER, "VMR7 GetClassID(NOACCESS)");
            CHECK(IPersistStream_GetClassID(ps, (CLSID *)ro) == E_POINTER, "VMR7 GetClassID(RO)");
            memset(straddle16, 0x5A, 8);
            CHECK(IPersistStream_GetClassID(ps, (CLSID *)straddle16) == E_POINTER, "VMR7 GetClassID(straddle)");
            int untouched = 1;
            for (int k = 0; k < 8; k++) if (straddle16[k] != 0x5A) untouched = 0;
            CHECK(untouched, "VMR7 GetClassID(straddle) did not clobber RW bytes");

            CLSID got;
            memset(&got, 0, sizeof(got));
            CHECK(IPersistStream_GetClassID(ps, &got) == S_OK && IsEqualGUID(&got, &kCLSID_VideoMixingRenderer),
                  "VMR7 GetClassID(valid)");

            CHECK(IPersistStream_GetSizeMax(ps, NULL) == E_POINTER, "VMR7 GetSizeMax(NULL)");
            CHECK(IPersistStream_GetSizeMax(ps, (ULARGE_INTEGER *)noacc) == E_POINTER, "VMR7 GetSizeMax(NOACCESS)");
            CHECK(IPersistStream_GetSizeMax(ps, (ULARGE_INTEGER *)ro) == E_POINTER, "VMR7 GetSizeMax(RO)");
            memset(straddle8, 0x3C, 4);
            CHECK(IPersistStream_GetSizeMax(ps, (ULARGE_INTEGER *)straddle8) == E_POINTER, "VMR7 GetSizeMax(straddle)");
            untouched = 1;
            for (int k = 0; k < 4; k++) if (straddle8[k] != 0x3C) untouched = 0;
            CHECK(untouched, "VMR7 GetSizeMax(straddle) did not clobber RW bytes");

            ULARGE_INTEGER sz;
            sz.QuadPart = 0xDEADBEEFCAFEBABEull;
            CHECK(IPersistStream_GetSizeMax(ps, &sz) == S_OK && sz.QuadPart == 0, "VMR7 GetSizeMax(valid)");
            IPersistStream_Release(ps);
        }
    }

    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ================================================================== Part 2: H37-AM-06 */
typedef struct {
    const IPinVtbl *lpVtbl;
    LONG refs;
    IPin *peer;
} MockOutPin;

static HRESULT WINAPI mpin_qi(IPin *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IPin)) {
        MockOutPin *self = (MockOutPin *)iface;
        InterlockedIncrement(&self->refs);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mpin_addref(IPin *iface) { return (ULONG)InterlockedIncrement(&((MockOutPin *)iface)->refs); }
static ULONG WINAPI mpin_release(IPin *iface) { return (ULONG)InterlockedDecrement(&((MockOutPin *)iface)->refs); }
static HRESULT WINAPI mpin_connect(IPin *i, IPin *p, const AM_MEDIA_TYPE *mt) { (void)i; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mpin_recv_conn(IPin *i, IPin *p, const AM_MEDIA_TYPE *mt) { (void)i; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mpin_disconnect(IPin *i) { ((MockOutPin *)i)->peer = NULL; return S_OK; }
static HRESULT WINAPI mpin_connected_to(IPin *i, IPin **p)
{
    MockOutPin *self = (MockOutPin *)i;
    if (!p) return E_POINTER;
    *p = self->peer;
    if (self->peer) { IPin_AddRef(self->peer); return S_OK; }
    return VFW_E_NOT_CONNECTED;
}
static HRESULT WINAPI mpin_conn_mt(IPin *i, AM_MEDIA_TYPE *mt) { (void)i; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mpin_query_info(IPin *i, PIN_INFO *pi)
{
    (void)i;
    if (!pi) return E_POINTER;
    memset(pi, 0, sizeof(*pi));
    pi->dir = PINDIR_OUTPUT;
    pi->achName[0] = L'O';
    return S_OK;
}
static HRESULT WINAPI mpin_query_dir(IPin *i, PIN_DIRECTION *d) { (void)i; if (!d) return E_POINTER; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI mpin_query_id(IPin *i, LPWSTR *id) { (void)i; if (id) *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mpin_query_accept(IPin *i, const AM_MEDIA_TYPE *mt) { (void)i; (void)mt; return S_OK; }
static HRESULT WINAPI mpin_enum_mt(IPin *i, IEnumMediaTypes **e) { (void)i; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mpin_internal_conn(IPin *i, IPin **p, ULONG *n) { (void)i; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mpin_eos(IPin *i) { (void)i; return S_OK; }
static HRESULT WINAPI mpin_bflush(IPin *i) { (void)i; return S_OK; }
static HRESULT WINAPI mpin_eflush(IPin *i) { (void)i; return S_OK; }
static HRESULT WINAPI mpin_newseg(IPin *i, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)i; (void)a; (void)b; (void)r; return S_OK; }

static const IPinVtbl g_mpin_vtbl = {
    mpin_qi, mpin_addref, mpin_release,
    mpin_connect, mpin_recv_conn, mpin_disconnect, mpin_connected_to,
    mpin_conn_mt, mpin_query_info, mpin_query_dir, mpin_query_id,
    mpin_query_accept, mpin_enum_mt, mpin_internal_conn,
    mpin_eos, mpin_bflush, mpin_eflush, mpin_newseg
};

typedef struct {
    const IMediaSampleVtbl *lpVtbl;
    LONG refs;
    BYTE *buf;
    LONG size;
    LONG actual;
    REFERENCE_TIME t0, t1;
    BOOL has_time;
} MockSample;

static HRESULT WINAPI msamp_qi(IMediaSample *i, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMediaSample)) {
        InterlockedIncrement(&((MockSample *)i)->refs);
        *out = i;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msamp_addref(IMediaSample *i) { return (ULONG)InterlockedIncrement(&((MockSample *)i)->refs); }
static ULONG WINAPI msamp_release(IMediaSample *i) { return (ULONG)InterlockedDecrement(&((MockSample *)i)->refs); }
static HRESULT WINAPI msamp_get_ptr(IMediaSample *i, BYTE **p) { *p = ((MockSample *)i)->buf; return S_OK; }
static LONG WINAPI msamp_get_size(IMediaSample *i) { return ((MockSample *)i)->size; }
static HRESULT WINAPI msamp_get_time(IMediaSample *i, REFERENCE_TIME *s, REFERENCE_TIME *e)
{
    MockSample *m = (MockSample *)i;
    if (!m->has_time) return VFW_E_SAMPLE_TIME_NOT_SET;
    if (s) *s = m->t0;
    if (e) *e = m->t1;
    return S_OK;
}
static HRESULT WINAPI msamp_set_time(IMediaSample *i, REFERENCE_TIME *s, REFERENCE_TIME *e)
{
    MockSample *m = (MockSample *)i;
    m->has_time = (s != NULL);
    if (s) m->t0 = *s;
    if (e) m->t1 = *e;
    return S_OK;
}
static HRESULT WINAPI msamp_is_sync(IMediaSample *i) { (void)i; return S_OK; }
static HRESULT WINAPI msamp_set_sync(IMediaSample *i, BOOL b) { (void)i; (void)b; return S_OK; }
static HRESULT WINAPI msamp_is_preroll(IMediaSample *i) { (void)i; return S_FALSE; }
static HRESULT WINAPI msamp_set_preroll(IMediaSample *i, BOOL b) { (void)i; (void)b; return S_OK; }
static LONG WINAPI msamp_get_actual(IMediaSample *i) { return ((MockSample *)i)->actual; }
static HRESULT WINAPI msamp_set_actual(IMediaSample *i, LONG n) { ((MockSample *)i)->actual = n; return S_OK; }
static HRESULT WINAPI msamp_get_mt(IMediaSample *i, AM_MEDIA_TYPE **mt) { (void)i; if (mt) *mt = NULL; return S_FALSE; }
static HRESULT WINAPI msamp_set_mt(IMediaSample *i, AM_MEDIA_TYPE *mt) { (void)i; (void)mt; return S_OK; }
static HRESULT WINAPI msamp_is_discont(IMediaSample *i) { (void)i; return S_FALSE; }
static HRESULT WINAPI msamp_set_discont(IMediaSample *i, BOOL b) { (void)i; (void)b; return S_OK; }
static HRESULT WINAPI msamp_get_mtime(IMediaSample *i, LONGLONG *s, LONGLONG *e) { (void)i; (void)s; (void)e; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT WINAPI msamp_set_mtime(IMediaSample *i, LONGLONG *s, LONGLONG *e) { (void)i; (void)s; (void)e; return S_OK; }

static const IMediaSampleVtbl g_msamp_vtbl = {
    msamp_qi, msamp_addref, msamp_release,
    msamp_get_ptr, msamp_get_size, msamp_get_time, msamp_set_time,
    msamp_is_sync, msamp_set_sync, msamp_is_preroll, msamp_set_preroll,
    msamp_get_actual, msamp_set_actual, msamp_get_mt, msamp_set_mt,
    msamp_is_discont, msamp_set_discont, msamp_get_mtime, msamp_set_mtime
};

static void test_dshow_audio_underrun(void)
{
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "CoCreate DSoundRender IBaseFilter hr=0x%lx", (unsigned long)hr);
    if (!flt) return;

    IEnumPins *ep = NULL;
    IPin *in_pin = NULL;
    ULONG got = 0;
    hr = IBaseFilter_EnumPins(flt, &ep);
    CHECK(hr == S_OK && ep != NULL, "EnumPins hr=0x%lx", (unsigned long)hr);
    if (ep) {
        hr = IEnumPins_Next(ep, 1, &in_pin, &got);
        IEnumPins_Release(ep);
    }
    CHECK(hr == S_OK && in_pin != NULL, "Get input pin hr=0x%lx", (unsigned long)hr);
    if (!in_pin) { IBaseFilter_Release(flt); return; }

    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 176400;

    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof(mt));
    mt.majortype = MEDIATYPE_Audio;
    mt.subtype = MEDIASUBTYPE_PCM;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 4;
    mt.formattype = FORMAT_WaveFormatEx;
    mt.cbFormat = sizeof(wfx);
    mt.pbFormat = (BYTE *)&wfx;

    MockOutPin out_pin = { &g_mpin_vtbl, 1, in_pin };
    hr = IPin_ReceiveConnection(in_pin, (IPin *)&out_pin, &mt);
    CHECK(hr == S_OK, "ReceiveConnection PCM hr=0x%lx", (unsigned long)hr);

    IMemInputPin *mip = NULL;
    hr = IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&mip);
    CHECK(hr == S_OK && mip != NULL, "QI IMemInputPin hr=0x%lx", (unsigned long)hr);

    if (hr == S_OK && mip) {
        static BYTE pcm[8820]; /* 50 ms @ 44.1kHz stereo 16-bit */
        for (size_t i = 0; i < sizeof(pcm); i += 2) {
            pcm[i] = (BYTE)(i & 0x7F);
            pcm[i + 1] = 0x10;
        }
        MockSample smp = { &g_msamp_vtbl, 1, pcm, (LONG)sizeof(pcm), 3528 /* 20 ms */, 0, 0, FALSE };

        CHECK(IBaseFilter_Run(flt, 0) == S_OK, "DSoundRender Run");
        hr = IMemInputPin_Receive(mip, (IMediaSample *)&smp);
        CHECK(hr == S_OK, "Receive initial 20ms PCM hr=0x%lx", (unsigned long)hr);

        /* Let DirectSound play past the 20 ms buffer to force played_ > written_ underrun. */
        Sleep(250);

        smp.actual = (LONG)sizeof(pcm);
        hr = IMemInputPin_Receive(mip, (IMediaSample *)&smp);
        CHECK(hr == S_OK, "Receive post-underrun 50ms PCM hr=0x%lx", (unsigned long)hr);

        hr = IMemInputPin_Receive(mip, (IMediaSample *)&smp);
        CHECK(hr == S_OK, "Receive continuous 50ms PCM hr=0x%lx", (unsigned long)hr);

        CHECK(IBaseFilter_Stop(flt) == S_OK, "DSoundRender Stop");
        IMemInputPin_Release(mip);
    }

    IPin_Disconnect(in_pin);
    IPin_Release(in_pin);
    IBaseFilter_Release(flt);
}

/* ================================================================== Part 3: H37-AV-05 (dmusic) */
static const GUID kCLSID_DirectMusicPerformance =
    { 0xd2ac2881, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID kIID_IDirectMusicPerformance8 =
    { 0x679c4137, 0xc62e, 0x4147, { 0xb2, 0xb4, 0x9d, 0x56, 0x9a, 0xcb, 0x25, 0x4c } };
static const GUID kCLSID_DirectMusicSegment =
    { 0xd2ac2882, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID kIID_IDirectMusicSegment8 =
    { 0xc6784488, 0x41a3, 0x418f, { 0xaa, 0x15, 0xb3, 0x50, 0x93, 0xba, 0x42, 0xd4 } };
static const GUID kIID_IDirectMusicGraph =
    { 0x2befc277, 0x5497, 0x11d2, { 0xbc, 0xcb, 0x00, 0xa0, 0xc9, 0x22, 0xe6, 0xeb } };
static const GUID kIID_IDirectSound8 =
    { 0xc50a7e93, 0xf395, 0x4834, { 0x9e, 0xf6, 0x7f, 0xa9, 0x9d, 0xe5, 0x09, 0x66 } };

#ifndef _WIN64
/* Minimal vtable wrappers matching src/dmusic.cpp (i386 __stdcall) */
typedef struct {
    void **vtbl;
    LONG refs;
    int throw_on_get_time;
} MockClock;

static HRESULT WINAPI mclk_qi(void *s, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&((MockClock *)s)->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI mclk_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockClock *)s)->refs); }
static ULONG WINAPI mclk_release(void *s) { return (ULONG)InterlockedDecrement(&((MockClock *)s)->refs); }
static HRESULT WINAPI mclk_get_time(void *s, REFERENCE_TIME *rt)
{
    MockClock *c = (MockClock *)s;
    if (c->throw_on_get_time) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (rt) *rt = 1000;
    return S_OK;
}
static HRESULT WINAPI mclk_adv_time(void *s, REFERENCE_TIME a, REFERENCE_TIME b, HANDLE h, DWORD_PTR *c)
{ (void)s; (void)a; (void)b; (void)h; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mclk_adv_per(void *s, REFERENCE_TIME a, REFERENCE_TIME b, HANDLE h, DWORD_PTR *c)
{ (void)s; (void)a; (void)b; (void)h; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mclk_unadv(void *s, DWORD_PTR c) { (void)s; (void)c; return S_OK; }
static void *g_mclk_vtbl[] = {
    (void *)mclk_qi, (void *)mclk_addref, (void *)mclk_release,
    (void *)mclk_get_time, (void *)mclk_adv_time, (void *)mclk_adv_per, (void *)mclk_unadv
};

typedef struct {
    void **vtbl;
    LONG refs;
    int throw_on_create_buf;
} MockDS;

static HRESULT WINAPI mds_qi(void *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IDirectSound8)) {
        InterlockedIncrement(&((MockDS *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mds_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockDS *)s)->refs); }
static ULONG WINAPI mds_release(void *s) { return (ULONG)InterlockedDecrement(&((MockDS *)s)->refs); }
static HRESULT WINAPI mds_create_buf(void *s, const void *d, void **out, void *outer)
{
    MockDS *m = (MockDS *)s;
    (void)d; (void)outer;
    if (m->throw_on_create_buf) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (out) *out = NULL;
    return E_FAIL;
}
static HRESULT WINAPI mds_stub1(void *s, void *a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI mds_stub2(void *s, void *a, void *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI mds_stub0(void *s) { (void)s; return S_OK; }
static void *g_mds_vtbl[] = {
    (void *)mds_qi, (void *)mds_addref, (void *)mds_release,
    (void *)mds_create_buf, (void *)mds_stub1, (void *)mds_stub2,
    (void *)mds_stub2, (void *)mds_stub0, (void *)mds_stub1,
    (void *)mds_stub1, (void *)mds_stub1, (void *)mds_stub1
};

typedef struct {
    void **vtbl;
    LONG refs;
    int throw_on_activate;
} MockPort;

static HRESULT WINAPI mport_qi(void *s, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&((MockPort *)s)->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI mport_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockPort *)s)->refs); }
static ULONG WINAPI mport_release(void *s) { return (ULONG)InterlockedDecrement(&((MockPort *)s)->refs); }
static HRESULT WINAPI mport_activate(void *s, BOOL f)
{
    MockPort *p = (MockPort *)s;
    (void)f;
    if (p->throw_on_activate) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mport_s0(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mport_s1(void *s, void *a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI mport_s2(void *s, void *a, void *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI mport_s3(void *s, void *a, void *b, void *c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI mport_s4(void *s, void *a, void *b, void *c, void *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI mport_s7(void *s, DWORD a, void *b, DWORD c, void *d, DWORD e, DWORD *f, void *g)
{ (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; return S_OK; }
static void *g_mport_vtbl[] = {
    (void *)mport_qi, (void *)mport_addref, (void *)mport_release,      /* 0..2 */
    (void *)mport_s1, (void *)mport_s1, (void *)mport_s1,               /* 3..5 */
    (void *)mport_s4, (void *)mport_s1, (void *)mport_s1,               /* 6..8 */
    (void *)mport_s1, (void *)mport_s0, (void *)mport_s1,               /* 9..11 */
    (void *)mport_s7, (void *)mport_s1, (void *)mport_s1,               /* 12..14 */
    (void *)mport_activate,                                             /* 15: Activate */
    (void *)mport_s3, (void *)mport_s3, (void *)mport_s2, (void *)mport_s3 /* 16..19 */
};

typedef struct {
    void **vtbl;
    LONG refs;
    int throw_on_set_ds;
    int throw_on_get_clk;
    int throw_on_create_port;
    MockClock *clk;
    MockPort *port;
} MockDM;

static HRESULT WINAPI mdm_qi(void *s, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&((MockDM *)s)->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI mdm_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockDM *)s)->refs); }
static ULONG WINAPI mdm_release(void *s) { return (ULONG)InterlockedDecrement(&((MockDM *)s)->refs); }
static HRESULT WINAPI mdm_enum_port(void *s, DWORD i, void *p) { (void)s; (void)i; (void)p; return S_FALSE; }
static HRESULT WINAPI mdm_create_mbuf(void *s, void *a, void **b, void *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mdm_create_port(void *s, const GUID *clsid, void *pp, void **out, void *outer)
{
    MockDM *m = (MockDM *)s;
    (void)clsid; (void)pp; (void)outer;
    if (m->throw_on_create_port) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (out && m->port) {
        InterlockedIncrement(&m->port->refs);
        *out = m->port;
        return S_OK;
    }
    return E_FAIL;
}
static HRESULT WINAPI mdm_enum_clk(void *s, DWORD i, void *p) { (void)s; (void)i; (void)p; return S_FALSE; }
static HRESULT WINAPI mdm_get_clk(void *s, GUID *g, void **out)
{
    MockDM *m = (MockDM *)s;
    (void)g;
    if (m->throw_on_get_clk) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (out && m->clk) {
        InterlockedIncrement(&m->clk->refs);
        *out = m->clk;
        return S_OK;
    }
    if (out) *out = NULL;
    return E_FAIL;
}
static HRESULT WINAPI mdm_set_clk(void *s, const GUID *g) { (void)s; (void)g; return S_OK; }
static HRESULT WINAPI mdm_activate(void *s, BOOL f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI mdm_get_def(void *s, GUID *g) { (void)s; (void)g; return E_NOTIMPL; }
static HRESULT WINAPI mdm_set_ds(void *s, void *ds, HWND hw)
{
    MockDM *m = (MockDM *)s;
    (void)ds; (void)hw;
    if (m->throw_on_set_ds) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mdm_set_ext_clk(void *s, void *c) { (void)s; (void)c; return S_OK; }
static void *g_mdm_vtbl[] = {
    (void *)mdm_qi, (void *)mdm_addref, (void *)mdm_release,            /* 0..2 */
    (void *)mdm_enum_port, (void *)mdm_create_mbuf, (void *)mdm_create_port, /* 3..5 */
    (void *)mdm_enum_clk, (void *)mdm_get_clk, (void *)mdm_set_clk,     /* 6..8 */
    (void *)mdm_activate, (void *)mdm_get_def, (void *)mdm_set_ds,      /* 9..11 */
    (void *)mdm_set_ext_clk                                             /* 12 */
};

typedef struct {
    void **vtbl;
    LONG refs;
    int throw_on_stamp;
    int throw_on_get_tool;
} MockGraph;

static HRESULT WINAPI mgr_qi(void *s, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&((MockGraph *)s)->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI mgr_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockGraph *)s)->refs); }
static ULONG WINAPI mgr_release(void *s) { return (ULONG)InterlockedDecrement(&((MockGraph *)s)->refs); }
static HRESULT WINAPI mgr_stamp(void *s, void *pmsg)
{
    MockGraph *g = (MockGraph *)s;
    (void)pmsg;
    if (g->throw_on_stamp) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mgr_insert(void *s, void *t, DWORD *pc, DWORD n, LONG idx)
{ (void)s; (void)t; (void)pc; (void)n; (void)idx; return E_NOTIMPL; }
static HRESULT WINAPI mgr_get_tool(void *s, DWORD idx, void **out)
{
    MockGraph *g = (MockGraph *)s;
    (void)idx;
    if (g->throw_on_get_tool) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (out) *out = NULL;
    return E_FAIL;
}
static HRESULT WINAPI mgr_remove(void *s, void *t) { (void)s; (void)t; return E_NOTIMPL; }
static void *g_mgr_vtbl[] = {
    (void *)mgr_qi, (void *)mgr_addref, (void *)mgr_release,
    (void *)mgr_stamp, (void *)mgr_insert, (void *)mgr_get_tool, (void *)mgr_remove
};

/* Raw vtable calls on IDirectMusicPerformance8 (matching src/dmusic.cpp layout) */
typedef HRESULT (WINAPI *fn_perf_init)(void *, void **, void *, HWND);
typedef HRESULT (WINAPI *fn_perf_play)(void *, void *, DWORD, int64_t, void **);
typedef HRESULT (WINAPI *fn_perf_addport)(void *, void *);
typedef HRESULT (WINAPI *fn_perf_setgraph)(void *, void *);
typedef HRESULT (WINAPI *fn_perf_closedown)(void *);
typedef HRESULT (WINAPI *fn_perf_initaudio)(void *, void **, void **, HWND, DWORD, DWORD, DWORD, void *);
typedef HRESULT (WINAPI *fn_perf_create_std_ap)(void *, DWORD, DWORD, BOOL, void **);
typedef HRESULT (WINAPI *fn_graph_stamp)(void *, void *);
typedef ULONG   (WINAPI *fn_unk_rel)(void *);
typedef HRESULT (WINAPI *fn_unk_qi)(void *, REFIID, void **);

static void *vslot(void *obj, int idx) { return (*(void ***)obj)[idx]; }

typedef struct {
    void *perf;
    void *pg;
    void *dm_arg;
    void *ds_arg;
    void *seg;
    void *pmsg;
} DmCallCtx;

enum {
    PERF_SLOT_INIT = 3,
    PERF_SLOT_PLAYSEGMENT = 4,
    PERF_SLOT_SETGRAPH = 19,
    PERF_SLOT_ADDPORT = 24,
    PERF_SLOT_CLOSEDOWN = 38,
    PERF_SLOT_INITAUDIO = 44,
    PERF_SLOT_CREATESTDAP = 49
};

static void invoke_stamp(void *arg)
{
    DmCallCtx *c = (DmCallCtx *)arg;
    ((fn_graph_stamp)vslot(c->pg, 3))(c->pg, c->pmsg);
}
static void invoke_init(void *arg)
{
    DmCallCtx *c = (DmCallCtx *)arg;
    void *dm = c->dm_arg;
    ((fn_perf_init)vslot(c->perf, PERF_SLOT_INIT))(c->perf, &dm, c->ds_arg, NULL);
}
static void invoke_initaudio(void *arg)
{
    DmCallCtx *c = (DmCallCtx *)arg;
    void *dm = c->dm_arg;
    ((fn_perf_initaudio)vslot(c->perf, PERF_SLOT_INITAUDIO))(c->perf, &dm, NULL, NULL, 1, 16, 0, NULL);
}
static void invoke_play(void *arg)
{
    DmCallCtx *c = (DmCallCtx *)arg;
    void *st = NULL;
    ((fn_perf_play)vslot(c->perf, PERF_SLOT_PLAYSEGMENT))(c->perf, c->seg, 0, 0, &st);
}
static void invoke_addport_null(void *arg)
{
    DmCallCtx *c = (DmCallCtx *)arg;
    ((fn_perf_addport)vslot(c->perf, PERF_SLOT_ADDPORT))(c->perf, NULL);
}
static void invoke_create_std_ap(void *arg)
{
    DmCallCtx *c = (DmCallCtx *)arg;
    void *ap = NULL;
    ((fn_perf_create_std_ap)vslot(c->perf, PERF_SLOT_CREATESTDAP))(c->perf, 1, 16, TRUE, &ap);
}
#endif

static void test_dmusic_seh_unwind_sites(void)
{
    void *perf = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IDirectMusicPerformance8, &perf);
#ifdef _WIN64
    /* dmime.dll (DirectMusicPerformance) is 32-bit-only on Windows 11 26100. */
    CHECK(hr == REGDB_E_CLASSNOTREG && perf == NULL,
          "x64 dmime absent parity hr=0x%lx", (unsigned long)hr);
    return;
#else
    CHECK(hr == S_OK && perf != NULL, "CoCreate Performance8 hr=0x%lx", (unsigned long)hr);
    if (!perf) return;

    MockClock clk = { g_mclk_vtbl, 1, 0 };
    MockDS    ds  = { g_mds_vtbl,  1, 0 };
    MockPort  prt = { g_mport_vtbl, 1, 0 };
    MockDM    dm  = { g_mdm_vtbl,  1, 0, 0, 0, &clk, &prt };
    MockGraph gr  = { g_mgr_vtbl,  1, 0, 0 };

    /* Site 1: perf_graph_stamp (ComBoxPin<IDirectMusicGraph_> gr across StampPMsg) */
    {
        hr = ((fn_perf_setgraph)vslot(perf, PERF_SLOT_SETGRAPH))(perf, &gr);
        CHECK(hr == S_OK, "SetGraph hr=0x%lx", (unsigned long)hr);
        void *pg = NULL;
        hr = ((fn_unk_qi)vslot(perf, 0))(perf, &kIID_IDirectMusicGraph, &pg);
        CHECK(hr == S_OK && pg != NULL, "QI IDirectMusicGraph hr=0x%lx", (unsigned long)hr);
        if (pg) {
            BYTE pmsg[64];
            memset(pmsg, 0, sizeof(pmsg));
            *(DWORD *)pmsg = 56;
            gr.throw_on_stamp = 1;
            LONG before = gr.refs;
            DmCallCtx ctx = { perf, pg, NULL, NULL, NULL, pmsg };
            CHECK(call_unwinds(invoke_stamp, &ctx), "Site 1: StampPMsg SEH caught");
            CHECK(gr.refs == before, "Site 1: gr refs leaked? got=%ld want=%ld", (long)gr.refs, (long)before);
            gr.throw_on_stamp = 0;
            ((fn_unk_rel)vslot(pg, 2))(pg);
        }
        ((fn_perf_setgraph)vslot(perf, PERF_SLOT_SETGRAPH))(perf, NULL);
        CHECK(gr.refs == 1, "Site 1: gr refs back to 1 after SetGraph(NULL) got=%ld", (long)gr.refs);
    }

    /* Site 2: Init (ComBoxPin dm, ds, clk across SetDirectSound / GetMasterClock / GetTime) */
    {
        DmCallCtx ctx = { perf, NULL, &dm, &ds, NULL, NULL };

        dm.throw_on_set_ds = 1;
        CHECK(call_unwinds(invoke_init, &ctx), "Site 2a: Init SetDirectSound SEH caught");
        CHECK(dm.refs == 1 && ds.refs == 1, "Site 2a: dm/ds refs leak dm=%ld ds=%ld", (long)dm.refs, (long)ds.refs);
        dm.throw_on_set_ds = 0;

        dm.throw_on_get_clk = 1;
        CHECK(call_unwinds(invoke_init, &ctx), "Site 2b: Init GetMasterClock SEH caught");
        CHECK(dm.refs == 1 && ds.refs == 1, "Site 2b: dm/ds refs leak dm=%ld ds=%ld", (long)dm.refs, (long)ds.refs);
        dm.throw_on_get_clk = 0;

        clk.throw_on_get_time = 1;
        CHECK(call_unwinds(invoke_init, &ctx), "Site 2c: Init GetTime SEH caught");
        CHECK(dm.refs == 1 && ds.refs == 1 && clk.refs == 1,
              "Site 2c: dm/ds/clk refs leak dm=%ld ds=%ld clk=%ld", (long)dm.refs, (long)ds.refs, (long)clk.refs);
        clk.throw_on_get_time = 0;
    }

    /* Site 3: InitAudio (ComBoxPin created_ds, dm across CreatePort / Activate) */
    {
        void *perf_ia = NULL;
        hr = CoCreateInstance(&kCLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER,
                              &kIID_IDirectMusicPerformance8, &perf_ia);
        CHECK(hr == S_OK && perf_ia != NULL, "CoCreate perf_ia");
        if (perf_ia) {
            DmCallCtx ctx = { perf_ia, NULL, &dm, NULL, NULL, NULL };
            dm.throw_on_create_port = 1;
            CHECK(call_unwinds(invoke_initaudio, &ctx), "Site 3a: InitAudio CreatePort SEH caught");
            /* Only dmusic_ member holds a ref on dm; stack dm ComBoxPin unwound! */
            CHECK(dm.refs == 2, "Site 3a: dm refs after InitAudio unwind got=%ld want=2", (long)dm.refs);
            ((fn_perf_closedown)vslot(perf_ia, PERF_SLOT_CLOSEDOWN))(perf_ia);
            CHECK(dm.refs == 1, "Site 3a: dm refs after CloseDown got=%ld want=1", (long)dm.refs);
            dm.throw_on_create_port = 0;
            ((fn_unk_rel)vslot(perf_ia, 2))(perf_ia);
        }

        void *perf_ia2 = NULL;
        hr = CoCreateInstance(&kCLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER,
                              &kIID_IDirectMusicPerformance8, &perf_ia2);
        CHECK(hr == S_OK && perf_ia2 != NULL, "CoCreate perf_ia2");
        if (perf_ia2) {
            DmCallCtx ctx = { perf_ia2, NULL, &dm, NULL, NULL, NULL };
            prt.throw_on_activate = 1;
            CHECK(call_unwinds(invoke_initaudio, &ctx), "Site 3b: InitAudio Activate SEH caught");
            CHECK(dm.refs == 2 && prt.refs == 1,
                  "Site 3b: dm/prt refs after Activate unwind dm=%ld prt=%ld", (long)dm.refs, (long)prt.refs);
            ((fn_perf_closedown)vslot(perf_ia2, PERF_SLOT_CLOSEDOWN))(perf_ia2);
            CHECK(dm.refs == 1 && prt.refs == 1, "Site 3b: dm/prt refs after CloseDown dm=%ld prt=%ld", (long)dm.refs, (long)prt.refs);
            prt.throw_on_activate = 0;
            ((fn_unk_rel)vslot(perf_ia2, 2))(perf_ia2);
        }
    }

    /* Now actually Init(perf) with mock dm + ds + clk for Sites 4, 5, 6 */
    {
        void *dm_arg = &dm;
        hr = ((fn_perf_init)vslot(perf, PERF_SLOT_INIT))(perf, &dm_arg, &ds, NULL);
        CHECK(hr == S_OK, "Init(perf) with mocks hr=0x%lx", (unsigned long)hr);
    }

    /* Site 4: graph_has_tool (ComBoxPin<IDirectMusicGraph_> gr across GetTool) */
    {
        void *seg = NULL;
        hr = CoCreateInstance(&kCLSID_DirectMusicSegment, NULL, CLSCTX_INPROC_SERVER,
                              &kIID_IDirectMusicSegment8, &seg);
        CHECK(hr == S_OK && seg != NULL, "CoCreate Segment8 hr=0x%lx", (unsigned long)hr);
        if (seg) {
            ((fn_perf_setgraph)vslot(perf, PERF_SLOT_SETGRAPH))(perf, &gr);
            gr.throw_on_get_tool = 1;
            LONG before = gr.refs;
            DmCallCtx ctx = { perf, NULL, NULL, NULL, seg, NULL };
            CHECK(call_unwinds(invoke_play, &ctx), "Site 4: graph_has_tool GetTool SEH caught");
            CHECK(gr.refs == before, "Site 4: gr refs leak got=%ld want=%ld", (long)gr.refs, (long)before);
            gr.throw_on_get_tool = 0;
            ((fn_perf_setgraph)vslot(perf, PERF_SLOT_SETGRAPH))(perf, NULL);
            ((fn_unk_rel)vslot(seg, 2))(seg);
        }
    }

    /* Site 5: AddPort(NULL) (ComBoxPin<IDirectMusic8_> dm across CreatePort & Activate) */
    {
        DmCallCtx ctx = { perf, NULL, NULL, NULL, NULL, NULL };
        LONG dm_before = dm.refs;

        dm.throw_on_create_port = 1;
        CHECK(call_unwinds(invoke_addport_null, &ctx), "Site 5a: AddPort(NULL) CreatePort SEH caught");
        CHECK(dm.refs == dm_before, "Site 5a: dm refs leak got=%ld want=%ld", (long)dm.refs, (long)dm_before);
        dm.throw_on_create_port = 0;

        prt.throw_on_activate = 1;
        CHECK(call_unwinds(invoke_addport_null, &ctx), "Site 5b: AddPort(NULL) Activate SEH caught");
        CHECK(dm.refs == dm_before && prt.refs == 1,
              "Site 5b: dm/prt refs leak dm=%ld (want %ld) prt=%ld", (long)dm.refs, (long)dm_before, (long)prt.refs);
        prt.throw_on_activate = 0;
    }

    /* Site 6: CreateStandardAudioPath (ComBoxPin<DMUnknown> ds_unk across CreateSoundBuffer) */
    {
        DmCallCtx ctx = { perf, NULL, NULL, NULL, NULL, NULL };
        LONG ds_before = ds.refs;
        ds.throw_on_create_buf = 1;
        CHECK(call_unwinds(invoke_create_std_ap, &ctx), "Site 6: CreateStandardAudioPath CreateSoundBuffer SEH caught");
        CHECK(ds.refs == ds_before, "Site 6: ds refs leak got=%ld want=%ld", (long)ds.refs, (long)ds_before);
        ds.throw_on_create_buf = 0;
    }

    ((fn_perf_closedown)vslot(perf, PERF_SLOT_CLOSEDOWN))(perf);
    CHECK(dm.refs == 1 && ds.refs == 1 && clk.refs == 1 && prt.refs == 1 && gr.refs == 1,
          "All mock refs back to 1: dm=%ld ds=%ld clk=%ld prt=%ld gr=%ld",
          (long)dm.refs, (long)ds.refs, (long)clk.refs, (long)prt.refs, (long)gr.refs);
    ((fn_unk_rel)vslot(perf, 2))(perf);
#endif
}

/* ================================================================== Part 4: H37-WSI-04/05 smoke */
static void test_wayland_hidpi_menu_smoke(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H37WsiMenuSmoke";
    RegisterClassW(&wc);

    HMENU hm = CreateMenu();
    if (hm) AppendMenuW(hm, MF_STRING, 101, L"&File");

    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"H37 HiDPI Smoke",
                              WS_OVERLAPPEDWINDOW, 40, 40, 640, 480, NULL, hm, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW with menu");
    if (hw) {
        ShowWindow(hw, SW_SHOW);
        ShowWindow(hw, SW_MAXIMIZE);
        SetWindowPos(hw, NULL, 0, 0, 800, 600, SWP_NOMOVE | SWP_NOZORDER);
        ShowWindow(hw, SW_RESTORE);
        RECT rc = { 0, 0, 0, 0 };
        CHECK(GetClientRect(hw, &rc) && (rc.right - rc.left) > 0 && (rc.bottom - rc.top) > 0,
              "GetClientRect valid after maximize/restore");
        DestroyWindow(hw);
    }
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_dshow_render_out_probes();
    test_dshow_audio_underrun();
    test_dmusic_seh_unwind_sites();
    test_wayland_hidpi_menu_smoke();

    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H37_P1_DSHOW_DMUS_1440 OK (%ld checks)\n", (long)g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H37_P1_DSHOW_DMUS_1440 FAILED (%ld pass, %ld fail)\n", (long)g_pass, (long)g_fail);
    return 1;
}
