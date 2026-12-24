/*
 * test_ffmpeg_asm_1440.c: FF-1 (assembly-enabled bundled FFmpeg + guarded sws_scale in src/dshow_source.cpp).
 *   1. DirectShow FFmpeg splitter (dshow_source.cpp) scaling narrow, odd, and wider-stride planar frames
 *      (I420, YV12, NV12) into an allocator buffer ending right before a PAGE_NOACCESS guard page:
 *      SIMD sws_scale must never write past the buffer end, into border padding, or across plane boundaries.
 *   2. H.264 MP4 encode (IMFSinkWriter) + decode correctness via IMFSourceReader (RGB32, NV12) and
 *      DirectShow (RGB32, NV12).
 *   3. Optional `bench <mp4_path>` mode to benchmark H.264 decode throughput (MF + DirectShow).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <dshow.h>
#include <qedit.h>
#include <vfw.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

DEFINE_GUID(CLSID_NullRenderer, 0xc1f400a4, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
DEFINE_GUID(CLSID_TtFFmpegSplitter, 0x7d1d4b62, 0x3c6e, 0x4f0a, 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x42, 0x01);
DEFINE_GUID(MEDIASUBTYPE_I420, 0x30323449, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);

/* ------------------------------------------------------------------ uncompressed RGB24 AVI writer */
static BYTE g_avi[65536];
static int g_at;
static void put_bytes(const void *p, int n) { memcpy(g_avi + g_at, p, (size_t)n); g_at += n; }
static void put32(DWORD v) { put_bytes(&v, 4); }
static int begin_chunk(const char *id) { put_bytes(id, 4); put32(0); return g_at; }
static void end_chunk(int start) { DWORD n = (DWORD)(g_at - start); memcpy(g_avi + start - 4, &n, 4); if (g_at & 1) g_avi[g_at++] = 0; }

static BOOL write_solid_avi(const WCHAR *path, int w, int h, int frames, BYTE b, BYTE g, BYTE r)
{
    int stride = (w * 3 + 3) & ~3;
    int img = stride * h;
    int off[8], len[8];
    if (frames > 8 || img * frames + 4096 > (int)sizeof(g_avi)) return FALSE;
    memset(g_avi, 0, sizeof(g_avi));
    g_at = 0;
    int riff = begin_chunk("RIFF"); put_bytes("AVI ", 4);
    int hdrl = begin_chunk("LIST"); put_bytes("hdrl", 4);
    int c = begin_chunk("avih");
    put32(40000); put32((DWORD)(img * 25)); put32(0); put32(AVIF_HASINDEX);
    put32((DWORD)frames); put32(0); put32(1); put32((DWORD)img); put32((DWORD)w); put32((DWORD)h);
    g_at += 16;
    end_chunk(c);
    int strl = begin_chunk("LIST"); put_bytes("strl", 4);
    AVIStreamHeader sh;
    memset(&sh, 0, sizeof(sh));
    sh.fccType = streamtypeVIDEO;
    sh.fccHandler = 0;
    sh.dwScale = 1; sh.dwRate = 25; sh.dwLength = (DWORD)frames;
    sh.dwSuggestedBufferSize = (DWORD)img;
    sh.dwQuality = (DWORD)-1;
    sh.rcFrame.right = (short)w; sh.rcFrame.bottom = (short)h;
    c = begin_chunk("strh");
    put_bytes((BYTE *)&sh + offsetof(AVIStreamHeader, fccType), (int)(sizeof(sh) - offsetof(AVIStreamHeader, fccType)));
    end_chunk(c);
    BITMAPINFOHEADER bih;
    memset(&bih, 0, sizeof(bih));
    bih.biSize = sizeof(bih);
    bih.biWidth = w; bih.biHeight = h; bih.biPlanes = 1; bih.biBitCount = 24;
    bih.biCompression = BI_RGB; bih.biSizeImage = (DWORD)img;
    c = begin_chunk("strf"); put_bytes(&bih, (int)sizeof(bih)); end_chunk(c);
    end_chunk(strl);
    end_chunk(hdrl);
    int list = begin_chunk("LIST");
    int movi = g_at;
    put_bytes("movi", 4);
    BYTE *row = (BYTE *)calloc(1, (size_t)stride);
    for (int x = 0; x < w; x++) { row[x * 3 + 0] = b; row[x * 3 + 1] = g; row[x * 3 + 2] = r; }
    for (int f = 0; f < frames; f++) {
        off[f] = g_at - movi;
        c = begin_chunk("00dc");
        for (int y = 0; y < h; y++) put_bytes(row, stride);
        len[f] = img;
        end_chunk(c);
    }
    free(row);
    end_chunk(list);
    c = begin_chunk("idx1");
    for (int f = 0; f < frames; f++) { put_bytes("00dc", 4); put32(AVIIF_KEYFRAME); put32((DWORD)off[f]); put32((DWORD)len[f]); }
    end_chunk(c);
    end_chunk(riff);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD got = 0;
    BOOL ok = WriteFile(hf, g_avi, (DWORD)g_at, &got, NULL) && got == (DWORD)g_at;
    CloseHandle(hf);
    return ok;
}

/* ------------------------------------------------------------------ GuardSample / GuardAlloc / GuardSink */
typedef struct GuardSample {
    IMediaSample iface;
    LONG ref;
    BYTE *buf;
    LONG cap;
    LONG actual;
} GuardSample;

static HRESULT WINAPI gs_qi(IMediaSample *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMediaSample)) { *out = i; IMediaSample_AddRef(i); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gs_addref(IMediaSample *i) { return (ULONG)InterlockedIncrement(&((GuardSample *)i)->ref); }
static ULONG WINAPI gs_release(IMediaSample *i) { return (ULONG)InterlockedDecrement(&((GuardSample *)i)->ref); }
static HRESULT WINAPI gs_getptr(IMediaSample *i, BYTE **p) { *p = ((GuardSample *)i)->buf; return S_OK; }
static LONG WINAPI gs_getsize(IMediaSample *i) { return ((GuardSample *)i)->cap; }
static HRESULT WINAPI gs_gettime(IMediaSample *i, REFERENCE_TIME *s, REFERENCE_TIME *e) { (void)i; (void)s; (void)e; return VFW_E_SAMPLE_TIME_NOT_SET; }
static HRESULT WINAPI gs_settime(IMediaSample *i, REFERENCE_TIME *s, REFERENCE_TIME *e) { (void)i; (void)s; (void)e; return S_OK; }
static HRESULT WINAPI gs_issync(IMediaSample *i) { (void)i; return S_OK; }
static HRESULT WINAPI gs_setsync(IMediaSample *i, BOOL b) { (void)i; (void)b; return S_OK; }
static HRESULT WINAPI gs_ispreroll(IMediaSample *i) { (void)i; return S_FALSE; }
static HRESULT WINAPI gs_setpreroll(IMediaSample *i, BOOL b) { (void)i; (void)b; return S_OK; }
static LONG WINAPI gs_getactual(IMediaSample *i) { return ((GuardSample *)i)->actual; }
static HRESULT WINAPI gs_setactual(IMediaSample *i, LONG n) { ((GuardSample *)i)->actual = n; return S_OK; }
static HRESULT WINAPI gs_getmt(IMediaSample *i, AM_MEDIA_TYPE **mt) { (void)i; *mt = NULL; return S_FALSE; }
static HRESULT WINAPI gs_setmt(IMediaSample *i, AM_MEDIA_TYPE *mt) { (void)i; (void)mt; return S_OK; }
static HRESULT WINAPI gs_isdisc(IMediaSample *i) { (void)i; return S_FALSE; }
static HRESULT WINAPI gs_setdisc(IMediaSample *i, BOOL b) { (void)i; (void)b; return S_OK; }
static HRESULT WINAPI gs_getmtime(IMediaSample *i, LONGLONG *s, LONGLONG *e) { (void)i; (void)s; (void)e; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT WINAPI gs_setmtime(IMediaSample *i, LONGLONG *s, LONGLONG *e) { (void)i; (void)s; (void)e; return S_OK; }
static IMediaSampleVtbl gs_vtbl = {
    gs_qi, gs_addref, gs_release, gs_getptr, gs_getsize, gs_gettime, gs_settime,
    gs_issync, gs_setsync, gs_ispreroll, gs_setpreroll, gs_getactual, gs_setactual,
    gs_getmt, gs_setmt, gs_isdisc, gs_setdisc, gs_getmtime, gs_setmtime
};

typedef struct GuardAlloc {
    IMemAllocator iface;
    LONG ref;
    BYTE *base;
    DWORD room;
    GuardSample smp;
    BYTE sentinel;
    BOOL committed;
} GuardAlloc;

static HRESULT WINAPI ga_qi(IMemAllocator *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMemAllocator)) { *out = i; IMemAllocator_AddRef(i); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ga_addref(IMemAllocator *i) { return (ULONG)InterlockedIncrement(&((GuardAlloc *)i)->ref); }
static ULONG WINAPI ga_release(IMemAllocator *i) { return (ULONG)InterlockedDecrement(&((GuardAlloc *)i)->ref); }
static HRESULT WINAPI ga_setprops(IMemAllocator *i, ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *act)
{
    GuardAlloc *a = (GuardAlloc *)i;
    if (act) {
        act->cBuffers = 1;
        act->cbBuffer = a->smp.cap > req->cbBuffer ? a->smp.cap : req->cbBuffer;
        act->cbAlign = 1;
        act->cbPrefix = 0;
    }
    return S_OK;
}
static HRESULT WINAPI ga_getprops(IMemAllocator *i, ALLOCATOR_PROPERTIES *act)
{
    GuardAlloc *a = (GuardAlloc *)i;
    if (act) { act->cBuffers = 1; act->cbBuffer = a->smp.cap; act->cbAlign = 1; act->cbPrefix = 0; }
    return S_OK;
}
static HRESULT WINAPI ga_commit(IMemAllocator *i) { ((GuardAlloc *)i)->committed = TRUE; return S_OK; }
static HRESULT WINAPI ga_decommit(IMemAllocator *i) { ((GuardAlloc *)i)->committed = FALSE; return S_OK; }
static HRESULT WINAPI ga_getbuf(IMemAllocator *i, IMediaSample **out, REFERENCE_TIME *s, REFERENCE_TIME *e, DWORD fl)
{
    GuardAlloc *a = (GuardAlloc *)i;
    (void)s; (void)e; (void)fl;
    if (!a->committed) return VFW_E_NOT_COMMITTED;
    memset(a->smp.buf, a->sentinel, (size_t)a->smp.cap);
    a->smp.actual = a->smp.cap;
    IMediaSample_AddRef(&a->smp.iface);
    *out = &a->smp.iface;
    return S_OK;
}
static HRESULT WINAPI ga_relbuf(IMemAllocator *i, IMediaSample *s) { (void)i; (void)s; return S_OK; }
static IMemAllocatorVtbl ga_vtbl = { ga_qi, ga_addref, ga_release, ga_setprops, ga_getprops, ga_commit, ga_decommit, ga_getbuf, ga_relbuf };

typedef struct GuardSink {
    IBaseFilter f_iface;
    IPin p_iface;
    IMemInputPin m_iface;
    LONG ref;
    IPin *peer;
    AM_MEDIA_TYPE mt;
    GuardAlloc alloc;
    HANDLE eos_ev;
    int frames;
    int img_w, img_h, stride_w;
    BOOL nv12;
    const char *label;
    int bad_planes;
    int bad_border;
} GuardSink;

#define GS_FROM_PIN(p) ((GuardSink *)((BYTE *)(p) - offsetof(GuardSink, p_iface)))
#define GS_FROM_MIP(m) ((GuardSink *)((BYTE *)(m) - offsetof(GuardSink, m_iface)))

static HRESULT WINAPI gf_qi(IBaseFilter *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPersist) || IsEqualIID(iid, &IID_IMediaFilter) || IsEqualIID(iid, &IID_IBaseFilter)) {
        *out = i; IBaseFilter_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gf_addref(IBaseFilter *i) { return (ULONG)InterlockedIncrement(&((GuardSink *)i)->ref); }
static ULONG WINAPI gf_release(IBaseFilter *i) { return (ULONG)InterlockedDecrement(&((GuardSink *)i)->ref); }
static HRESULT WINAPI gf_clsid(IBaseFilter *i, CLSID *c) { (void)i; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI gf_stop(IBaseFilter *i) { ((GuardSink *)i)->alloc.committed = FALSE; return S_OK; }
static HRESULT WINAPI gf_pause(IBaseFilter *i) { ((GuardSink *)i)->alloc.committed = TRUE; return S_OK; }
static HRESULT WINAPI gf_run(IBaseFilter *i, REFERENCE_TIME t) { (void)t; ((GuardSink *)i)->alloc.committed = TRUE; return S_OK; }
static HRESULT WINAPI gf_state(IBaseFilter *i, DWORD ms, FILTER_STATE *st) { (void)i; (void)ms; *st = State_Running; return S_OK; }
static HRESULT WINAPI gf_setsync(IBaseFilter *i, IReferenceClock *c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI gf_getsync(IBaseFilter *i, IReferenceClock **c) { (void)i; *c = NULL; return S_OK; }
static HRESULT WINAPI gf_enumpins(IBaseFilter *i, IEnumPins **e) { (void)i; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gf_findpin(IBaseFilter *i, LPCWSTR id, IPin **p)
{
    GuardSink *s = (GuardSink *)i; (void)id;
    *p = &s->p_iface; IPin_AddRef(*p); return S_OK;
}
static HRESULT WINAPI gf_qinfo(IBaseFilter *i, FILTER_INFO *fi) { (void)i; memset(fi, 0, sizeof(*fi)); return S_OK; }
static HRESULT WINAPI gf_join(IBaseFilter *i, IFilterGraph *g, LPCWSTR n) { (void)i; (void)g; (void)n; return S_OK; }
static HRESULT WINAPI gf_vendor(IBaseFilter *i, LPWSTR *v) { (void)i; *v = NULL; return E_NOTIMPL; }
static IBaseFilterVtbl gf_vtbl = {
    gf_qi, gf_addref, gf_release, gf_clsid, gf_stop, gf_pause, gf_run, gf_state,
    gf_setsync, gf_getsync, gf_enumpins, gf_findpin, gf_qinfo, gf_join, gf_vendor
};

static HRESULT WINAPI gp_qi(IPin *i, REFIID iid, void **out)
{
    GuardSink *s = GS_FROM_PIN(i);
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { *out = &s->p_iface; InterlockedIncrement(&s->ref); return S_OK; }
    if (IsEqualIID(iid, &IID_IMemInputPin)) { *out = &s->m_iface; InterlockedIncrement(&s->ref); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gp_addref(IPin *i) { return (ULONG)InterlockedIncrement(&GS_FROM_PIN(i)->ref); }
static ULONG WINAPI gp_release(IPin *i) { return (ULONG)InterlockedDecrement(&GS_FROM_PIN(i)->ref); }
static HRESULT WINAPI gp_connect(IPin *i, IPin *p, const AM_MEDIA_TYPE *mt) { (void)i; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI gp_recvconn(IPin *i, IPin *p, const AM_MEDIA_TYPE *mt)
{
    GuardSink *s = GS_FROM_PIN(i);
    s->peer = p; IPin_AddRef(p);
    s->mt = *mt; s->mt.pbFormat = NULL; s->mt.cbFormat = 0; s->mt.pUnk = NULL;
    return S_OK;
}
static HRESULT WINAPI gp_disconnect(IPin *i)
{
    GuardSink *s = GS_FROM_PIN(i);
    if (s->peer) { IPin_Release(s->peer); s->peer = NULL; }
    return S_OK;
}
static HRESULT WINAPI gp_connected(IPin *i, IPin **p)
{
    GuardSink *s = GS_FROM_PIN(i);
    if (!s->peer) { *p = NULL; return VFW_E_NOT_CONNECTED; }
    *p = s->peer; IPin_AddRef(*p); return S_OK;
}
static HRESULT WINAPI gp_connmt(IPin *i, AM_MEDIA_TYPE *mt) { *mt = GS_FROM_PIN(i)->mt; return S_OK; }
static HRESULT WINAPI gp_qinfo(IPin *i, PIN_INFO *pi)
{
    GuardSink *s = GS_FROM_PIN(i);
    pi->pFilter = &s->f_iface; IBaseFilter_AddRef(pi->pFilter);
    pi->dir = PINDIR_INPUT; wcscpy(pi->achName, L"In");
    return S_OK;
}
static HRESULT WINAPI gp_qdir(IPin *i, PIN_DIRECTION *d) { (void)i; *d = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI gp_qid(IPin *i, LPWSTR *id)
{
    (void)i; *id = (LPWSTR)CoTaskMemAlloc(6); wcscpy(*id, L"In"); return S_OK;
}
static HRESULT WINAPI gp_qacc(IPin *i, const AM_MEDIA_TYPE *mt) { (void)i; (void)mt; return S_OK; }
static HRESULT WINAPI gp_enummt(IPin *i, IEnumMediaTypes **e) { (void)i; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gp_qint(IPin *i, IPin **p, ULONG *n) { (void)i; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI gp_eos(IPin *i) { SetEvent(GS_FROM_PIN(i)->eos_ev); return S_OK; }
static HRESULT WINAPI gp_bflush(IPin *i) { (void)i; return S_OK; }
static HRESULT WINAPI gp_eflush(IPin *i) { (void)i; return S_OK; }
static HRESULT WINAPI gp_newseg(IPin *i, REFERENCE_TIME s, REFERENCE_TIME e, double r) { (void)i; (void)s; (void)e; (void)r; return S_OK; }
static IPinVtbl gp_vtbl = {
    gp_qi, gp_addref, gp_release, gp_connect, gp_recvconn, gp_disconnect, gp_connected,
    gp_connmt, gp_qinfo, gp_qdir, gp_qid, gp_qacc, gp_enummt, gp_qint, gp_eos, gp_bflush, gp_eflush, gp_newseg
};

static HRESULT WINAPI gm_qi(IMemInputPin *i, REFIID iid, void **out) { return gp_qi(&GS_FROM_MIP(i)->p_iface, iid, out); }
static ULONG WINAPI gm_addref(IMemInputPin *i) { return (ULONG)InterlockedIncrement(&GS_FROM_MIP(i)->ref); }
static ULONG WINAPI gm_release(IMemInputPin *i) { return (ULONG)InterlockedDecrement(&GS_FROM_MIP(i)->ref); }
static HRESULT WINAPI gm_getalloc(IMemInputPin *i, IMemAllocator **a)
{
    GuardSink *s = GS_FROM_MIP(i);
    *a = &s->alloc.iface; IMemAllocator_AddRef(*a); return S_OK;
}
static HRESULT WINAPI gm_notify(IMemInputPin *i, IMemAllocator *a, BOOL ro) { (void)i; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI gm_getreq(IMemInputPin *i, ALLOCATOR_PROPERTIES *p)
{
    GuardSink *s = GS_FROM_MIP(i);
    p->cBuffers = 1; p->cbBuffer = s->alloc.smp.cap; p->cbAlign = 1; p->cbPrefix = 0;
    return S_OK;
}
static void check_plane_uniform(const BYTE *p, int row_bytes, int stride, int rows, int step, BYTE sentinel, int *bad_plane, int *bad_border)
{
    const BYTE *last_row = p + (rows - 1) * stride;
    for (int y = 0; y < rows; y++) {
        const BYTE *r = p + y * stride;
        for (int x = 0; x < row_bytes; x++) {
            BYTE ref = last_row[row_bytes - step + (x % step)];
            if (abs((int)r[x] - (int)ref) > 1) (*bad_plane)++;
        }
        for (int x = row_bytes; x < stride; x++) {
            if (r[x] != sentinel) (*bad_border)++;
        }
    }
}
static HRESULT WINAPI gm_receive(IMemInputPin *i, IMediaSample *smp)
{
    GuardSink *s = GS_FROM_MIP(i);
    BYTE *p = NULL;
    if (IMediaSample_GetPointer(smp, &p) < 0 || !p) return E_FAIL;
    int w = s->img_w, h = s->img_h, sw = s->stride_w;
    int ys = s->nv12 ? ((sw + 1) & ~1) : sw;
    int ch = (h + 1) / 2;
    /* Y plane */
    check_plane_uniform(p, w, ys, h, 1, s->alloc.sentinel, &s->bad_planes, &s->bad_border);
    if (s->nv12) {
        int cw = ((w + 1) / 2) * 2;
        check_plane_uniform(p + ys * h, cw, ys, ch, 2, s->alloc.sentinel, &s->bad_planes, &s->bad_border);
    } else {
        int cs = (ys + 1) / 2, cw = (w + 1) / 2;
        const BYTE *c1 = p + ys * h;
        const BYTE *c2 = c1 + cs * ch;
        check_plane_uniform(c1, cw, cs, ch, 1, s->alloc.sentinel, &s->bad_planes, &s->bad_border);
        check_plane_uniform(c2, cw, cs, ch, 1, s->alloc.sentinel, &s->bad_planes, &s->bad_border);
    }
    s->frames++;
    return S_OK;
}
static HRESULT WINAPI gm_recmany(IMemInputPin *i, IMediaSample **a, LONG n, LONG *p)
{
    *p = 0;
    for (LONG k = 0; k < n; k++) { HRESULT hr = gm_receive(i, a[k]); if (hr < 0) return hr; (*p)++; }
    return S_OK;
}
static HRESULT WINAPI gm_canblock(IMemInputPin *i) { (void)i; return S_FALSE; }
static IMemInputPinVtbl gm_vtbl = { gm_qi, gm_addref, gm_release, gm_getalloc, gm_notify, gm_getreq, gm_receive, gm_recmany, gm_canblock };

static LONG planar_image_size(BOOL nv12, int sw, int h)
{
    int ys = nv12 ? ((sw + 1) & ~1) : sw;
    int ch = (h + 1) / 2;
    if (nv12) return ys * h + ys * ch;
    int cs = (ys + 1) / 2;
    return ys * h + cs * ch * 2;
}

static IPin *find_pin(IBaseFilter *f, const WCHAR *id, PIN_DIRECTION dir)
{
    IPin *p = NULL; IEnumPins *e = NULL; PIN_DIRECTION d;
    if (id) { IBaseFilter_FindPin(f, id, &p); return p; }
    if (IBaseFilter_EnumPins(f, &e) != S_OK) return NULL;
    while (IEnumPins_Next(e, 1, &p, NULL) == S_OK) {
        if (IPin_QueryDirection(p, &d) == S_OK && d == dir) break;
        IPin_Release(p); p = NULL;
    }
    IEnumPins_Release(e);
    return p;
}

static void run_dshow_guard_case(const WCHAR *avi_path, int w, int h, int stride_w, const GUID *sub, DWORD fourcc, BOOL nv12, const char *name)
{
    LONG sz = planar_image_size(nv12, stride_w, h);
    DWORD room = (((DWORD)sz + 4095u) & ~4095u) + 4096u, old = 0;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, room + 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(base != NULL, "%s: VirtualAlloc", name);
    if (!base) return;
    CHECK(VirtualProtect(base + room, 4096u, PAGE_NOACCESS, &old), "%s: guard page", name);

    GuardSink sink;
    memset(&sink, 0, sizeof(sink));
    sink.f_iface.lpVtbl = &gf_vtbl;
    sink.p_iface.lpVtbl = &gp_vtbl;
    sink.m_iface.lpVtbl = &gm_vtbl;
    sink.ref = 1;
    sink.alloc.iface.lpVtbl = &ga_vtbl;
    sink.alloc.ref = 1;
    sink.alloc.base = base;
    sink.alloc.room = room;
    sink.alloc.smp.iface.lpVtbl = &gs_vtbl;
    sink.alloc.smp.ref = 1;
    sink.alloc.smp.buf = base + room - sz;   /* ends at exact boundary of PAGE_NOACCESS */
    sink.alloc.smp.cap = sz;
    sink.alloc.sentinel = 0xA5;
    sink.eos_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    sink.img_w = w; sink.img_h = h; sink.stride_w = stride_w; sink.nv12 = nv12; sink.label = name;

    IGraphBuilder *g = NULL;
    IBaseFilter *src = NULL, *spl = NULL;
    IMediaControl *mc = NULL; IMediaFilter *mf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g);
    CHECK(hr == S_OK && g, "%s: FilterGraph %#lx", name, (unsigned long)hr);
    if (hr != S_OK || !g) goto done;
    CHECK(IGraphBuilder_AddSourceFilter(g, avi_path, L"src", &src) == S_OK, "%s: AddSourceFilter", name);
    CHECK(CoCreateInstance(&CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl) == S_OK, "%s: splitter", name);
    CHECK(IGraphBuilder_AddFilter(g, spl, L"spl") == S_OK, "%s: AddFilter spl", name);
    CHECK(IGraphBuilder_AddFilter(g, &sink.f_iface, L"sink") == S_OK, "%s: AddFilter sink", name);

    IPin *sout = find_pin(src, NULL, PINDIR_OUTPUT);
    IPin *spin = find_pin(spl, NULL, PINDIR_INPUT);
    hr = IGraphBuilder_ConnectDirect(g, sout, spin, NULL);
    CHECK(hr == S_OK, "%s: ConnectDirect src->spl %#lx", name, (unsigned long)hr);
    IPin *vpin = (hr == S_OK) ? find_pin(spl, L"Video", PINDIR_OUTPUT) : NULL;
    CHECK(vpin != NULL, "%s: Video pin", name);
    if (vpin) {
        VIDEOINFOHEADER vih;
        memset(&vih, 0, sizeof(vih));
        vih.bmiHeader.biSize = sizeof(vih.bmiHeader);
        vih.bmiHeader.biWidth = stride_w;
        vih.bmiHeader.biHeight = h;
        vih.bmiHeader.biPlanes = 1;
        vih.bmiHeader.biBitCount = 12;
        vih.bmiHeader.biCompression = fourcc;
        vih.bmiHeader.biSizeImage = (DWORD)sz;
        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = MEDIATYPE_Video;
        mt.subtype = *sub;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = (ULONG)sz;
        mt.formattype = FORMAT_VideoInfo;
        mt.cbFormat = sizeof(vih);
        mt.pbFormat = (BYTE *)&vih;
        hr = IGraphBuilder_ConnectDirect(g, vpin, &sink.p_iface, &mt);
        CHECK(hr == S_OK, "%s: ConnectDirect Video->sink %#lx", name, (unsigned long)hr);
        if (hr == S_OK) {
            IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
            IGraphBuilder_QueryInterface(g, &IID_IMediaFilter, (void **)&mf);
            IMediaFilter_SetSyncSource(mf, NULL);
            CHECK(SUCCEEDED(IMediaControl_Run(mc)), "%s: Run", name);
            CHECK(WaitForSingleObject(sink.eos_ev, 5000) == WAIT_OBJECT_0, "%s: EOS wait", name);
            IMediaControl_Stop(mc);
            IMediaControl_Release(mc);
            IMediaFilter_Release(mf);
            CHECK(sink.frames == 2, "%s: got %d frames (want 2)", name, sink.frames);
            CHECK(sink.bad_planes == 0, "%s: %d corrupted plane bytes (SIMD spill)", name, sink.bad_planes);
            CHECK(sink.bad_border == 0, "%s: %d overwritten border bytes (SIMD spill)", name, sink.bad_border);
        }
        IPin_Release(vpin);
    }
    if (sout) IPin_Release(sout);
    if (spin) IPin_Release(spin);
    if (spl) IBaseFilter_Release(spl);
    if (src) IBaseFilter_Release(src);
    IGraphBuilder_Release(g);
done:
    CloseHandle(sink.eos_ev);
    VirtualFree(base, 0, MEM_RELEASE);
}

static void test_dshow_sws_guard(void)
{
    static const int W[] = { 6, 12, 14, 20, 65, 66 };
    static const struct { const GUID *sub; DWORD fcc; BOOL nv12; const char *name; } F[] = {
        { &MEDIASUBTYPE_I420, 0x30323449, FALSE, "I420" },
        { &MEDIASUBTYPE_YV12, 0x32315659, FALSE, "YV12" },
        { &MEDIASUBTYPE_NV12, 0x3231564E, TRUE,  "NV12" },
    };
    WCHAR dir[MAX_PATH], path[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, dir);
    wsprintfW(path, L"%lsffasm1440_%lu.avi", dir, GetCurrentProcessId());
    for (int i = 0; i < (int)(sizeof(W) / sizeof(W[0])); i++) {
        int w = W[i], h = 16;
        CHECK(write_solid_avi(path, w, h, 2, 200, 40, 90), "write AVI %dx%d", w, h);
        for (int k = 0; k < 3; k++) {
            char label[64];
            int sw = F[k].nv12 ? ((w + 1) & ~1) : w;
            snprintf(label, sizeof(label), "%s %dx%d tight", F[k].name, w, h);
            run_dshow_guard_case(path, w, h, sw, F[k].sub, F[k].fcc, F[k].nv12, label);
            if (w == 20 || w == 66) {
                snprintf(label, sizeof(label), "%s %dx%d stride=%d", F[k].name, w, h, sw + 32);
                run_dshow_guard_case(path, w, h, sw + 32, F[k].sub, F[k].fcc, F[k].nv12, label);
            }
        }
    }
    DeleteFileW(path);
}

/* ------------------------------------------------------------------ H.264 MP4 encode + decode */
static IMFMediaType *mf_vtype(const GUID *sub, UINT w, UINT h, UINT fps)
{
    IMFMediaType *mt = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | h);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_RATE, ((UINT64)fps << 32) | 1);
    IMFMediaType_SetUINT32(mt, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    return mt;
}

static HRESULT encode_h264_mp4(const WCHAR *path, UINT w, UINT h, int frames, BOOL moving)
{
    IMFSinkWriter *wr = NULL;
    DWORD st = 0;
    IMFMediaType *out = mf_vtype(&MFVideoFormat_H264, w, h, 30);
    IMFMediaType *in = mf_vtype(&MFVideoFormat_RGB32, w, h, 30);
    IMFMediaType_SetUINT32(out, &MF_MT_AVG_BITRATE, moving ? 2500000 : 1000000);
    IMFMediaType_SetUINT32(in, &MF_MT_DEFAULT_STRIDE, w * 4);
    HRESULT hr = MFCreateSinkWriterFromURL(path, NULL, NULL, &wr);
    if (hr == S_OK) hr = IMFSinkWriter_AddStream(wr, out, &st);
    if (hr == S_OK) hr = IMFSinkWriter_SetInputMediaType(wr, st, in, NULL);
    if (hr == S_OK) hr = IMFSinkWriter_BeginWriting(wr);
    for (int f = 0; hr == S_OK && f < frames; f++) {
        IMFMediaBuffer *mb = NULL; IMFSample *smp = NULL; BYTE *p = NULL;
        hr = MFCreateMemoryBuffer(w * h * 4, &mb);
        if (hr == S_OK) hr = IMFMediaBuffer_Lock(mb, &p, NULL, NULL);
        if (hr == S_OK) {
            for (UINT y = 0; y < h; y++) {
                BYTE *row = p + (size_t)y * w * 4;
                if (!moving) {
                    BOOL top = y < h / 2;
                    for (UINT x = 0; x < w; x++) {
                        row[x * 4 + 0] = top ? 30 : 220;
                        row[x * 4 + 1] = 40;
                        row[x * 4 + 2] = top ? 220 : 30;
                        row[x * 4 + 3] = 255;
                    }
                } else {
                    for (UINT x = 0; x < w; x++) {
                        UINT v = (x + (UINT)f * 7u) ^ (y + (UINT)f * 3u);
                        row[x * 4 + 0] = (BYTE)((v * 3u) & 255u);
                        row[x * 4 + 1] = (BYTE)((y + (UINT)f * 5u) & 255u);
                        row[x * 4 + 2] = (BYTE)((x + (UINT)f * 11u) & 255u);
                        row[x * 4 + 3] = 255;
                    }
                }
            }
            IMFMediaBuffer_Unlock(mb);
            IMFMediaBuffer_SetCurrentLength(mb, w * h * 4);
            hr = MFCreateSample(&smp);
            if (hr == S_OK) {
                IMFSample_AddBuffer(smp, mb);
                IMFSample_SetSampleTime(smp, (LONGLONG)f * 333333);
                IMFSample_SetSampleDuration(smp, 333333);
                hr = IMFSinkWriter_WriteSample(wr, st, smp);
                IMFSample_Release(smp);
            }
        }
        if (mb) IMFMediaBuffer_Release(mb);
    }
    if (hr == S_OK) hr = IMFSinkWriter_Finalize(wr);
    if (wr) IMFSinkWriter_Release(wr);
    IMFMediaType_Release(in);
    IMFMediaType_Release(out);
    return hr;
}

typedef struct {
    ISampleGrabberCB iface;
    int frames;
    int top_ok, bot_ok;
    UINT w, h;
    BOOL nv12;
} GrabCB;

static HRESULT WINAPI gcb_qi(ISampleGrabberCB *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISampleGrabberCB)) { *out = i; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gcb_ar(ISampleGrabberCB *i) { (void)i; return 1; }
static HRESULT WINAPI gcb_sample(ISampleGrabberCB *i, double t, IMediaSample *smp)
{
    GrabCB *g = (GrabCB *)i;
    BYTE *p = NULL;
    (void)t;
    if (IMediaSample_GetPointer(smp, &p) == S_OK && p && g->w) {
        if (!g->nv12) {
            /* bottom-up RGB32: row h-1-y */
            const BYTE *top = p + ((g->h - 1 - g->h / 4) * g->w + g->w / 2) * 4;
            const BYTE *bot = p + ((g->h - 1 - (g->h * 3) / 4) * g->w + g->w / 2) * 4;
            if (top[2] > 180 && top[0] < 70) g->top_ok++;
            if (bot[0] > 180 && bot[2] < 70) g->bot_ok++;
        } else {
            /* NV12 UV plane: red has high V (odd byte), low U (even byte); blue has high U, low V */
            const BYTE *uv = p + g->w * g->h;
            const BYTE *top = uv + (g->h / 8) * g->w + (g->w / 2);
            const BYTE *bot = uv + ((g->h * 3) / 8) * g->w + (g->w / 2);
            if (top[1] > 180 && top[0] < 115) g->top_ok++;
            if (bot[0] > 180 && bot[1] < 115) g->bot_ok++;
        }
    }
    g->frames++;
    return S_OK;
}
static HRESULT WINAPI gcb_buf(ISampleGrabberCB *i, double t, BYTE *p, LONG n) { (void)i; (void)t; (void)p; (void)n; return S_OK; }
static ISampleGrabberCBVtbl gcb_vtbl = { gcb_qi, gcb_ar, gcb_ar, gcb_sample, gcb_buf };

static int decode_mf_reader(const WCHAR *path, const GUID *sub, UINT w, UINT h, int *top_ok, int *bot_ok)
{
    IMFSourceReader *rd = NULL;
    HRESULT hr = MFCreateSourceReaderFromURL(path, NULL, &rd);
    CHECK(hr == S_OK && rd, "MFCreateSourceReaderFromURL %#lx", (unsigned long)hr);
    if (hr != S_OK || !rd) return 0;
    IMFMediaType *mt = mf_vtype(sub, w, h, 30);
    hr = IMFSourceReader_SetCurrentMediaType(rd, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, mt);
    IMFMediaType_Release(mt);
    CHECK(hr == S_OK, "SetCurrentMediaType %#lx", (unsigned long)hr);
    int frames = 0;
    for (;;) {
        DWORD fl = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
        hr = IMFSourceReader_ReadSample(rd, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, NULL, &fl, &ts, &smp);
        if (hr != S_OK || (fl & MF_SOURCE_READERF_ENDOFSTREAM)) { if (smp) IMFSample_Release(smp); break; }
        if (smp) {
            if (top_ok && bot_ok) {
                IMFMediaBuffer *mb = NULL; BYTE *p = NULL; DWORD len = 0;
                if (IMFSample_ConvertToContiguousBuffer(smp, &mb) == S_OK && IMFMediaBuffer_Lock(mb, &p, NULL, &len) == S_OK) {
                    if (IsEqualGUID(sub, &MFVideoFormat_RGB32) && len >= w * h * 4) {
                        const BYTE *top = p + ((h / 4) * w + w / 2) * 4;
                        const BYTE *bot = p + (((h * 3) / 4) * w + w / 2) * 4;
                        if (top[2] > 180 && top[0] < 70) (*top_ok)++;
                        if (bot[0] > 180 && bot[2] < 70) (*bot_ok)++;
                    } else if (IsEqualGUID(sub, &MFVideoFormat_NV12) && len >= w * h * 3 / 2) {
                        const BYTE *uv = p + w * h;
                        const BYTE *top = uv + (h / 8) * w + (w / 2);
                        const BYTE *bot = uv + ((h * 3) / 8) * w + (w / 2);
                        if (top[1] > 180 && top[0] < 115) (*top_ok)++;
                        if (bot[0] > 180 && bot[1] < 115) (*bot_ok)++;
                    }
                    IMFMediaBuffer_Unlock(mb);
                }
                if (mb) IMFMediaBuffer_Release(mb);
            }
            IMFSample_Release(smp);
            frames++;
        }
    }
    IMFSourceReader_Release(rd);
    return frames;
}

static int decode_dshow_grabber(const WCHAR *path, const GUID *sub, UINT w, UINT h, BOOL nv12, int *top_ok, int *bot_ok)
{
    IGraphBuilder *g = NULL;
    IBaseFilter *src = NULL, *spl = NULL, *gf = NULL, *nr = NULL;
    ISampleGrabber *sg = NULL; IMediaControl *mc = NULL; IMediaEventEx *me = NULL; IMediaFilter *mf = NULL;
    GrabCB cb = { { &gcb_vtbl }, 0, 0, 0, top_ok ? w : 0, top_ok ? h : 0, nv12 };

    CHECK(CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g) == S_OK, "FilterGraph");
    CHECK(CoCreateInstance(&CLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&gf) == S_OK, "SampleGrabber");
    CHECK(CoCreateInstance(&CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&nr) == S_OK, "NullRenderer");
    CHECK(CoCreateInstance(&CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl) == S_OK, "Splitter");
    if (!g || !gf || !nr || !spl) return 0;

    IBaseFilter_QueryInterface(gf, &IID_ISampleGrabber, (void **)&sg);
    AM_MEDIA_TYPE mt; memset(&mt, 0, sizeof(mt));
    mt.majortype = MEDIATYPE_Video; mt.subtype = *sub;
    ISampleGrabber_SetMediaType(sg, &mt);
    ISampleGrabber_SetCallback(sg, &cb.iface, 0);
    IGraphBuilder_AddFilter(g, gf, L"grabber");
    IGraphBuilder_AddFilter(g, nr, L"null");
    IGraphBuilder_AddFilter(g, spl, L"splitter");
    CHECK(IGraphBuilder_AddSourceFilter(g, path, L"source", &src) == S_OK, "AddSourceFilter");

    IPin *sout = find_pin(src, NULL, PINDIR_OUTPUT), *spin = find_pin(spl, NULL, PINDIR_INPUT);
    CHECK(IGraphBuilder_ConnectDirect(g, sout, spin, NULL) == S_OK, "src->spl");
    IPin *vpin = find_pin(spl, L"Video", PINDIR_OUTPUT);
    IPin *gin = find_pin(gf, NULL, PINDIR_INPUT), *gout = find_pin(gf, NULL, PINDIR_OUTPUT), *nin = find_pin(nr, NULL, PINDIR_INPUT);
    CHECK(vpin && IGraphBuilder_Connect(g, vpin, gin) == S_OK, "spl->grabber");
    CHECK(IGraphBuilder_Connect(g, gout, nin) == S_OK, "grabber->null");

    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    IGraphBuilder_QueryInterface(g, &IID_IMediaFilter, (void **)&mf);
    IMediaFilter_SetSyncSource(mf, NULL);
    CHECK(SUCCEEDED(IMediaControl_Run(mc)), "Run");
    LONG code = 0;
    CHECK(IMediaEventEx_WaitForCompletion(me, 15000, &code) == S_OK && code == EC_COMPLETE, "EC_COMPLETE (%ld)", code);
    IMediaControl_Stop(mc);

    if (top_ok) *top_ok = cb.top_ok;
    if (bot_ok) *bot_ok = cb.bot_ok;
    IMediaControl_Release(mc); IMediaEventEx_Release(me); IMediaFilter_Release(mf);
    ISampleGrabber_Release(sg);
    if (sout) IPin_Release(sout); if (spin) IPin_Release(spin); if (vpin) IPin_Release(vpin);
    if (gin) IPin_Release(gin); if (gout) IPin_Release(gout); if (nin) IPin_Release(nin);
    IBaseFilter_Release(src); IBaseFilter_Release(spl); IBaseFilter_Release(gf); IBaseFilter_Release(nr);
    IGraphBuilder_Release(g);
    return cb.frames;
}

static void test_h264_decode(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, dir);
    wsprintfW(path, L"%lsffasm1440_%lu.mp4", dir, GetCurrentProcessId());
    HRESULT hr = encode_h264_mp4(path, 128, 96, 10, FALSE);
    CHECK(hr == S_OK, "encode_h264_mp4 %#lx", (unsigned long)hr);
    if (hr == S_OK) {
        int top = 0, bot = 0, n;
        n = decode_mf_reader(path, &MFVideoFormat_RGB32, 128, 96, &top, &bot);
        CHECK(n == 10 && top == 10 && bot == 10, "MF RGB32: frames=%d top=%d bot=%d", n, top, bot);
        top = bot = 0;
        n = decode_mf_reader(path, &MFVideoFormat_NV12, 128, 96, &top, &bot);
        CHECK(n == 10 && top == 10 && bot == 10, "MF NV12: frames=%d top=%d bot=%d", n, top, bot);
        top = bot = 0;
        n = decode_dshow_grabber(path, &MEDIASUBTYPE_RGB32, 128, 96, FALSE, &top, &bot);
        CHECK(n == 10 && top == 10 && bot == 10, "DShow RGB32: frames=%d top=%d bot=%d", n, top, bot);
        top = bot = 0;
        n = decode_dshow_grabber(path, &MEDIASUBTYPE_NV12, 128, 96, TRUE, &top, &bot);
        CHECK(n == 10 && top == 10 && bot == 10, "DShow NV12: frames=%d top=%d bot=%d", n, top, bot);
    }
    DeleteFileW(path);
}

static double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq)
{
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

static int run_bench(const char *path_a)
{
    WCHAR path[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, path_a, -1, path, MAX_PATH);
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) {
        HRESULT hr = encode_h264_mp4(path, 640, 480, 120, TRUE);
        if (hr != S_OK) { printf("FAIL bench encode %#lx\n", (unsigned long)hr); return 1; }
    }
    LARGE_INTEGER freq, t0, t1, t2;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    int n_mf = decode_mf_reader(path, &MFVideoFormat_NV12, 640, 480, NULL, NULL);
    QueryPerformanceCounter(&t1);
    int n_ds = decode_dshow_grabber(path, &MEDIASUBTYPE_RGB32, 640, 480, FALSE, NULL, NULL);
    QueryPerformanceCounter(&t2);
    printf("BENCH mf_nv12=%d %.2f ms  dshow_rgb32=%d %.2f ms\n", n_mf, qpc_ms(t0, t1, freq), n_ds, qpc_ms(t1, t2, freq));
    return (n_mf == 120 && n_ds == 120 && !fails) ? 0 : 1;
}

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);
    if (argc > 2 && !strcmp(argv[1], "bench")) {
        int r = run_bench(argv[2]);
        MFShutdown();
        CoUninitialize();
        return r;
    }
    test_dshow_sws_guard();
    test_h264_decode();
    MFShutdown();
    CoUninitialize();
    if (fails) { printf("TEST_FFMPEG_ASM_1440 FAILED (%d)\n", fails); return 1; }
    printf("TEST_FFMPEG_ASM_1440 OK\n");
    return 0;
}
