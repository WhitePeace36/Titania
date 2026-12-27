/*
 * Post-159 Unlocked P1 Fixes Regression Test (6 disjoint src/ fixes):
 *   1. dshow_classes.cpp:
 *      - colorconv_validate_mt: enforce INT32_MAX (LONG cbBuffer) without artificial 16384 dim cap
 *      - CMpegAudioCodec/CMpegVideoCodec Receive: tt_mem_readable -> E_POINTER (no AV on HugeLenSample),
 *        uncapped >64 MiB readable sample succeeds, SEH unwind in GetTime leaves filter healthy
 *   2. actctx.cpp (S126-OPEN-3): DeactivateActCtx on empty stack returns TRUE, LastError untouched, no exc
 *   3. shell32_fs.cpp (S127-OPEN-1): PathYetAnotherMakeUniqueName(out, full_path, NULL, NULL)
 *   4. util/ssdp_upnp.h (SIB-STR-RESERVE-2X): chunked + plain UPnP HTTP/1.1 exchange via loopback SSDP
 *   5. ntdll_sysinfo.cpp (SIB-O-N2-REGRESSION): >64 live threads SetThreadSelectedCpuSets growing prune watermark
 *   6. dbghelp.cpp (H20-S6-28-SIB): >64 debug dir entries (#69) + >=4096-byte (5000B) RSDS CodeView record
 *      in both in-memory load_pdb and on-disk read_pe_file_debug_info paths
 */
#define COBJMACROS
#define INITGUID
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <dshow.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

static jmp_buf g_jmp;
static volatile LONG g_arm = 0;
static volatile DWORD g_exc = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_arm, 0, 1) == 1) {
        g_exc = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ========================================================================= */
/* 1. dshow_classes.cpp: ColorConv INT32_MAX + MPEG Receive E_POINTER/Unwind */
/* ========================================================================= */

static const GUID P_CLSID_CMpegAudioCodec = { 0x4a2286e0, 0x7bef, 0x11ce, { 0x9b,0xd9,0x00,0x00,0xe2,0x02,0x59,0x9c } };
static const GUID P_CLSID_CMpegVideoCodec = { 0xfeb50740, 0x7bef, 0x11ce, { 0x9b,0xd9,0x00,0x00,0xe2,0x02,0x59,0x9c } };
static const GUID P_SUB_MPEG1Payload      = { 0xe436eb81, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID P_SUB_MPEG1AudioPayload = { 0x00000050, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID P_FORMAT_MPEGVideo      = { 0x05589f82, 0xc356, 0x11ce, { 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a } };

typedef struct { IPin iface; LONG ref; PIN_DIRECTION dir; } SimplePin;
static HRESULT WINAPI sp_qi(IPin *s, REFIID iid, void **out) {
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { InterlockedIncrement(&((SimplePin *)s)->ref); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sp_addref(IPin *s) { return (ULONG)InterlockedIncrement(&((SimplePin *)s)->ref); }
static ULONG WINAPI sp_release(IPin *s) { return (ULONG)InterlockedDecrement(&((SimplePin *)s)->ref); }
static HRESULT WINAPI sp_conn(IPin *s, IPin *p, const AM_MEDIA_TYPE *m) { (void)s; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI sp_rconn(IPin *s, IPin *p, const AM_MEDIA_TYPE *m) { (void)s; (void)p; (void)m; return S_OK; }
static HRESULT WINAPI sp_disc(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI sp_cto(IPin *s, IPin **p) { (void)s; *p = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI sp_cmt(IPin *s, AM_MEDIA_TYPE *m) { (void)s; (void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI sp_qpi(IPin *s, PIN_INFO *pi) { memset(pi, 0, sizeof *pi); pi->dir = ((SimplePin *)s)->dir; return S_OK; }
static HRESULT WINAPI sp_qdir(IPin *s, PIN_DIRECTION *d) { *d = ((SimplePin *)s)->dir; return S_OK; }
static HRESULT WINAPI sp_qid(IPin *s, LPWSTR *id) { (void)s; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sp_qa(IPin *s, const AM_MEDIA_TYPE *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI sp_emt(IPin *s, IEnumMediaTypes **e) { (void)s; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sp_qic(IPin *s, IPin **a, ULONG *n) { (void)s; (void)a; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI sp_eos(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI sp_bf(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI sp_ef(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI sp_ns(IPin *s, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }
static IPinVtbl g_sp_vtbl = {
    sp_qi, sp_addref, sp_release, sp_conn, sp_rconn, sp_disc, sp_cto, sp_cmt,
    sp_qpi, sp_qdir, sp_qid, sp_qa, sp_emt, sp_qic, sp_eos, sp_bf, sp_ef, sp_ns
};

typedef struct {
    IPin pin;
    IMemInputPin mem;
    LONG ref;
    LONG received;
} SinkPin;
static HRESULT WINAPI sk_qi(IPin *s, REFIID iid, void **out) {
    SinkPin *k = (SinkPin *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { InterlockedIncrement(&k->ref); *out = &k->pin; return S_OK; }
    if (IsEqualIID(iid, &IID_IMemInputPin)) { InterlockedIncrement(&k->ref); *out = &k->mem; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sk_addref(IPin *s) { return (ULONG)InterlockedIncrement(&((SinkPin *)s)->ref); }
static ULONG WINAPI sk_release(IPin *s) { return (ULONG)InterlockedDecrement(&((SinkPin *)s)->ref); }
static HRESULT WINAPI sk_qpi(IPin *s, PIN_INFO *pi) { (void)s; memset(pi, 0, sizeof *pi); pi->dir = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI sk_qdir(IPin *s, PIN_DIRECTION *d) { (void)s; *d = PINDIR_INPUT; return S_OK; }
static IPinVtbl g_sk_pin_vtbl = {
    sk_qi, sk_addref, sk_release, sp_conn, sp_rconn, sp_disc, sp_cto, sp_cmt,
    sk_qpi, sk_qdir, sp_qid, sp_qa, sp_emt, sp_qic, sp_eos, sp_bf, sp_ef, sp_ns
};
static SinkPin *sk_from_mem(IMemInputPin *m) { return (SinkPin *)((BYTE *)m - offsetof(SinkPin, mem)); }
static HRESULT WINAPI skm_qi(IMemInputPin *m, REFIID iid, void **out) { return sk_qi(&sk_from_mem(m)->pin, iid, out); }
static ULONG WINAPI skm_addref(IMemInputPin *m) { return sk_addref(&sk_from_mem(m)->pin); }
static ULONG WINAPI skm_release(IMemInputPin *m) { return sk_release(&sk_from_mem(m)->pin); }
static HRESULT WINAPI skm_getalloc(IMemInputPin *m, IMemAllocator **a) { (void)m; *a = NULL; return VFW_E_NO_ALLOCATOR; }
static HRESULT WINAPI skm_notalloc(IMemInputPin *m, IMemAllocator *a, BOOL ro) { (void)m; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI skm_getreq(IMemInputPin *m, ALLOCATOR_PROPERTIES *p) { (void)m; memset(p, 0, sizeof *p); return E_NOTIMPL; }
static HRESULT WINAPI skm_recv(IMemInputPin *m, IMediaSample *s) { (void)s; InterlockedIncrement(&sk_from_mem(m)->received); return S_OK; }
static HRESULT WINAPI skm_recvm(IMemInputPin *m, IMediaSample **s, LONG n, LONG *p) { (void)m; (void)s; *p = n; return S_OK; }
static HRESULT WINAPI skm_canblock(IMemInputPin *m) { (void)m; return S_FALSE; }
static IMemInputPinVtbl g_sk_mem_vtbl = {
    skm_qi, skm_addref, skm_release, skm_getalloc, skm_notalloc, skm_getreq, skm_recv, skm_recvm, skm_canblock
};

typedef struct {
    IMediaSample iface;
    LONG ref;
    BYTE *ptr;
    LONG len;
    BOOL throw_gettime;
} MockSample;
static HRESULT WINAPI ms_qi(IMediaSample *s, REFIID iid, void **out) {
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMediaSample)) { InterlockedIncrement(&((MockSample *)s)->ref); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IMediaSample *s) { return (ULONG)InterlockedIncrement(&((MockSample *)s)->ref); }
static ULONG WINAPI ms_release(IMediaSample *s) { return (ULONG)InterlockedDecrement(&((MockSample *)s)->ref); }
static HRESULT WINAPI ms_getptr(IMediaSample *s, BYTE **p) { *p = ((MockSample *)s)->ptr; return S_OK; }
static LONG WINAPI ms_getsize(IMediaSample *s) { return ((MockSample *)s)->len; }
static HRESULT WINAPI ms_gettime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) {
    if (((MockSample *)s)->throw_gettime) RaiseException(0xE0001440u, 0, 0, NULL);
    *a = 0; *b = 10000; return S_OK;
}
static HRESULT WINAPI ms_settime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI ms_issync(IMediaSample *s) { (void)s; return S_OK; }
static HRESULT WINAPI ms_setsync(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI ms_ispre(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI ms_setpre(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static LONG WINAPI ms_getact(IMediaSample *s) { return ((MockSample *)s)->len; }
static HRESULT WINAPI ms_setact(IMediaSample *s, LONG n) { ((MockSample *)s)->len = n; return S_OK; }
static HRESULT WINAPI ms_getmt(IMediaSample *s, AM_MEDIA_TYPE **m) { (void)s; if (m) *m = NULL; return S_FALSE; }
static HRESULT WINAPI ms_setmt(IMediaSample *s, AM_MEDIA_TYPE *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI ms_isdisc(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI ms_setdisc(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI ms_getmtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI ms_setmtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static IMediaSampleVtbl g_ms_vtbl = {
    ms_qi, ms_addref, ms_release, ms_getptr, ms_getsize, ms_gettime, ms_settime,
    ms_issync, ms_setsync, ms_ispre, ms_setpre, ms_getact, ms_setact,
    ms_getmt, ms_setmt, ms_isdisc, ms_setdisc, ms_getmtime, ms_setmtime
};

static void test_dshow_p1(void)
{
    /* 1a. CLSID_Colour: reject > INT32_MAX, allow >16384 dim if bytes <= INT32_MAX */
    IBaseFilter *cc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_Colour, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&cc);
    CHECK(hr == S_OK && cc != NULL, "dshow: CoCreateInstance(CLSID_Colour) hr=%#lx", (unsigned long)hr);
    if (cc) {
        IPin *in = NULL, *out = NULL;
        CHECK(IBaseFilter_FindPin(cc, L"In", &in) == S_OK && in, "dshow: Colour FindPin In");
        CHECK(IBaseFilter_FindPin(cc, L"Out", &out) == S_OK && out, "dshow: Colour FindPin Out");
        if (in && out) {
            VIDEOINFOHEADER vih;
            AM_MEDIA_TYPE mt;
            memset(&vih, 0, sizeof vih);
            memset(&mt, 0, sizeof mt);
            mt.majortype = MEDIATYPE_Video;
            mt.subtype = MEDIASUBTYPE_RGB24;
            mt.formattype = FORMAT_VideoInfo;
            mt.cbFormat = sizeof vih;
            mt.pbFormat = (BYTE *)&vih;
            vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            vih.bmiHeader.biPlanes = 1;
            vih.bmiHeader.biBitCount = 24;
            vih.bmiHeader.biCompression = BI_RGB;

            /* 32768x32768x24bpp = 0xC0000000 > INT32_MAX -> must reject */
            vih.bmiHeader.biWidth = 32768;
            vih.bmiHeader.biHeight = 32768;
            CHECK(IPin_QueryAccept(in, &mt) == S_FALSE, "dshow: Colour 32768x32768x24 QueryAccept expected S_FALSE");
            SimplePin up = { &g_sp_vtbl, 1, PINDIR_OUTPUT };
            hr = IPin_ReceiveConnection(in, &up.iface, &mt);
            CHECK(hr == VFW_E_INVALIDMEDIATYPE, "dshow: Colour 32768x32768x24 ReceiveConnection got %#lx", (unsigned long)hr);
            if (hr == S_OK) IPin_Disconnect(in);

            /* 20000x1000x24bpp = 60,000,000 <= INT32_MAX -> must accept (zero artificial 16384 dim cap) */
            vih.bmiHeader.biWidth = 20000;
            vih.bmiHeader.biHeight = 1000;
            CHECK(IPin_QueryAccept(in, &mt) == S_OK, "dshow: Colour 20000x1000x24 QueryAccept expected S_OK");

            /* 20000x30000x8bpp = 600MB <= INT32_MAX -> RGB32 (2.4GB) must NOT overflow cbBuffer */
            mt.subtype = MEDIASUBTYPE_RGB8;
            vih.bmiHeader.biBitCount = 8;
            vih.bmiHeader.biWidth = 20000;
            vih.bmiHeader.biHeight = 30000;
            hr = IPin_ReceiveConnection(in, &up.iface, &mt);
            CHECK(hr == S_OK, "dshow: Colour 20000x30000x8 ReceiveConnection hr=%#lx", (unsigned long)hr);
            if (hr == S_OK) {
                IEnumMediaTypes *emt = NULL;
                if (IPin_EnumMediaTypes(out, &emt) == S_OK && emt) {
                    AM_MEDIA_TYPE *pmt = NULL;
                    ULONG got = 0;
                    int neg = 0;
                    while (IEnumMediaTypes_Next(emt, 1, &pmt, &got) == S_OK && got == 1 && pmt) {
                        if ((LONG)pmt->lSampleSize < 0) neg++;
                        if (pmt->pbFormat) CoTaskMemFree(pmt->pbFormat);
                        CoTaskMemFree(pmt);
                    }
                    CHECK(neg == 0, "dshow: Colour Out EnumMediaTypes produced negative lSampleSize");
                    IEnumMediaTypes_Release(emt);
                }
                IPin_Disconnect(in);
            }
        }
        if (out) IPin_Release(out);
        if (in) IPin_Release(in);
        IBaseFilter_Release(cc);
    }

    /* 1b. CMpegAudioCodec & CMpegVideoCodec Receive: HugeLenSample -> E_POINTER (0 AV), >64 MiB readable -> S_OK, unwind safe */
    for (int video = 0; video < 2; video++) {
        IBaseFilter *flt = NULL;
        hr = CoCreateInstance(video ? &P_CLSID_CMpegVideoCodec : &P_CLSID_CMpegAudioCodec,
                              NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
        CHECK(hr == S_OK && flt != NULL, "dshow: create mpeg(%d) hr=%#lx", video, (unsigned long)hr);
        if (!flt) continue;

        VIDEOINFOHEADER iv, ov;
        memset(&iv, 0, sizeof iv); memset(&ov, 0, sizeof ov);
        WAVEFORMATEX ow = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
        struct { WAVEFORMATEX wfx; WORD head_layer; DWORD head_bitrate; WORD head_mode; WORD head_mode_ext; WORD head_emphasis; WORD head_flags; DWORD pts_low; DWORD pts_high; } iw;
        memset(&iw, 0, sizeof iw);
        iw.wfx.wFormatTag = 0x0050; iw.wfx.nChannels = 2; iw.wfx.nSamplesPerSec = 44100;
        iw.wfx.nAvgBytesPerSec = 16000; iw.wfx.nBlockAlign = 1; iw.wfx.cbSize = 22; iw.head_layer = 2;
        AM_MEDIA_TYPE it, ot;
        memset(&it, 0, sizeof it); memset(&ot, 0, sizeof ot);
        if (video) {
            iv.bmiHeader.biSize = ov.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            iv.bmiHeader.biWidth = ov.bmiHeader.biWidth = 32;
            iv.bmiHeader.biHeight = ov.bmiHeader.biHeight = 24;
            iv.bmiHeader.biPlanes = ov.bmiHeader.biPlanes = 1;
            ov.bmiHeader.biBitCount = 32; ov.bmiHeader.biSizeImage = 32 * 24 * 4;
            it.majortype = ot.majortype = MEDIATYPE_Video;
            it.subtype = P_SUB_MPEG1Payload; it.formattype = P_FORMAT_MPEGVideo; it.cbFormat = sizeof iv; it.pbFormat = (BYTE *)&iv;
            ot.subtype = MEDIASUBTYPE_RGB32; ot.formattype = FORMAT_VideoInfo; ot.cbFormat = sizeof ov; ot.pbFormat = (BYTE *)&ov;
            ot.lSampleSize = 32 * 24 * 4;
        } else {
            it.majortype = ot.majortype = MEDIATYPE_Audio;
            it.subtype = P_SUB_MPEG1AudioPayload; it.formattype = ot.formattype = FORMAT_WaveFormatEx;
            it.cbFormat = sizeof iw; it.pbFormat = (BYTE *)&iw;
            ot.subtype = MEDIASUBTYPE_PCM; ot.cbFormat = sizeof ow; ot.pbFormat = (BYTE *)&ow; ot.lSampleSize = 4;
        }

        IPin *in = NULL, *out = NULL;
        IMemInputPin *mip = NULL;
        SimplePin src = { &g_sp_vtbl, 1, PINDIR_OUTPUT };
        SinkPin sink;
        memset(&sink, 0, sizeof sink);
        sink.pin.lpVtbl = &g_sk_pin_vtbl; sink.mem.lpVtbl = &g_sk_mem_vtbl; sink.ref = 1;

        if (IBaseFilter_FindPin(flt, L"In", &in) == S_OK && IBaseFilter_FindPin(flt, L"Out", &out) == S_OK &&
            IPin_ReceiveConnection(in, &src.iface, &it) == S_OK &&
            IPin_Connect(out, &sink.pin, &ot) == S_OK &&
            IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mip) == S_OK) {
            IBaseFilter_Run(flt, 0);

            /* Unreadable HugeLenSample must return E_POINTER with 0 AV */
            BYTE tiny[64];
            memset(tiny, 0, sizeof tiny);
            MockSample hs = { &g_ms_vtbl, 1, tiny, 0x70000000, FALSE };
            HRESULT rhr = E_FAIL;
            g_exc = 0;
            if (setjmp(g_jmp) == 0) {
                InterlockedExchange(&g_arm, 1);
                rhr = IMemInputPin_Receive(mip, &hs.iface);
                InterlockedExchange(&g_arm, 0);
            }
            CHECK(g_exc == 0 && rhr == E_POINTER, "dshow: mpeg(%d) HugeLenSample expected E_POINTER/0exc, got hr=%#lx exc=%#lx",
                  video, (unsigned long)rhr, (unsigned long)g_exc);

            /* Real readable >64 MiB (65 MiB) zeroed sample -> S_OK (no artificial 64 MiB cap) */
            const DWORD big_sz = 65u * 1024u * 1024u;
            BYTE *big = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(big != NULL, "dshow: VirtualAlloc 65 MiB");
            if (big) {
                MockSample bs = { &g_ms_vtbl, 1, big, (LONG)big_sz, FALSE };
                rhr = IMemInputPin_Receive(mip, &bs.iface);
                CHECK(rhr == S_OK, "dshow: mpeg(%d) 65 MiB readable sample expected S_OK, got %#lx", video, (unsigned long)rhr);
                VirtualFree(big, 0, MEM_RELEASE);
            }

            /* Audio: valid MPEG-1 Layer II frame (384B, 128kbps 44.1kHz stereo) + throw in GetTime -> clean SEH unwind */
            if (!video) {
                BYTE mp2[418];
                memset(mp2, 0, sizeof mp2);
                mp2[0] = 0xFF; mp2[1] = 0xFD; mp2[2] = 0x90; mp2[3] = 0x00; /* MPEG1 Layer II 128kbps 44.1kHz stereo */
                MockSample us = { &g_ms_vtbl, 1, mp2, 417, TRUE };
                g_exc = 0;
                if (setjmp(g_jmp) == 0) {
                    InterlockedExchange(&g_arm, 1);
                    IMemInputPin_Receive(mip, &us.iface);
                    InterlockedExchange(&g_arm, 0);
                }
                CHECK(g_exc == 0xE0001440u, "dshow: mpeg audio unwind expected 0xE0001440, got %#lx", (unsigned long)g_exc);
                us.throw_gettime = FALSE;
                CHECK(IMemInputPin_Receive(mip, &us.iface) == S_OK && sink.received > 0,
                      "dshow: mpeg audio post-unwind Receive ok (received=%ld)", sink.received);
            }

            IBaseFilter_Stop(flt);
            IMemInputPin_Release(mip);
            IPin_Disconnect(out);
            IPin_Disconnect(in);
        } else {
            CHECK(0, "dshow: mpeg(%d) setup failed", video);
        }
        if (out) IPin_Release(out);
        if (in) IPin_Release(in);
        IBaseFilter_Release(flt);
    }
}

/* ========================================================================= */
/* 2. actctx.cpp (S126-OPEN-3): DeactivateActCtx on empty stack              */
/* ========================================================================= */

static void test_actctx_empty_deact(void)
{
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity name=\"P159ActCtxTest\" version=\"1.0.0.0\" type=\"win32\"/>\r\n"
        "</assembly>\r\n";
    WCHAR td[MAX_PATH], mp[MAX_PATH];
    GetTempPathW(MAX_PATH, td);
    wsprintfW(mp, L"%sp159_actctx_%lu.manifest", td, GetCurrentProcessId());
    HANDLE hf = CreateFileW(mp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "actctx: create manifest");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(hf, xml, (DWORD)(sizeof xml - 1), &wr, NULL);
    CloseHandle(hf);

    ACTCTXW ac;
    memset(&ac, 0, sizeof ac);
    ac.cbSize = sizeof ac;
    ac.lpSource = mp;
    HANDLE h = CreateActCtxW(&ac);
    CHECK(h != INVALID_HANDLE_VALUE, "actctx: CreateActCtxW gle=%lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        ULONG_PTR ck = 0;
        CHECK(ActivateActCtx(h, &ck) && ck != 0, "actctx: ActivateActCtx");
        CHECK(DeactivateActCtx(0, ck), "actctx: first DeactivateActCtx");

        /* Stack is now empty -> second DeactivateActCtx(0, ck) must return TRUE, LastError untouched, no exc! */
        BOOL ok2 = FALSE;
        DWORD gle2 = 0;
        g_exc = 0;
        SetLastError(0x12345678u);
        if (setjmp(g_jmp) == 0) {
            InterlockedExchange(&g_arm, 1);
            ok2 = DeactivateActCtx(0, ck);
            gle2 = GetLastError();
            InterlockedExchange(&g_arm, 0);
        }
        CHECK(g_exc == 0 && ok2 == TRUE && gle2 == 0x12345678u,
              "S126-OPEN-3: empty-stack DeactivateActCtx expected ok=1 gle=0x12345678 exc=0, got ok=%d gle=%#lx exc=%#lx",
              ok2, (unsigned long)gle2, (unsigned long)g_exc);

        /* Untagged bogus cookie on empty stack still raises STATUS_INVALID_PARAMETER (0xC000000D) */
        g_exc = 0;
        if (setjmp(g_jmp) == 0) {
            InterlockedExchange(&g_arm, 1);
            DeactivateActCtx(0, (ULONG_PTR)0x7654320u);
            InterlockedExchange(&g_arm, 0);
        }
        CHECK(g_exc == 0xC000000Du, "actctx: untagged cookie on empty stack expected 0xC000000D, got %#lx", (unsigned long)g_exc);

        /* Valid-format wrong cookie on non-empty stack still raises STATUS_SXS_INVALID_DEACTIVATION (0xC0150010) */
        ULONG_PTR ck2 = 0;
        CHECK(ActivateActCtx(h, &ck2), "actctx: re-activate");
        g_exc = 0;
        if (setjmp(g_jmp) == 0) {
            InterlockedExchange(&g_arm, 1);
            DeactivateActCtx(0, ck2 ^ (ULONG_PTR)0x100u);
            InterlockedExchange(&g_arm, 0);
        }
        CHECK(g_exc == 0xC0150010u, "actctx: non-empty wrong cookie expected 0xC0150010, got %#lx", (unsigned long)g_exc);
        CHECK(DeactivateActCtx(0, ck2), "actctx: cleanup deactivate");
        ReleaseActCtx(h);
    }
    DeleteFileW(mp);
}

/* ========================================================================= */
/* 3. shell32_fs.cpp (S127-OPEN-1): PathYetAnotherMakeUniqueName             */
/* ========================================================================= */

static void test_shell32_unique_name(void)
{
    typedef BOOL (WINAPI *pPYAMUN)(LPWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HMODULE sh = LoadLibraryW(L"shell32.dll");
    pPYAMUN fn = sh ? (pPYAMUN)(void *)GetProcAddress(sh, "PathYetAnotherMakeUniqueName") : NULL;
    CHECK(fn != NULL, "shell32: PathYetAnotherMakeUniqueName export");
    if (!fn) return;

    WCHAR td[MAX_PATH], dir[MAX_PATH], full[MAX_PATH], slash[MAX_PATH];
    GetTempPathW(MAX_PATH, td);
    wsprintfW(dir, L"%sp159_uniq_%lu", td, GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    wsprintfW(full, L"%s\\uniq.txt", dir);
    wsprintfW(slash, L"%s\\", dir);
    DeleteFileW(full);

    WCHAR u1[MAX_PATH], u2[MAX_PATH], u3[MAX_PATH], u4[MAX_PATH];
    memset(u1, 0, sizeof u1); memset(u2, 0, sizeof u2); memset(u3, 0, sizeof u3); memset(u4, 0, sizeof u4);

    /* Both pszShort and pszFileSpec NULL -> split pszPath */
    CHECK(fn(u1, full, NULL, NULL) && wcscmp(u1, full) == 0,
          "S127-OPEN-1: first PathYetAnotherMakeUniqueName(NULL,NULL) failed");

    HANDLE hf = CreateFileW(full, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, "a", 1, &w, NULL); CloseHandle(hf); }

    CHECK(fn(u2, full, NULL, NULL) && wcscmp(u2, u1) != 0 && wcsstr(u2, L"uniq (2).txt") != NULL,
          "S127-OPEN-1: second PathYetAnotherMakeUniqueName(NULL,NULL) failed");

    /* Empty strings L"", L"" also split pszPath */
    CHECK(fn(u3, full, L"", L"") && wcscmp(u3, u2) == 0,
          "S127-OPEN-1: empty pszShort/pszFileSpec failed");

    /* Trailing backslash with NULL/NULL has empty filename -> must return FALSE */
    CHECK(!fn(u4, slash, NULL, NULL), "S127-OPEN-1: trailing slash with NULL/NULL must fail");

    /* Explicit pszFileSpec still works */
    CHECK(fn(u4, dir, NULL, L"uniq.txt") && wcsstr(u4, L"uniq (2).txt") != NULL,
          "S127-OPEN-1: explicit pszFileSpec failed");

    DeleteFileW(full);
    RemoveDirectoryW(dir);
}

/* ========================================================================= */
/* 4. util/ssdp_upnp.h (SIB-STR-RESERVE-2X): chunked + plain UPnP exchange   */
/* ========================================================================= */

static const GUID P_CLSID_UPnPDeviceFinder = { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8,0xe7,0xe6,0x59,0xbd,0xea,0xaa,0x02 } };
static const GUID P_IID_IUPnPDeviceFinder  = { 0xadda3d55, 0x6f72, 0x4319, { 0xbf,0xf9,0x18,0x60,0x0a,0x53,0x9b,0x10 } };

typedef struct IUPnPDevices_P IUPnPDevices_P;
typedef struct IUPnPDevicesVtbl_P {
    HRESULT (WINAPI *QueryInterface)(IUPnPDevices_P *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUPnPDevices_P *);
    ULONG   (WINAPI *Release)(IUPnPDevices_P *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPDevices_P *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPDevices_P *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPDevices_P *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPDevices_P *, DISPID, const GUID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *get_Count)(IUPnPDevices_P *, LONG *);
    HRESULT (WINAPI *get__NewEnum)(IUPnPDevices_P *, IUnknown **);
    HRESULT (WINAPI *get_Item)(IUPnPDevices_P *, BSTR, void **);
} IUPnPDevicesVtbl_P;
struct IUPnPDevices_P { const IUPnPDevicesVtbl_P *lpVtbl; };

typedef struct IUPnPDeviceFinder_P IUPnPDeviceFinder_P;
typedef struct IUPnPDeviceFinderVtbl_P {
    HRESULT (WINAPI *QueryInterface)(IUPnPDeviceFinder_P *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUPnPDeviceFinder_P *);
    ULONG   (WINAPI *Release)(IUPnPDeviceFinder_P *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPDeviceFinder_P *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPDeviceFinder_P *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPDeviceFinder_P *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPDeviceFinder_P *, DISPID, const GUID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *FindByType)(IUPnPDeviceFinder_P *, BSTR, DWORD, IUPnPDevices_P **);
} IUPnPDeviceFinderVtbl_P;
struct IUPnPDeviceFinder_P { const IUPnPDeviceFinderVtbl_P *lpVtbl; };

typedef struct {
    SOCKET udp_sock, tcp_sock;
    WORD udp_port, tcp_port;
    volatile LONG stop;
    volatile LONG chunked;
    const char *xml;
    int xml_len;
} UpnpSrv;

static DWORD WINAPI p_ssdp_srv(void *arg)
{
    UpnpSrv *s = (UpnpSrv *)arg;
    char buf[1024];
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(s->udp_sock, &rfds);
        struct timeval tv = { 0, 20000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        struct sockaddr_in from; int flen = (int)sizeof from;
        int n = recvfrom(s->udp_sock, buf, (int)sizeof buf - 1, 0, (struct sockaddr *)&from, &flen);
        if (n <= 0) continue;
        buf[n] = 0;
        if (!strstr(buf, "M-SEARCH")) continue;
        char resp[512];
        int rn = snprintf(resp, sizeof resp,
            "HTTP/1.1 200 OK\r\n"
            "LOCATION: http://127.0.0.1:%u/desc.xml\r\n"
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
            "USN: uuid:p159-upnp::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n",
            (unsigned)s->tcp_port);
        sendto(s->udp_sock, resp, rn, 0, (struct sockaddr *)&from, flen);
    }
    return 0;
}

static DWORD WINAPI p_http_srv(void *arg)
{
    UpnpSrv *s = (UpnpSrv *)arg;
    char req[1024];
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(s->tcp_sock, &rfds);
        struct timeval tv = { 0, 20000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(s->tcp_sock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        recv(c, req, (int)sizeof req - 1, 0);
        if (InterlockedCompareExchange(&s->chunked, 0, 0)) {
            const char *hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            send(c, hdr, (int)strlen(hdr), 0);
            int off = 0;
            while (off < s->xml_len) {
                int step = s->xml_len - off;
                if (step > 4096) step = 4096;
                char ch[32];
                int cn = snprintf(ch, sizeof ch, "%x\r\n", step);
                send(c, ch, cn, 0);
                send(c, s->xml + off, step, 0);
                send(c, "\r\n", 2, 0);
                off += step;
            }
            send(c, "0\r\n\r\n", 5, 0);
        } else {
            char hdr[256];
            int hn = snprintf(hdr, sizeof hdr,
                "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
                s->xml_len);
            send(c, hdr, hn, 0);
            int off = 0;
            while (off < s->xml_len) {
                int n = send(c, s->xml + off, s->xml_len - off, 0);
                if (n <= 0) break;
                off += n;
            }
        }
        closesocket(c);
    }
    return 0;
}

static void test_ssdp_upnp(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { CHECK(0, "upnp: WSAStartup"); return; }

    static const char xml[] =
        "<?xml version=\"1.0\"?><root><device>"
        "<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
        "<friendlyName>P159Router</friendlyName>"
        "<UDN>uuid:p159-upnp</UDN>"
        "</device></root>";
    UpnpSrv srv;
    memset(&srv, 0, sizeof srv);
    srv.udp_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    srv.tcp_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    srv.xml = xml; srv.xml_len = (int)(sizeof xml - 1);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int slen = (int)sizeof sa;
    bind(srv.udp_sock, (struct sockaddr *)&sa, slen);
    getsockname(srv.udp_sock, (struct sockaddr *)&sa, &slen);
    srv.udp_port = ntohs(sa.sin_port);

    sa.sin_port = 0;
    bind(srv.tcp_sock, (struct sockaddr *)&sa, slen);
    listen(srv.tcp_sock, 4);
    getsockname(srv.tcp_sock, (struct sockaddr *)&sa, &slen);
    srv.tcp_port = ntohs(sa.sin_port);

    char pbuf[32];
    snprintf(pbuf, sizeof pbuf, "%u", (unsigned)srv.udp_port);
    SetEnvironmentVariableA("TITANIA_TEST_SSDP_PORT", pbuf);

    HANDLE hu = CreateThread(NULL, 0, p_ssdp_srv, &srv, 0, NULL);
    HANDLE ht = CreateThread(NULL, 0, p_http_srv, &srv, 0, NULL);

    IUPnPDeviceFinder_P *finder = NULL;
    HRESULT hr = CoCreateInstance(&P_CLSID_UPnPDeviceFinder, NULL, CLSCTX_INPROC_SERVER,
                                  &P_IID_IUPnPDeviceFinder, (void **)&finder);
    CHECK(SUCCEEDED(hr) && finder != NULL, "upnp: CoCreateInstance hr=%#lx", (unsigned long)hr);
    if (finder) {
        BSTR bt = SysAllocString(L"urn:schemas-upnp-org:device:InternetGatewayDevice:1");
        for (int mode = 0; mode < 2; mode++) {
            InterlockedExchange(&srv.chunked, mode);
            IUPnPDevices_P *devs = NULL;
            hr = finder->lpVtbl->FindByType(finder, bt, 0, &devs);
            LONG cnt = 0;
            if (SUCCEEDED(hr) && devs) devs->lpVtbl->get_Count(devs, &cnt);
            CHECK(SUCCEEDED(hr) && devs && cnt >= 1, "upnp: mode=%d FindByType hr=%#lx cnt=%ld",
                  mode, (unsigned long)hr, cnt);
            if (devs) devs->lpVtbl->Release(devs);
        }
        SysFreeString(bt);
        finder->lpVtbl->Release(finder);
    }

    InterlockedExchange(&srv.stop, 1);
    WaitForSingleObject(hu, 2000); WaitForSingleObject(ht, 2000);
    CloseHandle(hu); CloseHandle(ht);
    closesocket(srv.udp_sock); closesocket(srv.tcp_sock);
    SetEnvironmentVariableA("TITANIA_TEST_SSDP_PORT", NULL);
    WSACleanup();
}

/* ========================================================================= */
/* 5. ntdll_sysinfo.cpp (SIB-O-N2-REGRESSION): SetThreadSelectedCpuSets      */
/* ========================================================================= */

static DWORD WINAPI cpuset_wait_thr(void *arg)
{
    WaitForSingleObject((HANDLE)arg, 10000);
    return 0;
}

static void test_cpuset_prune_watermark(void)
{
    typedef BOOL (WINAPI *pGetSys)(void *, ULONG, ULONG *, HANDLE, ULONG);
    typedef BOOL (WINAPI *pSetThr)(HANDLE, const ULONG *, ULONG);
    typedef BOOL (WINAPI *pGetThr)(HANDLE, ULONG *, ULONG, ULONG *);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pGetSys fnSys = (pGetSys)(void *)GetProcAddress(k32, "GetSystemCpuSetInformation");
    pSetThr fnSet = (pSetThr)(void *)GetProcAddress(k32, "SetThreadSelectedCpuSets");
    pGetThr fnGet = (pGetThr)(void *)GetProcAddress(k32, "GetThreadSelectedCpuSets");
    CHECK(fnSys && fnSet && fnGet, "cpuset: exports present");
    if (!fnSys || !fnSet || !fnGet) return;

    ULONG req = 0;
    fnSys(NULL, 0, &req, GetCurrentProcess(), 0);
    CHECK(req >= 32, "cpuset: GetSystemCpuSetInformation req=%lu", (unsigned long)req);
    BYTE *buf = (BYTE *)malloc(req);
    if (!buf) return;
    ULONG id0 = 0;
    if (fnSys(buf, req, &req, GetCurrentProcess(), 0)) {
        /* SYSTEM_CPU_SET_INFORMATION: Size(0), Type(4), Id(8) */
        memcpy(&id0, buf + 8, 4);
    }
    free(buf);
    CHECK(id0 != 0, "cpuset: valid cpu set id0=%lu", (unsigned long)id0);
    if (!id0) return;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    enum { NTHR = 72 };
    HANDLE th[NTHR];
    int live = 0;
    for (int i = 0; i < NTHR; i++) {
        th[i] = CreateThread(NULL, 65536, cpuset_wait_thr, ev, 0, NULL);
        if (th[i]) {
            live++;
            CHECK(fnSet(th[i], &id0, 1), "cpuset: initial set[%d]", i);
        }
    }
    CHECK(live == NTHR, "cpuset: spawned %d/%d threads", live, NTHR);

    /* Repeatedly update >64 live threads (growing watermark avoids O(N^2) prune every call) */
    for (int r = 0; r < 500; r++) {
        if (!fnSet(th[r % NTHR], &id0, 1)) { CHECK(0, "cpuset: repeat set %d", r); break; }
    }
    ULONG got = 0, need = 0;
    CHECK(fnGet(th[0], &got, 1, &need) && need == 1 && got == id0, "cpuset: get back id=%lu", (unsigned long)got);

    SetEvent(ev);
    for (int i = 0; i < NTHR; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    CloseHandle(ev);

    /* Verify self set + clear after threads exited */
    CHECK(fnSet(GetCurrentThread(), &id0, 1), "cpuset: set self");
    CHECK(fnSet(GetCurrentThread(), NULL, 0), "cpuset: clear self");
}

/* ========================================================================= */
/* 6. dbghelp.cpp (H20-S6-28-SIB): >64 debug dirs + >=4096B RSDS CodeView    */
/* ========================================================================= */

static void wr16(BYTE *p, WORD v) { memcpy(p, &v, 2); }
static void wr32(BYTE *p, DWORD v) { memcpy(p, &v, 4); }
static void wr64(BYTE *p, UINT64 v) { memcpy(p, &v, 8); }

static BOOL write_min_pdb(const char *path, const BYTE guid[16], DWORD age, const char *sym_name)
{
    const DWORD bs = 4096u, nblks = 7u;
    BYTE *img = (BYTE *)calloc(nblks, bs);
    if (!img) return FALSE;

    /* Stream 4 (block 5): S_PUB32 */
    BYTE *s4 = img + 5 * bs;
    WORD rlen = (WORD)(2 + 10 + strlen(sym_name) + 1);
    wr16(s4 + 0, rlen);
    wr16(s4 + 2, 0x110Eu); /* S_PUB32 */
    wr32(s4 + 4, 2u);
    wr32(s4 + 8, 0x120u);
    wr16(s4 + 12, 1u);
    memcpy(s4 + 14, sym_name, strlen(sym_name) + 1);
    DWORD s4_sz = (DWORD)(2u + rlen);

    /* Block 2: stream directory (6 streams) */
    BYTE *dir = img + 2 * bs;
    wr32(dir + 0, 6u);
    wr32(dir + 4, 0u);
    wr32(dir + 8, 32u);    /* s1: PDB info */
    wr32(dir + 12, 0u);    /* s2: TPI */
    wr32(dir + 16, 76u);   /* s3: DBI */
    wr32(dir + 20, s4_sz); /* s4: SymRec */
    wr32(dir + 24, 40u);   /* s5: sec hdr */
    wr32(dir + 28, 3u);    /* s1 blk */
    wr32(dir + 32, 4u);    /* s3 blk */
    wr32(dir + 36, 5u);    /* s4 blk */
    wr32(dir + 40, 6u);    /* s5 blk */
    DWORD dir_sz = 44u;

    /* Block 0: superblock */
    memcpy(img, "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0", 32);
    wr32(img + 32, bs); wr32(img + 36, 1u); wr32(img + 40, nblks);
    wr32(img + 44, dir_sz); wr32(img + 48, 0u); wr32(img + 52, 1u);

    /* Block 1: dir block map -> block 2 */
    wr32(img + 1 * bs, 2u);

    /* Block 3: Stream 1 (PDB info) */
    BYTE *s1 = img + 3 * bs;
    wr32(s1 + 0, 20000404u); wr32(s1 + 4, 0x55667788u); wr32(s1 + 8, age);
    memcpy(s1 + 12, guid, 16); wr32(s1 + 28, 0u);

    /* Block 4: Stream 3 (DBI) */
    BYTE *s3 = img + 4 * bs;
    wr32(s3 + 0, 0xFFFFFFFFu); wr32(s3 + 4, 19990903u); wr32(s3 + 8, age);
    wr16(s3 + 12, 0xFFFFu); wr16(s3 + 16, 0xFFFFu); wr16(s3 + 20, 4u);
    wr32(s3 + 48, 12u); wr16(s3 + 58, 0x8664u); wr16(s3 + 64 + 10, 5u);

    /* Block 6: Stream 5 (1 IMAGE_SECTION_HEADER VA=0x1000) */
    BYTE *sh = img + 6 * bs;
    memcpy(sh, ".text", 5); wr32(sh + 8, 0x1000u); wr32(sh + 12, 0x1000u);

    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { free(img); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, img, nblks * bs, &wr, NULL) && wr == nblks * bs;
    CloseHandle(hf);
    free(img);
    return ok;
}

/* Build a PE image (either in-memory mapped at VA layout or disk file layout)
 * with 70 IMAGE_DEBUG_DIRECTORY entries where entry #69 is CODEVIEW RSDS of 5000 bytes (>= 4096). */
static void fill_pe_70_cv5000(BYTE *buf, BOOL mapped, const BYTE guid[16], DWORD age, const char *pdb_path)
{
    const DWORD cv_sz = 5000u;
    const DWORD dd_off = mapped ? 0x1000u : 0x0200u;
    const DWORD cv_off = mapped ? 0x2000u : 0x1200u;

    wr16(buf + 0x00, 0x5A4D);
    wr32(buf + 0x3C, 0x80);
    BYTE *nt = buf + 0x80;
    wr32(nt + 0x00, 0x00004550);
#ifdef _WIN64
    const WORD opt_sz = 240;
    wr16(nt + 0x04, 0x8664); wr16(nt + 0x06, 1); wr32(nt + 0x08, 0x65432100);
    wr16(nt + 0x14, opt_sz); wr16(nt + 0x16, 0x2022);
    BYTE *opt = nt + 0x18;
    wr16(opt + 0x00, 0x020B); wr64(opt + 0x18, 0x180000000ULL);
    wr32(opt + 0x20, 0x1000); wr32(opt + 0x24, 0x0200);
    wr32(opt + 0x38, 0x5000); wr32(opt + 0x3C, 0x0200); wr32(opt + 0x6C, 16);
    wr32(opt + 160, 0x1000); wr32(opt + 164, 70u * (DWORD)sizeof(IMAGE_DEBUG_DIRECTORY));
#else
    const WORD opt_sz = 224;
    wr16(nt + 0x04, 0x014C); wr16(nt + 0x06, 1); wr32(nt + 0x08, 0x65432100);
    wr16(nt + 0x14, opt_sz); wr16(nt + 0x16, 0x2102);
    BYTE *opt = nt + 0x18;
    wr16(opt + 0x00, 0x010B); wr32(opt + 0x1C, 0x10000000U);
    wr32(opt + 0x20, 0x1000); wr32(opt + 0x24, 0x0200);
    wr32(opt + 0x38, 0x5000); wr32(opt + 0x3C, 0x0200); wr32(opt + 0x5C, 16);
    wr32(opt + 144, 0x1000); wr32(opt + 148, 70u * (DWORD)sizeof(IMAGE_DEBUG_DIRECTORY));
#endif
    BYTE *sec = opt + opt_sz;
    memcpy(sec, ".rdata", 6);
    wr32(sec + 0x08, 0x4000); wr32(sec + 0x0C, 0x1000);
    wr32(sec + 0x10, 0x4000); wr32(sec + 0x14, 0x0200);
    wr32(sec + 0x24, 0x40000040);

    IMAGE_DEBUG_DIRECTORY *dds = (IMAGE_DEBUG_DIRECTORY *)(buf + dd_off);
    for (DWORD i = 0; i < 69; i++) {
        dds[i].Type = 4; /* MISC */
        dds[i].SizeOfData = 16;
        dds[i].AddressOfRawData = 0x1F00;
        dds[i].PointerToRawData = 0x1100;
    }
    dds[69].Type = 2; /* CODEVIEW */
    dds[69].SizeOfData = cv_sz;
    dds[69].AddressOfRawData = 0x2000;
    dds[69].PointerToRawData = 0x1200;

    BYTE *cv = buf + cv_off;
    memcpy(cv, "RSDS", 4);
    memcpy(cv + 4, guid, 16);
    wr32(cv + 20, age);
    size_t plen = strlen(pdb_path);
    memcpy(cv + 24, pdb_path, plen + 1);
}

typedef struct {
    ULONG SizeOfStruct, TypeIndex;
    ULONG64 Reserved[2];
    ULONG Index, Size;
    ULONG64 ModBase;
    ULONG Flags;
    ULONG64 Value, Address;
    ULONG Register, Scope, Tag, NameLen, MaxNameLen;
    CHAR Name[1];
} T_SYM_INFO;

static void test_dbghelp_uncapped_cv(void)
{
    typedef BOOL    (WINAPI *pSymInit)(HANDLE, LPCSTR, BOOL);
    typedef BOOL    (WINAPI *pSymClean)(HANDLE);
    typedef DWORD64 (WINAPI *pSymLoadEx)(HANDLE, HANDLE, LPCSTR, LPCSTR, DWORD64, DWORD, void *, DWORD);
    typedef BOOL    (WINAPI *pSymUnload)(HANDLE, DWORD64);
    typedef BOOL    (WINAPI *pSymFromName)(HANDLE, LPCSTR, T_SYM_INFO *);
    typedef DWORD   (WINAPI *pSymGetOpt)(void);
    typedef DWORD   (WINAPI *pSymSetOpt)(DWORD);

    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL, "dbghelp: LoadLibrary");
    if (!dh) return;
    pSymInit     fnInit = (pSymInit)(void *)GetProcAddress(dh, "SymInitialize");
    pSymClean    fnClean = (pSymClean)(void *)GetProcAddress(dh, "SymCleanup");
    pSymLoadEx   fnLoad = (pSymLoadEx)(void *)GetProcAddress(dh, "SymLoadModuleEx");
    pSymUnload   fnUnload = (pSymUnload)(void *)GetProcAddress(dh, "SymUnloadModule64");
    pSymFromName fnName = (pSymFromName)(void *)GetProcAddress(dh, "SymFromName");
    pSymGetOpt   fnGetOpt = (pSymGetOpt)(void *)GetProcAddress(dh, "SymGetOptions");
    pSymSetOpt   fnSetOpt = (pSymSetOpt)(void *)GetProcAddress(dh, "SymSetOptions");
    CHECK(fnInit && fnClean && fnLoad && fnUnload && fnName && fnGetOpt && fnSetOpt, "dbghelp: exports");
    if (!fnInit || !fnClean || !fnLoad || !fnUnload || !fnName || !fnGetOpt || !fnSetOpt) return;

    char td[MAX_PATH], pdb_path[MAX_PATH], dll_path[MAX_PATH];
    GetTempPathA(MAX_PATH, td);
    snprintf(pdb_path, sizeof pdb_path, "%sp159_sym_%lu.pdb", td, GetCurrentProcessId());
    snprintf(dll_path, sizeof dll_path, "%sp159_mod_%lu.dll", td, GetCurrentProcessId());

    const BYTE good_guid[16] = { 0x11,0x22,0x33,0x44, 0x55,0x66, 0x77,0x88, 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01 };
    const BYTE bad_guid[16]  = { 0x99,0x88,0x77,0x66, 0x55,0x44, 0x33,0x22, 0x11,0x00,0xaa,0xbb,0xcc,0xdd,0xee,0xff };
    CHECK(write_min_pdb(pdb_path, good_guid, 7u, "Post159SymFunc"), "dbghelp: write_min_pdb");

    /* Write on-disk PE DLL with 70 debug entries + 5000B RSDS pointing to pdb_path */
    BYTE *disk_pe = (BYTE *)calloc(1, 0x4200);
    CHECK(disk_pe != NULL, "dbghelp: alloc disk_pe");
    if (disk_pe) {
        fill_pe_70_cv5000(disk_pe, FALSE, good_guid, 7u, pdb_path);
        HANDLE hf = CreateFileA(dll_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, disk_pe, 0x4200, &w, NULL); CloseHandle(hf); }
        free(disk_pe);
    }

    HANDLE proc = GetCurrentProcess();
    DWORD old_opt = fnGetOpt();
    fnSetOpt(old_opt & ~(0x00000040u /* SYMOPT_LOAD_ANYTHING */ | 0x00000004u /* SYMOPT_DEFERRED_LOADS */));
    CHECK(fnInit(proc, NULL, FALSE), "dbghelp: SymInitialize");

    BYTE sbuf[sizeof(T_SYM_INFO) + 128];
    T_SYM_INFO *si = (T_SYM_INFO *)sbuf;

    /* 6a. In-memory mapped PE (exercises load_pdb lines 2997 & 3003): entry #69, 5000B RSDS */
    BYTE *mem_pe = (BYTE *)VirtualAlloc(NULL, 0x5000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem_pe != NULL, "dbghelp: VirtualAlloc mem_pe");
    if (mem_pe) {
        fill_pe_70_cv5000(mem_pe, TRUE, good_guid, 7u, pdb_path);
        DWORD64 base = (DWORD64)(ULONG_PTR)mem_pe;
        /* Image name differs from pdb_path, so ONLY RSDS entry #69 (5000B) can locate pdb_path!
         * Win11 26100 S143-RP-01: non-virtual missing image name requires SYMOPT_DEFERRED_LOADS (4). */
        fnSetOpt((old_opt & ~0x00000040u) | 0x00000004u /* SYMOPT_DEFERRED_LOADS */);
        CHECK(fnLoad(proc, NULL, "p159_inmem_unrelated.dll", "p159_mem", base, 0x5000, NULL, 0) == base,
              "dbghelp: SymLoadModuleEx in-memory");
        fnSetOpt(old_opt & ~(0x00000040u /* SYMOPT_LOAD_ANYTHING */ | 0x00000004u /* SYMOPT_DEFERRED_LOADS */));
        memset(sbuf, 0, sizeof sbuf); si->SizeOfStruct = sizeof(T_SYM_INFO); si->MaxNameLen = 128;
        CHECK(fnName(proc, "Post159SymFunc", si) && si->Address == base + 0x1120,
              "H20-S6-28-SIB: in-memory load_pdb entry #69 (5000B RSDS) failed to load symbol");
        fnUnload(proc, base);

        /* Mismatched GUID in entry #69 (5000B RSDS) must reject pdb_path even when named directly */
        memset(mem_pe, 0, 0x5000);
        fill_pe_70_cv5000(mem_pe, TRUE, bad_guid, 7u, pdb_path);
        CHECK(fnLoad(proc, NULL, pdb_path, "p159_bad", base, 0x5000, NULL, 0) == base,
              "dbghelp: SymLoadModuleEx mismatch");
        memset(sbuf, 0, sizeof sbuf); si->SizeOfStruct = sizeof(T_SYM_INFO); si->MaxNameLen = 128;
        CHECK(!fnName(proc, "Post159SymFunc", si),
              "H20-S6-28-SIB: mismatched GUID in entry #69 (5000B RSDS) wrongly loaded PDB");
        fnUnload(proc, base);
        VirtualFree(mem_pe, 0, MEM_RELEASE);
    }

    /* 6b. On-disk PE at unmapped base (exercises read_pe_file_debug_info / read_pe_sig_info) */
    DWORD64 fbase = 0x42000000ULL;
    CHECK(fnLoad(proc, NULL, dll_path, "p159_disk", fbase, 0x5000, NULL, 0) == fbase,
          "dbghelp: SymLoadModuleEx on-disk");
    memset(sbuf, 0, sizeof sbuf); si->SizeOfStruct = sizeof(T_SYM_INFO); si->MaxNameLen = 128;
    CHECK(fnName(proc, "Post159SymFunc", si) && si->Address == fbase + 0x1120,
          "H20-S6-28-SIB: on-disk read_pe_sig_info entry #69 (5000B RSDS) failed to load symbol");
    fnUnload(proc, fbase);

    fnClean(proc);
    fnSetOpt(old_opt);
    DeleteFileA(dll_path);
    DeleteFileA(pdb_path);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) >= 0, "CoInitializeEx");

    test_dshow_p1();
    test_actctx_empty_deact();
    test_shell32_unique_name();
    test_ssdp_upnp();
    test_cpuset_prune_watermark();
    test_dbghelp_uncapped_cv();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails == 0) {
        printf("TEST_POST159_P1_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_POST159_P1_1440 FAIL (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
