/*
 * Hunt 32 P1 COMDAT tt_peek_table wave w1440-h32-comdat-b2 (H32-AV-05 + H32-UNIFY-13 #4):
 * Exercises live tt_peek_resume guest fault recovery across the 5 modified COMDAT TUs
 * (dxva2, xaudio2_voice, mfsource, dwrite_fallback, uiautomation + uia_patterns.inc)
 * and the unified tt::can_alloc_hw guard in wic_codecs.
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <mmreg.h>
#include <xaudio2.h>
#include <xapo.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <dwrite_2.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #cond); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define STG_E_INVALIDPOINTER_ ((HRESULT)0x80030009u)

static void *g_noaccess = NULL;
static void *g_ro = NULL;
static char *g_straddle = NULL; /* page 0 RW, page 1 NOACCESS */

static int setup_guard_pages(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_straddle = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_noaccess || !g_ro || !g_straddle) return 0;
    DWORD oldp = 0;
    if (!VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp)) return 0;
    if (!VirtualProtect(g_straddle + 4096, 4096, PAGE_NOACCESS, &oldp)) return 0;
    return 1;
}

/* ================================================================ 1. DXVA2 */

static const GUID kIID_IDirect3DDevice9 =
    { 0xd0223b96, 0xbf7a, 0x43fd, { 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb } };
static const GUID kIID_IDirectXVideoDecoderService =
    { 0xfc51a551, 0xd5e7, 0x11d9, { 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02 } };
static const GUID kDXVA2_ModeH264_E =
    { 0x1b81be68, 0xa0c7, 0x11d3, { 0xb9, 0x84, 0x00, 0xc0, 0x4f, 0x2e, 0x73, 0xc5 } };

typedef struct MockD3DObj { void **vtbl; LONG refs; } MockD3DObj;
static void *g_d3d_dev_vtbl[119];
static void *g_d3d_surf_vtbl[3];
static LONG g_dxva_surfs_alive = 0;
static void *g_flip_ro_on_addref = NULL;

static ULONG WINAPI d3d_addref(MockD3DObj *o)
{
    if (g_flip_ro_on_addref) {
        DWORD oldp = 0;
        VirtualProtect(g_flip_ro_on_addref, 4096, PAGE_READONLY, &oldp);
        g_flip_ro_on_addref = NULL;
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI d3d_dev_release(MockD3DObj *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static ULONG WINAPI d3d_surf_release(MockD3DObj *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) { InterlockedDecrement(&g_dxva_surfs_alive); free(o); }
    return (ULONG)r;
}
static HRESULT WINAPI d3d_qi(MockD3DObj *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IDirect3DDevice9)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI d3d_create_rt(MockD3DObj *o, UINT w, UINT h, D3DFORMAT f, D3DMULTISAMPLE_TYPE m,
                                    DWORD q, BOOL l, MockD3DObj **s, HANDLE *sh)
{
    (void)o; (void)w; (void)h; (void)f; (void)m; (void)q; (void)l; (void)sh;
    MockD3DObj *p = (MockD3DObj *)calloc(1, sizeof(*p));
    if (!p) return E_OUTOFMEMORY;
    p->vtbl = g_d3d_surf_vtbl;
    p->refs = 1;
    InterlockedIncrement(&g_dxva_surfs_alive);
    *s = p;
    return S_OK;
}

static HRESULT WINAPI d3d_create_plain(MockD3DObj *o, UINT w, UINT h, D3DFORMAT f, D3DPOOL pool,
                                       MockD3DObj **s, HANDLE *sh)
{
    (void)o; (void)w; (void)h; (void)f; (void)pool; (void)sh;
    MockD3DObj *p = (MockD3DObj *)calloc(1, sizeof(*p));
    if (!p) return E_OUTOFMEMORY;
    p->vtbl = g_d3d_surf_vtbl;
    p->refs = 1;
    InterlockedIncrement(&g_dxva_surfs_alive);
    *s = p;
    return S_OK;
}

static void test_dxva2(void)
{
    typedef HRESULT (WINAPI *fn_create_vs)(IDirect3DDevice9 *, REFIID, void **);
    HMODULE h = LoadLibraryA("dxva2.dll");
    CHECK(h != NULL, "LoadLibrary dxva2.dll");
    if (!h) return;
    fn_create_vs pCreateVS = (fn_create_vs)(void *)GetProcAddress(h, "DXVA2CreateVideoService");
    CHECK(pCreateVS != NULL, "DXVA2CreateVideoService");
    if (!pCreateVS) return;

    memset(g_d3d_dev_vtbl, 0, sizeof(g_d3d_dev_vtbl));
    g_d3d_dev_vtbl[0] = (void *)d3d_qi;
    g_d3d_dev_vtbl[1] = (void *)d3d_addref;
    g_d3d_dev_vtbl[2] = (void *)d3d_dev_release;
    g_d3d_dev_vtbl[28] = (void *)d3d_create_rt;
    g_d3d_dev_vtbl[36] = (void *)d3d_create_plain;
    g_d3d_surf_vtbl[0] = (void *)d3d_qi;
    g_d3d_surf_vtbl[1] = (void *)d3d_addref;
    g_d3d_surf_vtbl[2] = (void *)d3d_surf_release;

    MockD3DObj dev = { g_d3d_dev_vtbl, 1 };
    IDirectXVideoDecoderService *svc = NULL;
    HRESULT hr = pCreateVS((IDirect3DDevice9 *)&dev, &kIID_IDirectXVideoDecoderService, (void **)&svc);
    CHECK(hr == S_OK && svc != NULL, "DXVA2CreateVideoService hr=0x%08lx", (unsigned long)hr);
    if (!svc) return;

    IDirect3DSurface9 *rt = NULL;
    hr = IDirectXVideoDecoderService_CreateSurface(svc, 64, 64, 0, D3DFMT_X8R8G8B8, D3DPOOL_DEFAULT, 0,
                                                   DXVA2_VideoDecoderRenderTarget, &rt, NULL);
    CHECK(hr == S_OK && rt != NULL, "CreateSurface hr=0x%08lx", (unsigned long)hr);
    if (!rt) { IDirectXVideoDecoderService_Release(svc); return; }

    DXVA2_VideoDesc vd;
    memset(&vd, 0, sizeof(vd));
    vd.SampleWidth = 64;
    vd.SampleHeight = 64;
    vd.Format = D3DFMT_X8R8G8B8;
    DXVA2_ConfigPictureDecode cfg;
    memset(&cfg, 0, sizeof(cfg));
    IDirectXVideoDecoder *dec = NULL;
    hr = IDirectXVideoDecoderService_CreateVideoDecoder(svc, &kDXVA2_ModeH264_E, &vd, &cfg, &rt, 1, &dec);
    CHECK(hr == S_OK && dec != NULL, "CreateVideoDecoder hr=0x%08lx", (unsigned long)hr);
    if (dec) {
        /* GetCreationParameters: RO out pointers and post-AddRef RO flip (tt_probe_poke_copy fault recovery) */
        GUID g;
        DXVA2_VideoDesc vd_out;
        DXVA2_ConfigPictureDecode cfg_out;
        IDirect3DSurface9 **rts_out = NULL;
        UINT num_out = 0;

        hr = IDirectXVideoDecoder_GetCreationParameters(dec, (GUID *)g_ro, &vd_out, &cfg_out, &rts_out, &num_out);
        CHECK(hr == E_POINTER, "GetCreationParameters RO guid hr=0x%08lx", (unsigned long)hr);

        void *flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(flip_page != NULL, "VirtualAlloc flip_page");
        if (flip_page) {
            LONG refs_before = ((MockD3DObj *)rt)->refs;
            g_flip_ro_on_addref = flip_page;
            hr = IDirectXVideoDecoder_GetCreationParameters(dec, &g, &vd_out, &cfg_out,
                                                            (IDirect3DSurface9 ***)flip_page, &num_out);
            g_flip_ro_on_addref = NULL;
            CHECK(hr == E_POINTER, "GetCreationParameters post-AddRef RO flip hr=0x%08lx", (unsigned long)hr);
            CHECK(((MockD3DObj *)rt)->refs == refs_before, "GetCreationParameters RO rollback refcount %ld==%ld",
                  (long)((MockD3DObj *)rt)->refs, (long)refs_before);
            VirtualFree(flip_page, 0, MEM_RELEASE);
        }

        hr = IDirectXVideoDecoder_GetCreationParameters(dec, &g, &vd_out, &cfg_out, &rts_out, &num_out);
        CHECK(hr == S_OK && num_out == 1 && rts_out != NULL && IsEqualGUID(&g, &kDXVA2_ModeH264_E),
              "GetCreationParameters valid hr=0x%08lx n=%u", (unsigned long)hr, num_out);
        if (rts_out) {
            for (UINT i = 0; i < num_out; i++) if (rts_out[i]) IUnknown_Release((IUnknown *)rts_out[i]);
            CoTaskMemFree(rts_out);
        }

        /* Execute: BeginFrame -> bad params / bad buffer array / >16 heap path / straddle guard / valid */
        hr = IDirectXVideoDecoder_BeginFrame(dec, rt, NULL);
        CHECK(hr == S_OK, "BeginFrame hr=0x%08lx", (unsigned long)hr);

        hr = IDirectXVideoDecoder_Execute(dec, (const DXVA2_DecodeExecuteParams *)g_noaccess);
        CHECK(hr == E_POINTER, "Execute NOACCESS params hr=0x%08lx", (unsigned long)hr);

        DXVA2_DecodeExecuteParams ep;
        memset(&ep, 0, sizeof(ep));
        ep.NumCompBuffers = 1;
        ep.pCompressedBuffers = (DXVA2_DecodeBufferDesc *)g_noaccess;
        hr = IDirectXVideoDecoder_Execute(dec, &ep);
        CHECK(hr == E_INVALIDARG, "Execute NOACCESS buffers hr=0x%08lx", (unsigned long)hr);

        /* Straddle valid -> NOACCESS boundary */
        ep.NumCompBuffers = 2;
        ep.pCompressedBuffers = (DXVA2_DecodeBufferDesc *)(g_straddle + 4096 - sizeof(DXVA2_DecodeBufferDesc));
        hr = IDirectXVideoDecoder_Execute(dec, &ep);
        CHECK(hr == E_INVALIDARG, "Execute straddling buffers hr=0x%08lx", (unsigned long)hr);

        /* >16 buffers (heap path, replacing tt::guest_array) */
        DXVA2_DecodeBufferDesc bufs[20];
        memset(bufs, 0, sizeof(bufs));
        for (int i = 0; i < 20; i++) bufs[i].CompressedBufferType = DXVA2_PictureParametersBufferType;
        ep.NumCompBuffers = 20;
        ep.pCompressedBuffers = bufs;
        hr = IDirectXVideoDecoder_Execute(dec, &ep);
        CHECK(hr == S_OK, "Execute 20 valid buffers hr=0x%08lx", (unsigned long)hr);

        bufs[19].CompressedBufferType = 999;
        hr = IDirectXVideoDecoder_Execute(dec, &ep);
        CHECK(hr == E_INVALIDARG, "Execute invalid buffer type hr=0x%08lx", (unsigned long)hr);

        hr = IDirectXVideoDecoder_EndFrame(dec, NULL);
        CHECK(hr == S_OK, "EndFrame hr=0x%08lx", (unsigned long)hr);
        IDirectXVideoDecoder_Release(dec);
    }
    IUnknown_Release((IUnknown *)rt);
    IDirectXVideoDecoderService_Release(svc);
    CHECK(g_dxva_surfs_alive == 0, "DXVA2 surfaces freed (%ld)", (long)g_dxva_surfs_alive);
}

/* ================================================================ 2. XAudio2 Voice */

static void test_xaudio2_voice(void)
{
    typedef HRESULT (WINAPI *fn_xa2_create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
    HMODULE h = LoadLibraryA("xaudio2_9.dll");
    if (!h) h = LoadLibraryA("xaudio2_8.dll");
    CHECK(h != NULL, "LoadLibrary xaudio2");
    if (!h) return;
    fn_xa2_create pCreate = (fn_xa2_create)(void *)GetProcAddress(h, "XAudio2Create");
    CHECK(pCreate != NULL, "XAudio2Create");
    if (!pCreate) return;

    IXAudio2 *xa = NULL;
    HRESULT hr = pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && xa != NULL, "XAudio2Create hr=0x%08lx", (unsigned long)hr);
    if (!xa) return;

    /* CreateMasteringVoice with RO out -> XAUDIO2_E_INVALID_CALL */
    hr = IXAudio2_CreateMasteringVoice(xa, (IXAudio2MasteringVoice **)g_ro, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    CHECK(hr == XAUDIO2_E_INVALID_CALL, "CreateMasteringVoice RO out hr=0x%08lx", (unsigned long)hr);

    IXAudio2MasteringVoice *master = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    CHECK(hr == S_OK && master != NULL, "CreateMasteringVoice valid hr=0x%08lx", (unsigned long)hr);
    if (!master) { IXAudio2_Release(xa); return; }

    /* CreateSubmixVoice with RO out -> XAUDIO2_E_INVALID_CALL, then valid */
    hr = IXAudio2_CreateSubmixVoice(xa, (IXAudio2SubmixVoice **)g_ro, 2, 48000, XAUDIO2_VOICE_USEFILTER, 0, NULL, NULL);
    CHECK(hr == XAUDIO2_E_INVALID_CALL, "CreateSubmixVoice RO out hr=0x%08lx", (unsigned long)hr);

    IXAudio2SubmixVoice *sub = NULL;
    hr = IXAudio2_CreateSubmixVoice(xa, &sub, 2, 48000, XAUDIO2_VOICE_USEFILTER, 0, NULL, NULL);
    CHECK(hr == S_OK && sub != NULL, "CreateSubmixVoice valid hr=0x%08lx", (unsigned long)hr);

    /* CreateSourceVoice with RO out -> XAUDIO2_E_INVALID_CALL, then valid */
    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;

    hr = IXAudio2_CreateSourceVoice(xa, (IXAudio2SourceVoice **)g_ro, &wf, XAUDIO2_VOICE_USEFILTER, 2.0f, NULL, NULL, NULL);
    CHECK(hr == XAUDIO2_E_INVALID_CALL, "CreateSourceVoice RO out hr=0x%08lx", (unsigned long)hr);

    XAUDIO2_SEND_DESCRIPTOR send_desc = { XAUDIO2_SEND_USEFILTER, (IXAudio2Voice *)master };
    XAUDIO2_VOICE_SENDS sends = { 1, &send_desc };
    IXAudio2SourceVoice *src = NULL;
    hr = IXAudio2_CreateSourceVoice(xa, &src, &wf, XAUDIO2_VOICE_USEFILTER, 2.0f, NULL, &sends, NULL);
    CHECK(hr == S_OK && src != NULL, "CreateSourceVoice valid hr=0x%08lx", (unsigned long)hr);

    if (src) {
        /* Exercise all voice_probe_r / voice_probe_w / tt_probe_peek_copy fault-recovery paths */
        IXAudio2SourceVoice_GetVolume(src, (float *)g_ro);
        IXAudio2SourceVoice_GetChannelVolumes(src, 2, (float *)g_ro);
        hr = IXAudio2SourceVoice_SetChannelVolumes(src, 2, (const float *)g_noaccess, XAUDIO2_COMMIT_NOW);
        CHECK(hr == XAUDIO2_E_INVALID_CALL, "SetChannelVolumes NOACCESS hr=0x%08lx", (unsigned long)hr);

        IXAudio2SourceVoice_GetFilterParameters(src, (XAUDIO2_FILTER_PARAMETERS *)g_ro);
        hr = IXAudio2SourceVoice_SetFilterParameters(src, (const XAUDIO2_FILTER_PARAMETERS *)g_noaccess, XAUDIO2_COMMIT_NOW);
        CHECK(hr == XAUDIO2_E_INVALID_CALL, "SetFilterParameters NOACCESS hr=0x%08lx", (unsigned long)hr);

        IXAudio2SourceVoice_GetOutputFilterParameters(src, (IXAudio2Voice *)master, (XAUDIO2_FILTER_PARAMETERS *)g_ro);
        hr = IXAudio2SourceVoice_SetOutputFilterParameters(src, (IXAudio2Voice *)master,
                                                           (const XAUDIO2_FILTER_PARAMETERS *)g_noaccess, XAUDIO2_COMMIT_NOW);
        CHECK(hr == XAUDIO2_E_INVALID_CALL, "SetOutputFilterParameters NOACCESS hr=0x%08lx", (unsigned long)hr);

        IXAudio2SourceVoice_GetOutputMatrix(src, (IXAudio2Voice *)master, 2, 2, (float *)g_ro);
        hr = IXAudio2SourceVoice_SetOutputMatrix(src, (IXAudio2Voice *)master, 2, 2, (const float *)g_noaccess, XAUDIO2_COMMIT_NOW);
        CHECK(hr == XAUDIO2_E_INVALID_CALL, "SetOutputMatrix NOACCESS hr=0x%08lx", (unsigned long)hr);

        /* SetEffectParameters deferred opset: small & large NOACCESS */
        hr = IXAudio2SourceVoice_SetEffectParameters(src, 0, g_noaccess, 16, 1);
        CHECK(hr == XAUDIO2_E_INVALID_CALL, "SetEffectParameters small NOACCESS hr=0x%08lx", (unsigned long)hr);
        hr = IXAudio2SourceVoice_SetEffectParameters(src, 0, g_noaccess, 4096, 1);
        CHECK(hr == XAUDIO2_E_INVALID_CALL, "SetEffectParameters large NOACCESS hr=0x%08lx", (unsigned long)hr);

        /* SourceVoice-specific: GetState, GetFrequencyRatio, SubmitSourceBuffer */
        IXAudio2SourceVoice_GetState(src, (XAUDIO2_VOICE_STATE *)g_ro, 0);
        IXAudio2SourceVoice_GetFrequencyRatio(src, (float *)g_ro);
        hr = IXAudio2SourceVoice_SubmitSourceBuffer(src, (const XAUDIO2_BUFFER *)g_noaccess, NULL);
        CHECK(hr == XAUDIO2_E_INVALID_CALL, "SubmitSourceBuffer NOACCESS hdr hr=0x%08lx", (unsigned long)hr);

        XAUDIO2_BUFFER bad_buf;
        memset(&bad_buf, 0, sizeof(bad_buf));
        bad_buf.AudioBytes = 16;
        bad_buf.pAudioData = (const BYTE *)g_noaccess;
        hr = IXAudio2SourceVoice_SubmitSourceBuffer(src, &bad_buf, NULL);
        CHECK(hr == XAUDIO2_E_INVALID_CALL, "SubmitSourceBuffer NOACCESS data hr=0x%08lx", (unsigned long)hr);

        /* Valid calls still work after fault recovery */
        float vol = 0.0f, ratio = 0.0f;
        float chv[2] = { 0.5f, 0.75f }, chv_out[2] = { 0, 0 };
        CHECK(IXAudio2SourceVoice_SetVolume(src, 0.5f, XAUDIO2_COMMIT_NOW) == S_OK, "SetVolume valid");
        IXAudio2SourceVoice_GetVolume(src, &vol);
        CHECK(vol == 0.5f, "GetVolume valid=%f", vol);
        CHECK(IXAudio2SourceVoice_SetChannelVolumes(src, 2, chv, XAUDIO2_COMMIT_NOW) == S_OK, "SetChannelVolumes valid");
        IXAudio2SourceVoice_GetChannelVolumes(src, 2, chv_out);
        CHECK(chv_out[0] == 0.5f && chv_out[1] == 0.75f, "GetChannelVolumes valid");
        CHECK(IXAudio2SourceVoice_SetFrequencyRatio(src, 1.25f, XAUDIO2_COMMIT_NOW) == S_OK, "SetFrequencyRatio valid");
        IXAudio2SourceVoice_GetFrequencyRatio(src, &ratio);
        CHECK(ratio == 1.25f, "GetFrequencyRatio valid=%f", ratio);

        BYTE pcm[64];
        memset(pcm, 0, sizeof(pcm));
        XAUDIO2_BUFFER ok_buf;
        memset(&ok_buf, 0, sizeof(ok_buf));
        ok_buf.AudioBytes = sizeof(pcm);
        ok_buf.pAudioData = pcm;
        CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &ok_buf, NULL) == S_OK, "SubmitSourceBuffer valid");
        XAUDIO2_VOICE_STATE st;
        memset(&st, 0, sizeof(st));
        IXAudio2SourceVoice_GetState(src, &st, 0);
        CHECK(st.BuffersQueued == 1, "GetState valid queued=%u", st.BuffersQueued);

        IXAudio2SourceVoice_DestroyVoice(src);
    }
    if (sub) {
        IXAudio2SubmixVoice_GetVolume(sub, (float *)g_ro);
        IXAudio2SubmixVoice_DestroyVoice(sub);
    }
    IXAudio2MasteringVoice_GetVolume(master, (float *)g_ro);
    IXAudio2MasteringVoice_DestroyVoice(master);
    IXAudio2_Release(xa);
}

/* ================================================================ 3. MFSource */

static void test_mfsource(void)
{
    typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_MFShutdown)(void);
    typedef HRESULT (WINAPI *fn_MFCreateMFByteStreamOnStream)(IStream *, IMFByteStream **);
    typedef HRESULT (WINAPI *fn_MFCreateStreamOnMFByteStream)(IMFByteStream *, IStream **);

    HMODULE h = LoadLibraryA("mfplat.dll");
    CHECK(h != NULL, "LoadLibrary mfplat.dll");
    if (!h) return;
    fn_MFStartup pStartup = (fn_MFStartup)(void *)GetProcAddress(h, "MFStartup");
    fn_MFShutdown pShutdown = (fn_MFShutdown)(void *)GetProcAddress(h, "MFShutdown");
    fn_MFCreateMFByteStreamOnStream pBsOnSt =
        (fn_MFCreateMFByteStreamOnStream)(void *)GetProcAddress(h, "MFCreateMFByteStreamOnStream");
    fn_MFCreateStreamOnMFByteStream pStOnBs =
        (fn_MFCreateStreamOnMFByteStream)(void *)GetProcAddress(h, "MFCreateStreamOnMFByteStream");
    CHECK(pStartup && pShutdown && pBsOnSt && pStOnBs, "mfplat exports");
    if (!pStartup || !pShutdown || !pBsOnSt || !pStOnBs) return;

    HRESULT hr = pStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IStream *backing = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &backing);
    CHECK(hr == S_OK && backing != NULL, "CreateStreamOnHGlobal hr=0x%08lx", (unsigned long)hr);
    if (backing) {
        const char payload[] = "0123456789ABCDEF";
        ULONG wr = 0;
        IStream_Write(backing, payload, 16, &wr);
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(backing, z, STREAM_SEEK_SET, NULL);

        /* Two distinct IMFByteStreams on the same backing IStream -> triggers tt_copy_in_stream<IStream_> */
        IMFByteStream *bs1 = NULL, *bs2 = NULL;
        IStream *is1 = NULL, *is2 = NULL;
        CHECK(pBsOnSt(backing, &bs1) == S_OK && bs1 != NULL, "bs1");
        CHECK(pBsOnSt(backing, &bs2) == S_OK && bs2 != NULL, "bs2");
        if (bs1 && bs2) {
            CHECK(pStOnBs(bs1, &is1) == S_OK && is1 != NULL, "is1");
            CHECK(pStOnBs(bs2, &is2) == S_OK && is2 != NULL, "is2");
        }
        if (is1 && is2) {
            char buf[16];
            /* RO out pointers on Read / Write / Seek */
            hr = IStream_Read(is1, buf, 4, (ULONG *)g_ro);
            CHECK(hr == STG_E_INVALIDPOINTER_, "ByteStreamIStream::Read RO got hr=0x%08lx", (unsigned long)hr);
            hr = IStream_Write(is1, payload, 4, (ULONG *)g_ro);
            CHECK(hr == STG_E_INVALIDPOINTER_, "ByteStreamIStream::Write RO written hr=0x%08lx", (unsigned long)hr);
            hr = IStream_Seek(is1, z, STREAM_SEEK_SET, (ULARGE_INTEGER *)g_ro);
            CHECK(hr == STG_E_INVALIDPOINTER_, "ByteStreamIStream::Seek RO newpos hr=0x%08lx", (unsigned long)hr);

            /* Overlapping CopyTo on same backing stream (exercises tt_copy_in_stream<IStream_>) */
            LARGE_INTEGER off4 = { { 4, 0 } };
            ULARGE_INTEGER cb = { { 8, 0 } }, rd = { { 0, 0 } }, w2 = { { 0, 0 } };
            CHECK(IStream_Seek(is1, z, STREAM_SEEK_SET, NULL) == S_OK, "seek is1=0");
            CHECK(IStream_Seek(is2, off4, STREAM_SEEK_SET, NULL) == S_OK, "seek is2=4");
            hr = IStream_CopyTo(is1, is2, cb, (ULARGE_INTEGER *)g_ro, &w2);
            CHECK(hr == STG_E_INVALIDPOINTER_, "CopyTo RO pcbRead hr=0x%08lx", (unsigned long)hr);

            hr = IStream_CopyTo(is1, is2, cb, &rd, &w2);
            CHECK(hr == S_OK && rd.QuadPart == 8 && w2.QuadPart == 8,
                  "CopyTo valid hr=0x%08lx rd=%llu wr=%llu",
                  (unsigned long)hr, (unsigned long long)rd.QuadPart, (unsigned long long)w2.QuadPart);

            memset(buf, 0, sizeof(buf));
            ULONG got = 0;
            IStream_Seek(is1, z, STREAM_SEEK_SET, NULL);
            hr = IStream_Read(is1, buf, 16, &got);
            CHECK(hr == S_OK && got == 16 && memcmp(buf, "012301234567CDEF", 16) == 0,
                  "CopyTo overlap data=%.16s", buf);
        }
        if (is2) IStream_Release(is2);
        if (is1) IStream_Release(is1);
        if (bs2) IMFByteStream_Release(bs2);
        if (bs1) IMFByteStream_Release(bs1);
        IStream_Release(backing);
    }
    pShutdown();
}

/* ================================================================ 4. DWrite FallbackBuilder */

static const GUID kIID_IDWriteFactory2 =
    { 0x0439fc60, 0xca44, 0x4994, { 0x8d, 0xee, 0x3a, 0x9a, 0xf7, 0xb7, 0x32, 0xec } };

static void test_dwrite_fallback(void)
{
    typedef HRESULT (WINAPI *fn_DWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    HMODULE h = LoadLibraryA("dwrite.dll");
    CHECK(h != NULL, "LoadLibrary dwrite.dll");
    if (!h) return;
    fn_DWriteCreateFactory pCreate = (fn_DWriteCreateFactory)(void *)GetProcAddress(h, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;

    IDWriteFactory2 *f2 = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_ISOLATED, &kIID_IDWriteFactory2, (IUnknown **)&f2);
    CHECK(hr == S_OK && f2 != NULL, "DWriteCreateFactory2 hr=0x%08lx", (unsigned long)hr);
    if (!f2) return;

    IDWriteFontFallbackBuilder *b = NULL;
    hr = IDWriteFactory2_CreateFontFallbackBuilder(f2, &b);
    CHECK(hr == S_OK && b != NULL, "CreateFontFallbackBuilder hr=0x%08lx", (unsigned long)hr);
    if (b) {
        DWRITE_UNICODE_RANGE range = { 0x0041, 0x005A };
        const WCHAR *fam_ok = L"Arial";
        const WCHAR *fam_bad = (const WCHAR *)g_noaccess;
        /* Straddling WCHAR string without NUL terminator into NOACCESS page */
        WCHAR *strad_w = (WCHAR *)(g_straddle + 4096 - 4 * sizeof(WCHAR));
        strad_w[0] = L'A'; strad_w[1] = L'B'; strad_w[2] = L'C'; strad_w[3] = L'D';
        const WCHAR *fam_strad = strad_w;

        hr = IDWriteFontFallbackBuilder_AddMapping(b, &range, 1, &fam_ok, 1, NULL,
                                                   (const WCHAR *)g_noaccess, NULL, 1.0f);
        CHECK(hr == E_INVALIDARG, "AddMapping NOACCESS locale hr=0x%08lx", (unsigned long)hr);

        hr = IDWriteFontFallbackBuilder_AddMapping(b, &range, 1, &fam_ok, 1, NULL,
                                                   NULL, (const WCHAR *)g_noaccess, 1.0f);
        CHECK(hr == E_INVALIDARG, "AddMapping NOACCESS base_family hr=0x%08lx", (unsigned long)hr);

        hr = IDWriteFontFallbackBuilder_AddMapping(b, &range, 1, &fam_bad, 1, NULL, NULL, NULL, 1.0f);
        CHECK(hr == E_INVALIDARG, "AddMapping NOACCESS family hr=0x%08lx", (unsigned long)hr);

        hr = IDWriteFontFallbackBuilder_AddMapping(b, &range, 1, &fam_strad, 1, NULL, NULL, NULL, 1.0f);
        CHECK(hr == E_INVALIDARG, "AddMapping straddling family hr=0x%08lx", (unsigned long)hr);

        hr = IDWriteFontFallbackBuilder_AddMapping(b, &range, 1, &fam_ok, 1, NULL, L"en-US", L"Segoe UI", 1.0f);
        CHECK(hr == S_OK, "AddMapping valid hr=0x%08lx", (unsigned long)hr);

        IDWriteFontFallback *fb = NULL;
        hr = IDWriteFontFallbackBuilder_CreateFontFallback(b, &fb);
        CHECK(hr == S_OK && fb != NULL, "CreateFontFallback valid hr=0x%08lx", (unsigned long)hr);
        if (fb) IDWriteFontFallback_Release(fb);
        IDWriteFontFallbackBuilder_Release(b);
    }
    IDWriteFactory2_Release(f2);
}

/* ================================================================ 5. UI Automation */

static const GUID kCLSID_CUIAutomation8 =
    { 0xe22ad333, 0xb25f, 0x460c, { 0x83, 0xd0, 0x05, 0x81, 0x10, 0x73, 0x95, 0xc9 } };
static const GUID kIID_IUIAutomation6 =
    { 0xaae072da, 0x29e3, 0x413d, { 0x87, 0xa7, 0x19, 0x2d, 0xbf, 0x81, 0xed, 0x10 } };

static const GUID kIID_IUIAutomationProxyFactory =
    { 0x85b94ecd, 0x849d, 0x42b6, { 0xb9, 0x4d, 0xd6, 0xdb, 0x23, 0xfd, 0xf5, 0xa4 } };

typedef struct MockSimpleCom { const void **vtbl; LONG refs; } MockSimpleCom;
static HRESULT WINAPI msc_qi(MockSimpleCom *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IUIAutomationProxyFactory)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msc_addref(MockSimpleCom *o)
{
    if (g_flip_ro_on_addref) {
        DWORD oldp = 0;
        VirtualProtect(g_flip_ro_on_addref, 4096, PAGE_READONLY, &oldp);
        g_flip_ro_on_addref = NULL;
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI msc_release(MockSimpleCom *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI msc_stub(void) { return E_NOTIMPL; }

static const void *g_msc_vtbl[32] = {
    (const void *)msc_qi, (const void *)msc_addref, (const void *)msc_release,
    (const void *)msc_stub, (const void *)msc_stub, (const void *)msc_stub, (const void *)msc_stub,
    (const void *)msc_stub, (const void *)msc_stub, (const void *)msc_stub, (const void *)msc_stub,
    (const void *)msc_stub, (const void *)msc_stub, (const void *)msc_stub, (const void *)msc_stub,
    (const void *)msc_stub, (const void *)msc_stub, (const void *)msc_stub, (const void *)msc_stub,
    (const void *)msc_stub, (const void *)msc_stub, (const void *)msc_stub, (const void *)msc_stub,
    (const void *)msc_stub, (const void *)msc_stub, (const void *)msc_stub, (const void *)msc_stub,
    (const void *)msc_stub, (const void *)msc_stub, (const void *)msc_stub, (const void *)msc_stub,
    (const void *)msc_stub
};

static void test_uiautomation(void)
{
    IUnknown *uia6 = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUIAutomation8, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IUIAutomation6, (void **)&uia6);
    CHECK(hr == S_OK && uia6 != NULL, "CoCreateInstance CUIAutomation8 hr=0x%08lx", (unsigned long)hr);
    if (!uia6) return;

    void **uvt = *(void ***)uia6;

    /* 5a. ComProxyFactoryEntry: put/get ClassName/ImageName, get_ProxyFactory, GetWinEventsForAutomationEvent */
    {
        typedef HRESULT (WINAPI *fn_create_pfe)(IUnknown *, IUnknown *, IUnknown **);
        typedef HRESULT (WINAPI *fn_get_pf)(IUnknown *, IUnknown **);
        typedef HRESULT (WINAPI *fn_get_bstr)(IUnknown *, BSTR *);
        typedef HRESULT (WINAPI *fn_put_wstr)(IUnknown *, const WCHAR *);
        typedef HRESULT (WINAPI *fn_get_we)(IUnknown *, int, int, SAFEARRAY **);

        MockSimpleCom mock_pf = { g_msc_vtbl, 1 };
        IUnknown *ent = NULL;
        hr = ((fn_create_pfe)uvt[47])(uia6, (IUnknown *)&mock_pf, &ent);
        CHECK(hr == S_OK && ent != NULL, "CreateProxyFactoryEntry hr=0x%08lx", (unsigned long)hr);
        if (ent) {
            void **evt = *(void ***)ent;
            /* slots: 3=get_ProxyFactory, 4=get_ClassName, 5=get_ImageName, 9=put_ClassName, 10=put_ImageName, 15=GetWinEvents */
            WCHAR *strad_w = (WCHAR *)(g_straddle + 4096 - 2 * sizeof(WCHAR));
            strad_w[0] = L'X'; strad_w[1] = L'Y';

            hr = ((fn_put_wstr)evt[9])(ent, (const WCHAR *)g_noaccess);
            CHECK(hr == E_INVALIDARG, "put_ClassName NOACCESS hr=0x%08lx", (unsigned long)hr);
            hr = ((fn_put_wstr)evt[9])(ent, strad_w);
            CHECK(hr == E_INVALIDARG, "put_ClassName straddle hr=0x%08lx", (unsigned long)hr);
            hr = ((fn_put_wstr)evt[10])(ent, (const WCHAR *)g_noaccess);
            CHECK(hr == E_INVALIDARG, "put_ImageName NOACCESS hr=0x%08lx", (unsigned long)hr);

            CHECK(((fn_put_wstr)evt[9])(ent, L"TestCls") == S_OK, "put_ClassName valid");
            CHECK(((fn_put_wstr)evt[10])(ent, L"test.exe") == S_OK, "put_ImageName valid");

            CHECK(((fn_get_bstr)evt[4])(ent, (BSTR *)g_ro) == E_POINTER, "get_ClassName RO");
            CHECK(((fn_get_bstr)evt[5])(ent, (BSTR *)g_ro) == E_POINTER, "get_ImageName RO");
            CHECK(((fn_get_we)evt[15])(ent, 20001, 0, (SAFEARRAY **)g_ro) == E_POINTER, "GetWinEvents RO");

            BSTR cls = NULL, img = NULL;
            SAFEARRAY *we = NULL;
            CHECK(((fn_get_bstr)evt[4])(ent, &cls) == S_OK && cls && wcscmp(cls, L"TestCls") == 0, "get_ClassName valid");
            CHECK(((fn_get_bstr)evt[5])(ent, &img) == S_OK && img && wcscmp(img, L"test.exe") == 0, "get_ImageName valid");
            CHECK(((fn_get_we)evt[15])(ent, 20001, 0, &we) == S_OK && we != NULL, "GetWinEvents valid");
            if (cls) SysFreeString(cls);
            if (img) SysFreeString(img);
            if (we) SafeArrayDestroy(we);

            /* get_ProxyFactory post-AddRef RO flip -> E_POINTER with 0 ref leaks */
            void *flip = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (flip) {
                LONG before = mock_pf.refs;
                g_flip_ro_on_addref = flip;
                hr = ((fn_get_pf)evt[3])(ent, (IUnknown **)flip);
                g_flip_ro_on_addref = NULL;
                CHECK(hr == E_POINTER && mock_pf.refs == before,
                      "get_ProxyFactory post-AddRef RO hr=0x%08lx refs=%ld/%ld",
                      (unsigned long)hr, (long)mock_pf.refs, (long)before);
                VirtualFree(flip, 0, MEM_RELEASE);
            }
            IUnknown_Release(ent);
        }
    }

    /* 5b. ComProxyFactoryMapping::GetTable RO */
    {
        typedef HRESULT (WINAPI *fn_get_map)(IUnknown *, IUnknown **);
        typedef HRESULT (WINAPI *fn_get_table)(IUnknown *, SAFEARRAY **);
        IUnknown *map = NULL;
        hr = ((fn_get_map)uvt[48])(uia6, &map);
        CHECK(hr == S_OK && map != NULL, "get_ProxyFactoryMapping hr=0x%08lx", (unsigned long)hr);
        if (map) {
            void **mvt = *(void ***)map;
            CHECK(((fn_get_table)mvt[4])(map, (SAFEARRAY **)g_ro) == E_POINTER, "GetTable RO");
            SAFEARRAY *sa = NULL;
            CHECK(((fn_get_table)mvt[4])(map, &sa) == S_OK && sa != NULL, "GetTable valid");
            if (sa) SafeArrayDestroy(sa);
            IUnknown_Release(map);
        }
    }

    /* 5c. ComEventHandlerGroup::AddChangesEventHandler & AddPropertyChangedEventHandler */
    {
        typedef HRESULT (WINAPI *fn_create_grp)(IUnknown *, IUnknown **);
        typedef HRESULT (WINAPI *fn_add_chg)(IUnknown *, int, int *, int, void *, void *);
        typedef HRESULT (WINAPI *fn_add_prop)(IUnknown *, int, void *, void *, int *, int);
        IUnknown *grp = NULL;
        hr = ((fn_create_grp)uvt[70])(uia6, &grp);
        CHECK(hr == S_OK && grp != NULL, "CreateEventHandlerGroup hr=0x%08lx", (unsigned long)hr);
        if (grp) {
            void **gvt = *(void ***)grp;
            MockSimpleCom mock_h = { g_msc_vtbl, 1 };
            /* slots: 5=AddChangesEventHandler, 7=AddPropertyChangedEventHandler */
            hr = ((fn_add_chg)gvt[5])(grp, 4, (int *)g_noaccess, 4, NULL, &mock_h);
            CHECK(hr == E_INVALIDARG, "AddChangesEventHandler NOACCESS hr=0x%08lx", (unsigned long)hr);
            hr = ((fn_add_prop)gvt[7])(grp, 4, NULL, &mock_h, (int *)g_noaccess, 4);
            CHECK(hr == E_INVALIDARG, "AddPropertyChangedEventHandler NOACCESS hr=0x%08lx", (unsigned long)hr);

            int ids[2] = { 30005, 30003 };
            CHECK(((fn_add_chg)gvt[5])(grp, 4, ids, 2, NULL, &mock_h) == S_OK, "AddChangesEventHandler valid");
            CHECK(((fn_add_prop)gvt[7])(grp, 4, NULL, &mock_h, ids, 2) == S_OK, "AddPropertyChangedEventHandler valid");
            IUnknown_Release(grp);
        }
    }

    /* 5d. UiaIAccessibleProvider::GetPropertyValue RO VARIANT */
    {
        typedef HRESULT (WINAPI *fn_prov_from_acc)(void *, LONG, DWORD, IUnknown **);
        typedef HRESULT (WINAPI *fn_get_prop)(IUnknown *, int, VARIANT *);
        HMODULE h_uia = LoadLibraryA("uiautomationcore.dll");
        if (h_uia) {
            fn_prov_from_acc pFromAcc =
                (fn_prov_from_acc)(void *)GetProcAddress(h_uia, "UiaProviderFromIAccessible");
            CHECK(pFromAcc != NULL, "UiaProviderFromIAccessible");
            if (pFromAcc) {
                MockSimpleCom mock_acc = { g_msc_vtbl, 1 };
                IUnknown *prov = NULL;
                hr = pFromAcc(&mock_acc, 0, 0, &prov);
                CHECK(hr == S_OK && prov != NULL, "UiaProviderFromIAccessible hr=0x%08lx", (unsigned long)hr);
                if (prov) {
                    void **pvt = *(void ***)prov;
                    /* slot 5 = GetPropertyValue */
                    hr = ((fn_get_prop)pvt[5])(prov, 30016 /* IsControlElement */, (VARIANT *)g_ro);
                    CHECK(hr == E_POINTER, "UiaIAccessibleProvider::GetPropertyValue RO hr=0x%08lx", (unsigned long)hr);
                    VARIANT v;
                    VariantInit(&v);
                    hr = ((fn_get_prop)pvt[5])(prov, 30016, &v);
                    CHECK(hr == S_OK && v.vt == VT_BOOL && v.boolVal == VARIANT_TRUE,
                          "UiaIAccessibleProvider::GetPropertyValue valid hr=0x%08lx vt=%u",
                          (unsigned long)hr, (unsigned)v.vt);
                    VariantClear(&v);
                    IUnknown_Release(prov);
                }
            }
        }
    }

    IUnknown_Release(uia6);
}

/* ================================================================ 6. WIC Codecs (H32-UNIFY-13 #4) */

static const GUID kCLSID_WICImagingFactory =
    { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID kIID_IWICImagingFactory =
    { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID kGUID_ContainerFormatPng =
    { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb, 0xcd, 0x61, 0x37, 0x42, 0x5f, 0xae, 0xaf } };
static const GUID kIID_IWICMetadataBlockWriter =
    { 0x08fb9676, 0xb444, 0x41e8, { 0x8d, 0xbe, 0x6a, 0x53, 0xa5, 0x42, 0xbf, 0xf1 } };

typedef struct MockBlockReader {
    IWICMetadataBlockReader iface;
    LONG refs;
    UINT count;
    int get_calls;
} MockBlockReader;

static HRESULT WINAPI mbr_qi(IWICMetadataBlockReader *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown)) { InterlockedIncrement(&((MockBlockReader *)t)->refs); *out = t; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mbr_addref(IWICMetadataBlockReader *t) { return (ULONG)InterlockedIncrement(&((MockBlockReader *)t)->refs); }
static ULONG WINAPI mbr_release(IWICMetadataBlockReader *t) { return (ULONG)InterlockedDecrement(&((MockBlockReader *)t)->refs); }
static HRESULT WINAPI mbr_fmt(IWICMetadataBlockReader *t, GUID *g) { (void)t; if (g) *g = kGUID_ContainerFormatPng; return S_OK; }
static HRESULT WINAPI mbr_count(IWICMetadataBlockReader *t, UINT *pc) { *pc = ((MockBlockReader *)t)->count; return S_OK; }
static HRESULT WINAPI mbr_get(IWICMetadataBlockReader *t, UINT i, IWICMetadataReader **pp)
{
    (void)i;
    ((MockBlockReader *)t)->get_calls++;
    if (pp) *pp = NULL;
    return E_FAIL;
}
static HRESULT WINAPI mbr_enum(IWICMetadataBlockReader *t, IEnumUnknown **pp) { (void)t; if (pp) *pp = NULL; return E_NOTIMPL; }

static IWICMetadataBlockReaderVtbl g_mbr_vtbl = {
    mbr_qi, mbr_addref, mbr_release, mbr_fmt, mbr_count, mbr_get, mbr_enum
};

static void test_wic_codecs(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance WICImagingFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    IWICStream *ws = NULL;
    BYTE mem[4096];
    memset(mem, 0, sizeof(mem));
    IWICBitmapEncoder *enc = NULL;
    IWICBitmapFrameEncode *fe = NULL;
    IWICMetadataBlockWriter *bw = NULL;

    CHECK(IWICImagingFactory_CreateStream(fac, &ws) == S_OK && ws, "CreateStream");
    if (ws) CHECK(IWICStream_InitializeFromMemory(ws, mem, sizeof(mem)) == S_OK, "InitFromMemory");
    if (ws) CHECK(IWICImagingFactory_CreateEncoder(fac, &kGUID_ContainerFormatPng, NULL, &enc) == S_OK && enc, "CreateEncoder");
    if (enc) CHECK(IWICBitmapEncoder_Initialize(enc, (IStream *)ws, WICBitmapEncoderNoCache) == S_OK, "Encoder::Init");
    if (enc) CHECK(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL) == S_OK && fe, "CreateNewFrame");
    if (fe) CHECK(IWICBitmapFrameEncode_Initialize(fe, NULL) == S_OK, "Frame::Init");
    if (fe) CHECK(IWICBitmapFrameEncode_QueryInterface(fe, &kIID_IWICMetadataBlockWriter, (void **)&bw) == S_OK && bw, "QI BlockWriter");

    if (bw) {
        MockBlockReader huge_br = { { &g_mbr_vtbl }, 1, 0xFFFFFFFFu, 0 };
        hr = IWICMetadataBlockWriter_InitializeFromBlockReader(bw, &huge_br.iface);
        CHECK(hr == E_OUTOFMEMORY && huge_br.get_calls == 0,
              "InitializeFromBlockReader huge count -> E_OUTOFMEMORY hr=0x%08lx calls=%d",
              (unsigned long)hr, huge_br.get_calls);

        MockBlockReader zero_br = { { &g_mbr_vtbl }, 1, 0u, 0 };
        hr = IWICMetadataBlockWriter_InitializeFromBlockReader(bw, &zero_br.iface);
        CHECK(hr == S_OK, "InitializeFromBlockReader 0 count hr=0x%08lx", (unsigned long)hr);

        IWICMetadataBlockWriter_Release(bw);
    }
    if (fe) IWICBitmapFrameEncode_Release(fe);
    if (enc) IWICBitmapEncoder_Release(enc);
    if (ws) IWICStream_Release(ws);
    IWICImagingFactory_Release(fac);
}

int main(void)
{
    if (!setup_guard_pages()) {
        fprintf(stderr, "FAIL: setup_guard_pages\n");
        return 1;
    }
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_dxva2();
    test_xaudio2_voice();
    test_mfsource();
    test_dwrite_fallback();
    test_uiautomation();
    test_wic_codecs();

    CoUninitialize();
    printf("test_h32_comdat_b2_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_H32_COMDAT_B2_1440 OK\n");
        return 0;
    }
    return 1;
}
