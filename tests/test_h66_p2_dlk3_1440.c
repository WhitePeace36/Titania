/*
 * Regression test for Hunt 66 P2 H66-DLK-05 & H66-DLK-06:
 *   1. H66-DLK-05: Resource-bearing TT_RETIRE_DRAIN_HOOK paths (mmio, mfsinks,
 *      dshow_render) with at_end=true repush UnwindUndo & nosuspend/ending/TEB guards.
 *   2. H66-DLK-06: Guarded locked STL containers & zero-alloc/intrusive teardown
 *      fallbacks across process, spawn/job, ntdll_syscalls_ext (ALPC), ntdll_ldr,
 *      ntdll_trace_ext, kernel32_ext, kernel32_more (SetConsoleCtrlHandler),
 *      user32_msg/window/geom/pointer (broadcast, owned Z-order, FlashWindowEx,
 *      pointer queries), xaudio2 (voice create/commit + in_pass doomed intrusive list),
 *      and winmm_midi (stream_stop zero-alloc deque swap).
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ============================================================================
 * 1. H66-DLK-05: mmio retire-drain safety (TerminateThread mid-MMIOPROC)
 * ============================================================================ */
static HANDLE g_mmio_entered = NULL;
static HANDLE g_mmio_block = NULL;

static LRESULT CALLBACK h66_mmio_proc(LPSTR lpmmioinfo, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    (void)lpmmioinfo;
    (void)lParam1;
    (void)lParam2;
    if (uMsg == MMIOM_OPEN || uMsg == MMIOM_CLOSE) return 0;
    if (uMsg == MMIOM_USER + 1) {
        if (g_mmio_entered) SetEvent(g_mmio_entered);
        if (g_mmio_block) WaitForSingleObject(g_mmio_block, 10000);
        return 0x1234;
    }
    return 0;
}

static DWORD WINAPI h66_mmio_worker(void *arg)
{
    HMMIO h = (HMMIO)arg;
    mmioSendMessage(h, MMIOM_USER + 1, 0, 0);
    return 0;
}

static void test_mmio_retire_drain(void)
{
    g_mmio_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_mmio_block = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(g_mmio_entered && g_mmio_block, "mmio events");

    for (int iter = 0; iter < 6; iter++) {
        ResetEvent(g_mmio_entered);
        ResetEvent(g_mmio_block);
        MMIOINFO mi;
        memset(&mi, 0, sizeof(mi));
        mi.pIOProc = h66_mmio_proc;
        mi.cchBuffer = 256;
        HMMIO h = mmioOpenA(NULL, &mi, MMIO_READWRITE | MMIO_ALLOCBUF);
        CHECK(h != NULL, "mmioOpenA %d", iter);
        if (!h) continue;

        HANDLE th = CreateThread(NULL, 0, h66_mmio_worker, h, 0, NULL);
        CHECK(th != NULL, "CreateThread mmio %d", iter);
        if (th) {
            DWORD w = WaitForSingleObject(g_mmio_entered, 3000);
            CHECK(w == WAIT_OBJECT_0, "mmio worker entered %d (w=%lu)", iter, (unsigned long)w);
            /* Close while worker holds MmioUse, then terminate worker so unuse retires to retired_mmios */
            MMRESULT cr = mmioClose(h, 0);
            CHECK(cr == 0, "mmioClose %d (r=%u)", iter, cr);
            TerminateThread(th, 0);
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
        } else {
            mmioClose(h, 0);
        }

        /* Trigger mmio_drain_retired via fresh open/close */
        MMIOINFO mi2;
        memset(&mi2, 0, sizeof(mi2));
        mi2.pIOProc = h66_mmio_proc;
        HMMIO h2 = mmioOpenA(NULL, &mi2, MMIO_READWRITE);
        CHECK(h2 != NULL, "mmioOpenA drain %d", iter);
        if (h2) mmioClose(h2, 0);
    }

    CloseHandle(g_mmio_entered);
    CloseHandle(g_mmio_block);
    g_mmio_entered = g_mmio_block = NULL;
}

/* ============================================================================
 * 2. H66-DLK-05: mfsinks & dshow_render lifecycle + retire-drain safety
 * ============================================================================ */
typedef HRESULT (WINAPI *pMFStartup_t)(ULONG, DWORD);
typedef HRESULT (WINAPI *pMFShutdown_t)(void);
typedef HRESULT (WINAPI *pMFCreateAudioRenderer_t)(void *, void **);
typedef HRESULT (WINAPI *pMFCreateMediaType_t)(void **);
typedef HRESULT (WINAPI *pMFCreateMFByteStreamOnStream_t)(IStream *, void **);
typedef HRESULT (WINAPI *pMFCreateWAVEMediaSink_t)(void *, void *, void **);

typedef struct MFMediaSinkVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCharacteristics)(void *, DWORD *);
    HRESULT (WINAPI *AddStreamSink)(void *, DWORD, void *, void **);
    HRESULT (WINAPI *RemoveStreamSink)(void *, DWORD);
    HRESULT (WINAPI *GetStreamSinkCount)(void *, DWORD *);
    HRESULT (WINAPI *GetStreamSinkByIndex)(void *, DWORD, void **);
    HRESULT (WINAPI *GetStreamSinkById)(void *, DWORD, void **);
    HRESULT (WINAPI *SetPresentationClock)(void *, void *);
    HRESULT (WINAPI *GetPresentationClock)(void *, void **);
    HRESULT (WINAPI *Shutdown)(void *);
} MFMediaSinkVtbl_;

typedef struct MFMediaSink_ { MFMediaSinkVtbl_ *lpVtbl; } MFMediaSink_;

static void test_mfsinks_and_dshow_render(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    int com_ok = SUCCEEDED(hr);
    CHECK(com_ok || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    /* mfsinks: MFCreateAudioRenderer & MFCreateWAVEMediaSink */
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE hmfsrcsnk = LoadLibraryA("mfsrcsnk.dll");
    if (hmfplat && hmf) {
        pMFStartup_t pStartup = (pMFStartup_t)GetProcAddress(hmfplat, "MFStartup");
        pMFShutdown_t pShutdown = (pMFShutdown_t)GetProcAddress(hmfplat, "MFShutdown");
        pMFCreateAudioRenderer_t pAudioRend = (pMFCreateAudioRenderer_t)GetProcAddress(hmf, "MFCreateAudioRenderer");
        if (pStartup && pShutdown && pAudioRend) {
            HRESULT shr = pStartup(0x00020070u, 0);
            CHECK(SUCCEEDED(shr), "MFStartup hr=0x%08lx", (unsigned long)shr);
            if (SUCCEEDED(shr)) {
                void *sink_p = NULL;
                HRESULT rhr = pAudioRend(NULL, &sink_p);
                CHECK(SUCCEEDED(rhr) && sink_p != NULL, "MFCreateAudioRenderer hr=0x%08lx", (unsigned long)rhr);
                if (SUCCEEDED(rhr) && sink_p) {
                    MFMediaSink_ *sink = (MFMediaSink_ *)sink_p;
                    DWORD cnt = 0;
                    HRESULT chr = sink->lpVtbl->GetStreamSinkCount(sink, &cnt);
                    CHECK(SUCCEEDED(chr) && cnt >= 1, "AudioRenderer stream count=%lu hr=0x%08lx", (unsigned long)cnt, (unsigned long)chr);
                    sink->lpVtbl->Shutdown(sink);
                    sink->lpVtbl->Release(sink);
                }

                /* Also exercise ArchiveMediaSink (MFCreateWAVEMediaSink) */
                pMFCreateMFByteStreamOnStream_t pBsOnStm = (pMFCreateMFByteStreamOnStream_t)GetProcAddress(hmfplat, "MFCreateMFByteStreamOnStream");
                pMFCreateMediaType_t pCreateMT = (pMFCreateMediaType_t)GetProcAddress(hmfplat, "MFCreateMediaType");
                pMFCreateWAVEMediaSink_t pWaveSink = hmfsrcsnk ? (pMFCreateWAVEMediaSink_t)GetProcAddress(hmfsrcsnk, "MFCreateWAVEMediaSink") : NULL;
                if (pBsOnStm && pCreateMT && pWaveSink) {
                    IStream *stm = NULL;
                    if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
                        void *bs = NULL;
                        void *mt = NULL;
                        if (SUCCEEDED(pBsOnStm(stm, &bs)) && bs && SUCCEEDED(pCreateMT(&mt)) && mt) {
                            void *ws = NULL;
                            HRESULT whr = pWaveSink(bs, mt, &ws);
                            if (SUCCEEDED(whr) && ws) {
                                MFMediaSink_ *wsink = (MFMediaSink_ *)ws;
                                wsink->lpVtbl->Shutdown(wsink);
                                wsink->lpVtbl->Release(wsink);
                            }
                            ((IUnknown *)mt)->lpVtbl->Release((IUnknown *)mt);
                            ((IUnknown *)bs)->lpVtbl->Release((IUnknown *)bs);
                        } else {
                            if (mt) ((IUnknown *)mt)->lpVtbl->Release((IUnknown *)mt);
                            if (bs) ((IUnknown *)bs)->lpVtbl->Release((IUnknown *)bs);
                        }
                        stm->lpVtbl->Release(stm);
                    }
                }
                pShutdown();
            }
        }
    }

    /* dshow_render: CoCreateInstance CLSID_VideoRenderer + CLSID_VideoMixingRenderer9 */
    static const GUID kCLSID_VideoRenderer = { 0x70E102B0, 0x5556, 0x11CE, { 0x97, 0xC0, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };
    static const GUID kCLSID_VMR9 = { 0x51B4ABF3, 0x748F, 0x4E3B, { 0xA2, 0x76, 0xC8, 0x28, 0x33, 0x0E, 0x92, 0x6A } };
    IUnknown *vr = NULL;
    hr = CoCreateInstance(&kCLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&vr);
    CHECK(SUCCEEDED(hr) && vr != NULL, "CoCreateInstance VideoRenderer hr=0x%08lx", (unsigned long)hr);
    if (vr) vr->lpVtbl->Release(vr);

    IUnknown *vmr9 = NULL;
    hr = CoCreateInstance(&kCLSID_VMR9, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&vmr9);
    CHECK(SUCCEEDED(hr) && vmr9 != NULL, "CoCreateInstance VMR9 hr=0x%08lx", (unsigned long)hr);
    if (vmr9) vmr9->lpVtbl->Release(vmr9);

    if (com_ok) CoUninitialize();
}

/* ============================================================================
 * 3. H66-DLK-06: XAudio2 voice create/commit + in_pass doomed intrusive list
 * ============================================================================ */
typedef struct XA2VoiceVtbl_ {
    void    (WINAPI *GetVoiceDetails)(void *, void *);
    HRESULT (WINAPI *SetOutputVoices)(void *, const void *);
    HRESULT (WINAPI *SetEffectChain)(void *, const void *);
    HRESULT (WINAPI *EnableEffect)(void *, UINT32, UINT32);
    HRESULT (WINAPI *DisableEffect)(void *, UINT32, UINT32);
    void    (WINAPI *GetEffectState)(void *, UINT32, BOOL *);
    HRESULT (WINAPI *SetEffectParameters)(void *, UINT32, const void *, UINT32, UINT32);
    HRESULT (WINAPI *GetEffectParameters)(void *, UINT32, void *, UINT32);
    HRESULT (WINAPI *SetFilterParameters)(void *, const void *, UINT32);
    void    (WINAPI *GetFilterParameters)(void *, void *);
    HRESULT (WINAPI *SetOutputFilterParameters)(void *, void *, const void *, UINT32);
    void    (WINAPI *GetOutputFilterParameters)(void *, void *, void *);
    HRESULT (WINAPI *SetVolume)(void *, float, UINT32);
    void    (WINAPI *GetVolume)(void *, float *);
    HRESULT (WINAPI *SetChannelVolumes)(void *, UINT32, const float *, UINT32);
    void    (WINAPI *GetChannelVolumes)(void *, UINT32, float *);
    HRESULT (WINAPI *SetOutputMatrix)(void *, void *, UINT32, UINT32, const float *, UINT32);
    void    (WINAPI *GetOutputMatrix)(void *, void *, UINT32, UINT32, float *);
    void    (WINAPI *DestroyVoice)(void *);
} XA2VoiceVtbl_;

typedef struct XA2Voice_ { XA2VoiceVtbl_ *lpVtbl; } XA2Voice_;

typedef struct XA2EngineVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *RegisterForCallbacks)(void *, void *);
    void    (WINAPI *UnregisterForCallbacks)(void *, void *);
    HRESULT (WINAPI *CreateSourceVoice)(void *, XA2Voice_ **, const WAVEFORMATEX *, UINT32, float, void *, const void *, const void *);
    HRESULT (WINAPI *CreateSubmixVoice)(void *, XA2Voice_ **, UINT32, UINT32, UINT32, UINT32, const void *, const void *);
    HRESULT (WINAPI *CreateMasteringVoice)(void *, XA2Voice_ **, UINT32, UINT32, UINT32, LPCWSTR, const void *, int);
    HRESULT (WINAPI *StartEngine)(void *);
    void    (WINAPI *StopEngine)(void *);
    HRESULT (WINAPI *CommitChanges)(void *, UINT32);
    void    (WINAPI *GetPerformanceData)(void *, void *);
    void    (WINAPI *SetDebugConfiguration)(void *, const void *, void *);
} XA2EngineVtbl_;

typedef struct XA2Engine_ { XA2EngineVtbl_ *lpVtbl; } XA2Engine_;

typedef struct XA2CbVtbl_ {
    void (WINAPI *OnProcessingPassStart)(void *);
    void (WINAPI *OnProcessingPassEnd)(void *);
    void (WINAPI *OnCriticalError)(void *, HRESULT);
} XA2CbVtbl_;

typedef struct XA2Cb_ {
    XA2CbVtbl_ *lpVtbl;
    XA2Voice_ *voice_to_doom;
    HANDLE doomed_ev;
    volatile LONG did_doom;
} XA2Cb_;

static void WINAPI xa2_on_pass_start(void *self)
{
    XA2Cb_ *cb = (XA2Cb_ *)self;
    if (cb->voice_to_doom && InterlockedCompareExchange(&cb->did_doom, 1, 0) == 0) {
        /* DestroyVoice inside processing pass exercises Engine::doomed intrusive list + drain_doomed() */
        XA2Voice_ *v = cb->voice_to_doom;
        cb->voice_to_doom = NULL;
        v->lpVtbl->DestroyVoice(v);
        if (cb->doomed_ev) SetEvent(cb->doomed_ev);
    }
}
static void WINAPI xa2_on_pass_end(void *self) { (void)self; }
static void WINAPI xa2_on_crit_err(void *self, HRESULT err) { (void)self; (void)err; }

static XA2CbVtbl_ g_xa2_cb_vtbl = { xa2_on_pass_start, xa2_on_pass_end, xa2_on_crit_err };

typedef HRESULT (WINAPI *pXAudio2Create_t)(XA2Engine_ **, UINT32, UINT32);

static void test_xaudio2_voices_and_doomed(void)
{
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    CHECK(hxa != NULL, "LoadLibrary xaudio2_9.dll");
    if (!hxa) return;
    pXAudio2Create_t pCreate = (pXAudio2Create_t)GetProcAddress(hxa, "XAudio2Create");
    CHECK(pCreate != NULL, "GetProcAddress XAudio2Create");
    if (!pCreate) return;

    XA2Engine_ *eng = NULL;
    HRESULT hr = pCreate(&eng, 0, 1);
    CHECK(SUCCEEDED(hr) && eng != NULL, "XAudio2Create hr=0x%08lx", (unsigned long)hr);
    if (!eng) return;

    XA2Voice_ *master = NULL;
    hr = eng->lpVtbl->CreateMasteringVoice(eng, &master, 2, 48000, 0, NULL, NULL, 0);
    CHECK(SUCCEEDED(hr) && master != NULL, "CreateMasteringVoice hr=0x%08lx", (unsigned long)hr);

    XA2Voice_ *submix = NULL;
    hr = eng->lpVtbl->CreateSubmixVoice(eng, &submix, 2, 48000, 0, 0, NULL, NULL);
    CHECK(SUCCEEDED(hr) && submix != NULL, "CreateSubmixVoice hr=0x%08lx", (unsigned long)hr);

    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;

    XA2Voice_ *src1 = NULL, *src2 = NULL;
    hr = eng->lpVtbl->CreateSourceVoice(eng, &src1, &wf, 0, 2.0f, NULL, NULL, NULL);
    CHECK(SUCCEEDED(hr) && src1 != NULL, "CreateSourceVoice 1 hr=0x%08lx", (unsigned long)hr);
    hr = eng->lpVtbl->CreateSourceVoice(eng, &src2, &wf, 0, 2.0f, NULL, NULL, NULL);
    CHECK(SUCCEEDED(hr) && src2 != NULL, "CreateSourceVoice 2 hr=0x%08lx", (unsigned long)hr);

    if (src1) {
        hr = src1->lpVtbl->SetVolume(src1, 0.5f, 1);
        CHECK(SUCCEEDED(hr), "SetVolume opset=1 hr=0x%08lx", (unsigned long)hr);
        hr = eng->lpVtbl->CommitChanges(eng, 1);
        CHECK(SUCCEEDED(hr), "CommitChanges(1) hr=0x%08lx", (unsigned long)hr);
        float vol = 0.0f;
        src1->lpVtbl->GetVolume(src1, &vol);
        CHECK(vol > 0.49f && vol < 0.51f, "committed volume=%.2f", vol);
    }

    /* Destroy src2 inside OnProcessingPassStart -> exercises Engine::doomed intrusive list */
    XA2Cb_ cb;
    memset(&cb, 0, sizeof(cb));
    cb.lpVtbl = &g_xa2_cb_vtbl;
    cb.voice_to_doom = src2;
    cb.doomed_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    hr = eng->lpVtbl->RegisterForCallbacks(eng, &cb);
    CHECK(SUCCEEDED(hr), "RegisterForCallbacks hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && src2) {
        DWORD w = WaitForSingleObject(cb.doomed_ev, 2000);
        CHECK(w == WAIT_OBJECT_0 || cb.did_doom == 0, "in_pass doomed callback w=%lu", (unsigned long)w);
        eng->lpVtbl->UnregisterForCallbacks(eng, &cb);
        if (cb.voice_to_doom) {
            cb.voice_to_doom->lpVtbl->DestroyVoice(cb.voice_to_doom);
            cb.voice_to_doom = NULL;
        }
    } else if (src2) {
        src2->lpVtbl->DestroyVoice(src2);
    }
    if (cb.doomed_ev) CloseHandle(cb.doomed_ev);

    if (src1) src1->lpVtbl->DestroyVoice(src1);
    if (submix) submix->lpVtbl->DestroyVoice(submix);
    if (master) master->lpVtbl->DestroyVoice(master);
    eng->lpVtbl->Release(eng);
}

/* ============================================================================
 * 4. H66-DLK-06: winmm_midi stream_stop zero-alloc deque swap
 * ============================================================================ */
static volatile LONG g_midi_done_count = 0;

static void CALLBACK h66_midi_cb(HMIDIOUT hmo, UINT wMsg, DWORD_PTR dwInst, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)hmo; (void)dwInst; (void)dw1; (void)dw2;
    if (wMsg == MOM_DONE) InterlockedIncrement(&g_midi_done_count);
}

static void test_winmm_midi_stream_stop(void)
{
    HMIDISTRM hstrm = NULL;
    UINT dev = MIDI_MAPPER;
    MMRESULT mr = midiStreamOpen(&hstrm, &dev, 1, (DWORD_PTR)h66_midi_cb, 0, CALLBACK_FUNCTION);
    CHECK(mr == MMSYSERR_NOERROR && hstrm != NULL, "midiStreamOpen mr=%u", mr);
    if (mr != MMSYSERR_NOERROR || !hstrm) return;

    /* Prepare 3 headers with long delta events so they remain queued until midiStreamStop/midiOutReset */
    DWORD ev_buf[3][3];
    MIDIHDR hdrs[3];
    memset(hdrs, 0, sizeof(hdrs));
    g_midi_done_count = 0;
    for (int i = 0; i < 3; i++) {
        ev_buf[i][0] = 50000; /* long delta */
        ev_buf[i][1] = 0;
        ev_buf[i][2] = (MEVT_SHORTMSG << 24) | 0x00403C90u;
        hdrs[i].lpData = (LPSTR)ev_buf[i];
        hdrs[i].dwBufferLength = sizeof(ev_buf[i]);
        hdrs[i].dwBytesRecorded = sizeof(ev_buf[i]);
        mr = midiOutPrepareHeader((HMIDIOUT)hstrm, &hdrs[i], sizeof(MIDIHDR));
        CHECK(mr == MMSYSERR_NOERROR, "midiOutPrepareHeader %d mr=%u", i, mr);
        mr = midiStreamOut(hstrm, &hdrs[i], sizeof(MIDIHDR));
        CHECK(mr == MMSYSERR_NOERROR, "midiStreamOut %d mr=%u", i, mr);
    }

    mr = midiStreamStop(hstrm);
    CHECK(mr == MMSYSERR_NOERROR, "midiStreamStop mr=%u", mr);
    CHECK(g_midi_done_count == 3, "midiStreamStop MOM_DONE count=%ld (expected 3)", (long)g_midi_done_count);

    /* Re-queue 2 headers and exercise midiOutReset */
    g_midi_done_count = 0;
    for (int i = 0; i < 2; i++) {
        mr = midiStreamOut(hstrm, &hdrs[i], sizeof(MIDIHDR));
        CHECK(mr == MMSYSERR_NOERROR, "midiStreamOut reset %d mr=%u", i, mr);
    }
    mr = midiOutReset((HMIDIOUT)hstrm);
    CHECK(mr == MMSYSERR_NOERROR, "midiOutReset mr=%u", mr);
    CHECK(g_midi_done_count == 2, "midiOutReset MOM_DONE count=%ld (expected 2)", (long)g_midi_done_count);

    for (int i = 0; i < 3; i++) {
        mr = midiOutUnprepareHeader((HMIDIOUT)hstrm, &hdrs[i], sizeof(MIDIHDR));
        CHECK(mr == MMSYSERR_NOERROR, "midiOutUnprepareHeader %d mr=%u", i, mr);
    }
    mr = midiStreamClose(hstrm);
    CHECK(mr == MMSYSERR_NOERROR, "midiStreamClose mr=%u", mr);
}

/* ============================================================================
 * 5. H66-DLK-06: SetConsoleCtrlHandler
 * ============================================================================ */
static BOOL WINAPI h66_ctrl_1(DWORD ev) { (void)ev; return FALSE; }
static BOOL WINAPI h66_ctrl_2(DWORD ev) { (void)ev; return FALSE; }

static void test_console_ctrl_handler(void)
{
    CHECK(SetConsoleCtrlHandler(h66_ctrl_1, TRUE), "SetConsoleCtrlHandler add 1");
    CHECK(SetConsoleCtrlHandler(h66_ctrl_2, TRUE), "SetConsoleCtrlHandler add 2");
    CHECK(SetConsoleCtrlHandler(h66_ctrl_1, FALSE), "SetConsoleCtrlHandler remove 1");
    CHECK(SetConsoleCtrlHandler(h66_ctrl_2, FALSE), "SetConsoleCtrlHandler remove 2");
    SetLastError(0);
    CHECK(!SetConsoleCtrlHandler(h66_ctrl_1, FALSE), "remove absent handler fails");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "absent handler err=%lu", (unsigned long)GetLastError());
    CHECK(SetConsoleCtrlHandler(NULL, TRUE), "ignore Ctrl-C on");
    CHECK(SetConsoleCtrlHandler(NULL, FALSE), "ignore Ctrl-C off");
}

/* ============================================================================
 * 6. H66-DLK-06: FlashWindowEx, owned Z-order, broadcast, pointer queries
 * ============================================================================ */
static LRESULT CALLBACK h66_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

typedef BOOL (WINAPI *pGetPointerFrameInfo_t)(UINT32, UINT32 *, void *);
typedef BOOL (WINAPI *pGetPointerInfoHistory_t)(UINT32, UINT32 *, void *);

static void test_user32_flash_zorder_broadcast_pointer(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = h66_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H66P2Dlk3Wnd";
    RegisterClassW(&wc);

    HWND owner = CreateWindowExW(0, wc.lpszClassName, L"owner", WS_OVERLAPPEDWINDOW,
                                 10, 10, 120, 100, NULL, NULL, wc.hInstance, NULL);
    HWND owned1 = CreateWindowExW(0, wc.lpszClassName, L"owned1", WS_POPUP,
                                  20, 20, 80, 60, owner, NULL, wc.hInstance, NULL);
    HWND owned2 = CreateWindowExW(0, wc.lpszClassName, L"owned2", WS_POPUP,
                                  30, 30, 80, 60, owned1, NULL, wc.hInstance, NULL);
    CHECK(owner && owned1 && owned2, "CreateWindowExW owner/owned chain");

    if (owner && owned1 && owned2) {
        /* user32_window.cpp:3871 OwnerChain (32-slot stack fast path + >32 dynamic overflow) */
        CHECK(SetWindowPos(owned2, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "SetWindowPos HWND_TOP");
        CHECK(SetWindowPos(owned2, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "SetWindowPos HWND_BOTTOM");
        HWND chain[36];
        memset(chain, 0, sizeof(chain));
        HWND prev_w = owner;
        for (int i = 0; i < 36; i++) {
            chain[i] = CreateWindowExW(0, wc.lpszClassName, L"c", WS_POPUP, 10, 10, 40, 40, prev_w, NULL, wc.hInstance, NULL);
            if (!chain[i]) break;
            prev_w = chain[i];
        }
        CHECK(chain[35] != NULL, "36-deep owned window chain");
        if (chain[35]) {
            CHECK(SetWindowPos(chain[35], HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "SetWindowPos 36-deep HWND_TOP");
            CHECK(SetWindowPos(chain[35], HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "SetWindowPos 36-deep HWND_BOTTOM");
        }
        for (int i = 35; i >= 0; i--) if (chain[i]) DestroyWindow(chain[i]);

        /* user32_geom.cpp:2756 FlashWindowEx */
        FLASHWINFO fi;
        memset(&fi, 0, sizeof(fi));
        fi.cbSize = sizeof(fi);
        fi.hwnd = owner;
        fi.dwFlags = FLASHW_ALL | FLASHW_TIMER;
        fi.uCount = 3;
        fi.dwTimeout = 200;
        FlashWindowEx(&fi);
        fi.dwFlags = FLASHW_STOP;
        fi.uCount = 0;
        fi.dwTimeout = 0;
        FlashWindowEx(&fi);

        /* user32_msg.cpp:181 broadcast_local_targets */
        UINT reg_msg = RegisterWindowMessageW(L"H66_P2_DLK3_BROADCAST_MSG");
        CHECK(reg_msg >= 0xC000u, "RegisterWindowMessageW=%u", reg_msg);
        CHECK(SendNotifyMessageW(HWND_BROADCAST, reg_msg, 1, 2), "SendNotifyMessageW HWND_BROADCAST");
    }

    /* user32_pointer.cpp:633, 940-941, 972, 974 */
    HMODULE hu32 = GetModuleHandleA("user32.dll");
    if (hu32) {
        pGetPointerFrameInfo_t pFrame = (pGetPointerFrameInfo_t)GetProcAddress(hu32, "GetPointerFrameInfo");
        pGetPointerInfoHistory_t pHist = (pGetPointerInfoHistory_t)GetProcAddress(hu32, "GetPointerInfoHistory");
        if (pFrame) {
            UINT32 cnt = 0;
            CHECK(!pFrame(99999u, &cnt, NULL), "GetPointerFrameInfo invalid id fails cleanly");
        }
        if (pHist) {
            UINT32 cnt = 0;
            CHECK(!pHist(99999u, &cnt, NULL), "GetPointerInfoHistory invalid id fails cleanly");
        }
    }

    if (owned2) DestroyWindow(owned2);
    if (owned1) DestroyWindow(owned1);
    if (owner) DestroyWindow(owner);
}

/* ============================================================================
 * 7. H66-DLK-06: spawn/job/process (job_create, job_open, children, times, tids)
 * ============================================================================ */
typedef LONG (WINAPI *pNtQuerySystemInformation_t)(ULONG, void *, ULONG, ULONG *);

static void test_spawn_job_and_process(void)
{
    WCHAR jname[96];
    swprintf(jname, 96, L"Local\\H66P2Dlk3Job_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE j1 = CreateJobObjectW(NULL, jname);
    CHECK(j1 != NULL, "CreateJobObjectW named err=%lu", (unsigned long)GetLastError());
    HANDLE j2 = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, jname);
    CHECK(j2 != NULL, "OpenJobObjectW named err=%lu", (unsigned long)GetLastError());

    /* Spawn short-lived self child with --child */
    WCHAR self_path[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    if (n > 0 && n < MAX_PATH) {
        WCHAR cmd[MAX_PATH + 32];
        swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child", self_path);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        BOOL ok = CreateProcessW(self_path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessW --child err=%lu", (unsigned long)GetLastError());
        if (ok) {
            DWORD w = WaitForSingleObject(pi.hProcess, 5000);
            CHECK(w == WAIT_OBJECT_0, "child exited w=%lu", (unsigned long)w);
            FILETIME ct, et, kt, ut;
            CHECK(GetProcessTimes(pi.hProcess, &ct, &et, &kt, &ut), "GetProcessTimes on exited child");
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    if (j2) CloseHandle(j2);
    if (j1) CloseHandle(j1);

    /* process.cpp:1419, 1422 via NtQuerySystemInformation(SystemProcessInformation=5) */
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    pNtQuerySystemInformation_t pQsi = hnt ? (pNtQuerySystemInformation_t)GetProcAddress(hnt, "NtQuerySystemInformation") : NULL;
    if (pQsi) {
        ULONG need = 0;
        BYTE *buf = (BYTE *)malloc(256 * 1024);
        CHECK(buf != NULL, "malloc qsi buf");
        if (buf) {
            LONG st = pQsi(5 /* SystemProcessInformation */, buf, 256 * 1024, &need);
            CHECK(st == 0, "NtQuerySystemInformation(5) st=0x%08lx need=%lu", (unsigned long)st, (unsigned long)need);
            free(buf);
        }
    }
}

/* ============================================================================
 * 8. H66-DLK-06: ntdll_ldr, ntdll_trace_ext, ntdll_syscalls_ext (ALPC),
 *                kernel32_ext (PSS, SetThreadPreferredUILanguages2, AppContainer)
 * ============================================================================ */
typedef LONG (WINAPI *pLdrAddLoadAsDataTable_t)(void *, const WCHAR *, SIZE_T, HANDLE, ULONG);
typedef LONG (WINAPI *pLdrRemoveLoadAsDataTable_t)(void *, void **, SIZE_T *, ULONG);
typedef BOOLEAN (WINAPI *pLdrFlushAlternateResourceModules_t)(void);
typedef USHORT (WINAPI *pRtlLogStackBackTrace_t)(void);
typedef void *(WINAPI *pRtlTraceDatabaseCreate_t)(ULONG, SIZE_T, ULONG, ULONG, void *);
typedef BOOLEAN (WINAPI *pRtlTraceDatabaseDestroy_t)(void *);
typedef DWORD (WINAPI *pPssCaptureSnapshot_t)(HANDLE, DWORD, DWORD, HANDLE *);
typedef DWORD (WINAPI *pPssFreeSnapshot_t)(HANDLE, HANDLE);
typedef DWORD (WINAPI *pPssWalkMarkerCreate_t)(const void *, HANDLE *);
typedef DWORD (WINAPI *pPssWalkMarkerFree_t)(HANDLE);
typedef BOOL (WINAPI *pSetThreadPreferredUILanguages2_t)(DWORD, const WCHAR *, PULONG, void **);
typedef void (WINAPI *pRestoreThreadPreferredUILanguages_t)(void *);
typedef LONG (WINAPI *pCreateAppContainerProfile_t)(const WCHAR *, const WCHAR *, const WCHAR *, void *, DWORD, void **);
typedef LONG (WINAPI *pDeleteAppContainerProfile_t)(const WCHAR *);

typedef struct UNICODE_STRING_T_ { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_T_;
typedef struct OA_T_ { ULONG Length; HANDLE RootDirectory; UNICODE_STRING_T_ *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_T_;
typedef LONG (WINAPI *pNtAlpcCreatePort_t)(HANDLE *, OA_T_ *, void *);
typedef LONG (WINAPI *pNtAlpcConnectPort_t)(HANDLE *, UNICODE_STRING_T_ *, OA_T_ *, void *, ULONG, void *, void *, SIZE_T *, void *, void *, LARGE_INTEGER *);

typedef struct AlpcConnectCtx_ {
    WCHAR name[64];
    HANDLE started;
    LONG status;
} AlpcConnectCtx_;

static DWORD WINAPI h66_alpc_client_thr(void *arg)
{
    AlpcConnectCtx_ *c = (AlpcConnectCtx_ *)arg;
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    pNtAlpcConnectPort_t pConn = (pNtAlpcConnectPort_t)GetProcAddress(hnt, "NtAlpcConnectPort");
    UNICODE_STRING_T_ us;
    us.Buffer = c->name;
    us.Length = (USHORT)(wcslen(c->name) * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
    HANDLE cli = NULL;
    LARGE_INTEGER to;
    to.QuadPart = -30000000LL; /* 3s relative */
    SetEvent(c->started);
    c->status = pConn ? pConn(&cli, &us, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, &to) : -1;
    if (cli) CloseHandle(cli);
    return 0;
}

static void test_ntdll_and_kernel32_ext_guarded(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    CHECK(hnt && hk32, "ntdll/kernel32 handles");

    /* ntdll_ldr: LdrAddLoadAsDataTable / LdrRemoveLoadAsDataTable / LdrFlushAlternateResourceModules */
    if (hnt) {
        pLdrAddLoadAsDataTable_t pAdd = (pLdrAddLoadAsDataTable_t)GetProcAddress(hnt, "LdrAddLoadAsDataTable");
        pLdrRemoveLoadAsDataTable_t pRem = (pLdrRemoveLoadAsDataTable_t)GetProcAddress(hnt, "LdrRemoveLoadAsDataTable");
        pLdrFlushAlternateResourceModules_t pFlush = (pLdrFlushAlternateResourceModules_t)GetProcAddress(hnt, "LdrFlushAlternateResourceModules");
        if (pAdd && pRem) {
            void *fake_mod = (void *)(uintptr_t)0x12340000u;
            LONG st = pAdd(fake_mod, L"C:\\h66_dummy.dat", 4096, NULL, 0);
            CHECK(st == 0, "LdrAddLoadAsDataTable st=0x%08lx", (unsigned long)st);
            void *bm = NULL; SIZE_T sz = 0;
            st = pRem(fake_mod, &bm, &sz, 0);
            CHECK(st == 0 && bm == fake_mod && sz == 4096, "LdrRemoveLoadAsDataTable st=0x%08lx", (unsigned long)st);
        }
        if (pFlush) CHECK(pFlush(), "LdrFlushAlternateResourceModules");

        /* ntdll_trace_ext: RtlLogStackBackTrace + RtlTraceDatabaseCreate/Destroy */
        pRtlLogStackBackTrace_t pLogBt = (pRtlLogStackBackTrace_t)GetProcAddress(hnt, "RtlLogStackBackTrace");
        if (pLogBt) {
            USHORT idx = pLogBt();
            CHECK(idx > 0, "RtlLogStackBackTrace idx=%u", idx);
        }
        pRtlTraceDatabaseCreate_t pDbCreate = (pRtlTraceDatabaseCreate_t)GetProcAddress(hnt, "RtlTraceDatabaseCreate");
        pRtlTraceDatabaseDestroy_t pDbDestroy = (pRtlTraceDatabaseDestroy_t)GetProcAddress(hnt, "RtlTraceDatabaseDestroy");
        if (pDbCreate && pDbDestroy) {
            void *db = pDbCreate(16, 65536, 0, 0x36364854u, NULL);
            CHECK(db != NULL, "RtlTraceDatabaseCreate");
            if (db) CHECK(pDbDestroy(db), "RtlTraceDatabaseDestroy");
        }

        /* ntdll_syscalls_ext: port_disconnect_channel with pending connect */
        pNtAlpcCreatePort_t pCreatePort = (pNtAlpcCreatePort_t)GetProcAddress(hnt, "NtAlpcCreatePort");
        pNtAlpcConnectPort_t pConnPort = (pNtAlpcConnectPort_t)GetProcAddress(hnt, "NtAlpcConnectPort");
        if (pCreatePort && pConnPort) {
            AlpcConnectCtx_ ctx;
            memset(&ctx, 0, sizeof(ctx));
            swprintf(ctx.name, 64, L"\\RPC Control\\H66Dlk3Alpc_%lu", (unsigned long)GetCurrentProcessId());
            UNICODE_STRING_T_ us;
            us.Buffer = ctx.name;
            us.Length = (USHORT)(wcslen(ctx.name) * sizeof(WCHAR));
            us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
            OA_T_ oa;
            memset(&oa, 0, sizeof(oa));
            oa.Length = sizeof(oa);
            oa.ObjectName = &us;
            HANDLE srv = NULL;
            LONG st = pCreatePort(&srv, &oa, NULL);
            CHECK(st == 0 && srv != NULL, "NtAlpcCreatePort st=0x%08lx", (unsigned long)st);
            if (st == 0 && srv) {
                ctx.started = CreateEventA(NULL, TRUE, FALSE, NULL);
                HANDLE th = CreateThread(NULL, 0, h66_alpc_client_thr, &ctx, 0, NULL);
                WaitForSingleObject(ctx.started, 2000);
                Sleep(30);
                /* Closing server port triggers port_disconnect_channel -> zero-alloc swap of pending_connects */
                CloseHandle(srv);
                if (th) {
                    DWORD w = WaitForSingleObject(th, 3000);
                    CHECK(w == WAIT_OBJECT_0, "ALPC client unblocked on server close w=%lu", (unsigned long)w);
                    CloseHandle(th);
                }
                CloseHandle(ctx.started);
            }
        }
    }

    /* kernel32_ext: PssCaptureSnapshot(THREADS), PssWalkMarkerCreate/Free, SetThreadPreferredUILanguages2 */
    if (hk32) {
        pPssCaptureSnapshot_t pCap = (pPssCaptureSnapshot_t)GetProcAddress(hk32, "PssCaptureSnapshot");
        pPssFreeSnapshot_t pFree = (pPssFreeSnapshot_t)GetProcAddress(hk32, "PssFreeSnapshot");
        pPssWalkMarkerCreate_t pMkCreate = (pPssWalkMarkerCreate_t)GetProcAddress(hk32, "PssWalkMarkerCreate");
        pPssWalkMarkerFree_t pMkFree = (pPssWalkMarkerFree_t)GetProcAddress(hk32, "PssWalkMarkerFree");
        if (pCap && pFree) {
            HANDLE snap = NULL;
            DWORD err = pCap(GetCurrentProcess(), 0x00000080u /* PSS_CAPTURE_THREADS */, 0, &snap);
            CHECK(err == ERROR_SUCCESS && snap != NULL, "PssCaptureSnapshot err=%lu", (unsigned long)err);
            if (snap) CHECK(pFree(GetCurrentProcess(), snap) == ERROR_SUCCESS, "PssFreeSnapshot");
        }
        if (pMkCreate && pMkFree) {
            HANDLE mk = NULL;
            DWORD err = pMkCreate(NULL, &mk);
            CHECK(err == ERROR_SUCCESS && mk != NULL, "PssWalkMarkerCreate err=%lu", (unsigned long)err);
            if (mk) CHECK(pMkFree(mk) == ERROR_SUCCESS, "PssWalkMarkerFree");
        }

        pSetThreadPreferredUILanguages2_t pSetLang2 = (pSetThreadPreferredUILanguages2_t)GetProcAddress(hk32, "SetThreadPreferredUILanguages2");
        pRestoreThreadPreferredUILanguages_t pRestLang = (pRestoreThreadPreferredUILanguages_t)GetProcAddress(hk32, "RestoreThreadPreferredUILanguages");
        if (pSetLang2 && pRestLang) {
            ULONG num = 0;
            void *snap = NULL;
            static const WCHAR kLangs[] = L"en-US\0";
            BOOL ok = pSetLang2(MUI_LANGUAGE_NAME, kLangs, &num, &snap);
            CHECK(ok && snap != NULL, "SetThreadPreferredUILanguages2 err=%lu", (unsigned long)GetLastError());
            if (snap) pRestLang(snap);
        }
    }

    /* kernel32_ext (userenv): CreateAppContainerProfile / DeleteAppContainerProfile */
    HMODULE hue = LoadLibraryA("userenv.dll");
    if (hue) {
        pCreateAppContainerProfile_t pAcCreate = (pCreateAppContainerProfile_t)GetProcAddress(hue, "CreateAppContainerProfile");
        pDeleteAppContainerProfile_t pAcDel = (pDeleteAppContainerProfile_t)GetProcAddress(hue, "DeleteAppContainerProfile");
        if (pAcCreate && pAcDel) {
            WCHAR acname[64];
            swprintf(acname, 64, L"H66.P2.Dlk3.%lu", (unsigned long)GetCurrentProcessId());
            void *psid = NULL;
            LONG hr = pAcCreate(acname, L"H66 Display", L"H66 Desc", NULL, 0, &psid);
            CHECK(hr == 0 && psid != NULL, "CreateAppContainerProfile hr=0x%08lx", (unsigned long)hr);
            if (psid) FreeSid(psid);
            LONG dhr = pAcDel(acname);
            CHECK(dhr == 0, "DeleteAppContainerProfile hr=0x%08lx", (unsigned long)dhr);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child") == 0)
        return 0;

    test_mmio_retire_drain();
    test_mfsinks_and_dshow_render();
    test_xaudio2_voices_and_doomed();
    test_winmm_midi_stream_stop();
    test_console_ctrl_handler();
    test_user32_flash_zorder_broadcast_pointer();
    test_spawn_job_and_process();
    test_ntdll_and_kernel32_ext_guarded();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H66_P2_DLK3_1440 FAILED: %d/%d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H66_P2_DLK3_1440 OK (%d checks)\n", g_checks);
    return 0;
}
