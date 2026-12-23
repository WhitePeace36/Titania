/* Media players of games (mfplay.cpp, mfengine.cpp, mfsession.cpp, wmvcore.cpp, mfwriter.cpp). What Windows 11 10.0.26100 does was
 * recorded there (sweep151 "q1440.session.*" and "q1440.mfplay.callback.*", sweep184, sweep185; x64 and x86 alike).
 *   play     MFPlay: Shutdown and the last Release wait for no callback; a player created in the MTA gets its events through the
 *            message loop of its thread too; nothing comes after Shutdown
 *   stop     the stop position of an IMFPMediaItem ends the playback
 *   engine   the media engine: Shutdown waits for a callback without answering its message; the last Release without a Shutdown ends
 *            nothing; a callback gives the last reference back while another thread is inside Shutdown
 *   session  MESessionNotifyPresentationTime; MEEndOfPresentation comes once, and not before the sound was heard
 *   wm       WMT_CLOSED gives the last reference back while another thread is inside IWMReader::Close
 *   exit     a player or sink writer released in DLL_PROCESS_DETACH (a TLS callback of the program): its thread is gone, and the
 *            rest of the detach code runs */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mfplay.h>
#include <mfreadwrite.h>
#include <mfmediaengine.h>
#include <wmsdkidl.h>

static int fails;
static const GUID g_no_guid;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)
/* a wait that only ends early: the time is for the broken case */
#define UNTIL(c, ms) ({ ULONGLONG t0_ = GetTickCount64(); BOOL ok_; while (!(ok_ = !!(c)) && GetTickCount64() - t0_ < (ms)) Sleep(1); ok_; })
static HANDLE g_in, g_go;   /* a callback was entered; it may go on */

static void wav_file(const WCHAR *path, DWORD ms)
{
    DWORD bytes = ms * 8 * 2, n;
    struct { DWORD riff, size, wave, fmt, fmtsize; WORD tag, ch; DWORD rate, bps; WORD align, bits; DWORD data, dsize; } h =
        { 0x46464952, 36 + bytes, 0x45564157, 0x20746d66, 16, 1, 1, 8000, 16000, 2, 16, 0x61746164, bytes };
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    void *zero = calloc(1, bytes);
    WriteFile(f, &h, sizeof h, &n, NULL);
    WriteFile(f, zero, bytes, &n, NULL);
    free(zero);
    CloseHandle(f);
}

/* ---- MFPlay ---- */
typedef HRESULT (WINAPI *mfp_create_t)(LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **);
static mfp_create_t mfp_create(void) { return (mfp_create_t)(void *)GetProcAddress(LoadLibraryA("mfplay.dll"), "MFPCreateMediaPlayer"); }
typedef struct { IMFPMediaPlayerCallback c; volatile LONG refs, events, inside, ended; BOOL hold; DWORD thread; } PlayCb;
static HRESULT WINAPI pc_qi(IMFPMediaPlayerCallback *c, REFIID iid, void **out)
{
    if (!IsEqualGUID(iid, &IID_IUnknown) && !IsEqualGUID(iid, &IID_IMFPMediaPlayerCallback)) { *out = NULL; return E_NOINTERFACE; }
    IUnknown_AddRef((IUnknown *)c);
    *out = c;
    return S_OK;
}
static ULONG WINAPI pc_addref(IMFPMediaPlayerCallback *c) { return InterlockedIncrement(&((PlayCb *)c)->refs); }
static ULONG WINAPI pc_release(IMFPMediaPlayerCallback *c) { return InterlockedDecrement(&((PlayCb *)c)->refs); }
static void WINAPI pc_event(IMFPMediaPlayerCallback *c, MFP_EVENT_HEADER *e)
{
    PlayCb *p = (PlayCb *)c;
    p->thread = GetCurrentThreadId();
    p->inside = 1;
    if (p->hold) { SetEvent(g_in); WaitForSingleObject(g_go, 3000); }
    p->inside = 0;
    if (e->eEventType == MFP_EVENT_TYPE_PLAYBACK_ENDED) p->ended = 1;
    InterlockedIncrement(&p->events);
}
static IMFPMediaPlayerCallbackVtbl g_pc_vtbl = { pc_qi, pc_addref, pc_release, pc_event };
static IMFPMediaPlayer *make_player(PlayCb *cb, DWORD opt)
{
    IMFPMediaPlayer *p = NULL;
    cb->c.lpVtbl = &g_pc_vtbl;
    HRESULT hr = mfp_create()(NULL, FALSE, opt, &cb->c, NULL, &p);
    CHECK(hr == S_OK && p, "MFPCreateMediaPlayer %#lx", hr);
    return p;
}
static void t_play(void)
{
    static PlayCb cb[3];
    for (int i = 0; i < 2; i++) {   /* Shutdown, then the last Release, while a callback runs */
        IMFPMediaPlayer *p = make_player(&cb[i], MFP_OPTION_FREE_THREADED_CALLBACK);
        if (!p) return;
        cb[i].hold = TRUE;
        for (int k = 0; k < 2; k++) IMFPMediaPlayer_CreateMediaItemFromURL(p, L"Z:\\no\\such\\file.wav", FALSE, k, NULL);
        CHECK(WaitForSingleObject(g_in, 5000) == WAIT_OBJECT_0, "case %d: no callback", i);
        HRESULT hr = i ? S_OK : IMFPMediaPlayer_Shutdown(p);
        if (i) IMFPMediaPlayer_Release(p);
        CHECK(hr == S_OK && cb[i].inside, "case %d: %#lx, waited for the callback", i, hr);
        SetEvent(g_go);
        if (!i) IMFPMediaPlayer_Release(p);
        CHECK(UNTIL(!cb[i].refs, 3000), "case %d: %ld references to the callback are left", i, cb[i].refs);
        CHECK(cb[i].events == 1, "case %d: %ld events, one of them after the end", i, cb[i].events);
    }
    IMFPMediaPlayer *p = make_player(&cb[2], MFP_OPTION_NONE);
    if (!p) return;
    IMFPMediaPlayer_CreateMediaItemFromURL(p, L"Z:\\no\\such\\file.wav", FALSE, 0, NULL);
    MSG m;
    CHECK(UNTIL((PeekMessageW(&m, NULL, 0, 0, PM_REMOVE) && DispatchMessageW(&m), cb[2].events), 3000), "no event");
    CHECK(cb[2].thread == GetCurrentThreadId(), "an MTA thread's player called back on another thread");
    IMFPMediaPlayer_Shutdown(p);
    IMFPMediaPlayer_Release(p);
}
static void t_stop(void)
{
    static PlayCb cb;
    IMFPMediaItem *item = NULL;
    PROPVARIANT none = { .vt = VT_EMPTY }, at = { .vt = VT_I8, .hVal.QuadPart = 3000000 };
    wav_file(L"players_long.wav", 60000);
    IMFPMediaPlayer *p = make_player(&cb, MFP_OPTION_FREE_THREADED_CALLBACK);
    if (!p) return;
    HRESULT hr = IMFPMediaPlayer_CreateMediaItemFromURL(p, L"players_long.wav", TRUE, 0, &item);
    CHECK(hr == S_OK && item, "CreateMediaItemFromURL %#lx", hr);
    if (item) {
        hr = IMFPMediaItem_SetStartStopPosition(item, &MFP_POSITIONTYPE_100NS, &none, &MFP_POSITIONTYPE_100NS, &at);
        CHECK(hr == S_OK, "SetStartStopPosition %#lx", hr);
        IMFPMediaPlayer_SetMediaItem(p, item);
        IMFPMediaPlayer_Play(p);
        CHECK(UNTIL(cb.ended, 4000), "60 s of sound with a stop position of 0.3 s play on");
        IMFPMediaItem_Release(item);
    }
    IMFPMediaPlayer_Shutdown(p);
    IMFPMediaPlayer_Release(p);
}

/* ---- the media engine ---- */
typedef struct { IMFMediaEngineNotify n; volatile LONG refs, events, inside, answered; BOOL hold; HWND send; IMFMediaEngine *release; } EngineCb;
static HRESULT WINAPI ec_qi(IMFMediaEngineNotify *c, REFIID iid, void **out)
{
    if (!IsEqualGUID(iid, &IID_IUnknown) && !IsEqualGUID(iid, &IID_IMFMediaEngineNotify)) { *out = NULL; return E_NOINTERFACE; }
    IUnknown_AddRef((IUnknown *)c);
    *out = c;
    return S_OK;
}
static ULONG WINAPI ec_addref(IMFMediaEngineNotify *c) { return InterlockedIncrement(&((EngineCb *)c)->refs); }
static ULONG WINAPI ec_release(IMFMediaEngineNotify *c) { return InterlockedDecrement(&((EngineCb *)c)->refs); }
static HRESULT WINAPI ec_event(IMFMediaEngineNotify *c, DWORD e, DWORD_PTR a, DWORD b)
{
    EngineCb *p = (EngineCb *)c;
    (void)e; (void)a; (void)b;
    p->inside = 1;
    if (p->hold) { p->hold = FALSE; SetEvent(g_in); WaitForSingleObject(g_go, 3000); }
    if (p->send) {   /* the other thread is inside Shutdown */
        DWORD_PTR r;
        UNTIL(IMFMediaEngine_SetVolume(p->release, 0.1) == MF_E_SHUTDOWN, 3000);
        p->answered = SendMessageTimeoutW(p->send, WM_NULL, 0, 0, SMTO_NORMAL, 300, &r) != 0;
    } else if (p->release) {
        UNTIL(IMFMediaEngine_SetVolume(p->release, 0.1) == MF_E_SHUTDOWN, 3000);
        IMFMediaEngine_Release(p->release);
        p->release = NULL;
    }
    p->inside = 0;
    InterlockedIncrement(&p->events);
    return S_OK;
}
static IMFMediaEngineNotifyVtbl g_ec_vtbl = { ec_qi, ec_addref, ec_release, ec_event };
static IMFMediaEngine *make_engine(EngineCb *cb)
{
    IMFMediaEngineClassFactory *f = NULL;
    IMFAttributes *a = NULL;
    IMFMediaEngine *e = NULL;
    cb->n.lpVtbl = &g_ec_vtbl;
    HRESULT hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngineClassFactory, (void **)&f);
    CHECK(f, "class factory %#lx", hr);
    if (!f) return NULL;
    MFCreateAttributes(&a, 1);
    IMFAttributes_SetUnknown(a, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&cb->n);
    hr = IMFMediaEngineClassFactory_CreateInstance(f, MF_MEDIA_ENGINE_AUDIOONLY, a, &e);
    CHECK(hr == S_OK, "CreateInstance %#lx", hr);
    IMFAttributes_Release(a);
    IMFMediaEngineClassFactory_Release(f);
    return e;
}
static void t_engine(void)
{
    static EngineCb cb[3];
    IMFMediaEngine *e = make_engine(&cb[0]);
    HRESULT hr;
    if (!e) return;
    /* the callback sends this thread a message while it waits in Shutdown */
    HWND h = CreateWindowExA(0, "STATIC", "", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
    cb[0].release = e; cb[0].send = h;
    IMFMediaEngine_SetVolume(e, 0.5);
    CHECK(UNTIL(cb[0].inside, 3000), "no callback");
    hr = IMFMediaEngine_Shutdown(e);
    CHECK(hr == S_OK && !cb[0].inside && cb[0].events, "Shutdown %#lx returned while a callback ran", hr);
    CHECK(!cb[0].answered, "Shutdown answered a sent message");
    CHECK(!cb[0].refs, "%ld references to the callback after Shutdown", cb[0].refs);
    CHECK(IMFMediaEngine_Release(e) == 0, "references after Shutdown");
    DestroyWindow(h);

    /* released without a Shutdown: the engine and its events go on */
    e = make_engine(&cb[1]);
    if (!e) return;
    cb[1].hold = TRUE;
    IMFMediaEngine_SetVolume(e, 0.5);
    CHECK(WaitForSingleObject(g_in, 3000) == WAIT_OBJECT_0, "no callback");
    IMFMediaEngine_SetVolume(e, 0.6);
    ULONG left = IMFMediaEngine_Release(e);
    BOOL inside = cb[1].inside;
    SetEvent(g_go);
    CHECK(left && inside, "the last Release: %lu, waited for the callback: %d", left, !inside);
    if (left) {
        CHECK(UNTIL(cb[1].events == 2, 3000), "%ld of 2 events after the last Release", cb[1].events);
        CHECK(cb[1].refs, "the engine let go of its callback");
        hr = IMFMediaEngine_Shutdown(e);
        CHECK(hr == S_OK && !cb[1].refs, "Shutdown after the last Release %#lx, %ld references to the callback", hr, cb[1].refs);
    }

    /* the callback gives the program's last reference back; this thread is inside Shutdown (run with MALLOC_PERTURB_) */
    e = make_engine(&cb[2]);
    if (!e) return;
    cb[2].release = e;
    IMFMediaEngine_SetVolume(e, 0.5);
    CHECK(UNTIL(cb[2].inside, 3000), "no callback");
    hr = IMFMediaEngine_Shutdown(e);
    CHECK(hr == S_OK && cb[2].events && !cb[2].refs, "Shutdown %#lx, %ld events, %ld references", hr, cb[2].events, cb[2].refs);
}

/* ---- the media session ---- */
static void t_session(void)
{
    IMFSourceResolver *r = NULL;
    MF_OBJECT_TYPE type;
    IUnknown *obj = NULL;
    IMFMediaSource *src = NULL;
    IMFPresentationDescriptor *pd = NULL;
    IMFStreamDescriptor *sd = NULL;
    IMFTopologyNode *sn = NULL, *on = NULL;
    IMFTopology *t = NULL;
    IMFActivate *act = NULL;
    IMFMediaSession *s = NULL;
    IMFClock *clock = NULL;
    IMFPresentationClock *pc = NULL;
    BOOL sel;
    PROPVARIANT pos = { .vt = VT_EMPTY };
    wav_file(L"players_1s.wav", 1000);
    MFCreateSourceResolver(&r);
    HRESULT hr = IMFSourceResolver_CreateObjectFromURL(r, L"players_1s.wav", MF_RESOLUTION_MEDIASOURCE, NULL, &type, &obj);
    CHECK(hr == S_OK && obj, "the wave file %#lx", hr);
    if (!obj) return;
    IUnknown_QueryInterface(obj, &IID_IMFMediaSource, (void **)&src);
    IMFMediaSource_CreatePresentationDescriptor(src, &pd);
    IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 0, &sel, &sd);
    MFCreateAudioRendererActivate(&act);
    MFCreateTopology(&t);
    MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)src);
    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on);
    IMFTopologyNode_SetObject(on, (IUnknown *)act);
    IMFTopology_AddNode(t, sn);
    IMFTopology_AddNode(t, on);
    IMFTopologyNode_ConnectOutput(sn, 0, on, 0);
    MFCreateMediaSession(NULL, &s);
    IMFMediaSession_GetClock(s, &clock);
    IMFClock_QueryInterface(clock, &IID_IMFPresentationClock, (void **)&pc);
    IMFMediaSession_SetTopology(s, 0, t);
    for (int run = 0; run < 2; run++) {   /* the second Start of the same topology: no MESessionNotifyPresentationTime (recorded) */
        char seen[64] = "";
        MFCLOCK_STATE at_eop = 9, at_end = 9;
        MFTIME time = -1, eop_time = -1;
        IMFMediaSession_Start(s, &g_no_guid, &pos);
        for (MediaEventType et = 0; et != MESessionEnded && et != MEError;) {
            IMFMediaEvent *e = NULL;
            hr = IMFMediaSession_GetEvent(s, 0, &e);
            if (hr != S_OK) { CHECK(0, "GetEvent %#lx", hr); break; }
            IMFMediaEvent_GetType(e, &et);
            if (et == MESessionNotifyPresentationTime) {
                UINT64 v[3] = { 9, 9, 9 };
                IMFMediaEvent_GetUINT64(e, &MF_EVENT_START_PRESENTATION_TIME, &v[0]);
                IMFMediaEvent_GetUINT64(e, &MF_EVENT_PRESENTATION_TIME_OFFSET, &v[1]);
                IMFMediaEvent_GetUINT64(e, &MF_EVENT_START_PRESENTATION_TIME_AT_OUTPUT, &v[2]);
                CHECK(!v[0] && !v[1] && !v[2], "presentation time %llu, offset %llu, at the output %llu", v[0], v[1], v[2]);
                strcat(seen, "N");
            }
            if (et == MESessionStarted) strcat(seen, "S");
            if (et == MEEndOfPresentation) { strcat(seen, "P"); IMFPresentationClock_GetTime(pc, &eop_time); IMFPresentationClock_GetState(pc, 0, &at_eop); }
            if (et == MESessionEnded) { strcat(seen, "E"); IMFPresentationClock_GetState(pc, 0, &at_end); IMFPresentationClock_GetTime(pc, &time); }
            IMFMediaEvent_Release(e);
        }
        CHECK(!strcmp(seen, run ? "SPE" : "NSPE"), "start %d: events %s", run, seen);
        /* a program may stop its session on this event: the sound is heard by then (the time was read before the state) */
        CHECK(at_eop == MFCLOCK_STATE_STOPPED || eop_time >= 9000000, "start %d: MEEndOfPresentation after %lld ms of 1 s", run, eop_time / 10000);
        CHECK(at_end == MFCLOCK_STATE_STOPPED && !time, "start %d: the clock at MESessionEnded: state %d, time %lld", run, at_end, time);
    }
    IMFMediaSession_Shutdown(s);
    IMFMediaSource_Shutdown(src);
    IMFMediaSession_Release(s);
}

/* ---- the Windows Media reader ---- */
typedef struct { IWMReaderCallback c; volatile LONG opened, closed; IWMReader *release; } WmCb;
static HRESULT WINAPI wc_qi(IWMReaderCallback *c, REFIID iid, void **out)
{
    if (!IsEqualGUID(iid, &IID_IUnknown) && !IsEqualGUID(iid, &IID_IWMReaderCallback)) { *out = NULL; return E_NOINTERFACE; }
    *out = c;
    return S_OK;
}
static ULONG WINAPI wc_ref(IWMReaderCallback *c) { (void)c; return 1; }
static HRESULT WINAPI wc_status(IWMReaderCallback *c, WMT_STATUS st, HRESULT hr, WMT_ATTR_DATATYPE type, BYTE *v, void *ctx)
{
    WmCb *p = (WmCb *)c;
    (void)hr; (void)type; (void)v; (void)ctx;
    if (st == WMT_OPENED) p->opened = 1;
    if (st == WMT_CLOSED) {
        if (p->release) IWMReader_Release(p->release);
        p->closed = 1;
    }
    return S_OK;
}
static HRESULT WINAPI wc_sample(IWMReaderCallback *c, DWORD o, QWORD t, QWORD d, DWORD f, INSSBuffer *s, void *ctx)
{
    (void)c; (void)o; (void)t; (void)d; (void)f; (void)s; (void)ctx;
    return S_OK;
}
static IWMReaderCallbackVtbl g_wc_vtbl = { wc_qi, wc_ref, wc_ref, wc_status, wc_sample };
static WmCb g_wm = { { &g_wc_vtbl } };
static IWMReader *open_wm(void)
{
    HRESULT (WINAPI *create)(IUnknown *, DWORD, IWMReader **) = (void *)GetProcAddress(LoadLibraryA("wmvcore.dll"), "WMCreateReader");
    IWMReader *r = NULL;
    create(NULL, 0, &r);
    wav_file(L"players_wm.wav", 1000);
    HRESULT hr = IWMReader_Open(r, L"players_wm.wav", &g_wm.c, NULL);
    CHECK(hr == S_OK && UNTIL(g_wm.opened, 3000), "IWMReader::Open %#lx", hr);
    return r;
}
static void t_wm(void)
{
    IWMReader *r = open_wm();
    g_wm.release = r;
    HRESULT hr = IWMReader_Close(r);   /* (run with MALLOC_PERTURB_) */
    CHECK(hr == S_OK && g_wm.closed, "Close %#lx, WMT_CLOSED %ld", hr, g_wm.closed);
}

/* ---- the end of the process ---- */
static IUnknown *g_last;
static void NTAPI detach(void *m, DWORD why, void *p)
{
    (void)m; (void)p;
    if (why != DLL_PROCESS_DETACH || !g_last) return;
    IUnknown_Release(g_last);
    HANDLE e = OpenEventA(EVENT_MODIFY_STATE, FALSE, "players_1440_detached");
    SetEvent(e);
}
__attribute__((section(".CRT$XLB"), used)) static PIMAGE_TLS_CALLBACK detach_entry = detach;
static void exit_child(int what)
{
    static PlayCb play;
    static EngineCb engine;
    if (what == 0) {
        IMFSinkWriter *w = NULL;
        IMFMediaType *mt = NULL;
        DWORD st;
        MFCreateSinkWriterFromURL(L"players_exit.wav", NULL, NULL, &w);
        MFCreateMediaType(&mt);
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 8000);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
        IMFSinkWriter_AddStream(w, mt, &st);
        IMFSinkWriter_SetInputMediaType(w, st, mt, NULL);
        HRESULT hr = IMFSinkWriter_BeginWriting(w);
        CHECK(hr == S_OK, "BeginWriting %#lx", hr);
        g_last = (IUnknown *)w;
    } else if (what == 1) {
        IMFMediaEngine *e = make_engine(&engine);
        IMFMediaEngine_AddRef(e);
        while (IMFMediaEngine_Release(e) > 1) {}   /* its own references too: the release in the detach code ends it on every runtime */
        g_last = (IUnknown *)e;
    } else if (what == 2) g_last = (IUnknown *)make_player(&play, MFP_OPTION_FREE_THREADED_CALLBACK);
    else g_last = (IUnknown *)open_wm();
    ExitProcess(fails);
}
static void t_exit(void)
{
    static const char *const names[] = { "a sink writer", "a media engine", "a media player", "an IWMReader" };
    HANDLE done = CreateEventA(NULL, FALSE, FALSE, "players_1440_detached");
    for (int i = 0; i < 4; i++) {
        char cmd[MAX_PATH + 32], me[MAX_PATH];
        STARTUPINFOA si = { .cb = sizeof si };
        PROCESS_INFORMATION pi;
        DWORD code = 0;
        GetModuleFileNameA(NULL, me, MAX_PATH);
        snprintf(cmd, sizeof cmd, "\"%s\" child %d", me, i);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess %lu", GetLastError()); return; }
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0, "%s: the process hangs", names[i]);
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(!code, "%s: exit code %#lx", names[i], code);
        CHECK(WaitForSingleObject(done, 0) == WAIT_OBJECT_0, "%s released in DLL_PROCESS_DETACH: the code after it did not run", names[i]);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } parts[] =
        { { "play", t_play }, { "stop", t_stop }, { "engine", t_engine }, { "session", t_session }, { "wm", t_wm }, { "exit", t_exit } };
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);
    if (argc > 2 && !strcmp(argv[1], "child")) exit_child(atoi(argv[2]));
    g_in = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (size_t i = 0; i < sizeof parts / sizeof *parts; i++)
        if (argc < 2 || !strcmp(argv[1], parts[i].name)) {
            ULONGLONG t0 = GetTickCount64();
            parts[i].f();
            printf("%s: %llu ms\n", parts[i].name, GetTickCount64() - t0);
            fflush(stdout);
        }
    MFShutdown();
    if (!fails) printf("TEST_PLAYERS_1440 OK\n");
    return fails;
}
