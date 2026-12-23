/* tests/mfsession.c lines 47-70, unchanged; which commit: lines17.h */
#line 47 "mfsession.c"
static IMFMediaType *video_type(const GUID *sub, UINT32 w, UINT32 h)
{
    IMFMediaType *t;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    if (w) IMFMediaType_SetUINT64(t, &MF_MT_FRAME_SIZE, (UINT64)w << 32 | h);
    return t;
}
static IMFMediaType *audio_type(const GUID *sub, UINT32 rate, UINT32 ch, UINT32 bits)
{
    IMFMediaType *t;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    if (rate) {
        IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
        IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_NUM_CHANNELS, ch);
        IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
        IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BLOCK_ALIGNMENT, bits / 8 * ch);
        IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, bits / 8 * ch * rate);
    }
    return t;
}
/* tests/mfsession.c lines 87-113, unchanged; which commit: lines17.h */
#line 87 "mfsession.c"
/* waits for an event of `type` on a generator, collecting the types seen; returns its status (or E_FAIL on timeout) */
static MediaEventType seen[256];
static int nseen;
static HRESULT wait_event(IMFMediaEventGenerator *g, MediaEventType type, DWORD ms, PROPVARIANT *value)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        IMFMediaEvent *e = NULL;
        HRESULT hr = IMFMediaEventGenerator_GetEvent(g, MF_EVENT_FLAG_NO_WAIT, &e);
        if (hr == S_OK) {
            MediaEventType t; HRESULT st;
            IMFMediaEvent_GetType(e, &t);
            IMFMediaEvent_GetStatus(e, &st);
            if (nseen < 256) seen[nseen++] = t;
            if (t == type) {
                if (value) IMFMediaEvent_GetValue(e, value);
                IMFMediaEvent_Release(e);
                return st;
            }
            IMFMediaEvent_Release(e);
            continue;
        }
        if (hr != MF_E_NO_EVENTS_AVAILABLE || (LONG)(GetTickCount() - end) > 0) return E_FAIL;
        Sleep(5);
    }
}
static int seen_index(MediaEventType t) { for (int i = 0; i < nseen; i++) if (seen[i] == t) return i; return -1; }
/* tests/mfsession.c lines 223-252, unchanged; which commit: lines17.h */
#line 223 "mfsession.c"
typedef struct { IMFAsyncCallback iface; LONG ref; HANDLE done; IMFAsyncResult *result; } AsyncCb;
static HRESULT WINAPI ac_qi(IMFAsyncCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAsyncCallback)) { *out = i; IMFAsyncCallback_AddRef(i); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ac_addref(IMFAsyncCallback *i) { return InterlockedIncrement(&((AsyncCb *)i)->ref); }
static ULONG WINAPI ac_release(IMFAsyncCallback *i) { return InterlockedDecrement(&((AsyncCb *)i)->ref); }
static HRESULT WINAPI ac_params(IMFAsyncCallback *i, DWORD *f, DWORD *q) { (void)i; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI ac_invoke(IMFAsyncCallback *i, IMFAsyncResult *r)
{
    AsyncCb *c = (AsyncCb *)i;
    IMFAsyncResult_AddRef(r);
    c->result = r;
    SetEvent(c->done);
    return S_OK;
}
static IMFAsyncCallbackVtbl ac_vtbl = { ac_qi, ac_addref, ac_release, ac_params, ac_invoke };
/* Media Foundation keeps its references to a callback until its work item is done, which may be
 * after Invoke has returned (the result is released on the work-queue thread). A callback that
 * lives on the stack must not go out of scope before they are gone. Bug (in this test): the
 * resolver block ended right after the last Invoke; the resolver's ~AsyncResult released the
 * callback through the dead stack frame on a work-queue thread ("mfsession playback" crashed in
 * ~AsyncResult in about 1-3 of 10 runs). */
static BOOL ac_idle(AsyncCb *c)
{
    for (int i = 0; i < 1000 && InterlockedCompareExchange(&c->ref, 0, 0) > 1; i++) Sleep(5);
    return InterlockedCompareExchange(&c->ref, 0, 0) == 1;
}

/* tests/mfsession.c lines 2761-2771, unchanged; which commit: lines17.h */
#line 2761 "mfsession.c"
static IMFByteStream *make_mem_bytestream(IStream **out_stm)
{
    typedef HRESULT (WINAPI *onstream_t)(IStream *, IMFByteStream **);
    IStream *stm = NULL;
    IMFByteStream *bs = NULL;
    onstream_t fn = (onstream_t)(void *)GetProcAddress(GetModuleHandleA("mfplat.dll"), "MFCreateMFByteStreamOnStream");
    if (!fn || CreateStreamOnHGlobal(NULL, TRUE, &stm) != S_OK || !stm) return NULL;
    if (fn(stm, &bs) != S_OK || !bs) { IStream_Release(stm); return NULL; }
    *out_stm = stm;
    return bs;
}
/* tests/mfsession.c lines 2773-2898, unchanged; which commit: lines17.h */
#line 2773 "mfsession.c"
static void check_archive_sink_lifecycle(IMFMediaSink *sink, DWORD expected_streams, BOOL expect_initial_type, const GUID *first_major, IMFMediaType *set_type)
{
    DWORD caps = 0, n = 0, id = 99;
    IMFStreamSink *ss = NULL, *ss2 = NULL;
    IMFMediaSink *back = NULL;
    IMFMediaTypeHandler *h = NULL;
    IMFMediaType *mt = NULL;
    IMFPresentationClock *clock = NULL, *got_clock = NULL;
    IMFFinalizableMediaSink *fin = NULL;
    GUID major = { 0 };

    CHECK(IMFMediaSink_GetCharacteristics(sink, NULL) == E_POINTER);
    CHECK(IMFMediaSink_GetCharacteristics(sink, &caps) == S_OK &&
          (caps & MEDIASINK_FIXED_STREAMS) && (caps & MEDIASINK_RATELESS));
    CHECK(IMFMediaSink_AddStreamSink(sink, 9, NULL, &ss) == MF_E_STREAMSINKS_FIXED && !ss);
    CHECK(IMFMediaSink_RemoveStreamSink(sink, 0) == MF_E_STREAMSINKS_FIXED);
    CHECK(IMFMediaSink_GetStreamSinkCount(sink, NULL) == E_POINTER);
    CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == S_OK && n == expected_streams);
    CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, expected_streams, &ss) == MF_E_INVALIDINDEX && !ss);
    CHECK(IMFMediaSink_GetStreamSinkById(sink, 99, &ss) == MF_E_INVALIDSTREAMNUMBER && !ss);
    CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK && ss);
    if (!ss) return;

    CHECK(IMFStreamSink_GetIdentifier(ss, NULL) == E_POINTER);
    /* the MPEG-4 family numbers video 1, audio 2 (Wine mf.c test_mpeg4_media_sink; 5c23a24b); audio-only sinks 0 */
    CHECK(IMFStreamSink_GetIdentifier(ss, &id) == S_OK && id == (IsEqualGUID(first_major, &MFMediaType_Video) ? 1u : 0u));
    CHECK(IMFMediaSink_GetStreamSinkById(sink, id, &ss2) == S_OK && ss2 == ss);
    if (ss2) IMFStreamSink_Release(ss2);
    CHECK(IMFStreamSink_GetMediaSink(ss, &back) == S_OK && back == sink);
    if (back) IMFMediaSink_Release(back);

    CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &h) == S_OK && h);
    if (h) {
        /* H2: canonical IUnknown identity & COM symmetry between IMFStreamSink and IMFMediaTypeHandler */
        IMFMediaTypeHandler *h_qi = NULL;
        IMFStreamSink *ss_back = NULL;
        IUnknown *u_ss = NULL, *u_h = NULL, *u_hqi = NULL;
        CHECK(IMFStreamSink_QueryInterface(ss, &IID_IMFMediaTypeHandler, (void **)&h_qi) == S_OK && h_qi == h);
        CHECK(IMFMediaTypeHandler_QueryInterface(h, &IID_IMFStreamSink, (void **)&ss_back) == S_OK && ss_back == ss);
        CHECK(IMFStreamSink_QueryInterface(ss, &IID_IUnknown, (void **)&u_ss) == S_OK && u_ss);
        CHECK(IMFMediaTypeHandler_QueryInterface(h, &IID_IUnknown, (void **)&u_h) == S_OK && u_h == u_ss);
        CHECK(IMFMediaTypeHandler_QueryInterface(h_qi, &IID_IUnknown, (void **)&u_hqi) == S_OK && u_hqi == u_ss);
        if (u_hqi) IUnknown_Release(u_hqi);
        if (u_h) IUnknown_Release(u_h);
        if (u_ss) IUnknown_Release(u_ss);
        if (ss_back) IMFStreamSink_Release(ss_back);
        if (h_qi) IMFMediaTypeHandler_Release(h_qi);

        DWORD mcount = 0;
        CHECK(IMFMediaTypeHandler_GetMajorType(h, &major) == S_OK && IsEqualGUID(&major, first_major));
        CHECK(IMFMediaTypeHandler_GetMediaTypeCount(h, &mcount) == S_OK && mcount >= 1);
        CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(h, 0, &mt) == S_OK && mt);
        if (mt) { IMFMediaType_Release(mt); mt = NULL; }
        CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(h, mcount, &mt) == MF_E_NO_MORE_TYPES && !mt);
        if (expect_initial_type) {
            CHECK(IMFMediaTypeHandler_GetCurrentMediaType(h, &mt) == S_OK && mt);
            if (mt) { IMFMediaType_Release(mt); mt = NULL; }
        } else {
            CHECK(IMFMediaTypeHandler_GetCurrentMediaType(h, &mt) == MF_E_NOT_INITIALIZED && !mt);
            if (set_type) {
                CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(h, set_type, NULL) == S_OK);
                CHECK(IMFMediaTypeHandler_SetCurrentMediaType(h, set_type) == S_OK);
                CHECK(IMFMediaTypeHandler_GetCurrentMediaType(h, &mt) == S_OK && mt);
                if (mt) { IMFMediaType_Release(mt); mt = NULL; }
            }
        }
        IMFMediaTypeHandler_Release(h);
    }

    CHECK(IMFMediaSink_GetPresentationClock(sink, &got_clock) == MF_E_NO_CLOCK && !got_clock);
    CHECK(MFCreatePresentationClock(&clock) == S_OK && clock);
    if (clock) {
        IMFPresentationTimeSource *ts = NULL;
        MFCreateSystemTimeSource(&ts);
        if (ts) { IMFPresentationClock_SetTimeSource(clock, ts); IMFPresentationTimeSource_Release(ts); }
        CHECK(IMFMediaSink_SetPresentationClock(sink, clock) == S_OK);
        CHECK(IMFMediaSink_GetPresentationClock(sink, &got_clock) == S_OK && got_clock == clock);
        if (got_clock) IMFPresentationClock_Release(got_clock);
        CHECK(IMFPresentationClock_Start(clock, 0) == S_OK);
        CHECK(wait_event((IMFMediaEventGenerator *)ss, MEStreamSinkStarted, 2000, NULL) == S_OK);
        CHECK(wait_event((IMFMediaEventGenerator *)ss, MEStreamSinkRequestSample, 2000, NULL) == S_OK);
        PROPVARIANT ctx, got_ctx;
        PropVariantInit(&ctx); PropVariantInit(&got_ctx);
        ctx.vt = VT_UI4; ctx.ulVal = 0x55AA;
        CHECK(IMFStreamSink_PlaceMarker(ss, MFSTREAMSINK_MARKER_ENDOFSEGMENT, NULL, &ctx) == S_OK);
        CHECK(wait_event((IMFMediaEventGenerator *)ss, MEStreamSinkMarker, 2000, &got_ctx) == S_OK);
        CHECK(got_ctx.vt == VT_UI4 && got_ctx.ulVal == 0x55AA);
        PropVariantClear(&got_ctx);
        CHECK(IMFStreamSink_Flush(ss) == S_OK);
        CHECK(IMFPresentationClock_Stop(clock) == S_OK);
        IMFPresentationClock_Release(clock);
    }

    CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFFinalizableMediaSink, (void **)&fin) == S_OK && fin);
    if (fin) {
        AsyncCb cb = { { &ac_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL };
        CHECK(IMFFinalizableMediaSink_BeginFinalize(fin, NULL, NULL) == E_POINTER);
        CHECK(IMFFinalizableMediaSink_EndFinalize(fin, NULL) == E_POINTER);
        CHECK(IMFFinalizableMediaSink_BeginFinalize(fin, &cb.iface, NULL) == S_OK);
        CHECK(WaitForSingleObject(cb.done, 5000) == WAIT_OBJECT_0 && cb.result != NULL);
        if (cb.result) {
            CHECK(IMFFinalizableMediaSink_EndFinalize(fin, cb.result) == S_OK);
            IMFAsyncResult_Release(cb.result);
            cb.result = NULL;
        }
        CHECK(IMFFinalizableMediaSink_BeginFinalize(fin, &cb.iface, NULL) == MF_E_INVALIDREQUEST);
        CHECK(ac_idle(&cb));
        CloseHandle(cb.done);
        IMFFinalizableMediaSink_Release(fin);
    }

    /* L3: SetCurrentMediaType rejected after BeginFinalize */
    if (set_type) {
        IMFMediaTypeHandler *h2 = NULL;
        if (IMFStreamSink_GetMediaTypeHandler(ss, &h2) == S_OK && h2) {
            CHECK(IMFMediaTypeHandler_SetCurrentMediaType(h2, set_type) == MF_E_INVALIDREQUEST);
            IMFMediaTypeHandler_Release(h2);
        }
    }

    CHECK(IMFMediaSink_Shutdown(sink) == S_OK);
    CHECK(IMFMediaSink_Shutdown(sink) == MF_E_SHUTDOWN);
    CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == MF_E_SHUTDOWN);
    CHECK(IMFStreamSink_Flush(ss) == MF_E_STREAMSINK_REMOVED);
    IMFStreamSink_Release(ss);
}
/* tests/mfsession.c lines 3054-3105, unchanged; which commit: lines17.h */
#line 3054 "mfsession.c"
static void test_archive_sinks_basic(void)
{
    HMODULE hmf = GetModuleHandleA("mf.dll");
    if (!hmf) hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL);
    if (!hmf) return;

    typedef HRESULT (WINAPI *av_sink_t)(IMFByteStream *, IMFMediaType *, IMFMediaType *, IMFMediaSink **);
    typedef HRESULT (WINAPI *mp3_sink_t)(IMFByteStream *, IMFMediaSink **);
    typedef HRESULT (WINAPI *aud_sink_t)(IMFByteStream *, IMFMediaType *, IMFMediaSink **);

    av_sink_t pMPEG4 = (av_sink_t)(void *)GetProcAddress(hmf, "MFCreateMPEG4MediaSink");
    av_sink_t pFMPEG4 = (av_sink_t)(void *)GetProcAddress(hmf, "MFCreateFMPEG4MediaSink");
    av_sink_t p3GP = (av_sink_t)(void *)GetProcAddress(hmf, "MFCreate3GPMediaSink");
    mp3_sink_t pMP3 = (mp3_sink_t)(void *)GetProcAddress(hmf, "MFCreateMP3MediaSink");
    aud_sink_t pAC3 = (aud_sink_t)(void *)GetProcAddress(hmf, "MFCreateAC3MediaSink");
    aud_sink_t pADTS = (aud_sink_t)(void *)GetProcAddress(hmf, "MFCreateADTSMediaSink");
    CHECK(pMPEG4 && pFMPEG4 && p3GP && pMP3 && pAC3 && pADTS);
    if (!pMPEG4 || !pFMPEG4 || !p3GP || !pMP3 || !pAC3 || !pADTS) return;

    IStream *stm = NULL;
    IMFByteStream *bs = make_mem_bytestream(&stm);
    CHECK(bs != NULL);
    if (!bs) return;

    IMFMediaType *h264 = video_type(&MFVideoFormat_H264, 64, 48);
    IMFMediaType *rgb = video_type(&MFVideoFormat_RGB32, 64, 48);
    IMFMediaType *aac = audio_type(&MFAudioFormat_AAC, 44100, 2, 16);
    IMFMediaType *mp3 = audio_type(&MFAudioFormat_MP3, 44100, 2, 16);
    IMFMediaType *ac3 = audio_type(&MFAudioFormat_Dolby_AC3_t, 48000, 2, 16);
    IMFMediaType *pcm = audio_type(&MFAudioFormat_PCM, 44100, 2, 16);
    IMFMediaSink *sink = (IMFMediaSink *)1;

    /* invalid argument checks */
    CHECK(pMPEG4(bs, h264, aac, NULL) == E_POINTER);
    CHECK(pMPEG4(NULL, h264, aac, &sink) == E_INVALIDARG && !sink);
    sink = (IMFMediaSink *)1;
    /* no streams is a sink without streams (Wine mf.c test_mpeg4_media_sink; E_INVALIDARG was broken()) */
    CHECK(pMPEG4(bs, NULL, NULL, &sink) == S_OK && sink);
    if (sink && sink != (IMFMediaSink *)1) { DWORD n0 = 9; CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n0) == S_OK && n0 == 0); IMFMediaSink_Release(sink); }
    sink = (IMFMediaSink *)1;
    CHECK(pMPEG4(bs, rgb, NULL, &sink) == MF_E_INVALIDMEDIATYPE && !sink);
    CHECK(pFMPEG4(bs, h264, NULL, NULL) == E_POINTER);
    CHECK(p3GP(NULL, h264, aac, &sink) == E_INVALIDARG && !sink);
    CHECK(pMP3(bs, NULL) == E_POINTER);
    CHECK(pMP3(NULL, &sink) == E_INVALIDARG && !sink);
    CHECK(pAC3(bs, ac3, NULL) == E_POINTER);
    CHECK(pAC3(bs, NULL, &sink) == E_INVALIDARG && !sink);
    CHECK(pAC3(bs, pcm, &sink) == MF_E_INVALIDMEDIATYPE && !sink);
    CHECK(pADTS(bs, aac, NULL) == E_POINTER);
    CHECK(pADTS(bs, NULL, &sink) == E_INVALIDARG && !sink);
    CHECK(pADTS(bs, pcm, &sink) == MF_E_INVALIDMEDIATYPE && !sink);
}
