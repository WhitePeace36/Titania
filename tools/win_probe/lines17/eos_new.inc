/* tests/amstream.c lines 441-551, unchanged; which commit: lines17.h */
#line 441 "amstream.c"
static void test_async(void)
{
    IAMMultiMediaStream *mm = new_mmstream();
    IMediaStream *ms = NULL;
    IDirectDrawMediaStream *dds = NULL;
    IDirectDrawStreamSample *sample = NULL;
    IPin *pin = NULL;
    IMemInputPin *mem = NULL;
    IMemAllocator *alloc = NULL;
    IMediaSample *media = NULL;
    IMediaStreamFilter *filter = NULL;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), eos = NULL;
    VIDEOINFOHEADER vih;
    AM_MEDIA_TYPE mt;
    ALLOCATOR_PROPERTIES req = { 1, AVI_W * AVI_H * 4, 1, 0 }, got;
    if (!mm) return;
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, 0, &ms), S_OK);
    if (!ms) goto out;
    CHECK_HR(IMediaStream_QueryInterface(ms, &IID_IDirectDrawMediaStream, (void **)&dds), S_OK);
    CHECK_HR(IMediaStream_QueryInterface(ms, &IID_IPin, (void **)&pin), S_OK);
    CHECK_HR(IMediaStream_QueryInterface(ms, &IID_IMemInputPin, (void **)&mem), S_OK);
    if (!dds || !pin || !mem) goto out;
    memset(&vih, 0, sizeof vih);
    vih.bmiHeader.biSize = sizeof vih.bmiHeader;
    vih.bmiHeader.biWidth = AVI_W;
    vih.bmiHeader.biHeight = AVI_H;
    vih.bmiHeader.biPlanes = 1;
    vih.bmiHeader.biBitCount = 32;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Video;
    mt.subtype = MEDIASUBTYPE_RGB32;
    mt.formattype = FORMAT_VideoInfo;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = req.cbBuffer;
    mt.cbFormat = sizeof vih;
    mt.pbFormat = (BYTE *)&vih;
    CHECK_HR(IPin_ReceiveConnection(pin, &fake_pin, &mt), S_OK);
    CHECK_HR(IDirectDrawMediaStream_CreateSample(dds, NULL, NULL, 0, &sample), S_OK);
    CHECK_HR(CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc), S_OK);
    if (!sample || !alloc || !ev) goto out;
    CHECK_HR(IMemAllocator_SetProperties(alloc, &req, &got), S_OK);
    CHECK_HR(IMemAllocator_Commit(alloc), S_OK);
    CHECK_HR(IMemAllocator_GetBuffer(alloc, &media, NULL, NULL, 0), S_OK);
    if (!media) goto out;
    CHECK_HR(IMediaSample_SetActualDataLength(media, req.cbBuffer), S_OK);

    /* a stopped stream takes samples and drops them (Wine's amstream.c:6349, which passes on 26100) */
    CHECK_HR(IMemInputPin_Receive(mem, media), S_OK);
    CHECK_HR(IDirectDrawStreamSample_CompletionStatus(sample, 0, 0), S_OK);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);

    /* an event makes the update asynchronous; it is set when a frame lands */
    CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, ev, NULL, 0), MS_S_PENDING);
    CHECK_HR(IDirectDrawStreamSample_Update(sample, SSUPDATE_ASYNC, NULL, NULL, 0), MS_E_BUSY);
    CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, NULL, NULL, 0), MS_E_BUSY);
    CHECK_HR(IDirectDrawStreamSample_CompletionStatus(sample, COMPSTAT_WAIT, 0), MS_S_PENDING);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "event set before a frame");
    CHECK_HR(IMemInputPin_Receive(mem, media), S_OK);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "event not set at completion");
    CHECK_HR(IDirectDrawStreamSample_CompletionStatus(sample, 0, 0), S_OK);

    /* abort */
    CHECK_HR(IDirectDrawStreamSample_Update(sample, SSUPDATE_ASYNC, NULL, NULL, 0), MS_S_PENDING);
    CHECK_HR(IDirectDrawStreamSample_CompletionStatus(sample, COMPSTAT_ABORT, 0), MS_S_NOUPDATE);
    CHECK_HR(IDirectDrawStreamSample_CompletionStatus(sample, 0, 0), MS_S_NOUPDATE);

    /* continuous: stays queued frame after frame, without the event, until COMPSTAT_WAIT ends it */
    CHECK_HR(IDirectDrawStreamSample_Update(sample, SSUPDATE_ASYNC | SSUPDATE_CONTINUOUS, ev, NULL, 0), MS_S_PENDING);
    for (int i = 0; i < 2; i++) {
        HRESULT hr = IDirectDrawStreamSample_CompletionStatus(sample, 0, 0);
        CHECK(hr == MS_S_PENDING, "continuous frame %d: %#lx", i, (unsigned long)hr);
        if (hr != MS_S_PENDING) goto out;   /* Receive would wait for an update forever */
        CHECK_HR(IMemInputPin_Receive(mem, media), S_OK);
    }
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "continuous update set the event per frame");
    CHECK_HR(IDirectDrawStreamSample_CompletionStatus(sample, COMPSTAT_WAIT, 0), MS_S_PENDING);
    CHECK_HR(IMemInputPin_Receive(mem, media), S_OK);
    CHECK_HR(IDirectDrawStreamSample_CompletionStatus(sample, 0, 0), S_OK);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "event not set when continuous mode ended");

    /* an end of stream that reaches the stopped stream before its source stops does not end the next run */
    CHECK_HR(IAMMultiMediaStream_GetEndOfStreamEventHandle(mm, &eos), S_OK);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);
    IPin_EndOfStream(pin);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
    if (eos) CHECK(WaitForSingleObject(eos, 0) == WAIT_TIMEOUT, "an old end of stream completed the new run");
    /* fails until Windows 11 has answered whether the event comes without SupportSeeking */
    CHECK_HR(IPin_EndOfStream(pin), S_OK);
    if (eos) CHECK(WaitForSingleObject(eos, 2000) == WAIT_OBJECT_0, "end-of-stream event not signalled");
    /* it comes after a successful SupportSeeking (Wine's amstream.c:7896 to 7945, which pass on 26100) */
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);
    CHECK_HR(IAMMultiMediaStream_GetFilter(mm, &filter), S_OK);
    if (filter) CHECK_HR(IMediaStreamFilter_SupportSeeking(filter, TRUE), S_OK);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
    if (eos) CHECK(WaitForSingleObject(eos, 0) == WAIT_TIMEOUT, "an old end of stream completed the third run");
    CHECK_HR(IPin_EndOfStream(pin), S_OK);
    if (eos) CHECK(WaitForSingleObject(eos, 2000) == WAIT_OBJECT_0, "end-of-stream event not signalled");
    CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, NULL, NULL, 0), MS_S_ENDOFSTREAM);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);
out:
    if (filter) IMediaStreamFilter_Release(filter);
    if (media) IMediaSample_Release(media);
    if (alloc) { IMemAllocator_Decommit(alloc); IMemAllocator_Release(alloc); }
    if (sample) IDirectDrawStreamSample_Release(sample);
    if (mem) IMemInputPin_Release(mem);
    if (pin) IPin_Release(pin);
    if (dds) IDirectDrawMediaStream_Release(dds);
    if (ms) IMediaStream_Release(ms);
    IAMMultiMediaStream_Release(mm);
    if (ev) CloseHandle(ev);
}
