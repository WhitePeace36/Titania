/* Media Foundation (src/mfplat.cpp, src/mfformat.cpp, src/mfreader.cpp): attribute stores and their
 * blobs, media types, WAVEFORMATEX/MFVIDEOFORMAT/VIDEOINFOHEADER conversion, video format helpers,
 * buffers, samples, async results, work queues and scheduled/waiting/periodic items, event queues,
 * byte streams over IStream, MFT registration, the legacy IMediaBuffer, propsys PropVariantTo*; with "mfplat.exe media" the source reader on the clips
 * tests/run_tests.sh makes with ffmpeg (mftest.mp4: 64x48 red H.264 at 10 fps and 44.1 kHz stereo AAC,
 * 1 s; mftest.wav: 8 kHz mono 16-bit PCM, 0.5 s). At least one successful and one failing case per
 * function. */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <wmcontainer.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <mmreg.h>
#include <propvarutil.h>
#include <mediaobj.h>
#include <dxgiformat.h>
#include <d3d9types.h>
#include <dxva2api.h>
#include <amvideo.h>
#include <dvdmedia.h>
#include <uuids.h>
#include <strmif.h>
#define STRICT_STREAM_MF
#include "strict_stream.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static const GUID null_guid = { 0 };
static const GUID test_key = { 0x11112222, 0x3333, 0x4444, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static const GUID test_key2 = { 0x11112222, 0x3333, 0x4444, { 1, 2, 3, 4, 5, 6, 7, 9 } };

/* ------------------------------------------------------------------ attributes */
static void test_attributes(void)
{
    IMFAttributes *a = NULL, *b = NULL;
    CHECK(MFCreateAttributes(NULL, 0) == E_POINTER);
    CHECK(MFCreateAttributes(&a, 4) == S_OK && a);
    UINT32 u32 = 0; UINT64 u64 = 0; double d = 0; GUID g; UINT32 len = 0, n = 0;
    CHECK(IMFAttributes_GetUINT32(a, &test_key, &u32) == MF_E_ATTRIBUTENOTFOUND);
    CHECK(IMFAttributes_SetUINT32(a, &test_key, 7) == S_OK && IMFAttributes_GetUINT32(a, &test_key, &u32) == S_OK && u32 == 7);
    CHECK(IMFAttributes_GetUINT64(a, &test_key, &u64) == MF_E_INVALIDTYPE);
    MF_ATTRIBUTE_TYPE type;
    CHECK(IMFAttributes_GetItemType(a, &test_key, &type) == S_OK && type == MF_ATTRIBUTE_UINT32);
    CHECK(IMFAttributes_SetUINT64(a, &test_key, 0x123456789ull) == S_OK && IMFAttributes_GetUINT64(a, &test_key, &u64) == S_OK && u64 == 0x123456789ull);
    CHECK(IMFAttributes_SetDouble(a, &test_key, 2.5) == S_OK && IMFAttributes_GetDouble(a, &test_key, &d) == S_OK && d == 2.5);
    CHECK(IMFAttributes_SetGUID(a, &test_key, &test_key2) == S_OK && IMFAttributes_GetGUID(a, &test_key, &g) == S_OK && IsEqualGUID(&g, &test_key2));
    /* strings */
    WCHAR s[16], *as = NULL;
    CHECK(IMFAttributes_SetString(a, &test_key, L"hello") == S_OK && IMFAttributes_GetStringLength(a, &test_key, &len) == S_OK && len == 5);
    CHECK(IMFAttributes_GetString(a, &test_key, s, 16, &len) == S_OK && !wcscmp(s, L"hello"));
    CHECK(IMFAttributes_GetString(a, &test_key, s, 3, &len) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(IMFAttributes_GetAllocatedString(a, &test_key, &as, &len) == S_OK && !wcscmp(as, L"hello") && len == 5);
    CoTaskMemFree(as);
    CHECK(IMFAttributes_SetString(a, &test_key, NULL) == E_INVALIDARG);
    /* blobs */
    BYTE blob[4] = { 1, 2, 3, 4 }, got[4], *ab = NULL;
    CHECK(IMFAttributes_SetBlob(a, &test_key2, blob, 4) == S_OK && IMFAttributes_GetBlobSize(a, &test_key2, &len) == S_OK && len == 4);
    CHECK(IMFAttributes_GetBlob(a, &test_key2, got, 4, &len) == S_OK && !memcmp(got, blob, 4));
    CHECK(IMFAttributes_GetBlob(a, &test_key2, got, 2, &len) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(IMFAttributes_GetAllocatedBlob(a, &test_key2, &ab, &len) == S_OK && len == 4 && !memcmp(ab, blob, 4));
    CoTaskMemFree(ab);
    /* GetItem / PROPVARIANT; regression: PropVariantClear on a CoTaskMemAlloc'd string used free() */
    PROPVARIANT pv;
    PropVariantInit(&pv);
    CHECK(IMFAttributes_GetItem(a, &test_key, &pv) == S_OK && pv.vt == VT_LPWSTR && !wcscmp(pv.pwszVal, L"hello"));
    CHECK(PropVariantClear(&pv) == S_OK && pv.vt == VT_EMPTY);
    pv.vt = VT_LPWSTR; pv.pwszVal = CoTaskMemAlloc(8); memcpy(pv.pwszVal, L"abc", 8);
    CHECK(PropVariantClear(&pv) == S_OK && pv.vt == VT_EMPTY);
    pv.vt = VT_I2; pv.iVal = 1;
    CHECK(IMFAttributes_SetItem(a, &test_key, &pv) == MF_E_INVALIDTYPE);
    pv.vt = VT_UI4; pv.ulVal = 9;
    CHECK(IMFAttributes_SetItem(a, &test_key, &pv) == S_OK);
    BOOL eq = FALSE;
    CHECK(IMFAttributes_CompareItem(a, &test_key, &pv, &eq) == S_OK && eq);
    pv.ulVal = 10;
    CHECK(IMFAttributes_CompareItem(a, &test_key, &pv, &eq) == S_OK && !eq);
    /* unknowns */
    CHECK(MFCreateAttributes(&b, 0) == S_OK);
    CHECK(IMFAttributes_SetUnknown(a, &MF_MT_USER_DATA, (IUnknown *)b) == S_OK);
    IMFAttributes *back = NULL;
    CHECK(IMFAttributes_GetUnknown(a, &MF_MT_USER_DATA, &IID_IMFAttributes, (void **)&back) == S_OK && back == b);
    IMFAttributes_Release(back);
    IMFAttributes_DeleteItem(a, &MF_MT_USER_DATA);
    /* count, index, copy, compare */
    CHECK(IMFAttributes_GetCount(a, &n) == S_OK && n == 2);
    GUID k;
    CHECK(IMFAttributes_GetItemByIndex(a, 0, &k, NULL) == S_OK && IsEqualGUID(&k, &test_key));
    CHECK(IMFAttributes_GetItemByIndex(a, 5, &k, NULL) == E_INVALIDARG);
    CHECK(IMFAttributes_CopyAllItems(a, b) == S_OK && IMFAttributes_GetCount(b, &n) == S_OK && n == 2);
    CHECK(IMFAttributes_Compare(a, b, MF_ATTRIBUTES_MATCH_ALL_ITEMS, &eq) == S_OK && eq);
    IMFAttributes_SetUINT32(b, &MF_MT_SUBTYPE, 1);
    CHECK(IMFAttributes_Compare(a, b, MF_ATTRIBUTES_MATCH_ALL_ITEMS, &eq) == S_OK && !eq);
    CHECK(IMFAttributes_Compare(a, b, MF_ATTRIBUTES_MATCH_OUR_ITEMS, &eq) == S_OK && eq);
    CHECK(IMFAttributes_Compare(a, b, MF_ATTRIBUTES_MATCH_INTERSECTION, &eq) == S_OK && eq);
    CHECK(IMFAttributes_Compare(a, b, 7, &eq) == E_INVALIDARG);
    CHECK(IMFAttributes_DeleteAllItems(a) == S_OK && IMFAttributes_GetCount(a, &n) == S_OK && n == 0);
    IMFAttributes_Release(b);
    IMFAttributes_Release(a);
}

static void test_media_types(void)
{
    IMFMediaType *t = NULL, *u = NULL;
    CHECK(MFCreateMediaType(NULL) == E_POINTER);
    CHECK(MFCreateMediaType(&t) == S_OK && MFCreateMediaType(&u) == S_OK);
    GUID major;
    CHECK(IMFMediaType_GetMajorType(t, &major) == MF_E_ATTRIBUTENOTFOUND);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    CHECK(IMFMediaType_GetMajorType(t, &major) == S_OK && IsEqualGUID(&major, &MFMediaType_Video));
    BOOL compressed;
    CHECK(IMFMediaType_IsCompressedFormat(t, &compressed) == S_OK && compressed);
    IMFMediaType_SetUINT32(t, &MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    CHECK(IMFMediaType_IsCompressedFormat(t, &compressed) == S_OK && !compressed);
    IMFMediaType_CopyAllItems(t, (IMFAttributes *)u);
    DWORD flags = 0;
    CHECK(IMFMediaType_IsEqual(t, u, &flags) == S_OK && flags == 15);
    IMFMediaType_SetGUID(u, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    CHECK(IMFMediaType_IsEqual(t, u, &flags) == S_FALSE && (flags & MF_MEDIATYPE_EQUAL_MAJOR_TYPES) && !(flags & MF_MEDIATYPE_EQUAL_FORMAT_TYPES));
    CHECK(IMFMediaType_IsEqual(t, NULL, &flags) == E_POINTER);
    IMFAttributes *attrs = NULL;
    CHECK(IMFMediaType_QueryInterface(t, &IID_IMFAttributes, (void **)&attrs) == S_OK);
    IMFAttributes_Release(attrs);
    /* WAVEFORMATEX <-> media type */
    WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
    CHECK(MFInitMediaTypeFromWaveFormatEx(u, &wfx, sizeof wfx) == S_OK);
    GUID sub; UINT32 v = 0;
    CHECK(IMFMediaType_GetGUID(u, &MF_MT_SUBTYPE, &sub) == S_OK && IsEqualGUID(&sub, &MFAudioFormat_PCM));
    CHECK(IMFMediaType_GetUINT32(u, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &v) == S_OK && v == 44100);
    WAVEFORMATEX *w = NULL; UINT32 size = 0;
    CHECK(MFCreateWaveFormatExFromMFMediaType(u, &w, &size, 0) == S_OK && w->wFormatTag == WAVE_FORMAT_PCM && w->nChannels == 2 && w->nBlockAlign == 4 && size == sizeof(WAVEFORMATEX));
    CoTaskMemFree(w);
    IMFMediaType_SetUINT32(u, &MF_MT_AUDIO_NUM_CHANNELS, 6);
    CHECK(MFCreateWaveFormatExFromMFMediaType(u, &w, &size, 0) == S_OK && w->wFormatTag == WAVE_FORMAT_EXTENSIBLE && ((WAVEFORMATEXTENSIBLE *)w)->dwChannelMask == 0x3F);
    CoTaskMemFree(w);
    CHECK(MFCreateWaveFormatExFromMFMediaType(t, &w, &size, 0) == E_INVALIDARG);   /* video */
    CHECK(MFInitMediaTypeFromWaveFormatEx(u, NULL, 0) == E_INVALIDARG);
    /* MFCalculateImageSize */
    CHECK(MFCalculateImageSize(&MFVideoFormat_RGB32, 64, 48, &v) == S_OK && v == 64 * 48 * 4);
    CHECK(MFCalculateImageSize(&MFVideoFormat_NV12, 64, 48, &v) == S_OK && v == 64 * 48 * 3 / 2);
    CHECK(MFCalculateImageSize(&MFVideoFormat_H264, 64, 48, &v) == E_INVALIDARG);
    IMFMediaType_Release(u);
    IMFMediaType_Release(t);
}

static void test_buffers_samples(void)
{
    IMFMediaBuffer *b = NULL, *c = NULL, *one = NULL;
    BYTE *p; DWORD max, cur, n;
    CHECK(MFCreateMemoryBuffer(100, &b) == S_OK && IMFMediaBuffer_Lock(b, &p, &max, &cur) == S_OK && max == 100 && cur == 0);
    IMFMediaBuffer_Unlock(b);
    CHECK(IMFMediaBuffer_SetCurrentLength(b, 50) == S_OK && IMFMediaBuffer_GetCurrentLength(b, &n) == S_OK && n == 50);
    CHECK(IMFMediaBuffer_SetCurrentLength(b, 101) == E_INVALIDARG);
    CHECK(MFCreateAlignedMemoryBuffer(64, MF_64_BYTE_ALIGNMENT, &c) == S_OK && IMFMediaBuffer_Lock(c, &p, NULL, NULL) == S_OK && !((ULONG_PTR)p & 63));
    IMFMediaBuffer_Unlock(c);
    CHECK(MFCreateAlignedMemoryBuffer(64, 10, &one) == E_INVALIDARG);
    IMFMediaBuffer_Release(c);
    /* samples */
    IMFSample *s = NULL;
    LONGLONG t;
    CHECK(MFCreateSample(&s) == S_OK);
    CHECK(IMFSample_GetSampleTime(s, &t) == MF_E_NO_SAMPLE_TIMESTAMP && IMFSample_GetSampleDuration(s, &t) == MF_E_NO_SAMPLE_DURATION);
    CHECK(IMFSample_SetSampleTime(s, 1234) == S_OK && IMFSample_GetSampleTime(s, &t) == S_OK && t == 1234);
    CHECK(IMFSample_SetSampleDuration(s, 99) == S_OK && IMFSample_GetSampleDuration(s, &t) == S_OK && t == 99);
    CHECK(IMFSample_ConvertToContiguousBuffer(s, &one) == E_UNEXPECTED);
    IMFMediaBuffer *x, *y;
    MFCreateMemoryBuffer(3, &x); MFCreateMemoryBuffer(4, &y);
    IMFMediaBuffer_Lock(x, &p, NULL, NULL); memcpy(p, "abc", 3); IMFMediaBuffer_Unlock(x); IMFMediaBuffer_SetCurrentLength(x, 3);
    IMFMediaBuffer_Lock(y, &p, NULL, NULL); memcpy(p, "defg", 4); IMFMediaBuffer_Unlock(y); IMFMediaBuffer_SetCurrentLength(y, 4);
    CHECK(IMFSample_AddBuffer(s, x) == S_OK && IMFSample_AddBuffer(s, y) == S_OK && IMFSample_AddBuffer(s, NULL) == E_INVALIDARG);
    CHECK(IMFSample_GetBufferCount(s, &n) == S_OK && n == 2 && IMFSample_GetTotalLength(s, &n) == S_OK && n == 7);
    IMFMediaBuffer *small;
    MFCreateMemoryBuffer(4, &small);
    CHECK(IMFSample_CopyToBuffer(s, small) == MF_E_BUFFERTOOSMALL);
    CHECK(IMFSample_CopyToBuffer(s, b) == S_OK && IMFMediaBuffer_GetCurrentLength(b, &n) == S_OK && n == 7);
    CHECK(IMFSample_ConvertToContiguousBuffer(s, &one) == S_OK && IMFMediaBuffer_Lock(one, &p, NULL, &cur) == S_OK && cur == 7 && !memcmp(p, "abcdefg", 7));
    IMFMediaBuffer_Unlock(one); IMFMediaBuffer_Release(one);
    CHECK(IMFSample_GetBufferCount(s, &n) == S_OK && n == 1);
    CHECK(IMFSample_GetBufferByIndex(s, 5, &one) == E_INVALIDARG && IMFSample_RemoveBufferByIndex(s, 5) == E_INVALIDARG);
    CHECK(IMFSample_RemoveBufferByIndex(s, 0) == S_OK && IMFSample_GetBufferCount(s, &n) == S_OK && n == 0);
    /* the legacy IMediaBuffer (DMOs) */
    IMediaBuffer *mb = NULL;
    CHECK(MFCreateLegacyMediaBufferOnMFMediaBuffer(NULL, b, 10, &mb) == S_OK && IMediaBuffer_GetMaxLength(mb, &n) == S_OK && n == 90);
    CHECK(IMediaBuffer_SetLength(mb, 5) == S_OK && IMediaBuffer_SetLength(mb, 91) == E_INVALIDARG);
    BYTE *mp; DWORD ml;
    CHECK(IMediaBuffer_GetBufferAndLength(mb, &mp, &ml) == S_OK && ml == 5);
    IMediaBuffer_Release(mb);
    CHECK(MFCreateLegacyMediaBufferOnMFMediaBuffer(NULL, b, 200, &mb) == E_INVALIDARG);
    IMFMediaBuffer_Release(small); IMFMediaBuffer_Release(x); IMFMediaBuffer_Release(y);
    IMFSample_Release(s); IMFMediaBuffer_Release(b);
}

/* ------------------------------------------------------------------ async callbacks */
static HANDLE invoked;
static IUnknown *invoked_state;
static HRESULT invoked_status;
static HRESULT WINAPI cb_qi(IMFAsyncCallback *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFAsyncCallback)) { *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cb_addref(IMFAsyncCallback *t) { (void)t; return 2; }
static ULONG WINAPI cb_release(IMFAsyncCallback *t) { (void)t; return 1; }
static HRESULT WINAPI cb_params(IMFAsyncCallback *t, DWORD *f, DWORD *q) { (void)t; (void)f; (void)q; return E_NOTIMPL; }
static IMFMediaEvent *got_event;
static IMFMediaEventQueue *event_queue;
static HRESULT WINAPI cb_invoke(IMFAsyncCallback *t, IMFAsyncResult *r)
{
    (void)t;
    invoked_status = IMFAsyncResult_GetStatus(r);
    invoked_state = IMFAsyncResult_GetStateNoAddRef(r);
    if (event_queue && !got_event) IMFMediaEventQueue_EndGetEvent(event_queue, r, &got_event);
    SetEvent(invoked);
    return S_OK;
}
static IMFAsyncCallbackVtbl cb_vtbl = { cb_qi, cb_addref, cb_release, cb_params, cb_invoke };
static IMFAsyncCallback callback = { &cb_vtbl };

static void test_async_events(void)
{
    invoked = CreateEventW(NULL, FALSE, FALSE, NULL);
    IMFAttributes *state;
    MFCreateAttributes(&state, 0);
    /* MFCreateAsyncResult + MFInvokeCallback */
    IMFAsyncResult *r = NULL;
    CHECK(MFCreateAsyncResult(NULL, &callback, (IUnknown *)state, &r) == S_OK);
    IUnknown *st = NULL, *obj = (IUnknown *)1;
    CHECK(IMFAsyncResult_GetState(r, &st) == S_OK && st == (IUnknown *)state);
    IUnknown_Release(st);
    CHECK(IMFAsyncResult_GetObject(r, &obj) == E_POINTER && !obj);
    CHECK(IMFAsyncResult_SetStatus(r, E_ABORT) == S_OK && IMFAsyncResult_GetStatus(r) == E_ABORT);
    CHECK(MFInvokeCallback(r) == S_OK && WaitForSingleObject(invoked, 3000) == WAIT_OBJECT_0);
    CHECK(invoked_status == E_ABORT && invoked_state == (IUnknown *)state);
    IMFAsyncResult_Release(r);
    CHECK(MFInvokeCallback(NULL) == E_INVALIDARG);
    /* work items and queues */
    CHECK(MFPutWorkItem(MFASYNC_CALLBACK_QUEUE_STANDARD, &callback, NULL) == S_OK && WaitForSingleObject(invoked, 3000) == WAIT_OBJECT_0);
    CHECK(MFPutWorkItem(0x00019999, &callback, NULL) == MF_E_INVALID_WORKQUEUE);
    DWORD q = 0;
    CHECK(MFAllocateWorkQueue(&q) == S_OK && q);
    CHECK(MFPutWorkItem(q, &callback, NULL) == S_OK && WaitForSingleObject(invoked, 3000) == WAIT_OBJECT_0);
    CHECK(MFUnlockWorkQueue(q) == S_OK && MFPutWorkItem(q, &callback, NULL) == MF_E_INVALID_WORKQUEUE);
    /* PropVariantCopy (ole32) */
    {
        PROPVARIANT src, dst[2];
        memset(dst, 0xAB, sizeof dst);
        PropVariantInit(&src); src.vt = VT_LPWSTR; src.pwszVal = L"copy";
        CHECK(PropVariantCopy(&dst[0], &src) == S_OK && dst[0].vt == VT_LPWSTR && dst[0].pwszVal != src.pwszVal && !wcscmp(dst[0].pwszVal, L"copy"));
        /* regression: the 32-bit copy wrote 24 bytes into the 16-byte PROPVARIANT, over the next one */
        CHECK(((BYTE *)&dst[1])[0] == 0xAB && ((BYTE *)&dst[1])[7] == 0xAB);
        PropVariantClear(&dst[0]);
        src.vt = VT_I8; src.hVal.QuadPart = -5;
        CHECK(PropVariantCopy(&dst[0], &src) == S_OK && dst[0].vt == VT_I8 && dst[0].hVal.QuadPart == -5);
        CHECK(PropVariantCopy(NULL, &src) == E_INVALIDARG);
    }
    /* events */
    IMFMediaEvent *ev = NULL;
    PROPVARIANT pv; PropVariantInit(&pv); pv.vt = VT_UI4; pv.ulVal = 77;
    CHECK(MFCreateMediaEvent(MEError, &null_guid, E_FAIL, &pv, &ev) == S_OK);
    MediaEventType et; HRESULT es; PROPVARIANT out;
    CHECK(IMFMediaEvent_GetType(ev, &et) == S_OK && et == MEError && IMFMediaEvent_GetStatus(ev, &es) == S_OK && es == E_FAIL);
    CHECK(IMFMediaEvent_GetValue(ev, &out) == S_OK && out.vt == VT_UI4 && out.ulVal == 77);
    IMFMediaEvent_Release(ev);
    IMFMediaEventQueue *eq = NULL;
    CHECK(MFCreateEventQueue(&eq) == S_OK);
    CHECK(IMFMediaEventQueue_GetEvent(eq, MF_EVENT_FLAG_NO_WAIT, &ev) == MF_E_NO_EVENTS_AVAILABLE);
    CHECK(IMFMediaEventQueue_QueueEventParamVar(eq, MESessionStarted, &null_guid, S_OK, &pv) == S_OK);
    CHECK(IMFMediaEventQueue_GetEvent(eq, MF_EVENT_FLAG_NO_WAIT, &ev) == S_OK && IMFMediaEvent_GetType(ev, &et) == S_OK && et == MESessionStarted);
    IMFMediaEvent_Release(ev);
    /* BeginGetEvent: the callback runs when an event comes */
    event_queue = eq;
    CHECK(IMFMediaEventQueue_BeginGetEvent(eq, &callback, NULL) == S_OK);
    CHECK(IMFMediaEventQueue_BeginGetEvent(eq, &callback, NULL) == MF_S_MULTIPLE_BEGIN);
    CHECK(IMFMediaEventQueue_BeginGetEvent(eq, &callback, (IUnknown *)state) == MF_E_MULTIPLE_BEGIN);
    CHECK(IMFMediaEventQueue_QueueEventParamUnk(eq, MESessionEnded, &null_guid, S_OK, (IUnknown *)state) == S_OK);
    CHECK(WaitForSingleObject(invoked, 3000) == WAIT_OBJECT_0 && got_event && IMFMediaEvent_GetType(got_event, &et) == S_OK && et == MESessionEnded);
    IMFMediaEvent_Release(got_event);
    event_queue = NULL;
    CHECK(IMFMediaEventQueue_Shutdown(eq) == S_OK && IMFMediaEventQueue_GetEvent(eq, MF_EVENT_FLAG_NO_WAIT, &ev) == MF_E_SHUTDOWN);
    CHECK(IMFMediaEventQueue_QueueEventParamVar(eq, MEError, &null_guid, S_OK, &pv) == MF_E_SHUTDOWN);
    IMFMediaEventQueue_Release(eq);
    IMFAttributes_Release(state);
}

static void test_mft_propsys(void)
{
    static const GUID clsid = { 0x7171ab01, 0x1234, 0x5678, { 9, 9, 9, 9, 9, 9, 9, 9 } };
    MFT_REGISTER_TYPE_INFO in = { MFMediaType_Video, MFVideoFormat_H264 }, out = { MFMediaType_Video, MFVideoFormat_NV12 };
    CHECK(MFTRegister(clsid, MFT_CATEGORY_VIDEO_DECODER, L"Titania test decoder", 0, 1, &in, 1, &out, NULL) == S_OK);
    HKEY k;
    CHECK(!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Classes\\MediaFoundation\\Transforms\\{7171AB01-1234-5678-0909-090909090909}", 0, KEY_READ, &k));
    RegCloseKey(k);
    CHECK(MFTRegister(clsid, MFT_CATEGORY_VIDEO_DECODER, NULL, 0, 1, NULL, 0, NULL, NULL) == S_OK);
    CHECK(MFTUnregister(clsid) == S_OK);
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Classes\\MediaFoundation\\Transforms\\{7171AB01-1234-5678-0909-090909090909}", 0, KEY_READ, &k) != 0);
    CHECK(MFTUnregister(clsid) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    /* PropVariantTo* */
    PROPVARIANT pv; PropVariantInit(&pv);
    LONGLONG i64; ULONG u32; double d; BOOL b;
    pv.vt = VT_UI4; pv.ulVal = 5;
    CHECK(PropVariantToInt64(&pv, &i64) == S_OK && i64 == 5 && PropVariantToDouble(&pv, &d) == S_OK && d == 5.0);
    pv.vt = VT_LPWSTR; pv.pwszVal = (WCHAR *)L"42";
    CHECK(PropVariantToInt64(&pv, &i64) == S_OK && i64 == 42);
    pv.pwszVal = (WCHAR *)L"true";
    CHECK(PropVariantToBoolean(&pv, &b) == S_OK && b);
    pv.pwszVal = (WCHAR *)L"x";
    CHECK(PropVariantToInt64(&pv, &i64) == TYPE_E_TYPEMISMATCH);
    pv.vt = VT_UI8; pv.uhVal.QuadPart = 0xFFFFFFFFFFFFFFFFull;
    CHECK(PropVariantToInt64(&pv, &i64) == HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW));
    pv.vt = VT_I4; pv.lVal = -1;
    CHECK(PropVariantToUInt32(&pv, &u32) == HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW));
    pv.vt = VT_EMPTY;
    CHECK(PropVariantToInt64(&pv, &i64) == S_OK && i64 == 0);
}

/* ------------------------------------------------------------------ the source reader */
static HANDLE read_done;
static LONGLONG async_ts = -1;
static IMFSample *async_sample;
static HRESULT WINAPI rcb_qi(IMFSourceReaderCallback *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFSourceReaderCallback)) { *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rcb_addref(IMFSourceReaderCallback *t) { (void)t; return 2; }
static ULONG WINAPI rcb_release(IMFSourceReaderCallback *t) { (void)t; return 1; }
/* Flush ordering: the callbacks in order ('R' read, 'F' flush); a read can be held in OnReadSample, and
   OnFlush takes an application lock (non-recursive) the Flush caller may hold */
static char cb_log[64];
static volatile LONG cb_log_n;
static HANDLE read_gate, read_entered, flush_done;
static SRWLOCK app_lock = SRWLOCK_INIT;
static volatile DWORD flush_tid;
static volatile LONG flush_lock_failed;
static DWORD cb_stream[64];
static void cb_note(char c, DWORD stream) { LONG i = InterlockedIncrement(&cb_log_n) - 1; if (i < (LONG)sizeof cb_log - 1) { cb_log[i] = c; cb_stream[i] = stream; } }
static HRESULT WINAPI rcb_read(IMFSourceReaderCallback *t, HRESULT hr, DWORD stream, DWORD flags, LONGLONG ts, IMFSample *s)
{
    (void)t; (void)flags;
    if (read_gate) {
        cb_note('R', stream);
        SetEvent(read_entered);
        WaitForSingleObject(read_gate, 5000);
        return S_OK;
    }
    if (hr == S_OK && s) { async_ts = ts; async_sample = s; IMFSample_AddRef(s); }
    SetEvent(read_done);
    return S_OK;
}
static HRESULT WINAPI rcb_flush(IMFSourceReaderCallback *t, DWORD stream)
{
    (void)t; (void)stream;
    DWORD t0 = GetTickCount();
    BOOL got;
    while (!(got = TryAcquireSRWLockExclusive(&app_lock)) && GetTickCount() - t0 < 3000) Sleep(1);
    if (got) ReleaseSRWLockExclusive(&app_lock); else InterlockedIncrement(&flush_lock_failed);
    flush_tid = GetCurrentThreadId();
    cb_note('F', stream);
    if (flush_done) SetEvent(flush_done);
    return S_OK;
}
static HRESULT WINAPI rcb_event(IMFSourceReaderCallback *t, DWORD stream, IMFMediaEvent *e) { (void)t; (void)stream; (void)e; return S_OK; }
static IMFSourceReaderCallbackVtbl rcb_vtbl = { rcb_qi, rcb_addref, rcb_release, rcb_read, rcb_flush, rcb_event };
static IMFSourceReaderCallback reader_callback = { &rcb_vtbl };

/* a byte stream over a file, as applications hand to MFCreateSourceReaderFromByteStream */
typedef struct { IMFByteStream iface; HANDLE f; } file_stream;
static HRESULT WINAPI bs_qi(IMFByteStream *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFByteStream)) { *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bs_addref(IMFByteStream *t) { (void)t; return 2; }
static ULONG WINAPI bs_release(IMFByteStream *t) { (void)t; return 1; }
static HRESULT WINAPI bs_caps(IMFByteStream *t, DWORD *c) { (void)t; *c = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI bs_getlen(IMFByteStream *t, QWORD *l) { LARGE_INTEGER s; GetFileSizeEx(((file_stream *)t)->f, &s); *l = s.QuadPart; return S_OK; }
static HRESULT WINAPI bs_setlen(IMFByteStream *t, QWORD l) { (void)t; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI bs_getpos(IMFByteStream *t, QWORD *p) { LARGE_INTEGER z = { 0 }, o; SetFilePointerEx(((file_stream *)t)->f, z, &o, FILE_CURRENT); *p = o.QuadPart; return S_OK; }
static HRESULT WINAPI bs_setpos(IMFByteStream *t, QWORD p) { LARGE_INTEGER z; z.QuadPart = (LONGLONG)p; return SetFilePointerEx(((file_stream *)t)->f, z, NULL, FILE_BEGIN) ? S_OK : E_FAIL; }
static HRESULT WINAPI bs_eos(IMFByteStream *t, BOOL *e) { QWORD p, l; bs_getpos(t, &p); bs_getlen(t, &l); *e = p >= l; return S_OK; }
static HRESULT WINAPI bs_read(IMFByteStream *t, BYTE *b, ULONG n, ULONG *got) { return ReadFile(((file_stream *)t)->f, b, n, got, NULL) ? S_OK : E_FAIL; }
static HRESULT WINAPI bs_beginread(IMFByteStream *t, BYTE *b, ULONG n, IMFAsyncCallback *c, IUnknown *s) { (void)t; (void)b; (void)n; (void)c; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI bs_endread(IMFByteStream *t, IMFAsyncResult *r, ULONG *n) { (void)t; (void)r; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI bs_write(IMFByteStream *t, const BYTE *b, ULONG n, ULONG *w) { (void)t; (void)b; (void)n; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI bs_beginwrite(IMFByteStream *t, const BYTE *b, ULONG n, IMFAsyncCallback *c, IUnknown *s) { (void)t; (void)b; (void)n; (void)c; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI bs_endwrite(IMFByteStream *t, IMFAsyncResult *r, ULONG *n) { (void)t; (void)r; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI bs_seek(IMFByteStream *t, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *pos)
{
    (void)f; LARGE_INTEGER z, r; z.QuadPart = off;
    SetFilePointerEx(((file_stream *)t)->f, z, &r, o == msoBegin ? FILE_BEGIN : FILE_CURRENT);
    if (pos) *pos = r.QuadPart;
    return S_OK;
}
static HRESULT WINAPI bs_flush(IMFByteStream *t) { (void)t; return S_OK; }
static HRESULT WINAPI bs_close(IMFByteStream *t) { (void)t; return S_OK; }
static IMFByteStreamVtbl bs_vtbl = { bs_qi, bs_addref, bs_release, bs_caps, bs_getlen, bs_setlen, bs_getpos, bs_setpos, bs_eos, bs_read,
                                     bs_beginread, bs_endread, bs_write, bs_beginwrite, bs_endwrite, bs_seek, bs_flush, bs_close };

static IMFMediaType *uncompressed(const GUID *major, const GUID *sub)
{
    IMFMediaType *t;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, major);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    return t;
}
/* reads a stream to its end: the samples, their bytes; the first buffer is copied to first[] */
static int read_all(IMFSourceReader *r, DWORD stream, DWORD *bytes, BYTE *first, DWORD first_size, LONGLONG *first_ts, LONGLONG *dur)
{
    int n = 0;
    *bytes = 0;
    for (int guard = 0; guard < 1000; guard++) {
        DWORD idx, flags; LONGLONG ts; IMFSample *s = NULL;
        if (IMFSourceReader_ReadSample(r, stream, 0, &idx, &flags, &ts, &s) != S_OK) return -1;
        if (flags & MF_SOURCE_READERF_ENDOFSTREAM) { if (s) IMFSample_Release(s); break; }
        if (!s) continue;
        IMFMediaBuffer *b; BYTE *p; DWORD len;
        IMFSample_ConvertToContiguousBuffer(s, &b);
        IMFMediaBuffer_Lock(b, &p, NULL, &len);
        if (!n && first) { memcpy(first, p, len < first_size ? len : first_size); if (first_ts) *first_ts = ts; if (dur) IMFSample_GetSampleDuration(s, dur); }
        *bytes += len;
        IMFMediaBuffer_Unlock(b); IMFMediaBuffer_Release(b);
        IMFSample_Release(s);
        n++;
    }
    return n;
}

/* the program's own IMFByteStream over its pak file (Unity, UE4's MF player): Windows' media sources read inside the
 * stream's length, never at or past its end. Titania's FFmpeg bridge asked for whole 64 KiB buffers and took a 0-byte
 * Read as the end (bug: a Read at the end and Reads crossing it on every open, the Guild Wars 2 crash class) */
static BYTE *load_file(const WCHAR *name, DWORD *size)
{
    HANDLE f = CreateFileW(name, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    *size = 0;
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD n = GetFileSize(f, NULL), got = 0;
    BYTE *p = malloc(n ? n : 1);
    ReadFile(f, p, n, &got, NULL);
    CloseHandle(f);
    *size = got;
    return p;
}
static void test_reader_strict_stream(void)
{
    static const WCHAR *files[] = { L"mftest.mp4", L"mftest.wav" };
    for (int k = 0; k < 2; k++) {
        DWORD size = 0;
        BYTE *data = load_file(files[k], &size);
        CHECK(data && size > 64);
        if (!data) continue;
        DWORD stream = k ? MF_SOURCE_READER_FIRST_AUDIO_STREAM : MF_SOURCE_READER_FIRST_VIDEO_STREAM;
        /* 0: whole; 1: GetLength fails, 2: GetLength reports -1 (unknown length: a Read finds the end, nothing crosses
         * it); 3: grows from half to the whole when asked at its end (a cutscene still being written: plays to the
         * real end); 4: cannot seek (a live stream: read straight through from where it is, the .wav only) */
        int whole = 0;
        for (int how = 0; how < 5; how++) {
            if (how >= 3 && !k) continue;
            strict_mfstream t;
            strict_mfstream_init(&t, data, size);
            if (how == 1) t.length_hr = E_NOTIMPL;
            if (how == 2) t.length_unknown = TRUE;
            if (how == 1 || how == 2) { t.strict_cross = FALSE; t.end_ok = TRUE; }
            if (how == 3) { t.size = size / 2; t.grow_to = size; }
            if (how == 4) t.no_seek = TRUE;
            t.pos = how == 4 ? 0 : size / 2;   /* wherever the program left it: the container starts at 0 */
            IMFSourceReader *r = NULL;
            CHECK(MFCreateSourceReaderFromByteStream(&t.iface, NULL, &r) == S_OK && r);
            if (r) {
                DWORD bytes = 0;
                int frames = read_all(r, stream, &bytes, NULL, 0, NULL, NULL);
                CHECK(frames > 0 && bytes > 0);
                if (!how) whole = (int)bytes;
                else if (k) { CHECK((int)bytes == whole); if ((int)bytes != whole) printf("%ls how %d: %lu of %d bytes\n", files[k], how, bytes, whole); }
                if (!k) {   /* seek back and read again */
                    PROPVARIANT pv; PropVariantInit(&pv); pv.vt = VT_I8; pv.hVal.QuadPart = 0;
                    CHECK(IMFSourceReader_SetCurrentPosition(r, &null_guid, &pv) == S_OK);
                    CHECK(read_all(r, stream, &bytes, NULL, 0, NULL, NULL) == frames);
                }
                IMFSourceReader_Release(r);
            }
            CHECK(t.reads > 0 && t.bad_seeks == 0);
            if (how == 1 || how == 2) CHECK(t.bad_reads >= 1 && t.bad_reads <= 8);   /* unknown length: the end is only found by reading there */
            else CHECK(t.bad_reads == 0);
            if (how == 3) CHECK(t.size == size);
            if (t.bad_reads && how != 1 && how != 2) printf("%ls: %d of %d reads at or past the end\n", files[k], t.bad_reads, t.reads);
        }
        /* edges: empty, 1 byte, the first half (cut through the data), all but the last byte: fail or succeed,
         * but never read at, across or seek past the end */
        DWORD cuts[] = { 0, 1, size / 2, size - 1 };
        for (int c = 0; c < 4; c++) {
            strict_mfstream t;
            strict_mfstream_init(&t, data, cuts[c]);
            IMFSourceReader *r = NULL;
            HRESULT hr = MFCreateSourceReaderFromByteStream(&t.iface, NULL, &r);
            if (c < 2) CHECK(hr == MF_E_UNSUPPORTED_BYTESTREAM_TYPE && !r);
            if (r) {
                DWORD bytes = 0;
                read_all(r, stream, &bytes, NULL, 0, NULL, NULL);
                IMFSourceReader_Release(r);
            }
            if (!strict_stream_ok(&t)) printf("%ls cut at %lu: hr %#lx, %d bad reads, %d bad seeks\n", files[k], cuts[c], hr, t.bad_reads, t.bad_seeks);
            CHECK(strict_stream_ok(&t));
        }
        free(data);
    }
}

static void test_reader(void)
{
    IMFSourceReader *r = NULL;
    WCHAR path[MAX_PATH];
    GetFullPathNameW(L"mftest.mp4", MAX_PATH, path, NULL);
    CHECK(MFCreateSourceReaderFromURL(L"no_such_clip.mp4", NULL, &r) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !r);
    CHECK(MFCreateSourceReaderFromURL(L"mfplat.exe", NULL, &r) == MF_E_UNSUPPORTED_BYTESTREAM_TYPE && !r);
    CHECK(MFCreateSourceReaderFromURL(path, NULL, NULL) == E_POINTER);
    CHECK(MFCreateSourceReaderFromURL(path, NULL, &r) == S_OK && r);
    if (!r) return;

    /* native types */
    IMFMediaType *t = NULL;
    GUID sub; UINT64 v64; UINT32 v32;
    CHECK(IMFSourceReader_GetNativeMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &t) == S_OK);
    CHECK(IMFMediaType_GetGUID(t, &MF_MT_SUBTYPE, &sub) == S_OK && IsEqualGUID(&sub, &MFVideoFormat_H264));
    CHECK(IMFMediaType_GetUINT64(t, &MF_MT_FRAME_SIZE, &v64) == S_OK && v64 == ((UINT64)64 << 32 | 48));
    CHECK(IMFMediaType_GetUINT64(t, &MF_MT_FRAME_RATE, &v64) == S_OK && (v64 >> 32) == 10 * (UINT32)v64);
    IMFMediaType_Release(t);
    CHECK(IMFSourceReader_GetNativeMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 1, &t) == MF_E_NO_MORE_TYPES);
    CHECK(IMFSourceReader_GetNativeMediaType(r, 5, 0, &t) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFSourceReader_GetNativeMediaType(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &t) == S_OK);
    CHECK(IMFMediaType_GetGUID(t, &MF_MT_SUBTYPE, &sub) == S_OK && IsEqualGUID(&sub, &MFAudioFormat_AAC));
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &v32) == S_OK && v32 == 44100);
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_AUDIO_NUM_CHANNELS, &v32) == S_OK && v32 == 2);
    IMFMediaType_Release(t);
    /* duration and characteristics */
    PROPVARIANT pv; PropVariantInit(&pv);
    CHECK(IMFSourceReader_GetPresentationAttribute(r, MF_SOURCE_READER_MEDIASOURCE, &MF_PD_DURATION, &pv) == S_OK && pv.vt == VT_UI8);
    CHECK(pv.uhVal.QuadPart > 9000000 && pv.uhVal.QuadPart < 12000000);
    CHECK(IMFSourceReader_GetPresentationAttribute(r, MF_SOURCE_READER_MEDIASOURCE, &MF_SOURCE_READER_MEDIASOURCE_CHARACTERISTICS, &pv) == S_OK && (pv.ulVal & MFMEDIASOURCE_CAN_SEEK));
    CHECK(IMFSourceReader_GetPresentationAttribute(r, MF_SOURCE_READER_MEDIASOURCE, &MF_MT_SUBTYPE, &pv) == MF_E_ATTRIBUTENOTFOUND);
    void *svc = (void *)1;
    CHECK(IMFSourceReader_GetServiceForStream(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, &null_guid, &IID_IUnknown, &svc) == MF_E_UNSUPPORTED_SERVICE && !svc);

    /* the video as RGB32: 10 red frames of 64x48 */
    BOOL sel;
    CHECK(IMFSourceReader_SetStreamSelection(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, FALSE) == S_OK);
    CHECK(IMFSourceReader_GetStreamSelection(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, &sel) == S_OK && !sel);
    CHECK(IMFSourceReader_SetStreamSelection(r, 7, TRUE) == MF_E_INVALIDSTREAMNUMBER);
    t = uncompressed(&MFMediaType_Video, &MFVideoFormat_RGB32);
    CHECK(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, t) == S_OK);
    IMFMediaType_Release(t);
    CHECK(IMFSourceReader_GetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, &t) == S_OK);
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_DEFAULT_STRIDE, &v32) == S_OK && v32 == 64 * 4);
    CHECK(IMFMediaType_GetUINT64(t, &MF_MT_FRAME_SIZE, &v64) == S_OK && v64 == ((UINT64)64 << 32 | 48));
    IMFMediaType_Release(t);
    BYTE px[16]; DWORD bytes; LONGLONG ts0 = -1, dur = 0;
    int frames = read_all(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, &bytes, px, sizeof px, &ts0, &dur);
    CHECK(frames == 10 && bytes == 10 * 64 * 48 * 4 && ts0 == 0 && dur == 1000000);
    CHECK(px[2] > 200 && px[1] < 60 && px[0] < 60);   /* B, G, R: red */
    /* reading a deselected stream */
    DWORD idx, flags; LONGLONG ts; IMFSample *s = NULL;
    CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &idx, &flags, &ts, &s) == MF_E_INVALIDREQUEST);
    CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, NULL, &ts, &s) == E_POINTER);
    /* seeking back, NV12 */
    PropVariantInit(&pv); pv.vt = VT_I8; pv.hVal.QuadPart = 0;
    CHECK(IMFSourceReader_SetCurrentPosition(r, &null_guid, &pv) == S_OK);
    t = uncompressed(&MFMediaType_Video, &MFVideoFormat_NV12);
    CHECK(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, t) == S_OK);
    IMFMediaType_Release(t);
    frames = read_all(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, &bytes, px, sizeof px, NULL, NULL);
    CHECK(frames == 10 && bytes == 10 * 64 * 48 * 3 / 2 && px[0] > 70 && px[0] < 95);   /* Y of red */
    pv.vt = VT_UI4;
    CHECK(IMFSourceReader_SetCurrentPosition(r, &null_guid, &pv) == MF_E_INVALIDTYPE);
    pv.vt = VT_I8;
    CHECK(IMFSourceReader_SetCurrentPosition(r, &MF_MT_SUBTYPE, &pv) == MF_E_UNSUPPORTED_TIME_FORMAT);
    /* types the reader cannot give */
    t = uncompressed(&MFMediaType_Video, &MFVideoFormat_MJPG);
    CHECK(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, t) == MF_E_INVALIDMEDIATYPE);
    IMFMediaType_Release(t);
    t = uncompressed(&MFMediaType_Audio, &MFAudioFormat_PCM);
    CHECK(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, t) == MF_E_INVALIDMEDIATYPE);
    /* the audio as 16-bit PCM: about a second of 44.1 kHz stereo */
    CHECK(IMFSourceReader_SetStreamSelection(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, TRUE) == S_OK);
    CHECK(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, NULL, t) == S_OK);
    IMFMediaType_Release(t);
    CHECK(IMFSourceReader_GetCurrentMediaType(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, &t) == S_OK && IMFMediaType_GetUINT32(t, &MF_MT_AUDIO_BLOCK_ALIGNMENT, &v32) == S_OK && v32 == 4);
    IMFMediaType_Release(t);
    pv.hVal.QuadPart = 0;
    IMFSourceReader_SetCurrentPosition(r, &null_guid, &pv);
    IMFSourceReader_SetStreamSelection(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, FALSE);
    frames = read_all(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, &bytes, NULL, 0, NULL, NULL);
    CHECK(frames > 10 && bytes > 160000 && bytes < 190000);
    CHECK(IMFSourceReader_Flush(r, MF_SOURCE_READER_ALL_STREAMS) == S_OK && IMFSourceReader_Flush(r, 9) == MF_E_INVALIDSTREAMNUMBER);
    IMFSourceReader_Release(r);

    /* WAV: the native type is PCM, exactly 0.5 s of 8 kHz mono 16-bit */
    GetFullPathNameW(L"mftest.wav", MAX_PATH, path, NULL);
    CHECK(MFCreateSourceReaderFromURL(path, NULL, &r) == S_OK);
    CHECK(IMFSourceReader_GetNativeMediaType(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &t) == S_OK && IMFMediaType_GetGUID(t, &MF_MT_SUBTYPE, &sub) == S_OK && IsEqualGUID(&sub, &MFAudioFormat_PCM));
    IMFMediaType_Release(t);
    frames = read_all(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, &bytes, NULL, 0, NULL, NULL);
    CHECK(frames > 0 && bytes == 8000);
    IMFSourceReader_Release(r);

    /* asynchronous mode */
    read_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    IMFAttributes *attrs;
    MFCreateAttributes(&attrs, 1);
    IMFAttributes_SetUnknown(attrs, &MF_SOURCE_READER_ASYNC_CALLBACK, (IUnknown *)&reader_callback);
    GetFullPathNameW(L"mftest.mp4", MAX_PATH, path, NULL);
    CHECK(MFCreateSourceReaderFromURL(path, attrs, &r) == S_OK);
    IMFAttributes_Release(attrs);
    CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &flags, &ts, &s) == E_INVALIDARG);
    CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, NULL, NULL, NULL, NULL) == S_OK);
    CHECK(WaitForSingleObject(read_done, 5000) == WAIT_OBJECT_0 && async_sample && async_ts == 0);
    if (async_sample) { IMFSample_Release(async_sample); async_sample = NULL; }
    /* Flush returns at once (the caller holds a lock OnFlush takes); the running read's OnReadSample
       comes first, the pending reads are cancelled without one, OnFlush comes on the reader's thread */
    read_gate = CreateEventW(NULL, TRUE, FALSE, NULL);
    read_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    flush_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(IMFSourceReader_Flush(r, 77) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, NULL, NULL, NULL, NULL) == S_OK);
    CHECK(WaitForSingleObject(read_entered, 5000) == WAIT_OBJECT_0);
    for (int i = 0; i < 3; i++) CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, NULL, NULL, NULL, NULL) == S_OK);
    AcquireSRWLockExclusive(&app_lock);
    DWORD t0 = GetTickCount();
    CHECK(IMFSourceReader_Flush(r, MF_SOURCE_READER_ALL_STREAMS) == S_OK && GetTickCount() - t0 < 1000);
    CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, NULL, NULL, NULL, NULL) == MF_E_NOTACCEPTING);
    PROPVARIANT zero; PropVariantInit(&zero); zero.vt = VT_I8; zero.hVal.QuadPart = 0;
    CHECK(cb_log_n == 1);   /* no OnFlush yet */
    ReleaseSRWLockExclusive(&app_lock);
    SetEvent(read_gate);
    CHECK(WaitForSingleObject(flush_done, 5000) == WAIT_OBJECT_0);
    Sleep(100);
    CHECK(cb_log_n == 2 && !memcmp(cb_log, "RF", 2) && !flush_lock_failed);
    CHECK(flush_tid && flush_tid != GetCurrentThreadId());
    CHECK(cb_stream[1] == MF_SOURCE_READER_ALL_STREAMS);
    /* flushing one stream cancels only its reads: the audio read still comes, then OnFlush with the real
       video stream number; a second flush while one is pending is refused */
    CHECK(IMFSourceReader_SetStreamSelection(r, MF_SOURCE_READER_ALL_STREAMS, TRUE) == S_OK);
    ResetEvent(read_gate); ResetEvent(read_entered);
    cb_log_n = 0; memset(cb_log, 0, sizeof cb_log);
    CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, NULL, NULL, NULL, NULL) == S_OK);
    CHECK(WaitForSingleObject(read_entered, 5000) == WAIT_OBJECT_0);
    CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, NULL, NULL, NULL, NULL) == S_OK);
    CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, NULL, NULL, NULL, NULL) == S_OK);
    CHECK(IMFSourceReader_Flush(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM) == S_OK);
    CHECK(IMFSourceReader_Flush(r, MF_SOURCE_READER_ALL_STREAMS) == MF_E_INVALIDREQUEST);
    CHECK(IMFSourceReader_Flush(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM) == MF_E_INVALIDREQUEST);
    SetEvent(read_gate);
    CHECK(WaitForSingleObject(flush_done, 5000) == WAIT_OBJECT_0);
    Sleep(100);
    CHECK(cb_log_n == 3 && !memcmp(cb_log, "RRF", 3));
    CHECK(cb_stream[0] == cb_stream[2] && cb_stream[2] < 8 && cb_stream[1] < 8 && cb_stream[1] != cb_stream[2]);   /* video, audio, video */
    CloseHandle(read_gate); read_gate = NULL;
    CHECK(IMFSourceReader_SetCurrentPosition(r, &null_guid, &zero) == S_OK);
    async_ts = -1;
    CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, NULL, NULL, NULL, NULL) == S_OK);
    CHECK(WaitForSingleObject(read_done, 5000) == WAIT_OBJECT_0 && async_sample && async_ts == 0);
    if (async_sample) { IMFSample_Release(async_sample); async_sample = NULL; }
    CloseHandle(read_entered); CloseHandle(flush_done);
    flush_done = NULL;
    IMFSourceReader_Release(r);

    /* from an application byte stream */
    file_stream fs = { { &bs_vtbl }, CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL) };
    CHECK(MFCreateSourceReaderFromByteStream(&fs.iface, NULL, &r) == S_OK);
    if (r) {
        t = uncompressed(&MFMediaType_Video, &MFVideoFormat_RGB32);
        IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, t);
        IMFMediaType_Release(t);
        s = NULL;
        CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &flags, &ts, &s) == S_OK && s && !(flags & MF_SOURCE_READERF_ENDOFSTREAM));
        if (s) IMFSample_Release(s);
        IMFSourceReader_Release(r);
    }
    CloseHandle(fs.f);
    CHECK(MFCreateSourceReaderFromByteStream(NULL, NULL, &r) == E_POINTER);
}

/* ------------------------------------------------------------------ attribute blobs, wrapped types */
static void test_blobs(void)
{
    static const WCHAR str[] = L"cutscene";
    static const BYTE bytes[5] = { 1, 2, 3, 4, 5 };
    IMFAttributes *a = NULL, *b = NULL;
    CHECK(MFCreateAttributes(&a, 0) == S_OK && MFCreateAttributes(&b, 0) == S_OK);
    UINT32 size = 1, v = 0;
    CHECK(MFGetAttributesAsBlobSize(a, &size) == S_OK && size == 8);   /* empty store: the header */
    IMFAttributes_SetUINT32(a, &MF_MT_FRAME_RATE_RANGE_MAX, 7);
    IMFAttributes_SetUINT64(a, &MF_MT_FRAME_SIZE, ((UINT64)640 << 32) | 480);
    IMFAttributes_SetDouble(a, &test_key, 2.5);
    IMFAttributes_SetGUID(a, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    IMFAttributes_SetString(a, &test_key2, str);
    IMFAttributes_SetBlob(a, &MF_MT_USER_DATA, bytes, sizeof bytes);
    IMFAttributes_SetUnknown(a, &MF_MT_AM_FORMAT_TYPE, (IUnknown *)b);   /* counted, not written */
    UINT32 want = 8 + 7 * 32 + 16 + sizeof str + sizeof bytes;
    CHECK(MFGetAttributesAsBlobSize(a, &size) == S_OK && size == want);
    BYTE buf[512];
    memset(buf, 0xcc, sizeof buf);
    CHECK(MFGetAttributesAsBlob(a, buf, want - 1) == MF_E_BUFFERTOOSMALL && buf[0] == 0xcc);
    CHECK(MFGetAttributesAsBlob(a, buf, sizeof buf) == S_OK);
    CHECK(!memcmp(buf, "AFMI", 4) && *(UINT32 *)(buf + 4) == 6);   /* 'IMFA', six items written */
    CHECK(!memcmp(buf + want - 16, &MFVideoFormat_NV12, 16));   /* data from the end backwards, first item last */
    CHECK(!memcmp(buf + want - 16 - sizeof str - sizeof bytes, bytes, sizeof bytes));
    CHECK(MFInitAttributesFromBlob(b, buf, want) == S_OK);
    CHECK(IMFAttributes_GetCount(b, &v) == S_OK && v == 6);
    UINT64 u64 = 0; double d = 0; GUID g; WCHAR s[16]; BYTE got[8]; UINT32 n = 0;
    CHECK(IMFAttributes_GetUINT32(b, &MF_MT_FRAME_RATE_RANGE_MAX, &v) == S_OK && v == 7);
    CHECK(IMFAttributes_GetUINT64(b, &MF_MT_FRAME_SIZE, &u64) == S_OK && u64 == (((UINT64)640 << 32) | 480));
    CHECK(IMFAttributes_GetDouble(b, &test_key, &d) == S_OK && d == 2.5);
    CHECK(IMFAttributes_GetGUID(b, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFVideoFormat_NV12));
    CHECK(IMFAttributes_GetString(b, &test_key2, s, 16, &n) == S_OK && !lstrcmpW(s, str));
    CHECK(IMFAttributes_GetBlob(b, &MF_MT_USER_DATA, got, sizeof got, &n) == S_OK && n == 5 && !memcmp(got, bytes, 5));
    /* a bad blob leaves the destination alone */
    BYTE bad[512];
    memcpy(bad, buf, want);
    bad[0] = 'X';
    CHECK(MFInitAttributesFromBlob(b, bad, want) == E_UNEXPECTED);
    CHECK(MFInitAttributesFromBlob(b, buf, 4) == E_INVALIDARG);
    CHECK(MFInitAttributesFromBlob(b, buf, 8 + 32 + 4) == E_INVALIDARG);   /* items cut off */
    memcpy(bad, buf, want);
    *(UINT32 *)(bad + 8 + 3 * 32 + 28) = 0x7ffffff0;   /* the GUID's data offset outside the blob */
    CHECK(MFInitAttributesFromBlob(b, bad, want) == E_UNEXPECTED);
    CHECK(IMFAttributes_GetCount(b, &v) == S_OK && v == 6);
    IMFAttributes_Release(b);
    IMFAttributes_Release(a);

    /* MFWrapMediaType / MFUnwrapMediaType */
    IMFMediaType *t = NULL, *w = NULL, *u = NULL, *p = NULL;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 48);
    CHECK(MFWrapMediaType(t, &MFMediaType_Protected, &MFVideoFormat_RGB32, &w) == S_OK);
    CHECK(IMFMediaType_GetMajorType(w, &g) == S_OK && IsEqualGUID(&g, &MFMediaType_Protected));
    CHECK(IMFMediaType_GetBlobSize(w, &MF_MT_WRAPPED_TYPE, &n) == S_OK && n == 8 + 3 * 32 + 32);
    CHECK(MFUnwrapMediaType(w, &u) == S_OK);
    DWORD flags = 0;
    CHECK(IMFMediaType_IsEqual(t, u, &flags) == S_OK);
    IMFMediaType_Release(u);
    u = (IMFMediaType *)0xdeadbeef;
    CHECK(MFUnwrapMediaType(t, &u) == MF_E_ATTRIBUTENOTFOUND && u == (IMFMediaType *)0xdeadbeef);

    /* MFCompareFullToPartialMediaType */
    MFCreateMediaType(&p);
    CHECK(!MFCompareFullToPartialMediaType(t, p));   /* no major type */
    IMFMediaType_SetGUID(p, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    CHECK(MFCompareFullToPartialMediaType(t, p));
    IMFMediaType_SetGUID(p, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
    CHECK(MFCompareFullToPartialMediaType(t, p));
    CHECK(!MFCompareFullToPartialMediaType(p, t));   /* the full type has items the partial one lacks */
    IMFMediaType_SetGUID(p, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    CHECK(!MFCompareFullToPartialMediaType(t, p));
    IMFMediaType_Release(p);
    IMFMediaType_Release(w);
    IMFMediaType_Release(t);
}

/* ------------------------------------------------------------------ video and audio format helpers */
typedef BOOL (WINAPI *isyuv_t)(DWORD);
typedef void *(WINAPI *heapalloc_t)(SIZE_T, ULONG, char *, int, EAllocationType);
typedef void (WINAPI *heapfree_t)(void *);
static void test_format_bounds(void)
{
    /* GetVideoFormat: an earlier pointer stays valid and unchanged after the type changes */
    MFVIDEOFORMAT f;
    IMFVideoMediaType *vt = NULL;
    MFInitVideoFormat_RGB(&f, 32, 16, 0);
    CHECK(MFCreateVideoMediaType(&f, &vt) == S_OK);
    if (vt) {
        const MFVIDEOFORMAT *a = IMFVideoMediaType_GetVideoFormat(vt);
        CHECK(a && a->videoInfo.dwWidth == 32);
        CHECK(IMFVideoMediaType_SetUINT64(vt, &MF_MT_FRAME_SIZE, ((UINT64)48 << 32) | 16) == S_OK);
        const MFVIDEOFORMAT *b = IMFVideoMediaType_GetVideoFormat(vt);
        CHECK(b && b->videoInfo.dwWidth == 48);
        CHECK(a && a->videoInfo.dwWidth == 32 && a->videoInfo.dwHeight == 16);
        IMFVideoMediaType_Release(vt);
    }
    /* MFVIDEOFORMAT palette counts that wrap 32-bit size math */
    IMFMediaType *t = NULL;
    MFCreateMediaType(&t);
    f.surfaceInfo.PaletteEntries = 0x7FFFFFFF;
    CHECK(MFInitMediaTypeFromMFVideoFormat(t, &f, sizeof f) == E_INVALIDARG);
    f.surfaceInfo.PaletteEntries = 0x3FFFFFFF;
    CHECK(MFInitMediaTypeFromMFVideoFormat(t, &f, sizeof f) == E_INVALIDARG);
    f.surfaceInfo.PaletteEntries = 0xFFFFFFFF;
    CHECK(MFInitMediaTypeFromMFVideoFormat(t, &f, sizeof f) == E_INVALIDARG);
    IMFMediaType_Release(t);
    /* MFCalculateImageSize: a size that does not fit 32 bits is an error, not a wrapped value */
    UINT32 v = 1;
    CHECK(MFCalculateImageSize(&MFVideoFormat_RGB32, 0x10000, 0x10000, &v) == HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW) && !v);
    CHECK(MFCalculateImageSize(&MFVideoFormat_NV12, 0xFFFFFFFF, 2, &v) == HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW));
    CHECK(MFCalculateImageSize(&MFVideoFormat_RGB32, 0x4000, 0x4000, &v) == S_OK && v == 0x40000000);
    /* an empty blob round-trips through MFGetAttributesAsBlob / MFInitAttributesFromBlob */
    IMFAttributes *a = NULL, *b = NULL;
    MFCreateAttributes(&a, 0);
    MFCreateAttributes(&b, 0);
    BYTE dummy = 0, buf[256];
    UINT32 size = 0;
    CHECK(IMFAttributes_SetBlob(a, &test_key, &dummy, 0) == S_OK);
    CHECK(MFGetAttributesAsBlobSize(a, &size) == S_OK && size <= sizeof buf);
    CHECK(MFGetAttributesAsBlob(a, buf, size) == S_OK);
    CHECK(MFInitAttributesFromBlob(b, buf, size) == S_OK);
    CHECK(IMFAttributes_GetBlobSize(b, &test_key, &size) == S_OK && size == 0);
    IMFAttributes_Release(a);
    IMFAttributes_Release(b);
    /* MFCreateAudioMediaType: PCM ignores cbSize (often garbage); the format ends at a guard page */
    BYTE *page = VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old;
    CHECK(page && VirtualProtect(page + 0x1000, 0x1000, PAGE_NOACCESS, &old));
    if (page) {
        WAVEFORMATEX *w = (WAVEFORMATEX *)(page + 0x1000 - sizeof(WAVEFORMATEX));
        WAVEFORMATEX pcm = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0xFFFF };
        memcpy(w, &pcm, sizeof pcm);
        IMFAudioMediaType *at = NULL;
        CHECK(MFCreateAudioMediaType(w, &at) == S_OK);
        if (at) {
            CHECK(IMFAudioMediaType_GetItem(at, &MF_MT_USER_DATA, NULL) == MF_E_ATTRIBUTENOTFOUND);
            IMFAudioMediaType_Release(at);
        }
        /* 16-byte PCMWAVEFORMAT right before the guard page: must not read cbSize past size */
        WAVEFORMATEX *w16 = (WAVEFORMATEX *)(page + 0x1000 - 16);
        memcpy(w16, &pcm, 16);
        IMFMediaType *mt16 = NULL;
        CHECK(MFCreateMediaType(&mt16) == S_OK);
        if (mt16) {
            CHECK(MFInitMediaTypeFromWaveFormatEx(mt16, w16, 16) == E_INVALIDARG);   /* not a whole WAVEFORMATEX (Win11 26100) */
            CHECK(IMFMediaType_GetItem(mt16, &MF_MT_USER_DATA, NULL) == MF_E_ATTRIBUTENOTFOUND);
            IMFMediaType_Release(mt16);
        }
        IMFAudioMediaType *at16 = NULL;
        CHECK(MFCreateAudioMediaType(w16, &at16) == S_OK);
        if (at16) {
            CHECK(IMFAudioMediaType_GetItem(at16, &MF_MT_USER_DATA, NULL) == MF_E_ATTRIBUTENOTFOUND);
            IMFAudioMediaType_Release(at16);
        }
        VirtualFree(page, 0, MEM_RELEASE);
    }
    /* 1-byte-aligned and 2-mod-4-aligned WAVEFORMATEXTENSIBLE (packed wire/RIFF buffers) */
    {
        WAVEFORMATEXTENSIBLE ext = {
            { WAVE_FORMAT_EXTENSIBLE, 6, 48000, 48000 * 24, 24, 32, 22 },
            { 24 }, 0x3F, { 0 }
        };
        ext.SubFormat = MFAudioFormat_Float;
        _Alignas(8) BYTE buf[sizeof ext + 8];
        for (size_t off = 1; off <= 2; off++) {
            memset(buf, 0, sizeof buf);
            memcpy(buf + off, &ext, sizeof ext);
            IMFMediaType *mt = NULL;
            CHECK(MFCreateMediaType(&mt) == S_OK);
            if (mt) {
                CHECK(MFInitMediaTypeFromWaveFormatEx(mt, (const WAVEFORMATEX *)(buf + off), sizeof ext) == S_OK);
                GUID sub = { 0 };
                UINT32 ch = 0, rate = 0, valid = 0, mask = 0;
                CHECK(IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &sub) == S_OK && IsEqualGUID(&sub, &MFAudioFormat_Float));
                CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, &ch) == S_OK && ch == 6);
                CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate) == S_OK && rate == 48000);
                CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_VALID_BITS_PER_SAMPLE, &valid) == S_OK && valid == 24);
                CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_CHANNEL_MASK, &mask) == S_OK && mask == 0x3F);
                IMFMediaType_Release(mt);
            }
            IMFAudioMediaType *at = NULL;
            CHECK(MFCreateAudioMediaType((const WAVEFORMATEX *)(buf + off), &at) == S_OK);
            if (at) {
                GUID sub = { 0 };
                CHECK(IMFAudioMediaType_GetGUID(at, &MF_MT_SUBTYPE, &sub) == S_OK && IsEqualGUID(&sub, &MFAudioFormat_Float));
                IMFAudioMediaType_Release(at);
            }
        }
    }
}

static void test_formats(void)
{
    test_format_bounds();   /* review fixes: lifetimes and bounds */
    LONG stride = 1;
    DWORD size = 0;
    UINT32 v = 0, num = 0, den = 0;
    /* MFGetStrideForBitmapInfoHeader: RGB is bottom-up, rows of 4 bytes; YUV top-down */
    CHECK(MFGetStrideForBitmapInfoHeader(D3DFMT_X8R8G8B8, 3, &stride) == S_OK && stride == -12);
    CHECK(MFGetStrideForBitmapInfoHeader(D3DFMT_R8G8B8, 3, &stride) == S_OK && stride == -12);
    CHECK(MFGetStrideForBitmapInfoHeader(MAKEFOURCC('N','V','1','2'), 3, &stride) == S_OK && stride == 3);
    CHECK(MFGetStrideForBitmapInfoHeader(MAKEFOURCC('Y','U','Y','2'), 3, &stride) == S_OK && stride == 6);
    CHECK(MFGetStrideForBitmapInfoHeader(MAKEFOURCC('P','0','1','0'), 3, &stride) == S_OK && stride == 6);
    CHECK(MFGetStrideForBitmapInfoHeader(MAKEFOURCC('H','2','6','4'), 16, &stride) == MF_E_INVALIDMEDIATYPE && stride == 0);
    /* MFGetPlaneSize */
    CHECK(MFGetPlaneSize(MAKEFOURCC('N','V','1','2'), 4, 4, &size) == S_OK && size == 24);
    CHECK(MFGetPlaneSize(D3DFMT_X8R8G8B8, 3, 2, &size) == S_OK && size == 24);
    CHECK(MFGetPlaneSize(MAKEFOURCC('H','2','6','4'), 4, 4, &size) == S_OK && size == 0);
    /* MFCalculateImageSize: odd sizes, more formats, DirectShow subtypes */
    CHECK(MFCalculateImageSize(&MFVideoFormat_NV12, 3, 3, &v) == S_OK && v == 4 * 3 * 3 / 2);
    CHECK(MFCalculateImageSize(&MFVideoFormat_RGB24, 3, 2, &v) == S_OK && v == 24);
    CHECK(MFCalculateImageSize(&MFVideoFormat_P010, 3, 2, &v) == S_OK && v == 24);
    CHECK(MFCalculateImageSize(&MFVideoFormat_UYVY, 2, 2, &v) == S_OK && v == 8);
    CHECK(MFCalculateImageSize(&MEDIASUBTYPE_RGB32, 2, 2, &v) == S_OK && v == 16);
    CHECK(MFCalculateImageSize(&MFVideoFormat_RGB32, 2, 0, &v) == E_INVALIDARG);
    /* MFCopyImage: packed and strided */
    BYTE src[16], dst[16];
    for (int i = 0; i < 16; i++) src[i] = (BYTE)i;
    memset(dst, 0xee, sizeof dst);
    CHECK(MFCopyImage(dst, 8, src, 4, 3, 2) == S_OK);
    CHECK(!memcmp(dst, src, 3) && dst[3] == 0xee && !memcmp(dst + 8, src + 4, 3) && dst[11] == 0xee);
    memset(dst, 0, sizeof dst);
    CHECK(MFCopyImage(dst, 4, src, 4, 4, 4) == S_OK && !memcmp(dst, src, 16));
    /* frame rates */
    UINT64 avg = 0;
    CHECK(MFFrameRateToAverageTimePerFrame(30000, 1001, &avg) == S_OK && avg == 333667);
    CHECK(MFFrameRateToAverageTimePerFrame(10, 1, &avg) == S_OK && avg == 1000000);
    CHECK(MFFrameRateToAverageTimePerFrame(0, 1, &avg) == S_OK && avg == 0);
    CHECK(MFAverageTimePerFrameToFrameRate(333667, &num, &den) == S_OK && num == 30000 && den == 1001);
    CHECK(MFAverageTimePerFrameToFrameRate(416680, &num, &den) == S_OK && num == 24 && den == 1);   /* within 30 of a known rate */
    CHECK(MFAverageTimePerFrameToFrameRate(1000000, &num, &den) == S_OK && num == 10 && den == 1);
    CHECK(MFAverageTimePerFrameToFrameRate(0, &num, &den) == S_OK && num == 0 && den == 0);
    /* MFllMulDiv: 128-bit intermediate, saturation */
    CHECK(MFllMulDiv(10000000, 3, 2, 0) == 15000000);
    CHECK(MFllMulDiv(0x4000000000000000LL, 8, 16, 0) == 0x2000000000000000LL);   /* overflows 64 bits on the way */
    CHECK(MFllMulDiv(7, 1, 2, 1) == 4);
    CHECK(MFllMulDiv(10, 3, -4, -2) == -7 && MFllMulDiv(-3, 2, 4, 1) == -1 && MFllMulDiv(1, 1, 3, -5) == -1);
    CHECK(MFllMulDiv(5, 5, 0, 0) == 0x7fffffffffffffffLL);   /* no denominator: saturates */
    CHECK(MFllMulDiv(0x7fffffffffffffffLL, 4, 1, 0) == 0x7fffffffffffffffLL);
    CHECK(MFllMulDiv(-0x7fffffffffffffffLL, 4, 1, 0) == (LONGLONG)0x8000000000000000ULL);
    /* DXGI <-> D3D9 */
    CHECK(MFMapDXGIFormatToDX9Format(DXGI_FORMAT_B8G8R8A8_UNORM) == D3DFMT_A8R8G8B8);
    CHECK(MFMapDXGIFormatToDX9Format(DXGI_FORMAT_NV12) == MAKEFOURCC('N','V','1','2'));
    CHECK(MFMapDXGIFormatToDX9Format(DXGI_FORMAT_R32G32B32_FLOAT) == 0);
    CHECK(MFMapDX9FormatToDXGIFormat(D3DFMT_X8R8G8B8) == DXGI_FORMAT_B8G8R8X8_UNORM);
    CHECK(MFMapDX9FormatToDXGIFormat(MAKEFOURCC('D','X','T','1')) == DXGI_FORMAT_BC1_UNORM);
    CHECK(MFMapDX9FormatToDXGIFormat(MAKEFOURCC('H','2','6','4')) == DXGI_FORMAT_UNKNOWN);

    /* MFInitVideoFormat_RGB, MFVIDEOFORMAT <-> media type */
    MFVIDEOFORMAT f;
    CHECK(MFInitVideoFormat_RGB(NULL, 64, 48, 0) == E_INVALIDARG);
    CHECK(MFInitVideoFormat_RGB(&f, 64, 48, 0) == S_OK);
    CHECK(f.dwSize == sizeof f && IsEqualGUID(&f.guidFormat, &MFVideoFormat_RGB32) && f.surfaceInfo.Format == D3DFMT_X8R8G8B8);
    CHECK(f.videoInfo.TransferFunction == MFVideoTransFunc_sRGB && f.videoInfo.FramesPerSecond.Numerator == 60 &&
          f.videoInfo.GeometricAperture.Area.cx == 64 && f.videoInfo.MinimumDisplayAperture.Area.cy == 48);
    CHECK(MFInitVideoFormat_RGB(&f, 8, 8, D3DFMT_L8) == S_OK && f.videoInfo.TransferFunction == MFVideoTransFunc_10);
    DWORD dxva = 0;
    f.videoInfo.InterlaceMode = MFVideoInterlace_MixedInterlaceOrProgressive;
    f.videoInfo.NominalRange = MFNominalRange_16_235;
    f.videoInfo.TransferMatrix = MFVideoTransferMatrix_BT709;
    CHECK(MFConvertColorInfoToDXVA(&dxva, &f) == S_OK);
    CHECK((dxva & 0xff) == DXVA2_SampleFieldInterleavedEvenFirst && (dxva >> 12 & 7) == MFNominalRange_16_235 &&
          (dxva >> 15 & 7) == MFVideoTransferMatrix_BT709 && (dxva >> 22 & 0x1f) == MFVideoPrimaries_BT709);

    MFInitVideoFormat_RGB(&f, 64, 48, 0);
    f.videoInfo.VideoFlags = MFVideoFlag_BottomUpLinearRep;
    IMFMediaType *t = NULL;
    MFCreateMediaType(&t);
    CHECK(MFInitMediaTypeFromMFVideoFormat(t, &f, sizeof f - 1) == E_INVALIDARG);
    CHECK(MFInitMediaTypeFromMFVideoFormat(t, NULL, sizeof f) == E_INVALIDARG);
    CHECK(MFInitMediaTypeFromMFVideoFormat(t, &f, sizeof f) == S_OK);
    GUID g; UINT64 u64 = 0;
    CHECK(IMFMediaType_GetGUID(t, &MF_MT_MAJOR_TYPE, &g) == S_OK && IsEqualGUID(&g, &MFMediaType_Video));
    CHECK(IMFMediaType_GetGUID(t, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFVideoFormat_RGB32));
    CHECK(IMFMediaType_GetUINT64(t, &MF_MT_FRAME_SIZE, &u64) == S_OK && u64 == (((UINT64)64 << 32) | 48));
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_DEFAULT_STRIDE, &v) == S_OK && (INT32)v == -256);
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_SAMPLE_SIZE, &v) == S_OK && v == 64 * 48 * 4);
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_VIDEO_PRIMARIES, &v) == S_OK && v == MFVideoPrimaries_BT709);
    CHECK(IMFMediaType_GetUINT64(t, &MF_MT_FRAME_RATE, &u64) == S_OK && u64 == (((UINT64)60 << 32) | 1));
    MFVIDEOFORMAT *back = NULL; UINT32 back_size = 0;
    CHECK(MFCreateMFVideoFormatFromMFMediaType(t, &back, &back_size) == S_OK && back_size == sizeof f && back->dwSize == sizeof f);
    CHECK(back->videoInfo.dwWidth == 64 && back->videoInfo.dwHeight == 48 && IsEqualGUID(&back->guidFormat, &MFVideoFormat_RGB32));
    CHECK(back->videoInfo.VideoFlags == MFVideoFlag_BottomUpLinearRep && back->videoInfo.TransferFunction == MFVideoTransFunc_sRGB);
    CHECK(back->videoInfo.GeometricAperture.Area.cx == 64 && back->surfaceInfo.Format == D3DFMT_X8R8G8B8);
    CoTaskMemFree(back);
    /* user data follows the structure */
    IMFMediaType_SetBlob(t, &MF_MT_USER_DATA, (const BYTE *)"abc", 3);
    CHECK(MFCreateMFVideoFormatFromMFMediaType(t, &back, &back_size) == S_OK && back_size == sizeof f + 3 && !memcmp(back + 1, "abc", 3));
    IMFMediaType *t2 = NULL;
    MFCreateMediaType(&t2);
    CHECK(MFInitMediaTypeFromMFVideoFormat(t2, back, back_size) == S_OK);
    BYTE ud[8]; UINT32 n = 0;
    CHECK(IMFMediaType_GetBlob(t2, &MF_MT_USER_DATA, ud, sizeof ud, &n) == S_OK && n == 3 && !memcmp(ud, "abc", 3));
    IMFMediaType_Release(t2);
    CoTaskMemFree(back);

    /* MFCreateVideoMediaType / FromSubtype: IMFVideoMediaType */
    IMFVideoMediaType *vt = NULL;
    MFInitVideoFormat_RGB(&f, 32, 16, 0);
    CHECK(MFCreateVideoMediaType(&f, NULL) == E_INVALIDARG);
    CHECK(MFCreateVideoMediaType(&f, &vt) == S_OK);
    const MFVIDEOFORMAT *vf = IMFVideoMediaType_GetVideoFormat(vt);
    CHECK(vf && vf->videoInfo.dwWidth == 32 && vf->videoInfo.dwHeight == 16 && IsEqualGUID(&vf->guidFormat, &MFVideoFormat_RGB32));
    IMFVideoMediaType_Release(vt);
    CHECK(MFCreateVideoMediaTypeFromSubtype(&MFVideoFormat_NV12, NULL) == E_INVALIDARG);
    CHECK(MFCreateVideoMediaTypeFromSubtype(&MFVideoFormat_NV12, &vt) == S_OK);
    CHECK(IMFVideoMediaType_GetGUID(vt, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFVideoFormat_NV12));
    IMFAudioMediaType *at = NULL;
    CHECK(IMFVideoMediaType_QueryInterface(vt, &IID_IMFAudioMediaType, (void **)&at) == E_NOINTERFACE && !at);
    IMFVideoMediaType_Release(vt);
    /* a plain media type answers IMFVideoMediaType only while its major type is video */
    CHECK(IMFMediaType_QueryInterface(t, &IID_IMFVideoMediaType, (void **)&vt) == S_OK);
    IMFVideoMediaType_Release(vt);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    vt = (IMFVideoMediaType *)1;
    CHECK(IMFMediaType_QueryInterface(t, &IID_IMFVideoMediaType, (void **)&vt) == E_NOINTERFACE && !vt);
    IMFMediaType_Release(t);

    /* MFCreateAudioMediaType: IMFAudioMediaType */
    WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    CHECK(MFCreateAudioMediaType(&wfx, NULL) == E_INVALIDARG);
    CHECK(MFCreateAudioMediaType(&wfx, &at) == S_OK);
    const WAVEFORMATEX *aw = IMFAudioMediaType_GetAudioFormat(at);
    CHECK(aw && aw->wFormatTag == WAVE_FORMAT_PCM && aw->nSamplesPerSec == 48000 && aw->nChannels == 2);
    CHECK(IMFAudioMediaType_GetUINT32(at, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &v) == S_OK && v == 48000);
    IMFAudioMediaType_Release(at);

    /* VIDEOINFOHEADER(2) -> media type */
    VIDEOINFOHEADER vih;
    memset(&vih, 0, sizeof vih);
    vih.bmiHeader.biSize = sizeof vih.bmiHeader;
    vih.bmiHeader.biWidth = 16; vih.bmiHeader.biHeight = -8; vih.bmiHeader.biBitCount = 32;
    vih.AvgTimePerFrame = 400000;
    MFCreateMediaType(&t);
    CHECK(MFInitMediaTypeFromVideoInfoHeader(t, &vih, sizeof vih - 1, NULL) == E_INVALIDARG);
    CHECK(MFInitMediaTypeFromVideoInfoHeader(t, &vih, sizeof vih, NULL) == S_OK);
    CHECK(IMFMediaType_GetGUID(t, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFVideoFormat_RGB32));
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_DEFAULT_STRIDE, &v) == S_OK && (INT32)v == 64);   /* top-down */
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_SAMPLE_SIZE, &v) == S_OK && v == 16 * 8 * 4);
    CHECK(IMFMediaType_GetUINT64(t, &MF_MT_FRAME_RATE, &u64) == S_OK && u64 == (((UINT64)25 << 32) | 1));
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_INTERLACE_MODE, &v) == S_OK && v == MFVideoInterlace_Progressive);
    vih.bmiHeader.biBitCount = 12;
    CHECK(MFInitMediaTypeFromVideoInfoHeader(t, &vih, sizeof vih, NULL) == E_INVALIDARG);   /* no subtype for 12 bpp */
    CHECK(MFInitMediaTypeFromVideoInfoHeader(t, &vih, sizeof vih, &MFVideoFormat_NV12) == S_OK);
    /* Win11 26100 (p19_sweep220_win26100_{x64,x86}.tsv line 108): NV12 stride is +16 for both height signs */
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_DEFAULT_STRIDE, &v) == S_OK && (INT32)v == 16);
    VIDEOINFOHEADER2 vih2;
    memset(&vih2, 0, sizeof vih2);
    vih2.bmiHeader = vih.bmiHeader; vih2.bmiHeader.biBitCount = 32; vih2.bmiHeader.biHeight = 8;
    vih2.dwInterlaceFlags = AMINTERLACE_IsInterlaced | AMINTERLACE_DisplayModeBobOrWeave;
    vih2.rcSource.right = 12; vih2.rcSource.bottom = 6;
    CHECK(MFInitMediaTypeFromVideoInfoHeader2(t, &vih2, sizeof vih2, NULL) == S_OK);
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_DEFAULT_STRIDE, &v) == S_OK && (INT32)v == -64);   /* bottom-up */
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_INTERLACE_MODE, &v) == S_OK && v == MFVideoInterlace_MixedInterlaceOrProgressive);
    MFVideoArea area;
    CHECK(IMFMediaType_GetBlob(t, &MF_MT_MINIMUM_DISPLAY_APERTURE, (BYTE *)&area, sizeof area, NULL) == S_OK && area.Area.cx == 12 && area.Area.cy == 6);
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_PAN_SCAN_ENABLED, &v) == S_OK && v == 1);
    CHECK(IMFMediaType_GetItem(t, &MF_MT_FRAME_RATE, NULL) == MF_E_ATTRIBUTENOTFOUND);   /* old items cleared */
    IMFMediaType_Release(t);

    /* evr: MFIsFormatYUV and the forwarders */
    HMODULE evr = LoadLibraryA("evr.dll");
    CHECK(evr != NULL);
    isyuv_t isyuv = (isyuv_t)GetProcAddress(evr, "MFIsFormatYUV");
    CHECK(isyuv && isyuv(MAKEFOURCC('N','V','1','2')) && isyuv(MAKEFOURCC('Y','U','Y','2')) && !isyuv(D3DFMT_X8R8G8B8) && !isyuv(MAKEFOURCC('I','4','2','0')));
    CHECK(GetProcAddress(evr, "MFCreateVideoMediaTypeFromSubtype") && GetProcAddress(evr, "MFGetStrideForBitmapInfoHeader") &&
          GetProcAddress(evr, "MFInitVideoFormat_RGB") && GetProcAddress(evr, "MFCopyImage"));

    /* MFHeapAlloc / MFHeapFree */
    HMODULE mfplat = GetModuleHandleA("mfplat.dll");
    heapalloc_t ha = (heapalloc_t)GetProcAddress(mfplat, "MFHeapAlloc");
    heapfree_t hf = (heapfree_t)GetProcAddress(mfplat, "MFHeapFree");
    CHECK(ha && hf);
    if (ha && hf) {
        BYTE *p = ha(64, HEAP_ZERO_MEMORY, NULL, 0, eAllocationTypeIgnore);
        CHECK(p && p[0] == 0 && p[63] == 0);
        hf(p);
    }
}

/* ------------------------------------------------------------------ DIBs, VIDEOINFOHEADER2, MPEG and DirectShow media types */
typedef HRESULT (WINAPI *from_vih2_t)(const VIDEOINFOHEADER2 *, DWORD, QWORD, const GUID *, IMFVideoMediaType **);
static const GUID null_guid_;
static void test_am_formats(void)
{
    from_vih2_t MFCreateVideoMediaTypeFromVideoInfoHeader2 =
        (from_vih2_t)(void *)GetProcAddress(GetModuleHandleA("mfplat.dll"), "MFCreateVideoMediaTypeFromVideoInfoHeader2");
    CHECK(MFCreateVideoMediaTypeFromVideoInfoHeader2 != NULL);
    if (!MFCreateVideoMediaTypeFromVideoInfoHeader2) return;
    IMFMediaType *t = NULL;
    UINT32 v = 0, n = 0;
    UINT64 q = 0;
    GUID g;
    BOOL known = 2;
    BITMAPINFOHEADER bmi = { sizeof bmi, 33, -10, 1, 24, BI_RGB };

    /* MFCalculateBitmapImageSize */
    CHECK(MFCalculateBitmapImageSize(&bmi, sizeof bmi, &n, &known) == S_OK && n == 100 * 10 && known == TRUE);   /* 99 -> 100 bytes a row */
    CHECK(MFCalculateBitmapImageSize(&bmi, sizeof bmi - 1, &n, &known) == E_INVALIDARG);
    bmi.biBitCount = 1;
    CHECK(MFCalculateBitmapImageSize(&bmi, sizeof bmi, &n, NULL) == S_OK && n == 8 * 10);   /* 33 bits -> 2 DWORDs */
    bmi.biCompression = MAKEFOURCC('N','V','1','2'); bmi.biBitCount = 12; bmi.biWidth = 64; bmi.biHeight = 48;
    CHECK(MFCalculateBitmapImageSize(&bmi, sizeof bmi, &n, &known) == S_OK && n == 64 * 48 * 3 / 2 && known);
    bmi.biCompression = MAKEFOURCC('H','2','6','4');
    CHECK(MFCalculateBitmapImageSize(&bmi, sizeof bmi, &n, &known) == S_OK && n == 0 && !known);

    /* MFCreateVideoMediaTypeFromBitMapInfoHeader(Ex) */
    IMFVideoMediaType *vt = NULL;
    BITMAPINFOHEADER rgb = { sizeof rgb, 64, -48, 1, 32, BI_RGB };
    CHECK(MFCreateVideoMediaTypeFromBitMapInfoHeaderEx(&rgb, sizeof rgb, 1, 1, MFVideoInterlace_Progressive, 0, 30000, 1001, 0, NULL) == E_POINTER);
    CHECK(MFCreateVideoMediaTypeFromBitMapInfoHeaderEx(&rgb, sizeof rgb - 1, 1, 1, MFVideoInterlace_Progressive, 0, 30000, 1001, 0, &vt) == E_INVALIDARG && !vt);
    CHECK(MFCreateVideoMediaTypeFromBitMapInfoHeaderEx(&rgb, sizeof rgb, 0, 1, MFVideoInterlace_Progressive, 0, 30000, 1001, 0, &vt) == E_INVALIDARG);
    CHECK(MFCreateVideoMediaTypeFromBitMapInfoHeaderEx(&rgb, sizeof rgb, 4, 3, MFVideoInterlace_Progressive, 0, 30000, 1001, 0, &vt) == S_OK && vt);
    if (vt) {
        CHECK(IMFVideoMediaType_GetGUID(vt, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFVideoFormat_RGB32));
        CHECK(IMFVideoMediaType_GetUINT64(vt, &MF_MT_FRAME_SIZE, &q) == S_OK && q == ((UINT64)64 << 32 | 48));
        CHECK(IMFVideoMediaType_GetUINT64(vt, &MF_MT_FRAME_RATE, &q) == S_OK && q == ((UINT64)30000 << 32 | 1001));
        CHECK(IMFVideoMediaType_GetUINT64(vt, &MF_MT_PIXEL_ASPECT_RATIO, &q) == S_OK && q == ((UINT64)4 << 32 | 3));
        CHECK(IMFVideoMediaType_GetUINT32(vt, &MF_MT_DEFAULT_STRIDE, &v) == S_OK && v == 256);   /* top-down */
        IMFVideoMediaType_Release(vt); vt = NULL;
    }
    rgb.biBitCount = 16;
    CHECK(MFCreateVideoMediaTypeFromBitMapInfoHeaderEx(&rgb, sizeof rgb, 1, 1, MFVideoInterlace_Progressive, 0, 25, 1, 0, &vt) == S_OK && vt);
    if (vt) {
        CHECK(IMFVideoMediaType_GetGUID(vt, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFVideoFormat_RGB555));   /* BI_RGB 16 bit */
        IMFVideoMediaType_Release(vt); vt = NULL;
    }
    rgb.biBitCount = 7;
    CHECK(MFCreateVideoMediaTypeFromBitMapInfoHeaderEx(&rgb, sizeof rgb, 1, 1, MFVideoInterlace_Progressive, 0, 25, 1, 0, &vt) == MF_E_INVALIDMEDIATYPE && !vt);
    /* Non-Ex MFCreateVideoMediaTypeFromBitMapInfoHeader is unimplemented on Windows (returns E_FAIL). */
    rgb.biBitCount = 32;
    CHECK(MFCreateVideoMediaTypeFromBitMapInfoHeader(&rgb, 1, 1, MFVideoInterlace_Progressive, 0, 25, 1, 0, &vt) == E_FAIL && !vt);

    /* MFCreateVideoMediaTypeFromVideoInfoHeader2: the pixel aspect ratio from the picture's */
    VIDEOINFOHEADER2 vih2 = { 0 };
    vih2.bmiHeader.biSize = sizeof vih2.bmiHeader; vih2.bmiHeader.biWidth = 720; vih2.bmiHeader.biHeight = 480;
    vih2.bmiHeader.biBitCount = 16; vih2.bmiHeader.biCompression = MAKEFOURCC('Y','U','Y','2');
    vih2.dwPictAspectRatioX = 4; vih2.dwPictAspectRatioY = 3; vih2.AvgTimePerFrame = 333667;
    CHECK(MFCreateVideoMediaTypeFromVideoInfoHeader2(&vih2, sizeof vih2 - 1, 0, &MFVideoFormat_YUY2, &vt) == E_INVALIDARG);
    CHECK(MFCreateVideoMediaTypeFromVideoInfoHeader2(&vih2, sizeof vih2, 0, &MFVideoFormat_YUY2, &vt) == S_OK && vt);
    if (vt) {
        CHECK(IMFVideoMediaType_GetUINT64(vt, &MF_MT_PIXEL_ASPECT_RATIO, &q) == S_OK && q == ((UINT64)8 << 32 | 9));   /* 4*480 : 3*720 */
        CHECK(IMFVideoMediaType_GetUINT64(vt, &MF_MT_FRAME_RATE, &q) == S_OK && q == ((UINT64)30000 << 32 | 1001));
        IMFVideoMediaType_Release(vt); vt = NULL;
    }

    /* MFGetUncompressedVideoFormat */
    MFVIDEOFORMAT vf = { sizeof vf };
    vf.guidFormat = MFVideoFormat_NV12;
    CHECK(MFGetUncompressedVideoFormat(&vf) == MAKEFOURCC('N','V','1','2'));

    /* MPEG-1 and MPEG-2 video info: the sequence header must fit the size given */
    CHECK(MFCreateMediaType(&t) == S_OK);
    struct { MPEG2VIDEOINFO i; BYTE more[8]; } m2 = { 0 };
    m2.i.hdr = vih2; m2.i.dwProfile = 2 /* AM_MPEG2Profile_Main */; m2.i.dwLevel = 2 /* AM_MPEG2Level_Main */; m2.i.dwFlags = 1; m2.i.dwStartTimeCode = 7;
    m2.i.cbSequenceHeader = 8;
    memset(m2.i.dwSequenceHeader, 0xab, 8);
    CHECK(MFInitMediaTypeFromMPEG2VideoInfo(t, &m2.i, FIELD_OFFSET(MPEG2VIDEOINFO, dwSequenceHeader) + 7, &MFVideoFormat_MPEG2) == E_INVALIDARG);
    CHECK(MFInitMediaTypeFromMPEG2VideoInfo(t, &m2.i, FIELD_OFFSET(MPEG2VIDEOINFO, dwSequenceHeader) + 8, &MFVideoFormat_MPEG2) == S_OK);
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_MPEG2_PROFILE, &v) == S_OK && v == 2);
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_MPEG2_LEVEL, &v) == S_OK && v == 2);
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_MPEG2_FLAGS, &v) == S_OK && v == 1);
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_MPEG_START_TIME_CODE, &v) == S_OK && v == 7);
    CHECK(IMFMediaType_GetBlobSize(t, &MF_MT_MPEG_SEQUENCE_HEADER, &v) == S_OK && v == 8);
    struct { MPEG1VIDEOINFO i; BYTE more[4]; } m1 = { 0 };
    m1.i.hdr.bmiHeader = vih2.bmiHeader; m1.i.cbSequenceHeader = 5;
    CHECK(MFInitMediaTypeFromMPEG1VideoInfo(t, &m1.i, FIELD_OFFSET(MPEG1VIDEOINFO, bSequenceHeader) + 4, &MFVideoFormat_MPG1) == E_INVALIDARG);
    CHECK(MFInitMediaTypeFromMPEG1VideoInfo(t, &m1.i, FIELD_OFFSET(MPEG1VIDEOINFO, bSequenceHeader) + 5, &MFVideoFormat_MPG1) == S_OK);
    CHECK(IMFMediaType_GetBlobSize(t, &MF_MT_MPEG_SEQUENCE_HEADER, &v) == S_OK && v == 5);
    CHECK(IMFMediaType_GetItem(t, &MF_MT_MPEG2_PROFILE, NULL) == MF_E_ATTRIBUTENOTFOUND);   /* old items cleared */

    /* MFInitMediaTypeFromAMMediaType */
    AM_MEDIA_TYPE am = { 0 };
    VIDEOINFOHEADER vih = { 0 };
    vih.bmiHeader.biSize = sizeof vih.bmiHeader; vih.bmiHeader.biWidth = 32; vih.bmiHeader.biHeight = 16; vih.bmiHeader.biBitCount = 24;
    am.majortype = MEDIATYPE_Video; am.subtype = MEDIASUBTYPE_RGB24; am.formattype = FORMAT_VideoInfo;
    am.bFixedSizeSamples = TRUE; am.lSampleSize = 32 * 3 * 16;
    am.cbFormat = sizeof vih; am.pbFormat = (BYTE *)&vih;
    CHECK(MFInitMediaTypeFromAMMediaType(t, &am) == S_OK);
    CHECK(IMFMediaType_GetGUID(t, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFVideoFormat_RGB24));   /* DirectShow's RGB subtype mapped */
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_DEFAULT_STRIDE, &v) == S_OK && (INT32)v == -96);
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_ALL_SAMPLES_INDEPENDENT, &v) == S_OK && v == 1);
    am.pbFormat = NULL;
    CHECK(MFInitMediaTypeFromAMMediaType(t, &am) == E_INVALIDARG);
    am.pbFormat = (BYTE *)&vih; am.cbFormat = sizeof vih - 1;
    CHECK(MFInitMediaTypeFromAMMediaType(t, &am) == MF_E_INVALIDMEDIATYPE);
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_DEFAULT_STRIDE, &v) == S_OK && (INT32)v == -96);   /* a rejected format keeps the type */
    WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    am.majortype = MEDIATYPE_Audio; am.subtype = MEDIASUBTYPE_PCM; am.formattype = FORMAT_WaveFormatEx;
    am.cbFormat = sizeof wfx; am.pbFormat = (BYTE *)&wfx; am.lSampleSize = 4;
    CHECK(MFInitMediaTypeFromAMMediaType(t, &am) == S_OK);
    CHECK(IMFMediaType_GetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &v) == S_OK && v == 48000);
    am.formattype = null_guid_; am.cbFormat = 0; am.pbFormat = NULL;
    CHECK(MFInitMediaTypeFromAMMediaType(t, &am) == S_OK);
    CHECK(IMFMediaType_GetGUID(t, &MF_MT_AM_FORMAT_TYPE, &g) == S_OK && IsEqualGUID(&g, &null_guid_));
    CHECK(IMFMediaType_GetItem(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, NULL) == MF_E_ATTRIBUTENOTFOUND);
    am.majortype = MEDIATYPE_Text;
    CHECK(MFInitMediaTypeFromAMMediaType(t, &am) == MF_E_INVALIDMEDIATYPE);
    CHECK(IMFMediaType_GetGUID(t, &MF_MT_AM_FORMAT_TYPE, &g) == S_OK);   /* still the audio type */
    CHECK(MFInitMediaTypeFromAMMediaType(t, NULL) == E_POINTER);
    IMFMediaType_Release(t);
}

/* ------------------------------------------------------------------ scheduled, waiting, periodic work items */
static volatile LONG periodic_calls, self_remove_calls;
static DWORD self_remove_key;
static void periodic_fn(IUnknown *ctx) { (void)ctx; InterlockedIncrement(&periodic_calls); }
static void self_remove_fn(IUnknown *ctx)
{
    (void)ctx;
    /* removing a periodic callback from inside it must not deadlock */
    if (InterlockedIncrement(&self_remove_calls) == 2) CHECK(MFRemovePeriodicCallback(self_remove_key) == S_OK);
}
/* an application's own result, derived from MFASYNCRESULT as Windows requires */
typedef struct { MFASYNCRESULT base; LONG ref; LONG getstatus_calls; } AppResult;
static HRESULT WINAPI ar_qi(IMFAsyncResult *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFAsyncResult)) { *out = t; IMFAsyncResult_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ar_addref(IMFAsyncResult *t) { return InterlockedIncrement(&((AppResult *)t)->ref); }
static ULONG WINAPI ar_release(IMFAsyncResult *t) { return InterlockedDecrement(&((AppResult *)t)->ref); }
static HRESULT WINAPI ar_getstate(IMFAsyncResult *t, IUnknown **s) { (void)t; *s = NULL; return E_POINTER; }
static HRESULT WINAPI ar_getstatus(IMFAsyncResult *t) { InterlockedIncrement(&((AppResult *)t)->getstatus_calls); return ((AppResult *)t)->base.hrStatusResult; }
static HRESULT WINAPI ar_setstatus(IMFAsyncResult *t, HRESULT hr) { ((AppResult *)t)->base.hrStatusResult = hr; return S_OK; }
static HRESULT WINAPI ar_getobject(IMFAsyncResult *t, IUnknown **o) { (void)t; *o = NULL; return E_POINTER; }
static IUnknown *WINAPI ar_getstatenoaddref(IMFAsyncResult *t) { (void)t; return NULL; }
static IMFAsyncResultVtbl ar_vtbl = { ar_qi, ar_addref, ar_release, ar_getstate, ar_getstatus, ar_setstatus, ar_getobject, ar_getstatenoaddref };
static void test_app_results(void)
{
    static AppResult ar;   /* static: a queue thread still releasing it must not touch a dead stack frame */
    memset(&ar, 0xcc, sizeof ar);   /* garbage wherever Titania's own result keeps its fields */
    ar.base.AsyncResult.lpVtbl = &ar_vtbl;
    memset(&ar.base.overlapped, 0, sizeof ar.base.overlapped);
    ar.base.pCallback = &callback;
    ar.base.hrStatusResult = E_ABORT;
    ar.ref = 1;
    IMFAsyncResult *r = &ar.base.AsyncResult;
    ResetEvent(invoked);
    CHECK(MFInvokeCallback(r) == S_OK && WaitForSingleObject(invoked, 3000) == WAIT_OBJECT_0 && invoked_status == E_ABORT);
    CHECK(MFPutWorkItemEx(MFASYNC_CALLBACK_QUEUE_STANDARD, r) == S_OK && WaitForSingleObject(invoked, 3000) == WAIT_OBJECT_0);
    ar.base.hrStatusResult = S_OK;
    CHECK(MFScheduleWorkItemEx(r, -10, NULL) == S_OK && WaitForSingleObject(invoked, 3000) == WAIT_OBJECT_0 && invoked_status == S_OK);
    /* a cancelled waiting item sets the cancel status through the application's SetStatus */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    MFWORKITEM_KEY key = 0;
    CHECK(MFPutWaitingWorkItem(ev, 0, r, &key) == S_OK && MFCancelWorkItem(key) == S_OK);
    CHECK(WaitForSingleObject(invoked, 3000) == WAIT_OBJECT_0 && invoked_status == MF_E_OPERATION_CANCELLED);
    CHECK(ar.base.hrStatusResult == MF_E_OPERATION_CANCELLED);
    CloseHandle(ev);
    for (int i = 0; i < 5000 && ar.ref != 1; i++) Sleep(1);   /* the queue drops its references after the callbacks */
    CHECK(ar.ref == 1);
}

/* MFRemovePeriodicCallback never waits for a running callback: the application may hold the lock it wants */
static CRITICAL_SECTION periodic_cs;
static HANDLE periodic_entered;
static volatile LONG locked_calls, shutdown_running, shutdown_calls;
static void locked_fn(IUnknown *ctx)
{
    (void)ctx;
    InterlockedIncrement(&locked_calls);
    SetEvent(periodic_entered);
    EnterCriticalSection(&periodic_cs);
    LeaveCriticalSection(&periodic_cs);
}
static DWORD remove_key;
static DWORD WINAPI remove_thread(void *p) { (void)p; return (DWORD)MFRemovePeriodicCallback(remove_key); }
static void slow_fn(IUnknown *ctx)
{
    (void)ctx;
    InterlockedIncrement(&shutdown_calls);
    InterlockedExchange(&shutdown_running, 1);
    Sleep(30);
    InterlockedExchange(&shutdown_running, 0);
}
static void test_periodic_remove_shutdown(void)
{
    InitializeCriticalSection(&periodic_cs);
    periodic_entered = CreateEventW(NULL, FALSE, FALSE, NULL);
    EnterCriticalSection(&periodic_cs);
    CHECK(MFAddPeriodicCallback(locked_fn, NULL, &remove_key) == S_OK);
    CHECK(WaitForSingleObject(periodic_entered, 3000) == WAIT_OBJECT_0);   /* now blocked on periodic_cs */
    HANDLE th = CreateThread(NULL, 0, remove_thread, NULL, 0, NULL);
    DWORD w = WaitForSingleObject(th, 2000);
    CHECK(w == WAIT_OBJECT_0);   /* a deadlock before */
    LeaveCriticalSection(&periodic_cs);
    WaitForSingleObject(th, INFINITE);
    DWORD code = 0;
    GetExitCodeThread(th, &code);
    CHECK((HRESULT)code == S_OK);
    CloseHandle(th);
    Sleep(50);
    LONG calls = locked_calls;
    Sleep(100);
    CHECK(locked_calls == calls);   /* none started after the removal */
    CloseHandle(periodic_entered);
    DeleteCriticalSection(&periodic_cs);

    /* the last MFShutdown drops pending items: no callback runs after it returns */
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK);   /* nested: this shutdown keeps the platform */
    CHECK(MFShutdown() == S_OK);
    DWORD pk = 0;
    CHECK(MFAddPeriodicCallback(slow_fn, NULL, &pk) == S_OK);
    MFWORKITEM_KEY skey = 0, wkey = 0;
    CHECK(MFScheduleWorkItem(&callback, NULL, -300, &skey) == S_OK);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    IMFAsyncResult *r = NULL;
    MFCreateAsyncResult(NULL, &callback, NULL, &r);
    CHECK(MFPutWaitingWorkItem(ev, 0, r, &wkey) == S_OK);
    Sleep(100);
    CHECK(shutdown_calls > 0);
    ResetEvent(invoked);
    CHECK(MFShutdown() == S_OK);
    CHECK(!shutdown_running);   /* a running callback finished before MFShutdown returned */
    LONG n = shutdown_calls;
    SetEvent(ev);
    Sleep(400);
    CHECK(shutdown_calls == n);
    CHECK(WaitForSingleObject(invoked, 0) == WAIT_TIMEOUT);   /* neither the scheduled nor the waiting item ran */
    CHECK(MFRemovePeriodicCallback(pk) == MF_E_SHUTDOWN && MFCancelWorkItem(skey) == MF_E_SHUTDOWN);
    IMFAsyncResult_Release(r);
    CloseHandle(ev);
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK);
    CHECK(MFRemovePeriodicCallback(pk) == MF_E_NOT_FOUND && MFCancelWorkItem(wkey) == MF_E_NOT_FOUND);
}

/* ------------------------------------------------------------------ application work queues */
/* items carry a unit as their state; its index is the item's number, its count the references held */
typedef struct { IUnknown iface; volatile LONG ref; } Unit;
static HRESULT WINAPI unit_qi(IUnknown *t, REFIID iid, void **out) { (void)t; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI unit_addref(IUnknown *t) { return InterlockedIncrement(&((Unit *)t)->ref); }
static ULONG WINAPI unit_release(IUnknown *t) { return InterlockedDecrement(&((Unit *)t)->ref); }
static IUnknownVtbl unit_vtbl = { unit_qi, unit_addref, unit_release };
#define NUNITS 1000
static Unit units[NUNITS];
static DWORD wq_queue;   /* what the callback's GetParameters names (0: E_NOTIMPL) */
static volatile LONG wq_inside, wq_overlap, wq_ran, wq_bad_order, wq_next;
static volatile DWORD wq_thread[NUNITS];
static HANDLE wq_gate, wq_entered;   /* wq_gate: item 0 waits on it; wq_entered: item 0 started */
static volatile LONG wq_unlock_hr = 1;
static HRESULT WINAPI wq_params(IMFAsyncCallback *t, DWORD *f, DWORD *q)
{
    (void)t; *f = 0;
    if (!wq_queue) return E_NOTIMPL;
    *q = wq_queue;
    return S_OK;
}
static HRESULT WINAPI wq_invoke(IMFAsyncCallback *t, IMFAsyncResult *r)
{
    (void)t;
    Unit *u = (Unit *)IMFAsyncResult_GetStateNoAddRef(r);
    LONG i = u ? (LONG)(u - units) : -1;
    if (InterlockedIncrement(&wq_inside) != 1) InterlockedIncrement(&wq_overlap);
    if (i >= 0 && i < NUNITS) {
        wq_thread[i] = GetCurrentThreadId();
        if (InterlockedExchange(&wq_next, i + 1) > i) InterlockedIncrement(&wq_bad_order);   /* ascending */
    }
    if (i == 0 && wq_gate) { SetEvent(wq_entered); WaitForSingleObject(wq_gate, 5000); }
    if (i == 1 && wq_unlock_hr == 2) wq_unlock_hr = MFUnlockWorkQueue(wq_queue);   /* the last unlock from an item of the queue */
    SwitchToThread();
    InterlockedDecrement(&wq_inside);
    InterlockedIncrement(&wq_ran);
    return S_OK;
}
static IMFAsyncCallbackVtbl wq_vtbl = { cb_qi, cb_addref, cb_release, wq_params, wq_invoke };
static IMFAsyncCallback wq_callback = { &wq_vtbl };
static void wq_reset(void)
{
    for (int i = 0; i < NUNITS; i++) { units[i].iface.lpVtbl = &unit_vtbl; units[i].ref = 1; wq_thread[i] = 0; }
    wq_inside = wq_overlap = wq_ran = wq_bad_order = wq_next = 0;
    wq_queue = 0;
}
static BOOL wq_wait_ran(LONG n)   /* watchdog: 5 s */
{
    DWORD t0 = GetTickCount();
    while (wq_ran < n && GetTickCount() - t0 < 5000) Sleep(1);
    return wq_ran == n;
}
static DWORD WINAPI unlock_thread(void *p) { return (DWORD)MFUnlockWorkQueue((DWORD)(UINT_PTR)p); }
/* two items that each wait for the other to start: they only finish if the queue runs them at once */
static volatile LONG mt_started;
static DWORD mt_timeout;
static HRESULT WINAPI mt_invoke(IMFAsyncCallback *t, IMFAsyncResult *r)
{
    (void)t; (void)r;
    InterlockedIncrement(&mt_started);
    DWORD t0 = GetTickCount();
    while (mt_started < 2 && GetTickCount() - t0 < mt_timeout) Sleep(1);
    InterlockedIncrement(&wq_ran);
    return S_OK;
}
static IMFAsyncCallbackVtbl mt_vtbl = { cb_qi, cb_addref, cb_release, cb_params, mt_invoke };
static IMFAsyncCallback mt_callback = { &mt_vtbl };

static void test_work_queues(void)
{
    DWORD q = 0, q2 = 0;
    wq_reset();
    CHECK(MFAllocateWorkQueue(NULL) == E_POINTER);
    CHECK(MFAllocateWorkQueueEx(MF_STANDARD_WORKQUEUE, NULL) == E_POINTER);
    CHECK(MFAllocateWorkQueue(&q) == S_OK && (q & 0xFFFF0000) && q != 0xFFFFFFFF);   /* MFASYNC_CALLBACK_QUEUE_PRIVATE_MASK */
    CHECK(MFAllocateWorkQueue(&q2) == S_OK && q2 != q && (q2 & 0xFFFF0000));
    CHECK(MFUnlockWorkQueue(q2) == S_OK);

    /* a private queue runs its items one at a time, first in first out */
    for (int i = 0; i < NUNITS; i++) CHECK(MFPutWorkItem(q, &wq_callback, &units[i].iface) == S_OK);
    CHECK(wq_wait_ran(NUNITS));
    CHECK(wq_overlap == 0 && wq_bad_order == 0 && wq_next == NUNITS);
    Sleep(20);
    int held = 0;
    for (int i = 0; i < NUNITS; i++) held += units[i].ref != 1;
    CHECK(held == 0);   /* every result (and so its state) released */

    /* deterministic: while item 0 blocks, item 1 waits for it */
    wq_reset();
    wq_gate = CreateEventW(NULL, TRUE, FALSE, NULL);
    wq_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(MFPutWorkItem(q, &wq_callback, &units[0].iface) == S_OK);
    CHECK(WaitForSingleObject(wq_entered, 5000) == WAIT_OBJECT_0);
    CHECK(MFPutWorkItem2(q, 1, &wq_callback, &units[1].iface) == S_OK);
    Sleep(100);
    CHECK(wq_ran == 0 && wq_thread[1] == 0);
    SetEvent(wq_gate);
    CHECK(wq_wait_ran(2) && wq_overlap == 0 && wq_bad_order == 0);
    /* MFPutWorkItemEx/Ex2 with an application result, and MFInvokeCallback through GetParameters' queue */
    IMFAsyncResult *r = NULL;
    CHECK(MFCreateAsyncResult(NULL, &wq_callback, &units[2].iface, &r) == S_OK);
    CHECK(MFPutWorkItemEx(q, NULL) == E_INVALIDARG);
    CHECK(MFPutWorkItemEx(q, r) == S_OK && wq_wait_ran(3) && wq_bad_order == 0);
    IMFAsyncResult_Release(r);
    CHECK(MFCreateAsyncResult(NULL, &wq_callback, &units[3].iface, &r) == S_OK);
    CHECK(MFPutWorkItemEx2(q, -1, r) == S_OK && wq_wait_ran(4) && wq_bad_order == 0);
    IMFAsyncResult_Release(r);

    /* lock counting: the queue lives until the last unlock */
    CHECK(MFLockWorkQueue(q) == S_OK && MFLockWorkQueue(q) == S_OK);
    CHECK(MFUnlockWorkQueue(q) == S_OK && MFUnlockWorkQueue(q) == S_OK);
    CHECK(MFPutWorkItem(q, &wq_callback, &units[4].iface) == S_OK && wq_wait_ran(5));
    CHECK(MFLockWorkQueue(MFASYNC_CALLBACK_QUEUE_STANDARD) == S_OK && MFUnlockWorkQueue(MFASYNC_CALLBACK_QUEUE_STANDARD) == S_OK);
    CHECK(MFLockWorkQueue(MFASYNC_CALLBACK_QUEUE_MULTITHREADED) == S_OK && MFUnlockWorkQueue(MFASYNC_CALLBACK_QUEUE_MULTITHREADED) == S_OK);
    CHECK(MFLockWorkQueue(0x9999) == MF_E_INVALID_WORKQUEUE && MFUnlockWorkQueue(0x9999) == MF_E_INVALID_WORKQUEUE);
    CHECK(MFLockWorkQueue(0xFFFF0000) == MF_E_INVALID_WORKQUEUE);

    /* the last unlock: returns S_OK immediately, rejects new items, and drains already-queued items (Windows/Wine rtworkq parity) */
    wq_reset();
    ResetEvent(wq_gate); ResetEvent(wq_entered);
    CHECK(MFPutWorkItem(q, &wq_callback, &units[0].iface) == S_OK);
    CHECK(WaitForSingleObject(wq_entered, 5000) == WAIT_OBJECT_0);
    CHECK(MFPutWorkItem(q, &wq_callback, &units[1].iface) == S_OK && MFPutWorkItem(q, &wq_callback, &units[2].iface) == S_OK);
    HANDLE th = CreateThread(NULL, 0, unlock_thread, (void *)(UINT_PTR)q, 0, NULL);
    DWORD code = 1;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == S_OK);
    CloseHandle(th);
    CHECK(MFPutWorkItem(q, &wq_callback, &units[3].iface) == MF_E_INVALID_WORKQUEUE && units[3].ref == 1);
    SetEvent(wq_gate);
    CHECK(wq_wait_ran(3));
    CHECK(wq_thread[1] != 0 && wq_thread[2] != 0);
    CHECK(MFUnlockWorkQueue(q) == MF_E_INVALID_WORKQUEUE && MFLockWorkQueue(q) == MF_E_INVALID_WORKQUEUE);
    CHECK(MFPutWorkItem(q2, &wq_callback, &units[3].iface) == MF_E_INVALID_WORKQUEUE);
    CHECK(MFAllocateWorkQueue(&q2) == S_OK && q2 != q);   /* a freed id is not handed out again at once */

    /* the last unlock from an item of the queue itself returns (no wait for itself) */
    wq_reset();
    wq_unlock_hr = 2; wq_queue = q2;
    CHECK(MFPutWorkItem(q2, &wq_callback, &units[0].iface) == S_OK && MFPutWorkItem(q2, &wq_callback, &units[1].iface) == S_OK);
    CHECK(wq_wait_ran(2) && wq_unlock_hr == S_OK);
    CHECK(MFPutWorkItem(q2, &wq_callback, &units[2].iface) == MF_E_INVALID_WORKQUEUE);
    /* MFInvokeCallback naming a destroyed queue falls back to the standard queue */
    CHECK(MFCreateAsyncResult(NULL, &wq_callback, &units[2].iface, &r) == S_OK);
    CHECK(MFInvokeCallback(r) == S_OK && wq_wait_ran(3));
    IMFAsyncResult_Release(r);
    wq_queue = 0;

    /* MF_MULTITHREADED_WORKQUEUE runs its items at once */
    DWORD mq = 0;
    wq_reset(); mt_started = 0; mt_timeout = 5000;
    CHECK(MFAllocateWorkQueueEx(MF_MULTITHREADED_WORKQUEUE, &mq) == S_OK && (mq & 0xFFFF0000));
    CHECK(MFPutWorkItem(mq, &mt_callback, NULL) == S_OK && MFPutWorkItem(mq, &mt_callback, NULL) == S_OK);
    CHECK(wq_wait_ran(2) && mt_started == 2);
    CHECK(MFUnlockWorkQueue(mq) == S_OK && MFPutWorkItem(mq, &mt_callback, NULL) == MF_E_INVALID_WORKQUEUE);
    /* its last unlock returns immediately, rejects new items, and lets the running item finish */
    wq_reset();
    ResetEvent(wq_gate); ResetEvent(wq_entered);
    CHECK(MFAllocateWorkQueueEx(MF_MULTITHREADED_WORKQUEUE, &mq) == S_OK);
    CHECK(MFPutWorkItem(mq, &wq_callback, &units[0].iface) == S_OK);
    CHECK(WaitForSingleObject(wq_entered, 5000) == WAIT_OBJECT_0);
    th = CreateThread(NULL, 0, unlock_thread, (void *)(UINT_PTR)mq, 0, NULL);
    code = 1;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == S_OK);
    CloseHandle(th);
    SetEvent(wq_gate);
    CHECK(wq_wait_ran(1));
    CHECK(MFPutWorkItem(mq, &wq_callback, &units[1].iface) == MF_E_INVALID_WORKQUEUE && units[1].ref == 1);
    /* the same on a standard queue never overlaps: the second only starts after the first gave up */
    wq_reset(); mt_started = 0; mt_timeout = 300;
    CHECK(MFAllocateWorkQueueEx(MF_STANDARD_WORKQUEUE, &mq) == S_OK);
    CHECK(MFPutWorkItem(mq, &mt_callback, NULL) == S_OK && MFPutWorkItem(mq, &mt_callback, NULL) == S_OK);
    Sleep(150);
    CHECK(mt_started == 1);
    CHECK(wq_wait_ran(2) && mt_started == 2);
    CHECK(MFUnlockWorkQueue(mq) == S_OK);
    /* Win11 26100: out-of-range work queue types return E_INVALIDARG */
    CHECK(MFAllocateWorkQueueEx((MFASYNC_WORKQUEUE_TYPE)-1, &mq) == E_INVALIDARG);
    CHECK(MFAllocateWorkQueueEx((MFASYNC_WORKQUEUE_TYPE)99, &mq) == E_INVALIDARG);

    /* MF_WINDOW_WORKQUEUE: one thread of its own with a message queue; MFInvokeCallback and scheduled
       items go to the queue GetParameters names */
    DWORD wnd = 0;
    wq_reset();
    CHECK(MFAllocateWorkQueueEx(MF_WINDOW_WORKQUEUE, &wnd) == S_OK && (wnd & 0xFFFF0000));
    CHECK(MFPutWorkItem(wnd, &wq_callback, &units[0].iface) == S_OK && wq_wait_ran(1));
    DWORD wtid = wq_thread[0];
    CHECK(wtid && wtid != GetCurrentThreadId());
    wq_queue = wnd;
    CHECK(MFCreateAsyncResult(NULL, &wq_callback, &units[1].iface, &r) == S_OK);
    CHECK(MFInvokeCallback(r) == S_OK && wq_wait_ran(2) && wq_thread[1] == wtid);
    IMFAsyncResult_Release(r);
    MFWORKITEM_KEY key = 0;
    CHECK(MFScheduleWorkItem(&wq_callback, &units[2].iface, 0, &key) == S_OK && wq_wait_ran(3) && wq_thread[2] == wtid);
    CHECK(MFScheduleWorkItem(&wq_callback, &units[3].iface, -10000, &key) == S_OK);
    CHECK(MFCancelWorkItem(key) == S_OK && MFCancelWorkItem(key) == MF_E_NOT_FOUND);
    CHECK(MFCancelWorkItem(0) == MF_E_NOT_FOUND && MFCancelWorkItem(~(MFWORKITEM_KEY)0) == MF_E_NOT_FOUND);
    Sleep(50);
    CHECK(wq_ran == 3 && wq_thread[3] == 0 && units[3].ref == 1);
    wq_queue = 0;
    for (int i = 4; i < 8; i++) CHECK(MFPutWorkItem(wnd, &wq_callback, &units[i].iface) == S_OK);
    CHECK(wq_wait_ran(7) && wq_overlap == 0 && wq_bad_order == 0 && wq_thread[7] == wtid);
    CHECK(PostThreadMessageW(wtid, WM_NULL, 0, 0));   /* the thread has a message queue */
    CHECK(MFUnlockWorkQueue(wnd) == S_OK && MFPutWorkItem(wnd, &wq_callback, &units[8].iface) == MF_E_INVALID_WORKQUEUE);
    CloseHandle(wq_gate); CloseHandle(wq_entered);
    wq_gate = wq_entered = NULL;
}

static void test_work_items(void)
{
    test_work_queues();
    test_app_results();
    test_periodic_remove_shutdown();
    DWORD period = 0;
    CHECK(MFGetTimerPeriodicity(&period) == S_OK && period == 10);
    /* MFScheduleWorkItem: runs after the (relative, negative) timeout */
    MFWORKITEM_KEY key = 0, key2 = 0;
    ResetEvent(invoked);
    CHECK(MFScheduleWorkItem(NULL, NULL, -10, &key) == E_INVALIDARG);
    DWORD t0 = GetTickCount();
    CHECK(MFScheduleWorkItem(&callback, NULL, -100, &key) == S_OK && key);
    CHECK(WaitForSingleObject(invoked, 3000) == WAIT_OBJECT_0 && GetTickCount() - t0 >= 80);
    CHECK(invoked_status == S_OK);
    CHECK(MFCancelWorkItem(key) == MF_E_NOT_FOUND);   /* already ran */
    /* a cancelled scheduled item never runs */
    CHECK(MFScheduleWorkItem(&callback, NULL, -10000, &key) == S_OK);
    CHECK(MFScheduleWorkItem(&callback, NULL, -10000, &key2) == S_OK && key2 != key);
    CHECK(MFCancelWorkItem(key) == S_OK && MFCancelWorkItem(key2) == S_OK);
    CHECK(MFCancelWorkItem(key) == MF_E_NOT_FOUND);
    CHECK(WaitForSingleObject(invoked, 200) == WAIT_TIMEOUT);
    /* MFScheduleWorkItemEx without a key */
    IMFAsyncResult *r = NULL;
    MFCreateAsyncResult(NULL, &callback, NULL, &r);
    CHECK(MFScheduleWorkItemEx(NULL, -10, NULL) == E_POINTER);
    CHECK(MFScheduleWorkItemEx(r, -20, NULL) == S_OK && WaitForSingleObject(invoked, 3000) == WAIT_OBJECT_0);
    /* MFPutWorkItemEx2 */
    CHECK(MFPutWorkItemEx2(0x00019999, 0, r) == MF_E_INVALID_WORKQUEUE);
    CHECK(MFPutWorkItemEx2(MFASYNC_CALLBACK_QUEUE_STANDARD, 0, r) == S_OK && WaitForSingleObject(invoked, 3000) == WAIT_OBJECT_0);
    IMFAsyncResult_Release(r);
    /* MFPutWaitingWorkItem: runs when the event is set; a cancelled one completes with MF_E_OPERATION_CANCELLED */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    MFCreateAsyncResult(NULL, &callback, NULL, &r);
    key = 0x5555;
    CHECK(MFPutWaitingWorkItem(ev, 0, NULL, &key) == E_POINTER && key == 0x5555);   /* (Windows 26100, sweep157 regwait.MFPutWaitingWorkItem.*) */
    CHECK(MFPutWaitingWorkItem(ev, 0, r, &key) == S_OK);
    CHECK(WaitForSingleObject(invoked, 100) == WAIT_TIMEOUT);
    SetEvent(ev);
    CHECK(WaitForSingleObject(invoked, 3000) == WAIT_OBJECT_0 && invoked_status == S_OK);
    CHECK(MFCancelWorkItem(key) == MF_E_NOT_FOUND);
    ResetEvent(ev);
    CHECK(MFPutWaitingWorkItem(ev, 0, r, &key) == S_OK);
    CHECK(MFCancelWorkItem(key) == S_OK);
    CHECK(WaitForSingleObject(invoked, 3000) == WAIT_OBJECT_0 && invoked_status == MF_E_OPERATION_CANCELLED);
    IMFAsyncResult_Release(r);
    CloseHandle(ev);
    /* MFAddPeriodicCallback / MFRemovePeriodicCallback */
    DWORD pk = 0;
    CHECK(MFAddPeriodicCallback(NULL, NULL, &pk) == E_POINTER);
    CHECK(MFAddPeriodicCallback(periodic_fn, NULL, &pk) == S_OK);
    Sleep(200);
    CHECK(MFRemovePeriodicCallback(pk) == S_OK);
    LONG calls = periodic_calls;
    CHECK(calls >= 3);
    Sleep(100);
    CHECK(periodic_calls == calls);
    CHECK(MFRemovePeriodicCallback(pk) == MF_E_NOT_FOUND);
    CHECK(MFCancelWorkItem(pk) == MF_E_NOT_FOUND);   /* periodic keys are not work item keys */
    CHECK(MFAddPeriodicCallback(self_remove_fn, NULL, &self_remove_key) == S_OK);
    Sleep(200);
    CHECK(self_remove_calls == 2);
    CHECK(MFRemovePeriodicCallback(self_remove_key) == MF_E_NOT_FOUND);
}

/* ------------------------------------------------------------------ byte streams over IStream, temp files, async file creation */
typedef HRESULT (WINAPI *onstream_t)(IStream *, IMFByteStream **);
static HANDLE created;
static HRESULT created_hr;
static IMFByteStream *created_stream;
static HRESULT WINAPI cf_invoke(IMFAsyncCallback *t, IMFAsyncResult *r)
{
    (void)t;
    created_hr = MFEndCreateFile(r, &created_stream);
    SetEvent(created);
    return S_OK;
}
static IMFAsyncCallbackVtbl cf_vtbl = { cb_qi, cb_addref, cb_release, cb_params, cf_invoke };
static IMFAsyncCallback cf_callback = { &cf_vtbl };
/* MFBeginCreateFile: MFCancelCreateFile racing completion and MFEndCreateFile in the callback */
static HANDLE race_done;
static volatile LONG race_bad;
static HRESULT WINAPI race_invoke(IMFAsyncCallback *t, IMFAsyncResult *r)
{
    (void)t;
    IMFByteStream *bs = NULL;
    HRESULT hr = MFEndCreateFile(r, &bs);
    if (hr != S_OK && hr != MF_E_OPERATION_CANCELLED && hr != MF_E_UNEXPECTED) InterlockedIncrement(&race_bad);
    if (bs) IMFByteStream_Release(bs);
    SetEvent(race_done);
    return S_OK;
}
static IMFAsyncCallbackVtbl race_vtbl = { cb_qi, cb_addref, cb_release, cb_params, race_invoke };
static IMFAsyncCallback race_callback = { &race_vtbl };
static void test_create_file_race(void)
{
    WCHAR path[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, path);
    lstrcatW(path, L"mfplat_race.tmp");
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
    race_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    int timeouts = 0, bad_cancel = 0;
    for (int i = 0; i < 3000 && timeouts < 3; i++) {
        IUnknown *cookie = NULL;
        if (MFBeginCreateFile(MF_ACCESSMODE_READ, MF_OPENMODE_FAIL_IF_NOT_EXIST, MF_FILEFLAGS_NONE, path, &race_callback, NULL, &cookie) != S_OK) { bad_cancel++; break; }
        /* cancel until the job is gone: freed by this cancel or by MFEndCreateFile in the callback */
        HRESULT hr;
        while ((hr = MFCancelCreateFile(cookie)) == S_OK) if (i & 1) SwitchToThread();
        if (hr != MF_E_UNEXPECTED) bad_cancel++;
        if (WaitForSingleObject(race_done, 5000) != WAIT_OBJECT_0) timeouts++;
        IUnknown_Release(cookie);
    }
    CHECK(!timeouts && !bad_cancel && !race_bad);
    CloseHandle(race_done);
    CHECK(DeleteFileW(path));
}

static void test_byte_streams(void)
{
    test_create_file_race();
    onstream_t onstream = (onstream_t)GetProcAddress(GetModuleHandleA("mfplat.dll"), "MFCreateMFByteStreamOnStream");
    CHECK(onstream != NULL);
    if (!onstream) return;
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK);
    ULONG n = 0;
    IStream_Write(stm, "hello world", 11, &n);   /* the stream's position is at its end */
    IMFByteStream *bs = NULL;
    CHECK(onstream(NULL, &bs) == E_POINTER);
    CHECK(onstream(stm, &bs) == S_OK);
    DWORD caps = 0; QWORD len = 0, pos = 1;
    BYTE buf[16];
    CHECK(IMFByteStream_GetCapabilities(bs, &caps) == S_OK && (caps & (MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE)) == (MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE));
    CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len == 11);
    CHECK(IMFByteStream_GetCurrentPosition(bs, &pos) == S_OK && pos == 0);
    CHECK(IMFByteStream_Read(bs, buf, 5, &n) == S_OK && n == 5 && !memcmp(buf, "hello", 5));
    CHECK(IMFByteStream_Seek(bs, msoCurrent, 1, 0, &pos) == S_OK && pos == 6);
    CHECK(IMFByteStream_Read(bs, buf, 10, &n) == S_OK && n == 5 && !memcmp(buf, "world", 5));   /* short read at the end */
    BOOL eos = FALSE;
    CHECK(IMFByteStream_IsEndOfStream(bs, &eos) == S_OK && eos);
    CHECK(IMFByteStream_Seek(bs, msoCurrent, -100, 0, &pos) == E_INVALIDARG);
    /* the byte stream's position, not the IStream's, decides where writes go */
    LARGE_INTEGER zero = { 0 };
    IStream_Seek(stm, zero, STREAM_SEEK_END, NULL);
    CHECK(IMFByteStream_SetCurrentPosition(bs, 0) == S_OK && IMFByteStream_Write(bs, (const BYTE *)"J", 1, &n) == S_OK && n == 1);
    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
    CHECK(IStream_Read(stm, buf, 5, &n) == S_OK && !memcmp(buf, "Jello", 5));
    IMFByteStream_Release(bs);
    IStream_Release(stm);

    /* MFCreateTempFile */
    CHECK(MFCreateTempFile(0, MF_OPENMODE_DELETE_IF_EXIST, 0, &bs) == E_INVALIDARG);
    CHECK(MFCreateTempFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, &bs) == S_OK);
    CHECK(IMFByteStream_Write(bs, (const BYTE *)"temp", 4, &n) == S_OK && n == 4);
    CHECK(IMFByteStream_SetCurrentPosition(bs, 0) == S_OK && IMFByteStream_Read(bs, buf, 8, &n) == S_OK && n == 4 && !memcmp(buf, "temp", 4));
    CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len == 4);
    IMFByteStream_Release(bs);

    /* MFBeginCreateFile / MFEndCreateFile / MFCancelCreateFile */
    WCHAR path[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, path);
    lstrcatW(path, L"mfplat_begin.tmp");
    created = CreateEventW(NULL, FALSE, FALSE, NULL);
    IUnknown *cookie = NULL;
    CHECK(MFBeginCreateFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, NULL, &cf_callback, NULL, &cookie) == E_INVALIDARG);
    CHECK(MFBeginCreateFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, path, &cf_callback, NULL, &cookie) == S_OK && cookie);
    CHECK(WaitForSingleObject(created, 3000) == WAIT_OBJECT_0 && created_hr == S_OK && created_stream);
    if (created_stream) {
        CHECK(IMFByteStream_Write(created_stream, (const BYTE *)"abc", 3, &n) == S_OK && n == 3);
        IMFByteStream_Release(created_stream);
    }
    CHECK(GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES);
    CHECK(MFCancelCreateFile(cookie) == MF_E_UNEXPECTED);   /* already ended */
    IUnknown_Release(cookie);
    /* a failing open reaches the callback through MFEndCreateFile */
    created_stream = (IMFByteStream *)1;
    CHECK(MFBeginCreateFile(MF_ACCESSMODE_READ, MF_OPENMODE_FAIL_IF_EXIST, MF_FILEFLAGS_NONE, path, &cf_callback, NULL, NULL) == S_OK);
    CHECK(WaitForSingleObject(created, 3000) == WAIT_OBJECT_0 && created_hr == HRESULT_FROM_WIN32(ERROR_FILE_EXISTS) && !created_stream);
    CHECK(DeleteFileW(path));
    CloseHandle(created);
}

/* Rogue IStream returning rd > cb / wr > cb (M2 regression) */
typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    int rogue_read;
    int rogue_write;
} RogueStream;
static HRESULT WINAPI rs_qi(IStream *s, REFIID riid, void **out) { *out = s; s->lpVtbl->AddRef(s); return S_OK; }
static ULONG WINAPI rs_addref(IStream *s) { return ++((RogueStream *)s)->refs; }
static ULONG WINAPI rs_release(IStream *s) { return --((RogueStream *)s)->refs; }
static HRESULT WINAPI rs_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    RogueStream *r = (RogueStream *)s;
    (void)pv;
    if (pcbRead) *pcbRead = r->rogue_read ? cb + 100 : 0;
    return S_OK;
}
static HRESULT WINAPI rs_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    RogueStream *r = (RogueStream *)s;
    (void)pv;
    if (pcbWritten) *pcbWritten = r->rogue_write ? cb + 100 : 0;
    return S_OK;
}
static HRESULT WINAPI rs_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)d; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI rs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI rs_copyto(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI rs_commit(IStream *s, DWORD f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI rs_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI rs_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI rs_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI rs_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI rs_clone(IStream *s, IStream **pp) { (void)s; (void)pp; return E_NOTIMPL; }
static const IStreamVtbl rogue_stm_vtbl = {
    rs_qi, rs_addref, rs_release, rs_read, rs_write, rs_seek, rs_setsize, rs_copyto, rs_commit, rs_revert, rs_lock, rs_unlock, rs_stat, rs_clone
};

/* Custom IMFAttributes returning an overflowing blob cbSize >= 0xFFFFFFFC (H2 regression) */
typedef struct {
    const IMFAttributesVtbl *lpVtbl;
    LONG refs;
    ULONG bad_cb;
    BYTE *bad_ptr;
} BadAttr;
static HRESULT WINAPI ba_qi(IMFAttributes *a, REFIID r, void **o) { (void)r; *o = a; return S_OK; }
static ULONG WINAPI ba_addref(IMFAttributes *a) { return ++((BadAttr *)a)->refs; }
static ULONG WINAPI ba_release(IMFAttributes *a) { return --((BadAttr *)a)->refs; }
static HRESULT WINAPI ba_unimpl(void) { return E_NOTIMPL; }
static HRESULT WINAPI ba_lock(IMFAttributes *a) { (void)a; return S_OK; }
static HRESULT WINAPI ba_unlock(IMFAttributes *a) { (void)a; return S_OK; }
static HRESULT WINAPI ba_count(IMFAttributes *a, UINT32 *c) { (void)a; *c = 1; return S_OK; }
static HRESULT WINAPI ba_byidx(IMFAttributes *a, UINT32 idx, GUID *key, PROPVARIANT *pv)
{
    BadAttr *b = (BadAttr *)a;
    if (idx != 0) return E_INVALIDARG;
    memset(key, 0x33, sizeof *key);
    memset(pv, 0, sizeof *pv);
    pv->vt = VT_VECTOR | VT_UI1;
    pv->caub.cElems = b->bad_cb;
    pv->caub.pElems = b->bad_ptr;
    return S_OK;
}
static const IMFAttributesVtbl bad_attr_vtbl = {
    ba_qi, ba_addref, ba_release,
    (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl,
    (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl,
    (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl,
    (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl,
    (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl, (void *)ba_unimpl,
    ba_lock, ba_unlock, ba_count, ba_byidx, (void *)ba_unimpl
};

static void test_attr_serialize_and_wrapper(void)
{
    /* MFSerializeAttributesToStream + MFDeserializeAttributesFromStream */
    IMFAttributes *src = NULL, *dst = NULL, *sub = NULL;
    IStream *stm = NULL;
    CHECK(MFCreateAttributes(&src, 6) == S_OK && src);
    CHECK(MFCreateAttributes(&dst, 2) == S_OK && dst);
    CHECK(MFCreateAttributes(&sub, 1) == S_OK && sub);
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm);

    static const GUID k1 = { 0x10101010, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    static const GUID k2 = { 0x20202020, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    static const GUID k3 = { 0x30303030, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    static const GUID k4 = { 0x40404040, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    static const GUID k5 = { 0x50505050, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    static const GUID k6 = { 0x60606060, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    static const GUID k7 = { 0x70707070, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    const BYTE blob[5] = { 10, 20, 30, 40, 50 };

    CHECK(IMFAttributes_SetUINT32(src, &k1, 0x12345678) == S_OK);
    CHECK(IMFAttributes_SetUINT64(src, &k2, 0x1122334455667788ULL) == S_OK);
    CHECK(IMFAttributes_SetDouble(src, &k3, 3.25) == S_OK);
    CHECK(IMFAttributes_SetGUID(src, &k4, &k1) == S_OK);
    CHECK(IMFAttributes_SetString(src, &k5, L"hello-mf") == S_OK);
    CHECK(IMFAttributes_SetBlob(src, &k6, blob, sizeof blob) == S_OK);
    CHECK(IMFAttributes_SetUnknown(src, &k7, (IUnknown *)sub) == S_OK);

    /* NULL / invalid options */
    CHECK(MFSerializeAttributesToStream(NULL, 0, stm) == E_POINTER);
    CHECK(MFSerializeAttributesToStream(src, 0, NULL) == E_POINTER);
    CHECK(MFSerializeAttributesToStream(src, 0x80, stm) == E_INVALIDARG);
    CHECK(MFDeserializeAttributesFromStream(NULL, 0, stm) == E_POINTER);
    CHECK(MFDeserializeAttributesFromStream(dst, 0x80, stm) == E_INVALIDARG);

    /* Without UNKNOWN_BYREF: skips VT_UNKNOWN */
    CHECK(MFSerializeAttributesToStream(src, 0, stm) == S_OK);
    LARGE_INTEGER zero = { 0 };
    CHECK(IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL) == S_OK);
    CHECK(IMFAttributes_SetUINT32(dst, &k7, 99) == S_OK);   /* must be cleared on deserialize */
    CHECK(MFDeserializeAttributesFromStream(dst, 0, stm) == S_OK);
    UINT32 u32 = 0, cnt = 0; UINT64 u64 = 0; double dv = 0; GUID gv = { 0 }; WCHAR ws[32] = { 0 }; BYTE ob[5] = { 0 };
    CHECK(IMFAttributes_GetCount(dst, &cnt) == S_OK && cnt == 6);
    CHECK(IMFAttributes_GetUINT32(dst, &k1, &u32) == S_OK && u32 == 0x12345678);
    CHECK(IMFAttributes_GetUINT64(dst, &k2, &u64) == S_OK && u64 == 0x1122334455667788ULL);
    CHECK(IMFAttributes_GetDouble(dst, &k3, &dv) == S_OK && dv == 3.25);
    CHECK(IMFAttributes_GetGUID(dst, &k4, &gv) == S_OK && IsEqualGUID(&gv, &k1));
    CHECK(IMFAttributes_GetString(dst, &k5, ws, 32, NULL) == S_OK && !wcscmp(ws, L"hello-mf"));
    CHECK(IMFAttributes_GetBlob(dst, &k6, ob, sizeof ob, NULL) == S_OK && !memcmp(ob, blob, sizeof blob));
    IUnknown *unk = NULL;
    CHECK(IMFAttributes_GetUnknown(dst, &k7, &IID_IUnknown, (void **)&unk) == MF_E_ATTRIBUTENOTFOUND);

    /* With MF_ATTRIBUTE_SERIALIZE_UNKNOWN_BYREF: round-trips IUnknown via COM marshaling */
    CHECK(IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL) == S_OK);
    CHECK(MFSerializeAttributesToStream(src, MF_ATTRIBUTE_SERIALIZE_UNKNOWN_BYREF, stm) == S_OK);
    CHECK(IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL) == S_OK);
    CHECK(MFDeserializeAttributesFromStream(dst, MF_ATTRIBUTE_SERIALIZE_UNKNOWN_BYREF, stm) == S_OK);
    CHECK(IMFAttributes_GetCount(dst, &cnt) == S_OK && cnt == 7);
    CHECK(IMFAttributes_GetUnknown(dst, &k7, &IID_IMFAttributes, (void **)&unk) == S_OK && unk == (IUnknown *)sub);
    if (unk) IUnknown_Release(unk);

    /* H1 regression: double-deserializing a normal-marshaled stream fails cleanly (no UAF/double-release) */
    CHECK(IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL) == S_OK);
    CHECK(FAILED(MFDeserializeAttributesFromStream(dst, MF_ATTRIBUTE_SERIALIZE_UNKNOWN_BYREF, stm)));
    /* dst must still hold the valid attributes from the first deserialize, and sub must still be alive */
    CHECK(IMFAttributes_GetCount(dst, &cnt) == S_OK && cnt == 7);
    IMFAttributes_AddRef(sub);
    CHECK(IMFAttributes_Release(sub) >= 2);   /* local sub + src + dst */

    /* H1 regression: crafted stream with rogue VT_UNKNOWN bytes rejected for options == 0 and UNKNOWN_BYREF */
    {
        IStream *rogue = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &rogue) == S_OK && rogue);
        DWORD hdr[2] = { 0x41464D54u /* "TMFA" */, 1 };
        DWORD vt = VT_UNKNOWN;
        DWORD cb = 8;
        UINT64 bogus_ptr = 0xDEADBEEF12345678ULL;
        ULONG wr = 0;
        CHECK(IStream_Write(rogue, hdr, sizeof hdr, &wr) == S_OK);
        CHECK(IStream_Write(rogue, &k1, sizeof k1, &wr) == S_OK);
        CHECK(IStream_Write(rogue, &vt, sizeof vt, &wr) == S_OK);
        CHECK(IStream_Write(rogue, &cb, sizeof cb, &wr) == S_OK);
        CHECK(IStream_Write(rogue, &bogus_ptr, sizeof bogus_ptr, &wr) == S_OK);
        CHECK(IStream_Seek(rogue, zero, STREAM_SEEK_SET, NULL) == S_OK);
        CHECK(FAILED(MFDeserializeAttributesFromStream(dst, 0, rogue)));
        CHECK(IStream_Seek(rogue, zero, STREAM_SEEK_SET, NULL) == S_OK);
        CHECK(FAILED(MFDeserializeAttributesFromStream(dst, MF_ATTRIBUTE_SERIALIZE_UNKNOWN_BYREF, rogue)));
        /* dst untouched after both rejected streams */
        CHECK(IMFAttributes_GetCount(dst, &cnt) == S_OK && cnt == 7);
        IStream_Release(rogue);
    }

    /* H2 regression: blob cb >= 0xFFFFFFFC or cb > 0 with NULL pointer rejected without overflow */
    {
        BadAttr ba = { &bad_attr_vtbl, 1, 0xFFFFFFFDu, (BYTE *)1 };
        IStream *tmp = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &tmp) == S_OK && tmp);
        CHECK(MFSerializeAttributesToStream((IMFAttributes *)&ba, 0, tmp) == E_INVALIDARG);
        ba.bad_cb = 16; ba.bad_ptr = NULL;
        CHECK(MFSerializeAttributesToStream((IMFAttributes *)&ba, 0, tmp) == E_INVALIDARG);
        IStream_Release(tmp);
    }

    /* M2 regression: rogue IStream returning rd > cb / wr > cb rejected cleanly */
    {
        RogueStream rs_r = { &rogue_stm_vtbl, 1, 1, 0 };
        RogueStream rs_w = { &rogue_stm_vtbl, 1, 0, 1 };
        CHECK(MFDeserializeAttributesFromStream(dst, 0, (IStream *)&rs_r) == E_FAIL);
        CHECK(MFSerializeAttributesToStream(src, 0, (IStream *)&rs_w) == E_FAIL);
    }

    /* M3 regression: truncated stream mid-way preserves existing attributes in dst */
    {
        IMFAttributes *keep = NULL;
        CHECK(MFCreateAttributes(&keep, 1) == S_OK && keep);
        CHECK(IMFAttributes_SetUINT32(keep, &k1, 0xCAFEBABEu) == S_OK);
        IStream *trunc = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &trunc) == S_OK && trunc);
        DWORD hdr[2] = { 0x41464D54u /* "TMFA" */, 2 };
        DWORD vt = VT_UI4, v1 = 42;
        ULONG wr = 0;
        CHECK(IStream_Write(trunc, hdr, sizeof hdr, &wr) == S_OK);
        CHECK(IStream_Write(trunc, &k2, sizeof k2, &wr) == S_OK);
        CHECK(IStream_Write(trunc, &vt, sizeof vt, &wr) == S_OK);
        CHECK(IStream_Write(trunc, &v1, sizeof v1, &wr) == S_OK);
        /* item 2 truncated after key */
        CHECK(IStream_Write(trunc, &k3, sizeof k3, &wr) == S_OK);
        CHECK(IStream_Seek(trunc, zero, STREAM_SEEK_SET, NULL) == S_OK);
        CHECK(FAILED(MFDeserializeAttributesFromStream(keep, 0, trunc)));
        u32 = 0; cnt = 0;
        CHECK(IMFAttributes_GetCount(keep, &cnt) == S_OK && cnt == 1);
        CHECK(IMFAttributes_GetUINT32(keep, &k1, &u32) == S_OK && u32 == 0xCAFEBABEu);
        CHECK(IMFAttributes_GetUINT32(keep, &k2, &u32) == MF_E_ATTRIBUTENOTFOUND);
        IStream_Release(trunc);
        IMFAttributes_Release(keep);
    }

    /* Corrupt stream fails */
    IStream *bad = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &bad) == S_OK && bad);
    DWORD junk[2] = { 0xDEADBEEF, 1 }; ULONG wr = 0;
    CHECK(IStream_Write(bad, junk, sizeof junk, &wr) == S_OK);
    CHECK(IStream_Seek(bad, zero, STREAM_SEEK_SET, NULL) == S_OK);
    CHECK(FAILED(MFDeserializeAttributesFromStream(dst, 0, bad)));
    IStream_Release(bad);

    IStream_Release(stm);
    IMFAttributes_Release(sub);
    IMFAttributes_Release(dst);
    IMFAttributes_Release(src);

    /* MFCreateMediaBufferWrapper (including M1: checks GetCurrentLength, not GetMaxLength) */
    IMFMediaBuffer *base = NULL, *wrap = NULL;
    CHECK(MFCreateMemoryBuffer(64, &base) == S_OK && base);
    /* Fresh buffer has cbCurrentLength == 0 < cbMaxLength == 64: nonzero wrapper must fail */
    CHECK(MFCreateMediaBufferWrapper(base, 0, 10, &wrap) == E_INVALIDARG && !wrap);
    BYTE *p = NULL; DWORD mx = 0, cur = 0;
    CHECK(IMFMediaBuffer_Lock(base, &p, &mx, &cur) == S_OK && mx == 64);
    for (int i = 0; i < 64; i++) p[i] = (BYTE)(i + 1);
    CHECK(IMFMediaBuffer_Unlock(base) == S_OK);
    CHECK(IMFMediaBuffer_SetCurrentLength(base, 16) == S_OK);
    CHECK(MFCreateMediaBufferWrapper(base, 0, 20, &wrap) == E_INVALIDARG && !wrap);
    CHECK(MFCreateMediaBufferWrapper(base, 12, 8, &wrap) == E_INVALIDARG && !wrap);
    CHECK(MFCreateMediaBufferWrapper(base, 4, 12, &wrap) == S_OK && wrap);
    IMFMediaBuffer_Release(wrap); wrap = NULL;

    CHECK(IMFMediaBuffer_SetCurrentLength(base, 64) == S_OK);
    CHECK(MFCreateMediaBufferWrapper(NULL, 0, 10, &wrap) == E_POINTER && !wrap);
    CHECK(MFCreateMediaBufferWrapper(base, 0, 10, NULL) == E_POINTER);
    CHECK(MFCreateMediaBufferWrapper(base, 60, 10, &wrap) == E_INVALIDARG && !wrap);
    CHECK(MFCreateMediaBufferWrapper(base, 0xFFFFFFF0u, 32, &wrap) == E_INVALIDARG && !wrap);

    CHECK(MFCreateMediaBufferWrapper(base, 16, 20, &wrap) == S_OK && wrap);
    CHECK(IMFMediaBuffer_GetMaxLength(wrap, &mx) == S_OK && mx == 20);
    CHECK(IMFMediaBuffer_GetCurrentLength(wrap, &cur) == S_OK && cur == 20);
    CHECK(IMFMediaBuffer_SetCurrentLength(wrap, 21) == E_INVALIDARG);
    CHECK(IMFMediaBuffer_SetCurrentLength(wrap, 12) == S_OK);
    BYTE *wp = NULL;
    CHECK(IMFMediaBuffer_Lock(wrap, &wp, &mx, &cur) == S_OK && mx == 20 && cur == 12);
    CHECK(wp[0] == 17 && wp[11] == 28);
    wp[0] = 0xAA;
    CHECK(IMFMediaBuffer_Unlock(wrap) == S_OK);
    CHECK(IMFMediaBuffer_Lock(base, &p, NULL, NULL) == S_OK && p[16] == 0xAA);
    CHECK(IMFMediaBuffer_Unlock(base) == S_OK);
    IMFMediaBuffer_Release(wrap);
    IMFMediaBuffer_Release(base);

    /* Sibling 32-bit add overflow guard on i386 for MFCreateMemoryBuffer */
    if (sizeof(void *) == 4) {
        IMFMediaBuffer *ovf = (IMFMediaBuffer *)1;
        CHECK(MFCreateMemoryBuffer(0xFFFFFFF8u, &ovf) == E_OUTOFMEMORY && !ovf);
    }
}

/* ------------------------------------------------------------------ local scheme / bytestream handlers */
typedef struct {
    IUnknown iface;
    volatile LONG ref;
    int tag;
} DummyObj;
static HRESULT WINAPI dummy_qi(IUnknown *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = t; IUnknown_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *t) { return InterlockedIncrement(&((DummyObj *)t)->ref); }
static ULONG WINAPI dummy_release(IUnknown *t) { return InterlockedDecrement(&((DummyObj *)t)->ref); }
static IUnknownVtbl dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

static DummyObj local_scheme_obj = { { &dummy_vtbl }, 1, 0x5C4E };
static DummyObj local_bsh_obj = { { &dummy_vtbl }, 1, 0xB540 };
static DummyObj local_fb_obj = { { &dummy_vtbl }, 1, 0xFB01 };
static volatile LONG local_scheme_calls, local_bsh_calls;
static volatile LONG local_fail_bsh_calls, local_fb_bsh_calls;
static QWORD local_fb_seen_pos;
static IMFByteStream *local_chain_bs;
static volatile LONG local_chain_scheme_calls;

static const GUID IID_TestSchemeHandler = { 0x6d4c7b74, 0x52a0, 0x4bb7, { 0xb0, 0xdb, 0x55, 0xf2, 0x9f, 0x47, 0xa6, 0x68 } };
static const GUID IID_TestByteStreamHandler = { 0xbb420aa4, 0x765b, 0x4a1f, { 0x91, 0xfe, 0xd6, 0xa8, 0xa1, 0x43, 0x92, 0x4c } };

/* IMFSchemeHandler mock (mingw mfidl.h omits IMFSchemeHandler) */
typedef struct TestSchemeHandlerIface TestSchemeHandlerIface;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestSchemeHandlerIface *, REFIID, void **);
    ULONG (WINAPI *AddRef)(TestSchemeHandlerIface *);
    ULONG (WINAPI *Release)(TestSchemeHandlerIface *);
    HRESULT (WINAPI *BeginCreateObject)(TestSchemeHandlerIface *, LPCWSTR, DWORD, IPropertyStore *, IUnknown **, IMFAsyncCallback *, IUnknown *);
    HRESULT (WINAPI *EndCreateObject)(TestSchemeHandlerIface *, IMFAsyncResult *, MF_OBJECT_TYPE *, IUnknown **);
    HRESULT (WINAPI *CancelObjectCreation)(TestSchemeHandlerIface *, IUnknown *);
} TestSchemeHandlerVtbl;
struct TestSchemeHandlerIface { const TestSchemeHandlerVtbl *lpVtbl; };
typedef struct { TestSchemeHandlerIface iface; volatile LONG ref; } TestSchemeHandler;
static HRESULT WINAPI tsh_qi(TestSchemeHandlerIface *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_TestSchemeHandler)) {
        *out = t; t->lpVtbl->AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tsh_addref(TestSchemeHandlerIface *t) { return InterlockedIncrement(&((TestSchemeHandler *)t)->ref); }
static ULONG WINAPI tsh_release(TestSchemeHandlerIface *t) { return InterlockedDecrement(&((TestSchemeHandler *)t)->ref); }
static HRESULT WINAPI tsh_begin(TestSchemeHandlerIface *t, LPCWSTR url, DWORD flags, IPropertyStore *props, IUnknown **cancel, IMFAsyncCallback *cb, IUnknown *state)
{
    (void)t; (void)url; (void)flags; (void)props;
    if (cancel) *cancel = NULL;
    InterlockedIncrement(&local_scheme_calls);
    IMFAsyncResult *r = NULL;
    HRESULT hr = MFCreateAsyncResult(&local_scheme_obj.iface, cb, state, &r);
    if (FAILED(hr)) return hr;
    IMFAsyncResult_SetStatus(r, S_OK);
    MFInvokeCallback(r);
    IMFAsyncResult_Release(r);
    return S_OK;
}
static HRESULT WINAPI tsh_end(TestSchemeHandlerIface *t, IMFAsyncResult *r, MF_OBJECT_TYPE *otype, IUnknown **out)
{
    (void)t;
    *otype = MF_OBJECT_MEDIASOURCE;
    return IMFAsyncResult_GetObject(r, out);
}
static HRESULT WINAPI tsh_cancel(TestSchemeHandlerIface *t, IUnknown *c) { (void)t; (void)c; return S_OK; }
static const TestSchemeHandlerVtbl tsh_vtbl = { tsh_qi, tsh_addref, tsh_release, tsh_begin, tsh_end, tsh_cancel };
static TestSchemeHandler test_scheme_handler = { { &tsh_vtbl }, 1 };

/* IMFByteStreamHandler mock (mingw mfidl.h omits IMFByteStreamHandler) */
typedef struct TestBshIface TestBshIface;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestBshIface *, REFIID, void **);
    ULONG (WINAPI *AddRef)(TestBshIface *);
    ULONG (WINAPI *Release)(TestBshIface *);
    HRESULT (WINAPI *BeginCreateObject)(TestBshIface *, IMFByteStream *, LPCWSTR, DWORD, IPropertyStore *, IUnknown **, IMFAsyncCallback *, IUnknown *);
    HRESULT (WINAPI *EndCreateObject)(TestBshIface *, IMFAsyncResult *, MF_OBJECT_TYPE *, IUnknown **);
    HRESULT (WINAPI *CancelObjectCreation)(TestBshIface *, IUnknown *);
    HRESULT (WINAPI *GetMaxNumberOfBytesRequiredForResolution)(TestBshIface *, QWORD *);
} TestBshVtbl;
struct TestBshIface { const TestBshVtbl *lpVtbl; };
typedef struct { TestBshIface iface; volatile LONG ref; } TestBshHandler;
static HRESULT WINAPI tbsh_qi(TestBshIface *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_TestByteStreamHandler)) {
        *out = t; t->lpVtbl->AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tbsh_addref(TestBshIface *t) { return InterlockedIncrement(&((TestBshHandler *)t)->ref); }
static ULONG WINAPI tbsh_release(TestBshIface *t) { return InterlockedDecrement(&((TestBshHandler *)t)->ref); }
static HRESULT WINAPI tbsh_begin(TestBshIface *t, IMFByteStream *bs, LPCWSTR url, DWORD flags, IPropertyStore *props, IUnknown **cancel, IMFAsyncCallback *cb, IUnknown *state)
{
    (void)t; (void)bs; (void)url; (void)flags; (void)props;
    if (cancel) *cancel = NULL;
    InterlockedIncrement(&local_bsh_calls);
    IMFAsyncResult *r = NULL;
    HRESULT hr = MFCreateAsyncResult(&local_bsh_obj.iface, cb, state, &r);
    if (FAILED(hr)) return hr;
    IMFAsyncResult_SetStatus(r, S_OK);
    MFInvokeCallback(r);
    IMFAsyncResult_Release(r);
    return S_OK;
}
static HRESULT WINAPI tbsh_end(TestBshIface *t, IMFAsyncResult *r, MF_OBJECT_TYPE *otype, IUnknown **out)
{
    (void)t;
    *otype = MF_OBJECT_MEDIASOURCE;
    return IMFAsyncResult_GetObject(r, out);
}
static HRESULT WINAPI tbsh_cancel(TestBshIface *t, IUnknown *c) { (void)t; (void)c; return S_OK; }
static HRESULT WINAPI tbsh_maxbytes(TestBshIface *t, QWORD *bytes) { (void)t; *bytes = 0; return S_OK; }
static const TestBshVtbl tbsh_vtbl = { tbsh_qi, tbsh_addref, tbsh_release, tbsh_begin, tbsh_end, tbsh_cancel, tbsh_maxbytes };
static TestBshHandler test_bsh_handler = { { &tbsh_vtbl }, 1 };

/* Minimal IMFActivate mock returning either scheme handler or bytestream handler */
typedef struct { IMFActivate iface; volatile LONG ref; IUnknown *target; } TestActivate;
static HRESULT WINAPI tact_qi(IMFActivate *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFActivate)) {
        *out = t; IMFActivate_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tact_addref(IMFActivate *t) { return InterlockedIncrement(&((TestActivate *)t)->ref); }
static ULONG WINAPI tact_release(IMFActivate *t) { return InterlockedDecrement(&((TestActivate *)t)->ref); }
static HRESULT WINAPI tact_activate(IMFActivate *t, REFIID riid, void **ppv)
{
    return IUnknown_QueryInterface(((TestActivate *)t)->target, riid, ppv);
}
static HRESULT WINAPI tact_stub(IMFActivate *t) { (void)t; return S_OK; }
/* IMFAttributes methods unused by our resolver */
static IMFActivateVtbl tact_vtbl = {
    tact_qi, tact_addref, tact_release,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    tact_activate, tact_stub, tact_stub
};
static TestActivate scheme_activate = { { &tact_vtbl }, 1, (IUnknown *)&test_scheme_handler.iface };
static TestActivate bsh_activate = { { &tact_vtbl }, 1, (IUnknown *)&test_bsh_handler.iface };

/* L1: Failing byte-stream handler that reads bytes and clobbers *otype / *out before failing */
static HRESULT WINAPI fail_bsh_begin(TestBshIface *t, IMFByteStream *bs, LPCWSTR url, DWORD flags, IPropertyStore *props, IUnknown **cancel, IMFAsyncCallback *cb, IUnknown *state)
{
    (void)t; (void)url; (void)flags; (void)props;
    if (cancel) *cancel = NULL;
    InterlockedIncrement(&local_fail_bsh_calls);
    BYTE buf[4] = { 0 }; ULONG got = 0;
    IMFByteStream_Read(bs, buf, 4, &got);   /* advance stream position */
    IMFAsyncResult *r = NULL;
    HRESULT hr = MFCreateAsyncResult(NULL, cb, state, &r);
    if (FAILED(hr)) return hr;
    IMFAsyncResult_SetStatus(r, MF_E_UNSUPPORTED_BYTESTREAM_TYPE);
    MFInvokeCallback(r);
    IMFAsyncResult_Release(r);
    return S_OK;
}
static HRESULT WINAPI fail_bsh_end(TestBshIface *t, IMFAsyncResult *r, MF_OBJECT_TYPE *otype, IUnknown **out)
{
    (void)t; (void)r;
    /* Deliberately write bogus values before returning failure to test L1 isolation */
    *otype = MF_OBJECT_BYTESTREAM;
    *out = (IUnknown *)(UINT_PTR)0xDEAD;
    return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
}
static const TestBshVtbl fail_bsh_vtbl = { tbsh_qi, tbsh_addref, tbsh_release, fail_bsh_begin, fail_bsh_end, tbsh_cancel, tbsh_maxbytes };
static TestBshHandler fail_bsh_handler = { { &fail_bsh_vtbl }, 1 };
static TestActivate fail_bsh_activate = { { &tact_vtbl }, 1, (IUnknown *)&fail_bsh_handler.iface };

/* L1: Fallback byte-stream handler verifying stream position was rewound to 0 */
static HRESULT WINAPI fb_bsh_begin(TestBshIface *t, IMFByteStream *bs, LPCWSTR url, DWORD flags, IPropertyStore *props, IUnknown **cancel, IMFAsyncCallback *cb, IUnknown *state)
{
    (void)t; (void)url; (void)flags; (void)props;
    if (cancel) *cancel = NULL;
    InterlockedIncrement(&local_fb_bsh_calls);
    local_fb_seen_pos = 9999;
    IMFByteStream_GetCurrentPosition(bs, &local_fb_seen_pos);
    IMFAsyncResult *r = NULL;
    HRESULT hr = MFCreateAsyncResult(&local_fb_obj.iface, cb, state, &r);
    if (FAILED(hr)) return hr;
    IMFAsyncResult_SetStatus(r, S_OK);
    MFInvokeCallback(r);
    IMFAsyncResult_Release(r);
    return S_OK;
}
static const TestBshVtbl fb_bsh_vtbl = { tbsh_qi, tbsh_addref, tbsh_release, fb_bsh_begin, tbsh_end, tbsh_cancel, tbsh_maxbytes };
static TestBshHandler fb_bsh_handler = { { &fb_bsh_vtbl }, 1 };
static TestActivate fb_bsh_activate = { { &tact_vtbl }, 1, (IUnknown *)&fb_bsh_handler.iface };

/* Scheme handler returning MF_OBJECT_BYTESTREAM chained into local byte-stream handler */
static HRESULT WINAPI chain_sh_begin(TestSchemeHandlerIface *t, LPCWSTR url, DWORD flags, IPropertyStore *props, IUnknown **cancel, IMFAsyncCallback *cb, IUnknown *state)
{
    (void)t; (void)url; (void)flags; (void)props;
    if (cancel) *cancel = NULL;
    InterlockedIncrement(&local_chain_scheme_calls);
    IMFAsyncResult *r = NULL;
    HRESULT hr = MFCreateAsyncResult((IUnknown *)local_chain_bs, cb, state, &r);
    if (FAILED(hr)) return hr;
    IMFAsyncResult_SetStatus(r, S_OK);
    MFInvokeCallback(r);
    IMFAsyncResult_Release(r);
    return S_OK;
}
static HRESULT WINAPI chain_sh_end(TestSchemeHandlerIface *t, IMFAsyncResult *r, MF_OBJECT_TYPE *otype, IUnknown **out)
{
    (void)t;
    *otype = MF_OBJECT_BYTESTREAM;
    return IMFAsyncResult_GetObject(r, out);
}
static const TestSchemeHandlerVtbl chain_sh_vtbl = { tsh_qi, tsh_addref, tsh_release, chain_sh_begin, chain_sh_end, tsh_cancel };
static TestSchemeHandler chain_sh_handler = { { &chain_sh_vtbl }, 1 };
static TestActivate chain_sh_activate = { { &tact_vtbl }, 1, (IUnknown *)&chain_sh_handler.iface };

/* H1: CALLBACK (__stdcall) periodic callback passed to MFAddPeriodicCallback */
static volatile LONG mf_stdcall_periodic_calls;
static volatile LONG mf_stdcall_periodic_ctx_seen;
static void CALLBACK mf_stdcall_periodic_fn(IUnknown *ctx)
{
    InterlockedIncrement(&mf_stdcall_periodic_calls);
    if (ctx) InterlockedIncrement(&mf_stdcall_periodic_ctx_seen);
}

/* MMCSS async callback helper */
static HANDLE mmcss_ev;
static IMFAsyncResult *mmcss_res;
static HRESULT WINAPI mmcss_invoke(IMFAsyncCallback *t, IMFAsyncResult *r)
{
    (void)t;
    if (mmcss_res) IMFAsyncResult_Release(mmcss_res);
    mmcss_res = r;
    if (r) IMFAsyncResult_AddRef(r);
    SetEvent(mmcss_ev);
    return S_OK;
}
static IMFAsyncCallbackVtbl mmcss_vtbl = { cb_qi, cb_addref, cb_release, cb_params, mmcss_invoke };
static IMFAsyncCallback mmcss_cb = { &mmcss_vtbl };

static void test_rtwq_mmcss_and_helpers(void)
{
    /* 1. Serial & shared work queues + Join/Unjoin via mfplat */
    DWORD mq = 0, sq = 0;
    CHECK(MFAllocateWorkQueueEx(MF_MULTITHREADED_WORKQUEUE, &mq) == S_OK);
    CHECK(MFAllocateSerialWorkQueue(0x9999, &sq) == MF_E_INVALID_WORKQUEUE);
    CHECK(MFAllocateSerialWorkQueue(mq, &sq) == S_OK && sq && sq != mq);
    wq_reset();
    for (int i = 0; i < 64; i++) CHECK(MFPutWorkItem(sq, &wq_callback, &units[i].iface) == S_OK);
    CHECK(wq_wait_ran(64) && wq_overlap == 0 && wq_bad_order == 0 && wq_next == 64);
    CHECK(MFUnlockWorkQueue(sq) == S_OK);
    CHECK(MFUnlockWorkQueue(mq) == S_OK);

    DWORD sh1 = 0, sh2 = 0, tid1 = 0, tid2 = 0;
    CHECK(MFLockSharedWorkQueue(L"Playback", 0, &tid1, &sh1) == S_OK && sh1 && tid1 != 0);
    CHECK(MFLockSharedWorkQueue(L"playback", 0, &tid2, &sh2) == S_OK && sh2 == sh1 && tid2 == tid1);
    CHECK(MFUnlockWorkQueue(sh1) == S_OK && MFUnlockWorkQueue(sh2) == S_OK);

    /* MFJoinWorkQueue / MFUnjoinWorkQueue via GetProcAddress (mingw libmfplat.a has wrong @0 on i386) */
    HMODULE hmfp = GetModuleHandleW(L"mfplat.dll");
    CHECK(hmfp != NULL);
    HRESULT (WINAPI *pMFJoinWorkQueue)(DWORD, HANDLE, HANDLE *) = (void *)GetProcAddress(hmfp, "MFJoinWorkQueue");
    HRESULT (WINAPI *pMFUnjoinWorkQueue)(DWORD, HANDLE) = (void *)GetProcAddress(hmfp, "MFUnjoinWorkQueue");
    CHECK(pMFJoinWorkQueue && pMFUnjoinWorkQueue);
    DWORD jq = 0;
    CHECK(MFAllocateWorkQueue(&jq) == S_OK);
    HANDLE jev = CreateEventW(NULL, FALSE, FALSE, NULL), jcookie = NULL;
    CHECK(pMFJoinWorkQueue(jq, jev, &jcookie) == S_OK && jcookie != NULL);
    CHECK(pMFUnjoinWorkQueue(jq, jcookie) == S_OK);
    CHECK(pMFUnjoinWorkQueue(jq, jcookie) == E_INVALIDARG);
    CloseHandle(jev);

    /* 2. MMCSS register/query/unregister + platform MMCSS */
    mmcss_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    mmcss_res = NULL;
    ResetEvent(mmcss_ev);
    CHECK(MFBeginRegisterWorkQueueWithMMCSS(jq, L"Audio", 0, &mmcss_cb, NULL) == S_OK);
    CHECK(WaitForSingleObject(mmcss_ev, 3000) == WAIT_OBJECT_0 && mmcss_res != NULL);
    DWORD mtid = 0;
    CHECK(MFEndRegisterWorkQueueWithMMCSS(mmcss_res, &mtid) == S_OK && mtid != 0);
    WCHAR cls[32] = { 0 }; DWORD clen = 2;
    CHECK(MFGetWorkQueueMMCSSClass(jq, cls, &clen) == MF_E_BUFFERTOOSMALL && clen == 6);
    clen = 32;
    CHECK(MFGetWorkQueueMMCSSClass(jq, cls, &clen) == S_OK && clen == 6 && !wcscmp(cls, L"Audio"));
    DWORD qtid = 0; LONG qprio = -1;
    CHECK(MFGetWorkQueueMMCSSTaskId(jq, &qtid) == S_OK && qtid == mtid);
    CHECK(MFGetWorkQueueMMCSSPriority(jq, &qprio) == S_OK && qprio == 0);

    ResetEvent(mmcss_ev);
    CHECK(MFBeginRegisterWorkQueueWithMMCSSEx(jq, L"Capture", 42, 3, &mmcss_cb, NULL) == S_OK);
    CHECK(WaitForSingleObject(mmcss_ev, 3000) == WAIT_OBJECT_0 && mmcss_res != NULL);
    CHECK(MFEndRegisterWorkQueueWithMMCSS(mmcss_res, &mtid) == S_OK && mtid == 42);
    CHECK(MFGetWorkQueueMMCSSPriority(jq, &qprio) == S_OK && qprio == 3);
    clen = 32;
    CHECK(MFGetWorkQueueMMCSSClass(jq, cls, &clen) == S_OK && !wcscmp(cls, L"Capture"));

    ResetEvent(mmcss_ev);
    CHECK(MFBeginUnregisterWorkQueueWithMMCSS(jq, &mmcss_cb, NULL) == S_OK);
    CHECK(WaitForSingleObject(mmcss_ev, 3000) == WAIT_OBJECT_0 && mmcss_res != NULL);
    CHECK(MFEndUnregisterWorkQueueWithMMCSS(mmcss_res) == S_OK);
    CHECK(MFGetWorkQueueMMCSSTaskId(jq, &qtid) == E_FAIL);

    DWORD ptid = 0;
    CHECK(MFRegisterPlatformWithMMCSS(L"Playback", &ptid, 1) == S_OK && ptid != 0);
    CHECK(MFUnregisterPlatformFromMMCSS() == S_OK);
    if (mmcss_res) { IMFAsyncResult_Release(mmcss_res); mmcss_res = NULL; }
    CloseHandle(mmcss_ev);
    CHECK(MFUnlockWorkQueue(jq) == S_OK);

    /* H1: MFAddPeriodicCallback with CALLBACK (__stdcall on i386) across multiple ticks */
    DWORD spk = 0;
    mf_stdcall_periodic_calls = mf_stdcall_periodic_ctx_seen = 0;
    CHECK(MFAddPeriodicCallback((MFPERIODICCALLBACK)(void *)mf_stdcall_periodic_fn, &local_scheme_obj.iface, &spk) == S_OK && spk != 0);
    {
        DWORD t0 = GetTickCount();
        while (mf_stdcall_periodic_calls < 5 && GetTickCount() - t0 < 3000) Sleep(1);
    }
    CHECK(MFRemovePeriodicCallback(spk) == S_OK);
    CHECK(mf_stdcall_periodic_calls >= 5 && mf_stdcall_periodic_ctx_seen >= 5);

    /* 3. Local scheme handler & byte stream handler */
    CHECK(MFRegisterLocalSchemeHandler(NULL, &scheme_activate.iface) == E_INVALIDARG);
    CHECK(MFRegisterLocalSchemeHandler(L"ttcustom:", NULL) == E_INVALIDARG);
    CHECK(MFRegisterLocalSchemeHandler(L"ttcustom:", &scheme_activate.iface) == S_OK);

    CHECK(MFRegisterLocalByteStreamHandler(NULL, NULL, &bsh_activate.iface) == E_INVALIDARG);
    CHECK(MFRegisterLocalByteStreamHandler(L".ttbin", NULL, NULL) == E_INVALIDARG);
    CHECK(MFRegisterLocalByteStreamHandler(L".ttbin", L"video/x-ttbin", &bsh_activate.iface) == S_OK);

    IMFSourceResolver *res = NULL;
    CHECK(MFCreateSourceResolver(&res) == S_OK && res);
    MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
    IUnknown *obj = NULL;
    local_scheme_calls = local_bsh_calls = 0;
    CHECK(IMFSourceResolver_CreateObjectFromURL(res, L"ttcustom://media/1", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &obj) == S_OK);
    CHECK(otype == MF_OBJECT_MEDIASOURCE && obj == &local_scheme_obj.iface && local_scheme_calls == 1);
    IUnknown_Release(obj); obj = NULL;

    /* MF_RESOLUTION_DISABLE_LOCAL_PLUGINS (0x40) bypasses the local scheme handler */
    CHECK(IMFSourceResolver_CreateObjectFromURL(res, L"ttcustom://media/1",
          MF_RESOLUTION_MEDIASOURCE | 0x40, NULL, &otype, &obj) == MF_E_UNSUPPORTED_SCHEME && !obj);

    /* Local byte stream handler via extension & MIME */
    IStream *mem = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &mem) == S_OK);
    IMFByteStream *bs = NULL;
    HRESULT (WINAPI *pMFCreateBSOnStream)(IStream *, IMFByteStream **) = (void *)GetProcAddress(hmfp, "MFCreateMFByteStreamOnStream");
    CHECK(pMFCreateBSOnStream && pMFCreateBSOnStream(mem, &bs) == S_OK);
    CHECK(IMFSourceResolver_CreateObjectFromByteStream(res, bs, L"clip.ttbin", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &obj) == S_OK);
    CHECK(otype == MF_OBJECT_MEDIASOURCE && obj == &local_bsh_obj.iface && local_bsh_calls == 1);
    IUnknown_Release(obj); obj = NULL;

    /* Match by MIME type attribute without URL extension */
    IMFAttributes *bsa = NULL;
    CHECK(IMFByteStream_QueryInterface(bs, &IID_IMFAttributes, (void **)&bsa) == S_OK && bsa);
    CHECK(IMFAttributes_SetString(bsa, &MF_BYTESTREAM_CONTENT_TYPE, L"video/x-ttbin") == S_OK);
    IMFAttributes_Release(bsa);
    CHECK(IMFSourceResolver_CreateObjectFromByteStream(res, bs, NULL, MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &obj) == S_OK);
    CHECK(otype == MF_OBJECT_MEDIASOURCE && obj == &local_bsh_obj.iface && local_bsh_calls == 2);
    IUnknown_Release(obj); obj = NULL;

    /* L1: local byte-stream handler fallback rewinds stream and does not clobber *otype / *out */
    {
        static const BYTE sample[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        ULONG written = 0;
        CHECK(IStream_Write(mem, sample, sizeof sample, &written) == S_OK && written == sizeof sample);
        CHECK(IMFByteStream_SetCurrentPosition(bs, 0) == S_OK);
        /* Register fallback first, failing handler second (resolver tries most-recently registered first) */
        CHECK(MFRegisterLocalByteStreamHandler(L".ttfb", NULL, &fb_bsh_activate.iface) == S_OK);
        CHECK(MFRegisterLocalByteStreamHandler(L".ttfb", NULL, &fail_bsh_activate.iface) == S_OK);
        local_fail_bsh_calls = local_fb_bsh_calls = 0;
        local_fb_seen_pos = 9999;
        otype = MF_OBJECT_INVALID; obj = NULL;
        CHECK(IMFSourceResolver_CreateObjectFromByteStream(res, bs, L"fallback.ttfb", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &obj) == S_OK);
        CHECK(local_fail_bsh_calls == 1 && local_fb_bsh_calls == 1 && local_fb_seen_pos == 0);
        CHECK(otype == MF_OBJECT_MEDIASOURCE && obj == &local_fb_obj.iface);
        IUnknown_Release(obj); obj = NULL;
        /* Failing handler alone (fresh stream without video/x-ttbin MIME) must not clobber *otype / *out */
        IStream *mem2 = NULL;
        IMFByteStream *bs2 = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &mem2) == S_OK);
        CHECK(IStream_Write(mem2, sample, sizeof sample, &written) == S_OK && written == sizeof sample);
        CHECK(pMFCreateBSOnStream(mem2, &bs2) == S_OK);
        CHECK(IMFByteStream_SetCurrentPosition(bs2, 0) == S_OK);
        CHECK(MFRegisterLocalByteStreamHandler(L".ttfailonly", NULL, &fail_bsh_activate.iface) == S_OK);
        otype = MF_OBJECT_INVALID; obj = NULL;
        CHECK(FAILED(IMFSourceResolver_CreateObjectFromByteStream(res, bs2, L"bad.ttfailonly", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &obj)));
        CHECK(otype == MF_OBJECT_INVALID && obj == NULL);
        IMFByteStream_Release(bs2);
        IStream_Release(mem2);
    }

    /* Chained local scheme handler (returns MF_OBJECT_BYTESTREAM) -> local byte-stream handler */
    local_chain_bs = bs;
    local_chain_scheme_calls = 0;
    CHECK(MFRegisterLocalSchemeHandler(L"ttchain:", &chain_sh_activate.iface) == S_OK);
    CHECK(IMFByteStream_SetCurrentPosition(bs, 0) == S_OK);
    otype = MF_OBJECT_INVALID; obj = NULL;
    CHECK(IMFSourceResolver_CreateObjectFromURL(res, L"ttchain://host/clip.ttbin", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &obj) == S_OK);
    CHECK(local_chain_scheme_calls == 1 && otype == MF_OBJECT_MEDIASOURCE && obj == &local_bsh_obj.iface);
    IUnknown_Release(obj); obj = NULL;
    local_chain_bs = NULL;

    IMFByteStream_Release(bs);
    IStream_Release(mem);
    IMFSourceResolver_Release(res);

    /* 4. MFInitAMMediaTypeFromMFMediaType & MFCreateAMMediaTypeFromMFMediaType */
    IMFMediaType *vmt = NULL;
    CHECK(MFCreateMediaType(&vmt) == S_OK);
    CHECK(IMFMediaType_SetGUID(vmt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video) == S_OK);
    CHECK(IMFMediaType_SetGUID(vmt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32) == S_OK);
    CHECK(IMFMediaType_SetUINT64(vmt, &MF_MT_FRAME_SIZE, ((UINT64)320 << 32) | 240) == S_OK);
    CHECK(IMFMediaType_SetUINT64(vmt, &MF_MT_FRAME_RATE, ((UINT64)30 << 32) | 1) == S_OK);
    AM_MEDIA_TYPE am;
    CHECK(MFInitAMMediaTypeFromMFMediaType(NULL, FORMAT_VideoInfo, &am) == E_INVALIDARG);
    CHECK(MFInitAMMediaTypeFromMFMediaType(vmt, FORMAT_VideoInfo, NULL) == E_INVALIDARG);
    CHECK(MFInitAMMediaTypeFromMFMediaType(vmt, FORMAT_WaveFormatEx, &am) == E_INVALIDARG);
    CHECK(MFInitAMMediaTypeFromMFMediaType(vmt, FORMAT_VideoInfo, &am) == S_OK);
    CHECK(IsEqualGUID(&am.majortype, &MFMediaType_Video));
    CHECK(IsEqualGUID(&am.subtype, &MEDIASUBTYPE_RGB32));
    CHECK(IsEqualGUID(&am.formattype, &FORMAT_VideoInfo));
    CHECK(am.cbFormat == sizeof(VIDEOINFOHEADER) && am.pbFormat != NULL);
    VIDEOINFOHEADER *vih = (VIDEOINFOHEADER *)am.pbFormat;
    CHECK(vih->bmiHeader.biWidth == 320 && vih->bmiHeader.biHeight == 240 && vih->bmiHeader.biBitCount == 32);
    CHECK(MFValidateMediaTypeSize(FORMAT_VideoInfo, am.pbFormat, am.cbFormat) == S_OK);
    CHECK(MFValidateMediaTypeSize(FORMAT_VideoInfo, am.pbFormat, am.cbFormat - 1) == MF_E_INVALIDMEDIATYPE);
    CoTaskMemFree(am.pbFormat);

    AM_MEDIA_TYPE *am2 = NULL;
    CHECK(MFCreateAMMediaTypeFromMFMediaType(vmt, FORMAT_VideoInfo2, &am2) == S_OK && am2);
    CHECK(IsEqualGUID(&am2->formattype, &FORMAT_VideoInfo2) && am2->cbFormat == sizeof(VIDEOINFOHEADER2));
    CHECK(MFValidateMediaTypeSize(FORMAT_VideoInfo2, am2->pbFormat, am2->cbFormat) == S_OK);
    CoTaskMemFree(am2->pbFormat);
    CoTaskMemFree(am2);

    /* M3: top-down uncompressed RGB (positive MF_MT_DEFAULT_STRIDE -> negative biHeight) */
    CHECK(IMFMediaType_SetUINT32(vmt, &MF_MT_DEFAULT_STRIDE, (UINT32)(320 * 4)) == S_OK);
    CHECK(MFInitAMMediaTypeFromMFMediaType(vmt, FORMAT_VideoInfo, &am) == S_OK);
    CHECK(((VIDEOINFOHEADER *)am.pbFormat)->bmiHeader.biHeight == -240);
    /* Round-trip top-down VIDEOINFOHEADER -> MFMediaType -> AM_MEDIA_TYPE preserves biHeight == -240 */
    {
        IMFMediaType *rt = NULL;
        AM_MEDIA_TYPE am_rt;
        CHECK(MFCreateMediaType(&rt) == S_OK);
        CHECK(MFInitMediaTypeFromVideoInfoHeader(rt, (const VIDEOINFOHEADER *)am.pbFormat, am.cbFormat, &MFVideoFormat_RGB32) == S_OK);
        CHECK(MFInitAMMediaTypeFromMFMediaType(rt, FORMAT_VideoInfo, &am_rt) == S_OK);
        CHECK(((VIDEOINFOHEADER *)am_rt.pbFormat)->bmiHeader.biHeight == -240);
        CoTaskMemFree(am_rt.pbFormat);
        IMFMediaType_Release(rt);
    }
    CoTaskMemFree(am.pbFormat);

    /* Bottom-up uncompressed RGB (negative MF_MT_DEFAULT_STRIDE -> positive biHeight) */
    CHECK(IMFMediaType_SetUINT32(vmt, &MF_MT_DEFAULT_STRIDE, (UINT32)(-(int)(320 * 4))) == S_OK);
    CHECK(MFInitAMMediaTypeFromMFMediaType(vmt, FORMAT_VideoInfo, &am) == S_OK);
    CHECK(((VIDEOINFOHEADER *)am.pbFormat)->bmiHeader.biHeight == 240);
    CoTaskMemFree(am.pbFormat);

    /* M3: VIDEOINFOHEADER2 picture aspect ratio uses 64-bit GCD reduction without 32-bit overflow */
    CHECK(IMFMediaType_SetUINT64(vmt, &MF_MT_FRAME_SIZE, ((UINT64)100000 << 32) | 50000) == S_OK);
    CHECK(IMFMediaType_SetUINT64(vmt, &MF_MT_PIXEL_ASPECT_RATIO, ((UINT64)100000 << 32) | 75000) == S_OK);
    CHECK(MFInitAMMediaTypeFromMFMediaType(vmt, FORMAT_VideoInfo2, &am) == S_OK);
    CHECK(((VIDEOINFOHEADER2 *)am.pbFormat)->dwPictAspectRatioX == 8 && ((VIDEOINFOHEADER2 *)am.pbFormat)->dwPictAspectRatioY == 3);
    CoTaskMemFree(am.pbFormat);

    /* FORMAT_MFVideoFormat conversion + L3 palette bounds validation */
    CHECK(IMFMediaType_SetUINT64(vmt, &MF_MT_FRAME_SIZE, ((UINT64)320 << 32) | 240) == S_OK);
    CHECK(IMFMediaType_SetUINT64(vmt, &MF_MT_PIXEL_ASPECT_RATIO, ((UINT64)1 << 32) | 1) == S_OK);
    CHECK(MFInitAMMediaTypeFromMFMediaType(vmt, FORMAT_MFVideoFormat, &am) == S_OK);
    CHECK(IsEqualGUID(&am.formattype, &FORMAT_MFVideoFormat) && am.cbFormat >= sizeof(MFVIDEOFORMAT));
    CHECK(MFValidateMediaTypeSize(FORMAT_MFVideoFormat, am.pbFormat, am.cbFormat) == S_OK);
    {
        MFVIDEOFORMAT bad_vf;
        memcpy(&bad_vf, am.pbFormat, sizeof bad_vf);
        bad_vf.dwSize = sizeof bad_vf;
        bad_vf.surfaceInfo.PaletteEntries = 10;   /* overflows dwSize */
        CHECK(MFValidateMediaTypeSize(FORMAT_MFVideoFormat, (UINT8 *)&bad_vf, sizeof bad_vf) == MF_E_INVALIDMEDIATYPE);
        bad_vf.surfaceInfo.PaletteEntries = 0xFFFFFFFFu;   /* 32-bit overflow attempt */
        CHECK(MFValidateMediaTypeSize(FORMAT_MFVideoFormat, (UINT8 *)&bad_vf, sizeof bad_vf) == MF_E_INVALIDMEDIATYPE);
    }
    CoTaskMemFree(am.pbFormat);

    /* M3: FORMAT_MPEGVideo & FORMAT_MPEG2Video without MF_MT_MPEG_SEQUENCE_HEADER have full struct size */
    {
        static const GUID kFORMAT_MPEG2Video = { 0xe06d80e3, 0xdb46, 0x11cf, { 0xb4, 0xd1, 0x00, 0x80, 0x5f, 0x6c, 0xbb, 0xea } };
        CHECK(MFInitAMMediaTypeFromMFMediaType(vmt, FORMAT_MPEGVideo, &am) == S_OK);
        CHECK(am.cbFormat == sizeof(MPEG1VIDEOINFO) && am.cbFormat == 104);
        CHECK(MFValidateMediaTypeSize(FORMAT_MPEGVideo, am.pbFormat, am.cbFormat) == S_OK);
        CoTaskMemFree(am.pbFormat);

        CHECK(MFInitAMMediaTypeFromMFMediaType(vmt, kFORMAT_MPEG2Video, &am) == S_OK);
        CHECK(am.cbFormat == sizeof(MPEG2VIDEOINFO) && am.cbFormat == 136);
        CHECK(MFValidateMediaTypeSize(kFORMAT_MPEG2Video, am.pbFormat, am.cbFormat) == S_OK);
        CoTaskMemFree(am.pbFormat);
    }
    IMFMediaType_Release(vmt);

    /* Audio AM_MEDIA_TYPE round-trip */
    IMFMediaType *amt = NULL;
    WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    CHECK(MFCreateAudioMediaType((const WAVEFORMATEX *)&wfx, (IMFAudioMediaType **)&amt) == S_OK && amt);
    CHECK(MFInitAMMediaTypeFromMFMediaType(amt, null_guid, &am) == S_OK);
    CHECK(IsEqualGUID(&am.majortype, &MFMediaType_Audio) && IsEqualGUID(&am.formattype, &FORMAT_WaveFormatEx));
    CHECK(am.pbFormat && am.cbFormat >= 16);
    CHECK(MFValidateMediaTypeSize(FORMAT_WaveFormatEx, am.pbFormat, am.cbFormat) == S_OK);
    CHECK(MFValidateMediaTypeSize(FORMAT_WaveFormatEx, am.pbFormat, 12) == MF_E_INVALIDMEDIATYPE);
    CoTaskMemFree(am.pbFormat);
    IMFMediaType_Release(amt);

    /* MFValidateMediaTypeSize edge cases (incl. L3 FORMAT_None) */
    CHECK(MFValidateMediaTypeSize(null_guid, NULL, 0) == S_OK);
    CHECK(MFValidateMediaTypeSize(null_guid, (UINT8 *)&wfx, 4) == S_OK);   /* Win11 26100: no format type takes any block */
    CHECK(MFValidateMediaTypeSize(FORMAT_None, NULL, 0) == S_OK);
    CHECK(MFValidateMediaTypeSize(FORMAT_None, (UINT8 *)&wfx, 4) == MF_E_INVALIDMEDIATYPE);
    CHECK(MFValidateMediaTypeSize(FORMAT_VideoInfo, NULL, 88) == E_INVALIDARG);
    CHECK(MFValidateMediaTypeSize(test_key, (UINT8 *)&wfx, 16) == (HRESULT)0xC00D3E98 /* MF_E_UNSUPPORTED_FORMAT */);
    BYTE dv[32] = { 0 };
    CHECK(MFValidateMediaTypeSize(FORMAT_DvInfo, dv, 32) == S_OK);
    CHECK(MFValidateMediaTypeSize(FORMAT_DvInfo, dv, 31) == MF_E_INVALIDMEDIATYPE);

    /* 5. MFConvertToFP16Array & MFConvertFromFP16Array (mfplat + evr) */
    union { float f; DWORD u; } fin[10], fout[10];
    WORD hbuf[10] = { 0 };
    fin[0].u = 0x00000000u;   /* +0.0 */
    fin[1].u = 0x80000000u;   /* -0.0 */
    fin[2].f = 1.0f;          /* 0x3C00 */
    fin[3].f = -2.5f;         /* 0xC100 */
    fin[4].f = 65504.0f;      /* max finite half: 0x7BFF */
    fin[5].f = 6.103515625e-5f; /* min normal half 2^-14: 0x0400 */
    fin[6].f = 5.960464477539063e-8f; /* min subnormal half 2^-24: 0x0001 */
    fin[7].u = 0x7F800000u;   /* +Inf -> 0x7C00 */
    fin[8].u = 0xFF800000u;   /* -Inf -> 0xFC00 */
    fin[9].u = 0x7FC00001u;   /* NaN */
    float fsrc[10];
    for (int i = 0; i < 10; i++) fsrc[i] = fin[i].f;
    CHECK(MFConvertToFP16Array(NULL, fsrc, 10) == E_POINTER);
    CHECK(MFConvertToFP16Array(hbuf, NULL, 10) == E_POINTER);
    CHECK(MFConvertFromFP16Array(NULL, hbuf, 10) == E_POINTER);
    CHECK(MFConvertFromFP16Array(&fout[0].f, NULL, 10) == E_POINTER);
    CHECK(MFConvertToFP16Array(hbuf, fsrc, 10) == S_OK);
    CHECK(hbuf[0] == 0x0000 && hbuf[1] == 0x8000 && hbuf[2] == 0x3C00 && hbuf[3] == 0xC100);
    CHECK(hbuf[4] == 0x7BFF && hbuf[5] == 0x0400 && hbuf[6] == 0x0001);
    CHECK(hbuf[7] == 0x7C00 && hbuf[8] == 0xFC00 && (hbuf[9] & 0x7C00) == 0x7C00 && (hbuf[9] & 0x03FF) != 0);
    float fdst[10] = { 0 };
    CHECK(MFConvertFromFP16Array(fdst, hbuf, 10) == S_OK);
    for (int i = 0; i < 10; i++) fout[i].f = fdst[i];
    CHECK(fout[0].u == 0x00000000u && fout[1].u == 0x80000000u);
    CHECK(fout[2].f == 1.0f && fout[3].f == -2.5f && fout[4].f == 65504.0f);
    CHECK(fout[5].f == fin[5].f && fout[6].f == fin[6].f);
    CHECK(fout[7].u == 0x7F800000u && fout[8].u == 0xFF800000u);
    CHECK((fout[9].u & 0x7F800000u) == 0x7F800000u && (fout[9].u & 0x007FFFFFu) != 0);

    /* FP16 rounding ties-to-even, overflow to Inf, subnormal threshold, max-subnormal carry, unaligned buffers */
    {
        union { float f; DWORD u; } edge[6];
        edge[0].f = 65520.0f;           /* >= 65520 rounds/overflows to +Inf (0x7C00) */
        edge[1].u = 0x33000000u;        /* exact 2^-25 (halfway between 0 and 2^-24): ties to even -> 0x0000 */
        edge[2].u = 0x33000001u;        /* just above 2^-25 -> rounds up to 0x0001 */
        edge[3].u = 0x387FF000u;        /* halfway between max subnormal 0x03FF and min normal 0x0400 -> carries to 0x0400 */
        edge[4].u = 0x3F801000u;        /* 1.0 + 0.5 ULP (even LSB=0) -> ties to even 0x3C00 */
        edge[5].u = 0x3F803000u;        /* 1.0 + 1.5 ULP (odd LSB=1) -> ties to even 0x3C02 */
        BYTE raw_f[6 * sizeof(float) + 3], raw_h[6 * sizeof(WORD) + 3];
        for (int i = 0; i < 6; i++) memcpy(raw_f + 1 + i * 4, &edge[i].f, 4);   /* deliberately unaligned (+1) */
        CHECK(MFConvertToFP16Array((WORD *)(raw_h + 1), (const float *)(raw_f + 1), 6) == S_OK);
        WORD eh[6];
        memcpy(eh, raw_h + 1, sizeof eh);
        CHECK(eh[0] == 0x7C00 && eh[1] == 0x0000 && eh[2] == 0x0001);
        CHECK(eh[3] == 0x0400 && eh[4] == 0x3C00 && eh[5] == 0x3C02);
        BYTE raw_out[6 * sizeof(float) + 3];
        CHECK(MFConvertFromFP16Array((float *)(raw_out + 1), (const WORD *)(raw_h + 1), 6) == S_OK);
        DWORD out0 = 0;
        memcpy(&out0, raw_out + 1, 4);
        CHECK(out0 == 0x7F800000u);
    }

    /* Verify evr.dll exports MFConvertToFP16Array / MFConvertFromFP16Array too */
    HMODULE hevr = LoadLibraryW(L"evr.dll");
    CHECK(hevr != NULL);
    if (hevr) {
        HRESULT (WINAPI *pTo)(WORD *, const float *, DWORD) = (void *)GetProcAddress(hevr, "MFConvertToFP16Array");
        HRESULT (WINAPI *pFrom)(float *, const WORD *, DWORD) = (void *)GetProcAddress(hevr, "MFConvertFromFP16Array");
        CHECK(pTo && pFrom);
        WORD h1 = 0; float f1 = 1.5f, f2 = 0.0f;
        if (pTo && pFrom) {
            CHECK(pTo(&h1, &f1, 1) == S_OK && h1 == 0x3E00);
            CHECK(pFrom(&f2, &h1, 1) == S_OK && f2 == 1.5f);
        }
        FreeLibrary(hevr);
    }

    /* 6. MFCreatePathFromURL (including >512-char URL exercising L4 reallocation branch) */
    WCHAR *path = (WCHAR *)1;
    CHECK(MFCreatePathFromURL(NULL, &path) == E_POINTER && !path);
    CHECK(MFCreatePathFromURL(L"file:///C:/foo.mp4", NULL) == E_POINTER);
    CHECK(MFCreatePathFromURL(L"file:///C:/foo%20bar/baz.mp4", &path) == S_OK && path);
    CHECK(!wcscmp(path, L"C:\\foo bar\\baz.mp4"));
    CoTaskMemFree(path); path = NULL;
    {
        WCHAR long_url[640], expect[640];
        wcscpy(long_url, L"file:///C:/");
        wcscpy(expect, L"C:\\");
        size_t up = wcslen(long_url), ep = wcslen(expect);
        for (int i = 0; i < 580; i++) {
            WCHAR c = (WCHAR)(L'a' + (i % 26));
            long_url[up++] = c;
            expect[ep++] = c;
        }
        wcscpy(long_url + up, L".mp4");
        wcscpy(expect + ep, L".mp4");
        CHECK(MFCreatePathFromURL(long_url, &path) == S_OK && path && !wcscmp(path, expect));
        CoTaskMemFree(path); path = NULL;
    }
    CHECK(FAILED(MFCreatePathFromURL(L"http://example.com/a.mp4", &path)) && !path);
}

/* ------------------------------------------------------------------ mock IDirect3DSurface9 for MFCreateDXSurfaceBuffer */
typedef struct MockD3DSurfVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetDevice)(void *, void **);
    HRESULT (WINAPI *SetPrivateData)(void *, REFGUID, const void *, DWORD, DWORD);
    HRESULT (WINAPI *GetPrivateData)(void *, REFGUID, void *, DWORD *);
    HRESULT (WINAPI *FreePrivateData)(void *, REFGUID);
    DWORD   (WINAPI *SetPriority)(void *, DWORD);
    DWORD   (WINAPI *GetPriority)(void *);
    void    (WINAPI *PreLoad)(void *);
    DWORD   (WINAPI *GetType)(void *);
    HRESULT (WINAPI *GetContainer)(void *, REFIID, void **);
    HRESULT (WINAPI *GetDesc)(void *, D3DSURFACE_DESC *);
    HRESULT (WINAPI *LockRect)(void *, D3DLOCKED_RECT *, const RECT *, DWORD);
    HRESULT (WINAPI *UnlockRect)(void *);
    HRESULT (WINAPI *GetDC)(void *, HDC *);
    HRESULT (WINAPI *ReleaseDC)(void *, HDC);
} MockD3DSurfVtbl;

typedef struct MockD3DSurf {
    const MockD3DSurfVtbl *lpVtbl;
    LONG refs;
    D3DSURFACE_DESC desc;
    INT pitch;
    BYTE pixels[256];   /* enough for 4x3 ARGB32 (pitch=32) and 4x4 IMC2/IMC4/NV11 (pitch=16) */
    int locked;
    int lock_calls;
    int unlock_calls;
} MockD3DSurf;

static const GUID IID_IDirect3DSurface9_t = { 0x0cfbaf3a, 0x9ff6, 0x429a, { 0x99, 0xb3, 0xa2, 0x79, 0x6a, 0xf8, 0xb8, 0x9b } };
static const GUID MR_BUFFER_SERVICE_t     = { 0xa562248c, 0x9ac6, 0x4ffc, { 0x9f, 0xba, 0x3a, 0xf8, 0xf8, 0xad, 0x1a, 0x4d } };
static const GUID CLSID_CColorConvertDMO_t = { 0x98230571, 0x0087, 0x4204, { 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3 } };

static HRESULT WINAPI mock_d3dsurf_qi(void *self, REFIID riid, void **out)
{
    MockD3DSurf *s = (MockD3DSurf *)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDirect3DSurface9_t)) {
        *out = self;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_d3dsurf_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3DSurf *)self)->refs); }
static ULONG WINAPI mock_d3dsurf_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD3DSurf *)self)->refs); }
static HRESULT WINAPI mock_d3dsurf_getdev(void *s, void **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mock_d3dsurf_setpd(void *s, REFGUID g, const void *d, DWORD n, DWORD f) { (void)s;(void)g;(void)d;(void)n;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI mock_d3dsurf_getpd(void *s, REFGUID g, void *d, DWORD *n) { (void)s;(void)g;(void)d;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI mock_d3dsurf_freepd(void *s, REFGUID g) { (void)s;(void)g; return E_NOTIMPL; }
static DWORD WINAPI mock_d3dsurf_setprio(void *s, DWORD p) { (void)s;(void)p; return 0; }
static DWORD WINAPI mock_d3dsurf_getprio(void *s) { (void)s; return 0; }
static void WINAPI mock_d3dsurf_preload(void *s) { (void)s; }
static DWORD WINAPI mock_d3dsurf_gettype(void *s) { (void)s; return 1; }
static HRESULT WINAPI mock_d3dsurf_getcont(void *s, REFIID r, void **o) { (void)s;(void)r; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mock_d3dsurf_getdesc(void *self, D3DSURFACE_DESC *d)
{
    if (!d) return E_POINTER;
    *d = ((MockD3DSurf *)self)->desc;
    return S_OK;
}
static HRESULT WINAPI mock_d3dsurf_lockrect(void *self, D3DLOCKED_RECT *r, const RECT *rect, DWORD flags)
{
    MockD3DSurf *s = (MockD3DSurf *)self;
    (void)rect; (void)flags;
    if (!r) return E_POINTER;
    if (s->locked) return (HRESULT)0x8876086C;   /* D3DERR_INVALIDCALL */
    s->locked = 1;
    s->lock_calls++;
    r->Pitch = s->pitch;
    r->pBits = s->pixels;
    return S_OK;
}
static HRESULT WINAPI mock_d3dsurf_unlockrect(void *self)
{
    MockD3DSurf *s = (MockD3DSurf *)self;
    if (!s->locked) return (HRESULT)0x8876086C;
    s->locked = 0;
    s->unlock_calls++;
    return S_OK;
}
static HRESULT WINAPI mock_d3dsurf_getdc(void *s, HDC *h) { (void)s; if (h) *h = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mock_d3dsurf_reldc(void *s, HDC h) { (void)s;(void)h; return E_NOTIMPL; }

static const MockD3DSurfVtbl mock_d3dsurf_vtbl = {
    mock_d3dsurf_qi, mock_d3dsurf_addref, mock_d3dsurf_release,
    mock_d3dsurf_getdev, mock_d3dsurf_setpd, mock_d3dsurf_getpd, mock_d3dsurf_freepd,
    mock_d3dsurf_setprio, mock_d3dsurf_getprio, mock_d3dsurf_preload, mock_d3dsurf_gettype,
    mock_d3dsurf_getcont, mock_d3dsurf_getdesc, mock_d3dsurf_lockrect, mock_d3dsurf_unlockrect,
    mock_d3dsurf_getdc, mock_d3dsurf_reldc
};

/* Custom IMF2DBuffer2 target for testing Copy2DTo bounds/length/negative-pitch guards */
typedef struct Mock2DDst {
    IMF2DBuffer2Vtbl *lpVtbl;
    LONG refs;
    DWORD contig_len;
    BYTE *scan0;
    LONG pitch;
    BYTE *start;
    DWORD lock_len;
    int unlocked;
} Mock2DDst;

static HRESULT WINAPI m2d_qi(IMF2DBuffer2 *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMF2DBuffer) || IsEqualIID(r, &IID_IMF2DBuffer2)) {
        *o = s; InterlockedIncrement(&((Mock2DDst *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m2d_addref(IMF2DBuffer2 *s) { return (ULONG)InterlockedIncrement(&((Mock2DDst *)s)->refs); }
static ULONG WINAPI m2d_release(IMF2DBuffer2 *s) { return (ULONG)InterlockedDecrement(&((Mock2DDst *)s)->refs); }
static HRESULT WINAPI m2d_lock2d(IMF2DBuffer2 *s, BYTE **p, LONG *pitch) { (void)s;(void)p;(void)pitch; return E_NOTIMPL; }
static HRESULT WINAPI m2d_unlock2d(IMF2DBuffer2 *s) { ((Mock2DDst *)s)->unlocked++; return S_OK; }
static HRESULT WINAPI m2d_getscan(IMF2DBuffer2 *s, BYTE **p, LONG *pitch) { (void)s;(void)p;(void)pitch; return E_NOTIMPL; }
static HRESULT WINAPI m2d_iscontig(IMF2DBuffer2 *s, BOOL *c) { (void)s; *c = FALSE; return S_OK; }
static HRESULT WINAPI m2d_getclen(IMF2DBuffer2 *s, DWORD *n) { *n = ((Mock2DDst *)s)->contig_len; return S_OK; }
static HRESULT WINAPI m2d_copyto(IMF2DBuffer2 *s, BYTE *d, DWORD n) { (void)s;(void)d;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI m2d_copyfrom(IMF2DBuffer2 *s, const BYTE *d, DWORD n) { (void)s;(void)d;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI m2d_lock2dsize(IMF2DBuffer2 *s, MF2DBuffer_LockFlags f, BYTE **scan0, LONG *pitch, BYTE **start, DWORD *len)
{
    Mock2DDst *m = (Mock2DDst *)s;
    (void)f;
    *scan0 = m->scan0; *pitch = m->pitch; *start = m->start; *len = m->lock_len;
    return S_OK;
}
static HRESULT WINAPI m2d_copy2dto(IMF2DBuffer2 *s, IMF2DBuffer2 *d) { (void)s;(void)d; return E_NOTIMPL; }
static IMF2DBuffer2Vtbl mock_2d_dst_vtbl = {
    m2d_qi, m2d_addref, m2d_release, m2d_lock2d, m2d_unlock2d, m2d_getscan,
    m2d_iscontig, m2d_getclen, m2d_copyto, m2d_copyfrom, m2d_lock2dsize, m2d_copy2dto
};

typedef struct WrapReadCb {
    IMFAsyncCallbackVtbl *lpVtbl;
    LONG refs;
    HANDLE ev;
    IMFAsyncResult *res;
} WrapReadCb;

static HRESULT WINAPI wrap_cb_qi(IMFAsyncCallback *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncCallback)) {
        *out = self; IMFAsyncCallback_AddRef(self); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wrap_cb_addref(IMFAsyncCallback *self) { return (ULONG)InterlockedIncrement(&((WrapReadCb *)self)->refs); }
static ULONG WINAPI wrap_cb_release(IMFAsyncCallback *self) { return (ULONG)InterlockedDecrement(&((WrapReadCb *)self)->refs); }
static HRESULT WINAPI wrap_cb_params(IMFAsyncCallback *self, DWORD *f, DWORD *q) { (void)self; *f = 0; *q = MFASYNC_CALLBACK_QUEUE_STANDARD; return S_OK; }
static HRESULT WINAPI wrap_cb_invoke(IMFAsyncCallback *self, IMFAsyncResult *r)
{
    WrapReadCb *c = (WrapReadCb *)self;
    c->res = r;
    IMFAsyncResult_AddRef(r);
    SetEvent(c->ev);
    return S_OK;
}
static IMFAsyncCallbackVtbl wrap_cb_vtbl = { wrap_cb_qi, wrap_cb_addref, wrap_cb_release, wrap_cb_params, wrap_cb_invoke };

/* Minimal mock IMFTransform + IMFShutdown + IClassFactory for testing MFCreateTransformActivate
 * via CoRegisterClassObject (independent of FFmpeg availability on i386/x64). */
typedef struct MockMftShutdownVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Shutdown)(void *);
    HRESULT (WINAPI *GetShutdownStatus)(void *, DWORD *);
} MockMftShutdownVtbl;

typedef struct MockMft {
    const void *lpVtbl;
    const MockMftShutdownVtbl *sd_vtbl;
    LONG refs;
    LONG *shutdowns;
    LONG *destroyed;
} MockMft;

static const GUID CLSID_MockActivateMFT_t = { 0x778899aa, 0xbbcc, 0xddee, { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 } };
static const GUID IID_IMFShutdown_t       = { 0x97ec2ea4, 0x0e42, 0x4937, { 0x97, 0xac, 0x9d, 0x6d, 0x32, 0x88, 0x24, 0xe1 } };

static HRESULT WINAPI mock_mft_qi(void *self, REFIID riid, void **out)
{
    MockMft *m = (MockMft *)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFTransform)) {
        *out = &m->lpVtbl; InterlockedIncrement(&m->refs); return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMFShutdown_t)) {
        *out = &m->sd_vtbl; InterlockedIncrement(&m->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mock_mft_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockMft *)self)->refs); }
static ULONG WINAPI mock_mft_release(void *self)
{
    MockMft *m = (MockMft *)self;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (!r) { if (m->destroyed) InterlockedIncrement(m->destroyed); free(m); }
    return r;
}
static HRESULT WINAPI mock_mft_sd_qi(void *self, REFIID riid, void **out)
{
    MockMft *m = (MockMft *)((BYTE *)self - offsetof(MockMft, sd_vtbl));
    return mock_mft_qi(m, riid, out);
}
static ULONG WINAPI mock_mft_sd_addref(void *self)
{
    MockMft *m = (MockMft *)((BYTE *)self - offsetof(MockMft, sd_vtbl));
    return mock_mft_addref(m);
}
static ULONG WINAPI mock_mft_sd_release(void *self)
{
    MockMft *m = (MockMft *)((BYTE *)self - offsetof(MockMft, sd_vtbl));
    return mock_mft_release(m);
}
static HRESULT WINAPI mock_mft_sd_shutdown(void *self)
{
    MockMft *m = (MockMft *)((BYTE *)self - offsetof(MockMft, sd_vtbl));
    if (m->shutdowns) InterlockedIncrement(m->shutdowns);
    return S_OK;
}
static HRESULT WINAPI mock_mft_sd_status(void *self, DWORD *st) { (void)self; if (st) *st = 1; return S_OK; }

static const void *mock_mft_vtbl_slots[3] = { (void *)mock_mft_qi, (void *)mock_mft_addref, (void *)mock_mft_release };
static const MockMftShutdownVtbl mock_mft_sd_vtbl = {
    mock_mft_sd_qi, mock_mft_sd_addref, mock_mft_sd_release, mock_mft_sd_shutdown, mock_mft_sd_status
};

typedef struct MockMftFactory {
    IClassFactoryVtbl *lpVtbl;
    LONG refs;
    LONG shutdowns;
    LONG destroyed;
} MockMftFactory;

static HRESULT WINAPI mock_cf_qi(IClassFactory *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *out = self; IClassFactory_AddRef(self); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mock_cf_addref(IClassFactory *self) { return (ULONG)InterlockedIncrement(&((MockMftFactory *)self)->refs); }
static ULONG WINAPI mock_cf_release(IClassFactory *self) { return (ULONG)InterlockedDecrement(&((MockMftFactory *)self)->refs); }
static HRESULT WINAPI mock_cf_create(IClassFactory *self, IUnknown *outer, REFIID riid, void **out)
{
    MockMftFactory *f = (MockMftFactory *)self;
    if (outer) return CLASS_E_NOAGGREGATION;
    MockMft *m = (MockMft *)calloc(1, sizeof *m);
    if (!m) return E_OUTOFMEMORY;
    m->lpVtbl = mock_mft_vtbl_slots;
    m->sd_vtbl = &mock_mft_sd_vtbl;
    m->refs = 1;
    m->shutdowns = &f->shutdowns;
    m->destroyed = &f->destroyed;
    HRESULT hr = mock_mft_qi(m, riid, out);
    mock_mft_release(m);
    return hr;
}
static HRESULT WINAPI mock_cf_lock(IClassFactory *self, BOOL lock) { (void)self; (void)lock; return S_OK; }
static IClassFactoryVtbl mock_cf_vtbl = { mock_cf_qi, mock_cf_addref, mock_cf_release, mock_cf_create, mock_cf_lock };

static void test_mfplat_parity(void)
{
    HMODULE hmfp = GetModuleHandleW(L"mfplat.dll");
    HMODULE hevr = LoadLibraryW(L"evr.dll");
    CHECK(hmfp != NULL && hevr != NULL);
    if (!hmfp || !hevr) { if (hevr) FreeLibrary(hevr); return; }

    /* 1. CreatePropertyStore */
    {
        HRESULT (WINAPI *pCreatePropertyStore)(IPropertyStore **) = (void *)GetProcAddress(hmfp, "CreatePropertyStore");
        CHECK(pCreatePropertyStore != NULL);
        if (pCreatePropertyStore) {
            IPropertyStore *ps1 = NULL, *ps2 = NULL;
            CHECK(pCreatePropertyStore(NULL) == E_INVALIDARG);
            CHECK(pCreatePropertyStore(&ps1) == S_OK && ps1);
            CHECK(pCreatePropertyStore(&ps2) == S_OK && ps2 && ps2 != ps1);
            DWORD count = 99;
            CHECK(IPropertyStore_GetCount(ps1, &count) == S_OK && count == 0);
            PROPERTYKEY pk = { test_key, 7 }, got_pk = { 0 };
            PROPVARIANT pv, got;
            PropVariantInit(&pv); PropVariantInit(&got);
            pv.vt = VT_UI4; pv.ulVal = 0x12345678;
            CHECK(IPropertyStore_SetValue(ps1, &pk, &pv) == S_OK);
            CHECK(IPropertyStore_GetCount(ps1, &count) == S_OK && count == 1);
            CHECK(IPropertyStore_GetAt(ps1, 0, &got_pk) == S_OK && IsEqualGUID(&got_pk.fmtid, &test_key) && got_pk.pid == 7);
            CHECK(IPropertyStore_GetValue(ps1, &pk, &got) == S_OK && got.vt == VT_UI4 && got.ulVal == 0x12345678);
            PropVariantClear(&got);
            CHECK(IPropertyStore_Release(ps2) == 0);
            CHECK(IPropertyStore_Release(ps1) == 0);
        }
    }

    /* 2. MFCreateMFByteStreamOnStreamEx */
    {
        HRESULT (WINAPI *pOnStreamEx)(IUnknown *, IMFByteStream **) = (void *)GetProcAddress(hmfp, "MFCreateMFByteStreamOnStreamEx");
        CHECK(pOnStreamEx != NULL);
        if (pOnStreamEx) {
            IMFByteStream *bs = (IMFByteStream *)1;
            CHECK(pOnStreamEx(NULL, &bs) == E_INVALIDARG && !bs);
            IStream *st = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK && st);
            CHECK(pOnStreamEx((IUnknown *)st, NULL) == E_POINTER);
            /* Non-IStream IUnknown rejected with E_NOINTERFACE */
            IMFAttributes *attr = NULL;
            CHECK(MFCreateAttributes(&attr, 1) == S_OK && attr);
            bs = (IMFByteStream *)1;
            CHECK(pOnStreamEx((IUnknown *)attr, &bs) == E_NOINTERFACE && !bs);
            IMFAttributes_Release(attr);
            /* Real IStream succeeds and reads/seeks properly */
            ULONG wr = 0, rd = 0;
            CHECK(IStream_Write(st, "hello world", 11, &wr) == S_OK && wr == 11);
            CHECK(pOnStreamEx((IUnknown *)st, &bs) == S_OK && bs);
            QWORD len = 0, pos = 99;
            BYTE buf[16] = { 0 };
            BOOL eos = TRUE;
            CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len == 11);
            CHECK(IMFByteStream_Read(bs, buf, 5, &rd) == S_OK && rd == 5 && !memcmp(buf, "hello", 5));
            CHECK(IMFByteStream_IsEndOfStream(bs, &eos) == S_OK && !eos);
            CHECK(IMFByteStream_Seek(bs, msoCurrent, 1, 0, &pos) == S_OK && pos == 6);
            CHECK(IMFByteStream_Read(bs, buf, 5, &rd) == S_OK && rd == 5 && !memcmp(buf, "world", 5));
            CHECK(IMFByteStream_IsEndOfStream(bs, &eos) == S_OK && eos);
            CHECK(IMFByteStream_Release(bs) == 0);
            CHECK(IStream_Release(st) == 0);
        }
    }

    /* 3. MFCreateMFByteStreamWrapper */
    {
        HRESULT (WINAPI *pWrapper)(IMFByteStream *, IMFByteStream **) = (void *)GetProcAddress(hmfp, "MFCreateMFByteStreamWrapper");
        HRESULT (WINAPI *pOnStream)(IStream *, IMFByteStream **) = (void *)GetProcAddress(hmfp, "MFCreateMFByteStreamOnStream");
        CHECK(pWrapper != NULL && pOnStream != NULL);
        if (pWrapper && pOnStream) {
            IMFByteStream *bs = NULL, *w = (IMFByteStream *)1;
            CHECK(pWrapper(NULL, &w) == E_INVALIDARG && !w);
            IStream *st = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK && st);
            ULONG wr = 0, rd = 0;
            CHECK(IStream_Write(st, "0123456789abcdef", 16, &wr) == S_OK && wr == 16);
            CHECK(pOnStream(st, &bs) == S_OK && bs);
            CHECK(pWrapper(bs, NULL) == E_POINTER);
            CHECK(pWrapper(bs, &w) == S_OK && w && w != bs);

            DWORD caps = 0; QWORD len = 0, pos = 0; BYTE buf[16] = { 0 }; BOOL eos = TRUE;
            CHECK(IMFByteStream_GetCapabilities(w, &caps) == S_OK && (caps & (MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE)));
            CHECK(IMFByteStream_GetLength(w, &len) == S_OK && len == 16);
            CHECK(IMFByteStream_Seek(w, msoBegin, 4, 0, &pos) == S_OK && pos == 4);
            CHECK(IMFByteStream_GetCurrentPosition(w, &pos) == S_OK && pos == 4);
            CHECK(IMFByteStream_Read(w, buf, 4, &rd) == S_OK && rd == 4 && !memcmp(buf, "4567", 4));

            /* Async BeginRead / EndRead through wrapper */
            WrapReadCb cb = { &wrap_cb_vtbl, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL };
            CHECK(IMFByteStream_BeginRead(w, buf, 4, (IMFAsyncCallback *)&cb, NULL) == S_OK);
            CHECK(WaitForSingleObject(cb.ev, 5000) == WAIT_OBJECT_0 && cb.res);
            rd = 0;
            CHECK(IMFByteStream_EndRead(w, cb.res, &rd) == S_OK && rd == 4 && !memcmp(buf, "89ab", 4));
            IMFAsyncResult_Release(cb.res);
            for (int wi = 0; wi < 200 && InterlockedCompareExchange(&cb.refs, 0, 0) != 1; wi++) Sleep(10);
            CloseHandle(cb.ev);

            /* Write, Flush, SetCurrentPosition, SetLength */
            CHECK(IMFByteStream_Write(w, (const BYTE *)"XY", 2, &wr) == S_OK && wr == 2);
            CHECK(IMFByteStream_Flush(w) == S_OK);
            CHECK(IMFByteStream_SetCurrentPosition(w, 12) == S_OK);
            CHECK(IMFByteStream_Read(w, buf, 2, &rd) == S_OK && rd == 2 && !memcmp(buf, "XY", 2));
            CHECK(IMFByteStream_SetLength(w, 14) == S_OK);
            CHECK(IMFByteStream_GetLength(w, &len) == S_OK && len == 14);
            CHECK(IMFByteStream_IsEndOfStream(w, &eos) == S_OK && eos);

            /* IMFAttributes forwarded through wrapper with proper COM identity */
            IMFAttributes *wa = NULL, *ba = NULL;
            IUnknown *u1 = NULL, *u2 = NULL;
            CHECK(IMFByteStream_QueryInterface(w, &IID_IMFAttributes, (void **)&wa) == S_OK && wa);
            CHECK(IMFAttributes_QueryInterface(wa, &IID_IUnknown, (void **)&u1) == S_OK);
            CHECK(IMFByteStream_QueryInterface(w, &IID_IUnknown, (void **)&u2) == S_OK && u1 == u2);
            IUnknown_Release(u1); IUnknown_Release(u2);
            CHECK(IMFAttributes_SetUINT32(wa, &test_key, 99) == S_OK);
            CHECK(IMFByteStream_QueryInterface(bs, &IID_IMFAttributes, (void **)&ba) == S_OK && ba);
            UINT32 av = 0;
            CHECK(IMFAttributes_GetUINT32(ba, &test_key, &av) == S_OK && av == 99);
            IMFAttributes_Release(ba); IMFAttributes_Release(wa);

            /* Close() closes ONLY wrapper, leaves underlying stream open and seekable */
            CHECK(IMFByteStream_Close(w) == S_OK);
            CHECK(IMFByteStream_GetCapabilities(w, &caps) == MF_E_INVALIDREQUEST);
            CHECK(IMFByteStream_GetLength(w, &len) == MF_E_INVALIDREQUEST);
            CHECK(IMFByteStream_SetLength(w, 10) == MF_E_INVALIDREQUEST);
            CHECK(IMFByteStream_GetCurrentPosition(w, &pos) == MF_E_INVALIDREQUEST);
            CHECK(IMFByteStream_SetCurrentPosition(w, 0) == MF_E_INVALIDREQUEST);
            CHECK(IMFByteStream_IsEndOfStream(w, &eos) == MF_E_INVALIDREQUEST);
            CHECK(IMFByteStream_Read(w, buf, 4, &rd) == MF_E_INVALIDREQUEST);
            CHECK(IMFByteStream_Write(w, (const BYTE *)"ab", 2, &wr) == MF_E_INVALIDREQUEST);
            CHECK(IMFByteStream_Seek(w, msoBegin, 0, 0, &pos) == MF_E_INVALIDREQUEST);
            CHECK(IMFByteStream_Flush(w) == MF_E_INVALIDREQUEST);

            CHECK(IMFByteStream_Seek(bs, msoBegin, 0, 0, &pos) == S_OK && pos == 0);
            CHECK(IMFByteStream_Read(bs, buf, 4, &rd) == S_OK && rd == 4 && !memcmp(buf, "0123", 4));

            CHECK(IMFByteStream_Release(w) == 0);
            CHECK(IMFByteStream_Release(bs) == 0);
            CHECK(IStream_Release(st) == 0);
        }
    }

    /* 4. MFCreateMediaTypeFromRepresentation */
    {
        HRESULT (WINAPI *pFromRepr)(GUID, LPVOID, IMFMediaType **) = (void *)GetProcAddress(hmfp, "MFCreateMediaTypeFromRepresentation");
        CHECK(pFromRepr != NULL);
        if (pFromRepr) {
            IMFMediaType *mt = (IMFMediaType *)1;
            AM_MEDIA_TYPE amt = { 0 };
            CHECK(pFromRepr(null_guid, &amt, &mt) == MF_E_UNSUPPORTED_REPRESENTATION && !mt);
            mt = (IMFMediaType *)1;
            CHECK(pFromRepr(AM_MEDIA_TYPE_REPRESENTATION, NULL, &mt) == E_INVALIDARG && !mt);
            CHECK(pFromRepr(AM_MEDIA_TYPE_REPRESENTATION, &amt, NULL) == E_INVALIDARG);

            /* AM_MEDIA_TYPE_REPRESENTATION (video) */
            VIDEOINFOHEADER vih = { 0 };
            vih.bmiHeader.biSize = sizeof vih.bmiHeader;
            vih.bmiHeader.biWidth = 32; vih.bmiHeader.biHeight = 16; vih.bmiHeader.biBitCount = 24;
            amt.majortype = MEDIATYPE_Video; amt.subtype = MEDIASUBTYPE_RGB24; amt.formattype = FORMAT_VideoInfo;
            amt.cbFormat = sizeof vih; amt.pbFormat = (BYTE *)&vih;
            CHECK(pFromRepr(AM_MEDIA_TYPE_REPRESENTATION, &amt, &mt) == S_OK && mt);
            GUID g; UINT64 fs = 0; UINT32 rate = 0, ch = 0;
            CHECK(IMFMediaType_GetGUID(mt, &MF_MT_MAJOR_TYPE, &g) == S_OK && IsEqualGUID(&g, &MFMediaType_Video));
            CHECK(IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFVideoFormat_RGB24));
            CHECK(IMFMediaType_GetUINT64(mt, &MF_MT_FRAME_SIZE, &fs) == S_OK && fs == ((UINT64)32 << 32 | 16));
            CHECK(IMFMediaType_Release(mt) == 0);

            /* FORMAT_VideoInfo directly (RGB32 + FourCC NV12) */
            vih.bmiHeader.biWidth = 64; vih.bmiHeader.biHeight = 32; vih.bmiHeader.biBitCount = 32;
            CHECK(pFromRepr(FORMAT_VideoInfo, &vih, &mt) == S_OK && mt);
            CHECK(IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFVideoFormat_RGB32));
            CHECK(IMFMediaType_GetUINT64(mt, &MF_MT_FRAME_SIZE, &fs) == S_OK && fs == ((UINT64)64 << 32 | 32));
            CHECK(IMFMediaType_Release(mt) == 0);

            vih.bmiHeader.biCompression = MAKEFOURCC('N','V','1','2'); vih.bmiHeader.biBitCount = 12;
            CHECK(pFromRepr(FORMAT_VideoInfo, &vih, &mt) == S_OK && mt);
            CHECK(IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFVideoFormat_NV12));
            CHECK(IMFMediaType_Release(mt) == 0);

            /* FORMAT_VideoInfo2 directly */
            VIDEOINFOHEADER2 vih2 = { 0 };
            vih2.bmiHeader.biSize = sizeof vih2.bmiHeader;
            vih2.bmiHeader.biWidth = 80; vih2.bmiHeader.biHeight = 60; vih2.bmiHeader.biBitCount = 24;
            CHECK(pFromRepr(FORMAT_VideoInfo2, &vih2, &mt) == S_OK && mt);
            CHECK(IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFVideoFormat_RGB24));
            CHECK(IMFMediaType_GetUINT64(mt, &MF_MT_FRAME_SIZE, &fs) == S_OK && fs == ((UINT64)80 << 32 | 60));
            CHECK(IMFMediaType_Release(mt) == 0);

            /* FORMAT_WaveFormatEx directly (including unaligned PCM & IEEE_FLOAT buffers) */
            WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
            BYTE unaligned_wfx[sizeof(WAVEFORMATEX) + 3];
            memcpy(unaligned_wfx + 1, &wfx, sizeof wfx);
            CHECK(pFromRepr(FORMAT_WaveFormatEx, unaligned_wfx + 1, &mt) == S_OK && mt);
            CHECK(IMFMediaType_GetGUID(mt, &MF_MT_MAJOR_TYPE, &g) == S_OK && IsEqualGUID(&g, &MFMediaType_Audio));
            CHECK(IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFAudioFormat_PCM));
            CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate) == S_OK && rate == 44100);
            CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, &ch) == S_OK && ch == 2);
            CHECK(IMFMediaType_Release(mt) == 0);

            WAVEFORMATEX wfx_flt = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 384000, 8, 32, 0 };
            memcpy(unaligned_wfx + 1, &wfx_flt, sizeof wfx_flt);
            CHECK(pFromRepr(FORMAT_WaveFormatEx, unaligned_wfx + 1, &mt) == S_OK && mt);
            CHECK(IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFAudioFormat_Float));
            CHECK(IMFMediaType_Release(mt) == 0);

            /* FORMAT_MFVideoFormat directly at unaligned (+1) offset + invalid size bounds */
            {
                static const GUID FORMAT_MFVideoFormat_t = { 0xaed4ab2d, 0x7326, 0x43cb, { 0x94, 0x64, 0xc8, 0x79, 0xca, 0xb9, 0xc4, 0x3d } };
                MFVIDEOFORMAT vf = { 0 };
                vf.dwSize = sizeof vf;
                vf.videoInfo.dwWidth = 40; vf.videoInfo.dwHeight = 20;
                vf.guidFormat = MFVideoFormat_ARGB32;
                vf.surfaceInfo.Format = D3DFMT_A8R8G8B8;
                BYTE unaligned_vf[sizeof(MFVIDEOFORMAT) + 3];
                memcpy(unaligned_vf + 1, &vf, sizeof vf);
                CHECK(pFromRepr(FORMAT_MFVideoFormat_t, unaligned_vf + 1, &mt) == S_OK && mt);
                CHECK(IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFVideoFormat_ARGB32));
                CHECK(IMFMediaType_GetUINT64(mt, &MF_MT_FRAME_SIZE, &fs) == S_OK && fs == ((UINT64)40 << 32 | 20));
                CHECK(IMFMediaType_Release(mt) == 0);
                vf.dwSize = 8;
                mt = (IMFMediaType *)1;
                CHECK(pFromRepr(FORMAT_MFVideoFormat_t, &vf, &mt) == E_INVALIDARG && !mt);
                vf.dwSize = 0x10000000u;
                mt = (IMFMediaType *)1;
                CHECK(pFromRepr(FORMAT_MFVideoFormat_t, &vf, &mt) == E_INVALIDARG && !mt);
            }
        }
    }

    /* 5. MFCreateTransformActivate */
    {
        HRESULT (WINAPI *pCreateAct)(IMFActivate **) = (void *)GetProcAddress(hmfp, "MFCreateTransformActivate");
        CHECK(pCreateAct != NULL);
        if (pCreateAct) {
            IMFActivate *act = NULL;
            CHECK(pCreateAct(NULL) == E_POINTER);
            CHECK(pCreateAct(&act) == S_OK && act);
            UINT32 n = 99;
            CHECK(IMFActivate_GetCount(act, &n) == S_OK && n == 0);
            IMFTransform *t1 = (IMFTransform *)1, *t2 = NULL;
            CHECK(IMFActivate_ActivateObject(act, &IID_IMFTransform, (void **)&t1) == MF_E_ATTRIBUTENOTFOUND && !t1);
            CHECK(IMFActivate_ActivateObject(act, &IID_IMFTransform, NULL) == E_POINTER);
            /* Unknown CLSID fails cleanly */
            CHECK(IMFActivate_SetGUID(act, &MFT_TRANSFORM_CLSID_Attribute, &test_key) == S_OK);
            t1 = (IMFTransform *)1;
            CHECK(FAILED(IMFActivate_ActivateObject(act, &IID_IMFTransform, (void **)&t1)) && !t1);
            /* Registered COM class activates, caches, calls IMFShutdown on ShutdownObject, and skips it on DetachObject */
            MockMftFactory cf = { &mock_cf_vtbl, 1, 0, 0 };
            DWORD cookie = 0;
            CoInitializeEx(NULL, COINIT_MULTITHREADED);
            CHECK(CoRegisterClassObject(&CLSID_MockActivateMFT_t, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie) == S_OK);
            CHECK(IMFActivate_SetGUID(act, &MFT_TRANSFORM_CLSID_Attribute, &CLSID_MockActivateMFT_t) == S_OK);
            CHECK(IMFActivate_ActivateObject(act, &IID_IMFTransform, (void **)&t1) == S_OK && t1);
            CHECK(IMFActivate_ActivateObject(act, &IID_IMFTransform, (void **)&t2) == S_OK && t2 == t1);
            if (t2) IMFTransform_Release(t2);
            CHECK(IMFActivate_ShutdownObject(act) == S_OK && cf.shutdowns == 1);
            if (t1) CHECK(IMFTransform_Release(t1) == 0);
            CHECK(cf.destroyed == 1);
            /* Re-activate creates fresh instance; DetachObject releases activate's ref without Shutdown */
            t1 = NULL;
            CHECK(IMFActivate_ActivateObject(act, &IID_IMFTransform, (void **)&t1) == S_OK && t1);
            CHECK(IMFActivate_DetachObject(act) == S_OK && cf.shutdowns == 1);
            if (t1) CHECK(IMFTransform_Release(t1) == 0);
            CHECK(cf.destroyed == 2);
            CoRevokeClassObject(cookie);
            /* Also test builtin MFT CLSID activation when FFmpeg is present */
            CHECK(IMFActivate_SetGUID(act, &MFT_TRANSFORM_CLSID_Attribute, &CLSID_CColorConvertDMO_t) == S_OK);
            t1 = NULL;
            if (IMFActivate_ActivateObject(act, &IID_IMFTransform, (void **)&t1) == S_OK && t1) {
                CHECK(IMFActivate_ShutdownObject(act) == S_OK);
                CHECK(IMFTransform_Release(t1) == 0);
            }
            CHECK(IMFActivate_Release(act) == 0);
        }
    }

    /* 6. MFGetPluginControl */
    {
        HRESULT (WINAPI *pGetPC)(IMFPluginControl **) = (void *)GetProcAddress(hmfp, "MFGetPluginControl");
        CHECK(pGetPC != NULL);
        if (pGetPC) {
            IMFPluginControl *pc1 = NULL, *pc2 = NULL;
            CHECK(pGetPC(NULL) == E_POINTER);
            CHECK(pGetPC(&pc1) == S_OK && pc1);
            CHECK(pGetPC(&pc2) == S_OK && pc2);

            CLSID clsid = { 0 }; WCHAR *sel = NULL;
            /* Misuse / invalid args */
            CHECK(IMFPluginControl_GetPreferredClsid(pc1, MF_Plugin_Type_MFT, L".xyz", NULL) == E_POINTER);
            CHECK(IMFPluginControl_GetPreferredClsid(pc1, 99, L".xyz", &clsid) == E_INVALIDARG);
            CHECK(IMFPluginControl_SetPreferredClsid(pc1, 99, L".xyz", &test_key) == E_INVALIDARG);
            CHECK(IMFPluginControl_SetPreferredClsid(pc1, MF_Plugin_Type_MFT, L"", &test_key) == E_INVALIDARG);
            CHECK(IMFPluginControl_IsDisabled(pc1, 99, &test_key) == E_INVALIDARG);
            CHECK(IMFPluginControl_SetDisabled(pc1, 99, &test_key, TRUE) == E_INVALIDARG);

            /* Preferred CLSID roundtrip + process-wide visibility + case-insensitivity + removal */
            CHECK(IMFPluginControl_GetPreferredClsid(pc1, MF_Plugin_Type_MediaSource, L".xyz", &clsid) == MF_E_NOT_FOUND);
            CHECK(IMFPluginControl_SetPreferredClsid(pc1, MF_Plugin_Type_MediaSource, L".xyz", &test_key) == S_OK);
            CHECK(IMFPluginControl_GetPreferredClsid(pc2, MF_Plugin_Type_MediaSource, L".XYZ", &clsid) == S_OK && IsEqualGUID(&clsid, &test_key));
            CHECK(IMFPluginControl_GetPreferredClsidByIndex(pc2, MF_Plugin_Type_MediaSource, 0, &sel, &clsid) == S_OK && sel && !wcscmp(sel, L".xyz") && IsEqualGUID(&clsid, &test_key));
            CoTaskMemFree(sel); sel = NULL;
            CHECK(IMFPluginControl_GetPreferredClsidByIndex(pc2, MF_Plugin_Type_MediaSource, 1, &sel, &clsid) == HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS) && !sel);
            CHECK(IMFPluginControl_SetPreferredClsid(pc1, MF_Plugin_Type_MediaSource, L".XYZ", &test_key2) == S_OK);
            CHECK(IMFPluginControl_GetPreferredClsid(pc2, MF_Plugin_Type_MediaSource, L".xyz", &clsid) == S_OK && IsEqualGUID(&clsid, &test_key2));
            CHECK(IMFPluginControl_SetPreferredClsid(pc1, MF_Plugin_Type_MediaSource, L".xyz", NULL) == S_OK);
            CHECK(IMFPluginControl_GetPreferredClsid(pc1, MF_Plugin_Type_MediaSource, L".xyz", &clsid) == MF_E_NOT_FOUND);

            /* Disabled CLSID roundtrip + MFTEnumEx filtering */
            CHECK(IMFPluginControl_IsDisabled(pc1, MF_Plugin_Type_MFT, &CLSID_CColorConvertDMO_t) == MF_E_NOT_FOUND);
            CHECK(IMFPluginControl_SetDisabled(pc1, MF_Plugin_Type_MFT, &CLSID_CColorConvertDMO_t, TRUE) == S_OK);
            CHECK(IMFPluginControl_IsDisabled(pc2, MF_Plugin_Type_MFT, &CLSID_CColorConvertDMO_t) == S_OK);
            CHECK(IMFPluginControl_GetDisabledByIndex(pc2, MF_Plugin_Type_MFT, 0, &clsid) == S_OK && IsEqualGUID(&clsid, &CLSID_CColorConvertDMO_t));
            CHECK(IMFPluginControl_GetDisabledByIndex(pc2, MF_Plugin_Type_MFT, 1, &clsid) == HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS));
            IMFActivate **acts = NULL; UINT32 cnt = 0;
            BOOL found_cc = FALSE;
            CHECK(MFTEnumEx(MFT_CATEGORY_VIDEO_EFFECT, MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER, NULL, NULL, &acts, &cnt) == S_OK);
            for (UINT32 i = 0; i < cnt; i++) {
                GUID g = { 0 };
                if (IMFActivate_GetGUID(acts[i], &MFT_TRANSFORM_CLSID_Attribute, &g) == S_OK && IsEqualGUID(&g, &CLSID_CColorConvertDMO_t)) found_cc = TRUE;
                IMFActivate_Release(acts[i]);
            }
            if (acts) CoTaskMemFree(acts);
            CHECK(!found_cc);
            /* Re-enable and verify restored */
            CHECK(IMFPluginControl_SetDisabled(pc1, MF_Plugin_Type_MFT, &CLSID_CColorConvertDMO_t, FALSE) == S_OK);
            CHECK(IMFPluginControl_IsDisabled(pc1, MF_Plugin_Type_MFT, &CLSID_CColorConvertDMO_t) == MF_E_NOT_FOUND);
            acts = NULL; cnt = 0; found_cc = FALSE;
            CHECK(MFTEnumEx(MFT_CATEGORY_VIDEO_EFFECT, MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER, NULL, NULL, &acts, &cnt) == S_OK);
            for (UINT32 i = 0; i < cnt; i++) {
                GUID g = { 0 };
                if (IMFActivate_GetGUID(acts[i], &MFT_TRANSFORM_CLSID_Attribute, &g) == S_OK && IsEqualGUID(&g, &CLSID_CColorConvertDMO_t)) found_cc = TRUE;
                IMFActivate_Release(acts[i]);
            }
            if (acts) CoTaskMemFree(acts);
            CHECK(found_cc);

            CHECK(IMFPluginControl_Release(pc2) == 0);
            CHECK(IMFPluginControl_Release(pc1) == 0);
        }
    }

    /* 7. MFCreateDXSurfaceBuffer (both mfplat.dll and evr.dll) */
    {
        HRESULT (WINAPI *pDxBufMf)(REFIID, IUnknown *, BOOL, IMFMediaBuffer **) = (void *)GetProcAddress(hmfp, "MFCreateDXSurfaceBuffer");
        HRESULT (WINAPI *pDxBufEvr)(REFIID, IUnknown *, BOOL, IMFMediaBuffer **) = (void *)GetProcAddress(hevr, "MFCreateDXSurfaceBuffer");
        CHECK(pDxBufMf != NULL && pDxBufEvr != NULL);
        if (pDxBufMf && pDxBufEvr) {
            MockD3DSurf surf;
            memset(&surf, 0, sizeof surf);
            surf.lpVtbl = &mock_d3dsurf_vtbl;
            surf.refs = 1;
            surf.desc.Format = D3DFMT_A8R8G8B8;
            surf.desc.Width = 4;
            surf.desc.Height = 3;
            surf.pitch = 32;   /* 16 bytes pixel data + 16 bytes row padding */
            memset(surf.pixels + 0 * 32, 0x11, 16);
            memset(surf.pixels + 1 * 32, 0x22, 16);
            memset(surf.pixels + 2 * 32, 0x33, 16);

            IMFMediaBuffer *buf = (IMFMediaBuffer *)1;
            CHECK(pDxBufMf(&IID_IDirect3DSurface9_t, (IUnknown *)&surf, FALSE, NULL) == E_POINTER);
            CHECK(pDxBufMf(NULL, (IUnknown *)&surf, FALSE, &buf) == E_INVALIDARG && !buf);
            buf = (IMFMediaBuffer *)1;
            CHECK(pDxBufMf(&IID_IDirect3DSurface9_t, NULL, FALSE, &buf) == E_INVALIDARG && !buf);
            buf = (IMFMediaBuffer *)1;
            CHECK(pDxBufMf(&IID_IUnknown, (IUnknown *)&surf, FALSE, &buf) == E_INVALIDARG && !buf);
            IMFAttributes *not_surf = NULL;
            CHECK(MFCreateAttributes(&not_surf, 1) == S_OK);
            buf = (IMFMediaBuffer *)1;
            CHECK(pDxBufMf(&IID_IDirect3DSurface9_t, (IUnknown *)not_surf, FALSE, &buf) == E_NOINTERFACE && !buf);
            IMFAttributes_Release(not_surf);

            /* Top-down via mfplat */
            CHECK(pDxBufMf(&IID_IDirect3DSurface9_t, (IUnknown *)&surf, FALSE, &buf) == S_OK && buf && surf.refs == 2);
            DWORD maxl = 0, curl = 99;
            CHECK(IMFMediaBuffer_GetMaxLength(buf, &maxl) == S_OK && maxl == 48);
            CHECK(IMFMediaBuffer_GetCurrentLength(buf, &curl) == S_OK && curl == 0);
            CHECK(IMFMediaBuffer_SetCurrentLength(buf, 96) == S_OK);
            CHECK(IMFMediaBuffer_GetCurrentLength(buf, &curl) == S_OK && curl == 96);

            /* IMFGetService(MR_BUFFER_SERVICE) returns the underlying surface */
            IMFGetService *gs = NULL; void *got_surf = NULL;
            CHECK(IMFMediaBuffer_QueryInterface(buf, &IID_IMFGetService, (void **)&gs) == S_OK && gs);
            CHECK(IMFGetService_GetService(gs, &MR_BUFFER_SERVICE_t, &IID_IDirect3DSurface9_t, &got_surf) == S_OK && got_surf == &surf);
            mock_d3dsurf_release(got_surf);
            got_surf = (void *)1;
            CHECK(IMFGetService_GetService(gs, &test_key, &IID_IDirect3DSurface9_t, &got_surf) == MF_E_UNSUPPORTED_SERVICE && !got_surf);
            IMFGetService_Release(gs);

            /* 1D Lock fails if surface is already locked externally */
            D3DLOCKED_RECT ext_rect = { 0 };
            CHECK(mock_d3dsurf_lockrect(&surf, &ext_rect, NULL, 0) == S_OK);
            BYTE *p = NULL; DWORD lmax = 0, lcur = 0;
            CHECK(IMFMediaBuffer_Lock(buf, &p, &lmax, &lcur) == (HRESULT)0x8876086C);
            CHECK(mock_d3dsurf_unlockrect(&surf) == S_OK);

            /* 1D Lock copies top-down, leaves surface unlocked while locked, Unlock writes back */
            CHECK(IMFMediaBuffer_Lock(buf, &p, &lmax, &lcur) == S_OK && p && lmax == 48 && lcur == 48 && !surf.locked);
            CHECK(p[0] == 0x11 && p[16] == 0x22 && p[32] == 0x33);
            p[16] = 0x77;
            CHECK(IMFMediaBuffer_Unlock(buf) == S_OK && surf.pixels[1 * 32] == 0x77 && !surf.locked);
            CHECK(IMFMediaBuffer_Unlock(buf) == HRESULT_FROM_WIN32(ERROR_WAS_UNLOCKED));

            /* IMF2DBuffer / IMF2DBuffer2 */
            IMF2DBuffer2 *b2d = NULL;
            CHECK(IMFMediaBuffer_QueryInterface(buf, &IID_IMF2DBuffer2, (void **)&b2d) == S_OK && b2d);
            BOOL contig = TRUE; DWORD clen = 0; LONG pitch = 0; BYTE *scan0 = NULL, *bstart = NULL; DWORD blen = 0;
            CHECK(IMF2DBuffer2_IsContiguousFormat(b2d, &contig) == S_OK && !contig);
            CHECK(IMF2DBuffer2_GetContiguousLength(b2d, &clen) == S_OK && clen == 48);
            CHECK(IMF2DBuffer2_GetScanline0AndPitch(b2d, &scan0, &pitch) == HRESULT_FROM_WIN32(ERROR_WAS_UNLOCKED));
            CHECK(IMF2DBuffer2_Lock2D(b2d, &scan0, &pitch) == S_OK && scan0 == surf.pixels && pitch == 32 && surf.locked);
            CHECK(IMFMediaBuffer_Lock(buf, &p, NULL, NULL) == MF_E_INVALIDREQUEST);
            scan0 = NULL; pitch = 0;
            CHECK(IMF2DBuffer2_GetScanline0AndPitch(b2d, &scan0, &pitch) == S_OK && scan0 == surf.pixels && pitch == 32);
            CHECK(IMF2DBuffer2_Unlock2D(b2d) == S_OK && !surf.locked);
            CHECK(IMF2DBuffer2_Unlock2D(b2d) == HRESULT_FROM_WIN32(ERROR_WAS_UNLOCKED));
            CHECK(IMF2DBuffer2_Lock2DSize(b2d, MF2DBuffer_LockFlags_Read, &scan0, &pitch, &bstart, &blen) == S_OK && bstart == surf.pixels && blen == 96);
            CHECK(IMF2DBuffer2_Unlock2D(b2d) == S_OK);

            /* ContiguousCopyFrom / ContiguousCopyTo + Copy2DTo */
            BYTE src48[48], dst48[48] = { 0 };
            for (int i = 0; i < 48; i++) src48[i] = (BYTE)(0x40 + i);
            CHECK(IMF2DBuffer2_ContiguousCopyFrom(b2d, src48, 47) == E_INVALIDARG);
            CHECK(IMF2DBuffer2_ContiguousCopyFrom(b2d, src48, 48) == S_OK);
            CHECK(IMF2DBuffer2_ContiguousCopyTo(b2d, dst48, 47) == E_INVALIDARG);
            CHECK(IMF2DBuffer2_ContiguousCopyTo(b2d, dst48, 48) == S_OK && !memcmp(src48, dst48, 48));

            IMFMediaBuffer *mb2 = NULL; IMF2DBuffer2 *dst2d = NULL;
            CHECK(MFCreate2DMediaBuffer(4, 3, D3DFMT_A8R8G8B8, FALSE, &mb2) == S_OK && mb2);
            CHECK(IMFMediaBuffer_QueryInterface(mb2, &IID_IMF2DBuffer2, (void **)&dst2d) == S_OK && dst2d);
            CHECK(IMF2DBuffer2_Copy2DTo(b2d, dst2d) == S_OK);
            memset(dst48, 0, sizeof dst48);
            CHECK(IMF2DBuffer2_ContiguousCopyTo(dst2d, dst48, 48) == S_OK && !memcmp(src48, dst48, 48));
            IMF2DBuffer2_Release(dst2d); IMFMediaBuffer_Release(mb2);
            IMF2DBuffer2_Release(b2d);
            CHECK(IMFMediaBuffer_Release(buf) == 0 && surf.refs == 1);

            /* Bottom-up linear via evr.dll export: Lock/Unlock AND ContiguousCopyTo/From honor fBottomUpWhenLinear */
            memset(surf.pixels + 0 * 32, 0x11, 16);
            memset(surf.pixels + 1 * 32, 0x22, 16);
            memset(surf.pixels + 2 * 32, 0x33, 16);
            CHECK(pDxBufEvr(&IID_IDirect3DSurface9_t, (IUnknown *)&surf, TRUE, &buf) == S_OK && buf && surf.refs == 2);
            CHECK(IMFMediaBuffer_Lock(buf, &p, &lmax, &lcur) == S_OK && p && lmax == 48);
            CHECK(p[0] == 0x33 && p[16] == 0x22 && p[32] == 0x11);
            p[0] = 0xAA;
            CHECK(IMFMediaBuffer_Unlock(buf) == S_OK && surf.pixels[2 * 32] == 0xAA);
            /* ContiguousCopyTo / ContiguousCopyFrom must match bottom-up linear order (High #2) */
            CHECK(IMFMediaBuffer_QueryInterface(buf, &IID_IMF2DBuffer2, (void **)&b2d) == S_OK && b2d);
            memset(dst48, 0, sizeof dst48);
            CHECK(IMF2DBuffer2_ContiguousCopyTo(b2d, dst48, 48) == S_OK);
            CHECK(dst48[0] == 0xAA && dst48[1] == 0x33 && dst48[16] == 0x22 && dst48[32] == 0x11);
            memset(src48 + 0, 0xA1, 16); memset(src48 + 16, 0xB2, 16); memset(src48 + 32, 0xC3, 16);
            CHECK(IMF2DBuffer2_ContiguousCopyFrom(b2d, src48, 48) == S_OK);
            CHECK(surf.pixels[0 * 32] == 0xC3 && surf.pixels[1 * 32] == 0xB2 && surf.pixels[2 * 32] == 0xA1);

            /* Copy2DTo bounds/length/negative-pitch guards (High #3) */
            {
                BYTE guard_mem[128];
                memset(guard_mem, 0x55, sizeof guard_mem);
                Mock2DDst mdst = { &mock_2d_dst_vtbl, 1, 48, guard_mem, 64, guard_mem, 64, 0 };
                /* Positive pitch needs 64*3 = 192 > lock_len 64 -> rejected, no write */
                CHECK(IMF2DBuffer2_Copy2DTo(b2d, (IMF2DBuffer2 *)&mdst) == E_INVALIDARG && mdst.unlocked == 1 && guard_mem[0] == 0x55);
                /* Negative pitch INT_MIN -> rejected */
                mdst.pitch = (LONG)0x80000000L; mdst.scan0 = guard_mem + 64; mdst.lock_len = 128;
                CHECK(IMF2DBuffer2_Copy2DTo(b2d, (IMF2DBuffer2 *)&mdst) == E_INVALIDARG);
                /* Negative pitch with scan0 too close to start -> rejected */
                mdst.pitch = -32; mdst.scan0 = guard_mem + 32; mdst.lock_len = 128;
                CHECK(IMF2DBuffer2_Copy2DTo(b2d, (IMF2DBuffer2 *)&mdst) == E_INVALIDARG);
                /* Negative pitch with scan0 + width > lock_len -> rejected */
                mdst.pitch = -32; mdst.scan0 = guard_mem + 64; mdst.lock_len = 70;
                CHECK(IMF2DBuffer2_Copy2DTo(b2d, (IMF2DBuffer2 *)&mdst) == E_INVALIDARG);
                /* Valid bottom-up Buffer2D destination -> succeeds and preserves row order */
                IMFMediaBuffer *bu2 = NULL; IMF2DBuffer2 *bu2d = NULL;
                CHECK(MFCreate2DMediaBuffer(4, 3, D3DFMT_A8R8G8B8, TRUE, &bu2) == S_OK && bu2);
                CHECK(IMFMediaBuffer_QueryInterface(bu2, &IID_IMF2DBuffer2, (void **)&bu2d) == S_OK && bu2d);
                CHECK(IMF2DBuffer2_Copy2DTo(b2d, bu2d) == S_OK);
                BYTE *bs0 = NULL; LONG bp = 0;
                CHECK(IMF2DBuffer2_Lock2D(bu2d, &bs0, &bp) == S_OK && bp < 0);
                CHECK(bs0[0] == 0xC3 && bs0[bp] == 0xB2 && bs0[2 * bp] == 0xA1);
                IMF2DBuffer2_Unlock2D(bu2d);
                IMF2DBuffer2_Release(bu2d); IMFMediaBuffer_Release(bu2);
            }
            IMF2DBuffer2_Release(b2d);
            CHECK(IMFMediaBuffer_Release(buf) == 0 && surf.refs == 1 && !surf.locked);

            /* High #1: stride 32-bit wrap, uint64_t overflow, >INT_MAX stride, bad pitch */
            {
                MockD3DSurf ov = surf;
                ov.refs = 1; ov.locked = 0;
                /* 0x40000001 * 4 == 0x100000004 (previously wrapped to 4) */
                ov.desc.Format = D3DFMT_A8R8G8B8; ov.desc.Width = 0x40000001u; ov.desc.Height = 1;
                buf = (IMFMediaBuffer *)1;
                CHECK(pDxBufMf(&IID_IDirect3DSurface9_t, (IUnknown *)&ov, FALSE, &buf) == E_INVALIDARG && !buf && ov.refs == 1);
                /* NV12 0x80000000 x 0xAAAAAAAB (previously wrapped uint64_t * 3 / 2) */
                ov.desc.Format = MAKEFOURCC('N','V','1','2'); ov.desc.Width = 0x80000000u; ov.desc.Height = 0xAAAAAAABu;
                buf = (IMFMediaBuffer *)1;
                CHECK(pDxBufMf(&IID_IDirect3DSurface9_t, (IUnknown *)&ov, FALSE, &buf) == E_INVALIDARG && !buf && ov.refs == 1);
                /* Stride > INT_MAX with Height == 1 */
                ov.desc.Format = MAKEFOURCC('N','V','1','2'); ov.desc.Width = 0x80000000u; ov.desc.Height = 1;
                buf = (IMFMediaBuffer *)1;
                CHECK(pDxBufMf(&IID_IDirect3DSurface9_t, (IUnknown *)&ov, FALSE, &buf) == E_INVALIDARG && !buf && ov.refs == 1);
                /* IMC1 base * 2 overflow */
                ov.desc.Format = MAKEFOURCC('I','M','C','1'); ov.desc.Width = 0x40000000u; ov.desc.Height = 4;
                buf = (IMFMediaBuffer *)1;
                CHECK(pDxBufMf(&IID_IDirect3DSurface9_t, (IUnknown *)&ov, FALSE, &buf) == E_INVALIDARG && !buf && ov.refs == 1);
                /* Negative/tiny pitch rejected on Lock / ContiguousCopyTo */
                ov.desc.Format = D3DFMT_A8R8G8B8; ov.desc.Width = 4; ov.desc.Height = 3; ov.pitch = 4;
                CHECK(pDxBufMf(&IID_IDirect3DSurface9_t, (IUnknown *)&ov, FALSE, &buf) == S_OK && buf);
                CHECK(IMFMediaBuffer_Lock(buf, &p, NULL, NULL) == E_FAIL && !ov.locked);
                CHECK(IMFMediaBuffer_Release(buf) == 0 && ov.refs == 1);
            }

            /* Medium #4: IMC2, IMC4, NV11 chroma layout with padded pitch != width, plus YUV negative-pitch Copy2DTo rejection */
            {
                const DWORD fmts[3] = { MAKEFOURCC('I','M','C','2'), MAKEFOURCC('I','M','C','4'), MAKEFOURCC('N','V','1','1') };
                for (int f = 0; f < 3; f++) {
                    MockD3DSurf ys;
                    memset(&ys, 0, sizeof ys);
                    ys.lpVtbl = &mock_d3dsurf_vtbl;
                    ys.refs = 1;
                    ys.desc.Format = fmts[f];
                    ys.desc.Width = 4;
                    ys.desc.Height = 4;
                    ys.pitch = 16;   /* Y: 4 rows of 4 bytes at pitch 16 (64B); chroma: 4 half-rows of 2 bytes at pitch/2=8 */
                    memset(ys.pixels, 0xEE, sizeof ys.pixels);   /* sentinel padding */
                    for (int r = 0; r < 4; r++)
                        for (int c = 0; c < 4; c++) ys.pixels[r * 16 + c] = (BYTE)(0x10 + r * 4 + c);
                    for (int r = 0; r < 4; r++) {
                        ys.pixels[64 + r * 8 + 0] = (BYTE)(0x80 + r * 2 + 0);
                        ys.pixels[64 + r * 8 + 1] = (BYTE)(0x80 + r * 2 + 1);
                    }
                    CHECK(pDxBufMf(&IID_IDirect3DSurface9_t, (IUnknown *)&ys, FALSE, &buf) == S_OK && buf);
                    BYTE lin[24] = { 0 };
                    CHECK(IMFMediaBuffer_QueryInterface(buf, &IID_IMF2DBuffer2, (void **)&b2d) == S_OK && b2d);
                    CHECK(IMF2DBuffer2_ContiguousCopyTo(b2d, lin, 24) == S_OK);
                    for (int i = 0; i < 16; i++) CHECK(lin[i] == (BYTE)(0x10 + i));
                    for (int i = 0; i < 8; i++) CHECK(lin[16 + i] == (BYTE)(0x80 + i));
                    /* Write back modified chroma and verify padding untouched */
                    for (int i = 0; i < 8; i++) lin[16 + i] = (BYTE)(0xC0 + i);
                    CHECK(IMF2DBuffer2_ContiguousCopyFrom(b2d, lin, 24) == S_OK);
                    for (int r = 0; r < 4; r++) {
                        CHECK(ys.pixels[64 + r * 8 + 0] == (BYTE)(0xC0 + r * 2 + 0));
                        CHECK(ys.pixels[64 + r * 8 + 1] == (BYTE)(0xC0 + r * 2 + 1));
                        CHECK(ys.pixels[64 + r * 8 + 2] == 0xEE);
                    }
                    /* Negative-pitch Copy2DTo rejected for multi-plane YUV */
                    BYTE tmpbuf[128];
                    Mock2DDst ydst = { &mock_2d_dst_vtbl, 1, 24, tmpbuf + 64, -16, tmpbuf, 128, 0 };
                    CHECK(IMF2DBuffer2_Copy2DTo(b2d, (IMF2DBuffer2 *)&ydst) == E_INVALIDARG);
                    IMF2DBuffer2_Release(b2d);
                    CHECK(IMFMediaBuffer_Release(buf) == 0 && ys.refs == 1);
                }
            }
        }
    }

    FreeLibrary(hevr);
}

/* Medium #22: Sample::CopyToBuffer / ConvertToContiguousBuffer Lock() error checks & TOCTOU overflow guard */
typedef struct {
    IMFMediaBuffer iface;
    LONG refs;
    BYTE data[128];
    DWORD max_len;
    DWORD reported_len;
    DWORD lock_len;
    HRESULT lock_hr;
    BOOL null_ptr;
    int locks;
    int unlocks;
    int set_len_calls;
} TrickBuf;

static HRESULT WINAPI tb_qi(IMFMediaBuffer *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaBuffer)) {
        *out = t; IMFMediaBuffer_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tb_addref(IMFMediaBuffer *t) { return InterlockedIncrement(&((TrickBuf *)t)->refs); }
static ULONG WINAPI tb_release(IMFMediaBuffer *t) { return InterlockedDecrement(&((TrickBuf *)t)->refs); }
static HRESULT WINAPI tb_lock(IMFMediaBuffer *t, BYTE **p, DWORD *max, DWORD *cur)
{
    TrickBuf *b = (TrickBuf *)t;
    if (b->lock_hr < 0) return b->lock_hr;
    b->locks++;
    if (p) *p = b->null_ptr ? NULL : b->data;
    if (max) *max = b->max_len;
    if (cur) *cur = b->lock_len;
    return S_OK;
}
static HRESULT WINAPI tb_unlock(IMFMediaBuffer *t) { ((TrickBuf *)t)->unlocks++; return S_OK; }
static HRESULT WINAPI tb_get_cur(IMFMediaBuffer *t, DWORD *n) { *n = ((TrickBuf *)t)->reported_len; return S_OK; }
static HRESULT WINAPI tb_set_cur(IMFMediaBuffer *t, DWORD n)
{
    TrickBuf *b = (TrickBuf *)t;
    b->set_len_calls++;
    b->reported_len = b->lock_len = n;
    return S_OK;
}
static HRESULT WINAPI tb_get_max(IMFMediaBuffer *t, DWORD *n) { *n = ((TrickBuf *)t)->max_len; return S_OK; }
static IMFMediaBufferVtbl tb_vtbl = { tb_qi, tb_addref, tb_release, tb_lock, tb_unlock, tb_get_cur, tb_set_cur, tb_get_max };

static void test_sample_copy_to_buffer_safety(void)
{
    IMFSample *smp = NULL;
    CHECK(MFCreateSample(&smp) == S_OK && smp);

    /* Case A: dst->Lock fails -> returns error, never unlocks or sets length */
    TrickBuf src = { { &tb_vtbl }, 1, { 1, 2, 3, 4 }, 128, 4, 4, S_OK, FALSE, 0, 0, 0 };
    TrickBuf dst = { { &tb_vtbl }, 1, { 0 }, 16, 0, 0, E_FAIL, FALSE, 0, 0, 0 };
    CHECK(IMFSample_AddBuffer(smp, &src.iface) == S_OK);
    CHECK(IMFSample_CopyToBuffer(smp, &dst.iface) == E_FAIL);
    CHECK(dst.unlocks == 0 && dst.set_len_calls == 0);

    /* Case B: src->Lock fails -> returns error, dst properly unlocked */
    src.lock_hr = E_ACCESSDENIED;
    dst.lock_hr = S_OK;
    CHECK(IMFSample_CopyToBuffer(smp, &dst.iface) == E_ACCESSDENIED);
    CHECK(dst.locks == 1 && dst.unlocks == 1 && dst.set_len_calls == 0);

    /* Case B2: ConvertToContiguousBuffer propagates Lock failure and keeps original buffers */
    {
        TrickBuf src2 = { { &tb_vtbl }, 1, { 5, 6, 7, 8 }, 128, 4, 4, S_OK, FALSE, 0, 0, 0 };
        CHECK(IMFSample_AddBuffer(smp, &src2.iface) == S_OK);
        IMFMediaBuffer *contig = (IMFMediaBuffer *)1;
        DWORD count = 0;
        CHECK(IMFSample_ConvertToContiguousBuffer(smp, &contig) == E_ACCESSDENIED && !contig);
        CHECK(IMFSample_GetBufferCount(smp, &count) == S_OK && count == 2);
        CHECK(IMFSample_RemoveBufferByIndex(smp, 1) == S_OK);
        CHECK(src2.refs == 1);
    }

    /* Case C: TOCTOU growth (GetCurrentLength reports 4, Lock returns 64 into 8-byte dst) -> MF_E_BUFFERTOOSMALL, canary intact */
    src.lock_hr = S_OK;
    src.reported_len = 4;
    src.lock_len = 64;
    memset(src.data, 0xAA, 64);
    dst.max_len = 8;
    dst.locks = dst.unlocks = dst.set_len_calls = 0;
    memset(dst.data, 0x55, sizeof dst.data);
    CHECK(IMFSample_CopyToBuffer(smp, &dst.iface) == MF_E_BUFFERTOOSMALL);
    CHECK(src.locks == 1 && src.unlocks == 1);
    CHECK(dst.locks == 1 && dst.unlocks == 1 && dst.set_len_calls == 0);
    for (int i = 8; i < 64; i++) CHECK(dst.data[i] == 0x55);

    /* Case D: TOCTOU shrink (GetCurrentLength reports 8, Lock returns 3) -> copies 3 and sets current length 3 */
    src.reported_len = 8;
    src.lock_len = 3;
    src.data[0] = 0x11; src.data[1] = 0x22; src.data[2] = 0x33;
    dst.max_len = 16;
    dst.locks = dst.unlocks = dst.set_len_calls = 0;
    CHECK(IMFSample_CopyToBuffer(smp, &dst.iface) == S_OK);
    CHECK(dst.reported_len == 3 && dst.data[0] == 0x11 && dst.data[1] == 0x22 && dst.data[2] == 0x33);

    /* Case E (L1): dst->Lock returns S_OK with NULL pointer -> E_UNEXPECTED, both unlocked */
    dst.null_ptr = TRUE;
    src.locks = src.unlocks = 0;
    dst.locks = dst.unlocks = dst.set_len_calls = 0;
    CHECK(IMFSample_CopyToBuffer(smp, &dst.iface) == E_UNEXPECTED);
    CHECK(src.locks == 1 && src.unlocks == 1 && dst.locks == 1 && dst.unlocks == 1 && dst.set_len_calls == 0);
    dst.null_ptr = FALSE;

    IMFSample_Release(smp);
    CHECK(src.refs == 1 && dst.refs == 1);
}

/* High #16: reading only one stream while another stays selected must drain cleanly without stalling */
static void test_reader_unread_stream(void)
{
    IMFSourceReader *r = NULL;
    CHECK(MFCreateSourceReaderFromURL(L"mftest.mp4", NULL, &r) == S_OK && r);
    if (!r) return;
    /* Leave both video and audio selected (default), read ONLY video to EOS */
    int vcount = 0;
    for (;;) {
        DWORD act = 0, flags = 0; LONGLONG ts = 0; IMFSample *s = NULL;
        HRESULT hr = IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &act, &flags, &ts, &s);
        CHECK(hr == S_OK);
        if (s) { IMFSample_Release(s); vcount++; }
        if (hr != S_OK || (flags & MF_SOURCE_READERF_ENDOFSTREAM)) break;
    }
    CHECK(vcount >= 8);
    /* Flushing and seeking still works cleanly after unread audio packets accumulated */
    CHECK(IMFSourceReader_Flush(r, MF_SOURCE_READER_ALL_STREAMS) == S_OK);
    PROPVARIANT pv; PropVariantInit(&pv); pv.vt = VT_I8; pv.hVal.QuadPart = 0;
    CHECK(IMFSourceReader_SetCurrentPosition(r, &null_guid, &pv) == S_OK);
    DWORD act = 0, flags = 0; LONGLONG ts = 0; IMFSample *s = NULL;
    CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &act, &flags, &ts, &s) == S_OK && s);
    if (s) IMFSample_Release(s);
    IMFSourceReader_Release(r);
}

/* Mock ID3D11Device / ID3D11DeviceContext / ID3D11Texture2D to test MFCreateDXGISurfaceBuffer
 * direct staging map (0 secondary staging texture / 0 CopySubresourceRegion) and dirty-row upload skip. */
typedef struct { UINT Width, Height, MipLevels, ArraySize, Format, SampleCount, SampleQuality, Usage, BindFlags, CPUAccessFlags, MiscFlags; } M_TEX2D_DESC;
typedef struct { void *pData; UINT RowPitch, DepthPitch; } M_MAPPED;
typedef struct MockD3D11Tex MockD3D11Tex;
typedef struct MockD3D11Ctx MockD3D11Ctx;
typedef struct MockD3D11Dev MockD3D11Dev;

struct MockD3D11Tex {
    void **vtbl;
    LONG refs;
    MockD3D11Dev *dev;
    M_TEX2D_DESC desc;
    UINT pitch;
    int mapped;
    int owned_heap;
    BYTE pixels[256];
};
struct MockD3D11Ctx {
    void **vtbl;
    LONG refs;
    int map_calls;
    int unmap_calls;
    int copy_calls;
    int copy_to_tex_calls;
    MockD3D11Tex *primary;
};
struct MockD3D11Dev {
    void **vtbl;
    LONG refs;
    MockD3D11Ctx *ctx;
    int create_tex_calls;
};

static const GUID M_IID_ID3D11Texture2D = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID M_IID_IUnknown        = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static void *m_tex_vtbl[16];
static void *m_dev_vtbl[48];
static void *m_ctx_vtbl[56];

static HRESULT WINAPI m_tex_qi(void *self, REFIID iid, void **out)
{
    MockD3D11Tex *t = (MockD3D11Tex *)self;
    if (IsEqualGUID(iid, &M_IID_ID3D11Texture2D) || IsEqualGUID(iid, &M_IID_IUnknown)) { t->refs++; *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m_tex_addref(void *self) { return (ULONG)++((MockD3D11Tex *)self)->refs; }
static ULONG WINAPI m_tex_release(void *self)
{
    MockD3D11Tex *t = (MockD3D11Tex *)self;
    ULONG r = (ULONG)--t->refs;
    if (!r && t->owned_heap) free(t);
    return r;
}
static void WINAPI m_tex_getdev(void *self, void **out)
{
    MockD3D11Tex *t = (MockD3D11Tex *)self;
    t->dev->refs++; *out = t->dev;
}
static void WINAPI m_tex_getdesc(void *self, M_TEX2D_DESC *d) { *d = ((MockD3D11Tex *)self)->desc; }

static HRESULT WINAPI m_dev_qi(void *self, REFIID iid, void **out) { (void)self; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI m_dev_addref(void *self) { return (ULONG)++((MockD3D11Dev *)self)->refs; }
static ULONG WINAPI m_dev_release(void *self) { return (ULONG)--((MockD3D11Dev *)self)->refs; }
static HRESULT WINAPI m_dev_createtex(void *self, const M_TEX2D_DESC *d, const void *init, void **out)
{
    (void)init;
    MockD3D11Dev *dev = (MockD3D11Dev *)self;
    dev->create_tex_calls++;
    MockD3D11Tex *nt = (MockD3D11Tex *)calloc(1, sizeof *nt);
    nt->vtbl = m_tex_vtbl;
    nt->refs = 1;
    nt->dev = dev;
    nt->desc = *d;
    nt->pitch = dev->ctx->primary->pitch;
    nt->owned_heap = 1;
    *out = nt;
    return S_OK;
}
static void WINAPI m_dev_getctx(void *self, void **out)
{
    MockD3D11Dev *dev = (MockD3D11Dev *)self;
    dev->ctx->refs++; *out = dev->ctx;
}

static HRESULT WINAPI m_ctx_qi(void *self, REFIID iid, void **out) { (void)self; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI m_ctx_addref(void *self) { return (ULONG)++((MockD3D11Ctx *)self)->refs; }
static ULONG WINAPI m_ctx_release(void *self) { return (ULONG)--((MockD3D11Ctx *)self)->refs; }
static HRESULT WINAPI m_ctx_map(void *self, void *res, UINT sub, UINT mode, UINT flags, M_MAPPED *m)
{
    (void)sub; (void)mode; (void)flags;
    MockD3D11Ctx *c = (MockD3D11Ctx *)self;
    MockD3D11Tex *t = (MockD3D11Tex *)res;
    c->map_calls++;
    t->mapped++;
    m->pData = t->pixels;
    m->RowPitch = t->pitch;
    m->DepthPitch = t->pitch * t->desc.Height;
    return S_OK;
}
static void WINAPI m_ctx_unmap(void *self, void *res, UINT sub)
{
    (void)sub;
    MockD3D11Ctx *c = (MockD3D11Ctx *)self;
    MockD3D11Tex *t = (MockD3D11Tex *)res;
    c->unmap_calls++;
    t->mapped--;
}
static void WINAPI m_ctx_copy_region(void *self, void *dst, UINT dsub, UINT dx, UINT dy, UINT dz, void *src, UINT ssub, const void *box)
{
    (void)dsub; (void)dx; (void)dy; (void)dz; (void)ssub; (void)box;
    MockD3D11Ctx *c = (MockD3D11Ctx *)self;
    MockD3D11Tex *dt = (MockD3D11Tex *)dst, *st = (MockD3D11Tex *)src;
    c->copy_calls++;
    if (dt == c->primary) c->copy_to_tex_calls++;
    memcpy(dt->pixels, st->pixels, sizeof dt->pixels);
}

static void test_dxgi_buffer_staging_fastpath(void)
{
    HMODULE mfp = GetModuleHandleA("mfplat.dll");
    typedef HRESULT (WINAPI *fn_t)(REFIID, IUnknown *, UINT, BOOL, IMFMediaBuffer **);
    fn_t create_dxgi_buf = mfp ? (fn_t)GetProcAddress(mfp, "MFCreateDXGISurfaceBuffer") : NULL;
    CHECK(create_dxgi_buf != NULL);
    if (!create_dxgi_buf) return;

    memset(m_tex_vtbl, 0, sizeof m_tex_vtbl);
    m_tex_vtbl[0] = (void *)m_tex_qi; m_tex_vtbl[1] = (void *)m_tex_addref; m_tex_vtbl[2] = (void *)m_tex_release;
    m_tex_vtbl[3] = (void *)m_tex_getdev; m_tex_vtbl[10] = (void *)m_tex_getdesc;

    memset(m_dev_vtbl, 0, sizeof m_dev_vtbl);
    m_dev_vtbl[0] = (void *)m_dev_qi; m_dev_vtbl[1] = (void *)m_dev_addref; m_dev_vtbl[2] = (void *)m_dev_release;
    m_dev_vtbl[5] = (void *)m_dev_createtex; m_dev_vtbl[40] = (void *)m_dev_getctx;

    memset(m_ctx_vtbl, 0, sizeof m_ctx_vtbl);
    m_ctx_vtbl[0] = (void *)m_ctx_qi; m_ctx_vtbl[1] = (void *)m_ctx_addref; m_ctx_vtbl[2] = (void *)m_ctx_release;
    m_ctx_vtbl[14] = (void *)m_ctx_map; m_ctx_vtbl[15] = (void *)m_ctx_unmap; m_ctx_vtbl[46] = (void *)m_ctx_copy_region;

    MockD3D11Ctx ctx = { m_ctx_vtbl, 1, 0, 0, 0, 0, NULL };
    MockD3D11Dev dev = { m_dev_vtbl, 1, &ctx, 0 };
    MockD3D11Tex tex;
    memset(&tex, 0, sizeof tex);
    tex.vtbl = m_tex_vtbl; tex.refs = 1; tex.dev = &dev;
    tex.desc.Width = 4; tex.desc.Height = 3; tex.desc.MipLevels = 1; tex.desc.ArraySize = 1;
    tex.desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM; tex.desc.SampleCount = 1;
    tex.desc.Usage = 3 /* D3D11_USAGE_STAGING */;
    tex.desc.CPUAccessFlags = 0x30000 /* READ | WRITE */;
    tex.pitch = 16;   /* tightly packed: 4 * 4 */
    for (int i = 0; i < 48; i++) tex.pixels[i] = (BYTE)(0x10 + i);
    ctx.primary = &tex;

    /* 1. Staging RW texture: Lock/Unlock maps tex directly (0 CreateTexture2D, 0 CopySubresourceRegion) */
    IMFMediaBuffer *buf = NULL;
    CHECK(create_dxgi_buf(&M_IID_ID3D11Texture2D, (IUnknown *)&tex, 0, FALSE, &buf) == S_OK && buf);
    if (buf) {
        BYTE *p = NULL; DWORD mx = 0, cu = 0;
        CHECK(IMFMediaBuffer_Lock(buf, &p, &mx, &cu) == S_OK && p == tex.pixels && mx == 48 && cu == 48);
        CHECK(dev.create_tex_calls == 0 && ctx.copy_calls == 0 && tex.mapped == 1);
        p[5] = 0xEE;
        CHECK(IMFMediaBuffer_Unlock(buf) == S_OK && tex.mapped == 0);
        CHECK(dev.create_tex_calls == 0 && ctx.copy_calls == 0 && tex.pixels[5] == 0xEE);
        IMFMediaBuffer_Release(buf);
    }

    /* 2. Read-only staging texture: Lock2DSize(READ) maps directly; Lock2DSize(WRITE) falls back to staging */
    tex.desc.CPUAccessFlags = 0x20000 /* READ only */;
    dev.create_tex_calls = ctx.copy_calls = ctx.copy_to_tex_calls = 0;
    CHECK(create_dxgi_buf(&M_IID_ID3D11Texture2D, (IUnknown *)&tex, 0, FALSE, &buf) == S_OK && buf);
    if (buf) {
        IMF2DBuffer2 *b2 = NULL;
        CHECK(IMFMediaBuffer_QueryInterface(buf, &IID_IMF2DBuffer2, (void **)&b2) == S_OK && b2);
        if (b2) {
            BYTE *s0 = NULL, *st = NULL; LONG pitch = 0; DWORD len = 0;
            CHECK(IMF2DBuffer2_Lock2DSize(b2, MF2DBuffer_LockFlags_Read, &s0, &pitch, &st, &len) == S_OK && s0 == tex.pixels && pitch == 16);
            CHECK(dev.create_tex_calls == 0 && ctx.copy_calls == 0);
            CHECK(IMF2DBuffer2_Unlock2D(b2) == S_OK && ctx.copy_calls == 0);

            CHECK(IMF2DBuffer2_Lock2DSize(b2, MF2DBuffer_LockFlags_Write, &s0, &pitch, &st, &len) == S_OK && s0 != tex.pixels);
            CHECK(dev.create_tex_calls == 1 && ctx.copy_calls == 0);
            s0[0] = 0xAB;
            CHECK(IMF2DBuffer2_Unlock2D(b2) == S_OK && ctx.copy_to_tex_calls == 1 && tex.pixels[0] == 0xAB);
            IMF2DBuffer2_Release(b2);
        }
        IMFMediaBuffer_Release(buf);
    }

    /* 3. DEFAULT texture with padded pitch: read-only Lock/Unlock skips upload; dirty Lock/Unlock uploads */
    tex.desc.Usage = 0 /* D3D11_USAGE_DEFAULT */;
    tex.desc.CPUAccessFlags = 0;
    tex.pitch = 32;   /* padded: > 16 row_bytes */
    memset(tex.pixels, 0x33, sizeof tex.pixels);
    dev.create_tex_calls = ctx.copy_calls = ctx.copy_to_tex_calls = 0;
    CHECK(create_dxgi_buf(&M_IID_ID3D11Texture2D, (IUnknown *)&tex, 0, FALSE, &buf) == S_OK && buf);
    if (buf) {
        BYTE *p = NULL; DWORD mx = 0, cu = 0;
        CHECK(IMFMediaBuffer_Lock(buf, &p, &mx, &cu) == S_OK && p && p != tex.pixels && p[0] == 0x33);
        CHECK(IMFMediaBuffer_Unlock(buf) == S_OK);
        CHECK(ctx.copy_calls == 1 && ctx.copy_to_tex_calls == 0);   /* readback only, no upload! */

        CHECK(IMFMediaBuffer_Lock(buf, &p, &mx, &cu) == S_OK && p);
        p[16] = 0x79;   /* row 1, byte 0 */
        CHECK(IMFMediaBuffer_Unlock(buf) == S_OK);
        CHECK(ctx.copy_to_tex_calls == 1 && tex.pixels[32] == 0x79);
        IMFMediaBuffer_Release(buf);
    }
    CHECK(tex.refs == 1 && dev.refs == 1 && ctx.refs == 1);
}

/* Topic 387 (Part 3 Perf #6): zero-alloc MF audio MFT direct-to-FIFO drain, head-offset
 * compaction, exact tail reset, MF_E_BUFFERTOOSMALL preservation, flush, and compressed AAC decode. */
static const GUID CLSID_CResamplerMediaObject_387 = { 0xf447b69e, 0x1884, 0x4a7e, { 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3 } };
static const GUID CLSID_MSAACDecMFT_387           = { 0x32d186a7, 0x218f, 0x4c75, { 0x88, 0x76, 0xdd, 0x77, 0x27, 0x3a, 0x89, 0x99 } };

static IMFMediaType *make_pcm_type_387(const GUID *sub, UINT32 rate, UINT32 ch, UINT32 bits)
{
    IMFMediaType *t = NULL;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_NUM_CHANNELS, ch);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BLOCK_ALIGNMENT, ch * bits / 8);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, rate * ch * bits / 8);
    return t;
}

static IMFSample *make_audio_sample_387(const BYTE *data, DWORD len, LONGLONG ts, LONGLONG dur)
{
    IMFSample *s = NULL;
    IMFMediaBuffer *b = NULL;
    BYTE *p = NULL;
    MFCreateSample(&s);
    MFCreateMemoryBuffer(len, &b);
    IMFMediaBuffer_Lock(b, &p, NULL, NULL);
    if (len) memcpy(p, data, len);
    IMFMediaBuffer_Unlock(b);
    IMFMediaBuffer_SetCurrentLength(b, len);
    IMFSample_AddBuffer(s, b);
    IMFMediaBuffer_Release(b);
    IMFSample_SetSampleTime(s, ts);
    if (dur > 0) IMFSample_SetSampleDuration(s, dur);
    return s;
}

static HRESULT pull_audio_chunk_387(IMFTransform *mft, DWORD buf_cap, BYTE *dst, DWORD *got_len,
                                    DWORD *out_flags, LONGLONG *ts_out, LONGLONG *dur_out)
{
    MFT_OUTPUT_DATA_BUFFER odb = { 0 };
    DWORD status = 0;
    IMFMediaBuffer *mb = NULL;
    if (buf_cap > 0) {
        MFCreateSample(&odb.pSample);
        MFCreateMemoryBuffer(buf_cap, &mb);
        IMFSample_AddBuffer(odb.pSample, mb);
        IMFMediaBuffer_Release(mb);
    }
    HRESULT hr = IMFTransform_ProcessOutput(mft, 0, 1, &odb, &status);
    if (out_flags) *out_flags = odb.dwStatus;
    if (hr == S_OK && odb.pSample) {
        IMFMediaBuffer *cb = NULL;
        BYTE *p = NULL;
        DWORD cur = 0;
        IMFSample_ConvertToContiguousBuffer(odb.pSample, &cb);
        IMFMediaBuffer_Lock(cb, &p, NULL, &cur);
        if (dst && cur) memcpy(dst, p, cur);
        IMFMediaBuffer_Unlock(cb);
        IMFMediaBuffer_Release(cb);
        if (got_len) *got_len = cur;
        if (ts_out) IMFSample_GetSampleTime(odb.pSample, ts_out);
        if (dur_out) IMFSample_GetSampleDuration(odb.pSample, dur_out);
    } else if (got_len) {
        *got_len = 0;
    }
    if (odb.pSample) IMFSample_Release(odb.pSample);
    return hr;
}

static void test_audio_mft_fifo_edges(void)
{
    HRESULT co_hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);

    /* 1. CResamplerMediaObject pass-through PCM: head-offset drain, >=size/2 compaction,
     * exact tail drain, MF_E_BUFFERTOOSMALL preservation, flush, and transform-provided output. */
    IMFTransform *res = NULL;
    CHECK(CoCreateInstance(&CLSID_CResamplerMediaObject_387, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IMFTransform, (void **)&res) == S_OK && res);
    if (res) {
        IMFMediaType *pcm = make_pcm_type_387(&MFAudioFormat_PCM, 48000, 2, 16);
        /* bug: a block alignment smaller than a frame was accepted and FFmpeg read bits/8*ch per frame past the buffer */
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 1);
        CHECK(IMFTransform_SetInputType(res, 0, pcm, MFT_SET_TYPE_TEST_ONLY) == MF_E_INVALIDMEDIATYPE);
        CHECK(IMFTransform_SetInputType(res, 0, pcm, 0) == MF_E_INVALIDMEDIATYPE);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 8);
        CHECK(IMFTransform_SetInputType(res, 0, pcm, 0) == MF_E_INVALIDMEDIATYPE);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
        CHECK(IMFTransform_SetInputType(res, 0, pcm, 0) == S_OK);
        CHECK(IMFTransform_SetOutputType(res, 0, pcm, 0) == S_OK);

        /* 256 stereo 16-bit frames = 1024 bytes with deterministic ramp */
        SHORT in_pcm[512];
        for (int i = 0; i < 512; i++) in_pcm[i] = (SHORT)(i * 17 - 12345);
        IMFSample *in_s = make_audio_sample_387((const BYTE *)in_pcm, sizeof in_pcm, 1000000, 53333);
        CHECK(IMFTransform_ProcessInput(res, 0, in_s, 0) == S_OK);
        IMFSample_Release(in_s);

        /* Buffer smaller than block alignment (2 < 4): MF_E_BUFFERTOOSMALL without losing FIFO data */
        DWORD got = 0, oflags = 0;
        BYTE scratch[1024];
        CHECK(pull_audio_chunk_387(res, 2, scratch, &got, &oflags, NULL, NULL) == MF_E_BUFFERTOOSMALL);

        /* Drain in 200-byte (50-frame) chunks: exercises pre-compact advance (200, 400),
         * compaction at >= size/2 (600 -> rem 424), second compaction (400 -> rem 24),
         * and exact tail reset (24 -> empty). */
        BYTE collected[1024];
        DWORD total = 0;
        int chunks = 0;
        LONGLONG prev_ts = -1;
        while (total < sizeof in_pcm && chunks < 16) {
            LONGLONG ts = 0, dur = 0;
            HRESULT hr = pull_audio_chunk_387(res, 200, collected + total, &got, &oflags, &ts, &dur);
            CHECK(hr == S_OK && got > 0);
            if (hr != S_OK) break;
            CHECK(prev_ts < 0 ? ts == 1000000 : ts > prev_ts);
            CHECK(dur > 0);
            prev_ts = ts;
            total += got;
            chunks++;
            if (total < sizeof in_pcm) CHECK(oflags == MFT_OUTPUT_DATA_BUFFER_INCOMPLETE);
            else CHECK(oflags == 0);
        }
        CHECK(chunks == 6 && total == sizeof in_pcm);
        CHECK(memcmp(collected, in_pcm, sizeof in_pcm) == 0);
        CHECK(pull_audio_chunk_387(res, 200, scratch, &got, &oflags, NULL, NULL) == MF_E_TRANSFORM_NEED_MORE_INPUT);

        /* Partial drain + FLUSH must clear FIFO cleanly */
        in_s = make_audio_sample_387((const BYTE *)in_pcm, 512, 2000000, 26666);
        CHECK(IMFTransform_ProcessInput(res, 0, in_s, 0) == S_OK);
        IMFSample_Release(in_s);
        CHECK(pull_audio_chunk_387(res, 100, scratch, &got, &oflags, NULL, NULL) == S_OK && got == 100 && oflags == MFT_OUTPUT_DATA_BUFFER_INCOMPLETE);
        CHECK(IMFTransform_ProcessMessage(res, MFT_MESSAGE_COMMAND_FLUSH, 0) == S_OK);
        CHECK(pull_audio_chunk_387(res, 200, scratch, &got, &oflags, NULL, NULL) == MF_E_TRANSFORM_NEED_MORE_INPUT);

        /* Partial drain + transform-provided sample (pSample == NULL) returns exact tail */
        for (int i = 0; i < 256; i++) in_pcm[i] = (SHORT)(i * 31 + 77);
        in_s = make_audio_sample_387((const BYTE *)in_pcm, 512, 3000000, 26666);
        CHECK(IMFTransform_ProcessInput(res, 0, in_s, 0) == S_OK);
        IMFSample_Release(in_s);
        CHECK(pull_audio_chunk_387(res, 100, collected, &got, &oflags, NULL, NULL) == S_OK && got == 100 && oflags == MFT_OUTPUT_DATA_BUFFER_INCOMPLETE);
        CHECK(pull_audio_chunk_387(res, 0, collected + 100, &got, &oflags, NULL, NULL) == S_OK && got == 412 && oflags == 0);
        CHECK(memcmp(collected, in_pcm, 512) == 0);

        /* Clearing output type while FIFO has data must clear FIFO & fail safely with MF_E_TRANSFORM_TYPE_NOT_SET */
        in_s = make_audio_sample_387((const BYTE *)in_pcm, 512, 4000000, 26666);
        CHECK(IMFTransform_ProcessInput(res, 0, in_s, 0) == S_OK);
        IMFSample_Release(in_s);
        CHECK(pull_audio_chunk_387(res, 100, scratch, &got, &oflags, NULL, NULL) == S_OK && got == 100);
        CHECK(IMFTransform_SetOutputType(res, 0, NULL, 0) == S_OK);
        DWORD in_st = 0;
        CHECK(IMFTransform_GetInputStatus(res, 0, &in_st) == S_OK && in_st == MFT_INPUT_STATUS_ACCEPT_DATA);
        CHECK(pull_audio_chunk_387(res, 100, scratch, &got, &oflags, NULL, NULL) == MF_E_TRANSFORM_TYPE_NOT_SET);
        CHECK(IMFTransform_SetOutputType(res, 0, pcm, 0) == S_OK);
        CHECK(pull_audio_chunk_387(res, 100, scratch, &got, &oflags, NULL, NULL) == MF_E_TRANSFORM_NEED_MORE_INPUT);

        IMFMediaType_Release(pcm);
        IMFTransform_Release(res);
    }

    /* 2. MSAACDecMFT compressed audio decoder direct-to-FIFO small-chunk drain on mftest.mp4 */
    IMFSourceReader *r = NULL;
    IMFTransform *aac = NULL;
    if (MFCreateSourceReaderFromURL(L"mftest.mp4", NULL, &r) == S_OK && r &&
        CoCreateInstance(&CLSID_MSAACDecMFT_387, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&aac) == S_OK && aac) {
        IMFMediaType *nat = NULL, *out_t = NULL;
        CHECK(IMFSourceReader_GetNativeMediaType(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &nat) == S_OK && nat);
        if (nat) {
            CHECK(IMFTransform_SetInputType(aac, 0, nat, 0) == S_OK);
            CHECK(IMFTransform_GetOutputAvailableType(aac, 0, 0, &out_t) == S_OK && out_t);
            if (out_t) {
                CHECK(IMFTransform_SetOutputType(aac, 0, out_t, 0) == S_OK);
                IMFMediaType_Release(out_t);
            }
            DWORD total_bytes = 0, incomplete_hits = 0, got = 0, oflags = 0;
            BYTE chunk[512];
            LONGLONG last_ts = 0;
            int have_ts = 0, monotonic_ok = 1;
            for (int k = 0; k < 200; k++) {
                HRESULT hr;
                LONGLONG ts_chunk = 0;
                while ((hr = pull_audio_chunk_387(aac, sizeof chunk, chunk, &got, &oflags, &ts_chunk, NULL)) == S_OK) {
                    if (have_ts && ts_chunk < last_ts) monotonic_ok = 0;
                    last_ts = ts_chunk;
                    have_ts = 1;
                    total_bytes += got;
                    if (oflags & MFT_OUTPUT_DATA_BUFFER_INCOMPLETE) incomplete_hits++;
                }
                CHECK(hr == MF_E_TRANSFORM_NEED_MORE_INPUT);
                DWORD act = 0, flags = 0; LONGLONG ts = 0; IMFSample *in = NULL;
                if (IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &act, &flags, &ts, &in) != S_OK || !in) {
                    CHECK(IMFTransform_ProcessMessage(aac, MFT_MESSAGE_COMMAND_DRAIN, 0) == S_OK);
                    while (pull_audio_chunk_387(aac, sizeof chunk, chunk, &got, &oflags, &ts_chunk, NULL) == S_OK) {
                        if (have_ts && ts_chunk < last_ts) monotonic_ok = 0;
                        last_ts = ts_chunk;
                        have_ts = 1;
                        total_bytes += got;
                        if (oflags & MFT_OUTPUT_DATA_BUFFER_INCOMPLETE) incomplete_hits++;
                    }
                    break;
                }
                CHECK(IMFTransform_ProcessInput(aac, 0, in, 0) == S_OK);
                IMFSample_Release(in);
            }
            /* ~1 s of 44.1 kHz stereo float = ~352800 bytes, drained in 512-byte chunks */
            CHECK(total_bytes > 200000 && incomplete_hits > 50 && monotonic_ok);
            IMFMediaType_Release(nat);
        }
    }
    if (aac) IMFTransform_Release(aac);
    if (r) IMFSourceReader_Release(r);
    if (SUCCEEDED(co_hr)) CoUninitialize();
}

/* ------------------------------------------------------------------ Topic 429: src/mf_ext.cpp, src/mf_ext_asf.cpp
 * (the rest of mfplat.dll and mf.dll: serialization, PropVariant/format/platform/sockaddr helpers, transcode,
 * ASF content info/profile/splitter/multiplexer/indexer/selector/sinks, aggregate source, credentials, proxies,
 * PMP). Every entry point is looked up by name: MinGW's import libraries lack most of them. */
#define FN429(mod, name) ((void *)GetProcAddress(mod, #name))
#define E_INVALIDDATA_429 HRESULT_FROM_WIN32(ERROR_INVALID_DATA)
static HRESULT mk_coll429(IMFCollection **out)
{
    HRESULT (WINAPI *fn)(IMFCollection **) = FN429(GetModuleHandleA("mfplat.dll"), MFCreateCollection);
    return fn ? fn(out) : E_FAIL;
}
static HRESULT bs_on_stm429(IStream *stm, IMFByteStream **out)
{
    HRESULT (WINAPI *fn)(IStream *, IMFByteStream **) = FN429(GetModuleHandleA("mfplat.dll"), MFCreateMFByteStreamOnStream);
    return fn ? fn(stm, out) : E_FAIL;
}


/* interfaces MinGW only forward-declares (Windows SDK mfidl.h order) */
typedef struct ITranscodeProfile429 ITranscodeProfile429;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITranscodeProfile429 *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ITranscodeProfile429 *);
    ULONG (WINAPI *Release)(ITranscodeProfile429 *);
    HRESULT (WINAPI *SetAudioAttributes)(ITranscodeProfile429 *, IMFAttributes *);
    HRESULT (WINAPI *GetAudioAttributes)(ITranscodeProfile429 *, IMFAttributes **);
    HRESULT (WINAPI *SetVideoAttributes)(ITranscodeProfile429 *, IMFAttributes *);
    HRESULT (WINAPI *GetVideoAttributes)(ITranscodeProfile429 *, IMFAttributes **);
    HRESULT (WINAPI *SetContainerAttributes)(ITranscodeProfile429 *, IMFAttributes *);
    HRESULT (WINAPI *GetContainerAttributes)(ITranscodeProfile429 *, IMFAttributes **);
} ITranscodeProfile429Vtbl;
struct ITranscodeProfile429 { const ITranscodeProfile429Vtbl *lpVtbl; };
typedef struct { DWORD dwVideoStreamID; IMFMediaType *pVideoMediaType; DWORD dwAudioStreamID; IMFMediaType *pAudioMediaType; } SINK_INFO429;
typedef struct ISinkInfo429 ISinkInfo429;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISinkInfo429 *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ISinkInfo429 *);
    ULONG (WINAPI *Release)(ISinkInfo429 *);
    HRESULT (WINAPI *SetOutputFile)(ISinkInfo429 *, LPCWSTR);
    HRESULT (WINAPI *SetOutputByteStream)(ISinkInfo429 *, IMFActivate *);
    HRESULT (WINAPI *SetProfile)(ISinkInfo429 *, ITranscodeProfile429 *);
    HRESULT (WINAPI *GetSinkInfo)(ISinkInfo429 *, SINK_INFO429 *);
} ISinkInfo429Vtbl;
struct ISinkInfo429 { const ISinkInfo429Vtbl *lpVtbl; };
typedef struct INetCred429 INetCred429;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(INetCred429 *, REFIID, void **);
    ULONG (WINAPI *AddRef)(INetCred429 *);
    ULONG (WINAPI *Release)(INetCred429 *);
    HRESULT (WINAPI *SetUser)(INetCred429 *, BYTE *, DWORD, BOOL);
    HRESULT (WINAPI *SetPassword)(INetCred429 *, BYTE *, DWORD, BOOL);
    HRESULT (WINAPI *GetUser)(INetCred429 *, BYTE *, DWORD *, BOOL);
    HRESULT (WINAPI *GetPassword)(INetCred429 *, BYTE *, DWORD *, BOOL);
    HRESULT (WINAPI *LoggedOnUser)(INetCred429 *, BOOL *);
} INetCred429Vtbl;
struct INetCred429 { const INetCred429Vtbl *lpVtbl; };
typedef struct ICredCache429 ICredCache429;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ICredCache429 *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ICredCache429 *);
    ULONG (WINAPI *Release)(ICredCache429 *);
    HRESULT (WINAPI *GetCredential)(ICredCache429 *, LPCWSTR, LPCWSTR, DWORD, INetCred429 **, DWORD *);
    HRESULT (WINAPI *SetGood)(ICredCache429 *, INetCred429 *, BOOL);
    HRESULT (WINAPI *SetUserOptions)(ICredCache429 *, INetCred429 *, DWORD);
} ICredCache429Vtbl;
struct ICredCache429 { const ICredCache429Vtbl *lpVtbl; };
typedef struct IProxy429 IProxy429;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IProxy429 *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IProxy429 *);
    ULONG (WINAPI *Release)(IProxy429 *);
    HRESULT (WINAPI *FindFirstProxy)(IProxy429 *, LPCWSTR, LPCWSTR, BOOL);
    HRESULT (WINAPI *FindNextProxy)(IProxy429 *);
    HRESULT (WINAPI *RegisterProxyResult)(IProxy429 *, HRESULT);
    HRESULT (WINAPI *GetCurrentProxy)(IProxy429 *, LPWSTR, DWORD *);
    HRESULT (WINAPI *Clone)(IProxy429 *, IProxy429 **);
} IProxy429Vtbl;
struct IProxy429 { const IProxy429Vtbl *lpVtbl; };
typedef struct IPmp429 IPmp429;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPmp429 *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IPmp429 *);
    ULONG (WINAPI *Release)(IPmp429 *);
    HRESULT (WINAPI *LockProcess)(IPmp429 *);
    HRESULT (WINAPI *UnlockProcess)(IPmp429 *);
    HRESULT (WINAPI *CreateObjectByCLSID)(IPmp429 *, REFCLSID, REFIID, void **);
} IPmp429Vtbl;
struct IPmp429 { const IPmp429Vtbl *lpVtbl; };
static const GUID IID_SinkInfo429 = { 0x8cffcd2e, 0x5a03, 0x4a3a, { 0xaf, 0xf7, 0xed, 0xcd, 0x10, 0x7c, 0x62, 0x0e } };
static const GUID IID_Profile429 = { 0x4adfdba3, 0x7ab0, 0x4953, { 0xa6, 0x2b, 0x46, 0x1e, 0x7f, 0xf3, 0xda, 0x1e } };
static const GUID ContainerType_key429 = { 0x150ff23f, 0x4abc, 0x478b, { 0xac, 0x4f, 0xe1, 0x91, 0x6f, 0xba, 0x1c, 0xca } };
static const GUID Container_ASF429 = { 0x430f6f6e, 0xb6bf, 0x4fc1, { 0xa0, 0xbd, 0x9e, 0xe4, 0x6e, 0xee, 0x2a, 0xfb } };
static const GUID Container_MPEG4_429 = { 0xdc6cd05d, 0xb9d0, 0x40ef, { 0xbd, 0x35, 0xfa, 0x62, 0x2c, 0x1a, 0xb2, 0x8a } };
static const GUID AsfHeader429 = { 0x75b22630, 0x668e, 0x11cf, { 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c } };
static const GUID PdPackets429 = { 0x3de649b7, 0xd76d, 0x4e66, { 0x9e, 0xc9, 0x78, 0x12, 0x0f, 0xb4, 0xc7, 0xe3 } };
static const GUID PdMaxPacket429 = { 0x3de649bd, 0xd76d, 0x4e66, { 0x9e, 0xc9, 0x78, 0x12, 0x0f, 0xb4, 0xc7, 0xe3 } };
static const GUID ExtId429 = { 0x399595ec, 0x8667, 0x4e2d, { 0x8f, 0xdb, 0x98, 0x81, 0x4c, 0xe7, 0x6c, 0x1e } };

/* a small IMFMediaSource with one stream (aggregate source and transcode topology tests) */
typedef struct { IMFMediaSource iface; LONG ref; IMFMediaEventQueue *q; LONG starts, stops; GUID major; DWORD id; } FakeSrc429;
static HRESULT WINAPI fs429_qi(IMFMediaSource *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEventGenerator) || IsEqualIID(iid, &IID_IMFMediaSource)) {
        *out = s; IMFMediaSource_AddRef(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fs429_addref(IMFMediaSource *s) { return InterlockedIncrement(&((FakeSrc429 *)s)->ref); }
static ULONG WINAPI fs429_release(IMFMediaSource *s)
{
    FakeSrc429 *f = (FakeSrc429 *)s;
    LONG r = InterlockedDecrement(&f->ref);
    if (!r) { IMFMediaEventQueue_Release(f->q); free(f); }
    return r;
}
static HRESULT WINAPI fs429_getevent(IMFMediaSource *s, DWORD flags, IMFMediaEvent **ev) { return IMFMediaEventQueue_GetEvent(((FakeSrc429 *)s)->q, flags, ev); }
static HRESULT WINAPI fs429_begin(IMFMediaSource *s, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((FakeSrc429 *)s)->q, cb, st); }
static HRESULT WINAPI fs429_end(IMFMediaSource *s, IMFAsyncResult *r, IMFMediaEvent **ev) { return IMFMediaEventQueue_EndGetEvent(((FakeSrc429 *)s)->q, r, ev); }
static HRESULT WINAPI fs429_queue(IMFMediaSource *s, MediaEventType t, REFGUID ext, HRESULT hr, const PROPVARIANT *v)
{ return IMFMediaEventQueue_QueueEventParamVar(((FakeSrc429 *)s)->q, t, ext, hr, v); }
static HRESULT WINAPI fs429_caps(IMFMediaSource *s, DWORD *caps) { (void)s; *caps = MFMEDIASOURCE_CAN_SEEK | MFMEDIASOURCE_CAN_PAUSE; return S_OK; }
static HRESULT WINAPI fs429_pd(IMFMediaSource *s, IMFPresentationDescriptor **pd)
{
    FakeSrc429 *f = (FakeSrc429 *)s;
    IMFMediaType *mt = NULL; IMFStreamDescriptor *sd = NULL; IMFMediaTypeHandler *h = NULL;
    HRESULT hr = MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &f->major);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, IsEqualGUID(&f->major, &MFMediaType_Audio) ? &MFAudioFormat_PCM : &MFVideoFormat_RGB32);
    if (SUCCEEDED(hr)) hr = MFCreateStreamDescriptor(f->id, 1, &mt, &sd);
    if (SUCCEEDED(hr)) hr = IMFStreamDescriptor_GetMediaTypeHandler(sd, &h);
    if (SUCCEEDED(hr)) hr = IMFMediaTypeHandler_SetCurrentMediaType(h, mt);
    if (SUCCEEDED(hr)) hr = MFCreatePresentationDescriptor(1, &sd, pd);
    if (SUCCEEDED(hr)) IMFPresentationDescriptor_SelectStream(*pd, 0);
    if (h) IMFMediaTypeHandler_Release(h);
    if (sd) IMFStreamDescriptor_Release(sd);
    if (mt) IMFMediaType_Release(mt);
    return hr;
}
static HRESULT WINAPI fs429_start(IMFMediaSource *s, IMFPresentationDescriptor *pd, const GUID *fmt, const PROPVARIANT *pos)
{
    (void)pd; (void)fmt; (void)pos;
    InterlockedIncrement(&((FakeSrc429 *)s)->starts);
    return IMFMediaEventQueue_QueueEventParamVar(((FakeSrc429 *)s)->q, MESourceStarted, &null_guid, S_OK, NULL);
}
static HRESULT WINAPI fs429_stop(IMFMediaSource *s)
{
    InterlockedIncrement(&((FakeSrc429 *)s)->stops);
    return IMFMediaEventQueue_QueueEventParamVar(((FakeSrc429 *)s)->q, MESourceStopped, &null_guid, S_OK, NULL);
}
static HRESULT WINAPI fs429_pause(IMFMediaSource *s) { return IMFMediaEventQueue_QueueEventParamVar(((FakeSrc429 *)s)->q, MESourcePaused, &null_guid, S_OK, NULL); }
static HRESULT WINAPI fs429_shutdown(IMFMediaSource *s) { return IMFMediaEventQueue_Shutdown(((FakeSrc429 *)s)->q); }
static IMFMediaSourceVtbl fs429_vtbl = { fs429_qi, fs429_addref, fs429_release, fs429_getevent, fs429_begin, fs429_end, fs429_queue,
                                         fs429_caps, fs429_pd, fs429_start, fs429_stop, fs429_pause, fs429_shutdown };
static IMFMediaSource *fake_source429(const GUID *major, DWORD id)
{
    FakeSrc429 *f = calloc(1, sizeof *f);
    f->iface.lpVtbl = &fs429_vtbl; f->ref = 1; f->major = *major; f->id = id;
    MFCreateEventQueue(&f->q);
    return &f->iface;
}

/* an async callback recording the status of what it was invoked for */
typedef struct { IMFAsyncCallback iface; LONG ref; HANDLE done; HRESULT status; IMFAsyncResult *result; } Cb429;
static HRESULT WINAPI cb429_qi(IMFAsyncCallback *c, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFAsyncCallback)) { *out = c; IMFAsyncCallback_AddRef(c); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cb429_addref(IMFAsyncCallback *c) { return InterlockedIncrement(&((Cb429 *)c)->ref); }
static ULONG WINAPI cb429_release(IMFAsyncCallback *c) { return InterlockedDecrement(&((Cb429 *)c)->ref); }
static HRESULT WINAPI cb429_params(IMFAsyncCallback *c, DWORD *f, DWORD *q) { (void)c; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI cb429_invoke(IMFAsyncCallback *c, IMFAsyncResult *r)
{
    Cb429 *cb = (Cb429 *)c;
    cb->status = IMFAsyncResult_GetStatus(r);
    IMFAsyncResult_AddRef(r);
    cb->result = r;
    SetEvent(cb->done);
    return S_OK;
}
static IMFAsyncCallbackVtbl cb429_vtbl = { cb429_qi, cb429_addref, cb429_release, cb429_params, cb429_invoke };

static IMFSample *sample429(DWORD len, BYTE seed, LONGLONG t, BOOL key)
{
    IMFSample *s = NULL; IMFMediaBuffer *b = NULL; BYTE *p = NULL;
    MFCreateSample(&s);
    MFCreateMemoryBuffer(len ? len : 1, &b);
    IMFMediaBuffer_Lock(b, &p, NULL, NULL);
    for (DWORD i = 0; i < len; i++) p[i] = (BYTE)(i * 7 + seed);
    IMFMediaBuffer_Unlock(b);
    IMFMediaBuffer_SetCurrentLength(b, len);
    IMFSample_AddBuffer(s, b);
    IMFMediaBuffer_Release(b);
    IMFSample_SetSampleTime(s, t);
    IMFSample_SetSampleDuration(s, 400000);
    if (key) IMFSample_SetUINT32(s, &MFSampleExtension_CleanPoint, 1);
    return s;
}
/* TRUE when the sample holds sample429(len, seed)'s bytes */
static BOOL sample_is429(IMFSample *s, DWORD len, BYTE seed)
{
    IMFMediaBuffer *b = NULL; BYTE *p = NULL; DWORD cur = 0; BOOL ok = FALSE;
    if (FAILED(IMFSample_ConvertToContiguousBuffer(s, &b))) return FALSE;
    if (SUCCEEDED(IMFMediaBuffer_Lock(b, &p, NULL, &cur))) {
        ok = cur == len;
        for (DWORD i = 0; ok && i < len; i++) ok = p[i] == (BYTE)(i * 7 + seed);
        IMFMediaBuffer_Unlock(b);
    }
    IMFMediaBuffer_Release(b);
    return ok;
}
static IMFMediaType *audio_type429(void)
{
    IMFMediaType *t = NULL;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);
    return t;
}
static IMFMediaType *video_type429(void)
{
    static const BYTE codec[5] = { 1, 2, 3, 4, 5 };
    IMFMediaType *t = NULL;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, &MFVideoFormat_WMV3);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 48);
    IMFMediaType_SetBlob(t, &MF_MT_USER_DATA, codec, sizeof codec);
    return t;
}
static IStream *mem_stream429(const void *data, ULONG n)
{
    IStream *s = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &s))) return NULL;
    if (n) IStream_Write(s, data, n, NULL);
    LARGE_INTEGER zero = { 0 };
    IStream_Seek(s, zero, STREAM_SEEK_SET, NULL);
    return s;
}
/* the whole content of a stream */
static BYTE *stream_bytes429(IStream *s, ULONG *n)
{
    STATSTG st = { 0 };
    LARGE_INTEGER zero = { 0 };
    *n = 0;
    if (FAILED(IStream_Stat(s, &st, STATFLAG_NONAME))) return NULL;
    BYTE *p = malloc((size_t)st.cbSize.QuadPart + 1);
    IStream_Seek(s, zero, STREAM_SEEK_SET, NULL);
    IStream_Read(s, p, (ULONG)st.cbSize.QuadPart, n);
    return p;
}

static void test_mfext_serialize429(HMODULE mfplat)
{
    HRESULT (WINAPI *ser_pd)(IMFPresentationDescriptor *, DWORD *, BYTE **) = FN429(mfplat, MFSerializePresentationDescriptor);
    HRESULT (WINAPI *deser_pd)(DWORD, BYTE *, IMFPresentationDescriptor **) = FN429(mfplat, MFDeserializePresentationDescriptor);
    HRESULT (WINAPI *ser_mt)(IMFMediaType *, IStream *) = FN429(mfplat, MFSerializeMediaTypeToStream);
    HRESULT (WINAPI *deser_mt)(IStream *, IMFMediaType **) = FN429(mfplat, MFDeserializeMediaTypeFromStream);
    HRESULT (WINAPI *ser_ev)(IMFMediaEvent *, DWORD *, BYTE **) = FN429(mfplat, MFSerializeEvent);
    HRESULT (WINAPI *deser_ev)(DWORD, const BYTE *, IMFMediaEvent **) = FN429(mfplat, MFDeserializeEvent);
    HRESULT (WINAPI *pv_to)(const PROPVARIANT *, IStream *) = FN429(mfplat, PropVariantToStream);
    HRESULT (WINAPI *pv_from)(IStream *, PROPVARIANT *) = FN429(mfplat, PropVariantFromStream);
    HRESULT (WINAPI *copy_pv)(PROPVARIANT *, const PROPVARIANT *, DWORD) = FN429(mfplat, CopyPropVariant);
    HRESULT (WINAPI *create_pv)(VARTYPE, DWORD, const BYTE *, PROPVARIANT *) = FN429(mfplat, CreatePropVariant);
    HRESULT (WINAPI *destroy_pv)(PROPVARIANT *) = FN429(mfplat, DestroyPropVariant);
    CHECK(ser_pd && deser_pd && ser_mt && deser_mt && ser_ev && deser_ev && pv_to && pv_from && copy_pv && create_pv && destroy_pv);
    if (!ser_pd || !deser_pd || !ser_mt || !deser_mt || !ser_ev || !deser_ev || !pv_to || !pv_from || !copy_pv || !create_pv || !destroy_pv) return;

    /* presentation descriptor: attributes, streams, selection, media types and the current type */
    IMFMediaType *types[2] = { audio_type429(), video_type429() };
    IMFStreamDescriptor *sds[2] = { NULL, NULL };
    IMFPresentationDescriptor *pd = NULL, *pd2 = NULL;
    CHECK(MFCreateStreamDescriptor(7, 1, &types[0], &sds[0]) == S_OK);
    CHECK(MFCreateStreamDescriptor(9, 2, types, &sds[1]) == S_OK);
    IMFMediaTypeHandler *h = NULL;
    CHECK(IMFStreamDescriptor_GetMediaTypeHandler(sds[1], &h) == S_OK && IMFMediaTypeHandler_SetCurrentMediaType(h, types[1]) == S_OK);
    IMFMediaTypeHandler_Release(h);
    IMFStreamDescriptor_SetUINT32(sds[1], &test_key, 42);
    CHECK(MFCreatePresentationDescriptor(2, sds, &pd) == S_OK);
    IMFPresentationDescriptor_SetString(pd, &test_key2, L"pd attr");
    IMFPresentationDescriptor_SelectStream(pd, 0);
    IMFPresentationDescriptor_DeselectStream(pd, 1);
    DWORD cb = 0; BYTE *blob = NULL;
    CHECK(ser_pd(NULL, &cb, &blob) == E_POINTER);
    CHECK(ser_pd(pd, &cb, &blob) == S_OK && cb > 16 && blob);
    CHECK(deser_pd(cb, blob, &pd2) == S_OK && pd2);
    if (pd2) {
        DWORD n = 0, id = 0; BOOL sel = TRUE; UINT32 u = 0; WCHAR s[16] = { 0 };
        IMFStreamDescriptor *sd = NULL;
        IMFMediaType *cur = NULL;
        CHECK(IMFPresentationDescriptor_GetStreamDescriptorCount(pd2, &n) == S_OK && n == 2);
        CHECK(IMFPresentationDescriptor_GetString(pd2, &test_key2, s, 16, NULL) == S_OK && !wcscmp(s, L"pd attr"));
        CHECK(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd2, 1, &sel, &sd) == S_OK && !sel);
        if (sd) {
            CHECK(IMFStreamDescriptor_GetStreamIdentifier(sd, &id) == S_OK && id == 9);
            CHECK(IMFStreamDescriptor_GetUINT32(sd, &test_key, &u) == S_OK && u == 42);
            CHECK(IMFStreamDescriptor_GetMediaTypeHandler(sd, &h) == S_OK);
            CHECK(IMFMediaTypeHandler_GetMediaTypeCount(h, &n) == S_OK && n == 2);
            CHECK(IMFMediaTypeHandler_GetCurrentMediaType(h, &cur) == S_OK);
            if (cur) {
                UINT64 fs = 0; GUID sub;
                CHECK(IMFMediaType_GetUINT64(cur, &MF_MT_FRAME_SIZE, &fs) == S_OK && fs == (((UINT64)64 << 32) | 48));
                CHECK(IMFMediaType_GetGUID(cur, &MF_MT_SUBTYPE, &sub) == S_OK && IsEqualGUID(&sub, &MFVideoFormat_WMV3));
                IMFMediaType_Release(cur);
            }
            IMFMediaTypeHandler_Release(h);
            IMFStreamDescriptor_Release(sd);
        }
        CHECK(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd2, 0, &sel, &sd) == S_OK && sel);
        if (sd) IMFStreamDescriptor_Release(sd);
        IMFPresentationDescriptor_Release(pd2);
    }
    pd2 = (IMFPresentationDescriptor *)1;
    CHECK(FAILED(deser_pd(cb - 1, blob, &pd2)) && !pd2);   /* truncated */
    blob[0] ^= 0xFF;
    CHECK(FAILED(deser_pd(cb, blob, &pd2)) && !pd2);       /* bad magic */
    CHECK(deser_pd(cb, NULL, &pd2) == E_POINTER);
    CoTaskMemFree(blob);

    /* media type through an IStream */
    IStream *stm = mem_stream429(NULL, 0);
    IMFMediaType *mt2 = NULL;
    LARGE_INTEGER zero = { 0 };
    CHECK(ser_mt(types[1], stm) == S_OK);
    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
    CHECK(deser_mt(stm, &mt2) == S_OK && mt2);
    if (mt2) {
        DWORD flags = 0;
        CHECK(IMFMediaType_IsEqual(types[1], mt2, &flags) == S_OK);
        IMFMediaType_Release(mt2);
    }
    CHECK(FAILED(deser_mt(stm, &mt2)));   /* at the end of the stream */
    CHECK(ser_mt(NULL, stm) == E_POINTER);
    IStream_Release(stm);

    /* events: an I8 value (a PROPVARIANT record) and an attribute value (VT_LPWSTR) */
    IMFMediaEvent *ev = NULL, *ev2 = NULL;
    PROPVARIANT v; PropVariantInit(&v);
    v.vt = VT_I8; v.hVal.QuadPart = 1234567890123LL;
    CHECK(MFCreateMediaEvent(MEStreamStarted, &test_key, E_ABORT, &v, &ev) == S_OK);
    IMFMediaEvent_SetUINT32(ev, &test_key2, 77);
    CHECK(ser_ev(ev, &cb, &blob) == S_OK && cb && blob);
    CHECK(deser_ev(cb, blob, &ev2) == S_OK && ev2);
    if (ev2) {
        MediaEventType t = 0; GUID ext; HRESULT st = S_OK; UINT32 u = 0;
        PROPVARIANT got; PropVariantInit(&got);
        CHECK(IMFMediaEvent_GetType(ev2, &t) == S_OK && t == MEStreamStarted);
        CHECK(IMFMediaEvent_GetExtendedType(ev2, &ext) == S_OK && IsEqualGUID(&ext, &test_key));
        CHECK(IMFMediaEvent_GetStatus(ev2, &st) == S_OK && st == E_ABORT);
        CHECK(IMFMediaEvent_GetValue(ev2, &got) == S_OK && got.vt == VT_I8 && got.hVal.QuadPart == 1234567890123LL);
        CHECK(IMFMediaEvent_GetUINT32(ev2, &test_key2, &u) == S_OK && u == 77);
        PropVariantClear(&got);
        IMFMediaEvent_Release(ev2);
    }
    CHECK(deser_ev(8, blob, &ev2) == E_INVALIDDATA_429);
    CoTaskMemFree(blob);
    IMFMediaEvent_Release(ev);
    v.vt = VT_LPWSTR; v.pwszVal = (LPWSTR)L"value";
    CHECK(MFCreateMediaEvent(MEError, &null_guid, S_OK, &v, &ev) == S_OK);
    CHECK(ser_ev(ev, &cb, &blob) == S_OK && deser_ev(cb, blob, &ev2) == S_OK);
    if (ev2) {
        PROPVARIANT got; PropVariantInit(&got);
        CHECK(IMFMediaEvent_GetValue(ev2, &got) == S_OK && got.vt == VT_LPWSTR && !wcscmp(got.pwszVal, L"value"));
        PropVariantClear(&got);
        IMFMediaEvent_Release(ev2);
    }
    CoTaskMemFree(blob);
    IMFMediaEvent_Release(ev);

    /* PROPVARIANT records: string, vector, blob, CLSID, nested variant vector; truncation; unsupported types */
    PROPVARIANT in[5], out;
    for (int i = 0; i < 5; i++) PropVariantInit(&in[i]);
    in[0].vt = VT_LPWSTR; in[0].pwszVal = (LPWSTR)L"hello";
    static ULONG elems[3] = { 1, 2, 0xFFFFFFFF };
    in[1].vt = VT_VECTOR | VT_UI4; in[1].caul.cElems = 3; in[1].caul.pElems = elems;
    static BYTE bl[4] = { 9, 8, 7, 6 };
    in[2].vt = VT_BLOB; in[2].blob.cbSize = 4; in[2].blob.pBlobData = bl;
    in[3].vt = VT_CLSID; in[3].puuid = (CLSID *)&test_key;
    PROPVARIANT inner[2];
    PropVariantInit(&inner[0]); PropVariantInit(&inner[1]);
    inner[0].vt = VT_R8; inner[0].dblVal = 2.5;
    inner[1].vt = VT_LPSTR; inner[1].pszVal = (LPSTR)"ansi";
    in[4].vt = VT_VECTOR | VT_VARIANT; in[4].capropvar.cElems = 2; in[4].capropvar.pElems = inner;
    stm = mem_stream429(NULL, 0);
    for (int i = 0; i < 5; i++) CHECK(pv_to(&in[i], stm) == S_OK);
    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
    PropVariantInit(&out);
    CHECK(pv_from(stm, &out) == S_OK && out.vt == VT_LPWSTR && !wcscmp(out.pwszVal, L"hello")); PropVariantClear(&out);
    CHECK(pv_from(stm, &out) == S_OK && out.vt == (VT_VECTOR | VT_UI4) && out.caul.cElems == 3 && out.caul.pElems[2] == 0xFFFFFFFF); PropVariantClear(&out);
    CHECK(pv_from(stm, &out) == S_OK && out.vt == VT_BLOB && out.blob.cbSize == 4 && out.blob.pBlobData[3] == 6); PropVariantClear(&out);
    CHECK(pv_from(stm, &out) == S_OK && out.vt == VT_CLSID && IsEqualGUID(out.puuid, &test_key)); PropVariantClear(&out);
    CHECK(pv_from(stm, &out) == S_OK && out.vt == (VT_VECTOR | VT_VARIANT) && out.capropvar.cElems == 2 &&
          out.capropvar.pElems[0].vt == VT_R8 && out.capropvar.pElems[0].dblVal == 2.5 &&
          out.capropvar.pElems[1].vt == VT_LPSTR && !strcmp(out.capropvar.pElems[1].pszVal, "ansi"));
    PropVariantClear(&out);
    CHECK(FAILED(pv_from(stm, &out)) && out.vt == VT_EMPTY);   /* the end */
    IStream_Release(stm);
    {   /* a record cut inside its string */
        BYTE rec[] = { VT_LPWSTR, 0, 0, 0, 10, 0, 0, 0, 'a', 0 };
        stm = mem_stream429(rec, sizeof rec);
        CHECK(FAILED(pv_from(stm, &out)) && out.vt == VT_EMPTY);
        IStream_Release(stm);
    }
    v.vt = VT_UNKNOWN; v.punkVal = NULL;
    stm = mem_stream429(NULL, 0);
    CHECK(pv_to(&v, stm) == DISP_E_BADVARTYPE);
    CHECK(pv_to(NULL, stm) == E_POINTER);
    IStream_Release(stm);

    /* odd-length binary BSTR round-trip through PropVariantToStream / PropVariantFromStream */
    {
        PROPVARIANT bv, bv2;
        PropVariantInit(&bv); PropVariantInit(&bv2);
        bv.vt = VT_BSTR; bv.bstrVal = SysAllocStringByteLen("abc", 3);
        stm = mem_stream429(NULL, 0);
        CHECK(pv_to(&bv, stm) == S_OK);
        IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
        CHECK(pv_from(stm, &bv2) == S_OK && bv2.vt == VT_BSTR && SysStringByteLen(bv2.bstrVal) == 3 && !memcmp(bv2.bstrVal, "abc", 3));
        PropVariantClear(&bv2);
        PropVariantClear(&bv);
        IStream_Release(stm);
    }

    /* CopyPropVariant@12 / CreatePropVariant@16 / DestroyPropVariant@4 */
    PROPVARIANT made;
    PropVariantInit(&made);
    PropVariantInit(&out);
    CHECK(copy_pv(&out, &in[0], 0) == S_OK && out.vt == VT_LPWSTR && out.pwszVal != in[0].pwszVal && !wcscmp(out.pwszVal, L"hello"));
    PropVariantClear(&out);
    CHECK(copy_pv(NULL, &in[0], 0) == E_POINTER);
    ULONG u32v = 0x12345678;
    CHECK(create_pv(VT_UI4, sizeof u32v, (const BYTE *)&u32v, &made) == S_OK && made.vt == VT_UI4 && made.ulVal == 0x12345678);
    CHECK(destroy_pv(&made) == S_OK && made.vt == VT_EMPTY);
    CHECK(create_pv(VT_LPWSTR, 10, (const BYTE *)L"hello", &made) == S_OK && made.vt == VT_LPWSTR && !wcscmp(made.pwszVal, L"hello"));
    CHECK(destroy_pv(&made) == S_OK && made.vt == VT_EMPTY);
    CHECK(create_pv(VT_EMPTY, 0, NULL, &made) == S_OK && made.vt == VT_EMPTY);
    CHECK(create_pv(VT_EMPTY, 0, NULL, NULL) == E_POINTER && destroy_pv(NULL) == E_POINTER);

    for (int i = 0; i < 2; i++) { IMFStreamDescriptor_Release(sds[i]); IMFMediaType_Release(types[i]); }
    IMFPresentationDescriptor_Release(pd);
}

static void test_mfext_helpers429(HMODULE mfplat)
{
    DWORD (WINAPI *format_tag)(const WAVEFORMATEX *) = FN429(mfplat, FormatTagFromWfx);
    HRESULT (WINAPI *validate)(const WAVEFORMATEX *) = FN429(mfplat, ValidateWaveFormat);
    DWORD (WINAPI *d3d_from)(const GUID *) = FN429(mfplat, GetD3DFormatFromMFSubtype);
    HRESULT (WINAPI *am_from)(DWORD, GUID *) = FN429(mfplat, GetAMSubtypeFromD3DFormat);
    HRESULT (WINAPI *append)(IMFCollection *, IMFCollection *) = FN429(mfplat, MFAppendCollection);
    HRESULT (WINAPI *url_from)(LPCWSTR, LPWSTR *) = FN429(mfplat, MFCreateURLFromPath);
    HRESULT (WINAPI *rnd)(BYTE *, DWORD) = FN429(mfplat, MFGetRandomNumber);
    HRESULT (WINAPI *mkguid)(GUID *) = FN429(mfplat, MFCreateGuid);
    DWORD (WINAPI *version)(void) = FN429(mfplat, MFGetPlatformVersion);
    DWORD (WINAPI *platform)(void) = FN429(mfplat, MFGetPlatform);
    BOOL (WINAPI *little)(void) = FN429(mfplat, MFPlatformLittleEndian);
    BOOL (WINAPI *big)(void) = FN429(mfplat, MFPlatformBigEndian);
    HRESULT (WINAPI *memstream)(const BYTE *, DWORD, DWORD, IStream **) = FN429(mfplat, MFCreateMemoryStream);
    HRESULT (WINAPI *merit)(IUnknown *, UINT32, const BYTE *, DWORD *) = FN429(mfplat, MFGetMFTMerit);
    HRESULT (WINAPI *cfg_dword)(LPCWSTR, LPCWSTR, DWORD *) = FN429(mfplat, MFGetConfigurationDWORD);
    HANDLE (WINAPI *ioport)(void) = FN429(mfplat, MFGetIoPortHandle);
    HRESULT (WINAPI *joinport)(HANDLE) = FN429(mfplat, MFJoinIoPort);
    HRESULT (WINAPI *uclock)(IMFClock **) = FN429(mfplat, MFCreateSystemUnderlyingClock);
    HRESULT (WINAPI *protect)(IMFStreamDescriptor *, BOOL) = FN429(mfplat, MFStreamDescriptorProtectMediaType);
    HRESULT (WINAPI *record)(HRESULT) = FN429(mfplat, MFRecordError);
    CHECK(format_tag && validate && d3d_from && am_from && append && url_from && rnd && mkguid && version && platform && little && big &&
          memstream && merit && cfg_dword && ioport && joinport && uclock && protect && record);
    if (!format_tag || !validate || !d3d_from || !am_from || !append || !url_from || !rnd || !mkguid || !version || !platform ||
        !little || !big || !memstream || !merit || !cfg_dword || !ioport || !joinport || !uclock || !protect || !record) return;

    /* wave formats */
    WAVEFORMATEXTENSIBLE x = { { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 }, { 16 }, 3, { 0 } };
    CHECK(format_tag(&x.Format) == WAVE_FORMAT_PCM && format_tag(NULL) == 0);
    CHECK(validate(&x.Format) == S_OK && validate(NULL) == E_POINTER);
    x.Format.nBlockAlign = 3;
    CHECK(validate(&x.Format) == MF_E_INVALIDMEDIATYPE);
    x.Format.nBlockAlign = 4;
    x.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE; x.Format.cbSize = 22;
    x.Format.wBitsPerSample = 32; x.Format.nBlockAlign = 8; x.Format.nAvgBytesPerSec = 384000; x.Samples.wValidBitsPerSample = 32;
    x.SubFormat = MFAudioFormat_Float;
    CHECK(format_tag(&x.Format) == WAVE_FORMAT_IEEE_FLOAT);
    CHECK(validate(&x.Format) == S_OK);
    x.Format.cbSize = 4;
    CHECK(validate(&x.Format) == E_INVALIDARG);
    x.Format.cbSize = 22;
    x.Samples.wValidBitsPerSample = 33;
    CHECK(validate(&x.Format) == MF_E_INVALIDMEDIATYPE);

    /* D3DFORMAT <-> subtypes */
    GUID g;
    CHECK(d3d_from(&MFVideoFormat_NV12) == MAKEFOURCC('N', 'V', '1', '2'));
    CHECK(d3d_from(&MFVideoFormat_RGB32) == D3DFMT_X8R8G8B8);
    CHECK(d3d_from(&MEDIASUBTYPE_RGB24) == D3DFMT_R8G8B8);
    CHECK(d3d_from(&test_key) == 0 && d3d_from(NULL) == 0);
    CHECK(am_from(D3DFMT_X8R8G8B8, &g) == S_OK && IsEqualGUID(&g, &MEDIASUBTYPE_RGB32));
    CHECK(am_from(D3DFMT_A8R8G8B8, &g) == S_OK && IsEqualGUID(&g, &MEDIASUBTYPE_ARGB32));
    CHECK(am_from(MAKEFOURCC('N', 'V', '1', '2'), &g) == S_OK && IsEqualGUID(&g, &MFVideoFormat_NV12));
    CHECK(am_from(D3DFMT_L8, &g) == MF_E_INVALIDMEDIATYPE && am_from(22, NULL) == E_POINTER);

    /* collections */
    IMFCollection *a = NULL, *b = NULL;
    IMFAttributes *e1 = NULL, *e2 = NULL;
    DWORD n = 0;
    mk_coll429(&a); mk_coll429(&b);
    MFCreateAttributes(&e1, 0); MFCreateAttributes(&e2, 0);
    IMFCollection_AddElement(a, (IUnknown *)e1);
    IMFCollection_AddElement(b, (IUnknown *)e2);
    IMFCollection_AddElement(b, (IUnknown *)e1);
    CHECK(append(a, b) == S_OK && IMFCollection_GetElementCount(a, &n) == S_OK && n == 3);
    IUnknown *el = NULL;
    CHECK(IMFCollection_GetElement(a, 1, &el) == S_OK && el == (IUnknown *)e2);
    if (el) IUnknown_Release(el);
    CHECK(append(a, a) == S_OK && IMFCollection_GetElementCount(a, &n) == S_OK && n == 6);
    CHECK(append(NULL, b) == E_POINTER);
    IMFCollection_Release(a); IMFCollection_Release(b);
    IMFAttributes_Release(e1); IMFAttributes_Release(e2);

    /* URLs */
    WCHAR *url = NULL, *path = NULL;
    CHECK(url_from(L"C:\\a b\\c.mp4", &url) == S_OK && url && !wcsncmp(url, L"file:///C:/a%20b/c.mp4", 22));
    if (url) {
        CHECK(MFCreatePathFromURL(url, &path) == S_OK && path && !wcscmp(path, L"C:\\a b\\c.mp4"));
        CoTaskMemFree(path);
        CoTaskMemFree(url);
    }
    CHECK(url_from(NULL, &url) == E_POINTER);

    /* random numbers and GUIDs */
    BYTE r1[32] = { 0 }, r2[32] = { 0 }, zeros[32] = { 0 };
    CHECK(rnd(r1, sizeof r1) == S_OK && rnd(r2, sizeof r2) == S_OK && memcmp(r1, zeros, 32) && memcmp(r1, r2, 32));
    CHECK(rnd(NULL, 4) == E_POINTER && rnd(NULL, 0) == S_OK);
    GUID g1, g2;
    CHECK(mkguid(&g1) == S_OK && mkguid(&g2) == S_OK && !IsEqualGUID(&g1, &g2) && (g1.Data3 >> 12) == 4 && (g1.Data4[0] & 0xC0) == 0x80);
    CHECK(mkguid(NULL) == E_POINTER);

    /* platform */
    CHECK(version() == MF_VERSION && platform() == MF_SDK_VERSION && little() && !big());

    /* memory stream */
    IStream *stm = NULL;
    BYTE got[8] = { 0 }; ULONG rd = 0;
    CHECK(memstream((const BYTE *)"abcd", 4, 0, &stm) == S_OK && stm);
    if (stm) { CHECK(IStream_Read(stm, got, 8, &rd) == S_OK && rd == 4 && !memcmp(got, "abcd", 4)); IStream_Release(stm); }
    CHECK(memstream(NULL, 4, 0, &stm) == E_INVALIDARG && memstream(NULL, 0, 0, NULL) == E_POINTER);

    /* MFT merit, configuration, the I/O port, the underlying clock, protection, error records */
    DWORD m = 1;
    CHECK(merit(NULL, 0, NULL, &m) == E_POINTER);
    IMFAttributes *notmft = NULL;
    MFCreateAttributes(&notmft, 0);
    CHECK(merit((IUnknown *)notmft, 0, NULL, &m) == S_OK && m == 0);
    IMFAttributes_Release(notmft);
    DWORD cv = 0;
    CHECK(FAILED(cfg_dword(NULL, L"TitaniaNoSuchConfigValue429", &cv)) && cfg_dword(NULL, NULL, &cv) == E_POINTER);
    CHECK(ioport() != NULL && ioport() == ioport());
    CHECK(joinport(NULL) == E_INVALIDARG);
    IMFClock *clk = NULL;
    DWORD caps = 0;
    CHECK(uclock(&clk) == S_OK && clk && IMFClock_GetClockCharacteristics(clk, &caps) == S_OK);
    if (clk) IMFClock_Release(clk);
    IMFMediaType *mt = audio_type429();
    IMFStreamDescriptor *sd = NULL;
    UINT32 prot = 0;
    CHECK(MFCreateStreamDescriptor(1, 1, &mt, &sd) == S_OK);
    CHECK(protect(sd, TRUE) == S_OK && IMFStreamDescriptor_GetUINT32(sd, &MF_SD_PROTECTED, &prot) == S_OK && prot == 1);
    CHECK(protect(sd, FALSE) == S_OK && IMFStreamDescriptor_GetUINT32(sd, &MF_SD_PROTECTED, &prot) == S_OK && prot == 0);
    CHECK(protect(NULL, TRUE) == E_POINTER);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(mt);
    CHECK(record(E_ABORT) == E_ABORT);
    /* extra platform & config helpers */
    HRESULT (WINAPI *cfg_str)(LPCWSTR, LPCWSTR, LPWSTR, DWORD *) = FN429(mfplat, MFGetConfigurationString);
    HRESULT (WINAPI *cfg_pol)(LPCWSTR, LPCWSTR, BYTE *, DWORD *) = FN429(mfplat, MFGetConfigurationPolicy);
    HRESULT (WINAPI *cfg_store)(LPCWSTR, LPCWSTR, DWORD, IPropertyStore **) = FN429(mfplat, MFGetConfigurationStore);
    BOOL (WINAPI *feat)(DWORD) = FN429(mfplat, MFIsFeatureEnabled);
    BOOL (WINAPI *qthr)(DWORD) = FN429(mfplat, MFIsQueueThread);
    HRESULT (WINAPI *blk)(void) = FN429(mfplat, MFBlockThread);
    HRESULT (WINAPI *unblk)(void) = FN429(mfplat, MFUnblockThread);
    HRESULT (WINAPI *privq)(DWORD *) = FN429(mfplat, MFGetPrivateWorkqueues);
    HRESULT (WINAPI *tr_err)(HRESULT, const char *, DWORD, const char *, DWORD) = FN429(mfplat, MFTraceError);
    void (WINAPI *tr_enter)(const char *, const void *, DWORD, DWORD) = FN429(mfplat, MFTraceFuncEnter);
    CHECK(cfg_str && cfg_pol && cfg_store && feat && qthr && blk && unblk && privq && tr_err && tr_enter);
    if (cfg_str && cfg_pol && cfg_store && feat && qthr && blk && unblk && privq && tr_err && tr_enter) {
        WCHAR sb[16]; DWORD sc = 16, pcv = sizeof cv;
        CHECK(FAILED(cfg_str(NULL, L"TitaniaNoSuchConfigStr429", sb, &sc)));
        CHECK(FAILED(cfg_pol(NULL, L"TitaniaNoSuchPolicy429", (BYTE *)&cv, &pcv)));
        IPropertyStore *ps = NULL;
        CHECK(cfg_store(NULL, NULL, 0, &ps) == S_OK && ps);
        if (ps) IPropertyStore_Release(ps);
        CHECK(!feat(1) && !qthr(0) && blk() == S_OK && unblk() == S_OK);
        DWORD pq = 99;
        CHECK(privq(&pq) == S_OK && pq == 0 && privq(NULL) == E_POINTER);
        CHECK(tr_err(E_FAIL, "mfplat.c", 1, "test_mfext_helpers429", 0) == E_FAIL);
        tr_enter("test_mfext_helpers429", NULL, 0, 0);
    }

}

static void test_mfext_net429(HMODULE mfplat, HMODULE mf)
{
    HRESULT (WINAPI *from_name)(LPCWSTR, void *, DWORD *) = FN429(mfplat, MFGetSockaddrFromNumericName);
    HRESULT (WINAPI *to_name)(const void *, DWORD, LPWSTR, DWORD *, DWORD) = FN429(mfplat, MFGetNumericNameFromSockaddr);
    BOOL (WINAPI *compare)(const void *, const void *) = FN429(mfplat, MFCompareSockaddrAddresses);
    HRESULT (WINAPI *any)(USHORT, void *) = FN429(mfplat, MFSetSockaddrAny);
    HRESULT (WINAPI *cred_cache)(ICredCache429 **) = FN429(mf, MFCreateCredentialCache);
    HRESULT (WINAPI *proxy)(LPCWSTR, IPropertyStore *, IProxy429 **) = FN429(mf, MFCreateProxyLocator);
    CHECK(from_name && to_name && compare && any && cred_cache && proxy);
    if (!from_name || !to_name || !compare || !any || !cred_cache || !proxy) return;

    SOCKADDR_STORAGE s1, s2, s3;
    DWORD len = sizeof s1;
    WCHAR name[64];
    DWORD cch = 64;
    CHECK(from_name(L"192.168.1.5:8080", &s1, &len) == S_OK && len == sizeof(SOCKADDR_IN) && s1.ss_family == AF_INET &&
          ((SOCKADDR_IN *)&s1)->sin_port == htons(8080));
    CHECK(to_name(&s1, len, name, &cch, 0) == S_OK && !wcscmp(name, L"192.168.1.5") && cch == 12);
    cch = 3;
    CHECK(to_name(&s1, len, name, &cch, 0) == E_NOT_SUFFICIENT_BUFFER && cch == 12);
    len = sizeof s2;
    CHECK(from_name(L"192.168.1.5:9", &s2, &len) == S_OK && compare(&s1, &s2));   /* ports do not matter */
    len = sizeof s3;
    CHECK(from_name(L"[::1]:554", &s3, &len) == S_OK && len == sizeof(SOCKADDR_IN6) && s3.ss_family == AF_INET6 &&
          ((SOCKADDR_IN6 *)&s3)->sin6_port == htons(554));
    cch = 64;
    CHECK(to_name(&s3, len, name, &cch, 0) == S_OK && !wcscmp(name, L"::1"));
    CHECK(!compare(&s1, &s3));
    len = 8;
    CHECK(from_name(L"10.0.0.1", &s2, &len) == E_NOT_SUFFICIENT_BUFFER && len == sizeof(SOCKADDR_IN));
    len = sizeof s2;
    CHECK(from_name(L"not.numeric", &s2, &len) == E_INVALIDARG && from_name(NULL, &s2, &len) == E_POINTER);
    memset(&s2, 0xCC, sizeof s2);
    CHECK(any(AF_INET6, &s2) == S_OK && s2.ss_family == AF_INET6 && IN6_IS_ADDR_UNSPECIFIED(&((SOCKADDR_IN6 *)&s2)->sin6_addr));
    CHECK(any(AF_IPX, &s2) == E_INVALIDARG);

    /* the credential cache */
    ICredCache429 *cache = NULL;
    INetCred429 *c1 = NULL, *c2 = NULL;
    DWORD req = 0, cb = 0;
    BYTE buf[16];
    CHECK(cred_cache(&cache) == S_OK && cache);
    if (cache) {
        CHECK(cache->lpVtbl->GetCredential(cache, L"http://Host/a", L"realm", 0, &c1, &req) == S_OK && c1 && req == 1);   /* REQUIRE_PROMPT */
        CHECK(c1->lpVtbl->SetUser(c1, (BYTE *)"user", 4, FALSE) == S_OK && c1->lpVtbl->SetPassword(c1, (BYTE *)"pw", 2, FALSE) == S_OK);
        CHECK(cache->lpVtbl->GetCredential(cache, L"HTTP://host/A", L"REALM", 0, &c2, &req) == S_OK && c2 == c1 && req == 0);
        CHECK(c2->lpVtbl->GetUser(c2, NULL, &cb, FALSE) == S_OK && cb == 4);
        cb = 2;
        CHECK(c2->lpVtbl->GetUser(c2, buf, &cb, FALSE) == E_NOT_SUFFICIENT_BUFFER && cb == 4);
        cb = sizeof buf;
        CHECK(c2->lpVtbl->GetPassword(c2, buf, &cb, FALSE) == S_OK && cb == 2 && !memcmp(buf, "pw", 2));
        c2->lpVtbl->Release(c2);
        CHECK(cache->lpVtbl->SetUserOptions(cache, c1, 1 /* SAVE */) == S_OK && cache->lpVtbl->SetGood(cache, c1, FALSE) == S_OK);
        CHECK(cache->lpVtbl->GetCredential(cache, L"http://host/a", L"realm", 0, &c2, &req) == S_OK && req == 3);   /* PROMPT | SAVE_SELECTED */
        c2->lpVtbl->Release(c2);
        BOOL logged = FALSE;
        CHECK(cache->lpVtbl->GetCredential(cache, L"http://other/", NULL, 4 /* LOGGED_ON_USER */, &c2, &req) == S_OK && req == 0 &&
              c2->lpVtbl->LoggedOnUser(c2, &logged) == S_OK && logged);
        c2->lpVtbl->Release(c2);
        CHECK(cache->lpVtbl->SetGood(cache, NULL, TRUE) == E_POINTER);
        c1->lpVtbl->Release(c1);
        cache->lpVtbl->Release(cache);
    }

    /* the proxy locator: at least the direct connection */
    IProxy429 *loc = NULL, *clone = NULL;
    CHECK(proxy(L"HTTP", NULL, &loc) == S_OK && loc);
    if (loc) {
        cch = 0;
        CHECK(loc->lpVtbl->GetCurrentProxy(loc, NULL, &cch) == MF_E_INVALIDREQUEST);
        CHECK(loc->lpVtbl->FindFirstProxy(loc, L"host", L"http://host/", FALSE) == S_OK);
        CHECK(loc->lpVtbl->GetCurrentProxy(loc, NULL, &cch) == E_NOT_SUFFICIENT_BUFFER && cch >= 1);
        HRESULT hr = S_OK;
        int steps = 0;
        while (hr == S_OK && steps < 8) { hr = loc->lpVtbl->FindNextProxy(loc); steps++; }
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS));
        cch = 64;
        CHECK(loc->lpVtbl->GetCurrentProxy(loc, name, &cch) == S_OK && cch == 1 && !name[0]);   /* last: direct */
        CHECK(loc->lpVtbl->RegisterProxyResult(loc, S_OK) == S_OK && loc->lpVtbl->Clone(loc, &clone) == S_OK && clone);
        if (clone) clone->lpVtbl->Release(clone);
        loc->lpVtbl->Release(loc);
    }
    CHECK(proxy(NULL, NULL, &loc) == E_POINTER);
    /* sockets, adapters, async host lookup */
    HRESULT (WINAPI *mk_sock)(int, int, int, SOCKET *) = FN429(mfplat, MFCreateSocket);
    HRESULT (WINAPI *mk_lstn)(int, USHORT, SOCKET *) = FN429(mfplat, MFCreateSocketListener);
    HRESULT (WINAPI *mk_udp)(const void *, DWORD, DWORD, DWORD, DWORD, SOCKET *, SOCKET *, USHORT *, USHORT *) = FN429(mfplat, MFCreateUdpSockets);
    HRESULT (WINAPI *get_adap)(ULONG, void **) = FN429(mfplat, MFGetAdaptersAddresses);
    HRESULT (WINAPI *free_adap)(void *) = FN429(mfplat, MFFreeAdaptersAddresses);
    HRESULT (WINAPI *beg_host)(LPCWSTR, IMFAsyncCallback *, IUnknown *) = FN429(mfplat, MFBeginGetHostByName);
    HRESULT (WINAPI *end_host)(IMFAsyncResult *, void *, DWORD *) = FN429(mfplat, MFEndGetHostByName);
    CHECK(mk_sock && mk_lstn && mk_udp && get_adap && free_adap && beg_host && end_host);
    if (mk_sock && mk_lstn && mk_udp && get_adap && free_adap && beg_host && end_host) {
        SOCKET s = INVALID_SOCKET, s_rtp = INVALID_SOCKET, s_rtcp = INVALID_SOCKET;
        USHORT rp = 0, cp = 0;
        CHECK(mk_sock(AF_INET, SOCK_STREAM, IPPROTO_TCP, &s) == S_OK && s != INVALID_SOCKET);
        if (s != INVALID_SOCKET) closesocket(s);
        CHECK(mk_sock(AF_IPX, SOCK_STREAM, 0, &s) == E_INVALIDARG);
        CHECK(mk_lstn(AF_INET, 0, &s) == S_OK && s != INVALID_SOCKET);
        if (s != INVALID_SOCKET) closesocket(s);
        CHECK(mk_udp(NULL, 0, 0, 0, 0, &s_rtp, &s_rtcp, &rp, &cp) == S_OK && s_rtp != INVALID_SOCKET && s_rtcp != INVALID_SOCKET &&
              (rp & 1) == 0 && cp == rp + 1);
        if (s_rtp != INVALID_SOCKET) closesocket(s_rtp);
        if (s_rtcp != INVALID_SOCKET) closesocket(s_rtcp);
        void *al = NULL;
        CHECK(get_adap(AF_UNSPEC, &al) == S_OK);
        CHECK(free_adap(al) == S_OK);
        Cb429 hcb = { { &cb429_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL, NULL };
        CHECK(beg_host(L"127.0.0.1", &hcb.iface, NULL) == S_OK);
        CHECK(WaitForSingleObject(hcb.done, 5000) == WAIT_OBJECT_0 && hcb.status == S_OK && hcb.result);
        if (hcb.result) {
            SOCKADDR_STORAGE hs; DWORD hlen = sizeof hs;
            CHECK(end_host(hcb.result, &hs, &hlen) == S_OK && hs.ss_family == AF_INET);
            IMFAsyncResult_Release(hcb.result);
        }
        for (int wi = 0; wi < 200 && InterlockedCompareExchange(&hcb.ref, 0, 0) != 1; wi++) Sleep(10);
        CloseHandle(hcb.done);
    }

}

static void test_mfext_propstore429(HMODULE mf)
{
    HRESULT (WINAPI *copy_store)(IPropertyStore *, IPropertyStore *, DWORD) = FN429(mf, CopyPropertyStore);
    HRESULT (WINAPI *merge_store)(IPropertyStore *, IPropertyStore *, DWORD) = FN429(mf, MergePropertyStore);
    HRESULT (WINAPI *append)(PROPVARIANT *, const PROPVARIANT *) = FN429(mf, AppendPropVariant);
    HRESULT (WINAPI *extract)(const PROPVARIANT *, ULONG, PROPVARIANT *) = FN429(mf, ExtractPropVariant);
    HRESULT (WINAPI *convert)(PROPVARIANT *, VARTYPE) = FN429(mf, ConvertPropVariant);
    HRESULT (WINAPI *mk_offset)(DWORD, LONGLONG, PROPVARIANT *) = FN429(mf, MFCreateSequencerSegmentOffset);
    HRESULT (WINAPI *read_offset)(const PROPVARIANT *, DWORD *, LONGLONG *) = FN429(mf, MFReadSequencerSegmentOffset);
    CHECK(copy_store && merge_store && append && extract && convert && read_offset);
    if (!copy_store || !merge_store || !append || !extract || !convert || !read_offset) return;

    static const PROPERTYKEY ka = { { 0x1234, 0, 0, { 1 } }, 2 }, kb = { { 0x1234, 0, 0, { 1 } }, 3 };
    IPropertyStore *src = NULL, *dst = NULL;
    PROPVARIANT v, got;
    PropVariantInit(&v); PropVariantInit(&got);
    CHECK(PSCreateMemoryPropertyStore(&IID_IPropertyStore, (void **)&src) == S_OK);
    CHECK(PSCreateMemoryPropertyStore(&IID_IPropertyStore, (void **)&dst) == S_OK);
    v.vt = VT_UI4; v.ulVal = 1; IPropertyStore_SetValue(src, &ka, &v);
    v.vt = VT_LPWSTR; v.pwszVal = (LPWSTR)L"x"; IPropertyStore_SetValue(src, &kb, &v);
    v.vt = VT_UI4; v.ulVal = 9; IPropertyStore_SetValue(dst, &ka, &v);
    CHECK(merge_store(src, dst, 0) == S_OK);
    CHECK(IPropertyStore_GetValue(dst, &ka, &got) == S_OK && got.vt == VT_UI4 && got.ulVal == 9); PropVariantClear(&got);
    CHECK(IPropertyStore_GetValue(dst, &kb, &got) == S_OK && got.vt == VT_LPWSTR && !wcscmp(got.pwszVal, L"x")); PropVariantClear(&got);
    CHECK(copy_store(src, dst, 0) == S_OK);
    CHECK(IPropertyStore_GetValue(dst, &ka, &got) == S_OK && got.ulVal == 1); PropVariantClear(&got);
    CHECK(copy_store(NULL, dst, 0) == E_POINTER);
    IPropertyStore_Release(src); IPropertyStore_Release(dst);

    /* Append/Extract/Convert */
    PROPVARIANT vec;
    PropVariantInit(&vec);
    v.vt = VT_UI4; v.ulVal = 5;
    CHECK(append(&vec, &v) == S_OK && vec.vt == (VT_VECTOR | VT_VARIANT) && vec.capropvar.cElems == 1);
    v.vt = VT_LPWSTR; v.pwszVal = (LPWSTR)L"two";
    CHECK(append(&vec, &v) == S_OK && vec.capropvar.cElems == 2);
    CHECK(extract(&vec, 1, &got) == S_OK && got.vt == VT_LPWSTR && !wcscmp(got.pwszVal, L"two")); PropVariantClear(&got);
    CHECK(extract(&vec, 2, &got) == E_INVALIDARG);
    PropVariantClear(&vec);
    static ULONG u4[2] = { 10, 20 };
    PROPVARIANT typed;
    PropVariantInit(&typed);
    v.vt = VT_VECTOR | VT_UI4; v.caul.cElems = 2; v.caul.pElems = u4;
    CHECK(PropVariantCopy(&typed, &v) == S_OK);
    v.vt = VT_UI4; v.ulVal = 30;
    CHECK(append(&typed, &v) == S_OK && typed.caul.cElems == 3 && typed.caul.pElems[2] == 30);
    v.vt = VT_R8; v.dblVal = 1;
    CHECK(append(&typed, &v) == DISP_E_TYPEMISMATCH);
    CHECK(extract(&typed, 0, &got) == S_OK && got.vt == VT_UI4 && got.ulVal == 10);
    PropVariantClear(&typed);
    v.vt = VT_UI4; v.ulVal = 7;
    CHECK(convert(&v, VT_LPWSTR) == S_OK && v.vt == VT_LPWSTR && !wcscmp(v.pwszVal, L"7")); PropVariantClear(&v);
    CHECK(append(NULL, &v) == E_POINTER);

    /* sequencer segment offsets */
    PROPVARIANT seg;
    DWORD id = 0; LONGLONG off = 0;
    PropVariantInit(&seg);
    CHECK(mk_offset && mk_offset(5, 123456, &seg) == S_OK);
    CHECK(read_offset(&seg, &id, &off) == S_OK && id == 5 && off == 123456);
    PropVariantClear(&seg);
    v.vt = VT_UI4;
    CHECK(read_offset(&v, &id, &off) == E_INVALIDARG && read_offset(NULL, &id, &off) == E_POINTER);
}

static void test_mfext_transcode429(HMODULE mf)
{
    HRESULT (WINAPI *mk_profile)(ITranscodeProfile429 **) = FN429(mf, MFCreateTranscodeProfile);
    HRESULT (WINAPI *mk_sink_act)(IMFActivate **) = FN429(mf, MFCreateTranscodeSinkActivate);
    HRESULT (WINAPI *mk_topo)(IMFMediaSource *, LPCWSTR, ITranscodeProfile429 *, IMFTopology **) = FN429(mf, MFCreateTranscodeTopology);
    HRESULT (WINAPI *wma_act)(IMFMediaType *, IPropertyStore *, IMFActivate **) = FN429(mf, MFCreateWMAEncoderActivate);
    HRESULT (WINAPI *dev_act)(IMFAttributes *, IMFActivate **) = FN429(mf, MFCreateDeviceSourceActivate);
    HRESULT (WINAPI *pmp_session)(DWORD, IMFAttributes *, IMFMediaSession **, IMFActivate **) = FN429(mf, MFCreatePMPMediaSession);
    HRESULT (WINAPI *pmp_server)(DWORD, IPmp429 **) = FN429(mf, MFCreatePMPServer);
    CHECK(mk_profile && mk_sink_act && mk_topo && wma_act && dev_act && pmp_session && pmp_server);
    if (!mk_profile || !mk_sink_act || !mk_topo || !wma_act || !dev_act || !pmp_session || !pmp_server) return;

    ITranscodeProfile429 *prof = NULL;
    IMFAttributes *audio = NULL, *video = NULL, *cont = NULL, *got = NULL;
    UINT32 u = 0;
    GUID g;
    CHECK(mk_profile(&prof) == S_OK && prof);
    if (!prof) return;
    MFCreateAttributes(&audio, 0); MFCreateAttributes(&video, 0); MFCreateAttributes(&cont, 0);
    IMFAttributes_SetGUID(audio, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFAttributes_SetUINT32(audio, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFAttributes_SetUINT32(audio, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFAttributes_SetUINT32(audio, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFAttributes_SetUINT32(audio, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    IMFAttributes_SetUINT32(audio, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);
    IMFAttributes_SetGUID(video, &MF_MT_SUBTYPE, &MFVideoFormat_WMV3);
    IMFAttributes_SetUINT64(video, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 48);
    IMFAttributes_SetGUID(cont, &ContainerType_key429, &Container_ASF429);
    CHECK(prof->lpVtbl->GetAudioAttributes(prof, &got) == S_OK && !got);
    CHECK(prof->lpVtbl->SetAudioAttributes(prof, audio) == S_OK && prof->lpVtbl->SetVideoAttributes(prof, video) == S_OK &&
          prof->lpVtbl->SetContainerAttributes(prof, cont) == S_OK);
    IMFAttributes_SetUINT32(audio, &MF_MT_AUDIO_NUM_CHANNELS, 6);   /* the profile took a snapshot */
    CHECK(prof->lpVtbl->GetAudioAttributes(prof, &got) == S_OK && got && got != audio);
    if (got) {
        CHECK(IMFAttributes_GetUINT32(got, &MF_MT_AUDIO_NUM_CHANNELS, &u) == S_OK && u == 2);
        IMFAttributes_SetUINT32(got, &MF_MT_AUDIO_NUM_CHANNELS, 1);
        IMFAttributes_Release(got);
    }
    CHECK(prof->lpVtbl->GetAudioAttributes(prof, &got) == S_OK && IMFAttributes_GetUINT32(got, &MF_MT_AUDIO_NUM_CHANNELS, &u) == S_OK && u == 2);
    if (got) IMFAttributes_Release(got);
    CHECK(prof->lpVtbl->GetContainerAttributes(prof, &got) == S_OK && IMFAttributes_GetGUID(got, &ContainerType_key429, &g) == S_OK &&
          IsEqualGUID(&g, &Container_ASF429));
    if (got) IMFAttributes_Release(got);
    void *unk = NULL;
    CHECK(prof->lpVtbl->QueryInterface(prof, &IID_Profile429, &unk) == S_OK && unk == prof);
    if (unk) prof->lpVtbl->Release(prof);

    /* the transcode sink activate: sink info, then the ASF sink on a file */
    IMFActivate *act = NULL;
    ISinkInfo429 *info = NULL;
    CHECK(mk_sink_act(&act) == S_OK && act);
    CHECK(IMFActivate_QueryInterface(act, &IID_SinkInfo429, (void **)&info) == S_OK && info);
    if (info) {
        SINK_INFO429 si;
        IMFMediaSink *sink = NULL;
        CHECK(info->lpVtbl->GetSinkInfo(info, &si) == MF_E_TRANSCODE_INVALID_PROFILE);
        CHECK(info->lpVtbl->SetProfile(info, prof) == S_OK);
        CHECK(info->lpVtbl->GetSinkInfo(info, &si) == S_OK && si.dwVideoStreamID == 1 && si.dwAudioStreamID == 2 &&
              si.pVideoMediaType && si.pAudioMediaType);
        if (si.pVideoMediaType) {
            CHECK(IMFMediaType_GetGUID(si.pVideoMediaType, &MF_MT_MAJOR_TYPE, &g) == S_OK && IsEqualGUID(&g, &MFMediaType_Video));
            IMFMediaType_Release(si.pVideoMediaType);
        }
        if (si.pAudioMediaType) IMFMediaType_Release(si.pAudioMediaType);
        CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == MF_E_NOT_INITIALIZED);
        CHECK(info->lpVtbl->SetOutputFile(info, L"mfext429_transcode.asf") == S_OK);
        CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == S_OK && sink);
        if (sink) {
            DWORD n = 0;
            IMFStreamSink *ss = NULL;
            CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == S_OK && n == 2);
            CHECK(IMFMediaSink_GetStreamSinkById(sink, 2, &ss) == S_OK && ss);
            if (ss) IMFStreamSink_Release(ss);
            IMFMediaSink_Release(sink);
        }
        CHECK(IMFActivate_ShutdownObject(act) == S_OK);
        info->lpVtbl->Release(info);
    }
    if (act) IMFActivate_Release(act);
    DeleteFileW(L"mfext429_transcode.asf");

    /* the transcode topology over a two-stream source made of fake sources (aggregate) */
    HRESULT (WINAPI *mk_agg)(IMFCollection *, IMFMediaSource **) = FN429(mf, MFCreateAggregateSource);
    IMFCollection *coll = NULL;
    IMFMediaSource *fa = fake_source429(&MFMediaType_Audio, 1), *fv = fake_source429(&MFMediaType_Video, 2), *agg = NULL;
    mk_coll429(&coll);
    CHECK(mk_agg && mk_agg(coll, &agg) == E_INVALIDARG && !agg);   /* empty */
    IMFCollection_AddElement(coll, (IUnknown *)audio);
    CHECK(mk_agg(coll, &agg) == E_INVALIDARG);                      /* not a source */
    IMFCollection_RemoveAllElements(coll);
    IMFCollection_AddElement(coll, (IUnknown *)fa);
    IMFCollection_AddElement(coll, (IUnknown *)fv);
    CHECK(mk_agg(coll, &agg) == S_OK && agg);
    if (agg) {
        IMFPresentationDescriptor *pd = NULL;
        DWORD n = 0, caps = 0;
        CHECK(IMFMediaSource_GetCharacteristics(agg, &caps) == S_OK && caps == (MFMEDIASOURCE_CAN_SEEK | MFMEDIASOURCE_CAN_PAUSE));
        CHECK(IMFMediaSource_CreatePresentationDescriptor(agg, &pd) == S_OK && pd);
        if (pd) {
            CHECK(IMFPresentationDescriptor_GetStreamDescriptorCount(pd, &n) == S_OK && n == 2);
            PROPVARIANT pos; PropVariantInit(&pos);
            CHECK(IMFMediaSource_Start(agg, pd, NULL, &pos) == S_OK);
            CHECK(((FakeSrc429 *)fa)->starts == 1 && ((FakeSrc429 *)fv)->starts == 1);
            /* both members report MESourceStarted: the aggregate reports it once */
            int started = 0;
            for (int i = 0; i < 200; i++) {
                IMFMediaEvent *ev = NULL;
                if (IMFMediaSource_GetEvent(agg, MF_EVENT_FLAG_NO_WAIT, &ev) == S_OK) {
                    MediaEventType t = 0;
                    IMFMediaEvent_GetType(ev, &t);
                    if (t == MESourceStarted) started++;
                    IMFMediaEvent_Release(ev);
                    continue;
                }
                if (started && i > 20) break;
                Sleep(10);
            }
            CHECK(started == 1);
            CHECK(IMFMediaSource_Stop(agg) == S_OK && ((FakeSrc429 *)fa)->stops == 1);
            IMFPresentationDescriptor_DeselectStream(pd, 0);
            IMFPresentationDescriptor_DeselectStream(pd, 1);
            CHECK(IMFMediaSource_Start(agg, pd, NULL, &pos) == E_INVALIDARG);   /* nothing selected */
            IMFPresentationDescriptor_Release(pd);
        }
        /* MFCreateTranscodeTopology: a source and an output node per profile stream */
        IMFTopology *topo = NULL;
        WORD nodes = 0;
        CHECK(mk_topo(agg, L"mfext429_topo.asf", prof, &topo) == S_OK && topo);
        if (topo) {
            CHECK(IMFTopology_GetNodeCount(topo, &nodes) == S_OK && nodes == 4);
            IMFCollection *outs = NULL;
            CHECK(IMFTopology_GetOutputNodeCollection(topo, &outs) == S_OK && IMFCollection_GetElementCount(outs, &n) == S_OK && n == 2);
            if (outs) IMFCollection_Release(outs);
            IMFTopology_Release(topo);
        }
        CHECK(mk_topo(agg, NULL, prof, &topo) == E_INVALIDARG && mk_topo(agg, L"x", prof, NULL) == E_POINTER);
        CHECK(IMFMediaSource_Shutdown(agg) == S_OK && IMFMediaSource_Shutdown(agg) == MF_E_SHUTDOWN);
        CHECK(IMFMediaSource_GetCharacteristics(agg, &caps) == MF_E_SHUTDOWN);
        IMFMediaSource_Release(agg);
    }
    DeleteFileW(L"mfext429_topo.asf");
    IMFCollection_Release(coll);
    IMFMediaSource_Release(fa);
    IMFMediaSource_Release(fv);

    /* a container without a stream type the source has: no matching streams */
    IMFAttributes_SetGUID(cont, &ContainerType_key429, &Container_MPEG4_429);
    prof->lpVtbl->SetContainerAttributes(prof, cont);
    prof->lpVtbl->SetVideoAttributes(prof, NULL);
    IMFMediaSource *only_video = fake_source429(&MFMediaType_Video, 3);
    IMFTopology *topo = (IMFTopology *)1;
    CHECK(mk_topo(only_video, L"mfext429_none.mp4", prof, &topo) == MF_E_TRANSCODE_PROFILE_NO_MATCHING_STREAMS && !topo);
    IMFMediaSource_Release(only_video);
    prof->lpVtbl->Release(prof);
    IMFAttributes_Release(audio); IMFAttributes_Release(video); IMFAttributes_Release(cont);

    /* encoder and device source activates */
    IMFMediaType *vt = video_type429(), *at = NULL;
    CHECK(wma_act(vt, NULL, &act) == MF_E_INVALIDMEDIATYPE && wma_act(NULL, NULL, &act) == E_INVALIDARG);
    MFCreateMediaType(&at);
    IMFMediaType_SetGUID(at, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(at, &MF_MT_SUBTYPE, &MFAudioFormat_WMAudioV8);
    CHECK(wma_act(at, NULL, &act) == S_OK && act);
    if (act) IMFActivate_Release(act);
    IMFMediaType_Release(at); IMFMediaType_Release(vt);
    IMFAttributes *da = NULL;
    MFCreateAttributes(&da, 1);
    IMFAttributes_SetGUID(da, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_AUDCAP_GUID);
    CHECK(dev_act(NULL, &act) == E_INVALIDARG);
    CHECK(dev_act(da, &act) == S_OK && act && IMFActivate_GetGUID(act, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE, &g) == S_OK &&
          IsEqualGUID(&g, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_AUDCAP_GUID));
    if (act) IMFActivate_Release(act);
    IMFAttributes_Release(da);

    /* PMP */
    IMFMediaSession *session = NULL;
    IMFActivate *enabler = (IMFActivate *)1;
    CHECK(pmp_session(0, NULL, &session, &enabler) == S_OK && session && !enabler);
    if (session) { IMFMediaSession_Shutdown(session); IMFMediaSession_Release(session); }
    IPmp429 *srv = NULL;
    CHECK(pmp_server(0, &srv) == S_OK && srv);

    HRESULT (WINAPI *wmv_act)(IMFMediaType *, IPropertyStore *, IMFActivate **) = FN429(mf, MFCreateWMVEncoderActivate);
    HRESULT (WINAPI *pmp_host)(DWORD, IUnknown **, IMFActivate **) = FN429(mf, MFCreatePMPHost);
    CHECK(wmv_act && pmp_host);
    if (wmv_act) {
        IMFMediaType *vt2 = video_type429();
        IMFActivate *va = NULL;
        CHECK(wmv_act(vt2, NULL, &va) == S_OK && va);
        if (va) IMFActivate_Release(va);
        IMFMediaType_Release(vt2);
    }
    if (pmp_host) {
        IUnknown *ph = NULL;
        IMFActivate *pe = (IMFActivate *)1;
        CHECK(pmp_host(0, &ph, &pe) == S_OK && ph && !pe);
        if (ph) IUnknown_Release(ph);
    }
    if (srv) {
        CHECK(srv->lpVtbl->LockProcess(srv) == S_OK && srv->lpVtbl->UnlockProcess(srv) == S_OK);
        CHECK(srv->lpVtbl->UnlockProcess(srv) == E_UNEXPECTED);
        srv->lpVtbl->Release(srv);
    }
}

static void test_mfext_asf429(HMODULE mf)
{
    HRESULT (WINAPI *mk_ci)(IMFASFContentInfo **) = FN429(mf, MFCreateASFContentInfo);
    HRESULT (WINAPI *mk_prof)(IMFASFProfile **) = FN429(mf, MFCreateASFProfile);
    HRESULT (WINAPI *prof_from_pd)(IMFPresentationDescriptor *, IMFASFProfile **) = FN429(mf, MFCreateASFProfileFromPresentationDescriptor);
    HRESULT (WINAPI *pd_from_prof)(IMFASFProfile *, IMFPresentationDescriptor **) = FN429(mf, MFCreatePresentationDescriptorFromASFProfile);
    HRESULT (WINAPI *mk_split)(IMFASFSplitter **) = FN429(mf, MFCreateASFSplitter);
    HRESULT (WINAPI *mk_mux)(IMFASFMultiplexer **) = FN429(mf, MFCreateASFMultiplexer);
    HRESULT (WINAPI *mk_idx)(IMFASFIndexer **) = FN429(mf, MFCreateASFIndexer);
    HRESULT (WINAPI *mk_idx_bs)(IMFByteStream *, QWORD, IMFByteStream **) = FN429(mf, MFCreateASFIndexerByteStream);
    HRESULT (WINAPI *mk_sel)(IMFASFProfile *, IMFASFStreamSelector **) = FN429(mf, MFCreateASFStreamSelector);
    HRESULT (WINAPI *mk_sink)(IMFByteStream *, IMFMediaSink **) = FN429(mf, MFCreateASFMediaSink);
    HRESULT (WINAPI *mk_sink_act)(LPCWSTR, IMFASFContentInfo *, IMFActivate **) = FN429(mf, MFCreateASFMediaSinkActivate);
    CHECK(mk_ci && mk_prof && prof_from_pd && pd_from_prof && mk_split && mk_mux && mk_idx && mk_idx_bs && mk_sel && mk_sink && mk_sink_act);
    if (!mk_ci || !mk_prof || !prof_from_pd || !pd_from_prof || !mk_split || !mk_mux || !mk_idx || !mk_idx_bs || !mk_sel || !mk_sink || !mk_sink_act)
        return;

    /* a profile: video stream 1 (WMV3 with codec data and a payload extension), audio stream 2 (PCM) */
    IMFASFProfile *prof = NULL, *prof2 = NULL;
    IMFASFStreamConfig *sc = NULL, *sc2 = NULL;
    IMFMediaType *vt = video_type429(), *at = audio_type429(), *mt = NULL;
    DWORD n = 0;
    WORD num = 0, wn = 0;
    GUID g;
    CHECK(mk_prof(&prof) == S_OK && prof);
    if (!prof) return;
    CHECK(IMFASFProfile_CreateStream(prof, at, &sc) == S_OK && sc);
    CHECK(IMFASFStreamConfig_SetStreamNumber(sc, 0) == MF_E_INVALIDSTREAMNUMBER && IMFASFStreamConfig_SetStreamNumber(sc, 128) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFASFStreamConfig_SetStreamNumber(sc, 2) == S_OK && IMFASFStreamConfig_GetStreamNumber(sc) == 2);
    CHECK(IMFASFStreamConfig_GetStreamType(sc, &g) == S_OK && IsEqualGUID(&g, &MFMediaType_Audio));
    CHECK(IMFASFProfile_SetStream(prof, sc) == S_OK);
    IMFASFStreamConfig_Release(sc);
    CHECK(IMFASFProfile_CreateStream(prof, vt, &sc) == S_OK);
    IMFASFStreamConfig_SetStreamNumber(sc, 1);
    BYTE info[3] = { 4, 5, 6 };
    CHECK(IMFASFStreamConfig_AddPayloadExtension(sc, ExtId429, 4, info, 3) == S_OK);
    CHECK(IMFASFStreamConfig_GetPayloadExtensionCount(sc, &wn) == S_OK && wn == 1);
    CHECK(IMFASFStreamConfig_Clone(sc, &sc2) == S_OK && sc2 && IMFASFStreamConfig_GetStreamNumber(sc2) == 1);
    if (sc2) {
        DWORD cb = 0; WORD ds = 0; BYTE ib[8];
        CHECK(IMFASFStreamConfig_GetPayloadExtension(sc2, 0, &g, &ds, NULL, &cb) == S_OK && cb == 3 && ds == 4 && IsEqualGUID(&g, &ExtId429));
        cb = 1;
        CHECK(IMFASFStreamConfig_GetPayloadExtension(sc2, 0, &g, &ds, ib, &cb) == MF_E_BUFFERTOOSMALL && cb == 3);
        CHECK(IMFASFStreamConfig_GetPayloadExtension(sc2, 1, &g, &ds, NULL, &cb) == MF_E_INVALIDINDEX);
        IMFASFStreamConfig_Release(sc2);
    }
    CHECK(IMFASFProfile_SetStream(prof, sc) == S_OK);
    IMFASFStreamConfig_Release(sc);
    CHECK(IMFASFProfile_GetStreamCount(prof, &n) == S_OK && n == 2);
    CHECK(IMFASFProfile_GetStreamByNumber(prof, 2, &sc) == S_OK && sc);
    if (sc) IMFASFStreamConfig_Release(sc);
    CHECK(IMFASFProfile_GetStreamByNumber(prof, 5, &sc) == MF_E_INVALIDSTREAMNUMBER && IMFASFProfile_RemoveStream(prof, 5) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFASFProfile_GetStream(prof, 2, &num, &sc) == MF_E_INVALIDINDEX);
    IMFASFMutualExclusion *mx = NULL;
    DWORD rec = 0;
    CHECK(IMFASFProfile_CreateMutualExclusion(prof, &mx) == S_OK && IMFASFMutualExclusion_AddRecord(mx, &rec) == S_OK && rec == 0);
    CHECK(IMFASFMutualExclusion_AddStreamForRecord(mx, 0, 1) == S_OK && IMFASFProfile_AddMutualExclusion(prof, mx) == S_OK);
    CHECK(IMFASFProfile_GetMutualExclusionCount(prof, &n) == S_OK && n == 1);
    IMFASFMutualExclusion_Release(mx);
    CHECK(IMFASFProfile_Clone(prof, &prof2) == S_OK && prof2 && IMFASFProfile_GetStreamCount(prof2, &n) == S_OK && n == 2);
    if (prof2) IMFASFProfile_Release(prof2);

    /* the content info: header generation, size query, parsing back */
    IMFASFContentInfo *ci = NULL, *ci2 = NULL;
    IMFMediaBuffer *hb = NULL;
    DWORD hsize = 0;
    QWORD qsize = 0;
    CHECK(mk_ci(&ci) == S_OK && ci);
    CHECK(IMFASFContentInfo_GenerateHeader(ci, NULL, &hsize) == MF_E_NOT_INITIALIZED);
    CHECK(IMFASFContentInfo_SetProfile(ci, prof) == S_OK);
    CHECK(IMFASFContentInfo_GenerateHeader(ci, NULL, &hsize) == S_OK && hsize > 200);
    MFCreateMemoryBuffer(16, &hb);
    CHECK(IMFASFContentInfo_GenerateHeader(ci, hb, &hsize) == MF_E_BUFFERTOOSMALL);
    IMFMediaBuffer_Release(hb);
    MFCreateMemoryBuffer(hsize, &hb);
    CHECK(IMFASFContentInfo_GenerateHeader(ci, hb, &hsize) == S_OK);
    BYTE *hp = NULL; DWORD hcur = 0;
    IMFMediaBuffer_Lock(hb, &hp, NULL, &hcur);
    CHECK(hcur == hsize && !memcmp(hp, &AsfHeader429, 16));
    IMFMediaBuffer_Unlock(hb);
    CHECK(IMFASFContentInfo_GetHeaderSize(ci, hb, &qsize) == S_OK && qsize == hsize);   /* + the Data Object header */
    CHECK(mk_ci(&ci2) == S_OK);
    CHECK(IMFASFContentInfo_ParseHeader(ci2, hb, 0) == S_OK);
    CHECK(IMFASFContentInfo_ParseHeader(ci2, hb, 4) == E_INVALIDARG);
    IMFMediaBuffer_Release(hb);
    CHECK(IMFASFContentInfo_GetProfile(ci2, &prof2) == S_OK && prof2);
    if (prof2) {
        CHECK(IMFASFProfile_GetStreamCount(prof2, &n) == S_OK && n == 2);
        CHECK(IMFASFProfile_GetStreamByNumber(prof2, 1, &sc) == S_OK && sc);
        if (sc) {
            BYTE cd[8]; UINT32 cdn = 0; UINT64 fs = 0;
            CHECK(IMFASFStreamConfig_GetPayloadExtensionCount(sc, &wn) == S_OK && wn == 1);
            CHECK(IMFASFStreamConfig_GetMediaType(sc, &mt) == S_OK && mt);
            if (mt) {
                CHECK(IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &g) == S_OK && IsEqualGUID(&g, &MFVideoFormat_WMV3));
                CHECK(IMFMediaType_GetUINT64(mt, &MF_MT_FRAME_SIZE, &fs) == S_OK && fs == (((UINT64)64 << 32) | 48));
                CHECK(IMFMediaType_GetBlob(mt, &MF_MT_USER_DATA, cd, sizeof cd, &cdn) == S_OK && cdn == 5 && cd[4] == 5);
                IMFMediaType_Release(mt);
            }
            IMFASFStreamConfig_Release(sc);
        }
        CHECK(IMFASFProfile_GetStreamByNumber(prof2, 2, &sc) == S_OK && sc);
        if (sc) {
            UINT32 ch = 0, rate = 0;
            CHECK(IMFASFStreamConfig_GetMediaType(sc, &mt) == S_OK && mt &&
                  IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, &ch) == S_OK && ch == 2 &&
                  IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate) == S_OK && rate == 44100);
            if (mt) IMFMediaType_Release(mt);
            IMFASFStreamConfig_Release(sc);
        }
        IMFASFProfile_Release(prof2);
    }
    {   /* a header that claims more than the buffer holds; not an ASF header; truncated/mismatched Data Object */
        BYTE bad[64] = { 0 };
        IMFMediaBuffer *bb = NULL;
        MFCreateMemoryBuffer(sizeof bad, &bb);
        memcpy(bad, &AsfHeader429, 16);
        bad[16] = 0x00; bad[17] = 0x10;   /* 4096 bytes */
        BYTE *p = NULL;
        IMFMediaBuffer_Lock(bb, &p, NULL, NULL); memcpy(p, bad, sizeof bad); IMFMediaBuffer_Unlock(bb);
        IMFMediaBuffer_SetCurrentLength(bb, sizeof bad);
        CHECK(IMFASFContentInfo_ParseHeader(ci2, bb, 0) == MF_E_ASF_PARSINGINCOMPLETE);
        IMFMediaBuffer_Lock(bb, &p, NULL, NULL); p[0] ^= 1; IMFMediaBuffer_Unlock(bb);
        CHECK(IMFASFContentInfo_GetHeaderSize(ci2, bb, &qsize) == MF_E_ASF_INVALIDDATA);
        IMFMediaBuffer_Release(bb);
        /* truncated inside the 50-byte Data Object header and mismatched Data Object GUID */
        IMFMediaBuffer *hb2 = NULL;
        MFCreateMemoryBuffer(hsize, &hb2);
        DWORD hs2 = hsize;
        CHECK(IMFASFContentInfo_GenerateHeader(ci, hb2, &hs2) == S_OK && hs2 == hsize);
        IMFMediaBuffer_SetCurrentLength(hb2, hsize - 10);
        CHECK(IMFASFContentInfo_ParseHeader(ci2, hb2, 0) == MF_E_ASF_PARSINGINCOMPLETE);
        IMFMediaBuffer_SetCurrentLength(hb2, hsize);
        IMFMediaBuffer_Lock(hb2, &p, NULL, NULL); p[hsize - 50] ^= 0xFF; IMFMediaBuffer_Unlock(hb2);
        CHECK(IMFASFContentInfo_ParseHeader(ci2, hb2, 0) == MF_E_ASF_INVALIDDATA);
        IMFMediaBuffer_Release(hb2);
    }
    IMFASFContentInfo_Release(ci2);

    /* presentation descriptors <-> profiles */
    IMFPresentationDescriptor *pd = NULL;
    CHECK(IMFASFContentInfo_GeneratePresentationDescriptor(ci, &pd) == S_OK && pd);
    if (pd) {
        UINT32 maxp = 0;
        IMFStreamDescriptor *sd = NULL; BOOL sel; DWORD id = 0;
        CHECK(IMFPresentationDescriptor_GetStreamDescriptorCount(pd, &n) == S_OK && n == 2);
        CHECK(IMFPresentationDescriptor_GetUINT32(pd, &PdMaxPacket429, &maxp) == S_OK && maxp >= 64);
        CHECK(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 0, &sel, &sd) == S_OK && sel &&
              IMFStreamDescriptor_GetStreamIdentifier(sd, &id) == S_OK && id == 2);
        if (sd) IMFStreamDescriptor_Release(sd);
        CHECK(prof_from_pd(pd, &prof2) == S_OK && prof2 && IMFASFProfile_GetStreamCount(prof2, &n) == S_OK && n == 2 &&
              IMFASFProfile_GetStreamByNumber(prof2, 1, &sc) == S_OK);
        if (sc) IMFASFStreamConfig_Release(sc);
        if (prof2) IMFASFProfile_Release(prof2);
        IMFPresentationDescriptor_Release(pd);
    }
    CHECK(pd_from_prof(prof, &pd) == S_OK && pd && IMFPresentationDescriptor_GetStreamDescriptorCount(pd, &n) == S_OK && n == 2);
    if (pd) IMFPresentationDescriptor_Release(pd);
    CHECK(pd_from_prof(NULL, &pd) == E_INVALIDARG && prof_from_pd(NULL, &prof2) == E_INVALIDARG);

    /* the stream selector */
    IMFASFStreamSelector *sel = NULL;
    CHECK(mk_sel(prof, &sel) == S_OK && sel);
    if (sel) {
        DWORD out = 0;
        WORD nums[4] = { 0 };
        ASF_SELECTION_STATUS st;
        CHECK(IMFASFStreamSelector_GetStreamCount(sel, &n) == S_OK && n == 2 && IMFASFStreamSelector_GetOutputCount(sel, &n) == S_OK && n == 2);
        CHECK(IMFASFStreamSelector_GetOutputFromStream(sel, 1, &out) == S_OK && IMFASFStreamSelector_GetOutputStreamNumbers(sel, out, nums) == S_OK && nums[0] == 1);
        CHECK(IMFASFStreamSelector_GetOutputFromStream(sel, 9, &out) == MF_E_INVALIDSTREAMNUMBER);
        CHECK(IMFASFStreamSelector_SetOutputOverride(sel, 0, ASF_STATUS_CLEANPOINTSONLY) == S_OK &&
              IMFASFStreamSelector_GetOutputOverride(sel, 0, &st) == S_OK && st == ASF_STATUS_CLEANPOINTSONLY);
        CHECK(IMFASFStreamSelector_GetBandwidthStepCount(sel, &n) == S_OK && n == 1);
        IMFASFStreamSelector_Release(sel);
    }

    /* variable-length (0xFFFF) payload extension in MuxCore with non-empty sample blob */
    {
        IMFASFProfile *vp = NULL; IMFASFStreamConfig *vsc = NULL; IMFASFContentInfo *vci = NULL; IMFASFMultiplexer *vmux = NULL;
        CHECK(mk_prof(&vp) == S_OK && IMFASFProfile_CreateStream(vp, vt, &vsc) == S_OK);
        IMFASFStreamConfig_SetStreamNumber(vsc, 1);
        CHECK(IMFASFStreamConfig_AddPayloadExtension(vsc, ExtId429, 0xFFFF, NULL, 0) == S_OK);
        CHECK(IMFASFProfile_SetStream(vp, vsc) == S_OK);
        CHECK(mk_ci(&vci) == S_OK && IMFASFContentInfo_SetProfile(vci, vp) == S_OK);
        CHECK(mk_mux(&vmux) == S_OK && IMFASFMultiplexer_Initialize(vmux, vci) == S_OK);
        IMFSample *vs = sample429(128, 3, 0, TRUE);
        BYTE vext[5] = { 10, 20, 30, 40, 50 };
        IMFSample_SetBlob(vs, &ExtId429, vext, sizeof vext);
        CHECK(IMFASFMultiplexer_ProcessSample(vmux, 1, vs, 0) == S_OK);
        CHECK(IMFASFMultiplexer_Flush(vmux) == S_OK);
        DWORD vst = 0; IMFSample *vpkt = NULL;
        CHECK(IMFASFMultiplexer_GetNextPacket(vmux, &vst, &vpkt) == S_OK && vpkt);
        if (vpkt) IMFSample_Release(vpkt);
        IMFSample_Release(vs); IMFASFMultiplexer_Release(vmux); IMFASFContentInfo_Release(vci);
        IMFASFStreamConfig_Release(vsc); IMFASFProfile_Release(vp);
    }

    /* multiplex: a 1000-byte key frame on stream 1 and a 20000-byte audio sample on stream 2 */
    IMFASFMultiplexer *mux = NULL;
    IMFSample *s1 = sample429(1000, 1, 0, TRUE), *s2 = sample429(20000, 2, 0, FALSE), *pkt = NULL;
    BYTE *all = NULL; size_t all_len = 0;
    DWORD npackets = 0, status = 0, psize = 0;
    CHECK(mk_mux(&mux) == S_OK && mux);
    CHECK(IMFASFMultiplexer_ProcessSample(mux, 1, s1, 0) == MF_E_NOT_INITIALIZED);
    CHECK(IMFASFMultiplexer_Initialize(mux, ci) == S_OK);
    CHECK(IMFASFMultiplexer_ProcessSample(mux, 3, s1, 0) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFASFMultiplexer_ProcessSample(mux, 1, s1, 0) == S_OK && IMFASFMultiplexer_ProcessSample(mux, 2, s2, 0) == S_OK);
    CHECK(IMFASFMultiplexer_Flush(mux) == S_OK);
    do {
        pkt = NULL;
        CHECK(IMFASFMultiplexer_GetNextPacket(mux, &status, &pkt) == S_OK);
        if (!pkt) break;
        IMFMediaBuffer *pb = NULL; BYTE *pp = NULL; DWORD pl = 0;
        IMFSample_ConvertToContiguousBuffer(pkt, &pb);
        IMFMediaBuffer_Lock(pb, &pp, NULL, &pl);
        if (!psize) psize = pl;
        CHECK(pl == psize && pp[0] == 0x82);
        all = realloc(all, all_len + pl);
        memcpy(all + all_len, pp, pl);
        all_len += pl;
        IMFMediaBuffer_Unlock(pb);
        IMFMediaBuffer_Release(pb);
        IMFSample_Release(pkt);
        npackets++;
    } while (status & ASF_STATUSFLAGS_INCOMPLETE);
    CHECK(npackets >= 5 && psize >= 64 && psize * 4 < 21000 + 20 * 50);
    CHECK(IMFASFMultiplexer_End(mux, ci) == S_OK);
    ASF_MUX_STATISTICS ms = { 0 };
    CHECK(IMFASFMultiplexer_GetStatistics(mux, 1, &ms) == S_OK && ms.cFramesWritten == 1);
    IMFASFMultiplexer_Release(mux);
    CHECK(IMFASFContentInfo_GeneratePresentationDescriptor(ci, &pd) == S_OK);
    if (pd) {
        UINT64 packets = 0;
        CHECK(IMFPresentationDescriptor_GetUINT64(pd, &PdPackets429, &packets) == S_OK && packets == npackets);
        IMFPresentationDescriptor_Release(pd);
    }

    /* split them back */
    IMFASFSplitter *split = NULL;
    IMFMediaBuffer *db = NULL;
    IMFSample *out = NULL;
    CHECK(mk_split(&split) == S_OK && split);
    CHECK(IMFASFSplitter_Initialize(split, ci) == S_OK);
    MFCreateMemoryBuffer((DWORD)all_len, &db);
    BYTE *dp = NULL;
    IMFMediaBuffer_Lock(db, &dp, NULL, NULL); memcpy(dp, all, all_len); IMFMediaBuffer_Unlock(db);
    IMFMediaBuffer_SetCurrentLength(db, (DWORD)all_len);
    CHECK(IMFASFSplitter_ParseData(split, db, 0, psize + 7) == S_OK);   /* a packet and a bit: the rest waits */
    CHECK(IMFASFSplitter_ParseData(split, db, psize + 7, (DWORD)all_len - psize - 7) == S_OK);
    CHECK(IMFASFSplitter_GetNextSample(split, &status, &wn, &out) == S_OK && out && wn == 1 && (status & ASF_STATUSFLAGS_INCOMPLETE));
    if (out) {
        LONGLONG t = -1; UINT32 clean = 0;
        CHECK(sample_is429(out, 1000, 1) && IMFSample_GetSampleTime(out, &t) == S_OK && t == 0);
        CHECK(IMFSample_GetUINT32(out, &MFSampleExtension_CleanPoint, &clean) == S_OK && clean);
        IMFSample_Release(out);
    }
    CHECK(IMFASFSplitter_GetNextSample(split, &status, &wn, &out) == S_OK && out && wn == 2 && !status && sample_is429(out, 20000, 2));
    if (out) IMFSample_Release(out);
    CHECK(IMFASFSplitter_GetNextSample(split, &status, &wn, &out) == S_OK && !out && !status);
    WORD selw[1] = { 2 }, gotw[4]; WORD cnt = 0;
    CHECK(IMFASFSplitter_SelectStreams(split, selw, 1) == S_OK && IMFASFSplitter_GetSelectedStreams(split, NULL, &cnt) == S_OK && cnt == 1);
    cnt = 4;
    CHECK(IMFASFSplitter_GetSelectedStreams(split, gotw, &cnt) == S_OK && cnt == 1 && gotw[0] == 2);
    selw[0] = 9;
    CHECK(IMFASFSplitter_SelectStreams(split, selw, 1) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFASFSplitter_Flush(split) == S_OK && IMFASFSplitter_ParseData(split, db, 0, 0) == S_OK);
    CHECK(IMFASFSplitter_GetNextSample(split, &status, &wn, &out) == S_OK && out && wn == 2);   /* only the selected stream */
    if (out) IMFSample_Release(out);
    CHECK(IMFASFSplitter_ParseData(split, db, (DWORD)all_len + 1, 0) == E_INVALIDARG);
    IMFASFSplitter_Release(split);

    /* index: generate from the packets, commit, read back through a byte stream */
    IMFASFIndexer *idx = NULL, *idx2 = NULL;
    ASF_INDEX_DESCRIPTOR desc;
    ASF_INDEX_IDENTIFIER ident;
    BOOL indexed = TRUE;
    QWORD space = 0, ipos = 0;
    memset(&desc, 0, sizeof desc);
    desc.Identifier.wStreamNumber = 1; desc.dwInterval = 1000;
    ident = desc.Identifier;
    CHECK(sizeof(ASF_INDEX_DESCRIPTOR) == 92);
    CHECK(mk_idx(&idx) == S_OK && IMFASFIndexer_Initialize(idx, ci) == S_OK);
    CHECK(IMFASFIndexer_SetFlags(idx, MFASF_INDEXER_WRITE_NEW_INDEX) == MF_E_INVALIDREQUEST);
    CHECK(IMFASFIndexer_GetIndexStatus(idx, &ident, &indexed, NULL, NULL) == S_OK && !indexed);
    CHECK(IMFASFIndexer_SetIndexStatus(idx, (BYTE *)&desc, sizeof desc, TRUE) == S_OK);
    for (DWORD i = 0; i < npackets; i++) {
        IMFSample *ps = NULL;
        IMFMediaBuffer *pb = NULL; BYTE *pp = NULL;
        MFCreateMemoryBuffer(psize, &pb);
        IMFMediaBuffer_Lock(pb, &pp, NULL, NULL); memcpy(pp, all + (size_t)i * psize, psize); IMFMediaBuffer_Unlock(pb);
        IMFMediaBuffer_SetCurrentLength(pb, psize);
        MFCreateSample(&ps); IMFSample_AddBuffer(ps, pb);
        CHECK(IMFASFIndexer_GenerateIndexEntries(idx, ps) == S_OK);
        IMFSample_Release(ps); IMFMediaBuffer_Release(pb);
    }
    CHECK(IMFASFIndexer_CommitIndex(idx, ci) == S_OK && IMFASFIndexer_GetIndexWriteSpace(idx, &space) == S_OK && space == 56 + 6);
    CHECK(IMFASFIndexer_GetIndexPosition(idx, ci, &ipos) == S_OK && ipos == hsize + (QWORD)npackets * psize);
    IMFMediaBuffer *ib = NULL;
    MFCreateMemoryBuffer((DWORD)space, &ib);
    CHECK(IMFASFIndexer_GetCompletedIndex(idx, ib, 0) == S_OK);
    BYTE *ip = NULL; DWORD il = 0;
    IMFMediaBuffer_Lock(ib, &ip, NULL, &il);
    IStream *istm = mem_stream429(ip, il);
    IMFMediaBuffer_Unlock(ib);
    IMFMediaBuffer_Release(ib);
    IMFASFIndexer_Release(idx);
    IMFByteStream *ibs = NULL;
    CHECK(bs_on_stm429(istm, &ibs) == S_OK);
    CHECK(mk_idx(&idx2) == S_OK && IMFASFIndexer_Initialize(idx2, ci) == S_OK);
    CHECK(IMFASFIndexer_SetIndexByteStreams(idx2, &ibs, 1) == S_OK);
    CHECK(IMFASFIndexer_GetIndexStatus(idx2, &ident, &indexed, NULL, NULL) == S_OK && indexed);
    DWORD dcb = 4;
    CHECK(IMFASFIndexer_GetIndexStatus(idx2, &ident, &indexed, (BYTE *)&desc, &dcb) == MF_E_BUFFERTOOSMALL && dcb == sizeof desc);
    PROPVARIANT tv; PropVariantInit(&tv);
    QWORD off = 1; LONGLONG approx = 1; DWORD payload = 1;
    tv.vt = VT_I8; tv.hVal.QuadPart = 0;
    CHECK(IMFASFIndexer_GetSeekPositionForValue(idx2, &tv, &ident, &off, &approx, &payload) == S_OK && off == 0 && approx == 0);
    tv.hVal.QuadPart = 100000000;   /* 10 s: past the 40 ms of content */
    CHECK(IMFASFIndexer_GetSeekPositionForValue(idx2, &tv, &ident, &off, &approx, &payload) == MF_E_ASF_OUTOFRANGE);
    ident.wStreamNumber = 2;
    CHECK(IMFASFIndexer_GetSeekPositionForValue(idx2, &tv, &ident, &off, &approx, &payload) == MF_E_ASF_NOINDEX);
    IMFASFIndexer_Release(idx2);

    /* the indexer byte stream: a read-only view from an offset on */
    IMFByteStream *view = NULL;
    QWORD vlen = 0;
    CHECK(mk_idx_bs(ibs, 56, &view) == S_OK && view);
    if (view) {
        BYTE vb[16]; ULONG vr = 0;
        CHECK(IMFByteStream_GetLength(view, &vlen) == S_OK && vlen == space - 56);
        CHECK(IMFByteStream_Read(view, vb, sizeof vb, &vr) == S_OK && vr == 6);
        CHECK(IMFByteStream_Write(view, vb, 1, &vr) == E_ACCESSDENIED);
        IMFByteStream_Release(view);
    }
    IMFByteStream_Release(ibs);
    IStream_Release(istm);
    free(all);
    IMFMediaBuffer_Release(db);

    /* the ASF media sink on a memory byte stream: samples in, finalized file out */
    IStream *fstm = mem_stream429(NULL, 0);
    IMFByteStream *fbs = NULL;
    IMFMediaSink *sink = NULL;
    CHECK(bs_on_stm429(fstm, &fbs) == S_OK);
    CHECK(mk_sink(fbs, &sink) == S_OK && sink);
    if (sink) {
        IMFASFContentInfo *sci = NULL;
        IMFStreamSink *ss = NULL;
        IMFFinalizableMediaSink *fin = NULL;
        DWORD caps = 0;
        CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == S_OK && n == 0);   /* no profile yet */
        CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFASFContentInfo, (void **)&sci) == S_OK && sci);
        if (sci) {
            /* COM identity & symmetry on the ContentInfo tear-off */
            IUnknown *u1 = NULL, *u2 = NULL;
            IMFMediaSink *sink2 = NULL;
            CHECK(IMFMediaSink_QueryInterface(sink, &IID_IUnknown, (void **)&u1) == S_OK &&
                  IMFASFContentInfo_QueryInterface(sci, &IID_IUnknown, (void **)&u2) == S_OK && u1 == u2);
            CHECK(IMFASFContentInfo_QueryInterface(sci, &IID_IMFMediaSink, (void **)&sink2) == S_OK && sink2 == sink);
            if (sink2) IMFMediaSink_Release(sink2);
            if (u1) IUnknown_Release(u1);
            if (u2) IUnknown_Release(u2);
            CHECK(IMFASFContentInfo_SetProfile(sci, prof) == S_OK);
            IMFASFContentInfo_Release(sci);
        }
        CHECK(IMFMediaSink_GetCharacteristics(sink, &caps) == S_OK && caps == (MEDIASINK_FIXED_STREAMS | MEDIASINK_RATELESS));
        CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == S_OK && n == 2);
        CHECK(IMFMediaSink_AddStreamSink(sink, 5, NULL, &ss) == MF_E_STREAMSINKS_FIXED);
        CHECK(IMFMediaSink_GetStreamSinkById(sink, 1, &ss) == S_OK && ss);
        if (ss) {
            IMFMediaTypeHandler *th = NULL;
            CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &th) == S_OK && IMFMediaTypeHandler_IsMediaTypeSupported(th, vt, NULL) == S_OK &&
                  IMFMediaTypeHandler_IsMediaTypeSupported(th, at, NULL) == MF_E_INVALIDMEDIATYPE);
            if (th) IMFMediaTypeHandler_Release(th);
            CHECK(IMFStreamSink_ProcessSample(ss, s1) == S_OK);
            IMFStreamSink_Release(ss);
        }
        CHECK(IMFMediaSink_GetStreamSinkById(sink, 2, &ss) == S_OK && ss);
        if (ss) { CHECK(IMFStreamSink_ProcessSample(ss, s2) == S_OK); IMFStreamSink_Release(ss); }
        CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFFinalizableMediaSink, (void **)&fin) == S_OK && fin);
        if (fin) {
            Cb429 cb = { { &cb429_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL, NULL };
            CHECK(IMFFinalizableMediaSink_BeginFinalize(fin, &cb.iface, NULL) == S_OK);
            CHECK(WaitForSingleObject(cb.done, 5000) == WAIT_OBJECT_0 && cb.status == S_OK);
            if (cb.result) { CHECK(IMFFinalizableMediaSink_EndFinalize(fin, cb.result) == S_OK); IMFAsyncResult_Release(cb.result); }
            CHECK(IMFFinalizableMediaSink_BeginFinalize(fin, &cb.iface, NULL) == MF_E_INVALIDREQUEST);
            for (int wi = 0; wi < 200 && InterlockedCompareExchange(&cb.ref, 0, 0) != 1; wi++) Sleep(10);
            CloseHandle(cb.done);
            IMFFinalizableMediaSink_Release(fin);
        }
        CHECK(IMFMediaSink_Shutdown(sink) == S_OK && IMFMediaSink_Shutdown(sink) == MF_E_SHUTDOWN);
        CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == MF_E_SHUTDOWN);
        IMFMediaSink_Release(sink);
    }
    ULONG flen = 0;
    BYTE *file = stream_bytes429(fstm, &flen);
    CHECK(file && flen > hsize && !memcmp(file, &AsfHeader429, 16));
    if (file && flen > 64) {   /* the finalized header describes every packet written */
        IMFMediaBuffer *fb = NULL;
        IMFASFContentInfo *fci = NULL;
        MFCreateMemoryBuffer(flen, &fb);
        BYTE *p = NULL;
        IMFMediaBuffer_Lock(fb, &p, NULL, NULL); memcpy(p, file, flen); IMFMediaBuffer_Unlock(fb);
        IMFMediaBuffer_SetCurrentLength(fb, flen);
        CHECK(IMFASFContentInfo_GetHeaderSize(ci, fb, &qsize) == S_OK && qsize < flen);
        CHECK(mk_ci(&fci) == S_OK && IMFASFContentInfo_ParseHeader(fci, fb, 0) == S_OK);
        CHECK(IMFASFContentInfo_GeneratePresentationDescriptor(fci, &pd) == S_OK);
        if (pd) {
            UINT64 packets = 0; UINT32 maxp = 0;
            CHECK(IMFPresentationDescriptor_GetUINT64(pd, &PdPackets429, &packets) == S_OK && packets &&
                  IMFPresentationDescriptor_GetUINT32(pd, &PdMaxPacket429, &maxp) == S_OK && qsize + packets * maxp == flen);
            IMFPresentationDescriptor_Release(pd);
        }
        if (fci) IMFASFContentInfo_Release(fci);
        IMFMediaBuffer_Release(fb);
    }
    free(file);
    IMFByteStream_Release(fbs);
    IStream_Release(fstm);

    /* the sink activate on a file */
    IMFActivate *act = NULL;
    CHECK(mk_sink_act(L"mfext429_sink.asf", ci, &act) == S_OK && act);
    if (act) {
        CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == S_OK && sink);
        if (sink) { CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == S_OK && n == 2); IMFMediaSink_Release(sink); }
        CHECK(IMFActivate_ShutdownObject(act) == S_OK);
        IMFActivate_Release(act);
    }
    DeleteFileW(L"mfext429_sink.asf");
    CHECK(mk_sink_act(NULL, ci, &act) == E_INVALIDARG);
    HRESULT (WINAPI *mk_ssink)(IMFByteStream *, IMFMediaSink **) = FN429(mf, MFCreateASFStreamingMediaSink);
    HRESULT (WINAPI *mk_ssink_act)(IMFActivate *, IMFASFContentInfo *, IMFActivate **) = FN429(mf, MFCreateASFStreamingMediaSinkActivate);
    CHECK(mk_ssink && mk_ssink_act);
    if (mk_ssink) {
        IStream *sstm = mem_stream429(NULL, 0);
        IMFByteStream *sbs = NULL;
        IMFMediaSink *ssink = NULL;
        CHECK(bs_on_stm429(sstm, &sbs) == S_OK);
        CHECK(mk_ssink(sbs, &ssink) == S_OK && ssink);
        if (ssink) { IMFMediaSink_Shutdown(ssink); IMFMediaSink_Release(ssink); }
        IMFByteStream_Release(sbs);
        IStream_Release(sstm);
    }
    IMFASFStreamPrioritization *prio = NULL, *prio2 = NULL;
    CHECK(IMFASFProfile_CreateStreamPrioritization(prof, &prio) == S_OK && prio);
    if (prio) {
        WORD pn = 0, pf = 0; DWORD pc = 0;
        CHECK(IMFASFStreamPrioritization_AddStream(prio, 1, 1) == S_OK && IMFASFStreamPrioritization_AddStream(prio, 2, 0) == S_OK);
        CHECK(IMFASFProfile_AddStreamPrioritization(prof, prio) == S_OK);
        CHECK(IMFASFProfile_GetStreamPrioritization(prof, &prio2) == S_OK && prio2 &&
              IMFASFStreamPrioritization_GetStreamCount(prio2, &pc) == S_OK && pc == 2 &&
              IMFASFStreamPrioritization_GetStream(prio2, 0, &pn, &pf) == S_OK && pn == 1 && pf == 1);
        if (prio2) IMFASFStreamPrioritization_Release(prio2);
        IMFASFStreamPrioritization_Release(prio);
    }


    IMFSample_Release(s1); IMFSample_Release(s2);
    IMFASFContentInfo_Release(ci);
    IMFASFProfile_Release(prof);
    IMFMediaType_Release(vt); IMFMediaType_Release(at);
}

static void test_mf_ext_429(void)
{
    HMODULE mfplat = GetModuleHandleA("mfplat.dll"), mf = LoadLibraryA("mf.dll");
    CHECK(mfplat && mf);
    if (!mfplat || !mf) return;
    test_mfext_serialize429(mfplat);
    test_mfext_helpers429(mfplat);
    test_mfext_net429(mfplat, mf);
    test_mfext_propstore429(mf);
    test_mfext_transcode429(mf);
    test_mfext_asf429(mf);
}

/* ---- an asynchronous source reader (MF_SOURCE_READER_ASYNC_CALLBACK) over an application's media source: samples come
 * through OnReadSample, Flush through OnFlush (bug: the callback was ignored, ReadSample blocked like a synchronous one) */
static const GUID kNullGuid;
typedef struct AppStream { IMFMediaStreamVtbl *lpVtbl; LONG refs; IMFMediaEventQueue *q; IMFStreamDescriptor *sd; LONGLONG t; } AppStream;
typedef struct AppSource { IMFMediaSourceVtbl *lpVtbl; LONG refs; IMFMediaEventQueue *q; IMFPresentationDescriptor *pd; AppStream *st; } AppSource;
static HRESULT WINAPI ast_qi(IMFMediaStream *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaStream)) {
        *o = s; IMFMediaStream_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ast_addref(IMFMediaStream *s) { return (ULONG)InterlockedIncrement(&((AppStream *)s)->refs); }
static ULONG WINAPI ast_release(IMFMediaStream *s) { return (ULONG)InterlockedDecrement(&((AppStream *)s)->refs); }
static HRESULT WINAPI ast_getevent(IMFMediaStream *s, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((AppStream *)s)->q, f, e); }
static HRESULT WINAPI ast_begin(IMFMediaStream *s, IMFAsyncCallback *c, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((AppStream *)s)->q, c, st); }
static HRESULT WINAPI ast_end(IMFMediaStream *s, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((AppStream *)s)->q, r, e); }
static HRESULT WINAPI ast_queue(IMFMediaStream *s, MediaEventType t, REFGUID g, HRESULT h, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((AppStream *)s)->q, t, g, h, v); }
static HRESULT WINAPI ast_source(IMFMediaStream *s, IMFMediaSource **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ast_sd(IMFMediaStream *s, IMFStreamDescriptor **o) { *o = ((AppStream *)s)->sd; IMFStreamDescriptor_AddRef(*o); return S_OK; }
static HRESULT WINAPI ast_request(IMFMediaStream *s, IUnknown *token)
{
    AppStream *a = (AppStream *)s;
    (void)token;
    IMFSample *smp = NULL; IMFMediaBuffer *b = NULL;
    if (MFCreateSample(&smp) != S_OK) return E_FAIL;
    MFCreateMemoryBuffer(64, &b);
    IMFMediaBuffer_SetCurrentLength(b, 64);
    IMFSample_AddBuffer(smp, b); IMFMediaBuffer_Release(b);
    IMFSample_SetSampleTime(smp, a->t); IMFSample_SetSampleDuration(smp, 100000);
    a->t += 100000;
    HRESULT hr = IMFMediaEventQueue_QueueEventParamUnk(a->q, MEMediaSample, &kNullGuid, S_OK, (IUnknown *)smp);
    IMFSample_Release(smp);
    return hr;
}
static IMFMediaStreamVtbl app_stream_vtbl = { ast_qi, ast_addref, ast_release, ast_getevent, ast_begin, ast_end, ast_queue, ast_source, ast_sd, ast_request };
static HRESULT WINAPI asr_qi(IMFMediaSource *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaSource)) {
        *o = s; IMFMediaSource_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI asr_addref(IMFMediaSource *s) { return (ULONG)InterlockedIncrement(&((AppSource *)s)->refs); }
static ULONG WINAPI asr_release(IMFMediaSource *s) { return (ULONG)InterlockedDecrement(&((AppSource *)s)->refs); }
static HRESULT WINAPI asr_getevent(IMFMediaSource *s, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((AppSource *)s)->q, f, e); }
static HRESULT WINAPI asr_begin(IMFMediaSource *s, IMFAsyncCallback *c, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((AppSource *)s)->q, c, st); }
static HRESULT WINAPI asr_end(IMFMediaSource *s, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((AppSource *)s)->q, r, e); }
static HRESULT WINAPI asr_queue(IMFMediaSource *s, MediaEventType t, REFGUID g, HRESULT h, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((AppSource *)s)->q, t, g, h, v); }
static HRESULT WINAPI asr_chars(IMFMediaSource *s, DWORD *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI asr_pd(IMFMediaSource *s, IMFPresentationDescriptor **o) { return IMFPresentationDescriptor_Clone(((AppSource *)s)->pd, o); }
static HRESULT WINAPI asr_start(IMFMediaSource *s, IMFPresentationDescriptor *pd, const GUID *fmt, const PROPVARIANT *pos)
{
    AppSource *a = (AppSource *)s;
    (void)pd; (void)fmt; (void)pos;
    IMFMediaEventQueue_QueueEventParamUnk(a->q, MENewStream, &kNullGuid, S_OK, (IUnknown *)a->st);
    PROPVARIANT v; PropVariantInit(&v);
    return IMFMediaEventQueue_QueueEventParamVar(a->q, MESourceStarted, &kNullGuid, S_OK, &v);
}
static HRESULT WINAPI asr_stop(IMFMediaSource *s) { (void)s; return S_OK; }
static HRESULT WINAPI asr_pause(IMFMediaSource *s) { (void)s; return S_OK; }
static HRESULT WINAPI asr_shutdown(IMFMediaSource *s) { (void)s; return S_OK; }
static IMFMediaSourceVtbl app_source_vtbl = { asr_qi, asr_addref, asr_release, asr_getevent, asr_begin, asr_end, asr_queue, asr_chars, asr_pd, asr_start, asr_stop, asr_pause, asr_shutdown };

typedef struct AsyncReadCb { IMFSourceReaderCallbackVtbl *lpVtbl; LONG refs; HANDLE got_sample, got_flush; HRESULT hr; DWORD flags; LONG samples; } AsyncReadCb;
static HRESULT WINAPI arc_qi(IMFSourceReaderCallback *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFSourceReaderCallback)) { *o = s; IMFSourceReaderCallback_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI arc_addref(IMFSourceReaderCallback *s) { return (ULONG)InterlockedIncrement(&((AsyncReadCb *)s)->refs); }
static ULONG WINAPI arc_release(IMFSourceReaderCallback *s) { return (ULONG)InterlockedDecrement(&((AsyncReadCb *)s)->refs); }
static HRESULT WINAPI arc_onread(IMFSourceReaderCallback *s, HRESULT hr, DWORD idx, DWORD flags, LONGLONG ts, IMFSample *smp)
{
    AsyncReadCb *c = (AsyncReadCb *)s;
    (void)idx; (void)ts;
    c->hr = hr; c->flags = flags;
    if (smp) InterlockedIncrement(&c->samples);
    SetEvent(c->got_sample);
    return S_OK;
}
static HRESULT WINAPI arc_onflush(IMFSourceReaderCallback *s, DWORD idx) { (void)idx; SetEvent(((AsyncReadCb *)s)->got_flush); return S_OK; }
static HRESULT WINAPI arc_onevent(IMFSourceReaderCallback *s, DWORD idx, IMFMediaEvent *e) { (void)s; (void)idx; (void)e; return S_OK; }
static IMFSourceReaderCallbackVtbl async_read_cb_vtbl = { arc_qi, arc_addref, arc_release, arc_onread, arc_onflush, arc_onevent };

static void test_async_app_source_reader(void)
{
    IMFMediaType *mt = NULL; IMFStreamDescriptor *sd = NULL; IMFPresentationDescriptor *pd = NULL;
    CHECK(MFCreateMediaType(&mt) == S_OK);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_Float);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 32);
    CHECK(MFCreateStreamDescriptor(0, 1, &mt, &sd) == S_OK);
    CHECK(MFCreatePresentationDescriptor(1, &sd, &pd) == S_OK);
    CHECK(IMFPresentationDescriptor_SelectStream(pd, 0) == S_OK);
    AppStream st = { &app_stream_vtbl, 1, NULL, sd, 0 };
    AppSource src = { &app_source_vtbl, 1, NULL, pd, &st };
    CHECK(MFCreateEventQueue(&st.q) == S_OK && MFCreateEventQueue(&src.q) == S_OK);
    AsyncReadCb cb = { &async_read_cb_vtbl, 1, CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL), E_FAIL, 0, 0 };
    IMFAttributes *a = NULL;
    CHECK(MFCreateAttributes(&a, 1) == S_OK);
    CHECK(IMFAttributes_SetUnknown(a, &MF_SOURCE_READER_ASYNC_CALLBACK, (IUnknown *)&cb) == S_OK);
    IMFSourceReader *r = NULL;
    CHECK(MFCreateSourceReaderFromMediaSource((IMFMediaSource *)&src, a, &r) == S_OK && r);
    if (r) {
        DWORD idx = 0, flags = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
        CHECK(IMFSourceReader_ReadSample(r, 0, 0, &idx, &flags, &ts, &smp) == E_INVALIDARG);   /* outputs: synchronous only */
        CHECK(IMFSourceReader_ReadSample(r, 5, 0, NULL, NULL, NULL, NULL) == S_OK);
        CHECK(WaitForSingleObject(cb.got_sample, 5000) == WAIT_OBJECT_0 && cb.hr == MF_E_INVALIDSTREAMNUMBER);
        cb.samples = 0;
        CHECK(IMFSourceReader_ReadSample(r, 0, 0, NULL, NULL, NULL, NULL) == S_OK);   /* returns at once */
        CHECK(WaitForSingleObject(cb.got_sample, 5000) == WAIT_OBJECT_0);
        CHECK(cb.hr == S_OK && cb.samples == 1 && !(cb.flags & MF_SOURCE_READERF_ERROR));
        CHECK(IMFSourceReader_Flush(r, 7) == MF_E_INVALIDSTREAMNUMBER);
        CHECK(IMFSourceReader_Flush(r, MF_SOURCE_READER_ALL_STREAMS) == S_OK);
        CHECK(WaitForSingleObject(cb.got_flush, 5000) == WAIT_OBJECT_0);
        CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_ANY_STREAM, 0, NULL, NULL, NULL, NULL) == S_OK);   /* reads again after it */
        CHECK(WaitForSingleObject(cb.got_sample, 5000) == WAIT_OBJECT_0 && cb.samples == 2);
        IMFSourceReader_Release(r);
    }
    IMFAttributes_Release(a);
    for (int i = 0; i < 200 && cb.refs != 1; i++) Sleep(10);   /* the worker may drop the reader's last reference just after OnReadSample */
    CHECK(cb.refs == 1);   /* the reader let go of its callback */
    IMFMediaEventQueue_Shutdown(st.q); IMFMediaEventQueue_Release(st.q);
    IMFMediaEventQueue_Shutdown(src.q); IMFMediaEventQueue_Release(src.q);
    CloseHandle(cb.got_sample); CloseHandle(cb.got_flush);
    IMFPresentationDescriptor_Release(pd); IMFStreamDescriptor_Release(sd); IMFMediaType_Release(mt);
}

int main(int argc, char **argv)
{
    IMFSourceReader *r = (IMFSourceReader *)1;
    CHECK(MFCreateSourceReaderFromURL(L"mftest.mp4", NULL, &r) == MF_E_PLATFORM_NOT_INITIALIZED && !r);   /* before MFStartup */
    CHECK(MFStartup(0x12345678, MFSTARTUP_FULL) == MF_E_BAD_STARTUP_VERSION);
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK);
    setvbuf(stdout, NULL, _IONBF, 0);   /* FAIL lines survive a crash */
    test_attributes();
    test_media_types();
    test_buffers_samples();
    test_async_events();
    test_mft_propsys();
    test_blobs();
    test_formats();
    test_am_formats();
    test_work_items();
    test_byte_streams();
    test_attr_serialize_and_wrapper();
    test_rtwq_mmcss_and_helpers();
    test_mfplat_parity();
    test_sample_copy_to_buffer_safety();
    test_dxgi_buffer_staging_fastpath();
    test_mf_ext_429();
    test_async_app_source_reader();
    if (argc > 1 && !strcmp(argv[1], "media")) { test_reader(); test_reader_strict_stream(); test_reader_unread_stream(); test_audio_mft_fifo_edges(); }
    CHECK(MFShutdown() == S_OK);
    if (!fails) printf(argc > 1 ? "MFPLAT MEDIA OK\n" : "MFPLAT OK\n");
    return fails;
}
