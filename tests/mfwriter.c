/* Media Foundation sink writer and video buffers (src/mfwriter.cpp, src/mfbuffer.cpp, src/mfplat.cpp):
 * MFCreate2DMediaBuffer (IMF2DBuffer2: pitch alignment, contiguous copies, lock rules, bottom-up),
 * MFCreateMediaBufferFromMediaType, MFCreateTrackedSample (the release callback), the video sample
 * allocator (MFCreateVideoSampleAllocatorEx, evr's MFCreateVideoSampleAllocator) and the sink writer's
 * argument checks; with "mfwriter.exe media" (FFmpeg with an H.264 and an AAC encoder) the sink writer
 * writing MP4 files (RGB32/NV12/PCM in, H.264/AAC out) read back with the source reader, the
 * asynchronous callback (markers, OnFinalize) on a byte stream, and a media sink (the sample grabber). */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <mftransform.h>
#include <evr.h>
#include <d3d9types.h>
#include <vfw.h>

static int fails;
static const GUID null_guid = { 0 };
typedef HRESULT (WINAPI *onstream_t)(IStream *, IMFByteStream **);
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
/* a stack callback: the worker (or work queue) drops its last reference after signalling, so wait before leaving scope */
static void wait_ref1(LONG *ref) { for (int i = 0; i < 10000 && InterlockedCompareExchange(ref, 0, 0) > 1; i++) Sleep(1); }
#define WAS_UNLOCKED HRESULT_FROM_WIN32(ERROR_WAS_UNLOCKED)

typedef HRESULT (WINAPI *create2d_t)(DWORD, DWORD, DWORD, BOOL, IMFMediaBuffer **);
typedef HRESULT (WINAPI *from_type_t)(IMFMediaType *, LONGLONG, DWORD, DWORD, IMFMediaBuffer **);
typedef HRESULT (WINAPI *tracked_t)(IMFTrackedSample **);
typedef HRESULT (WINAPI *allocator_t)(REFIID, void **);
static create2d_t p2d;
static from_type_t pfromtype;
static tracked_t ptracked;
static allocator_t pallocex, pallocevr;
static const DWORD NV12 = MAKEFOURCC('N','V','1','2'), YV12 = MAKEFOURCC('Y','V','1','2');

static IMFMediaType *video_type(const GUID *sub, UINT w, UINT h)
{
    IMFMediaType *t;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_SIZE, (UINT64)w << 32 | h);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_RATE, (UINT64)30 << 32 | 1);
    IMFMediaType_SetUINT32(t, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    return t;
}
static IMFMediaType *audio_type(const GUID *sub, UINT rate, UINT ch, UINT bits)
{
    IMFMediaType *t;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_NUM_CHANNELS, ch);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
    if (IsEqualGUID(sub, &MFAudioFormat_PCM)) {
        IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BLOCK_ALIGNMENT, ch * bits / 8);
        IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, rate * ch * bits / 8);
    }
    return t;
}

/* ------------------------------------------------------------------ 2D buffers */
static void test_2d_buffer(void)
{
    IMFMediaBuffer *b = (IMFMediaBuffer *)1;
    IMF2DBuffer2 *b2 = NULL;
    BYTE *p, *q, *start; LONG pitch; DWORD max, cur, len; BOOL contig;
    CHECK(p2d != NULL);
    if (!p2d) return;
    CHECK(p2d(2, 3, D3DFMT_X8R8G8B8, FALSE, NULL) == E_POINTER);
    CHECK(p2d(2, 3, MAKEFOURCC('A','B','C','D'), FALSE, &b) == MF_E_INVALIDMEDIATYPE && !b);
    CHECK(p2d(4, 4, NV12, TRUE, &b) == MF_E_INVALIDMEDIATYPE && !b);   /* YUV is never bottom-up */

    /* RGB32 2x3: rows of 8 bytes at a pitch of 64 */
    CHECK(p2d(2, 3, D3DFMT_X8R8G8B8, FALSE, &b) == S_OK && b);
    CHECK(IMFMediaBuffer_QueryInterface(b, &IID_IMF2DBuffer2, (void **)&b2) == S_OK);
    CHECK(IMFMediaBuffer_GetMaxLength(b, &max) == S_OK && max == 64 * 3);
    CHECK(IMFMediaBuffer_GetCurrentLength(b, &cur) == S_OK && cur == 0);
    CHECK(IMFMediaBuffer_SetCurrentLength(b, max + 1) == E_INVALIDARG);
    CHECK(IMF2DBuffer2_GetContiguousLength(b2, &len) == S_OK && len == 24);
    CHECK(IMF2DBuffer2_IsContiguousFormat(b2, &contig) == S_OK && !contig);
    CHECK(IMF2DBuffer2_GetScanline0AndPitch(b2, &p, &pitch) == WAS_UNLOCKED);
    CHECK(IMF2DBuffer2_Unlock2D(b2) == WAS_UNLOCKED);
    CHECK(IMF2DBuffer2_Lock2D(b2, &p, &pitch) == S_OK && pitch == 64 && ((ULONG_PTR)p & 63) == 0);
    for (int y = 0; y < 3; y++) for (int x = 0; x < 8; x++) p[y * 64 + x] = (BYTE)(y * 8 + x);
    CHECK(IMF2DBuffer2_GetScanline0AndPitch(b2, &q, &pitch) == S_OK && q == p && pitch == 64);
    CHECK(IMFMediaBuffer_Lock(b, &q, NULL, NULL) == MF_E_INVALIDREQUEST);   /* Lock2D held */
    CHECK(IMF2DBuffer2_Unlock2D(b2) == S_OK);
    /* Lock: a contiguous copy, written back on Unlock */
    CHECK(IMFMediaBuffer_Lock(b, &q, &max, &cur) == S_OK && max == 24 && cur == 24 && q != p);
    int ok = 1;
    for (int i = 0; i < 24; i++) ok &= q[i] == i;
    CHECK(ok);
    q[9] = 0xAA;
    CHECK(IMF2DBuffer2_Lock2D(b2, &start, &pitch) == MF_E_UNEXPECTED);   /* Lock held */
    CHECK(IMFMediaBuffer_Unlock(b) == S_OK);
    CHECK(IMFMediaBuffer_Unlock(b) == WAS_UNLOCKED);
    CHECK(p[64 + 1] == 0xAA);
    /* contiguous copies */
    BYTE img[24], big[32];
    CHECK(IMF2DBuffer2_ContiguousCopyTo(b2, img, 23) == E_INVALIDARG);
    CHECK(IMF2DBuffer2_ContiguousCopyTo(b2, img, 24) == S_OK && img[9] == 0xAA && img[23] == 23);
    for (int i = 0; i < 24; i++) big[i] = (BYTE)(100 + i);
    CHECK(IMF2DBuffer2_ContiguousCopyFrom(b2, big, 23) == E_INVALIDARG);
    CHECK(IMF2DBuffer2_ContiguousCopyFrom(b2, big, 24) == S_OK && p[0] == 100 && p[64] == 108 && p[128 + 7] == 123);
    /* Lock2DSize: flags, the buffer's start and allocation */
    CHECK(IMF2DBuffer2_Lock2DSize(b2, 0, &q, &pitch, &start, &len) == E_INVALIDARG);
    CHECK(IMF2DBuffer2_Lock2DSize(b2, MF2DBuffer_LockFlags_Write, NULL, &pitch, &start, &len) == E_POINTER);
    CHECK(IMF2DBuffer2_Lock2DSize(b2, MF2DBuffer_LockFlags_Write, &q, &pitch, &start, &len) == S_OK && q == p && start == p && len == 192);
    CHECK(IMF2DBuffer2_Lock2DSize(b2, MF2DBuffer_LockFlags_Read, &q, &pitch, &start, &len) == HRESULT_FROM_WIN32(ERROR_WAS_LOCKED));
    CHECK(IMF2DBuffer2_Unlock2D(b2) == S_OK);
    /* Copy2DTo another buffer of that format */
    IMFMediaBuffer *c = NULL;
    IMF2DBuffer2 *c2 = NULL;
    CHECK(p2d(2, 3, D3DFMT_X8R8G8B8, FALSE, &c) == S_OK);
    IMFMediaBuffer_QueryInterface(c, &IID_IMF2DBuffer2, (void **)&c2);
    CHECK(IMF2DBuffer2_Copy2DTo(b2, NULL) == E_POINTER);
    CHECK(IMF2DBuffer2_Copy2DTo(b2, c2) == S_OK);
    CHECK(IMF2DBuffer2_ContiguousCopyTo(c2, img, 24) == S_OK && !memcmp(img, big, 24));
    IMF2DBuffer2_Release(c2); IMFMediaBuffer_Release(c);
    IMF2DBuffer2_Release(b2); IMFMediaBuffer_Release(b);
    {   /* another shape of the same contiguous length: 128 rows at the 4096-byte pitch would overrun the 8 KiB
           destination (bug: heap overflow); the same shape copies */
        IMFMediaBuffer *tall = NULL, *wide = NULL, *wide_up = NULL, *same = NULL;
        IMF2DBuffer2 *t2 = NULL, *w2 = NULL, *wu2 = NULL, *s2 = NULL;
        CHECK(p2d(16, 128, D3DFMT_X8R8G8B8, FALSE, &tall) == S_OK && p2d(1024, 2, D3DFMT_X8R8G8B8, FALSE, &wide) == S_OK &&
              p2d(1024, 2, D3DFMT_X8R8G8B8, TRUE, &wide_up) == S_OK && p2d(16, 128, D3DFMT_X8R8G8B8, FALSE, &same) == S_OK);
        IMFMediaBuffer_QueryInterface(tall, &IID_IMF2DBuffer2, (void **)&t2);
        IMFMediaBuffer_QueryInterface(wide, &IID_IMF2DBuffer2, (void **)&w2);
        IMFMediaBuffer_QueryInterface(wide_up, &IID_IMF2DBuffer2, (void **)&wu2);
        IMFMediaBuffer_QueryInterface(same, &IID_IMF2DBuffer2, (void **)&s2);
        DWORD tl = 0, wl = 0;
        CHECK(IMF2DBuffer2_GetContiguousLength(t2, &tl) == S_OK && IMF2DBuffer2_GetContiguousLength(w2, &wl) == S_OK && tl == wl);
        CHECK(IMF2DBuffer2_Copy2DTo(t2, w2) == E_INVALIDARG);
        CHECK(IMF2DBuffer2_Copy2DTo(t2, wu2) == E_INVALIDARG);   /* (the flipping copy) */
        CHECK(IMF2DBuffer2_Lock2D(w2, &q, &pitch) == S_OK && IMF2DBuffer2_Unlock2D(w2) == S_OK);   /* left unlocked */
        CHECK(IMF2DBuffer2_Copy2DTo(t2, s2) == S_OK);
        IMF2DBuffer2_Release(t2); IMF2DBuffer2_Release(w2); IMF2DBuffer2_Release(wu2); IMF2DBuffer2_Release(s2);
        IMFMediaBuffer_Release(tall); IMFMediaBuffer_Release(wide); IMFMediaBuffer_Release(wide_up); IMFMediaBuffer_Release(same);
    }

    /* bottom-up: scanline 0 is the last row in memory, the pitch negative */
    CHECK(p2d(2, 3, D3DFMT_X8R8G8B8, TRUE, &b) == S_OK);
    IMFMediaBuffer_QueryInterface(b, &IID_IMF2DBuffer2, (void **)&b2);
    CHECK(IMF2DBuffer2_Lock2DSize(b2, MF2DBuffer_LockFlags_ReadWrite, &q, &pitch, &start, &len) == S_OK && pitch == -64 && q == start + 128);
    q[0] = 0x11;
    IMF2DBuffer2_Unlock2D(b2);
    CHECK(IMF2DBuffer2_ContiguousCopyTo(b2, img, 24) == S_OK && img[16] == 0x11);   /* memory order: scanline 0 last */
    IMF2DBuffer2_Release(b2); IMFMediaBuffer_Release(b);

    /* a packed row: Win11 MFCreate2DMediaBuffer reports IsContiguousFormat=FALSE, Lock hands out the memory itself */
    CHECK(p2d(16, 2, D3DFMT_X8R8G8B8, FALSE, &b) == S_OK);
    IMFMediaBuffer_QueryInterface(b, &IID_IMF2DBuffer2, (void **)&b2);
    CHECK(IMF2DBuffer2_IsContiguousFormat(b2, &contig) == S_OK && !contig);
    CHECK(IMF2DBuffer2_Lock2D(b2, &p, &pitch) == S_OK && pitch == 64);
    IMF2DBuffer2_Unlock2D(b2);
    CHECK(IMFMediaBuffer_Lock(b, &q, &max, NULL) == S_OK && q == p && max == 128);
    IMFMediaBuffer_Unlock(b);
    IMF2DBuffer2_Release(b2); IMFMediaBuffer_Release(b);

    /* NV12 4x4: luma rows, then the interleaved chroma rows at the same pitch */
    CHECK(p2d(4, 4, NV12, FALSE, &b) == S_OK);
    IMFMediaBuffer_QueryInterface(b, &IID_IMF2DBuffer2, (void **)&b2);
    CHECK(IMFMediaBuffer_GetMaxLength(b, &max) == S_OK && max == 64 * 6);
    CHECK(IMF2DBuffer2_GetContiguousLength(b2, &len) == S_OK && len == 24);
    for (int i = 0; i < 24; i++) big[i] = (BYTE)i;
    CHECK(IMF2DBuffer2_ContiguousCopyFrom(b2, big, 24) == S_OK);
    CHECK(IMF2DBuffer2_Lock2D(b2, &p, &pitch) == S_OK && pitch == 64);
    CHECK(p[3 * 64 + 3] == 15 && p[4 * 64] == 16 && p[5 * 64 + 3] == 23);
    IMF2DBuffer2_Unlock2D(b2);
    IMF2DBuffer2_Release(b2); IMFMediaBuffer_Release(b);

    /* YV12 4x4: a pitch of 128, the chroma planes at half of it */
    CHECK(p2d(4, 4, YV12, FALSE, &b) == S_OK);
    IMFMediaBuffer_QueryInterface(b, &IID_IMF2DBuffer2, (void **)&b2);
    CHECK(IMF2DBuffer2_ContiguousCopyFrom(b2, big, 24) == S_OK);
    CHECK(IMF2DBuffer2_Lock2D(b2, &p, &pitch) == S_OK && pitch == 128);
    CHECK(p[3 * 128 + 3] == 15 && p[4 * 128] == 16 && p[4 * 128 + 64] == 18 && p[4 * 128 + 3 * 64 + 1] == 23);
    IMF2DBuffer2_Unlock2D(b2);
    IMF2DBuffer2_Release(b2); IMFMediaBuffer_Release(b);
}

static void test_buffer_from_type(void)
{
    IMFMediaBuffer *b = NULL;
    DWORD max = 0;
    CHECK(pfromtype != NULL);
    if (!pfromtype) return;
    IMFMediaType *a = audio_type(&MFAudioFormat_PCM, 44100, 2, 16);
    CHECK(pfromtype(NULL, 0, 0, 0, &b) == E_INVALIDARG);
    /* 0.1 s at 176400 bytes/s: Win11 formula ((avg / align) + 1) * align + block = 17648 + 4 = 17652 */
    CHECK(pfromtype(a, 1000000, 0, 0, &b) == S_OK && b);
    if (b) { CHECK(IMFMediaBuffer_GetMaxLength(b, &max) == S_OK && max == 17652); IMFMediaBuffer_Release(b); b = NULL; }
    CHECK(pfromtype(a, 1000000, 50000, 0, &b) == S_OK && b);
    if (b) { CHECK(IMFMediaBuffer_GetMaxLength(b, &max) == S_OK && max == 50000); IMFMediaBuffer_Release(b); b = NULL; }
    IMFMediaType_Release(a);
    IMFMediaType *v = video_type(&MFVideoFormat_RGB32, 4, 4);
    IMF2DBuffer *b2 = NULL;
    CHECK(pfromtype(v, 0, 0, 0, &b) == S_OK && b);
    if (b) {
        CHECK(IMFMediaBuffer_QueryInterface(b, &IID_IMF2DBuffer, (void **)&b2) == S_OK);
        if (b2) IMF2DBuffer_Release(b2);
        IMFMediaBuffer_Release(b); b = NULL;
    }
    IMFMediaType_DeleteItem(v, &MF_MT_FRAME_SIZE);
    CHECK(pfromtype(v, 0, 0, 0, &b) == MF_E_ATTRIBUTENOTFOUND && !b);
    IMFMediaType_Release(v);
}

/* ------------------------------------------------------------------ tracked samples */
typedef struct {
    IMFAsyncCallback iface;
    LONG ref, calls;
    HANDLE done;
    IUnknown *object, *state;
    IMFTrackedSample *rearm;   /* set the allocator again from inside the callback */
    HRESULT rearm_hr;
} Tracker;
static Tracker *tracker_of(IMFAsyncCallback *i) { return (Tracker *)i; }
static HRESULT WINAPI tr_qi(IMFAsyncCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAsyncCallback)) { *out = i; IMFAsyncCallback_AddRef(i); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tr_addref(IMFAsyncCallback *i) { return InterlockedIncrement(&tracker_of(i)->ref); }
static ULONG WINAPI tr_release(IMFAsyncCallback *i) { return InterlockedDecrement(&tracker_of(i)->ref); }
static HRESULT WINAPI tr_params(IMFAsyncCallback *i, DWORD *f, DWORD *q) { (void)i; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI tr_invoke(IMFAsyncCallback *i, IMFAsyncResult *r)
{
    Tracker *t = tracker_of(i);
    IMFAsyncResult_GetObject(r, &t->object);   /* keeps the sample */
    IMFAsyncResult_GetState(r, &t->state);
    if (t->rearm) t->rearm_hr = IMFTrackedSample_SetAllocator(t->rearm, i, NULL);
    InterlockedIncrement(&t->calls);
    SetEvent(t->done);
    return S_OK;
}
static IMFAsyncCallbackVtbl tr_vtbl = { tr_qi, tr_addref, tr_release, tr_params, tr_invoke };

static void test_tracked_sample(void)
{
    IMFTrackedSample *t = NULL;
    IMFSample *s = NULL, *plain = NULL;
    void *x = (void *)1;
    CHECK(ptracked != NULL);
    if (!ptracked) return;
    CHECK(ptracked(NULL) == E_POINTER);
    /* plain samples are not tracked */
    MFCreateSample(&plain);
    CHECK(IMFSample_QueryInterface(plain, &IID_IMFTrackedSample, &x) == E_NOINTERFACE && !x);
    IMFSample_Release(plain);

    Tracker tr = { { &tr_vtbl }, 1, 0, CreateEventW(NULL, FALSE, FALSE, NULL), NULL, NULL, NULL, S_OK };
    CHECK(ptracked(&t) == S_OK && t);
    CHECK(IMFTrackedSample_QueryInterface(t, &IID_IMFSample, (void **)&s) == S_OK);
    IMFSample_SetSampleTime(s, 1234);
    CHECK(IMFTrackedSample_SetAllocator(t, &tr.iface, NULL) == S_OK);
    CHECK(IMFTrackedSample_SetAllocator(t, &tr.iface, NULL) == MF_E_NOTACCEPTING);
    IMFTrackedSample_Release(t);
    CHECK(tr.calls == 0);   /* the application still holds the sample */
    IMFSample_Release(s);   /* the last application reference: the callback runs with the sample */
    CHECK(WaitForSingleObject(tr.done, 5000) == WAIT_OBJECT_0 && tr.calls == 1 && tr.object && !tr.state);
    if (tr.object) {
        LONGLONG time = 0;
        CHECK(IUnknown_QueryInterface(tr.object, &IID_IMFSample, (void **)&s) == S_OK);
        CHECK(IMFSample_GetSampleTime(s, &time) == S_OK && time == 1234);
        IUnknown_Release(tr.object); tr.object = NULL;
        /* tracked again, with the sample itself as the state (it holds a second reference) */
        CHECK(IMFSample_QueryInterface(s, &IID_IMFTrackedSample, (void **)&t) == S_OK);
        CHECK(IMFTrackedSample_SetAllocator(t, &tr.iface, (IUnknown *)s) == S_OK);
        IMFTrackedSample_Release(t);
        IMFSample_Release(s);
        CHECK(WaitForSingleObject(tr.done, 5000) == WAIT_OBJECT_0 && tr.calls == 2 && tr.object && tr.state);
        if (tr.state) { IUnknown_Release(tr.state); tr.state = NULL; }
        if (tr.object) { IUnknown_Release(tr.object); tr.object = NULL; }
    }
    for (int i = 0; i < 200 && tr.ref != 1; i++) Sleep(10);   /* the work items release the results after Invoke */
    CHECK(tr.ref == 1);   /* the results let the callback go */
    CloseHandle(tr.done);
}

/* ------------------------------------------------------------------ the video sample allocator */
typedef struct { IMFVideoSampleAllocatorNotify iface; LONG ref, calls; HANDLE ev; } Notify;
static HRESULT WINAPI nt_qi(IMFVideoSampleAllocatorNotify *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFVideoSampleAllocatorNotify)) { *out = i; IMFVideoSampleAllocatorNotify_AddRef(i); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI nt_addref(IMFVideoSampleAllocatorNotify *i) { return InterlockedIncrement(&((Notify *)i)->ref); }
static ULONG WINAPI nt_release(IMFVideoSampleAllocatorNotify *i) { return InterlockedDecrement(&((Notify *)i)->ref); }
static HRESULT WINAPI nt_notify(IMFVideoSampleAllocatorNotify *i) { InterlockedIncrement(&((Notify *)i)->calls); SetEvent(((Notify *)i)->ev); return S_OK; }
static IMFVideoSampleAllocatorNotifyVtbl nt_vtbl = { nt_qi, nt_addref, nt_release, nt_notify };

static void test_allocator(void)
{
    IMFVideoSampleAllocatorEx *a = NULL;
    IMFVideoSampleAllocatorCallback *cb = NULL;
    IMFSample *s1 = NULL, *s2 = NULL, *s3 = (IMFSample *)1;
    LONG n = -1;
    DWORD count;
    CHECK(pallocex && pallocevr);
    if (!pallocex || !pallocevr) return;
    CHECK(pallocex(&IID_IMFVideoSampleAllocatorEx, NULL) == E_POINTER);
    CHECK(pallocex(&IID_IMFVideoSampleAllocatorEx, (void **)&a) == S_OK && a);
    CHECK(IMFVideoSampleAllocatorEx_QueryInterface(a, &IID_IMFVideoSampleAllocatorCallback, (void **)&cb) == S_OK);
    CHECK(IMFVideoSampleAllocatorEx_AllocateSample(a, &s3) == MF_E_NOT_INITIALIZED && !s3);
    CHECK(IMFVideoSampleAllocatorCallback_GetFreeSampleCount(cb, NULL) == E_POINTER);
    CHECK(IMFVideoSampleAllocatorCallback_GetFreeSampleCount(cb, &n) == S_OK && n == 0);
    IMFMediaType *v = video_type(&MFVideoFormat_RGB32, 64, 48), *au = audio_type(&MFAudioFormat_PCM, 8000, 1, 16);
    CHECK(IMFVideoSampleAllocatorEx_InitializeSampleAllocator(a, 0, v) == E_INVALIDARG);
    CHECK(IMFVideoSampleAllocatorEx_InitializeSampleAllocator(a, 2, NULL) == E_POINTER);
    CHECK(IMFVideoSampleAllocatorEx_InitializeSampleAllocator(a, 2, au) == MF_E_INVALIDMEDIATYPE);
    CHECK(IMFVideoSampleAllocatorEx_InitializeSampleAllocator(a, 2, v) == S_OK);
    CHECK(IMFVideoSampleAllocatorCallback_GetFreeSampleCount(cb, &n) == S_OK && n == 2);
    CHECK(IMFVideoSampleAllocatorEx_AllocateSample(a, NULL) == E_POINTER);
    CHECK(IMFVideoSampleAllocatorEx_AllocateSample(a, &s1) == S_OK && s1);
    CHECK(IMFVideoSampleAllocatorEx_AllocateSample(a, &s2) == S_OK && s2 && s2 != s1);
    CHECK(IMFVideoSampleAllocatorEx_AllocateSample(a, &s3) == MF_E_SAMPLEALLOCATOR_EMPTY && !s3);
    CHECK(IMFVideoSampleAllocatorCallback_GetFreeSampleCount(cb, &n) == S_OK && n == 0);
    /* a 2D buffer of the frame */
    IMFMediaBuffer *b = NULL;
    IMF2DBuffer *b2 = NULL;
    BYTE *p; LONG pitch;
    CHECK(IMFSample_GetBufferCount(s1, &count) == S_OK && count == 1);
    CHECK(IMFSample_GetBufferByIndex(s1, 0, &b) == S_OK);
    CHECK(b && IMFMediaBuffer_QueryInterface(b, &IID_IMF2DBuffer, (void **)&b2) == S_OK);
    if (b2) { CHECK(IMF2DBuffer_Lock2D(b2, &p, &pitch) == S_OK && pitch == 256); IMF2DBuffer_Unlock2D(b2); IMF2DBuffer_Release(b2); }
    if (b) IMFMediaBuffer_Release(b);
    /* a released sample returns to the pool and the notification runs */
    Notify nt = { { &nt_vtbl }, 1, 0, CreateEventW(NULL, FALSE, FALSE, NULL) };
    CHECK(IMFVideoSampleAllocatorCallback_SetCallback(cb, &nt.iface) == S_OK && nt.ref == 2);
    IMFSample_Release(s1);
    CHECK(WaitForSingleObject(nt.ev, 5000) == WAIT_OBJECT_0 && nt.calls == 1);
    CHECK(IMFVideoSampleAllocatorCallback_GetFreeSampleCount(cb, &n) == S_OK && n == 1);
    s3 = NULL;
    CHECK(IMFVideoSampleAllocatorEx_AllocateSample(a, &s3) == S_OK && s3 == s1);
    IMFSample_Release(s3);
    WaitForSingleObject(nt.ev, 5000);
    CHECK(IMFVideoSampleAllocatorCallback_SetCallback(cb, NULL) == S_OK);
    /* the notifier thread drops its transient reference after Notify signals the event */
    for (int i = 0; i < 5000 && InterlockedCompareExchange(&nt.ref, 0, 0) != 1; i++) Sleep(1);
    CHECK(nt.ref == 1);
    IMFSample_Release(s2);
    Sleep(50);
    CHECK(nt.calls == 2);   /* no callback once it was removed */

    /* Ex: initial and maximum counts, buffers per sample */
    IMFAttributes *attrs;
    MFCreateAttributes(&attrs, 1);
    IMFAttributes_SetUINT32(attrs, &MF_SA_BUFFERS_PER_SAMPLE, 2);
    CHECK(IMFVideoSampleAllocatorEx_InitializeSampleAllocatorEx(a, 3, 1, attrs, v) == E_INVALIDARG);
    CHECK(IMFVideoSampleAllocatorEx_InitializeSampleAllocatorEx(a, 1, 3, attrs, NULL) == E_POINTER);
    CHECK(IMFVideoSampleAllocatorEx_InitializeSampleAllocatorEx(a, 1, 3, attrs, v) == S_OK);
    CHECK(IMFVideoSampleAllocatorCallback_GetFreeSampleCount(cb, &n) == S_OK && n == 1);
    IMFSample *ss[3] = { 0 };
    for (int i = 0; i < 3; i++) CHECK(IMFVideoSampleAllocatorEx_AllocateSample(a, &ss[i]) == S_OK && ss[i]);
    CHECK(ss[2] && IMFSample_GetBufferCount(ss[2], &count) == S_OK && count == 2);
    CHECK(IMFVideoSampleAllocatorEx_AllocateSample(a, &s3) == MF_E_SAMPLEALLOCATOR_EMPTY);
    IMFAttributes_SetUINT32(attrs, &MF_SA_D3D11_USAGE, 1 /* D3D11_USAGE_IMMUTABLE */);
    CHECK(IMFVideoSampleAllocatorEx_InitializeSampleAllocatorEx(a, 1, 1, attrs, v) == E_INVALIDARG);
    IMFAttributes_Release(attrs);
    /* review 205 L7: a sample of an old initialization returns to no pool: no notification */
    CHECK(IMFVideoSampleAllocatorCallback_SetCallback(cb, &nt.iface) == S_OK);
    CHECK(IMFVideoSampleAllocatorEx_UninitializeSampleAllocator(a) == S_OK);
    for (int i = 0; i < 3; i++) if (ss[i]) IMFSample_Release(ss[i]);
    Sleep(50);
    CHECK(nt.calls == 2);
    CHECK(IMFVideoSampleAllocatorCallback_SetCallback(cb, NULL) == S_OK);
    CHECK(IMFVideoSampleAllocatorEx_AllocateSample(a, &s3) == MF_E_NOT_INITIALIZED);
    /* not a DXGI device manager */
    CHECK(IMFVideoSampleAllocatorEx_SetDirectXManager(a, (IUnknown *)v) == E_NOINTERFACE);
    CHECK(IMFVideoSampleAllocatorEx_SetDirectXManager(a, NULL) == S_OK);
    IMFVideoSampleAllocatorCallback_Release(cb);
    IMFVideoSampleAllocatorEx_Release(a);
    CloseHandle(nt.ev);

    /* evr's: IMFVideoSampleAllocator without the Ex interface */
    IMFVideoSampleAllocator *e = NULL;
    void *x = (void *)1;
    CHECK(pallocevr(&IID_IMFVideoSampleAllocator, (void **)&e) == S_OK && e);
    if (e) {
        CHECK(IMFVideoSampleAllocator_QueryInterface(e, &IID_IMFVideoSampleAllocatorEx, &x) == E_NOINTERFACE && !x);
        CHECK(IMFVideoSampleAllocator_InitializeSampleAllocator(e, 1, v) == S_OK);
        CHECK(IMFVideoSampleAllocator_AllocateSample(e, &s1) == S_OK);
        IMFSample_Release(s1);
        IMFVideoSampleAllocator_Release(e);
    }
    IMFMediaType_Release(v); IMFMediaType_Release(au);
}

/* ------------------------------------------------------------------ sink writer: arguments */
static void test_writer_args(void)
{
    IMFSinkWriter *w = (IMFSinkWriter *)1;
    IMFAttributes *attrs;
    CHECK(MFCreateSinkWriterFromURL(L"out.mp4", NULL, NULL, NULL) == E_INVALIDARG);
    CHECK(MFCreateSinkWriterFromURL(NULL, NULL, NULL, &w) == E_INVALIDARG && !w);
    w = (IMFSinkWriter *)1;
    CHECK(MFCreateSinkWriterFromURL(L"out.xyz", NULL, NULL, &w) == E_INVALIDARG && !w);
    CHECK(MFCreateSinkWriterFromURL(L"noext", NULL, NULL, &w) == E_INVALIDARG && !w);
    MFCreateAttributes(&attrs, 1);
    IMFAttributes_SetGUID(attrs, &MF_TRANSCODE_CONTAINERTYPE, &MFMediaType_Video);   /* not a container type */
    CHECK(MFCreateSinkWriterFromURL(L"out.mp4", NULL, attrs, &w) == E_INVALIDARG && !w);
    IMFAttributes_Release(attrs);
    CHECK(MFCreateSinkWriterFromMediaSink(NULL, NULL, &w) == E_INVALIDARG && !w);
    /* E_INVALIDARG, not E_POINTER (Wine mfreadwrite mfplat.c test_sink_writer_create; Titania since 5c23a24b) */
    CHECK(MFCreateSinkWriterFromMediaSink(NULL, NULL, NULL) == E_INVALIDARG);
}

/* ------------------------------------------------------------------ sink writer: MP4 files */
static IMFSample *make_sample(IMFMediaBuffer *b, LONGLONG t, LONGLONG d)
{
    IMFSample *s;
    MFCreateSample(&s);
    IMFSample_AddBuffer(s, b);
    IMFSample_SetSampleTime(s, t);
    IMFSample_SetSampleDuration(s, d);
    return s;
}
/* a red RGB32 frame (BGRX), in a 2D buffer or a plain one */
static IMFSample *red_frame(int i, BOOL twod)
{
    IMFMediaBuffer *b;
    BYTE *p; LONG pitch;
    if (twod) {
        IMF2DBuffer *b2;
        p2d(64, 48, D3DFMT_X8R8G8B8, FALSE, &b);
        IMFMediaBuffer_QueryInterface(b, &IID_IMF2DBuffer, (void **)&b2);
        IMF2DBuffer_Lock2D(b2, &p, &pitch);
        for (int y = 0; y < 48; y++) for (int x = 0; x < 64; x++) { BYTE *q = p + y * pitch + x * 4; q[0] = 0; q[1] = 0; q[2] = 255; q[3] = 0; }
        IMF2DBuffer_Unlock2D(b2);
        IMF2DBuffer_Release(b2);
        IMFMediaBuffer_SetCurrentLength(b, 64 * 48 * 4);
    } else {
        MFCreateMemoryBuffer(64 * 48 * 4, &b);
        IMFMediaBuffer_Lock(b, &p, NULL, NULL);
        for (int k = 0; k < 64 * 48; k++) { p[k * 4] = 0; p[k * 4 + 1] = 0; p[k * 4 + 2] = 255; p[k * 4 + 3] = 0; }
        IMFMediaBuffer_Unlock(b);
        IMFMediaBuffer_SetCurrentLength(b, 64 * 48 * 4);
    }
    IMFSample *s = make_sample(b, (LONGLONG)i * 333333, 333333);
    IMFMediaBuffer_Release(b);
    return s;
}
static IMFSample *nv12_frame(int i)
{
    IMFMediaBuffer *b;
    BYTE *p;
    MFCreateMemoryBuffer(64 * 48 * 3 / 2, &b);
    IMFMediaBuffer_Lock(b, &p, NULL, NULL);
    memset(p, 128, 64 * 48 * 3 / 2);
    IMFMediaBuffer_Unlock(b);
    IMFMediaBuffer_SetCurrentLength(b, 64 * 48 * 3 / 2);
    IMFSample *s = make_sample(b, (LONGLONG)i * 333333, 333333);
    IMFMediaBuffer_Release(b);
    return s;
}
static IMFSample *tone(int i, int frames)
{
    IMFMediaBuffer *b;
    short *p;
    MFCreateMemoryBuffer(frames * 4, &b);
    IMFMediaBuffer_Lock(b, (BYTE **)&p, NULL, NULL);
    for (int k = 0; k < frames * 2; k++) p[k] = (short)((k / 2 % 100) * 300 - 15000);
    IMFMediaBuffer_Unlock(b);
    IMFMediaBuffer_SetCurrentLength(b, frames * 4);
    IMFSample *s = make_sample(b, (LONGLONG)i * frames * 10000000 / 44100, (LONGLONG)frames * 10000000 / 44100);
    IMFMediaBuffer_Release(b);
    return s;
}
static IMFSample *tone_at(LONGLONG t, int frames)
{
    IMFSample *s = tone(0, frames);
    IMFSample_SetSampleTime(s, t);
    return s;
}
static IMFMediaType *h264_type(void)
{
    IMFMediaType *t = video_type(&MFVideoFormat_H264, 64, 48);
    IMFMediaType_SetUINT32(t, &MF_MT_AVG_BITRATE, 300000);
    IMFMediaType_SetUINT32(t, &MF_MT_MPEG2_PROFILE, 77 /* eAVEncH264VProfile_Main */);
    return t;
}
static IMFMediaType *aac_type(void)
{
    IMFMediaType *t = audio_type(&MFAudioFormat_AAC, 44100, 2, 16);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
    return t;
}

/* counts the samples of a stream in its native (compressed) type */
static LONGLONG first_ts;   /* count_samples: the first sample's time */
static int count_samples(IMFSourceReader *r, DWORD stream, LONGLONG *last)
{
    int n = 0;
    first_ts = -1;
    for (;;) {
        DWORD flags = 0, actual; LONGLONG ts = 0;
        IMFSample *s = NULL;
        if (FAILED(IMFSourceReader_ReadSample(r, stream, 0, &actual, &flags, &ts, &s))) break;
        if (s) { if (!n++) first_ts = ts; if (last) *last = ts; IMFSample_Release(s); }
        if (flags & MF_SOURCE_READERF_ENDOFSTREAM) break;
    }
    return n;
}

/* whether this FFmpeg has the muxer of a file name's container: a writer without it fails cleanly
 * (MF_E_TOPO_CODEC_NOT_FOUND, no writer, no empty file; bug: the 32-bit FFmpeg of distributions has no
 * mp4/wav muxer and every writer test failed) */
static int have_mp4, have_wav;
static int muxer_ok(const WCHAR *name)
{
    WCHAR path[MAX_PATH];
    IMFSinkWriter *w = (IMFSinkWriter *)1;
    GetFullPathNameW(name, MAX_PATH, path, NULL);
    DeleteFileW(path);
    HRESULT hr = MFCreateSinkWriterFromURL(path, NULL, NULL, &w);
    if (hr == S_OK && w) { IMFSinkWriter_Release(w); DeleteFileW(path); return 1; }
    CHECK(hr == MF_E_TOPO_CODEC_NOT_FOUND && !w);
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES);
    return 0;
}
static void test_writer_mp4(void)
{
    WCHAR path[MAX_PATH];
    GetFullPathNameW(L"mfwriter_out.mp4", MAX_PATH, path, NULL);
    IMFSinkWriter *w = NULL;
    DWORD vi = 9, ai = 9;
    CHECK(MFCreateSinkWriterFromURL(path, NULL, NULL, &w) == S_OK && w);
    if (!w) return;
    IMFSinkWriterEx *wx = NULL;
    IMFSinkWriterEncoderConfig *ec = NULL;
    CHECK(IMFSinkWriter_QueryInterface(w, &IID_IMFSinkWriterEx, (void **)&wx) == S_OK);
    CHECK(IMFSinkWriter_QueryInterface(w, &IID_IMFSinkWriterEncoderConfig, (void **)&ec) == S_OK);
    IMFMediaType *h264 = h264_type(), *aac = aac_type(), *rgb = video_type(&MFVideoFormat_RGB32, 64, 48);
    IMFMediaType *pcm = audio_type(&MFAudioFormat_PCM, 44100, 2, 16);
    IMFSample *s = red_frame(0, FALSE);
    CHECK(IMFSinkWriter_WriteSample(w, 0, s) == MF_E_INVALIDREQUEST);   /* before BeginWriting */
    CHECK(IMFSinkWriter_BeginWriting(w) == MF_E_INVALIDREQUEST);         /* no streams */
    CHECK(IMFSinkWriter_Finalize(w) == MF_E_INVALIDREQUEST);
    CHECK(IMFSinkWriter_AddStream(w, NULL, &vi) == E_INVALIDARG);
    CHECK(IMFSinkWriter_AddStream(w, h264, NULL) == E_POINTER);
    CHECK(IMFSinkWriter_AddStream(w, h264, &vi) == S_OK && vi == 0);
    CHECK(IMFSinkWriter_AddStream(w, aac, &ai) == S_OK && ai == 1);
    CHECK(IMFSinkWriter_SetInputMediaType(w, 0, NULL, NULL) == E_INVALIDARG);
    CHECK(IMFSinkWriter_SetInputMediaType(w, 5, rgb, NULL) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFSinkWriter_SetInputMediaType(w, 0, pcm, NULL) == MF_E_INVALIDMEDIATYPE);   /* audio into video */
    CHECK(IMFSinkWriter_SetInputMediaType(w, 0, h264, NULL) == S_OK);   /* compressed: passthrough */
    CHECK(IMFSinkWriter_SetInputMediaType(w, 0, rgb, NULL) == S_OK);
    CHECK(IMFSinkWriter_SetInputMediaType(w, 1, pcm, NULL) == S_OK);
    CHECK(IMFSinkWriterEncoderConfig_SetTargetMediaType(ec, 3, h264, NULL) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFSinkWriterEncoderConfig_SetTargetMediaType(ec, 0, aac, NULL) == MF_E_INVALIDMEDIATYPE);
    CHECK(IMFSinkWriterEncoderConfig_SetTargetMediaType(ec, 0, h264, NULL) == S_OK);
    CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
    CHECK(IMFSinkWriter_BeginWriting(w) == MF_E_INVALIDREQUEST);
    CHECK(IMFSinkWriter_AddStream(w, h264, &vi) == MF_E_INVALIDREQUEST);
    CHECK(IMFSinkWriter_SetInputMediaType(w, 0, rgb, NULL) == MF_E_INVALIDREQUEST);
    CHECK(IMFSinkWriter_WriteSample(w, 0, NULL) == E_INVALIDARG);
    CHECK(IMFSinkWriter_WriteSample(w, 7, s) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFSinkWriter_PlaceMarker(w, 0, NULL) == MF_E_INVALIDREQUEST);   /* no callback to answer it */
    IMFSample *empty, *untimed;
    MFCreateSample(&empty); IMFSample_SetSampleTime(empty, 0);
    CHECK(IMFSinkWriter_WriteSample(w, 0, empty) == E_INVALIDARG);
    IMFSample_Release(empty);
    IMFMediaBuffer *ub; MFCreateMemoryBuffer(16, &ub); IMFMediaBuffer_SetCurrentLength(ub, 16);
    MFCreateSample(&untimed); IMFSample_AddBuffer(untimed, ub); IMFMediaBuffer_Release(ub);
    CHECK(IMFSinkWriter_WriteSample(w, 0, untimed) == MF_E_NO_SAMPLE_TIMESTAMP);
    IMFSample_Release(untimed);
    /* 1 s: 30 frames, from plain and 2D buffers, and 10 audio chunks */
    IMFSample_Release(s);
    for (int i = 0; i < 30; i++) {
        s = red_frame(i, i & 1);
        CHECK(IMFSinkWriter_WriteSample(w, 0, s) == S_OK);
        IMFSample_Release(s);
        if (i % 3 == 0) { s = tone(i / 3, 4410); CHECK(IMFSinkWriter_WriteSample(w, 1, s) == S_OK); IMFSample_Release(s); }
    }
    CHECK(IMFSinkWriter_SendStreamTick(w, 0, 10000000) == S_OK);
    CHECK(IMFSinkWriter_SendStreamTick(w, 4, 10000000) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFSinkWriter_NotifyEndOfSegment(w, 6) == MF_E_INVALIDSTREAMNUMBER);
    MF_SINK_WRITER_STATISTICS st;
    memset(&st, 0, sizeof st);
    CHECK(IMFSinkWriter_GetStatistics(w, 0, NULL) == E_POINTER);
    CHECK(IMFSinkWriter_GetStatistics(w, 0, &st) == E_INVALIDARG);   /* cb not set */
    st.cb = sizeof st;
    CHECK(IMFSinkWriter_GetStatistics(w, 9, &st) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFSinkWriter_GetStatistics(w, 0, &st) == S_OK && st.qwNumSamplesReceived == 30 && st.llLastTimestampReceived == 29 * 333333
          && st.qwNumStreamTicksReceived == 1);
    GUID cat; IMFTransform *mft = (IMFTransform *)1;
    CHECK(IMFSinkWriterEx_GetTransformForStream(wx, 5, 0, &cat, &mft) == MF_E_INVALIDSTREAMNUMBER);
    void *svc = (void *)1;
    CHECK(IMFSinkWriter_GetServiceForStream(w, 9, &null_guid, &IID_IUnknown, &svc) == MF_E_INVALIDSTREAMNUMBER && !svc);
    CHECK(IMFSinkWriter_Finalize(w) == S_OK);
    CHECK(IMFSinkWriter_GetStatistics(w, 0, &st) == S_OK && st.qwNumSamplesEncoded == 30 && st.qwNumSamplesProcessed > 0 && st.qwByteCountProcessed > 0);
    CHECK(IMFSinkWriter_Finalize(w) == MF_E_INVALIDREQUEST);
    s = red_frame(30, FALSE);
    CHECK(IMFSinkWriter_WriteSample(w, 0, s) == MF_E_INVALIDREQUEST);
    IMFSample_Release(s);
    IMFSinkWriterEncoderConfig_Release(ec);
    IMFSinkWriterEx_Release(wx);
    CHECK(IMFSinkWriter_Release(w) == 0);

    /* read it back */
    IMFSourceReader *r = NULL;
    CHECK(MFCreateSourceReaderFromURL(path, NULL, &r) == S_OK && r);
    if (r) {
        IMFMediaType *t = NULL;
        GUID sub; UINT64 v64; UINT32 v32;
        CHECK(IMFSourceReader_GetNativeMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &t) == S_OK);
        CHECK(t && IMFMediaType_GetGUID(t, &MF_MT_SUBTYPE, &sub) == S_OK && IsEqualGUID(&sub, &MFVideoFormat_H264));
        CHECK(t && IMFMediaType_GetUINT64(t, &MF_MT_FRAME_SIZE, &v64) == S_OK && v64 == ((UINT64)64 << 32 | 48));
        if (t) IMFMediaType_Release(t);
        CHECK(IMFSourceReader_GetNativeMediaType(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &t) == S_OK);
        CHECK(t && IMFMediaType_GetGUID(t, &MF_MT_SUBTYPE, &sub) == S_OK && IsEqualGUID(&sub, &MFAudioFormat_AAC));
        CHECK(t && IMFMediaType_GetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &v32) == S_OK && v32 == 44100);
        CHECK(t && IMFMediaType_GetUINT32(t, &MF_MT_AUDIO_NUM_CHANNELS, &v32) == S_OK && v32 == 2);
        if (t) IMFMediaType_Release(t);
        PROPVARIANT pv; PropVariantInit(&pv);
        CHECK(IMFSourceReader_GetPresentationAttribute(r, MF_SOURCE_READER_MEDIASOURCE, &MF_PD_DURATION, &pv) == S_OK);
        CHECK(pv.uhVal.QuadPart >= 9500000 && pv.uhVal.QuadPart <= 11500000);
        LONGLONG last = 0;
        IMFSourceReader_SetStreamSelection(r, MF_SOURCE_READER_ALL_STREAMS, FALSE);
        IMFSourceReader_SetStreamSelection(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, TRUE);
        int n = count_samples(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, &last);
        CHECK(n == 30);
        CHECK(last >= 29 * 333333 - 20000 && last <= 29 * 333333 + 20000);
        /* the first frame is still red */
        IMFMediaType *want = video_type(&MFVideoFormat_RGB32, 64, 48);
        PROPVARIANT zero; PropVariantInit(&zero); zero.vt = VT_I8; zero.hVal.QuadPart = 0;
        CHECK(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, want) == S_OK);
        CHECK(IMFSourceReader_SetCurrentPosition(r, &null_guid, &zero) == S_OK);
        IMFMediaType_Release(want);
        DWORD flags = 0; LONGLONG ts;
        IMFSample *f = NULL;
        CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, NULL, &flags, &ts, &f) == S_OK && f);
        if (f) {
            IMFMediaBuffer *b; BYTE *p; DWORD len;
            IMFSample_ConvertToContiguousBuffer(f, &b);
            IMFMediaBuffer_Lock(b, &p, NULL, &len);
            BYTE *px = p + (24 * 64 + 32) * 4;
            CHECK(len >= 64 * 48 * 4 && px[2] > 200 && px[1] < 50 && px[0] < 50);
            IMFMediaBuffer_Unlock(b);
            IMFMediaBuffer_Release(b);
            IMFSample_Release(f);
        }
        IMFSourceReader_SetStreamSelection(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, TRUE);
        IMFSourceReader_SetCurrentPosition(r, &null_guid, &zero);
        IMFSourceReader_SetStreamSelection(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, FALSE);
        n = count_samples(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, &last);
        CHECK(n >= 43 && n <= 45);   /* 44100 samples in AAC frames of 1024 */
        IMFSourceReader_Release(r);
    }
    IMFMediaType_Release(h264); IMFMediaType_Release(aac); IMFMediaType_Release(rgb); IMFMediaType_Release(pcm);
    DeleteFileW(path);
}

/* MF_READWRITE_DISABLE_CONVERTERS: RGB needs a converter; releasing an unfinalized writer */
static void test_writer_converters(void)
{
    IMFAttributes *attrs;
    IMFSinkWriter *w = NULL;
    DWORD i;
    WCHAR path[MAX_PATH];
    GetFullPathNameW(L"mfwriter_conv.mp4", MAX_PATH, path, NULL);
    MFCreateAttributes(&attrs, 1);
    IMFAttributes_SetUINT32(attrs, &MF_READWRITE_DISABLE_CONVERTERS, TRUE);
    CHECK(MFCreateSinkWriterFromURL(path, NULL, attrs, &w) == S_OK && w);
    IMFAttributes_Release(attrs);
    if (!w) return;
    IMFMediaType *h264 = h264_type(), *rgb = video_type(&MFVideoFormat_RGB32, 64, 48), *nv12 = video_type(&MFVideoFormat_NV12, 64, 48);
    CHECK(IMFSinkWriter_AddStream(w, h264, &i) == S_OK);
    CHECK(IMFSinkWriter_SetInputMediaType(w, i, rgb, NULL) == MF_E_TOPO_CODEC_NOT_FOUND);
    CHECK(IMFSinkWriter_SetInputMediaType(w, i, nv12, NULL) == S_OK);
    CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
    for (int k = 0; k < 3; k++) { IMFSample *s = nv12_frame(k); CHECK(IMFSinkWriter_WriteSample(w, i, s) == S_OK); IMFSample_Release(s); }
    CHECK(IMFSinkWriter_Flush(w, 8) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFSinkWriter_Flush(w, MF_SINK_WRITER_ALL_STREAMS) == S_OK);
    CHECK(IMFSinkWriter_Release(w) == 0);   /* no DoFinalize: the worker stops, nothing hangs */
    IMFMediaType_Release(h264); IMFMediaType_Release(rgb); IMFMediaType_Release(nv12);
    DeleteFileW(path);
}

/* the asynchronous callback, on a byte stream with the container type as an attribute */
typedef struct {
    IMFSinkWriterCallback iface;
    LONG ref, markers;
    void *marker_ctx;
    HRESULT final_hr;
    HANDLE finalized;
} WriterCb;
static WriterCb *wcb_of(IMFSinkWriterCallback *i) { return (WriterCb *)i; }
static HRESULT WINAPI wcb_qi(IMFSinkWriterCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFSinkWriterCallback)) { *out = i; IMFSinkWriterCallback_AddRef(i); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wcb_addref(IMFSinkWriterCallback *i) { return InterlockedIncrement(&wcb_of(i)->ref); }
static ULONG WINAPI wcb_release(IMFSinkWriterCallback *i) { return InterlockedDecrement(&wcb_of(i)->ref); }
static HRESULT WINAPI wcb_finalize(IMFSinkWriterCallback *i, HRESULT hr) { wcb_of(i)->final_hr = hr; SetEvent(wcb_of(i)->finalized); return S_OK; }
static HRESULT WINAPI wcb_marker(IMFSinkWriterCallback *i, DWORD stream, void *ctx) { (void)stream; wcb_of(i)->marker_ctx = ctx; InterlockedIncrement(&wcb_of(i)->markers); return S_OK; }
static IMFSinkWriterCallbackVtbl wcb_vtbl = { wcb_qi, wcb_addref, wcb_release, wcb_finalize, wcb_marker };

static void test_writer_async(void)
{
    WriterCb cb = { { &wcb_vtbl }, 1, 0, NULL, E_FAIL, CreateEventW(NULL, TRUE, FALSE, NULL) };
    IMFAttributes *attrs;
    IMFByteStream *bs = NULL;
    IMFSinkWriter *w = NULL;
    IStream *stm = NULL;
    DWORD i;
    CreateStreamOnHGlobal(NULL, TRUE, &stm);
    onstream_t onstream = (onstream_t)(void *)GetProcAddress(GetModuleHandleA("mfplat.dll"), "MFCreateMFByteStreamOnStream");
    CHECK(onstream && onstream(stm, &bs) == S_OK);
    if (!bs) { IStream_Release(stm); return; }
    MFCreateAttributes(&attrs, 2);
    IMFAttributes_SetUnknown(attrs, &MF_SINK_WRITER_ASYNC_CALLBACK, (IUnknown *)&cb.iface);
    CHECK(MFCreateSinkWriterFromURL(NULL, bs, attrs, &w) == E_INVALIDARG && !w);   /* no container type */
    IMFAttributes_SetGUID(attrs, &MF_TRANSCODE_CONTAINERTYPE, &MFTranscodeContainerType_MPEG4);
    CHECK(MFCreateSinkWriterFromURL(NULL, bs, attrs, &w) == S_OK && w);
    IMFAttributes_Release(attrs);
    if (!w) { IMFByteStream_Release(bs); IStream_Release(stm); return; }
    IMFMediaType *h264 = h264_type(), *nv12 = video_type(&MFVideoFormat_NV12, 64, 48);
    CHECK(IMFSinkWriter_AddStream(w, h264, &i) == S_OK);
    CHECK(IMFSinkWriter_SetInputMediaType(w, i, nv12, NULL) == S_OK);
    CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
    for (int k = 0; k < 10; k++) { IMFSample *s = nv12_frame(k); CHECK(IMFSinkWriter_WriteSample(w, i, s) == S_OK); IMFSample_Release(s); }
    CHECK(IMFSinkWriter_PlaceMarker(w, 3, (void *)0x1234) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFSinkWriter_PlaceMarker(w, i, (void *)0x1234) == S_OK);
    CHECK(IMFSinkWriter_NotifyEndOfSegment(w, MF_SINK_WRITER_ALL_STREAMS) == S_OK);
    CHECK(IMFSinkWriter_Finalize(w) == S_OK);   /* returns at once */
    CHECK(WaitForSingleObject(cb.finalized, 10000) == WAIT_OBJECT_0 && cb.final_hr == S_OK);
    CHECK(cb.markers == 1 && cb.marker_ctx == (void *)0x1234);
    CHECK(IMFSinkWriter_Finalize(w) == MF_E_INVALIDREQUEST);
    IMFSinkWriter_Release(w);
    wait_ref1(&cb.ref);
    CHECK(cb.ref == 1);

    QWORD len = 0;
    CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len > 1000);
    IMFSourceReader *r = NULL;
    CHECK(MFCreateSourceReaderFromByteStream(bs, NULL, &r) == S_OK && r);
    if (r) {
        CHECK(count_samples(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL) == 10);
        IMFSourceReader_Release(r);
    }
    IMFByteStream_Release(bs);
    IStream_Release(stm);
    IMFMediaType_Release(h264); IMFMediaType_Release(nv12);
    CloseHandle(cb.finalized);
}

/* a media sink: the sample grabber takes RGB32 converted from NV12 */
typedef struct { IMFSampleGrabberSinkCallback iface; LONG ref, samples; DWORD size; LONGLONG last; } Grabber;
static Grabber *gb_of(IMFSampleGrabberSinkCallback *i) { return (Grabber *)i; }
static HRESULT WINAPI gb_qi(IMFSampleGrabberSinkCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFClockStateSink) || IsEqualGUID(iid, &IID_IMFSampleGrabberSinkCallback)) {
        *out = i; IMFSampleGrabberSinkCallback_AddRef(i); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gb_addref(IMFSampleGrabberSinkCallback *i) { return InterlockedIncrement(&gb_of(i)->ref); }
static ULONG WINAPI gb_release(IMFSampleGrabberSinkCallback *i) { return InterlockedDecrement(&gb_of(i)->ref); }
static HRESULT WINAPI gb_start(IMFSampleGrabberSinkCallback *i, MFTIME s, LONGLONG o) { (void)i; (void)s; (void)o; return S_OK; }
static HRESULT WINAPI gb_stop(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI gb_pause(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI gb_restart(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI gb_rate(IMFSampleGrabberSinkCallback *i, MFTIME s, float r) { (void)i; (void)s; (void)r; return S_OK; }
static HRESULT WINAPI gb_setclock(IMFSampleGrabberSinkCallback *i, IMFPresentationClock *c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI gb_sample(IMFSampleGrabberSinkCallback *i, REFGUID major, DWORD flags, LONGLONG t, LONGLONG d, const BYTE *buf, DWORD size)
{
    (void)major; (void)flags; (void)d; (void)buf;
    Grabber *g = gb_of(i);
    g->size = size; g->last = t;
    InterlockedIncrement(&g->samples);
    return S_OK;
}
static HRESULT WINAPI gb_shutdown(IMFSampleGrabberSinkCallback *i) { (void)i; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl gb_vtbl = { gb_qi, gb_addref, gb_release, gb_start, gb_stop, gb_pause, gb_restart, gb_rate, gb_setclock, gb_sample, gb_shutdown };

static void test_writer_media_sink(void)
{
    Grabber g = { { &gb_vtbl }, 1, 0, 0, 0 };
    IMFMediaType *rgb = video_type(&MFVideoFormat_RGB32, 64, 48), *nv12 = video_type(&MFVideoFormat_NV12, 64, 48);
    IMFActivate *act = NULL;
    IMFMediaSink *sink = NULL;
    IMFSinkWriter *w = NULL;
    DWORD i = 7;
    CHECK(MFCreateSampleGrabberSinkActivate(rgb, &g.iface, &act) == S_OK);
    IMFActivate_SetUINT32(act, &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, TRUE);
    CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == S_OK && sink);
    if (!sink) { IMFActivate_Release(act); return; }
    CHECK(MFCreateSinkWriterFromMediaSink(sink, NULL, &w) == S_OK && w);
    if (w) {
        /* the grabber's one fixed stream is stream 0 */
        CHECK(IMFSinkWriter_AddStream(w, rgb, &i) == MF_E_STREAMSINKS_FIXED);
        CHECK(IMFSinkWriter_SetInputMediaType(w, 1, nv12, NULL) == MF_E_INVALIDSTREAMNUMBER);
        CHECK(IMFSinkWriter_SetInputMediaType(w, 0, nv12, NULL) == S_OK);
        IMFMediaSink *got = NULL;
        CHECK(IMFSinkWriter_GetServiceForStream(w, MF_SINK_WRITER_MEDIASINK, &null_guid, &IID_IMFMediaSink, (void **)&got) == S_OK && got == sink);
        if (got) IMFMediaSink_Release(got);
        CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
        for (int k = 0; k < 5; k++) { IMFSample *s = nv12_frame(k); CHECK(IMFSinkWriter_WriteSample(w, 0, s) == S_OK); IMFSample_Release(s); }
        CHECK(IMFSinkWriter_Finalize(w) == S_OK);
        CHECK(g.samples == 5 && g.size == 64 * 48 * 4 && g.last == 4 * 333333);
        IMFSinkWriter_Release(w);
    }
    IMFMediaSink_Shutdown(sink);
    IMFMediaSink_Release(sink);
    IMFActivate_Release(act);
    IMFMediaType_Release(rgb); IMFMediaType_Release(nv12);
}

/* ------------------------------------------------------------------ review 205 regressions */
/* IMFSinkWriterCallback2 (mingw only declares it) */
typedef struct WriterCb2 WriterCb2;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(WriterCb2 *, REFIID, void **);
    ULONG (WINAPI *AddRef)(WriterCb2 *);
    ULONG (WINAPI *Release)(WriterCb2 *);
    HRESULT (WINAPI *OnFinalize)(WriterCb2 *, HRESULT);
    HRESULT (WINAPI *OnMarker)(WriterCb2 *, DWORD, void *);
    HRESULT (WINAPI *OnTransformChange)(WriterCb2 *);
    HRESULT (WINAPI *OnStreamError)(WriterCb2 *, DWORD, HRESULT);
} WriterCb2Vtbl;
struct WriterCb2 {
    const WriterCb2Vtbl *vtbl;
    LONG ref;
    IMFSinkWriter *writer;   /* released in OnStreamError; written to in OnMarker */
    HRESULT error, write_hr;
    int writes;
    HANDLE done, finalized;
};
static HRESULT WINAPI w2_qi(WriterCb2 *c, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFSinkWriterCallback) || IsEqualGUID(iid, &IID_IMFSinkWriterCallback2)) {
        *out = c; InterlockedIncrement(&c->ref); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI w2_addref(WriterCb2 *c) { return InterlockedIncrement(&c->ref); }
static ULONG WINAPI w2_release(WriterCb2 *c) { return InterlockedDecrement(&c->ref); }
static HRESULT WINAPI w2_finalize(WriterCb2 *c, HRESULT hr) { (void)hr; SetEvent(c->finalized); return S_OK; }
static HRESULT WINAPI w2_marker(WriterCb2 *c, DWORD stream, void *ctx)
{
    (void)ctx;
    c->write_hr = S_OK;
    for (int k = 0; k < c->writes && SUCCEEDED(c->write_hr); k++) {   /* more than the throttle lets queue */
        IMFSample *s = nv12_frame(10 + k);
        c->write_hr = IMFSinkWriter_WriteSample(c->writer, stream, s);
        IMFSample_Release(s);
    }
    SetEvent(c->done);
    return S_OK;
}
static HRESULT WINAPI w2_change(WriterCb2 *c) { (void)c; return S_OK; }
static HRESULT WINAPI w2_error(WriterCb2 *c, DWORD stream, HRESULT hr)
{
    (void)stream;
    c->error = hr;
    IMFSinkWriter_Release(c->writer);   /* "abort the recording": the last reference */
    c->writer = NULL;
    SetEvent(c->done);
    return S_OK;
}
static const WriterCb2Vtbl w2_vtbl = { w2_qi, w2_addref, w2_release, w2_finalize, w2_marker, w2_change, w2_error };

static IMFSinkWriter *cb_writer(const WCHAR *name, WriterCb2 *cb, DWORD *stream)
{
    WCHAR path[MAX_PATH];
    IMFAttributes *attrs;
    IMFSinkWriter *w = NULL;
    GetFullPathNameW(name, MAX_PATH, path, NULL);
    MFCreateAttributes(&attrs, 1);
    IMFAttributes_SetUnknown(attrs, &MF_SINK_WRITER_ASYNC_CALLBACK, (IUnknown *)cb);
    CHECK(MFCreateSinkWriterFromURL(path, NULL, attrs, &w) == S_OK && w);
    IMFAttributes_Release(attrs);
    if (!w) return NULL;
    IMFMediaType *h264 = h264_type(), *nv12 = video_type(&MFVideoFormat_NV12, 64, 48);
    CHECK(IMFSinkWriter_AddStream(w, h264, stream) == S_OK);
    CHECK(IMFSinkWriter_SetInputMediaType(w, *stream, nv12, NULL) == S_OK);
    CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
    IMFMediaType_Release(h264); IMFMediaType_Release(nv12);
    return w;
}

/* review 205 M1: callbacks run on the writer's worker; the application may release the writer or
 * write samples in them */
static void test_writer_callback_reentry(void)
{
    WCHAR path[MAX_PATH];
    DWORD i = 0;
    WriterCb2 cb = { &w2_vtbl, 1, NULL, S_OK, E_FAIL, 0, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    /* the last Release in OnStreamError (a frame too short for NV12 64x48): no self-deadlock */
    cb.writer = cb_writer(L"mfwriter_err.mp4", &cb, &i);
    if (cb.writer) {
        IMFMediaBuffer *b;
        MFCreateMemoryBuffer(16, &b);
        IMFMediaBuffer_SetCurrentLength(b, 16);
        IMFSample *s = make_sample(b, 0, 333333);
        IMFMediaBuffer_Release(b);
        CHECK(IMFSinkWriter_WriteSample(cb.writer, i, s) == S_OK);
        IMFSample_Release(s);
        CHECK(WaitForSingleObject(cb.done, 10000) == WAIT_OBJECT_0);
        CHECK(cb.error == E_INVALIDARG);
        wait_ref1(&cb.ref);
        CHECK(cb.ref == 1);   /* the writer is gone and released its callback */
    }
    GetFullPathNameW(L"mfwriter_err.mp4", MAX_PATH, path, NULL);
    DeleteFileW(path);

    /* WriteSample from OnMarker with throttling on: the worker must not wait for itself */
    ResetEvent(cb.done);
    cb.writes = 8;
    IMFSinkWriter *w = cb.writer = cb_writer(L"mfwriter_mark.mp4", &cb, &i);
    if (w) {
        for (int k = 0; k < 3; k++) { IMFSample *s = nv12_frame(k); CHECK(IMFSinkWriter_WriteSample(w, i, s) == S_OK); IMFSample_Release(s); }
        CHECK(IMFSinkWriter_PlaceMarker(w, i, NULL) == S_OK);
        CHECK(WaitForSingleObject(cb.done, 10000) == WAIT_OBJECT_0 && cb.write_hr == S_OK);
        CHECK(IMFSinkWriter_Finalize(w) == S_OK);
        CHECK(WaitForSingleObject(cb.finalized, 20000) == WAIT_OBJECT_0);
        IMFSinkWriter_Release(w);
        GetFullPathNameW(L"mfwriter_mark.mp4", MAX_PATH, path, NULL);
        IMFSourceReader *r = NULL;
        CHECK(MFCreateSourceReaderFromURL(path, NULL, &r) == S_OK && r);
        if (r) { CHECK(count_samples(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL) == 11); IMFSourceReader_Release(r); }
        DeleteFileW(path);
    }
    wait_ref1(&cb.ref); CloseHandle(cb.done); CloseHandle(cb.finalized);
}

/* review 205 M2: compressed video with B-frames passes through with its decode timestamps */
static void test_writer_passthrough_dts(void)
{
    WCHAR path[MAX_PATH];
    IMFSinkWriter *w = NULL;
    DWORD i;
    GetFullPathNameW(L"mfwriter_dts.mp4", MAX_PATH, path, NULL);
    CHECK(MFCreateSinkWriterFromURL(path, NULL, NULL, &w) == S_OK && w);
    if (!w) return;
    IMFMediaType *h264 = h264_type();
    CHECK(IMFSinkWriter_AddStream(w, h264, &i) == S_OK);   /* no input type: the samples are H.264 */
    CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
    static const int pts[] = { 1, 3, 2, 5, 4 }, dts[] = { 0, 1, 2, 3, 4 };   /* I P B P B */
    for (int k = 0; k < 5; k++) {
        IMFMediaBuffer *b;
        BYTE *p;
        MFCreateMemoryBuffer(16, &b);
        IMFMediaBuffer_Lock(b, &p, NULL, NULL);
        static const BYTE nal[16] = { 0, 0, 0, 12, 0x65, 0x88, 0x84, 0x00, 0x33, 0xff, 1, 2, 3, 4, 5, 6 };
        memcpy(p, nal, 16);
        IMFMediaBuffer_Unlock(b);
        IMFMediaBuffer_SetCurrentLength(b, 16);
        IMFSample *s = make_sample(b, (LONGLONG)pts[k] * 333333, 333333);
        IMFMediaBuffer_Release(b);
        IMFSample_SetUINT64(s, &MFSampleExtension_DecodeTimestamp, (UINT64)dts[k] * 333333);
        if (!k) IMFSample_SetUINT32(s, &MFSampleExtension_CleanPoint, 1);
        CHECK(IMFSinkWriter_WriteSample(w, i, s) == S_OK);
        IMFSample_Release(s);
    }
    CHECK(IMFSinkWriter_Finalize(w) == S_OK);
    MF_SINK_WRITER_STATISTICS st = { sizeof st };
    CHECK(IMFSinkWriter_GetStatistics(w, i, &st) == S_OK && st.qwNumSamplesProcessed == 5);
    IMFSinkWriter_Release(w);
    IMFMediaType_Release(h264);
    DeleteFileW(path);
}

/* review 205 M3: audio timestamps follow the input across gaps and ticks; Flush drops what the
 * encoders hold */
static void test_writer_audio_gaps(void)
{
    WCHAR path[MAX_PATH];
    IMFSinkWriter *w = NULL;
    DWORD i;
    GetFullPathNameW(L"mfwriter_gap.mp4", MAX_PATH, path, NULL);
    CHECK(MFCreateSinkWriterFromURL(path, NULL, NULL, &w) == S_OK && w);
    if (!w) return;
    IMFMediaType *aac = aac_type(), *pcm = audio_type(&MFAudioFormat_PCM, 44100, 2, 16);
    CHECK(IMFSinkWriter_AddStream(w, aac, &i) == S_OK);
    CHECK(IMFSinkWriter_SetInputMediaType(w, i, pcm, NULL) == S_OK);
    CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
    IMFSample *s = tone_at(0, 4410);   /* 0-0.1 s, nothing until 1 s (a silent loopback capture) */
    CHECK(IMFSinkWriter_WriteSample(w, i, s) == S_OK); IMFSample_Release(s);
    s = tone_at(10000000, 4410);
    CHECK(IMFSinkWriter_WriteSample(w, i, s) == S_OK); IMFSample_Release(s);
    CHECK(IMFSinkWriter_SendStreamTick(w, i, 11000000) == S_OK);
    s = tone_at(15000000, 4410);
    CHECK(IMFSinkWriter_WriteSample(w, i, s) == S_OK); IMFSample_Release(s);
    CHECK(IMFSinkWriter_Finalize(w) == S_OK);
    IMFSinkWriter_Release(w);
    IMFSourceReader *r = NULL;
    CHECK(MFCreateSourceReaderFromURL(path, NULL, &r) == S_OK && r);
    if (r) {
        LONGLONG last = 0;
        int n = count_samples(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, &last);
        CHECK(n >= 12 && n <= 18);
        CHECK(first_ts >= -300000 && first_ts <= 300000);
        CHECK(last >= 15000000 && last <= 16200000);   /* the third chunk ends at 1.6 s, not 0.3 s */
        IMFSourceReader_Release(r);
    }
    DeleteFileW(path);
    IMFMediaType_Release(aac); IMFMediaType_Release(pcm);

    /* Flush: the frames the H.264 encoder holds (its look-ahead) do not come out later */
    GetFullPathNameW(L"mfwriter_flush.mp4", MAX_PATH, path, NULL);
    CHECK(MFCreateSinkWriterFromURL(path, NULL, NULL, &w) == S_OK && w);
    if (!w) return;
    IMFMediaType *h264 = h264_type(), *nv12 = video_type(&MFVideoFormat_NV12, 64, 48);
    CHECK(IMFSinkWriter_AddStream(w, h264, &i) == S_OK);
    CHECK(IMFSinkWriter_SetInputMediaType(w, i, nv12, NULL) == S_OK);
    CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
    for (int k = 0; k < 5; k++) { s = nv12_frame(k); CHECK(IMFSinkWriter_WriteSample(w, i, s) == S_OK); IMFSample_Release(s); }
    MF_SINK_WRITER_STATISTICS st = { sizeof st };
    for (int t = 0; t < 500 && IMFSinkWriter_GetStatistics(w, i, &st) == S_OK && st.qwNumSamplesEncoded < 5; t++) Sleep(10);
    CHECK(st.qwNumSamplesEncoded == 5);   /* all in the encoder */
    CHECK(IMFSinkWriter_Flush(w, i) == S_OK);
    for (int k = 10; k < 15; k++) { s = nv12_frame(k); CHECK(IMFSinkWriter_WriteSample(w, i, s) == S_OK); IMFSample_Release(s); }
    CHECK(IMFSinkWriter_Finalize(w) == S_OK);
    IMFSinkWriter_Release(w);
    r = NULL;
    CHECK(MFCreateSourceReaderFromURL(path, NULL, &r) == S_OK && r);
    if (r) {
        CHECK(count_samples(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL) == 5);
        CHECK(first_ts >= 10 * 333333 - 20000);
        IMFSourceReader_Release(r);
    }
    DeleteFileW(path);
    IMFMediaType_Release(h264); IMFMediaType_Release(nv12);
}

/* review 205 Lows: AAC bit rate with 16-bit types, PCM rate conversion, padded NV12 strides,
 * a failed BeginWriting */
static void test_writer_lows(void)
{
    WCHAR path[MAX_PATH];
    IMFSinkWriter *w = NULL;
    DWORD i;
    MF_SINK_WRITER_STATISTICS st = { sizeof st };
    /* L1: MF_MT_AUDIO_AVG_BYTES_PER_SECOND sets the AAC bit rate although the type has 16 bits */
    GetFullPathNameW(L"mfwriter_rate.mp4", MAX_PATH, path, NULL);
    CHECK(MFCreateSinkWriterFromURL(path, NULL, NULL, &w) == S_OK && w);
    if (w) {
        IMFMediaType *aac = aac_type(), *pcm = audio_type(&MFAudioFormat_PCM, 44100, 2, 16);
        IMFMediaType_SetUINT32(aac, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 4000);   /* 32 kbit/s */
        CHECK(IMFSinkWriter_AddStream(w, aac, &i) == S_OK);
        CHECK(IMFSinkWriter_SetInputMediaType(w, i, pcm, NULL) == S_OK);
        CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
        for (int k = 0; k < 20; k++) { IMFSample *s = tone(k, 4410); CHECK(IMFSinkWriter_WriteSample(w, i, s) == S_OK); IMFSample_Release(s); }
        CHECK(IMFSinkWriter_Finalize(w) == S_OK);
        CHECK(IMFSinkWriter_GetStatistics(w, i, &st) == S_OK);
        CHECK(st.qwByteCountProcessed > 2000 && st.qwByteCountProcessed < 12000);
        IMFSinkWriter_Release(w);
        IMFMediaType_Release(aac); IMFMediaType_Release(pcm);
        DeleteFileW(path);
    }
    /* L8: 44.1 kHz PCM into a 48 kHz PCM WAVE file is converted, not relabelled */
    GetFullPathNameW(L"mfwriter_rate.wav", MAX_PATH, path, NULL);
    w = NULL;
    if (have_wav) CHECK(MFCreateSinkWriterFromURL(path, NULL, NULL, &w) == S_OK && w);
    if (w) {
        IMFMediaType *out = audio_type(&MFAudioFormat_PCM, 48000, 2, 16), *pcm = audio_type(&MFAudioFormat_PCM, 44100, 2, 16);
        CHECK(IMFSinkWriter_AddStream(w, out, &i) == S_OK);
        CHECK(IMFSinkWriter_SetInputMediaType(w, i, pcm, NULL) == S_OK);
        CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
        for (int k = 0; k < 10; k++) { IMFSample *s = tone(k, 4410); CHECK(IMFSinkWriter_WriteSample(w, i, s) == S_OK); IMFSample_Release(s); }
        CHECK(IMFSinkWriter_Finalize(w) == S_OK);
        CHECK(IMFSinkWriter_GetStatistics(w, i, &st) == S_OK);
        CHECK(st.qwByteCountProcessed >= 48000 * 4 - 4096 && st.qwByteCountProcessed <= 48000 * 4 + 4096);   /* 1 s at 48 kHz */
        IMFSinkWriter_Release(w);
        IMFMediaType_Release(out); IMFMediaType_Release(pcm);
        DeleteFileW(path);
    }
    /* L5: NV12 with a padded stride needs the chroma rows at that stride too */
    GetFullPathNameW(L"mfwriter_stride.mp4", MAX_PATH, path, NULL);
    CHECK(MFCreateSinkWriterFromURL(path, NULL, NULL, &w) == S_OK && w);
    if (w) {
        IMFMediaType *h264 = h264_type(), *nv12 = video_type(&MFVideoFormat_NV12, 64, 48);
        IMFMediaType_SetUINT32(nv12, &MF_MT_DEFAULT_STRIDE, 128);
        CHECK(IMFSinkWriter_AddStream(w, h264, &i) == S_OK);
        CHECK(IMFSinkWriter_SetInputMediaType(w, i, nv12, NULL) == S_OK);
        CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
        IMFMediaBuffer *b;
        MFCreateMemoryBuffer(128 * 48 + 100, &b);   /* the luma rows, not the chroma ones */
        IMFMediaBuffer_SetCurrentLength(b, 128 * 48 + 100);
        IMFSample *s = make_sample(b, 0, 333333);
        IMFMediaBuffer_Release(b);
        CHECK(IMFSinkWriter_WriteSample(w, i, s) == S_OK);
        IMFSample_Release(s);
        CHECK(IMFSinkWriter_Finalize(w) == E_INVALIDARG);
        IMFSinkWriter_Release(w);
        IMFMediaType_Release(h264); IMFMediaType_Release(nv12);
        DeleteFileW(path);
    }
    /* L3: BeginWriting that failed in the muxer (H.264 in ADTS) is not retried with duplicate streams */
    GetFullPathNameW(L"mfwriter_fail.aac", MAX_PATH, path, NULL);
    CHECK(MFCreateSinkWriterFromURL(path, NULL, NULL, &w) == S_OK && w);
    if (w) {
        IMFMediaType *pcm = h264_type();
        CHECK(IMFSinkWriter_AddStream(w, pcm, &i) == S_OK);
        HRESULT hr = IMFSinkWriter_BeginWriting(w);
        CHECK(FAILED(hr));
        if (FAILED(hr)) CHECK(IMFSinkWriter_BeginWriting(w) == MF_E_INVALIDREQUEST);
        CHECK(IMFSinkWriter_Finalize(w) == MF_E_INVALIDREQUEST);
        IMFSinkWriter_Release(w);
        IMFMediaType_Release(pcm);
        DeleteFileW(path);
    }
}

/* Topic 394: FFmpeg-backed archive media sinks muxed via MFCreateSinkWriterFromMediaSink */
static void test_archive_sinks_media(void)
{
    HMODULE hmf = GetModuleHandleA("mf.dll");
    if (!hmf) hmf = LoadLibraryA("mf.dll");
    onstream_t onstream = (onstream_t)(void *)GetProcAddress(GetModuleHandleA("mfplat.dll"), "MFCreateMFByteStreamOnStream");
    typedef HRESULT (WINAPI *av_sink_t)(IMFByteStream *, IMFMediaType *, IMFMediaType *, IMFMediaSink **);
    typedef HRESULT (WINAPI *aud_sink_t)(IMFByteStream *, IMFMediaType *, IMFMediaSink **);
    av_sink_t pMPEG4 = hmf ? (av_sink_t)(void *)GetProcAddress(hmf, "MFCreateMPEG4MediaSink") : NULL;
    av_sink_t pFMPEG4 = hmf ? (av_sink_t)(void *)GetProcAddress(hmf, "MFCreateFMPEG4MediaSink") : NULL;
    av_sink_t p3GP = hmf ? (av_sink_t)(void *)GetProcAddress(hmf, "MFCreate3GPMediaSink") : NULL;
    aud_sink_t pADTS = hmf ? (aud_sink_t)(void *)GetProcAddress(hmf, "MFCreateADTSMediaSink") : NULL;
    CHECK(onstream && pMPEG4 && pFMPEG4 && p3GP && pADTS);
    if (!onstream || !pMPEG4 || !pFMPEG4 || !p3GP || !pADTS) return;

    IMFMediaType *h264 = h264_type(), *aac = aac_type();
    IMFMediaType *nv12 = video_type(&MFVideoFormat_NV12, 64, 48);
    IMFMediaType *pcm = audio_type(&MFAudioFormat_PCM, 44100, 2, 16);

    /* 1. MFCreateMPEG4MediaSink (video + audio) -> read back with SourceReader
     * Win11 26100 (p19_sweep220_win26100_{x64,x86}.tsv lines 304-306,331-333): MPEG-4 sinks require a writable file byte stream */
    {
        IMFByteStream *bs = NULL; IMFMediaSink *sink = NULL; IMFSinkWriter *w = NULL;
        CHECK(MFCreateTempFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, 0, &bs) == S_OK && bs);
        CHECK(pMPEG4(bs, h264, aac, &sink) == S_OK && sink);
        if (sink) {
            CHECK(MFCreateSinkWriterFromMediaSink(sink, NULL, &w) == S_OK && w);
            if (w) {
                CHECK(IMFSinkWriter_SetInputMediaType(w, 0, nv12, NULL) == S_OK);
                CHECK(IMFSinkWriter_SetInputMediaType(w, 1, pcm, NULL) == S_OK);
                CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
                for (int k = 0; k < 8; k++) { IMFSample *s = nv12_frame(k); CHECK(IMFSinkWriter_WriteSample(w, 0, s) == S_OK); IMFSample_Release(s); }
                for (int k = 0; k < 4; k++) { IMFSample *s = tone(k, 4410); CHECK(IMFSinkWriter_WriteSample(w, 1, s) == S_OK); IMFSample_Release(s); }
                CHECK(IMFSinkWriter_Finalize(w) == S_OK);
                IMFSinkWriter_Release(w);
            }
            IMFMediaSink_Shutdown(sink);
            IMFMediaSink_Release(sink);
        }
        QWORD len = 0;
        CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len > 500);
        IMFSourceReader *r = NULL;
        IMFByteStream_SetCurrentPosition(bs, 0);
        CHECK(MFCreateSourceReaderFromByteStream(bs, NULL, &r) == S_OK && r);
        if (r) {
            CHECK(count_samples(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL) >= 6);
            IMFSourceReader_Release(r);
        }
        IMFByteStream_Release(bs);
    }

    /* the MPEG-4 sink also takes new streams: they follow the ones it has, under a number that is free */
    {
        IMFByteStream *bs = NULL; IMFMediaSink *sink = NULL; IMFSinkWriter *w = NULL;
        DWORD i = 7, n = 0;
        CHECK(MFCreateTempFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, 0, &bs) == S_OK && bs);
        CHECK(pMPEG4(bs, NULL, aac, &sink) == S_OK && sink);
        if (sink) {
            CHECK(MFCreateSinkWriterFromMediaSink(sink, NULL, &w) == S_OK && w);
            if (w) {
                CHECK(IMFSinkWriter_AddStream(w, h264, &i) == S_OK && i == 1);
                CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == S_OK && n == 2);
                IMFSinkWriter_Release(w);
            }
            IMFMediaSink_Shutdown(sink);
            IMFMediaSink_Release(sink);
        }
        IMFByteStream_Release(bs);
    }

    /* 2. MFCreateFMPEG4MediaSink (fragmented MP4 with moof atom) */
    {
        IMFByteStream *bs = NULL; IMFMediaSink *sink = NULL; IMFSinkWriter *w = NULL;
        CHECK(MFCreateTempFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, 0, &bs) == S_OK && bs);
        CHECK(pFMPEG4(bs, h264, NULL, &sink) == S_OK && sink);
        if (sink) {
            CHECK(MFCreateSinkWriterFromMediaSink(sink, NULL, &w) == S_OK && w);
            if (w) {
                CHECK(IMFSinkWriter_SetInputMediaType(w, 0, nv12, NULL) == S_OK);
                CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
                for (int k = 0; k < 6; k++) { IMFSample *s = nv12_frame(k); CHECK(IMFSinkWriter_WriteSample(w, 0, s) == S_OK); IMFSample_Release(s); }
                CHECK(IMFSinkWriter_Finalize(w) == S_OK);
                IMFSinkWriter_Release(w);
            }
            IMFMediaSink_Shutdown(sink);
            IMFMediaSink_Release(sink);
        }
        QWORD len = 0;
        CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len > 200);
        if (len > 200 && len < 2 * 1024 * 1024) {
            BYTE *buf = malloc((size_t)len);
            ULONG got = 0;
            IMFByteStream_SetCurrentPosition(bs, 0);
            CHECK(IMFByteStream_Read(bs, buf, (ULONG)len, &got) == S_OK && got == (ULONG)len);
            BOOL has_moof = FALSE;
            for (ULONG i = 0; i + 4 <= got; i++) if (!memcmp(buf + i, "moof", 4)) { has_moof = TRUE; break; }
            CHECK(has_moof);
            free(buf);
        }
        IMFByteStream_Release(bs);
    }

    /* 3. MFCreate3GPMediaSink & MFCreateADTSMediaSink */
    {
        IMFByteStream *bs = NULL; IMFMediaSink *sink = NULL; IMFSinkWriter *w = NULL;
        CHECK(MFCreateTempFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, 0, &bs) == S_OK && bs);
        CHECK(p3GP(bs, h264, aac, &sink) == S_OK && sink);
        if (sink) {
            CHECK(MFCreateSinkWriterFromMediaSink(sink, NULL, &w) == S_OK && w);
            if (w) {
                CHECK(IMFSinkWriter_SetInputMediaType(w, 0, nv12, NULL) == S_OK);
                CHECK(IMFSinkWriter_SetInputMediaType(w, 1, pcm, NULL) == S_OK);
                CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
                for (int k = 0; k < 5; k++) { IMFSample *s = nv12_frame(k); CHECK(IMFSinkWriter_WriteSample(w, 0, s) == S_OK); IMFSample_Release(s); }
                for (int k = 0; k < 3; k++) { IMFSample *s = tone(k, 4410); CHECK(IMFSinkWriter_WriteSample(w, 1, s) == S_OK); IMFSample_Release(s); }
                CHECK(IMFSinkWriter_Finalize(w) == S_OK);
                IMFSinkWriter_Release(w);
            }
            IMFMediaSink_Shutdown(sink);
            IMFMediaSink_Release(sink);
        }
        QWORD len = 0;
        CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len > 200);
        IMFByteStream_Release(bs);
    }
    {
        IStream *stm = NULL; IMFByteStream *bs = NULL; IMFMediaSink *sink = NULL; IMFSinkWriter *w = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &stm);
        CHECK(onstream(stm, &bs) == S_OK && bs);
        CHECK(pADTS(bs, aac, &sink) == S_OK && sink);
        if (sink) {
            CHECK(MFCreateSinkWriterFromMediaSink(sink, NULL, &w) == S_OK && w);
            if (w) {
                CHECK(IMFSinkWriter_SetInputMediaType(w, 0, pcm, NULL) == S_OK);
                CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
                for (int k = 0; k < 4; k++) { IMFSample *s = tone(k, 4410); CHECK(IMFSinkWriter_WriteSample(w, 0, s) == S_OK); IMFSample_Release(s); }
                CHECK(IMFSinkWriter_Finalize(w) == S_OK);
                IMFSinkWriter_Release(w);
            }
            IMFMediaSink_Shutdown(sink);
            IMFMediaSink_Release(sink);
        }
        QWORD len = 0;
        CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len > 100);
        if (len >= 2) {
            BYTE hdr[2] = { 0 }; ULONG got = 0;
            IMFByteStream_SetCurrentPosition(bs, 0);
            CHECK(IMFByteStream_Read(bs, hdr, 2, &got) == S_OK && got == 2 && hdr[0] == 0xFF && (hdr[1] & 0xF0) == 0xF0);
        }
        IMFByteStream_Release(bs);
        IStream_Release(stm);
    }

    /* 4. MFCreateWAVEMediaSink via MFCreateSinkWriterFromMediaSink (FFmpeg integration) -> read back with SourceReader */
    {
        HMODULE hsrcsnk = LoadLibraryA("mfsrcsnk.dll");
        aud_sink_t pWave = hsrcsnk ? (aud_sink_t)(void *)GetProcAddress(hsrcsnk, "MFCreateWAVEMediaSink") : NULL;
        CHECK(pWave != NULL);
        if (pWave) {
            IStream *stm = NULL; IMFByteStream *bs = NULL; IMFMediaSink *sink = NULL; IMFSinkWriter *w = NULL;
            CreateStreamOnHGlobal(NULL, TRUE, &stm);
            CHECK(onstream(stm, &bs) == S_OK && bs);
            CHECK(pWave(bs, pcm, &sink) == S_OK && sink);
            if (sink) {
                CHECK(MFCreateSinkWriterFromMediaSink(sink, NULL, &w) == S_OK && w);
                if (w) {
                    CHECK(IMFSinkWriter_SetInputMediaType(w, 0, pcm, NULL) == S_OK);
                    CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
                    for (int k = 0; k < 4; k++) { IMFSample *s = tone(k, 4410); CHECK(IMFSinkWriter_WriteSample(w, 0, s) == S_OK); IMFSample_Release(s); }
                    CHECK(IMFSinkWriter_Finalize(w) == S_OK);
                    IMFSinkWriter_Release(w);
                }
                IMFMediaSink_Shutdown(sink);
                IMFMediaSink_Release(sink);
            }
            QWORD len = 0;
            CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len == 44 + 4 * 4410 * 4);
            IMFSourceReader *r = NULL;
            IMFByteStream_SetCurrentPosition(bs, 0);
            CHECK(MFCreateSourceReaderFromByteStream(bs, NULL, &r) == S_OK && r);
            if (r) {
                CHECK(count_samples(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, NULL) >= 1);
                IMFSourceReader_Release(r);
            }
            IMFByteStream_Release(bs);
            IStream_Release(stm);
        }
        if (hsrcsnk) FreeLibrary(hsrcsnk);
    }

    IMFMediaType_Release(h264); IMFMediaType_Release(aac);
    IMFMediaType_Release(nv12); IMFMediaType_Release(pcm);
}

/* Topic 400: mfsrcsnk.dll PE EAT walk + MFCreateWAVEMediaSink (pure RIFF/WAVE, PCM + IEEE_FLOAT, no FFmpeg needed) */
typedef struct {
    IMFAsyncCallback iface;
    LONG ref;
    HANDLE done;
    IMFAsyncResult *res;
} FinCb;
static HRESULT WINAPI fin_qi(IMFAsyncCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAsyncCallback)) { *out = i; IMFAsyncCallback_AddRef(i); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fin_addref(IMFAsyncCallback *i) { return InterlockedIncrement(&((FinCb *)i)->ref); }
static ULONG WINAPI fin_release(IMFAsyncCallback *i) { return InterlockedDecrement(&((FinCb *)i)->ref); }
static HRESULT WINAPI fin_params(IMFAsyncCallback *i, DWORD *f, DWORD *q) { (void)i; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI fin_invoke(IMFAsyncCallback *i, IMFAsyncResult *r)
{
    FinCb *cb = (FinCb *)i;
    cb->res = r;
    if (r) IMFAsyncResult_AddRef(r);
    SetEvent(cb->done);
    return S_OK;
}
static IMFAsyncCallbackVtbl fin_vtbl = { fin_qi, fin_addref, fin_release, fin_params, fin_invoke };

static WORD rd_le16(const BYTE *p) { return (WORD)((WORD)p[0] | ((WORD)p[1] << 8)); }
static DWORD rd_le32(const BYTE *p) { return (DWORD)p[0] | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | ((DWORD)p[3] << 24); }

static void *find_in_pe_eat(HMODULE mod, const char *name)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (!base || dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    const IMAGE_DATA_DIRECTORY *ed = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!ed->VirtualAddress || !ed->Size) return NULL;
    const IMAGE_EXPORT_DIRECTORY *exp = (const IMAGE_EXPORT_DIRECTORY *)(base + ed->VirtualAddress);
    const DWORD *names = (const DWORD *)(base + exp->AddressOfNames);
    const WORD *ords = (const WORD *)(base + exp->AddressOfNameOrdinals);
    const DWORD *funcs = (const DWORD *)(base + exp->AddressOfFunctions);
    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        const char *en = (const char *)(base + names[i]);
        if (!strcmp(en, name)) return (void *)(base + funcs[ords[i]]);
    }
    return NULL;
}

typedef struct {
    IMFByteStream iface;
    LONG ref;
    BOOL overreport_write;
    BOOL fail_seek;
    QWORD pos;
    QWORD len;
} FaultBs;
static HRESULT WINAPI fbs_qi(IMFByteStream *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFByteStream)) { *out = i; IMFByteStream_AddRef(i); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fbs_addref(IMFByteStream *i) { return InterlockedIncrement(&((FaultBs *)i)->ref); }
static ULONG WINAPI fbs_release(IMFByteStream *i) { return InterlockedDecrement(&((FaultBs *)i)->ref); }
static HRESULT WINAPI fbs_caps(IMFByteStream *i, DWORD *c) { (void)i; *c = MFBYTESTREAM_IS_WRITABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI fbs_getlen(IMFByteStream *i, QWORD *l) { *l = ((FaultBs *)i)->len; return S_OK; }
static HRESULT WINAPI fbs_setlen(IMFByteStream *i, QWORD l) { ((FaultBs *)i)->len = l; return S_OK; }
static HRESULT WINAPI fbs_getpos(IMFByteStream *i, QWORD *p) { *p = ((FaultBs *)i)->pos; return S_OK; }
static HRESULT WINAPI fbs_setpos(IMFByteStream *i, QWORD p)
{
    FaultBs *f = (FaultBs *)i;
    if (f->fail_seek) return E_FAIL;
    f->pos = p;
    return S_OK;
}
static HRESULT WINAPI fbs_eos(IMFByteStream *i, BOOL *e) { *e = ((FaultBs *)i)->pos >= ((FaultBs *)i)->len; return S_OK; }
static HRESULT WINAPI fbs_read(IMFByteStream *i, BYTE *b, ULONG n, ULONG *g) { (void)i; (void)b; (void)n; *g = 0; return S_OK; }
static HRESULT WINAPI fbs_bread(IMFByteStream *i, BYTE *b, ULONG n, IMFAsyncCallback *cb, IUnknown *st) { (void)i; (void)b; (void)n; (void)cb; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI fbs_eread(IMFByteStream *i, IMFAsyncResult *r, ULONG *g) { (void)i; (void)r; *g = 0; return E_NOTIMPL; }
static HRESULT WINAPI fbs_write(IMFByteStream *i, const BYTE *b, ULONG n, ULONG *w)
{
    FaultBs *f = (FaultBs *)i; (void)b;
    if (f->overreport_write) { *w = n + 100; return S_OK; }
    *w = n;
    f->pos += n;
    if (f->pos > f->len) f->len = f->pos;
    return S_OK;
}
static HRESULT WINAPI fbs_bwrite(IMFByteStream *i, const BYTE *b, ULONG n, IMFAsyncCallback *cb, IUnknown *st) { (void)i; (void)b; (void)n; (void)cb; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI fbs_ewrite(IMFByteStream *i, IMFAsyncResult *r, ULONG *w) { (void)i; (void)r; *w = 0; return E_NOTIMPL; }
static HRESULT WINAPI fbs_seek(IMFByteStream *i, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD fl, QWORD *p) { (void)i; (void)o; (void)off; (void)fl; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fbs_flush(IMFByteStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI fbs_close(IMFByteStream *i) { (void)i; return S_OK; }
static IMFByteStreamVtbl fbs_vtbl = {
    fbs_qi, fbs_addref, fbs_release, fbs_caps, fbs_getlen, fbs_setlen, fbs_getpos, fbs_setpos,
    fbs_eos, fbs_read, fbs_bread, fbs_eread, fbs_write, fbs_bwrite, fbs_ewrite, fbs_seek, fbs_flush, fbs_close
};

static void test_wave_media_sink(void)
{
    typedef HRESULT (WINAPI *wave_sink_t)(IMFByteStream *, IMFMediaType *, IMFMediaSink **);
    HMODULE hsrcsnk = LoadLibraryA("mfsrcsnk.dll");
    CHECK(hsrcsnk != NULL);
    if (!hsrcsnk) return;
    void *eat_fn = find_in_pe_eat(hsrcsnk, "MFCreateWAVEMediaSink");
    wave_sink_t pWave = (wave_sink_t)(void *)GetProcAddress(hsrcsnk, "MFCreateWAVEMediaSink");
    CHECK(pWave != NULL && eat_fn != NULL && eat_fn == (void *)pWave);

    onstream_t onstream = (onstream_t)(void *)GetProcAddress(GetModuleHandleA("mfplat.dll"), "MFCreateMFByteStreamOnStream");
    CHECK(onstream != NULL);
    if (!pWave || !onstream) { FreeLibrary(hsrcsnk); return; }

    IMFMediaType *pcm = audio_type(&MFAudioFormat_PCM, 48000, 2, 16);
    IMFMediaType *flt = audio_type(&MFAudioFormat_Float, 44100, 1, 32);

    /* Argument and media type validation */
    {
        IStream *stm = NULL; IMFByteStream *bs = NULL; IMFMediaSink *sink = (IMFMediaSink *)1;
        CreateStreamOnHGlobal(NULL, TRUE, &stm);
        CHECK(onstream(stm, &bs) == S_OK && bs);
        CHECK(pWave(NULL, pcm, &sink) == E_POINTER && !sink);
        sink = (IMFMediaSink *)1;
        CHECK(pWave(bs, NULL, &sink) == E_POINTER && !sink);
        CHECK(pWave(bs, pcm, NULL) == E_POINTER);

        IMFMediaType *bad_vid = video_type(&MFVideoFormat_RGB32, 32, 32);
        CHECK(pWave(bs, bad_vid, &sink) == MF_E_INVALIDMEDIATYPE && !sink);
        IMFMediaType_Release(bad_vid);

        IMFMediaType *bad_mp3 = audio_type(&MFAudioFormat_MP3, 44100, 2, 16);
        CHECK(pWave(bs, bad_mp3, &sink) == MF_E_INVALIDMEDIATYPE && !sink);
        IMFMediaType_Release(bad_mp3);

        IMFMediaType *bad_bits = audio_type(&MFAudioFormat_PCM, 48000, 2, 13);
        CHECK(pWave(bs, bad_bits, &sink) == MF_E_INVALIDMEDIATYPE && !sink);
        IMFMediaType_Release(bad_bits);

        IMFMediaType *bad_flt = audio_type(&MFAudioFormat_Float, 48000, 2, 16);
        CHECK(pWave(bs, bad_flt, &sink) == MF_E_INVALIDMEDIATYPE && !sink);
        IMFMediaType_Release(bad_flt);

        IMFByteStream_Release(bs);
        IStream_Release(stm);
    }

    /* 1. Direct PCM 16-bit stereo 48 kHz via IMFStreamSink::ProcessSample + IMFFinalizableMediaSink */
    {
        IStream *stm = NULL; IMFByteStream *bs = NULL; IMFMediaSink *sink = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &stm);
        CHECK(onstream(stm, &bs) == S_OK && bs);
        CHECK(pWave(bs, pcm, &sink) == S_OK && sink);
        if (sink) {
            DWORD caps = 0, scount = 0, sid = 99;
            CHECK(IMFMediaSink_GetCharacteristics(sink, &caps) == S_OK && (caps & (MEDIASINK_FIXED_STREAMS | MEDIASINK_RATELESS)) == (MEDIASINK_FIXED_STREAMS | MEDIASINK_RATELESS));
            CHECK(IMFMediaSink_GetStreamSinkCount(sink, &scount) == S_OK && scount == 1);
            IMFStreamSink *ss = NULL;
            CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK && ss);
            CHECK(IMFStreamSink_GetIdentifier(ss, &sid) == S_OK && sid == 1);

            /* Symmetric QI on embedded ArchiveTypeHandler */
            IMFMediaTypeHandler *th = NULL; IUnknown *u1 = NULL, *u2 = NULL;
            CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &th) == S_OK && th);
            CHECK(IMFStreamSink_QueryInterface(ss, &IID_IUnknown, (void **)&u1) == S_OK);
            CHECK(IMFMediaTypeHandler_QueryInterface(th, &IID_IUnknown, (void **)&u2) == S_OK && u1 == u2);
            IUnknown_Release(u1); IUnknown_Release(u2);
            IMFMediaTypeHandler_Release(th);

            /* Presentation clock + start */
            IMFPresentationClock *clk = NULL; IMFPresentationTimeSource *ts = NULL;
            CHECK(MFCreatePresentationClock(&clk) == S_OK && clk);
            CHECK(MFCreateSystemTimeSource(&ts) == S_OK && ts);
            CHECK(IMFPresentationClock_SetTimeSource(clk, ts) == S_OK);
            CHECK(IMFMediaSink_SetPresentationClock(sink, clk) == S_OK);
            CHECK(IMFPresentationClock_Start(clk, 0) == S_OK);

            /* Write 4 samples of 1920 bytes each = 7680 bytes */
            BYTE expected[7680];
            for (int k = 0; k < 4; k++) {
                IMFMediaBuffer *buf = NULL; BYTE *p = NULL;
                CHECK(MFCreateMemoryBuffer(1920, &buf) == S_OK);
                CHECK(IMFMediaBuffer_Lock(buf, &p, NULL, NULL) == S_OK);
                for (int j = 0; j < 1920; j++) {
                    BYTE v = (BYTE)((k * 37 + j) & 0xFF);
                    p[j] = v;
                    expected[k * 1920 + j] = v;
                }
                IMFMediaBuffer_Unlock(buf);
                IMFMediaBuffer_SetCurrentLength(buf, 1920);
                IMFSample *s = NULL;
                CHECK(MFCreateSample(&s) == S_OK);
                IMFSample_AddBuffer(s, buf);
                IMFSample_SetSampleTime(s, (LONGLONG)k * 100000);
                IMFSample_SetSampleDuration(s, 100000);
                CHECK(IMFStreamSink_ProcessSample(ss, s) == S_OK);
                IMFSample_Release(s);
                IMFMediaBuffer_Release(buf);
            }

            /* Finalize via IMFFinalizableMediaSink */
            IMFFinalizableMediaSink *fin = NULL;
            CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFFinalizableMediaSink, (void **)&fin) == S_OK && fin);
            if (fin) {
                FinCb cb = { { &fin_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL };
                CHECK(IMFFinalizableMediaSink_BeginFinalize(fin, &cb.iface, NULL) == S_OK);
                CHECK(WaitForSingleObject(cb.done, 5000) == WAIT_OBJECT_0 && cb.res);
                if (cb.res) {
                    CHECK(IMFFinalizableMediaSink_EndFinalize(fin, cb.res) == S_OK);
                    IMFAsyncResult_Release(cb.res);
                }
                /* Second BeginFinalize fails */
                CHECK(IMFFinalizableMediaSink_BeginFinalize(fin, &cb.iface, NULL) == MF_E_INVALIDREQUEST);
                wait_ref1(&cb.ref); CloseHandle(cb.done);
                IMFFinalizableMediaSink_Release(fin);
            }

            /* ProcessSample after finalize fails */
            {
                IMFSample *s = NULL; IMFMediaBuffer *b = NULL;
                MFCreateSample(&s); MFCreateMemoryBuffer(16, &b); IMFMediaBuffer_SetCurrentLength(b, 16);
                IMFSample_AddBuffer(s, b);
                CHECK(IMFStreamSink_ProcessSample(ss, s) == MF_E_INVALIDREQUEST);
                IMFMediaBuffer_Release(b); IMFSample_Release(s);
            }

            CHECK(IMFPresentationClock_Stop(clk) == S_OK);
            CHECK(IMFMediaSink_Shutdown(sink) == S_OK);
            CHECK(IMFMediaSink_Shutdown(sink) == MF_E_SHUTDOWN);
            CHECK(IMFMediaSink_GetStreamSinkCount(sink, &scount) == MF_E_SHUTDOWN);
            CHECK(IMFStreamSink_Flush(ss) == MF_E_STREAMSINK_REMOVED);
            IMFPresentationTimeSource_Release(ts);
            IMFPresentationClock_Release(clk);
            IMFStreamSink_Release(ss);
            IMFMediaSink_Release(sink);

            /* Verify RIFF/WAVE header + payload */
            QWORD len = 0;
            CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len == 44 + 7680);
            if (len == 44 + 7680) {
                BYTE *wav = (BYTE *)malloc((size_t)len);
                ULONG got = 0;
                IMFByteStream_SetCurrentPosition(bs, 0);
                CHECK(IMFByteStream_Read(bs, wav, (ULONG)len, &got) == S_OK && got == (ULONG)len);
                CHECK(memcmp(wav, "RIFF", 4) == 0);
                CHECK(rd_le32(wav + 4) == 44 - 8 + 7680);
                CHECK(memcmp(wav + 8, "WAVE", 4) == 0);
                CHECK(memcmp(wav + 12, "fmt ", 4) == 0);
                CHECK(rd_le32(wav + 16) == 16);
                CHECK(rd_le16(wav + 20) == 1);      /* WAVE_FORMAT_PCM */
                CHECK(rd_le16(wav + 22) == 2);      /* channels */
                CHECK(rd_le32(wav + 24) == 48000);  /* sample rate */
                CHECK(rd_le32(wav + 28) == 192000); /* avg bytes/sec */
                CHECK(rd_le16(wav + 32) == 4);      /* block align */
                CHECK(rd_le16(wav + 34) == 16);     /* bits/sample */
                CHECK(memcmp(wav + 36, "data", 4) == 0);
                CHECK(rd_le32(wav + 40) == 7680);
                CHECK(memcmp(wav + 44, expected, 7680) == 0);
                free(wav);
            }
        }
        IMFByteStream_Release(bs);
        IStream_Release(stm);
    }

    /* 2. IEEE_FLOAT 32-bit mono 44.1 kHz via IMFStreamSink::ProcessSample + IMFFinalizableMediaSink (zero FFmpeg) */
    {
        IStream *stm = NULL; IMFByteStream *bs = NULL; IMFMediaSink *sink = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &stm);
        CHECK(onstream(stm, &bs) == S_OK && bs);
        CHECK(pWave(bs, flt, &sink) == S_OK && sink);
        if (sink) {
            IMFStreamSink *ss = NULL; IMFFinalizableMediaSink *fin = NULL;
            IMFPresentationClock *clk = NULL; IMFPresentationTimeSource *ts = NULL;
            CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK && ss);
            CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFFinalizableMediaSink, (void **)&fin) == S_OK && fin);
            CHECK(MFCreatePresentationClock(&clk) == S_OK && clk);
            CHECK(MFCreateSystemTimeSource(&ts) == S_OK && ts);
            CHECK(IMFPresentationClock_SetTimeSource(clk, ts) == S_OK);
            CHECK(IMFMediaSink_SetPresentationClock(sink, clk) == S_OK);
            CHECK(IMFPresentationClock_Start(clk, 0) == S_OK);

            float expected[3 * 441];
            for (int k = 0; k < 3; k++) {
                IMFMediaBuffer *buf = NULL; BYTE *p = NULL;
                CHECK(MFCreateMemoryBuffer(441 * 4, &buf) == S_OK);
                CHECK(IMFMediaBuffer_Lock(buf, &p, NULL, NULL) == S_OK);
                float *fp = (float *)p;
                for (int j = 0; j < 441; j++) {
                    float val = (float)(k * 441 + j) / 2000.0f - 0.5f;
                    fp[j] = val;
                    expected[k * 441 + j] = val;
                }
                IMFMediaBuffer_Unlock(buf);
                IMFMediaBuffer_SetCurrentLength(buf, 441 * 4);
                IMFSample *s = NULL;
                MFCreateSample(&s);
                IMFSample_AddBuffer(s, buf);
                IMFSample_SetSampleTime(s, (LONGLONG)k * 100000);
                IMFSample_SetSampleDuration(s, 100000);
                CHECK(IMFStreamSink_ProcessSample(ss, s) == S_OK);
                IMFSample_Release(s);
                IMFMediaBuffer_Release(buf);
            }

            FinCb cb = { { &fin_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL };
            CHECK(IMFFinalizableMediaSink_BeginFinalize(fin, &cb.iface, NULL) == S_OK);
            CHECK(WaitForSingleObject(cb.done, 5000) == WAIT_OBJECT_0 && cb.res);
            if (cb.res) { CHECK(IMFFinalizableMediaSink_EndFinalize(fin, cb.res) == S_OK); IMFAsyncResult_Release(cb.res); }
            wait_ref1(&cb.ref); CloseHandle(cb.done);
            IMFPresentationClock_Stop(clk);
            IMFMediaSink_Shutdown(sink);
            IMFPresentationTimeSource_Release(ts); IMFPresentationClock_Release(clk);
            IMFFinalizableMediaSink_Release(fin); IMFStreamSink_Release(ss); IMFMediaSink_Release(sink);

            QWORD len = 0;
            CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len == 58 + 3 * 441 * 4);
            if (len == 58 + 3 * 441 * 4) {
                BYTE *wav = (BYTE *)malloc((size_t)len);
                ULONG got = 0;
                IMFByteStream_SetCurrentPosition(bs, 0);
                CHECK(IMFByteStream_Read(bs, wav, (ULONG)len, &got) == S_OK && got == (ULONG)len);
                CHECK(memcmp(wav, "RIFF", 4) == 0);
                CHECK(rd_le32(wav + 4) == 58 - 8 + 3 * 441 * 4);
                CHECK(memcmp(wav + 8, "WAVE", 4) == 0);
                CHECK(memcmp(wav + 12, "fmt ", 4) == 0);
                CHECK(rd_le32(wav + 16) == 18);
                CHECK(rd_le16(wav + 20) == 3);      /* WAVE_FORMAT_IEEE_FLOAT */
                CHECK(rd_le16(wav + 22) == 1);      /* mono */
                CHECK(rd_le32(wav + 24) == 44100);
                CHECK(rd_le32(wav + 28) == 176400);
                CHECK(rd_le16(wav + 32) == 4);
                CHECK(rd_le16(wav + 34) == 32);
                CHECK(rd_le16(wav + 36) == 0);      /* cbSize */
                CHECK(memcmp(wav + 38, "fact", 4) == 0);
                CHECK(rd_le32(wav + 42) == 4);
                CHECK(rd_le32(wav + 46) == 3 * 441);
                CHECK(memcmp(wav + 50, "data", 4) == 0);
                CHECK(rd_le32(wav + 54) == 3 * 441 * 4);
                CHECK(memcmp(wav + 58, expected, sizeof expected) == 0);
                free(wav);
            }
        }
        IMFByteStream_Release(bs);
        IStream_Release(stm);
    }

    /* 3. Zero-sample finalize + odd-length 8-bit PCM RIFF pad byte */
    {
        IStream *stm = NULL; IMFByteStream *bs = NULL; IMFMediaSink *sink = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &stm);
        CHECK(onstream(stm, &bs) == S_OK && bs);
        IMFMediaType *pcm8 = audio_type(&MFAudioFormat_PCM, 8000, 1, 8);
        CHECK(pWave(bs, pcm8, &sink) == S_OK && sink);
        if (sink) {
            IMFStreamSink *ss = NULL; IMFFinalizableMediaSink *fin = NULL;
            IMFPresentationClock *clk = NULL; IMFPresentationTimeSource *ts = NULL;
            IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
            IMFMediaSink_QueryInterface(sink, &IID_IMFFinalizableMediaSink, (void **)&fin);
            MFCreatePresentationClock(&clk); MFCreateSystemTimeSource(&ts);
            IMFPresentationClock_SetTimeSource(clk, ts);
            IMFMediaSink_SetPresentationClock(sink, clk);
            IMFPresentationClock_Start(clk, 0);

            IMFMediaBuffer *buf = NULL; BYTE *p = NULL; IMFSample *s = NULL;
            MFCreateMemoryBuffer(5, &buf);
            IMFMediaBuffer_Lock(buf, &p, NULL, NULL);
            memcpy(p, "\x80\x81\x82\x83\x84", 5);
            IMFMediaBuffer_Unlock(buf);
            IMFMediaBuffer_SetCurrentLength(buf, 5);
            MFCreateSample(&s); IMFSample_AddBuffer(s, buf);
            CHECK(IMFStreamSink_ProcessSample(ss, s) == S_OK);
            IMFSample_Release(s); IMFMediaBuffer_Release(buf);

            FinCb cb = { { &fin_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL };
            CHECK(IMFFinalizableMediaSink_BeginFinalize(fin, &cb.iface, NULL) == S_OK);
            CHECK(WaitForSingleObject(cb.done, 5000) == WAIT_OBJECT_0 && cb.res);
            if (cb.res) { CHECK(IMFFinalizableMediaSink_EndFinalize(fin, cb.res) == S_OK); IMFAsyncResult_Release(cb.res); }
            wait_ref1(&cb.ref); CloseHandle(cb.done);
            IMFPresentationClock_Stop(clk);
            IMFMediaSink_Shutdown(sink);
            IMFPresentationTimeSource_Release(ts); IMFPresentationClock_Release(clk);
            IMFFinalizableMediaSink_Release(fin); IMFStreamSink_Release(ss); IMFMediaSink_Release(sink);

            QWORD len = 0;
            CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len == 44 + 5 + 1);
            if (len == 50) {
                BYTE wav[50]; ULONG got = 0;
                IMFByteStream_SetCurrentPosition(bs, 0);
                CHECK(IMFByteStream_Read(bs, wav, 50, &got) == S_OK && got == 50);
                CHECK(rd_le32(wav + 4) == 36 + 5 + 1);
                CHECK(rd_le32(wav + 40) == 5);
                CHECK(wav[49] == 0);
            }
        }
        IMFMediaType_Release(pcm8);
        IMFByteStream_Release(bs);
        IStream_Release(stm);
    }

    /* 4. Topic 400 review regressions: M3 (Write over-report) and L4 (seek failure on explicitly seekable stream) */
    {
        /* M3: Write() returning S_OK with written > len must fail cleanly instead of reading OOB */
        FaultBs fbs = { { &fbs_vtbl }, 1, TRUE, FALSE, 0, 0 };
        IMFMediaSink *sink = NULL;
        CHECK(pWave(&fbs.iface, pcm, &sink) == S_OK && sink);
        if (sink) {
            IMFStreamSink *ss = NULL; IMFPresentationClock *clk = NULL; IMFPresentationTimeSource *ts = NULL;
            IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
            MFCreatePresentationClock(&clk); MFCreateSystemTimeSource(&ts);
            IMFPresentationClock_SetTimeSource(clk, ts);
            IMFMediaSink_SetPresentationClock(sink, clk);
            IMFPresentationClock_Start(clk, 0);
            IMFMediaBuffer *b = NULL; IMFSample *s = NULL;
            MFCreateMemoryBuffer(16, &b); IMFMediaBuffer_SetCurrentLength(b, 16);
            MFCreateSample(&s); IMFSample_AddBuffer(s, b);
            CHECK(IMFStreamSink_ProcessSample(ss, s) == E_FAIL);
            IMFSample_Release(s); IMFMediaBuffer_Release(b);
            IMFPresentationClock_Stop(clk);
            IMFMediaSink_Shutdown(sink);
            IMFPresentationTimeSource_Release(ts); IMFPresentationClock_Release(clk);
            IMFStreamSink_Release(ss); IMFMediaSink_Release(sink);
        }
        /* L4: explicitly seekable stream failing SetCurrentPosition on finalize must propagate E_FAIL */
        FaultBs fbs2 = { { &fbs_vtbl }, 1, FALSE, TRUE, 0, 0 };
        sink = NULL;
        CHECK(pWave(&fbs2.iface, pcm, &sink) == S_OK && sink);
        if (sink) {
            IMFStreamSink *ss = NULL; IMFFinalizableMediaSink *fin = NULL;
            IMFPresentationClock *clk = NULL; IMFPresentationTimeSource *ts = NULL;
            IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
            IMFMediaSink_QueryInterface(sink, &IID_IMFFinalizableMediaSink, (void **)&fin);
            MFCreatePresentationClock(&clk); MFCreateSystemTimeSource(&ts);
            IMFPresentationClock_SetTimeSource(clk, ts);
            IMFMediaSink_SetPresentationClock(sink, clk);
            IMFPresentationClock_Start(clk, 0);
            IMFMediaBuffer *b = NULL; IMFSample *s = NULL;
            MFCreateMemoryBuffer(16, &b); IMFMediaBuffer_SetCurrentLength(b, 16);
            MFCreateSample(&s); IMFSample_AddBuffer(s, b);
            CHECK(IMFStreamSink_ProcessSample(ss, s) == S_OK);
            IMFSample_Release(s); IMFMediaBuffer_Release(b);
            FinCb cb = { { &fin_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL };
            CHECK(IMFFinalizableMediaSink_BeginFinalize(fin, &cb.iface, NULL) == S_OK);
            CHECK(WaitForSingleObject(cb.done, 5000) == WAIT_OBJECT_0 && cb.res);
            if (cb.res) { CHECK(IMFFinalizableMediaSink_EndFinalize(fin, cb.res) == E_FAIL); IMFAsyncResult_Release(cb.res); }
            wait_ref1(&cb.ref); CloseHandle(cb.done);
            IMFPresentationClock_Stop(clk);
            IMFMediaSink_Shutdown(sink);
            IMFPresentationTimeSource_Release(ts); IMFPresentationClock_Release(clk);
            IMFFinalizableMediaSink_Release(fin); IMFStreamSink_Release(ss); IMFMediaSink_Release(sink);
        }
    }

    IMFMediaType_Release(pcm);
    IMFMediaType_Release(flt);
    FreeLibrary(hsrcsnk);
}

/* ------------------------------------------------------------------ avifil32.dll (Topic 406) */
static BOOL eat_has_export(HMODULE mod, const char *name)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return FALSE;
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD sz  = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!rva || !sz) return FALSE;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + rva);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *en = (const char *)(base + names[i]);
        if (!strcmp(en, name)) return TRUE;
    }
    return FALSE;
}

static BOOL write_raw_file(const WCHAR *path, const void *data, DWORD size)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, data, size, &wr, NULL) && wr == size;
    CloseHandle(h);
    return ok;
}

static int g_avisave_cb_calls;
static BOOL WINAPI avisave_test_cb(int pct)
{
    (void)pct;
    g_avisave_cb_calls++;
    return FALSE;
}

typedef struct {
    IAVIStream iface;
    LONG ref;
    PAVISTREAM reenter_target;
    int reenter_calls;
    BOOL fault_bad_read;
    LONG fault_bytes;
    DWORD custom_len;
} GuestAviStream;

static HRESULT WINAPI gs_qi(IAVIStream *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IAVIStream)) {
        *out = i;
        i->lpVtbl->AddRef(i);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gs_addref(IAVIStream *i) { return InterlockedIncrement(&((GuestAviStream *)i)->ref); }
static ULONG WINAPI gs_release(IAVIStream *i)
{
    GuestAviStream *g = (GuestAviStream *)i;
    /* Re-enter owner EditableStream during Release() to prove EditableStream::mutex_ is NOT held! */
    if (g->reenter_target) {
        AVISTREAMINFOW si;
        if (g->reenter_target->lpVtbl->Info(g->reenter_target, &si, sizeof si) == AVIERR_OK)
            g->reenter_calls++;
    }
    return InterlockedDecrement(&g->ref);
}
static HRESULT WINAPI gs_create(IAVIStream *i, LPARAM a, LPARAM b) { (void)i; (void)a; (void)b; return AVIERR_OK; }
static HRESULT WINAPI gs_info(IAVIStream *i, AVISTREAMINFOW *psi, LONG sz)
{
    GuestAviStream *g = (GuestAviStream *)i;
    AVISTREAMINFOW si;
    memset(&si, 0, sizeof si);
    si.fccType = streamtypeVIDEO;
    si.dwScale = 1; si.dwRate = 25; si.dwLength = g->custom_len ? g->custom_len : 4;
    si.rcFrame.right = 4; si.rcFrame.bottom = 4;
    if (sz > (LONG)sizeof si) sz = (LONG)sizeof si;
    if (sz > 0) memcpy(psi, &si, (size_t)sz);
    return AVIERR_OK;
}
static LONG WINAPI gs_find(IAVIStream *i, LONG pos, LONG flags) { (void)i; (void)flags; return pos; }
static HRESULT WINAPI gs_readfmt(IAVIStream *i, LONG pos, LPVOID fmt, LONG *cb)
{
    (void)i; (void)pos;
    BITMAPINFOHEADER bih;
    memset(&bih, 0, sizeof bih);
    bih.biSize = sizeof bih; bih.biWidth = 4; bih.biHeight = 4;
    bih.biPlanes = 1; bih.biBitCount = 24; bih.biCompression = BI_RGB; bih.biSizeImage = 48;
    if (!fmt) { *cb = sizeof bih; return AVIERR_OK; }
    if (*cb < (LONG)sizeof bih) { *cb = sizeof bih; return AVIERR_BUFFERTOOSMALL; }
    memcpy(fmt, &bih, sizeof bih);
    *cb = sizeof bih;
    return AVIERR_OK;
}
static HRESULT WINAPI gs_setfmt(IAVIStream *i, LONG p, LPVOID f, LONG cb) { (void)i; (void)p; (void)f; (void)cb; return AVIERR_READONLY; }
static HRESULT WINAPI gs_read(IAVIStream *i, LONG start, LONG samples, LPVOID buf, LONG cb, LONG *plb, LONG *pls)
{
    GuestAviStream *g = (GuestAviStream *)i;
    (void)start; (void)samples;
    if (!buf) {
        if (plb) *plb = 48;
        if (pls) *pls = 1;
        return AVIERR_OK;
    }
    if (g->fault_bad_read) {
        if (plb) *plb = g->fault_bytes;
        if (pls) *pls = 1;
        return AVIERR_OK;
    }
    if (cb < 48) { if (plb) *plb = 48; return AVIERR_BUFFERTOOSMALL; }
    memset(buf, 0x33, 48);
    if (plb) *plb = 48;
    if (pls) *pls = 1;
    return AVIERR_OK;
}
static HRESULT WINAPI gs_write(IAVIStream *i, LONG a, LONG b, LPVOID c, LONG d, DWORD e, LONG *f, LONG *g) { (void)i;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return AVIERR_READONLY; }
static HRESULT WINAPI gs_delete(IAVIStream *i, LONG a, LONG b) { (void)i; (void)a; (void)b; return AVIERR_READONLY; }
static HRESULT WINAPI gs_readdata(IAVIStream *i, DWORD a, LPVOID b, LONG *c) { (void)i; (void)a; (void)b; if (c) *c = 0; return AVIERR_NODATA; }
static HRESULT WINAPI gs_writedata(IAVIStream *i, DWORD a, LPVOID b, LONG c) { (void)i; (void)a; (void)b; (void)c; return AVIERR_READONLY; }
static HRESULT WINAPI gs_setinfo(IAVIStream *i, AVISTREAMINFOW *a, LONG b) { (void)i; (void)a; (void)b; return AVIERR_READONLY; }
static IAVIStreamVtbl gs_vtbl = {
    gs_qi, gs_addref, gs_release, gs_create, gs_info, gs_find,
    gs_readfmt, gs_setfmt, gs_read, gs_write, gs_delete, gs_readdata, gs_writedata, gs_setinfo
};

static void test_avifil32(void)
{
    HMODULE hav = LoadLibraryA("avifil32.dll");
    CHECK(hav != NULL);
    if (!hav) return;

    /* 1. Synthetic PE IMAGE_EXPORT_DIRECTORY walk + GetProcAddress parity */
    static const char *const req_exports[] = {
        "AVIFileInit", "AVIFileExit", "DllGetClassObject", "DllCanUnloadNow",
        "DllRegisterServer", "DllUnregisterServer",
        "AVIFileOpen", "AVIFileOpenA", "AVIFileOpenW", "AVIFileAddRef", "AVIFileRelease",
        "AVIFileInfo", "AVIFileInfoA", "AVIFileInfoW", "AVIFileGetStream",
        "AVIFileCreateStream", "AVIFileCreateStreamA", "AVIFileCreateStreamW",
        "AVIFileReadData", "AVIFileWriteData", "AVIFileEndRecord",
        "AVIMakeFileFromStreams", "AVIBuildFilter", "AVIBuildFilterA", "AVIBuildFilterW",
        "AVIClearClipboard", "AVIGetFromClipboard", "AVIPutFileOnClipboard", "AVIMakeStreamFromClipboard",
        "AVISaveOptions", "AVISaveOptionsFree", "AVISaveV", "AVISaveVA", "AVISaveVW",
        "AVISave", "AVISaveA", "AVISaveW", "AVIMakeCompressedStream",
        "AVIStreamAddRef", "AVIStreamRelease", "AVIStreamInfo", "AVIStreamInfoA", "AVIStreamInfoW",
        "AVIStreamStart", "AVIStreamLength", "AVIStreamTimeToSample", "AVIStreamSampleToTime",
        "AVIStreamBeginStreaming", "AVIStreamEndStreaming", "AVIStreamRead", "AVIStreamWrite",
        "AVIStreamReadFormat", "AVIStreamSetFormat", "AVIStreamReadData", "AVIStreamWriteData",
        "AVIStreamFindSample", "AVIStreamOpenFromFile", "AVIStreamOpenFromFileA", "AVIStreamOpenFromFileW",
        "AVIStreamCreate", "AVIStreamGetFrameOpen", "AVIStreamGetFrame", "AVIStreamGetFrameClose",
        "CreateEditableStream", "EditStreamClone", "EditStreamCopy", "EditStreamCut", "EditStreamPaste",
        "EditStreamSetInfo", "EditStreamSetInfoA", "EditStreamSetInfoW",
        "EditStreamSetName", "EditStreamSetNameA", "EditStreamSetNameW",
    };
    for (size_t i = 0; i < sizeof(req_exports) / sizeof(req_exports[0]); i++) {
        CHECK(eat_has_export(hav, req_exports[i]));
        CHECK(GetProcAddress(hav, req_exports[i]) != NULL);
    }

    /* Data exports (GUIDs) resolved by GetProcAddress */
    const GUID *pIID_AVIFile = (const GUID *)(void *)GetProcAddress(hav, "IID_IAVIFile");
    const GUID *pIID_AVIStream = (const GUID *)(void *)GetProcAddress(hav, "IID_IAVIStream");
    const GUID *pIID_GetFrame = (const GUID *)(void *)GetProcAddress(hav, "IID_IGetFrame");
    const GUID *pIID_EditStream = (const GUID *)(void *)GetProcAddress(hav, "IID_IAVIEditStream");
    CHECK(pIID_AVIFile && IsEqualGUID(pIID_AVIFile, &IID_IAVIFile));
    CHECK(pIID_AVIStream && IsEqualGUID(pIID_AVIStream, &IID_IAVIStream));
    CHECK(pIID_GetFrame && IsEqualGUID(pIID_GetFrame, &IID_IGetFrame));
    CHECK(pIID_EditStream && IsEqualGUID(pIID_EditStream, &IID_IAVIEditStream));
    /* not an export of Windows 11 10.0.26100's avifil32.dll (its GUIDs: rows 73-76 of tests/win_oracle/q1440) */
    SetLastError(0);
    CHECK(GetProcAddress(hav, "CLSID_AVISimpleUnMarshal") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND);

    /* Load function pointers */
    typedef void    (WINAPI *pAVIFileInit_t)(void);
    typedef void    (WINAPI *pAVIFileExit_t)(void);
    typedef HRESULT (WINAPI *pAVIFileOpenW_t)(PAVIFILE *, LPCWSTR, UINT, LPCLSID);
    typedef HRESULT (WINAPI *pAVIFileOpenA_t)(PAVIFILE *, LPCSTR, UINT, LPCLSID);
    typedef ULONG   (WINAPI *pAVIFileAddRef_t)(PAVIFILE);
    typedef ULONG   (WINAPI *pAVIFileRelease_t)(PAVIFILE);
    typedef HRESULT (WINAPI *pAVIFileInfoW_t)(PAVIFILE, LPAVIFILEINFOW, LONG);
    typedef HRESULT (WINAPI *pAVIFileInfoA_t)(PAVIFILE, LPAVIFILEINFOA, LONG);
    typedef HRESULT (WINAPI *pAVIFileGetStream_t)(PAVIFILE, PAVISTREAM *, DWORD, LONG);
    typedef HRESULT (WINAPI *pAVIFileCreateStreamW_t)(PAVIFILE, PAVISTREAM *, AVISTREAMINFOW *);
    typedef HRESULT (WINAPI *pAVIFileWriteData_t)(PAVIFILE, DWORD, LPVOID, LONG);
    typedef HRESULT (WINAPI *pAVIFileReadData_t)(PAVIFILE, DWORD, LPVOID, LONG *);
    typedef HRESULT (WINAPI *pAVIFileEndRecord_t)(PAVIFILE);
    typedef ULONG   (WINAPI *pAVIStreamRelease_t)(PAVISTREAM);
    typedef HRESULT (WINAPI *pAVIStreamInfoW_t)(PAVISTREAM, LPAVISTREAMINFOW, LONG);
    typedef HRESULT (WINAPI *pAVIStreamInfoA_t)(PAVISTREAM, LPAVISTREAMINFOA, LONG);
    typedef LONG    (WINAPI *pAVIStreamStart_t)(PAVISTREAM);
    typedef LONG    (WINAPI *pAVIStreamLength_t)(PAVISTREAM);
    typedef LONG    (WINAPI *pAVIStreamSampleToTime_t)(PAVISTREAM, LONG);
    typedef LONG    (WINAPI *pAVIStreamTimeToSample_t)(PAVISTREAM, LONG);
    typedef LONG    (WINAPI *pAVIStreamFindSample_t)(PAVISTREAM, LONG, LONG);
    typedef HRESULT (WINAPI *pAVIStreamBeginStreaming_t)(PAVISTREAM, LONG, LONG, LONG);
    typedef HRESULT (WINAPI *pAVIStreamEndStreaming_t)(PAVISTREAM);
    typedef HRESULT (WINAPI *pAVIStreamSetFormat_t)(PAVISTREAM, LONG, LPVOID, LONG);
    typedef HRESULT (WINAPI *pAVIStreamReadFormat_t)(PAVISTREAM, LONG, LPVOID, LONG *);
    typedef HRESULT (WINAPI *pAVIStreamWrite_t)(PAVISTREAM, LONG, LONG, LPVOID, LONG, DWORD, LONG *, LONG *);
    typedef HRESULT (WINAPI *pAVIStreamRead_t)(PAVISTREAM, LONG, LONG, LPVOID, LONG, LONG *, LONG *);
    typedef HRESULT (WINAPI *pAVIStreamWriteData_t)(PAVISTREAM, DWORD, LPVOID, LONG);
    typedef HRESULT (WINAPI *pAVIStreamReadData_t)(PAVISTREAM, DWORD, LPVOID, LONG *);
    typedef PGETFRAME (WINAPI *pAVIStreamGetFrameOpen_t)(PAVISTREAM, LPBITMAPINFOHEADER);
    typedef LPVOID  (WINAPI *pAVIStreamGetFrame_t)(PGETFRAME, LONG);
    typedef HRESULT (WINAPI *pAVIStreamGetFrameClose_t)(PGETFRAME);
    typedef HRESULT (WINAPI *pCreateEditableStream_t)(PAVISTREAM *, PAVISTREAM);
    typedef HRESULT (WINAPI *pEditStreamCopy_t)(PAVISTREAM, LONG *, LONG *, PAVISTREAM *);
    typedef HRESULT (WINAPI *pEditStreamCut_t)(PAVISTREAM, LONG *, LONG *, PAVISTREAM *);
    typedef HRESULT (WINAPI *pEditStreamPaste_t)(PAVISTREAM, LONG *, LONG *, PAVISTREAM, LONG, LONG);
    typedef HRESULT (WINAPI *pEditStreamClone_t)(PAVISTREAM, PAVISTREAM *);
    typedef HRESULT (WINAPI *pEditStreamSetNameW_t)(PAVISTREAM, LPCWSTR);
    typedef HRESULT (WINAPI *pEditStreamSetNameA_t)(PAVISTREAM, LPCSTR);
    typedef HRESULT (WINAPI *pAVIMakeFileFromStreams_t)(PAVIFILE *, int, PAVISTREAM *);
    typedef HRESULT (WINAPI *pAVIBuildFilterW_t)(LPWSTR, LONG, BOOL);
    typedef HRESULT (WINAPI *pAVIBuildFilterA_t)(LPSTR, LONG, BOOL);
    typedef HRESULT (WINAPI *pAVIPutFileOnClipboard_t)(PAVIFILE);
    typedef HRESULT (WINAPI *pAVIGetFromClipboard_t)(PAVIFILE *);
    typedef HRESULT (WINAPI *pAVIClearClipboard_t)(void);
    typedef INT_PTR (WINAPI *pAVISaveOptions_t)(HWND, UINT, int, PAVISTREAM *, LPAVICOMPRESSOPTIONS *);
    typedef HRESULT (WINAPI *pAVISaveOptionsFree_t)(int, LPAVICOMPRESSOPTIONS *);
    typedef HRESULT (CDECL  *pAVISaveA_t)(LPCSTR, CLSID *, AVISAVECALLBACK, int, PAVISTREAM, LPAVICOMPRESSOPTIONS, ...);
    typedef HRESULT (WINAPI *pDllGetClassObject_t)(REFCLSID, REFIID, void **);

#define GPA(fn) p##fn##_t fn##_p = (p##fn##_t)(void *)GetProcAddress(hav, #fn)
    GPA(AVIFileInit); GPA(AVIFileExit); GPA(AVIFileOpenW); GPA(AVIFileOpenA);
    GPA(AVIFileAddRef); GPA(AVIFileRelease); GPA(AVIFileInfoW); GPA(AVIFileInfoA);
    GPA(AVIFileGetStream); GPA(AVIFileCreateStreamW); GPA(AVIFileWriteData);
    GPA(AVIFileReadData); GPA(AVIFileEndRecord);
    GPA(AVIStreamRelease); GPA(AVIStreamInfoW); GPA(AVIStreamInfoA);
    GPA(AVIStreamStart); GPA(AVIStreamLength); GPA(AVIStreamSampleToTime);
    GPA(AVIStreamTimeToSample); GPA(AVIStreamFindSample);
    GPA(AVIStreamBeginStreaming); GPA(AVIStreamEndStreaming);
    GPA(AVIStreamSetFormat); GPA(AVIStreamReadFormat); GPA(AVIStreamWrite);
    GPA(AVIStreamRead); GPA(AVIStreamWriteData); GPA(AVIStreamReadData);
    GPA(AVIStreamGetFrameOpen); GPA(AVIStreamGetFrame); GPA(AVIStreamGetFrameClose);
    GPA(CreateEditableStream); GPA(EditStreamCopy); GPA(EditStreamCut);
    GPA(EditStreamPaste); GPA(EditStreamClone); GPA(EditStreamSetNameW); GPA(EditStreamSetNameA);
    GPA(AVIMakeFileFromStreams); GPA(AVIBuildFilterW); GPA(AVIBuildFilterA);
    GPA(AVIPutFileOnClipboard); GPA(AVIGetFromClipboard); GPA(AVIClearClipboard);
    GPA(AVISaveOptions); GPA(AVISaveOptionsFree); GPA(AVISaveA); GPA(DllGetClassObject);
#undef GPA

    /* Verify COM class factory for CLSID_AVIFile */
    {
        IClassFactory *cf = NULL;
        IAVIFile *af = NULL;
        IPersistFile *pf = NULL;
        CHECK(DllGetClassObject_p(&CLSID_AVIFile, &IID_IClassFactory, (void **)&cf) == S_OK && cf);
        if (cf) {
            CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IAVIFile, (void **)&af) == S_OK && af);
            if (af) {
                CHECK(af->lpVtbl->QueryInterface(af, &IID_IPersistFile, (void **)&pf) == S_OK && pf);
                if (pf) IPersistFile_Release(pf);
                af->lpVtbl->Release(af);
            }
            IClassFactory_Release(cf);
        }
    }

    AVIFileInit_p();

    const WCHAR *avi_path = L"avifil32_roundtrip.avi";
    const char  *save_path = "avifil32_saved.avi";
    const WCHAR *rle_path = L"avifil32_rle8.avi";

    /* 2. End-to-end write -> readback roundtrip (24-bit BI_RGB 16x16 video + PCM audio) */
    BYTE frames[4][16 * 16 * 3];
    for (int f = 0; f < 4; f++) {
        for (int y = 0; y < 16; y++) {
            for (int x = 0; x < 16; x++) {
                BYTE *px = &frames[f][(y * 16 + x) * 3];
                px[0] = (BYTE)(f * 50 + x);          /* B */
                px[1] = (BYTE)(f * 30 + y * 8);      /* G */
                px[2] = (BYTE)(200 - f * 40 + x);    /* R */
            }
        }
    }
    short pcm_samples[800];
    for (int i = 0; i < 800; i++) pcm_samples[i] = (short)((i * 137) - 20000);

    {
        PAVIFILE pf = NULL;
        CHECK(AVIFileOpenW_p(&pf, avi_path, OF_CREATE | OF_WRITE, NULL) == AVIERR_OK && pf);
        if (pf) {
            /* Video stream */
            AVISTREAMINFOW vsi;
            memset(&vsi, 0, sizeof vsi);
            vsi.fccType = streamtypeVIDEO;
            vsi.fccHandler = comptypeDIB;
            vsi.dwScale = 1;
            vsi.dwRate = 25;
            vsi.dwSuggestedBufferSize = sizeof(frames[0]);
            vsi.rcFrame.right = 16;
            vsi.rcFrame.bottom = 16;
            wcscpy(vsi.szName, L"TestVideo");

            PAVISTREAM vstm = NULL;
            CHECK(AVIFileCreateStreamW_p(pf, &vstm, &vsi) == AVIERR_OK && vstm);
            BITMAPINFOHEADER bih;
            memset(&bih, 0, sizeof bih);
            bih.biSize = sizeof bih;
            bih.biWidth = 16;
            bih.biHeight = 16;
            bih.biPlanes = 1;
            bih.biBitCount = 24;
            bih.biCompression = BI_RGB;
            bih.biSizeImage = sizeof(frames[0]);
            CHECK(AVIStreamSetFormat_p(vstm, 0, &bih, sizeof bih) == AVIERR_OK);

            for (int f = 0; f < 4; f++) {
                LONG sw = 0, bw = 0;
                DWORD flg = (f == 0 || f == 2) ? AVIIF_KEYFRAME : 0;
                CHECK(AVIStreamWrite_p(vstm, f, 1, frames[f], sizeof(frames[f]), flg, &sw, &bw) == AVIERR_OK);
                CHECK(sw == 1 && bw == (LONG)sizeof(frames[f]));
            }
            const char sdata[] = "STRMDATA";
            CHECK(AVIStreamWriteData_p(vstm, mmioFOURCC('T','S','T','D'), (void *)sdata, 8) == AVIERR_OK);

            /* Audio stream (8000 Hz 16-bit mono PCM) */
            AVISTREAMINFOW asi;
            memset(&asi, 0, sizeof asi);
            asi.fccType = streamtypeAUDIO;
            asi.dwScale = 1;
            asi.dwRate = 8000;
            asi.dwSampleSize = 2;
            wcscpy(asi.szName, L"TestAudio");

            PAVISTREAM astm = NULL;
            CHECK(AVIFileCreateStreamW_p(pf, &astm, &asi) == AVIERR_OK && astm);
            WAVEFORMATEX wfx;
            memset(&wfx, 0, sizeof wfx);
            wfx.wFormatTag = WAVE_FORMAT_PCM;
            wfx.nChannels = 1;
            wfx.nSamplesPerSec = 8000;
            wfx.wBitsPerSample = 16;
            wfx.nBlockAlign = 2;
            wfx.nAvgBytesPerSec = 16000;
            CHECK(AVIStreamSetFormat_p(astm, 0, &wfx, sizeof wfx) == AVIERR_OK);
            LONG sw = 0, bw = 0;
            CHECK(AVIStreamWrite_p(astm, 0, 400, pcm_samples, 800, AVIIF_KEYFRAME, &sw, &bw) == AVIERR_OK && sw == 400 && bw == 800);
            CHECK(AVIStreamWrite_p(astm, 400, 400, pcm_samples + 400, 800, AVIIF_KEYFRAME, &sw, &bw) == AVIERR_OK && sw == 400 && bw == 800);

            const char fdata[] = "FILEDATA";
            CHECK(AVIFileWriteData_p(pf, mmioFOURCC('F','D','A','T'), (void *)fdata, 8) == AVIERR_OK);
            CHECK(AVIFileEndRecord_p(pf) == AVIERR_OK);

            AVIStreamRelease_p(astm);
            AVIStreamRelease_p(vstm);
            AVIFileAddRef_p(pf);
            CHECK(AVIFileRelease_p(pf) == 1);
            CHECK(AVIFileRelease_p(pf) == 0);
        }
    }

    /* Re-open for reading and verify everything */
    {
        PAVIFILE pf = NULL;
        CHECK(AVIFileOpenW_p(&pf, avi_path, OF_READ, NULL) == AVIERR_OK && pf);
        if (pf) {
            AVIFILEINFOW fiw;
            AVIFILEINFOA fia;
            memset(&fiw, 0, sizeof fiw);
            memset(&fia, 0, sizeof fia);
            CHECK(AVIFileInfoW_p(pf, &fiw, sizeof fiw) == AVIERR_OK);
            CHECK(fiw.dwStreams == 2 && fiw.dwWidth == 16 && fiw.dwHeight == 16 && fiw.dwLength == 4);
            CHECK(fiw.dwScale == 40000 && fiw.dwRate == 1000000);
            CHECK(AVIFileInfoA_p(pf, &fia, sizeof fia) == AVIERR_OK);
            CHECK(fia.dwStreams == 2 && fia.dwWidth == 16 && fia.dwHeight == 16);

            char fbuf[16] = {0};
            LONG fcb = sizeof fbuf;
            CHECK(AVIFileReadData_p(pf, mmioFOURCC('F','D','A','T'), fbuf, &fcb) == AVIERR_OK && fcb == 8 && !memcmp(fbuf, "FILEDATA", 8));

            PAVISTREAM vstm = NULL, astm = NULL;
            CHECK(AVIFileGetStream_p(pf, &vstm, streamtypeVIDEO, 0) == AVIERR_OK && vstm);
            CHECK(AVIFileGetStream_p(pf, &astm, streamtypeAUDIO, 0) == AVIERR_OK && astm);
            PAVISTREAM dummy = NULL;
            CHECK(AVIFileGetStream_p(pf, &dummy, streamtypeVIDEO, 1) == AVIERR_NODATA && !dummy);

            if (vstm && astm) {
                AVISTREAMINFOW vsi;
                AVISTREAMINFOA vsia;
                CHECK(AVIStreamInfoW_p(vstm, &vsi, sizeof vsi) == AVIERR_OK);
                CHECK(vsi.fccType == streamtypeVIDEO && vsi.dwLength == 4 && vsi.dwRate == 25 && vsi.dwScale == 1);
                CHECK(wcscmp(vsi.szName, L"TestVideo") == 0);
                CHECK(AVIStreamInfoA_p(vstm, &vsia, sizeof vsia) == AVIERR_OK && strcmp(vsia.szName, "TestVideo") == 0);
                CHECK(AVIStreamStart_p(vstm) == 0 && AVIStreamLength_p(vstm) == 4);
                CHECK(AVIStreamSampleToTime_p(vstm, 2) == 80);
                CHECK(AVIStreamTimeToSample_p(vstm, 80) == 2);
                CHECK(AVIStreamFindSample_p(vstm, 3, FIND_PREV | FIND_KEY) == 2);
                CHECK(AVIStreamFindSample_p(vstm, 1, FIND_NEXT | FIND_KEY) == 2);
                CHECK(AVIStreamBeginStreaming_p(vstm, 0, 4, 1000) == AVIERR_OK);
                CHECK(AVIStreamEndStreaming_p(vstm) == AVIERR_OK);

                LONG fmtsz = 0;
                CHECK(AVIStreamReadFormat_p(vstm, 0, NULL, &fmtsz) == AVIERR_OK && fmtsz == (LONG)sizeof(BITMAPINFOHEADER));
                BITMAPINFOHEADER rbih;
                CHECK(AVIStreamReadFormat_p(vstm, 0, &rbih, &fmtsz) == AVIERR_OK && rbih.biWidth == 16 && rbih.biHeight == 16 && rbih.biBitCount == 24);

                char sbuf[16] = {0};
                LONG scb = sizeof sbuf;
                CHECK(AVIStreamReadData_p(vstm, mmioFOURCC('T','S','T','D'), sbuf, &scb) == AVIERR_OK && scb == 8 && !memcmp(sbuf, "STRMDATA", 8));

                /* AVIStreamRead size query, too-small error, and exact readback */
                LONG rb = 0, rs = 0;
                CHECK(AVIStreamRead_p(vstm, 1, 1, NULL, 0, &rb, &rs) == AVIERR_OK && rb == (LONG)sizeof(frames[1]) && rs == 1);
                BYTE tiny[8];
                CHECK(AVIStreamRead_p(vstm, 1, 1, tiny, sizeof tiny, &rb, &rs) == AVIERR_BUFFERTOOSMALL);
                BYTE rframe[16 * 16 * 3];
                CHECK(AVIStreamRead_p(vstm, 1, 1, rframe, sizeof rframe, &rb, &rs) == AVIERR_OK && rb == (LONG)sizeof(frames[1]) && rs == 1);
                CHECK(memcmp(rframe, frames[1], sizeof rframe) == 0);

                /* IGetFrame native 24-bit BI_RGB decode */
                PGETFRAME pgf = AVIStreamGetFrameOpen_p(vstm, NULL);
                CHECK(pgf != NULL);
                if (pgf) {
                    for (int f = 0; f < 4; f++) {
                        BITMAPINFOHEADER *dib = (BITMAPINFOHEADER *)AVIStreamGetFrame_p(pgf, f);
                        CHECK(dib != NULL);
                        if (dib) {
                            CHECK(dib->biWidth == 16 && dib->biHeight == 16 && dib->biBitCount == 24 && dib->biCompression == BI_RGB);
                            const BYTE *pix = (const BYTE *)dib + dib->biSize;
                            CHECK(memcmp(pix, frames[f], sizeof(frames[f])) == 0);
                        }
                    }
                    CHECK(AVIStreamGetFrame_p(pgf, 99) == NULL);
                    CHECK(AVIStreamGetFrameClose_p(pgf) == AVIERR_OK);
                }

                /* IGetFrame 24-bit -> 32-bit BI_RGB conversion */
                BITMAPINFOHEADER want32;
                memset(&want32, 0, sizeof want32);
                want32.biSize = sizeof want32;
                want32.biWidth = 16;
                want32.biHeight = 16;
                want32.biPlanes = 1;
                want32.biBitCount = 32;
                want32.biCompression = BI_RGB;
                PGETFRAME pgf32 = AVIStreamGetFrameOpen_p(vstm, &want32);
                CHECK(pgf32 != NULL);
                if (pgf32) {
                    BITMAPINFOHEADER *dib = (BITMAPINFOHEADER *)AVIStreamGetFrame_p(pgf32, 2);
                    CHECK(dib && dib->biBitCount == 32);
                    if (dib) {
                        const BYTE *p32 = (const BYTE *)dib + dib->biSize;
                        /* Check pixel (5, 7) matches frame 2 BGR */
                        int idx = 7 * 16 + 5;
                        CHECK(p32[idx * 4 + 0] == frames[2][idx * 3 + 0]);
                        CHECK(p32[idx * 4 + 1] == frames[2][idx * 3 + 1]);
                        CHECK(p32[idx * 4 + 2] == frames[2][idx * 3 + 2]);
                    }
                    CHECK(AVIStreamGetFrameClose_p(pgf32) == AVIERR_OK);
                }

                /* Audio stream read across chunk boundary (350..450) */
                CHECK(AVIStreamLength_p(astm) == 800);
                short rpcm[100];
                rb = rs = 0;
                CHECK(AVIStreamRead_p(astm, 350, 100, rpcm, sizeof rpcm, &rb, &rs) == AVIERR_OK);
                CHECK(rs == 100 && rb == 200);
                CHECK(memcmp(rpcm, pcm_samples + 350, sizeof rpcm) == 0);

                /* 3. EditableStream: Copy, Cut, Paste, Self-Paste, Clone, SetName */
                PAVISTREAM ed = NULL;
                CHECK(CreateEditableStream_p(&ed, vstm) == AVIERR_OK && ed);
                if (ed) {
                    LONG st = 1, ln = 2;
                    PAVISTREAM copied = NULL;
                    CHECK(EditStreamCopy_p(ed, &st, &ln, &copied) == AVIERR_OK && copied && st == 1 && ln == 2);
                    if (copied) {
                        CHECK(AVIStreamLength_p(copied) == 2);
                        CHECK(AVIStreamRead_p(copied, 0, 1, rframe, sizeof rframe, &rb, &rs) == AVIERR_OK && !memcmp(rframe, frames[1], sizeof rframe));
                        CHECK(AVIStreamRead_p(copied, 1, 1, rframe, sizeof rframe, &rb, &rs) == AVIERR_OK && !memcmp(rframe, frames[2], sizeof rframe));
                        AVIStreamRelease_p(copied);
                    }

                    /* Cut frame 1 -> ed has [0, 2, 3], cut_piece has [1] */
                    st = 1; ln = 1;
                    PAVISTREAM cut_piece = NULL;
                    CHECK(EditStreamCut_p(ed, &st, &ln, &cut_piece) == AVIERR_OK && cut_piece && ln == 1);
                    CHECK(AVIStreamLength_p(ed) == 3);
                    if (cut_piece) {
                        /* Paste cut_piece at end (pos 3) -> ed has [0, 2, 3, 1] */
                        LONG ppos = 3, plen = 0;
                        CHECK(EditStreamPaste_p(ed, &ppos, &plen, cut_piece, 0, 1) == AVIERR_OK && ppos == 3 && plen == 1);
                        CHECK(AVIStreamLength_p(ed) == 4);
                        CHECK(AVIStreamRead_p(ed, 0, 1, rframe, sizeof rframe, &rb, &rs) == AVIERR_OK && !memcmp(rframe, frames[0], sizeof rframe));
                        CHECK(AVIStreamRead_p(ed, 1, 1, rframe, sizeof rframe, &rb, &rs) == AVIERR_OK && !memcmp(rframe, frames[2], sizeof rframe));
                        CHECK(AVIStreamRead_p(ed, 2, 1, rframe, sizeof rframe, &rb, &rs) == AVIERR_OK && !memcmp(rframe, frames[3], sizeof rframe));
                        CHECK(AVIStreamRead_p(ed, 3, 1, rframe, sizeof rframe, &rb, &rs) == AVIERR_OK && !memcmp(rframe, frames[1], sizeof rframe));
                        AVIStreamRelease_p(cut_piece);
                    }

                    /* Self-paste frame 2 to pos 0 -> [3, 0, 2, 3, 1] (no ref cycle!) */
                    {
                        LONG ppos = 0, plen = 0;
                        CHECK(EditStreamPaste_p(ed, &ppos, &plen, ed, 2, 1) == AVIERR_OK && plen == 1);
                        CHECK(AVIStreamLength_p(ed) == 5);
                        CHECK(AVIStreamRead_p(ed, 0, 1, rframe, sizeof rframe, &rb, &rs) == AVIERR_OK && !memcmp(rframe, frames[3], sizeof rframe));
                    }

                    /* Clone + SetNameW/A */
                    PAVISTREAM cloned = NULL;
                    CHECK(EditStreamClone_p(ed, &cloned) == AVIERR_OK && cloned);
                    if (cloned) {
                        CHECK(EditStreamSetNameW_p(cloned, L"ClonedName") == AVIERR_OK);
                        AVISTREAMINFOW csi;
                        CHECK(AVIStreamInfoW_p(cloned, &csi, sizeof csi) == AVIERR_OK && wcscmp(csi.szName, L"ClonedName") == 0);
                        CHECK(EditStreamSetNameA_p(cloned, "AsciiName") == AVIERR_OK);
                        AVISTREAMINFOA csia;
                        CHECK(AVIStreamInfoA_p(cloned, &csia, sizeof csia) == AVIERR_OK && strcmp(csia.szName, "AsciiName") == 0);
                        AVIStreamRelease_p(cloned);
                    }

                    /* 4. AVIMakeFileFromStreams + AVISaveA (varargs!) + Clipboard + Filter */
                    PAVISTREAM pair[2] = { ed, astm };
                    PAVIFILE composite = NULL;
                    CHECK(AVIMakeFileFromStreams_p(&composite, 2, pair) == AVIERR_OK && composite);
                    if (composite) {
                        AVIFILEINFOW cfi;
                        CHECK(AVIFileInfoW_p(composite, &cfi, sizeof cfi) == AVIERR_OK && cfi.dwStreams == 2 && cfi.dwLength == 5);
                        CHECK(AVIPutFileOnClipboard_p(composite) == AVIERR_OK);
                        PAVIFILE from_clip = NULL;
                        CHECK(AVIGetFromClipboard_p(&from_clip) == AVIERR_OK && from_clip == composite);
                        if (from_clip) AVIFileRelease_p(from_clip);
                        CHECK(AVIClearClipboard_p() == AVIERR_OK);
                        CHECK(AVIGetFromClipboard_p(&from_clip) == AVIERR_NODATA && !from_clip);
                        AVIFileRelease_p(composite);
                    }

                    AVICOMPRESSOPTIONS opt0, opt1;
                    memset(&opt0, 0, sizeof opt0);
                    memset(&opt1, 0, sizeof opt1);
                    LPAVICOMPRESSOPTIONS opt_ptrs[2] = { &opt0, &opt1 };
                    CHECK(AVISaveOptions_p(NULL, 0, 2, pair, opt_ptrs) == TRUE);
                    g_avisave_cb_calls = 0;
                    CHECK(AVISaveA_p(save_path, NULL, avisave_test_cb, 2, ed, &opt0, astm, &opt1) == AVIERR_OK);
                    CHECK(g_avisave_cb_calls > 0);
                    CHECK(AVISaveOptionsFree_p(2, opt_ptrs) == AVIERR_OK);

                    /* Re-open varargs-saved file and verify edited 5-frame video + 800-sample audio */
                    PAVIFILE sf = NULL;
                    CHECK(AVIFileOpenA_p(&sf, save_path, OF_READ, NULL) == AVIERR_OK && sf);
                    if (sf) {
                        AVIFILEINFOW sfi;
                        CHECK(AVIFileInfoW_p(sf, &sfi, sizeof sfi) == AVIERR_OK && sfi.dwStreams == 2 && sfi.dwLength == 5);
                        PAVISTREAM sv = NULL;
                        CHECK(AVIFileGetStream_p(sf, &sv, streamtypeVIDEO, 0) == AVIERR_OK && sv);
                        if (sv) {
                            CHECK(AVIStreamRead_p(sv, 0, 1, rframe, sizeof rframe, &rb, &rs) == AVIERR_OK && !memcmp(rframe, frames[3], sizeof rframe));
                            CHECK(AVIStreamRead_p(sv, 4, 1, rframe, sizeof rframe, &rb, &rs) == AVIERR_OK && !memcmp(rframe, frames[1], sizeof rframe));
                            AVIStreamRelease_p(sv);
                        }
                        AVIFileRelease_p(sf);
                    }

                    AVIStreamRelease_p(ed);
                }
            }
            if (astm) AVIStreamRelease_p(astm);
            if (vstm) AVIStreamRelease_p(vstm);
            AVIFileRelease_p(pf);
        }
    }

    /* 5. BI_RLE8 IGetFrame decode test */
    {
        PAVIFILE pf = NULL;
        CHECK(AVIFileOpenW_p(&pf, rle_path, OF_CREATE | OF_WRITE, NULL) == AVIERR_OK && pf);
        if (pf) {
            AVISTREAMINFOW vsi;
            memset(&vsi, 0, sizeof vsi);
            vsi.fccType = streamtypeVIDEO;
            vsi.dwScale = 1; vsi.dwRate = 10;
            vsi.rcFrame.right = 4; vsi.rcFrame.bottom = 2;
            PAVISTREAM vstm = NULL;
            CHECK(AVIFileCreateStreamW_p(pf, &vstm, &vsi) == AVIERR_OK && vstm);
            struct { BITMAPINFOHEADER h; RGBQUAD pal[4]; } fmt;
            memset(&fmt, 0, sizeof fmt);
            fmt.h.biSize = sizeof(BITMAPINFOHEADER);
            fmt.h.biWidth = 4; fmt.h.biHeight = 2;
            fmt.h.biPlanes = 1; fmt.h.biBitCount = 8;
            fmt.h.biCompression = BI_RLE8; fmt.h.biClrUsed = 4;
            fmt.pal[1].rgbRed = 0xFF; fmt.pal[1].rgbGreen = 0x10; fmt.pal[1].rgbBlue = 0x20;
            fmt.pal[2].rgbRed = 0x05; fmt.pal[2].rgbGreen = 0xEE; fmt.pal[2].rgbBlue = 0x40;
            CHECK(AVIStreamSetFormat_p(vstm, 0, &fmt, sizeof fmt) == AVIERR_OK);
            /* Row 0 (bottom): 4 pixels of index 1; EOL; Row 1 (top): 4 pixels of index 2; EOB */
            BYTE rle[8] = { 4, 1, 0, 0, 4, 2, 0, 1 };
            CHECK(AVIStreamWrite_p(vstm, 0, 1, rle, sizeof rle, AVIIF_KEYFRAME, NULL, NULL) == AVIERR_OK);
            AVIStreamRelease_p(vstm);
            AVIFileRelease_p(pf);
        }
        CHECK(AVIFileOpenW_p(&pf, rle_path, OF_READ, NULL) == AVIERR_OK && pf);
        if (pf) {
            PAVISTREAM vstm = NULL;
            CHECK(AVIFileGetStream_p(pf, &vstm, streamtypeVIDEO, 0) == AVIERR_OK && vstm);
            if (vstm) {
                BITMAPINFOHEADER want24;
                memset(&want24, 0, sizeof want24);
                want24.biSize = sizeof want24;
                want24.biWidth = 4; want24.biHeight = 2;
                want24.biPlanes = 1; want24.biBitCount = 24; want24.biCompression = BI_RGB;
                PGETFRAME pgf = AVIStreamGetFrameOpen_p(vstm, &want24);
                CHECK(pgf != NULL);
                if (pgf) {
                    BITMAPINFOHEADER *dib = (BITMAPINFOHEADER *)AVIStreamGetFrame_p(pgf, 0);
                    CHECK(dib && dib->biBitCount == 24);
                    if (dib) {
                        const BYTE *pix = (const BYTE *)dib + dib->biSize;
                        /* Bottom row (pal[1]): B=0x20, G=0x10, R=0xFF */
                        CHECK(pix[0] == 0x20 && pix[1] == 0x10 && pix[2] == 0xFF);
                        /* Top row (offset 12, pal[2]): B=0x40, G=0xEE, R=0x05 */
                        CHECK(pix[12] == 0x40 && pix[13] == 0xEE && pix[14] == 0x05);
                    }
                    AVIStreamGetFrameClose_p(pgf);
                }
                AVIStreamRelease_p(vstm);
            }
            AVIFileRelease_p(pf);
        }
    }

    /* 6. AVIBuildFilterW / AVIBuildFilterA */
    {
        WCHAR fw[256];
        char  fa[256];
        CHECK(AVIBuildFilterW_p(fw, 4, FALSE) == AVIERR_BUFFERTOOSMALL);
        CHECK(AVIBuildFilterW_p(fw, 256, FALSE) == AVIERR_OK && fw[0] != 0);
        CHECK(AVIBuildFilterA_p(fa, 256, FALSE) == AVIERR_OK && fa[0] != 0);
    }

    /* 7. Malformed / truncated / overflowing RIFF/AVI rejection tests */
    {
        const WCHAR *bad_path = L"avifil32_malformed.avi";
        PAVIFILE pf = (PAVIFILE)1;

        /* 7a. Truncated 4-byte file */
        CHECK(write_raw_file(bad_path, "RIFF", 4));
        CHECK(FAILED(AVIFileOpenW_p(&pf, bad_path, OF_READ, NULL)) && !pf);

        /* 7b. Wrong RIFF form type */
        const BYTE bad_form[16] = { 'R','I','F','F', 8,0,0,0, 'F','A','K','E', 0,0,0,0 };
        CHECK(write_raw_file(bad_path, bad_form, sizeof bad_form));
        CHECK(FAILED(AVIFileOpenW_p(&pf, bad_path, OF_READ, NULL)) && !pf);

        /* 7c. Overflowing RIFF size 0xFFFFFFFF */
        const BYTE bad_ovf[16] = { 'R','I','F','F', 0xFF,0xFF,0xFF,0xFF, 'A','V','I',' ', 0,0,0,0 };
        CHECK(write_raw_file(bad_path, bad_ovf, sizeof bad_ovf));
        CHECK(FAILED(AVIFileOpenW_p(&pf, bad_path, OF_READ, NULL)) && !pf);

        /* 7d. Zero-size chunks inside RIFF 'AVI ' (must not infinite-loop, must reject) */
        const BYTE bad_zero[28] = {
            'R','I','F','F', 20,0,0,0, 'A','V','I',' ',
            'J','U','N','K', 0,0,0,0,
            'J','U','N','K', 0,0,0,0
        };
        CHECK(write_raw_file(bad_path, bad_zero, sizeof bad_zero));
        CHECK(FAILED(AVIFileOpenW_p(&pf, bad_path, OF_READ, NULL)) && !pf);

        /* 7e. Valid hdrl+movi but overflowing idx1 entry offset & length */
        BYTE bad_idx[256];
        memset(bad_idx, 0, sizeof bad_idx);
        /* Build minimal RIFF AVI with avih + strl(strh+strf) + movi + bad idx1 */
        {
            BYTE *p = bad_idx;
            memcpy(p, "RIFF", 4); p += 4;
            BYTE *riff_sz_p = p; p += 4;
            memcpy(p, "AVI ", 4); p += 4;
            /* LIST hdrl */
            memcpy(p, "LIST", 4); p += 4;
            BYTE *hdrl_sz_p = p; p += 4;
            memcpy(p, "hdrl", 4); p += 4;
            /* avih (56B) */
            memcpy(p, "avih", 4); p += 4;
            *(DWORD *)p = 56; p += 4;
            *(DWORD *)(p + 24) = 1; /* dwStreams */
            p += 56;
            /* LIST strl */
            memcpy(p, "LIST", 4); p += 4;
            BYTE *strl_sz_p = p; p += 4;
            memcpy(p, "strl", 4); p += 4;
            /* strh (56B) */
            memcpy(p, "strh", 4); p += 4;
            *(DWORD *)p = 56; p += 4;
            memcpy(p, "vids", 4);
            *(DWORD *)(p + 20) = 1; *(DWORD *)(p + 24) = 25;
            p += 56;
            /* strf (40B BITMAPINFOHEADER) */
            memcpy(p, "strf", 4); p += 4;
            *(DWORD *)p = 40; p += 4;
            *(DWORD *)p = 40; *(LONG *)(p + 4) = 4; *(LONG *)(p + 8) = 4;
            *(WORD *)(p + 12) = 1; *(WORD *)(p + 14) = 24;
            p += 40;
            *(DWORD *)strl_sz_p = (DWORD)(p - (strl_sz_p + 4));
            *(DWORD *)hdrl_sz_p = (DWORD)(p - (hdrl_sz_p + 4));
            /* LIST movi (4B) */
            memcpy(p, "LIST", 4); p += 4;
            *(DWORD *)p = 4; p += 4;
            memcpy(p, "movi", 4); p += 4;
            /* idx1 (16B) with OOB offset & length */
            memcpy(p, "idx1", 4); p += 4;
            *(DWORD *)p = 16; p += 4;
            memcpy(p, "00db", 4); p += 4;
            *(DWORD *)p = AVIIF_KEYFRAME; p += 4;
            *(DWORD *)p = 0x7FFFFFF0u; p += 4;
            *(DWORD *)p = 0xFFFFFFFFu; p += 4;
            *(DWORD *)riff_sz_p = (DWORD)(p - (riff_sz_p + 4));
            CHECK(write_raw_file(bad_path, bad_idx, (DWORD)(p - bad_idx)));
            CHECK(FAILED(AVIFileOpenW_p(&pf, bad_path, OF_READ, NULL)) && !pf);
        }

        DeleteFileW(bad_path);
    }

    /* 8. Topic 406 review regressions (C1-C3, H1-H4, M2-M4, L1) */
    {
        typedef HRESULT (WINAPI *pAVIMakeStreamFromClipboard_t)(UINT, HANDLE, PAVISTREAM *);
        typedef HRESULT (WINAPI *pEditStreamSetInfoW_t)(PAVISTREAM, LPAVISTREAMINFOW, LONG);
        typedef HRESULT (WINAPI *pDllCanUnloadNow_t)(void);
        pAVIMakeStreamFromClipboard_t AVIMakeStreamFromClipboard_p =
            (pAVIMakeStreamFromClipboard_t)(void *)GetProcAddress(hav, "AVIMakeStreamFromClipboard");
        pEditStreamSetInfoW_t EditStreamSetInfoW_p =
            (pEditStreamSetInfoW_t)(void *)GetProcAddress(hav, "EditStreamSetInfoW");
        pDllCanUnloadNow_t DllCanUnloadNow_p =
            (pDllCanUnloadNow_t)(void *)GetProcAddress(hav, "DllCanUnloadNow");

        /* C1: FFmpeg-backed compressed MJPEG IGetFrame decode (8x8 solid red R=240,G=20,B=30) */
        {
            static const BYTE mjpg_frame[225] = {
                0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x02, 0x00, 0x00, 0x01,
                0x00, 0x01, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x10, 0x4c, 0x61, 0x76, 0x63, 0x36, 0x33, 0x2e, 0x32,
                0x34, 0x2e, 0x31, 0x30, 0x30, 0x00, 0xff, 0xdb, 0x00, 0x43, 0x00, 0x08, 0x04, 0x04, 0x04, 0x04,
                0x04, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06,
                0x06, 0x06, 0x06, 0x06, 0x07, 0x07, 0x07, 0x08, 0x08, 0x08, 0x07, 0x07, 0x07, 0x06, 0x06, 0x07,
                0x07, 0x08, 0x08, 0x08, 0x08, 0x09, 0x09, 0x09, 0x08, 0x08, 0x08, 0x08, 0x09, 0x09, 0x0a, 0x0a,
                0x0a, 0x0c, 0x0c, 0x0b, 0x0b, 0x0e, 0x0e, 0x0e, 0x11, 0x11, 0x14, 0xff, 0xc4, 0x00, 0x4c, 0x00,
                0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x06, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x06, 0x07, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xc0, 0x00, 0x11, 0x08, 0x00, 0x08,
                0x00, 0x08, 0x03, 0x01, 0x22, 0x00, 0x02, 0x11, 0x00, 0x03, 0x11, 0x00, 0xff, 0xda, 0x00, 0x0c,
                0x03, 0x01, 0x00, 0x02, 0x11, 0x03, 0x11, 0x00, 0x3f, 0x00, 0x96, 0x00, 0x7d, 0x6d, 0x7f, 0xff,
                0xd9,
            };
            const WCHAR *mjpg_path = L"avifil32_mjpg.avi";
            PAVIFILE mf = NULL;
            CHECK(AVIFileOpenW_p(&mf, mjpg_path, OF_CREATE | OF_WRITE, NULL) == AVIERR_OK && mf);
            if (mf) {
                AVISTREAMINFOW vsi;
                memset(&vsi, 0, sizeof vsi);
                vsi.fccType = streamtypeVIDEO;
                vsi.fccHandler = mmioFOURCC('M','J','P','G');
                vsi.dwScale = 1; vsi.dwRate = 25;
                vsi.rcFrame.right = 8; vsi.rcFrame.bottom = 8;
                PAVISTREAM ms = NULL;
                CHECK(AVIFileCreateStreamW_p(mf, &ms, &vsi) == AVIERR_OK && ms);
                BITMAPINFOHEADER bih;
                memset(&bih, 0, sizeof bih);
                bih.biSize = sizeof bih;
                bih.biWidth = 8; bih.biHeight = 8;
                bih.biPlanes = 1; bih.biBitCount = 24;
                bih.biCompression = mmioFOURCC('M','J','P','G');
                bih.biSizeImage = sizeof mjpg_frame;
                CHECK(AVIStreamSetFormat_p(ms, 0, &bih, sizeof bih) == AVIERR_OK);
                CHECK(AVIStreamWrite_p(ms, 0, 1, (void *)mjpg_frame, sizeof mjpg_frame, AVIIF_KEYFRAME, NULL, NULL) == AVIERR_OK);
                CHECK(AVIStreamWrite_p(ms, 1, 1, (void *)mjpg_frame, sizeof mjpg_frame, AVIIF_KEYFRAME, NULL, NULL) == AVIERR_OK);
                AVIStreamRelease_p(ms);
                AVIFileRelease_p(mf);
            }
            CHECK(AVIFileOpenW_p(&mf, mjpg_path, OF_READ, NULL) == AVIERR_OK && mf);
            if (mf) {
                PAVISTREAM ms = NULL;
                CHECK(AVIFileGetStream_p(mf, &ms, streamtypeVIDEO, 0) == AVIERR_OK && ms);
                if (ms) {
                    /* Requesting 8bpp on FFmpeg stream must be rejected (no sws_scale overflow) */
                    BITMAPINFOHEADER want8;
                    memset(&want8, 0, sizeof want8);
                    want8.biSize = sizeof want8; want8.biWidth = 8; want8.biHeight = 8;
                    want8.biPlanes = 1; want8.biBitCount = 8; want8.biCompression = BI_RGB;
                    CHECK(AVIStreamGetFrameOpen_p(ms, &want8) == NULL);

                    PGETFRAME pgf = AVIStreamGetFrameOpen_p(ms, NULL);
                    if (pgf) {
                        /* FFmpeg is present: both frame 0 and sequential frame 1 must decode to solid red */
                        BITMAPINFOHEADER *dib0 = (BITMAPINFOHEADER *)AVIStreamGetFrame_p(pgf, 0);
                        CHECK(dib0 != NULL && dib0->biWidth == 8 && dib0->biHeight == 8 && dib0->biBitCount == 24);
                        if (dib0) {
                            const BYTE *px = (const BYTE *)dib0 + dib0->biSize;
                            CHECK(px[2] > 180 && px[1] < 80 && px[0] < 80); /* R high, G/B low */
                        }
                        BITMAPINFOHEADER *dib1 = (BITMAPINFOHEADER *)AVIStreamGetFrame_p(pgf, 1);
                        CHECK(dib1 != NULL && dib1->biWidth == 8 && dib1->biHeight == 8);
                        AVIStreamGetFrameClose_p(pgf);
                    }
                    AVIStreamRelease_p(ms);
                }
                AVIFileRelease_p(mf);
            }
            DeleteFileW(mjpg_path);
        }

        /* C2 + M4: AVIMakeStreamFromClipboard valid CF_DIB/CF_WAVE + malformed CF_WAVE riff_size < 4 */
        {
            /* Malformed CF_WAVE with riff_size == 0 and riff_size == 3 (must not underflow/OOB!) */
            for (DWORD bad_sz = 0; bad_sz <= 3; bad_sz += 3) {
                HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
                CHECK(hg != NULL);
                if (hg) {
                    BYTE *p = (BYTE *)GlobalLock(hg);
                    memcpy(p, "RIFF", 4);
                    *(DWORD *)(p + 4) = bad_sz;
                    memcpy(p + 8, "WAVE", 4);
                    memset(p + 12, 0, 4);
                    GlobalUnlock(hg);
                    PAVISTREAM cs = (PAVISTREAM)1;
                    CHECK(AVIMakeStreamFromClipboard_p(CF_WAVE, hg, &cs) == AVIERR_BADFORMAT && !cs);
                    GlobalFree(hg);
                }
            }
            /* Valid CF_DIB + M4 Read arg validation */
            HGLOBAL hgd = GlobalAlloc(GMEM_MOVEABLE, sizeof(BITMAPINFOHEADER) + 4 * 4 * 3);
            if (hgd) {
                BYTE *p = (BYTE *)GlobalLock(hgd);
                BITMAPINFOHEADER *bh = (BITMAPINFOHEADER *)p;
                memset(bh, 0, sizeof *bh);
                bh->biSize = sizeof *bh; bh->biWidth = 4; bh->biHeight = 4;
                bh->biPlanes = 1; bh->biBitCount = 24; bh->biCompression = BI_RGB;
                memset(p + sizeof *bh, 0x5A, 48);
                GlobalUnlock(hgd);
                PAVISTREAM ds = NULL;
                CHECK(AVIMakeStreamFromClipboard_p(CF_DIB, hgd, &ds) == AVIERR_OK && ds);
                if (ds) {
                    BYTE out[48]; LONG rb = -1, rs = -1;
                    CHECK(AVIStreamRead_p(ds, 0, 1, out, -1, &rb, &rs) == AVIERR_BADSIZE);
                    CHECK(AVIStreamRead_p(ds, 0, -2, out, sizeof out, &rb, &rs) == AVIERR_BADPARAM);
                    CHECK(AVIStreamRead_p(ds, 0, 0, out, sizeof out, &rb, &rs) == AVIERR_OK && rb == 0 && rs == 0);
                    CHECK(AVIStreamRead_p(ds, 0, 1, out, sizeof out, &rb, &rs) == AVIERR_OK && rb == 48 && rs == 1 && out[0] == 0x5A);
                    AVIStreamRelease_p(ds);
                }
                GlobalFree(hgd);
            }
            /* Valid CF_WAVE */
            HGLOBAL hgw = GlobalAlloc(GMEM_MOVEABLE, 44 + 8);
            if (hgw) {
                BYTE *p = (BYTE *)GlobalLock(hgw);
                memcpy(p, "RIFF", 4); *(DWORD *)(p + 4) = 44; memcpy(p + 8, "WAVE", 4);
                memcpy(p + 12, "fmt ", 4); *(DWORD *)(p + 16) = 16;
                *(WORD *)(p + 20) = 1; *(WORD *)(p + 22) = 1; *(DWORD *)(p + 24) = 8000;
                *(DWORD *)(p + 28) = 16000; *(WORD *)(p + 32) = 2; *(WORD *)(p + 34) = 16;
                memcpy(p + 36, "data", 4); *(DWORD *)(p + 40) = 8;
                short wav_dat[4] = { 100, -200, 300, -400 };
                memcpy(p + 44, wav_dat, 8);
                GlobalUnlock(hgw);
                PAVISTREAM ws = NULL;
                CHECK(AVIMakeStreamFromClipboard_p(CF_WAVE, hgw, &ws) == AVIERR_OK && ws);
                if (ws) {
                    short rout[4] = {0}; LONG rb = 0, rs = 0;
                    CHECK(AVIStreamRead_p(ws, 0, 4, rout, sizeof rout, &rb, &rs) == AVIERR_OK && rs == 4 && rb == 8);
                    CHECK(memcmp(rout, wav_dat, 8) == 0);
                    AVIStreamRelease_p(ws);
                }
                GlobalFree(hgw);
            }
        }

        /* H1 + M3 + C3 + H4 + M2 + H2 + L1 tests on existing avi_path */
        {
            const WCHAR *save_as_path = L"avifil32_persist_copy.avi";
            PAVIFILE pf = NULL;
            CHECK(AVIFileOpenW_p(&pf, avi_path, OF_READ, NULL) == AVIERR_OK && pf);
            if (pf) {
                /* H1: IPersistFile::Save(new_path, TRUE) + Read, then Save(same_path, TRUE) + Read */
                IPersistFile *ipf = NULL;
                CHECK(pf->lpVtbl->QueryInterface(pf, &IID_IPersistFile, (void **)&ipf) == S_OK && ipf);
                if (ipf) {
                    CHECK(IPersistFile_Save(ipf, save_as_path, TRUE) == S_OK);
                    PAVISTREAM vstm = NULL;
                    CHECK(AVIFileGetStream_p(pf, &vstm, streamtypeVIDEO, 0) == AVIERR_OK && vstm);
                    if (vstm) {
                        BYTE rbuf[16 * 16 * 3]; LONG rb = 0, rs = 0;
                        CHECK(AVIStreamRead_p(vstm, 2, 1, rbuf, sizeof rbuf, &rb, &rs) == AVIERR_OK && memcmp(rbuf, frames[2], sizeof rbuf) == 0);
                        /* Same-path Save must NOT truncate source before reading! */
                        CHECK(IPersistFile_Save(ipf, save_as_path, TRUE) == S_OK);
                        memset(rbuf, 0, sizeof rbuf);
                        CHECK(AVIStreamRead_p(vstm, 3, 1, rbuf, sizeof rbuf, &rb, &rs) == AVIERR_OK && memcmp(rbuf, frames[3], sizeof rbuf) == 0);

                        /* M3: 8-bit IGetFrame DIB from 24-bit source has 256-entry grayscale palette */
                        BITMAPINFOHEADER want8;
                        memset(&want8, 0, sizeof want8);
                        want8.biSize = sizeof want8; want8.biWidth = 16; want8.biHeight = 16;
                        want8.biPlanes = 1; want8.biBitCount = 8; want8.biCompression = BI_RGB;
                        PGETFRAME pg8 = AVIStreamGetFrameOpen_p(vstm, &want8);
                        CHECK(pg8 != NULL);
                        if (pg8) {
                            BITMAPINFOHEADER *d8 = (BITMAPINFOHEADER *)AVIStreamGetFrame_p(pg8, 0);
                            CHECK(d8 && d8->biBitCount == 8 && d8->biClrUsed == 256);
                            if (d8) {
                                const RGBQUAD *pal = (const RGBQUAD *)((const BYTE *)d8 + d8->biSize);
                                CHECK(pal[0].rgbRed == 0 && pal[128].rgbRed == 128 && pal[255].rgbBlue == 255);
                            }
                            AVIStreamGetFrameClose_p(pg8);
                        }

                        /* C3: Mutual paste A <-> B must flatten (no cycle, no stack overflow) */
                        PAVISTREAM edA = NULL, edB = NULL;
                        CHECK(CreateEditableStream_p(&edA, vstm) == AVIERR_OK && edA);
                        CHECK(CreateEditableStream_p(&edB, vstm) == AVIERR_OK && edB);
                        if (edA && edB) {
                            LONG ppos = 4, plen = 0;
                            CHECK(EditStreamPaste_p(edA, &ppos, &plen, edB, 0, 2) == AVIERR_OK && plen == 2);
                            ppos = 4; plen = 0;
                            CHECK(EditStreamPaste_p(edB, &ppos, &plen, edA, 0, 6) == AVIERR_OK && plen == 6);
                            CHECK(AVIStreamLength_p(edA) == 6 && AVIStreamLength_p(edB) == 10);
                            CHECK(AVIStreamRead_p(edB, 9, 1, rbuf, sizeof rbuf, &rb, &rs) == AVIERR_OK && memcmp(rbuf, frames[1], sizeof rbuf) == 0);

                            /* H4 + M2: dwStart = 10, dwLength = 6 -> pre-start Copy/Cut fails; LengthTime == 240ms */
                            AVISTREAMINFOW esi;
                            CHECK(AVIStreamInfoW_p(edA, &esi, sizeof esi) == AVIERR_OK);
                            esi.dwStart = 10;
                            CHECK(EditStreamSetInfoW_p(edA, &esi, sizeof esi) == AVIERR_OK);
                            LONG cs = 0, cl = 5;
                            PAVISTREAM should_be_null = (PAVISTREAM)1;
                            CHECK(EditStreamCopy_p(edA, &cs, &cl, &should_be_null) == AVIERR_BADPARAM && !should_be_null);
                            cs = 0; cl = 5;
                            CHECK(EditStreamCut_p(edA, &cs, &cl, NULL) == AVIERR_BADPARAM);
                            CHECK(AVIStreamLength_p(edA) == 6);
                            /* AVIStreamLengthTime = AVIStreamSampleToTime(edA, 6) at 25fps = 240ms (not clamped to dwStart=10!) */
                            CHECK(AVIStreamSampleToTime_p(edA, 6) == 240);
                            /* Large dwScale/dwRate muldiv without u64 overflow; Win11 clamps past dwStart+dwLength (10+6=16) */
                            esi.dwScale = 100000000; esi.dwRate = 100000000;
                            CHECK(EditStreamSetInfoW_p(edA, &esi, sizeof esi) == AVIERR_OK);
                            CHECK(AVIStreamSampleToTime_p(edA, 16) == 16000);
                            CHECK(AVIStreamSampleToTime_p(edA, 500) == 16000);

                            /* C3: >65536 non-coalescing segments succeed (no artificial MAX_EDIT_SEGS cap),
                             * while exceeding Win11's INT32_MAX LONG stream length returns AVIERR_MEMORY */
                            PAVISTREAM bomb = NULL;
                            CHECK(CreateEditableStream_p(&bomb, NULL) == AVIERR_OK && bomb);
                            if (bomb) {
                                LONG bp = 0, bl = 0;
                                CHECK(EditStreamPaste_p(bomb, &bp, &bl, vstm, 3, 1) == AVIERR_OK);
                                bp = 1; bl = 0;
                                CHECK(EditStreamPaste_p(bomb, &bp, &bl, vstm, 0, 1) == AVIERR_OK);
                                HRESULT cap_hr = AVIERR_OK;
                                for (int iter = 0; iter < 16 && cap_hr == AVIERR_OK; iter++) {
                                    LONG cur_len = AVIStreamLength_p(bomb);
                                    bp = cur_len; bl = 0;
                                    cap_hr = EditStreamPaste_p(bomb, &bp, &bl, bomb, 0, cur_len);
                                }
                                CHECK(cap_hr == AVIERR_OK && AVIStreamLength_p(bomb) == 131072);
                                AVIStreamRelease_p(bomb);
                            }
                            PAVISTREAM lim = NULL;
                            CHECK(CreateEditableStream_p(&lim, NULL) == AVIERR_OK && lim);
                            if (lim) {
                                GuestAviStream huge_src;
                                memset(&huge_src, 0, sizeof huge_src);
                                huge_src.iface.lpVtbl = &gs_vtbl;
                                huge_src.ref = 1;
                                huge_src.custom_len = 0x40000000u; /* 1 Gi samples */
                                LONG lp = 0, ll = 0;
                                CHECK(EditStreamPaste_p(lim, &lp, &ll, &huge_src.iface, 0, 0x40000000) == AVIERR_OK);
                                lp = 0x40000000; ll = 0;
                                CHECK(EditStreamPaste_p(lim, &lp, &ll, &huge_src.iface, 0, 0x40000000) == AVIERR_MEMORY);
                                AVIStreamRelease_p(lim);
                            }
                        }
                        if (edB) AVIStreamRelease_p(edB);
                        if (edA) AVIStreamRelease_p(edA);
                        AVIStreamRelease_p(vstm);
                    }
                    IPersistFile_Release(ipf);
                }
                AVIFileRelease_p(pf);
            }
            DeleteFileW(save_as_path);
        }

        /* H2: AVIBuildFilterA with huge cbFilter must not allocate or overwrite past filter_spec */
        {
            char guard_buf[256];
            memset(guard_buf, 0xCC, sizeof guard_buf);
            CHECK(AVIBuildFilterA_p(guard_buf, 0x10000000, FALSE) == AVIERR_OK);
            CHECK(guard_buf[255] == (char)0xCC);
        }

        /* H2: CLSID_WAVFile create/write/readback roundtrip */
        {
            const WCHAR *wav_path = L"avifil32_test.wav";
            static const GUID clsid_wav = { 0x00020003, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
            PAVIFILE wf = NULL;
            CHECK(AVIFileOpenW_p(&wf, wav_path, OF_CREATE | OF_WRITE, (LPCLSID)&clsid_wav) == AVIERR_OK && wf);
            if (wf) {
                AVISTREAMINFOW asi;
                memset(&asi, 0, sizeof asi);
                asi.fccType = streamtypeAUDIO;
                asi.dwScale = 1; asi.dwRate = 8000; asi.dwSampleSize = 2;
                PAVISTREAM ws = NULL;
                CHECK(AVIFileCreateStreamW_p(wf, &ws, &asi) == AVIERR_OK && ws);
                WAVEFORMATEX wfx;
                memset(&wfx, 0, sizeof wfx);
                wfx.wFormatTag = WAVE_FORMAT_PCM; wfx.nChannels = 1;
                wfx.nSamplesPerSec = 8000; wfx.wBitsPerSample = 16;
                wfx.nBlockAlign = 2; wfx.nAvgBytesPerSec = 16000;
                CHECK(AVIStreamSetFormat_p(ws, 0, &wfx, sizeof wfx) == AVIERR_OK);
                CHECK(AVIStreamWrite_p(ws, 0, 100, pcm_samples, 200, AVIIF_KEYFRAME, NULL, NULL) == AVIERR_OK);
                AVIStreamRelease_p(ws);
                AVIFileRelease_p(wf);
            }
            CHECK(AVIFileOpenW_p(&wf, wav_path, OF_READ, NULL) == AVIERR_OK && wf);
            if (wf) {
                PAVISTREAM ws = NULL;
                CHECK(AVIFileGetStream_p(wf, &ws, streamtypeAUDIO, 0) == AVIERR_OK && ws);
                if (ws) {
                    short wpcm[100] = {0}; LONG rb = 0, rs = 0;
                    CHECK(AVIStreamLength_p(ws) == 100);
                    CHECK(AVIStreamRead_p(ws, 0, 100, wpcm, sizeof wpcm, &rb, &rs) == AVIERR_OK && rs == 100 && rb == 200);
                    CHECK(memcmp(wpcm, pcm_samples, 200) == 0);
                    AVIStreamRelease_p(ws);
                }
                AVIFileRelease_p(wf);
            }
            DeleteFileW(wav_path);
        }

        /* L1: AVISaveOptionsFree with GlobalAlloc(GPTR) block */
        {
            AVICOMPRESSOPTIONS opt;
            memset(&opt, 0, sizeof opt);
            opt.lpFormat = GlobalAlloc(GPTR, 64);
            opt.cbFormat = 64;
            opt.lpParms = GlobalAlloc(GPTR, 32);
            opt.cbParms = 32;
            LPAVICOMPRESSOPTIONS popt = &opt;
            CHECK(AVISaveOptionsFree_p(1, &popt) == AVIERR_OK);
            CHECK(opt.lpFormat == NULL && opt.cbFormat == 0 && opt.lpParms == NULL && opt.cbParms == 0);
        }

        /* C3 + H3: Re-entrant guest IAVIStream::Release() during coalesce (zero deadlock) + faulting Read outputs */
        {
            GuestAviStream gs;
            memset(&gs, 0, sizeof gs);
            gs.iface.lpVtbl = &gs_vtbl;
            gs.ref = 1;

            PAVISTREAM ed = NULL;
            CHECK(CreateEditableStream_p(&ed, &gs.iface) == AVIERR_OK && ed);
            if (ed) {
                gs.reenter_target = ed;
                /* Paste frame 0..1 at end -> coalesces or creates adjacent segments, then cut middle so coalesce releases */
                LONG pos = 4, len = 0;
                CHECK(EditStreamPaste_p(ed, &pos, &len, &gs.iface, 0, 2) == AVIERR_OK);
                /* Cut frames [4, 2) back off -> triggers segment release & coalesce while re-entering ed->Info()! */
                LONG cs = 2, cl = 2;
                CHECK(EditStreamCut_p(ed, &cs, &cl, NULL) == AVIERR_OK);
                CHECK(gs.reenter_calls > 0);
                gs.reenter_target = NULL;

                /* H3: Guest Read returning negative / oversized bytes must fail cleanly (no abort / OOB) */
                BYTE out[48]; LONG rb = 0, rs = 0;
                gs.fault_bad_read = TRUE;
                gs.fault_bytes = -1;
                CHECK(AVIStreamRead_p(ed, 0, 1, out, sizeof out, &rb, &rs) == AVIERR_INTERNAL);
                gs.fault_bytes = 999999;
                CHECK(AVIStreamRead_p(ed, 0, 1, out, sizeof out, &rb, &rs) == AVIERR_INTERNAL);

                PGETFRAME pgf = AVIStreamGetFrameOpen_p(&gs.iface, NULL);
                CHECK(pgf != NULL);
                if (pgf) {
                    gs.fault_bytes = -1;
                    CHECK(AVIStreamGetFrame_p(pgf, 0) == NULL);
                    gs.fault_bytes = 999999;
                    CHECK(AVIStreamGetFrame_p(pgf, 0) == NULL);
                    AVIStreamGetFrameClose_p(pgf);
                }
                AVIStreamRelease_p(ed);
            }
            CHECK(gs.ref == 1);
        }

        /* C3: All avifil32 COM objects cleanly released -> DllCanUnloadNow == S_OK */
        CHECK(DllCanUnloadNow_p() == S_OK);
    }

    DeleteFileW(avi_path);
    DeleteFileA(save_path);
    DeleteFileW(rle_path);

    AVIFileExit_p();
    FreeLibrary(hav);
}

int main(int argc, char **argv)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll"), evr = LoadLibraryA("evr.dll");
    p2d = (create2d_t)(void *)GetProcAddress(mfplat, "MFCreate2DMediaBuffer");
    pfromtype = (from_type_t)(void *)GetProcAddress(mfplat, "MFCreateMediaBufferFromMediaType");
    ptracked = (tracked_t)(void *)GetProcAddress(mfplat, "MFCreateTrackedSample");
    pallocex = (allocator_t)(void *)GetProcAddress(mfplat, "MFCreateVideoSampleAllocatorEx");
    pallocevr = evr ? (allocator_t)(void *)GetProcAddress(evr, "MFCreateVideoSampleAllocator") : NULL;
    IMFSinkWriter *w = (IMFSinkWriter *)1;
    CHECK(MFCreateSinkWriterFromURL(L"mfwriter_early.mp4", NULL, NULL, &w) == MF_E_PLATFORM_NOT_INITIALIZED && !w);   /* before MFStartup */
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK);
    setvbuf(stdout, NULL, _IONBF, 0);
    test_2d_buffer();
    test_buffer_from_type();
    test_tracked_sample();
    test_allocator();
    test_writer_args();
    test_wave_media_sink();
    test_avifil32();
    const char *skip = NULL;
    if (argc > 1 && !strcmp(argv[1], "media")) {
        have_mp4 = muxer_ok(L"mfwriter_probe.mp4");
        have_wav = muxer_ok(L"mfwriter_probe.wav");
        if (have_mp4) {
            test_writer_mp4();
            test_writer_converters();
            test_writer_async();
        }
        test_writer_media_sink();   /* no muxer */
        if (have_mp4) {
            test_writer_callback_reentry();
            test_writer_passthrough_dts();
            test_writer_audio_gaps();
            test_writer_lows();
            test_archive_sinks_media();
        }
        if (!have_mp4) skip = have_wav ? "this FFmpeg has no mp4 muxer (only the sample grabber sink was tested)"
                                       : "this FFmpeg has no mp4 or wav muxer (only the sample grabber sink was tested)";
        else if (!have_wav) skip = "this FFmpeg has no wav muxer (WAVE output not tested)";
    }
    CHECK(MFShutdown() == S_OK);
    if (!fails && skip) printf("MFWRITER MEDIA SKIP: %s\n", skip);
    else if (!fails) printf(argc > 1 ? "MFWRITER MEDIA OK\n" : "MFWRITER OK\n");
    return fails;
}
