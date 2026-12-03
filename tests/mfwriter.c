/* Media Foundation video buffers (src/mfbuffer.cpp, src/mfplat.cpp):
 * MFCreate2DMediaBuffer (IMF2DBuffer2: pitch alignment, contiguous copies, lock rules, bottom-up),
 * MFCreateMediaBufferFromMediaType, MFCreateTrackedSample (the release callback), the video sample
 * allocator (MFCreateVideoSampleAllocatorEx, evr's MFCreateVideoSampleAllocator). */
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

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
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

    /* bottom-up: scanline 0 is the last row in memory, the pitch negative */
    CHECK(p2d(2, 3, D3DFMT_X8R8G8B8, TRUE, &b) == S_OK);
    IMFMediaBuffer_QueryInterface(b, &IID_IMF2DBuffer2, (void **)&b2);
    CHECK(IMF2DBuffer2_Lock2DSize(b2, MF2DBuffer_LockFlags_ReadWrite, &q, &pitch, &start, &len) == S_OK && pitch == -64 && q == start + 128);
    q[0] = 0x11;
    IMF2DBuffer2_Unlock2D(b2);
    CHECK(IMF2DBuffer2_ContiguousCopyTo(b2, img, 24) == S_OK && img[16] == 0x11);   /* memory order: scanline 0 last */
    IMF2DBuffer2_Release(b2); IMFMediaBuffer_Release(b);

    /* a packed row: contiguous, Lock hands out the memory itself */
    CHECK(p2d(16, 2, D3DFMT_X8R8G8B8, FALSE, &b) == S_OK);
    IMFMediaBuffer_QueryInterface(b, &IID_IMF2DBuffer2, (void **)&b2);
    CHECK(IMF2DBuffer2_IsContiguousFormat(b2, &contig) == S_OK && contig);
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
    /* 0.1 s at 176400 bytes/s, + 1, to 16 bytes, to whole blocks */
    CHECK(pfromtype(a, 1000000, 0, 0, &b) == S_OK && b);
    if (b) { CHECK(IMFMediaBuffer_GetMaxLength(b, &max) == S_OK && max == 17648); IMFMediaBuffer_Release(b); b = NULL; }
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
    CHECK(IMFVideoSampleAllocatorCallback_SetCallback(cb, NULL) == S_OK && nt.ref == 1);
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

int main(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll"), evr = LoadLibraryA("evr.dll");
    p2d = (create2d_t)(void *)GetProcAddress(mfplat, "MFCreate2DMediaBuffer");
    pfromtype = (from_type_t)(void *)GetProcAddress(mfplat, "MFCreateMediaBufferFromMediaType");
    ptracked = (tracked_t)(void *)GetProcAddress(mfplat, "MFCreateTrackedSample");
    pallocex = (allocator_t)(void *)GetProcAddress(mfplat, "MFCreateVideoSampleAllocatorEx");
    pallocevr = evr ? (allocator_t)(void *)GetProcAddress(evr, "MFCreateVideoSampleAllocator") : NULL;
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK);
    setvbuf(stdout, NULL, _IONBF, 0);
    test_2d_buffer();
    test_buffer_from_type();
    test_tracked_sample();
    test_allocator();
    CHECK(MFShutdown() == S_OK);
    if (!fails) printf("MFWRITER OK\n");
    return fails;
}
