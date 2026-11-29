/*
 * Media Foundation interfaces (mfobjects.h, mfidl.h, mfreadwrite.h layouts) shared by src/mfplat.cpp
 * (attributes, media types, buffers, samples, async results, events) and src/mfreader.cpp (the
 * source reader). Interfaces Titania calls on application objects (callbacks, byte streams) live
 * outside anonymous namespaces (CLAUDE.md).
 */
#pragma once
#include "com.h"
#include "mf_guids.h"

typedef ULONGLONG QWORD;
typedef DWORD MediaEventType;

constexpr HRESULT MF_E_ATTRIBUTENOTFOUND = (HRESULT)0xC00D36E6, MF_E_INVALIDTYPE = (HRESULT)0xC00D36BD,
    MF_E_INVALIDMEDIATYPE = (HRESULT)0xC00D36B4, MF_E_BAD_STARTUP_VERSION = (HRESULT)0xC00D36E3,
    MF_E_NO_SAMPLE_TIMESTAMP = (HRESULT)0xC00D36C8, MF_E_NO_SAMPLE_DURATION = (HRESULT)0xC00D36C9,
    MF_E_BUFFERTOOSMALL = (HRESULT)0xC00D36B1, MF_E_SHUTDOWN = (HRESULT)0xC00D3E85,
    MF_E_NO_EVENTS_AVAILABLE = (HRESULT)0xC00D3E80, MF_E_MULTIPLE_BEGIN = (HRESULT)0xC00D36D9,
    MF_E_INVALID_WORKQUEUE = (HRESULT)0xC00D36FF, MF_E_INVALIDSTREAMNUMBER = (HRESULT)0xC00D36B3,
    MF_E_NO_MORE_TYPES = (HRESULT)0xC00D36B9, MF_E_UNSUPPORTED_BYTESTREAM_TYPE = (HRESULT)0xC00D36C4,
    MF_E_INVALIDREQUEST = (HRESULT)0xC00D36B2, MF_E_UNSUPPORTED_REPRESENTATION = (HRESULT)0xC00D36B7,
    MF_E_NOTACCEPTING = (HRESULT)0xC00D36B5, MF_E_PLATFORM_NOT_INITIALIZED = (HRESULT)0xC00D36B0,
    MF_E_TOPO_CODEC_NOT_FOUND = (HRESULT)0xC00D5212, E_NOT_SUFFICIENT_BUFFER = (HRESULT)0x8007007A,
    E_UNEXPECTED_ = (HRESULT)0x8000FFFF;

struct IMFAttributes_ : tt::IUnknown {
    virtual HRESULT WINAPI GetItem(const GUID &key, PROPVARIANT *value) = 0;
    virtual HRESULT WINAPI GetItemType(const GUID &key, DWORD *type) = 0;
    virtual HRESULT WINAPI CompareItem(const GUID &key, const PROPVARIANT &value, BOOL *result) = 0;
    virtual HRESULT WINAPI Compare(IMFAttributes_ *theirs, int match, BOOL *result) = 0;
    virtual HRESULT WINAPI GetUINT32(const GUID &key, UINT *value) = 0;
    virtual HRESULT WINAPI GetUINT64(const GUID &key, ULONGLONG *value) = 0;
    virtual HRESULT WINAPI GetDouble(const GUID &key, double *value) = 0;
    virtual HRESULT WINAPI GetGUID(const GUID &key, GUID *value) = 0;
    virtual HRESULT WINAPI GetStringLength(const GUID &key, UINT *length) = 0;
    virtual HRESULT WINAPI GetString(const GUID &key, WCHAR *value, UINT size, UINT *length) = 0;
    virtual HRESULT WINAPI GetAllocatedString(const GUID &key, WCHAR **value, UINT *length) = 0;
    virtual HRESULT WINAPI GetBlobSize(const GUID &key, UINT *size) = 0;
    virtual HRESULT WINAPI GetBlob(const GUID &key, BYTE *buf, UINT size, UINT *got) = 0;
    virtual HRESULT WINAPI GetAllocatedBlob(const GUID &key, BYTE **buf, UINT *size) = 0;
    virtual HRESULT WINAPI GetUnknown(const GUID &key, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI SetItem(const GUID &key, const PROPVARIANT &value) = 0;
    virtual HRESULT WINAPI DeleteItem(const GUID &key) = 0;
    virtual HRESULT WINAPI DeleteAllItems() = 0;
    virtual HRESULT WINAPI SetUINT32(const GUID &key, UINT value) = 0;
    virtual HRESULT WINAPI SetUINT64(const GUID &key, ULONGLONG value) = 0;
    virtual HRESULT WINAPI SetDouble(const GUID &key, double value) = 0;
    virtual HRESULT WINAPI SetGUID(const GUID &key, const GUID &value) = 0;
    virtual HRESULT WINAPI SetString(const GUID &key, const WCHAR *value) = 0;
    virtual HRESULT WINAPI SetBlob(const GUID &key, const BYTE *buf, UINT size) = 0;
    virtual HRESULT WINAPI SetUnknown(const GUID &key, tt::IUnknown *unk) = 0;
    virtual HRESULT WINAPI LockStore() = 0;
    virtual HRESULT WINAPI UnlockStore() = 0;
    virtual HRESULT WINAPI GetCount(UINT *count) = 0;
    virtual HRESULT WINAPI GetItemByIndex(UINT index, GUID *key, PROPVARIANT *value) = 0;
    virtual HRESULT WINAPI CopyAllItems(IMFAttributes_ *dest) = 0;
};
struct IMFMediaType_ : IMFAttributes_ {
    virtual HRESULT WINAPI GetMajorType(GUID *major) = 0;
    virtual HRESULT WINAPI IsCompressedFormat(BOOL *compressed) = 0;
    virtual HRESULT WINAPI IsEqual(IMFMediaType_ *other, DWORD *flags) = 0;
    virtual HRESULT WINAPI GetRepresentation(GUID repr, void **out) = 0;
    virtual HRESULT WINAPI FreeRepresentation(GUID repr, void *p) = 0;
};
struct IMFMediaBuffer_ : tt::IUnknown {
    virtual HRESULT WINAPI Lock(BYTE **data, DWORD *max, DWORD *cur) = 0;
    virtual HRESULT WINAPI Unlock() = 0;
    virtual HRESULT WINAPI GetCurrentLength(DWORD *len) = 0;
    virtual HRESULT WINAPI SetCurrentLength(DWORD len) = 0;
    virtual HRESULT WINAPI GetMaxLength(DWORD *len) = 0;
};
struct IMFSample_ : IMFAttributes_ {
    virtual HRESULT WINAPI GetSampleFlags(DWORD *flags) = 0;
    virtual HRESULT WINAPI SetSampleFlags(DWORD flags) = 0;
    virtual HRESULT WINAPI GetSampleTime(LONGLONG *t) = 0;
    virtual HRESULT WINAPI SetSampleTime(LONGLONG t) = 0;
    virtual HRESULT WINAPI GetSampleDuration(LONGLONG *d) = 0;
    virtual HRESULT WINAPI SetSampleDuration(LONGLONG d) = 0;
    virtual HRESULT WINAPI GetBufferCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetBufferByIndex(DWORD i, IMFMediaBuffer_ **out) = 0;
    virtual HRESULT WINAPI ConvertToContiguousBuffer(IMFMediaBuffer_ **out) = 0;
    virtual HRESULT WINAPI AddBuffer(IMFMediaBuffer_ *b) = 0;
    virtual HRESULT WINAPI RemoveBufferByIndex(DWORD i) = 0;
    virtual HRESULT WINAPI RemoveAllBuffers() = 0;
    virtual HRESULT WINAPI GetTotalLength(DWORD *len) = 0;
    virtual HRESULT WINAPI CopyToBuffer(IMFMediaBuffer_ *dst) = 0;
};
struct IMFAsyncResult_ : tt::IUnknown {
    virtual HRESULT WINAPI GetState(tt::IUnknown **state) = 0;
    virtual HRESULT WINAPI GetStatus() = 0;
    virtual HRESULT WINAPI SetStatus(HRESULT hr) = 0;
    virtual HRESULT WINAPI GetObject(tt::IUnknown **obj) = 0;
    virtual tt::IUnknown *WINAPI GetStateNoAddRef() = 0;
};
struct IMFAsyncCallback_ : tt::IUnknown {
    virtual HRESULT WINAPI GetParameters(DWORD *flags, DWORD *queue) = 0;
    virtual HRESULT WINAPI Invoke(IMFAsyncResult_ *result) = 0;
};
struct IMFMediaEvent_ : IMFAttributes_ {
    virtual HRESULT WINAPI GetType(MediaEventType *type) = 0;
    virtual HRESULT WINAPI GetExtendedType(GUID *ext) = 0;
    virtual HRESULT WINAPI GetStatus(HRESULT *status) = 0;
    virtual HRESULT WINAPI GetValue(PROPVARIANT *value) = 0;
};
struct IMFMediaEventQueue_ : tt::IUnknown {
    virtual HRESULT WINAPI GetEvent(DWORD flags, IMFMediaEvent_ **ev) = 0;
    virtual HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *result, IMFMediaEvent_ **ev) = 0;
    virtual HRESULT WINAPI QueueEvent(IMFMediaEvent_ *ev) = 0;
    virtual HRESULT WINAPI QueueEventParamVar(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *value) = 0;
    virtual HRESULT WINAPI QueueEventParamUnk(MediaEventType type, const GUID &ext, HRESULT status, tt::IUnknown *unk) = 0;
    virtual HRESULT WINAPI Shutdown() = 0;
};
struct IMFByteStream_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCapabilities(DWORD *caps) = 0;
    virtual HRESULT WINAPI GetLength(QWORD *len) = 0;
    virtual HRESULT WINAPI SetLength(QWORD len) = 0;
    virtual HRESULT WINAPI GetCurrentPosition(QWORD *pos) = 0;
    virtual HRESULT WINAPI SetCurrentPosition(QWORD pos) = 0;
    virtual HRESULT WINAPI IsEndOfStream(BOOL *eos) = 0;
    virtual HRESULT WINAPI Read(BYTE *buf, ULONG n, ULONG *got) = 0;
    virtual HRESULT WINAPI BeginRead(BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndRead(IMFAsyncResult_ *r, ULONG *got) = 0;
    virtual HRESULT WINAPI Write(const BYTE *buf, ULONG n, ULONG *written) = 0;
    virtual HRESULT WINAPI BeginWrite(const BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndWrite(IMFAsyncResult_ *r, ULONG *written) = 0;
    virtual HRESULT WINAPI Seek(int origin, LONGLONG offset, DWORD flags, QWORD *pos) = 0;
    virtual HRESULT WINAPI Flush() = 0;
    virtual HRESULT WINAPI Close() = 0;
};
struct IMFSourceReader_ : tt::IUnknown {
    virtual HRESULT WINAPI GetStreamSelection(DWORD stream, BOOL *selected) = 0;
    virtual HRESULT WINAPI SetStreamSelection(DWORD stream, BOOL selected) = 0;
    virtual HRESULT WINAPI GetNativeMediaType(DWORD stream, DWORD index, IMFMediaType_ **type) = 0;
    virtual HRESULT WINAPI GetCurrentMediaType(DWORD stream, IMFMediaType_ **type) = 0;
    virtual HRESULT WINAPI SetCurrentMediaType(DWORD stream, DWORD *reserved, IMFMediaType_ *type) = 0;
    virtual HRESULT WINAPI SetCurrentPosition(const GUID &format, const PROPVARIANT &pos) = 0;
    virtual HRESULT WINAPI ReadSample(DWORD stream, DWORD flags, DWORD *actual, DWORD *stream_flags, LONGLONG *ts, IMFSample_ **sample) = 0;
    virtual HRESULT WINAPI Flush(DWORD stream) = 0;
    virtual HRESULT WINAPI GetServiceForStream(DWORD stream, const GUID &service, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI GetPresentationAttribute(DWORD stream, const GUID &attr, PROPVARIANT *value) = 0;
};
struct IMFSourceReaderCallback_ : tt::IUnknown {
    virtual HRESULT WINAPI OnReadSample(HRESULT hr, DWORD stream, DWORD flags, LONGLONG ts, IMFSample_ *sample) = 0;
    virtual HRESULT WINAPI OnFlush(DWORD stream) = 0;
    virtual HRESULT WINAPI OnEvent(DWORD stream, IMFMediaEvent_ *ev) = 0;
};
struct IMediaBuffer_ : tt::IUnknown {
    virtual HRESULT WINAPI SetLength(DWORD len) = 0;
    virtual HRESULT WINAPI GetMaxLength(DWORD *len) = 0;
    virtual HRESULT WINAPI GetBufferAndLength(BYTE **buf, DWORD *len) = 0;
};

/* mfplat.cpp constructors for mfreader.cpp */
HRESULT tt_mf_create_media_type(IMFMediaType_ **out);
HRESULT tt_mf_create_sample(IMFSample_ **out);
HRESULT tt_mf_create_memory_buffer(DWORD max, IMFMediaBuffer_ **out);
HRESULT tt_mf_create_media_event(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *value, IMFMediaEvent_ **out);
bool tt_mf_started(void);
/* runs fn(ctx) on a work queue thread (a Windows thread) */
void tt_mf_queue_work(void (*fn)(void *), void *ctx);
