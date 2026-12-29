/*
 * windows.storage.dll: Windows 10+ shell storage & WinRT Windows.Storage.Streams host.
 *
 * On Windows 10+, shell32.dll forwards core file/folder/PIDL/item/association/execution APIs
 * to windows.storage.dll, and WinRT callers activate Windows.Storage.Streams.* classes from it.
 * This module exposes all 82 Wine-implemented shell/storage exports (forwarding cleanly to
 * Titania's shell32/shlwapi/propsys implementations), additional Windows 10 STORAGE_* and
 * known-folder helpers, and the WinRT activation factories for
 * Windows.Storage.Streams.InMemoryRandomAccessStream and
 * Windows.Storage.Streams.RandomAccessStreamReference.
 */
#include "titania.h"
#include "util/ascii.h"
#include "util/file_url.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/url_pct.h"
#include "util/win_dir_rm.h"
#include "util/win_path.h"
#include "util/winrt_storage.h"
#include "com.h"
#include "winrt.h"
#include "shlwapi_int.h"
#include "util/com_alloc.h"
#include "util/copy_over.h"
#include <atomic>
#include <algorithm>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>
#include <new>

#ifndef SUCCEEDED
#define SUCCEEDED(hr) (((HRESULT)(hr)) >= 0)
#endif
#ifndef FAILED
#define FAILED(hr) (((HRESULT)(hr)) < 0)
#endif
#ifndef CLASS_E_CLASSNOTAVAILABLE
#define CLASS_E_CLASSNOTAVAILABLE ((HRESULT)0x80040111u)
#endif
#ifndef ERROR_SHARING_VIOLATION
#define ERROR_SHARING_VIOLATION 32u
#endif
#ifndef ERROR_NOT_FOUND
#define ERROR_NOT_FOUND 1168u
#endif
using HKEY_ws = void *;
long tt_com_apartment(void); /* src/misc.cpp */

#define WS_FN(dll, name, ...) \
    using name##_t = __VA_ARGS__; \
    static void *name##_slot_; \
    name##_t const fn = ::tt::builtin_fn<name##_t>(name##_slot_, (dll), #name)

/* Named namespace for all WinRT/COM interfaces & classes (avoid GCC IPA devirt on anonymous ns) */
namespace tt_windows_storage {

TT_GUID(IID_IRandomAccessStream, 0x905a0fe1, 0xbc53, 0x11df, 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda);
TT_GUID(IID_IRandomAccessStreamReference, 0x33ee3134, 0x1dd6, 0x4e3a, 0x80, 0x67, 0xd1, 0xc1, 0x62, 0xe8, 0x64, 0x2b);
TT_GUID(IID_IRandomAccessStreamReferenceStatics, 0x857309dc, 0x3fbf, 0x4e7d, 0x98, 0x6f, 0xef, 0x3b, 0x1a, 0x07, 0xa9, 0x64);
TT_GUID(IID_IRandomAccessStreamWithContentType, 0xcc254827, 0x4b3d, 0x438f, 0x92, 0x32, 0x10, 0xc7, 0x6b, 0xc7, 0xe0, 0x38);
TT_GUID(IID_IContentTypeProvider, 0x97d098a5, 0x3b99, 0x4de9, 0x88, 0xa5, 0xe1, 0x1d, 0x2f, 0x50, 0xc7, 0x95);
TT_GUID(IID_IAsyncInfo, 0x00000036, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IClosable, 0x30d5a829, 0x7fa4, 0x4026, 0x83, 0xbb, 0xd7, 0x5b, 0xae, 0x4e, 0xa9, 0x9e);
TT_GUID(IID_IInputStream, 0x905a0fe2, 0xbc53, 0x11df, 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda);
TT_GUID(IID_IOutputStream, 0x905a0fe6, 0xbc53, 0x11df, 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda);
/* IAsyncOperation<IRandomAccessStreamWithContentType *> */
TT_GUID(IID_IAsyncOp_RasWithCT, 0xc4a57c5e, 0x32b0, 0x55b3, 0xad, 0x13, 0xce, 0x1c, 0x23, 0x04, 0x1e, 0xd6);
/* AsyncOperationCompletedHandler<IRandomAccessStreamWithContentType *> */
TT_GUID(IID_IAsyncOpHandler_RasWithCT, 0x3dddecf4, 0x1d39, 0x58e8, 0x83, 0xb1, 0xdb, 0xed, 0x54, 0x1c, 0x7f, 0x35);
TT_GUID(IID_IAsyncAction_ws,           0x5a648006, 0x843a, 0x4da9, 0x86, 0x5b, 0x9d, 0x26, 0xe5, 0xdf, 0xad, 0x7b);
TT_GUID(IID_IStorageItem_,             0x4207a996, 0xca2f, 0x42f7, 0xbd, 0xe8, 0x8b, 0x10, 0x45, 0x7a, 0x7f, 0x30);
TT_GUID(IID_IStorageFile_ws,           0xfa3f6186, 0x4214, 0x428c, 0xa6, 0x4c, 0x14, 0xc9, 0xac, 0x73, 0x15, 0xea);
TT_GUID(IID_IStorageFolder_ws,         0x72d1cb78, 0xb3ef, 0x4f75, 0xa8, 0x0b, 0x6f, 0xd9, 0xda, 0xe2, 0x94, 0x4b);
TT_GUID(IID_IStorageFileStatics_ws,    0x5984c710, 0xdaf2, 0x43c8, 0x8b, 0xb4, 0xa4, 0xd3, 0xea, 0xcf, 0xd0, 0x3f);
TT_GUID(IID_IStorageFolderStatics_ws,  0x08f327ff, 0x85d5, 0x48b9, 0xae, 0xe9, 0x28, 0x51, 0x1e, 0x33, 0x9f, 0x9f);
TT_GUID(IID_IStorageStreamTransaction_ws, 0xf67cf363, 0xa53d, 0x4d94, 0xae, 0x2c, 0x67, 0x23, 0x2d, 0x93, 0xac, 0xdd);
TT_GUID(IID_IAsyncOp_StorageStreamTx_ws,  0x0d81405a, 0x9bd3, 0x5e87, 0x82, 0xf4, 0x9b, 0x41, 0x28, 0xa8, 0x87, 0xeb);
TT_GUID(IID_IAsyncOp_Ras_ws,           0x430ecece, 0x1418, 0x5d19, 0x81, 0xb2, 0x5d, 0xdb, 0x38, 0x16, 0x03, 0xcc);
TT_GUID(IID_IUriRuntimeClass_ws,       0x9e365e57, 0x48b2, 0x4160, 0x95, 0x6f, 0xc7, 0x38, 0x51, 0x20, 0xbb, 0xfc);
TT_GUID(IID_IBasicProperties_ws,       0xd05d55db, 0x785e, 0x4a66, 0xbe, 0x02, 0x9b, 0xee, 0xc5, 0x8a, 0xea, 0x81);
TT_GUID(IID_IAsyncOp_BasicProperties_ws, 0x5186131a, 0x4467, 0x504b, 0x97, 0x7a, 0x07, 0x85, 0xa8, 0x23, 0x04, 0x85);
TT_GUID(IID_IAsyncOp_StorageItem_ws,   0x5fc9c137, 0xebb7, 0x5e6c, 0x9c, 0xba, 0x68, 0x6f, 0x2e, 0xc2, 0xb0, 0xbb);
TT_GUID(IID_IAsyncOp_StorageFile_ws,   0x5e52f8ce, 0xaced, 0x5a42, 0x95, 0xb4, 0xf6, 0x74, 0xdd, 0x84, 0x88, 0x5e);
TT_GUID(IID_IAsyncOp_StorageFolder_ws, 0x6be9e7d7, 0xe83a, 0x5cbc, 0x80, 0x2c, 0x17, 0x68, 0x96, 0x0b, 0x52, 0xc3);
TT_GUID(IID_IVectorView_StorageFile_ws,  0x80646519, 0x5e2a, 0x595d, 0xa8, 0xcd, 0x2a, 0x24, 0xb4, 0x06, 0x7f, 0x1b);
TT_GUID(IID_IIterable_StorageFile_ws,    0x9ac00304, 0x83ea, 0x5688, 0x87, 0xb6, 0xae, 0x38, 0xaa, 0xb6, 0x5d, 0x0b);
TT_GUID(IID_IIterator_StorageFile_ws,    0x43e29f53, 0x0298, 0x55aa, 0xa6, 0xc8, 0x4e, 0xdd, 0x32, 0x3d, 0x95, 0x98);
TT_GUID(IID_IAsyncOp_VecStorageFile_ws,  0x03362e33, 0xe413, 0x5f29, 0x97, 0xd0, 0x48, 0xa4, 0x78, 0x09, 0x35, 0xf9);
TT_GUID(IID_IVectorView_StorageFolder_ws,0xe20debc6, 0xdc4e, 0x542e, 0xa2, 0xe7, 0xa2, 0x4d, 0x19, 0xc8, 0xdd, 0x62);
TT_GUID(IID_IIterable_StorageFolder_ws,  0x4669befc, 0xae5c, 0x52b1, 0x8a, 0x97, 0x54, 0x66, 0xce, 0x61, 0xe9, 0x4e);
TT_GUID(IID_IIterator_StorageFolder_ws,  0x5aac96fb, 0xb3b9, 0x5a7f, 0xa9, 0x20, 0x4b, 0x5a, 0x8d, 0xf8, 0x11, 0x68);
TT_GUID(IID_IAsyncOp_VecStorageFolder_ws,0xca40b21b, 0xaeb1, 0x5a61, 0x9e, 0x08, 0x3b, 0xd5, 0xd9, 0x59, 0x40, 0x23);
TT_GUID(IID_IVectorView_StorageItem_ws,  0x85575a41, 0x06cb, 0x58d0, 0xb9, 0x8a, 0x7c, 0x8f, 0x06, 0xe6, 0xe9, 0xd7);
TT_GUID(IID_IIterable_StorageItem_ws,    0xbb8b8418, 0x65d1, 0x544b, 0xb0, 0x83, 0x6d, 0x17, 0x2f, 0x56, 0x8c, 0x73);
TT_GUID(IID_IIterator_StorageItem_ws,    0x05b487c2, 0x3830, 0x5d3c, 0x98, 0xda, 0x25, 0xfa, 0x11, 0x54, 0x2d, 0xbd);
TT_GUID(IID_IAsyncOp_VecStorageItem_ws,  0x4b1c0fd7, 0x7a01, 0x5e7a, 0xa6, 0xfe, 0xbe, 0x45, 0x00, 0x28, 0x3f, 0x23);
TT_GUID(IID_IVectorView_AccessListEntry_ws, 0x42b49b8a, 0x3014, 0x5d27, 0x8f, 0x2c, 0x1e, 0xf5, 0xee, 0x89, 0xec, 0x00);
TT_GUID(IID_IIterable_AccessListEntry_ws,   0x4995c2b0, 0x736b, 0x588d, 0xae, 0x42, 0x6f, 0x69, 0xb0, 0x25, 0xb3, 0x88);
TT_GUID(IID_IIterator_AccessListEntry_ws,   0xd1a0a6c4, 0x889d, 0x519b, 0x85, 0x08, 0x26, 0x24, 0x1b, 0x32, 0x9b, 0x7e);

static inline HRESULT hr_from_win32(DWORD err)
{
    return err == 0 ? S_OK : (HRESULT)(0x80070000u | (err & 0xFFFFu));
}

struct IAsyncOpCompletedHandler_;

struct IUriRuntimeClass_ws : tt::IInspectable {
    virtual HRESULT WINAPI get_AbsoluteUri(HSTRING *value) = 0;
};

struct IStorageItemPath_ws : tt::IInspectable {
    virtual HRESULT WINAPI p0() = 0;
    virtual HRESULT WINAPI p1() = 0;
    virtual HRESULT WINAPI p2() = 0;
    virtual HRESULT WINAPI p3() = 0;
    virtual HRESULT WINAPI p4() = 0;
    virtual HRESULT WINAPI p5() = 0;
    virtual HRESULT WINAPI get_Path(HSTRING *value) = 0;
};

struct IAsyncAction_ws : tt::IInspectable {
    virtual HRESULT WINAPI put_Completed(IAsyncOpCompletedHandler_ *handler) = 0;
    virtual HRESULT WINAPI get_Completed(IAsyncOpCompletedHandler_ **handler) = 0;
    virtual HRESULT WINAPI GetResults(void) = 0;
};

struct IBasicProperties_ws : tt::IInspectable {
    virtual HRESULT WINAPI get_Size(uint64_t *value) = 0;
    virtual HRESULT WINAPI get_DateModified(int64_t *value) = 0;
    virtual HRESULT WINAPI get_ItemDate(int64_t *value) = 0;
};

struct AccessListEntry_ws {
    HSTRING Token;
    HSTRING Metadata;
};

struct IIterator_AccessListEntry_ws : tt::IInspectable {
    virtual HRESULT WINAPI get_Current(AccessListEntry_ws *current) = 0;
    virtual HRESULT WINAPI get_HasCurrent(uint8_t *hasCurrent) = 0;
    virtual HRESULT WINAPI MoveNext(uint8_t *hasCurrent) = 0;
    virtual HRESULT WINAPI GetMany(uint32_t capacity, AccessListEntry_ws *items, uint32_t *actual) = 0;
};

struct IIterable_AccessListEntry_ws : tt::IInspectable {
    virtual HRESULT WINAPI First(IIterator_AccessListEntry_ws **first) = 0;
};

struct IVectorView_AccessListEntry_ws : tt::IInspectable {
    virtual HRESULT WINAPI GetAt(uint32_t index, AccessListEntry_ws *item) = 0;
    virtual HRESULT WINAPI get_Size(uint32_t *size) = 0;
    virtual HRESULT WINAPI IndexOf(AccessListEntry_ws value, uint32_t *index, uint8_t *found) = 0;
    virtual HRESULT WINAPI GetMany(uint32_t startIndex, uint32_t capacity, AccessListEntry_ws *items, uint32_t *actual) = 0;
};

struct IStorageItem_ws;

static std::u16string ws_content_type_for_path(const std::u16string &path)
{
    size_t dot = path.find_last_of(u'.');
    if (dot == std::u16string::npos) return u"application/octet-stream";
    std::u16string ext = tt_u16_ascii_lower(path.substr(dot));
    if (ext == u".txt" || ext == u".log") return u"text/plain";
    if (ext == u".html" || ext == u".htm") return u"text/html";
    if (ext == u".xml") return u"application/xml";
    if (ext == u".json") return u"application/json";
    if (ext == u".png") return u"image/png";
    if (ext == u".jpg" || ext == u".jpeg") return u"image/jpeg";
    if (ext == u".bmp") return u"image/bmp";
    if (ext == u".gif") return u"image/gif";
    if (ext == u".wav") return u"audio/wav";
    if (ext == u".mp3") return u"audio/mpeg";
    if (ext == u".mp4") return u"video/mp4";
    return u"application/octet-stream";
}

static HRESULT ws_get_iids(ULONG *c, GUID **iids, std::initializer_list<const GUID *> list)
{
    if (!c || !tt_mem_writable(c, sizeof(*c)) || !iids || !tt_mem_writable(iids, sizeof(*iids))) return E_POINTER;
    return tt_winrt_iids(c, iids, list);
}

struct IClosable_ : tt::IInspectable {
    virtual HRESULT WINAPI Close(void) = 0;
};

struct IInputStream_ : tt::IInspectable {
    virtual HRESULT WINAPI ReadAsync(tt::IInspectable *buf, uint32_t count, uint32_t opts, tt::IInspectable **op) = 0;
};

struct IOutputStream_ : tt::IInspectable {
    virtual HRESULT WINAPI WriteAsync(tt::IInspectable *buf, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI FlushAsync(tt::IInspectable **op) = 0;
};

struct IAsyncInfo_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Id(uint32_t *id) = 0;
    virtual HRESULT WINAPI get_Status(int *status) = 0;
    virtual HRESULT WINAPI get_ErrorCode(HRESULT *err) = 0;
    virtual HRESULT WINAPI Cancel(void) = 0;
    virtual HRESULT WINAPI Close(void) = 0;
};

struct IAsyncOpCompletedHandler_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(tt::IInspectable *op, int status) = 0;
};

struct IAsyncOpRasWithCT_ : tt::IInspectable {
    virtual HRESULT WINAPI put_Completed(IAsyncOpCompletedHandler_ *handler) = 0;
    virtual HRESULT WINAPI get_Completed(IAsyncOpCompletedHandler_ **handler) = 0;
    virtual HRESULT WINAPI GetResults(tt::IInspectable **results) = 0;
};

TT_GUID(IID_IStreamedFileDataRequest_ws, 0x1673fcce, 0xdabd, 0x4d50, 0xbe, 0xee, 0x18, 0x0b, 0x8a, 0x81, 0x91, 0xb6);
TT_GUID(IID_IStreamedFileDataRequestedHandler_ws, 0xfef6a824, 0x2fe1, 0x4d07, 0xa3, 0x5b, 0xb7, 0x7c, 0x50, 0xb5, 0xf4, 0xcc);

struct IStmRW_ws : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Seek(int64_t dlibMove, DWORD dwOrigin, uint64_t *plibNewPosition) = 0;
};

struct IStreamedFileDataRequest_ws : tt::IInspectable {
    virtual HRESULT WINAPI FailAndClose(int32_t failureMode) = 0;
};
struct IStreamedFileDataRequestedHandler_ws : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(tt::IInspectable *stream) = 0;
};

struct IRandomAccessStream_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Size(uint64_t *value) = 0;
    virtual HRESULT WINAPI put_Size(uint64_t value) = 0;
    virtual HRESULT WINAPI GetInputStreamAt(uint64_t pos, tt::IInspectable **stream) = 0;
    virtual HRESULT WINAPI GetOutputStreamAt(uint64_t pos, tt::IInspectable **stream) = 0;
    virtual HRESULT WINAPI get_Position(uint64_t *value) = 0;
    virtual HRESULT WINAPI Seek(uint64_t pos) = 0;
    virtual HRESULT WINAPI CloneStream(IRandomAccessStream_ **stream) = 0;
    virtual HRESULT WINAPI get_CanRead(uint8_t *value) = 0;
    virtual HRESULT WINAPI get_CanWrite(uint8_t *value) = 0;
};

struct IContentTypeProvider_ : tt::IInspectable {
    virtual HRESULT WINAPI get_ContentType(HSTRING *value) = 0;
};

struct IRandomAccessStreamWithContentType_ : tt::IInspectable {
    /* Marker interface requiring IRandomAccessStream, IContentTypeProvider, IClosable, IInputStream, IOutputStream */
};

struct IRandomAccessStreamReference_ : tt::IInspectable {
    virtual HRESULT WINAPI OpenReadAsync(IAsyncOpRasWithCT_ **operation) = 0;
};

struct IRandomAccessStreamReferenceStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateFromFile(tt::IInspectable *file, IRandomAccessStreamReference_ **ref) = 0;
    virtual HRESULT WINAPI CreateFromUri(tt::IInspectable *uri, IRandomAccessStreamReference_ **ref) = 0;
    virtual HRESULT WINAPI CreateFromStream(IRandomAccessStream_ *stream, IRandomAccessStreamReference_ **ref) = 0;
};

static std::atomic<uint32_t> g_async_id{1};

struct SelfPin {
    tt::IUnknown *u;
    tt::UnwindUndo undo;
    static void rel(void *x) { if (x && !tt_unwind_ending) static_cast<tt::IUnknown *>(x)->Release(); }
    __attribute__((always_inline)) explicit SelfPin(tt::IUnknown *x) : u(x), undo(nullptr, rel)
    {
        if (u) { u->AddRef(); undo.held(u); }
    }
    __attribute__((always_inline)) ~SelfPin() { undo.end(); if (u) u->Release(); }
    SelfPin(const SelfPin &) = delete;
    SelfPin &operator=(const SelfPin &) = delete;
};

/* Delegating wrapper exposing IRandomAccessStreamWithContentType + IContentTypeProvider + IRandomAccessStream + IInputStream + IOutputStream + IClosable with unified COM identity */
struct RasWithContentTypeObj final : IRandomAccessStreamWithContentType_ {
    struct ContentTypeTearOff final : IContentTypeProvider_ {
        RasWithContentTypeObj *p;
        explicit ContentTypeTearOff(RasWithContentTypeObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI get_ContentType(HSTRING *value) override
        {
            if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
            return tt_hstring_create(p->content_type.c_str(), value);
        }
    };
    struct RasTearOff final : IRandomAccessStream_ {
        RasWithContentTypeObj *p;
        explicit RasTearOff(RasWithContentTypeObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI get_Size(uint64_t *v) override { if (!p->inner || !tt_probe_com_slots(p->inner, { 6 }, false)) return E_FAIL; SelfPin pin(p); tt::AppCall app; return p->inner->get_Size(v); }
        HRESULT WINAPI put_Size(uint64_t v) override { if (!p->inner || !tt_probe_com_slots(p->inner, { 7 }, false)) return E_FAIL; SelfPin pin(p); tt::AppCall app; return p->inner->put_Size(v); }
        HRESULT WINAPI GetInputStreamAt(uint64_t pos, tt::IInspectable **s) override { if (!p->inner || !tt_probe_com_slots(p->inner, { 8 }, false)) return E_FAIL; SelfPin pin(p); tt::AppCall app; return p->inner->GetInputStreamAt(pos, s); }
        HRESULT WINAPI GetOutputStreamAt(uint64_t pos, tt::IInspectable **s) override { if (!p->inner || !tt_probe_com_slots(p->inner, { 9 }, false)) return E_FAIL; SelfPin pin(p); tt::AppCall app; return p->inner->GetOutputStreamAt(pos, s); }
        HRESULT WINAPI get_Position(uint64_t *v) override { if (!p->inner || !tt_probe_com_slots(p->inner, { 10 }, false)) return E_FAIL; SelfPin pin(p); tt::AppCall app; return p->inner->get_Position(v); }
        HRESULT WINAPI Seek(uint64_t pos) override { if (!p->inner || !tt_probe_com_slots(p->inner, { 11 }, false)) return E_FAIL; SelfPin pin(p); tt::AppCall app; return p->inner->Seek(pos); }
        HRESULT WINAPI CloneStream(IRandomAccessStream_ **s) override { if (!p->inner || !tt_probe_com_slots(p->inner, { 12 }, false)) return E_FAIL; SelfPin pin(p); tt::AppCall app; return p->inner->CloneStream(s); }
        HRESULT WINAPI get_CanRead(uint8_t *v) override { if (!p->inner || !tt_probe_com_slots(p->inner, { 13 }, false)) return E_FAIL; SelfPin pin(p); tt::AppCall app; return p->inner->get_CanRead(v); }
        HRESULT WINAPI get_CanWrite(uint8_t *v) override { if (!p->inner || !tt_probe_com_slots(p->inner, { 14 }, false)) return E_FAIL; SelfPin pin(p); tt::AppCall app; return p->inner->get_CanWrite(v); }
    };
    struct InputTearOff final : IInputStream_ {
        RasWithContentTypeObj *p;
        explicit InputTearOff(RasWithContentTypeObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI ReadAsync(tt::IInspectable *buf, uint32_t count, uint32_t opts, tt::IInspectable **op) override
        {
            if (!p->inner_in) return E_NOINTERFACE;
            if (!tt_probe_com_slots(p->inner_in, { 6 }, false)) return E_FAIL;
            SelfPin pin(p);
            tt::AppCall app;
            return p->inner_in->ReadAsync(buf, count, opts, op);
        }
    };
    struct OutputTearOff final : IOutputStream_ {
        RasWithContentTypeObj *p;
        explicit OutputTearOff(RasWithContentTypeObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI WriteAsync(tt::IInspectable *buf, tt::IInspectable **op) override
        {
            if (!p->inner_out) return E_NOINTERFACE;
            if (!tt_probe_com_slots(p->inner_out, { 6 }, false)) return E_FAIL;
            SelfPin pin(p);
            tt::AppCall app;
            return p->inner_out->WriteAsync(buf, op);
        }
        HRESULT WINAPI FlushAsync(tt::IInspectable **op) override
        {
            if (!p->inner_out) return E_NOINTERFACE;
            if (!tt_probe_com_slots(p->inner_out, { 7 }, false)) return E_FAIL;
            SelfPin pin(p);
            tt::AppCall app;
            return p->inner_out->FlushAsync(op);
        }
    };
    struct ClosableTearOff final : IClosable_ {
        RasWithContentTypeObj *p;
        explicit ClosableTearOff(RasWithContentTypeObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI Close() override
        {
            if (!p->inner_close) return S_OK;
            if (!tt_probe_com_slots(p->inner_close, { 6 }, false)) return E_FAIL;
            SelfPin pin(p);
            tt::AppCall app;
            return p->inner_close->Close();
        }
    };

    std::atomic<ULONG> ref{1};
    IRandomAccessStream_ *inner = nullptr;
    IInputStream_ *inner_in = nullptr;
    IOutputStream_ *inner_out = nullptr;
    IClosable_ *inner_close = nullptr;
    std::u16string content_type;
    ContentTypeTearOff ct_iface;
    RasTearOff ras_iface;
    InputTearOff in_iface;
    OutputTearOff out_iface;
    ClosableTearOff close_iface;

    /* Adopts already-acquired refs so no guest COM call runs inside new (no SEH unwind leak). */
    RasWithContentTypeObj(IRandomAccessStream_ *ras, IInputStream_ *in, IOutputStream_ *out, IClosable_ *cl, const std::u16string &ct)
        : inner(ras), inner_in(in), inner_out(out), inner_close(cl), content_type(ct),
          ct_iface(this), ras_iface(this), in_iface(this), out_iface(this), close_iface(this) {}

    static RasWithContentTypeObj *create(IRandomAccessStream_ *ras, const std::u16string &ct)
    {
        tt::CallRefs refs;
        IRandomAccessStream_ *inner_ref = nullptr;
        IInputStream_ *in = nullptr;
        IOutputStream_ *out = nullptr;
        IClosable_ *cl = nullptr;
        if (ras) {
            if (!tt::com_addref_safe(ras)) return nullptr;
            inner_ref = ras;
            refs.hold(inner_ref, [](void *x) { tt::com_release_safe(static_cast<IRandomAccessStream_ *>(x)); });
            if (tt_probe_com_slots(ras, { 0 }, false)) {
                void *p = nullptr;
                HRESULT hr;
                GUID g_in = IID_IInputStream, g_out = IID_IOutputStream, g_cl = IID_IClosable;
                { tt::AppCall app; hr = ras->QueryInterface(g_in, &p); }
                if (SUCCEEDED(hr) && p) {
                    if (tt_probe_com_slots(p, { 2 }, false)) {
                        in = static_cast<IInputStream_ *>(p);
                        refs.hold(in, [](void *x) { tt::com_release_safe(static_cast<IInputStream_ *>(x)); });
                    } else {
                        tt::com_release_safe(static_cast<tt::IUnknown *>(p));
                    }
                }
                p = nullptr;
                { tt::AppCall app; hr = ras->QueryInterface(g_out, &p); }
                if (SUCCEEDED(hr) && p) {
                    if (tt_probe_com_slots(p, { 2 }, false)) {
                        out = static_cast<IOutputStream_ *>(p);
                        refs.hold(out, [](void *x) { tt::com_release_safe(static_cast<IOutputStream_ *>(x)); });
                    } else {
                        tt::com_release_safe(static_cast<tt::IUnknown *>(p));
                    }
                }
                p = nullptr;
                { tt::AppCall app; hr = ras->QueryInterface(g_cl, &p); }
                if (SUCCEEDED(hr) && p) {
                    if (tt_probe_com_slots(p, { 2 }, false)) {
                        cl = static_cast<IClosable_ *>(p);
                        refs.hold(cl, [](void *x) { tt::com_release_safe(static_cast<IClosable_ *>(x)); });
                    } else {
                        tt::com_release_safe(static_cast<tt::IUnknown *>(p));
                    }
                }
            }
        }
        auto *obj = new (std::nothrow) RasWithContentTypeObj(inner_ref, in, out, cl, ct);
        if (!obj) return nullptr;
        if (cl) refs.give(cl);
        if (out) refs.give(out);
        if (in) refs.give(in);
        if (inner_ref) refs.give(inner_ref);
        return obj;
    }
    ~RasWithContentTypeObj()
    {
        tt::com_release_safe(inner_in);
        tt::com_release_safe(inner_out);
        tt::com_release_safe(inner_close);
        tt::com_release_safe(inner);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        GUID g{};
        memcpy(&g, piid, sizeof(g));
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject ||
            g == IID_IRandomAccessStreamWithContentType) {
            AddRef();
            *out = static_cast<IRandomAccessStreamWithContentType_ *>(this);
            return S_OK;
        }
        if (g == IID_IContentTypeProvider) {
            AddRef();
            *out = static_cast<IContentTypeProvider_ *>(&ct_iface);
            return S_OK;
        }
        if (inner && g == IID_IRandomAccessStream) {
            AddRef();
            *out = static_cast<IRandomAccessStream_ *>(&ras_iface);
            return S_OK;
        }
        if (inner_in && g == IID_IInputStream) {
            AddRef();
            *out = static_cast<IInputStream_ *>(&in_iface);
            return S_OK;
        }
        if (inner_out && g == IID_IOutputStream) {
            AddRef();
            *out = static_cast<IOutputStream_ *>(&out_iface);
            return S_OK;
        }
        if (inner_close && g == IID_IClosable) {
            AddRef();
            *out = static_cast<IClosable_ *>(&close_iface);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override
    {
        ULONG r = --ref;
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override
    {
        return ws_get_iids(c, iids, { &IID_IRandomAccessStreamWithContentType, &IID_IRandomAccessStream,
                                      &IID_IContentTypeProvider, &IID_IInputStream, &IID_IOutputStream, &IID_IClosable });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return tt_hstring_create(u"Windows.Storage.Streams.RandomAccessStreamWithContentType", n);
    }
    HRESULT WINAPI GetTrustLevel(int *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER;
        *l = 0;
        return S_OK;
    }
};

static std::atomic<void *> g_inmem_vtbl{nullptr};   /* tells an InMemoryRasObj from the streams of the program */
/* Wrapper for Windows.Storage.Streams.InMemoryRandomAccessStream reporting exact runtime class name with unified COM identity */
struct InMemoryRasObj final : IRandomAccessStream_ {
    struct InputTearOff final : IInputStream_ {
        InMemoryRasObj *p;
        explicit InputTearOff(InMemoryRasObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI ReadAsync(tt::IInspectable *buf, uint32_t count, uint32_t opts, tt::IInspectable **op) override
        {
            return p->inner_in ? p->inner_in->ReadAsync(buf, count, opts, op) : E_NOINTERFACE;
        }
    };
    struct OutputTearOff final : IOutputStream_ {
        InMemoryRasObj *p;
        explicit OutputTearOff(InMemoryRasObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI WriteAsync(tt::IInspectable *buf, tt::IInspectable **op) override
        {
            return p->inner_out ? p->inner_out->WriteAsync(buf, op) : E_NOINTERFACE;
        }
        HRESULT WINAPI FlushAsync(tt::IInspectable **op) override
        {
            return p->inner_out ? p->inner_out->FlushAsync(op) : E_NOINTERFACE;
        }
    };
    struct ClosableTearOff final : IClosable_ {
        InMemoryRasObj *p;
        explicit ClosableTearOff(InMemoryRasObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI Close() override
        {
            if (p->inner && !p->closed.load(std::memory_order_acquire)) {
                uint64_t pos = 0;
                if (SUCCEEDED(p->inner->get_Position(&pos))) p->last_pos.store(pos, std::memory_order_relaxed);
                p->closed.store(true, std::memory_order_release);
            }
            return p->inner_close ? p->inner_close->Close() : S_OK;
        }
    };

    std::atomic<ULONG> ref{1};
    IRandomAccessStream_ *inner = nullptr;
    IInputStream_ *inner_in = nullptr;
    IOutputStream_ *inner_out = nullptr;
    IClosable_ *inner_close = nullptr;
    std::atomic<bool> closed{false};
    alignas(8) std::atomic<uint64_t> last_pos{0};
    InputTearOff in_iface;
    OutputTearOff out_iface;
    ClosableTearOff close_iface;

    explicit InMemoryRasObj(IRandomAccessStream_ *ras)
        : inner(ras), in_iface(this), out_iface(this), close_iface(this)
    {
        static_assert(alignof(InMemoryRasObj) >= 8, "InMemoryRasObj must be 8-byte aligned");
        g_inmem_vtbl.store(*(void **)static_cast<IRandomAccessStream_ *>(this), std::memory_order_relaxed);
        if (inner) {
            inner->AddRef();
            void *p = nullptr;
            GUID g_in = IID_IInputStream, g_out = IID_IOutputStream, g_cl = IID_IClosable;
            if (SUCCEEDED(inner->QueryInterface(g_in, &p))) inner_in = static_cast<IInputStream_ *>(p);
            p = nullptr;
            if (SUCCEEDED(inner->QueryInterface(g_out, &p))) inner_out = static_cast<IOutputStream_ *>(p);
            p = nullptr;
            if (SUCCEEDED(inner->QueryInterface(g_cl, &p))) inner_close = static_cast<IClosable_ *>(p);
        }
    }
    ~InMemoryRasObj()
    {
        if (inner_in) inner_in->Release();
        if (inner_out) inner_out->Release();
        if (inner_close) inner_close->Release();
        if (inner) inner->Release();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == IID_IRandomAccessStream) {
            AddRef();
            *out = static_cast<IRandomAccessStream_ *>(this);
            return S_OK;
        }
        if (inner_in && *piid == IID_IInputStream) { AddRef(); *out = static_cast<IInputStream_ *>(&in_iface); return S_OK; }
        if (inner_out && *piid == IID_IOutputStream) { AddRef(); *out = static_cast<IOutputStream_ *>(&out_iface); return S_OK; }
        if (inner_close && *piid == IID_IClosable) { AddRef(); *out = static_cast<IClosable_ *>(&close_iface); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override
    {
        return ws_get_iids(c, iids, { &IID_IRandomAccessStream, &IID_IInputStream, &IID_IOutputStream, &IID_IClosable });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return tt_hstring_create(u"Windows.Storage.Streams.InMemoryRandomAccessStream", n);
    }
    HRESULT WINAPI GetTrustLevel(int *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER;
        *l = 0;
        return S_OK;
    }
    HRESULT WINAPI get_Size(uint64_t *v) override
    {
        if (closed.load(std::memory_order_acquire)) {
            if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
            *v = 0;
            return (HRESULT)0x80000013 /* RO_E_CLOSED */;
        }
        return inner ? inner->get_Size(v) : E_FAIL;
    }
    HRESULT WINAPI put_Size(uint64_t v) override { return inner ? inner->put_Size(v) : E_FAIL; }
    HRESULT WINAPI GetInputStreamAt(uint64_t pos, tt::IInspectable **s) override { return inner ? inner->GetInputStreamAt(pos, s) : E_FAIL; }
    HRESULT WINAPI GetOutputStreamAt(uint64_t pos, tt::IInspectable **s) override { return inner ? inner->GetOutputStreamAt(pos, s) : E_FAIL; }
    HRESULT WINAPI get_Position(uint64_t *v) override
    {
        if (closed.load(std::memory_order_acquire)) {
            if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
            *v = last_pos.load(std::memory_order_relaxed);
            return (HRESULT)0x80000013 /* RO_E_CLOSED */;
        }
        return inner ? inner->get_Position(v) : E_FAIL;
    }
    HRESULT WINAPI Seek(uint64_t pos) override { return inner ? inner->Seek(pos) : E_FAIL; }
    HRESULT WINAPI CloneStream(IRandomAccessStream_ **s) override { return inner ? inner->CloneStream(s) : E_FAIL; }
    HRESULT WINAPI get_CanRead(uint8_t *v) override
    {
        if (closed.load(std::memory_order_acquire)) {
            if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
            *v = 1;
            return S_OK;
        }
        return inner ? inner->get_CanRead(v) : E_FAIL;
    }
    HRESULT WINAPI get_CanWrite(uint8_t *v) override
    {
        if (closed.load(std::memory_order_acquire)) {
            if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
            *v = 1;
            return S_OK;
        }
        return inner ? inner->get_CanWrite(v) : E_FAIL;
    }
};

/* Completed IAsyncOperation<IRandomAccessStreamWithContentType *> */
struct CompletedOpenReadOp final : IAsyncOpRasWithCT_ {
    static constexpr HRESULT E_ILLEGAL_METHOD_CALL_WS = (HRESULT)0x8000000Eu;
    struct AsyncInfoTearOff final : IAsyncInfo_ {
        CompletedOpenReadOp *p;
        explicit AsyncInfoTearOff(CompletedOpenReadOp *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI get_Id(uint32_t *id) override
        {
            if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
            if (p->closed.load(std::memory_order_acquire)) return E_ILLEGAL_METHOD_CALL_WS;
            *id = p->id;
            return S_OK;
        }
        HRESULT WINAPI get_Status(int *status) override
        {
            if (!status || !tt_mem_writable(status, sizeof(*status))) return E_POINTER;
            if (p->closed.load(std::memory_order_acquire)) { *status = 4; return E_ILLEGAL_METHOD_CALL_WS; }
            *status = FAILED(p->err_hr) ? 3 : 1; /* AsyncStatus::Error / Completed */
            return S_OK;
        }
        HRESULT WINAPI get_ErrorCode(HRESULT *err) override
        {
            if (!err || !tt_mem_writable(err, sizeof(*err))) return E_POINTER;
            if (p->closed.load(std::memory_order_acquire)) return E_ILLEGAL_METHOD_CALL_WS;
            *err = p->err_hr;
            return S_OK;
        }
        HRESULT WINAPI Cancel() override { return p->closed.load(std::memory_order_acquire) ? E_ILLEGAL_METHOD_CALL_WS : S_OK; }
        HRESULT WINAPI Close() override { p->close(); return S_OK; }
    };

    std::atomic<ULONG> ref{1};
    uint32_t id;
    GUID op_iid;
    HRESULT err_hr;
    const char16_t *cls_name;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBoxNode<IAsyncOpCompletedHandler_> *handler = nullptr;
    bool handler_assigned = false;
    std::atomic<bool> closed{false};
    tt::ComBoxNode<tt::IInspectable> *result = nullptr;
    AsyncInfoTearOff info_iface;

    explicit CompletedOpenReadOp(tt::IInspectable *res, HRESULT hr = S_OK,
                                 const GUID &iid = IID_IAsyncOp_RasWithCT,
                                 const char16_t *name = u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.Streams.IRandomAccessStreamWithContentType>")
        : id(g_async_id.fetch_add(1)), op_iid(iid), err_hr(hr), cls_name(name),
          result(res ? tt::ComBoxNode<tt::IInspectable>::retain(res) : nullptr), info_iface(this)
    {}
    ~CompletedOpenReadOp()
    {
        if (handler) handler->release();
        if (result) result->release();
        pthread_mutex_destroy(&lock);
    }
    void close()
    {
        tt::ComBoxNode<IAsyncOpCompletedHandler_> *drop_h = nullptr;
        tt::ComBoxNode<tt::IInspectable> *drop_r = nullptr;
        {
            tt::ScopedLock lk(lock);
            closed.store(true, std::memory_order_release);
            drop_h = handler; handler = nullptr;
            drop_r = result; result = nullptr;
        }
        if (drop_h) drop_h->release();
        if (drop_r) drop_r->release();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == op_iid) {
            AddRef();
            *out = static_cast<IAsyncOpRasWithCT_ *>(this);
            return S_OK;
        }
        if (*piid == IID_IAsyncInfo) {
            AddRef();
            *out = static_cast<IAsyncInfo_ *>(&info_iface);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override
    {
        ULONG r = --ref;
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override
    {
        return ws_get_iids(c, iids, { &op_iid, &IID_IAsyncInfo });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return tt_hstring_create(cls_name, n);
    }
    HRESULT WINAPI GetTrustLevel(int *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER;
        *l = 0;
        return S_OK;
    }
    HRESULT WINAPI put_Completed(IAsyncOpCompletedHandler_ *h) override
    {
        if (h && !tt_probe_com_iface(h, 4, true)) return E_INVALIDARG;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        tt::ComBoxNode<IAsyncOpCompletedHandler_> *box = h ? tt::ComBoxNode<IAsyncOpCompletedHandler_>::retain(h) : nullptr;
        if (h && !box) return E_OUTOFMEMORY;
        if (box) self_refs.hold(box, [](void *p) { static_cast<tt::ComBoxNode<IAsyncOpCompletedHandler_> *>(p)->release(); });
        HRESULT err = S_OK;
        {
            tt::ScopedLock lk(lock);
            if (closed.load(std::memory_order_acquire)) err = E_ILLEGAL_METHOD_CALL_WS;
            else if (handler_assigned) err = (HRESULT)0x80000018u; /* E_ILLEGAL_DELEGATE_ASSIGNMENT */
            else {
                handler_assigned = true;
                handler = box;
                if (box) box->pin();
            }
        }
        if (FAILED(err)) return err;
        if (box) {
            int st = FAILED(err_hr) ? 3 : 1;
            { tt::AppCall app; box->ptr->Invoke(this, st); }
        }
        return S_OK;
    }
    HRESULT WINAPI get_Completed(IAsyncOpCompletedHandler_ **h) override
    {
        if (!h || !tt_mem_writable(h, sizeof(*h))) return E_POINTER;
        *h = nullptr;
        tt::ComBoxNode<IAsyncOpCompletedHandler_> *cur = nullptr;
        {
            tt::ScopedLock lk(lock);
            if (closed.load(std::memory_order_acquire)) return E_ILLEGAL_METHOD_CALL_WS;
            cur = handler;
            if (cur) cur->pin();
        }
        if (cur) {
            tt::UnwindUndo c_undo(cur, [](void *p) { static_cast<tt::ComBoxNode<IAsyncOpCompletedHandler_> *>(p)->release(); });
            IAsyncOpCompletedHandler_ *out_h = cur->ptr;
            { tt::AppCall app; out_h->AddRef(); }
            if (!tt_probe_poke_copy(h, &out_h, sizeof(out_h))) {
                tt::com_release_safe(out_h);
                c_undo.end();
                cur->release();
                return E_POINTER;
            }
            c_undo.end();
            cur->release();
        }
        return S_OK;
    }
    HRESULT WINAPI GetResults(tt::IInspectable **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        tt::ComBoxNode<tt::IInspectable> *res = nullptr;
        {
            tt::ScopedLock lk(lock);
            if (closed.load(std::memory_order_acquire)) return E_ILLEGAL_METHOD_CALL_WS;
            if (FAILED(err_hr)) return err_hr;
            res = result;
            if (res) res->pin();
        }
        if (res) {
            tt::UnwindUndo r_undo(res, [](void *p) { static_cast<tt::ComBoxNode<tt::IInspectable> *>(p)->release(); });
            tt::IInspectable *out_r = res->ptr;
            { tt::AppCall app; out_r->AddRef(); }
            if (!tt_probe_poke_copy(out, &out_r, sizeof(out_r))) {
                tt::com_release_safe(out_r);
                r_undo.end();
                res->release();
                return E_POINTER;
            }
            r_undo.end();
            res->release();
        }
        return S_OK;
    }
};

struct CompletedWsAsyncAction final : IAsyncAction_ws {
    static constexpr HRESULT E_ILLEGAL_METHOD_CALL_WS = (HRESULT)0x8000000Eu;
    struct AsyncInfoTearOff final : IAsyncInfo_ {
        CompletedWsAsyncAction *p;
        explicit AsyncInfoTearOff(CompletedWsAsyncAction *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI get_Id(uint32_t *id) override
        {
            if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
            if (p->closed.load(std::memory_order_acquire)) return E_ILLEGAL_METHOD_CALL_WS;
            *id = p->id;
            return S_OK;
        }
        HRESULT WINAPI get_Status(int *status) override
        {
            if (!status || !tt_mem_writable(status, sizeof(*status))) return E_POINTER;
            if (p->closed.load(std::memory_order_acquire)) { *status = 4; return E_ILLEGAL_METHOD_CALL_WS; }
            *status = FAILED(p->err_hr) ? 3 : 1;
            return S_OK;
        }
        HRESULT WINAPI get_ErrorCode(HRESULT *err) override
        {
            if (!err || !tt_mem_writable(err, sizeof(*err))) return E_POINTER;
            if (p->closed.load(std::memory_order_acquire)) return E_ILLEGAL_METHOD_CALL_WS;
            *err = p->err_hr;
            return S_OK;
        }
        HRESULT WINAPI Cancel() override { return p->closed.load(std::memory_order_acquire) ? E_ILLEGAL_METHOD_CALL_WS : S_OK; }
        HRESULT WINAPI Close() override { p->close(); return S_OK; }
    };

    std::atomic<ULONG> ref{1};
    uint32_t id;
    HRESULT err_hr;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBoxNode<IAsyncOpCompletedHandler_> *handler = nullptr;
    bool handler_assigned = false;
    std::atomic<bool> closed{false};
    AsyncInfoTearOff info_iface;

    explicit CompletedWsAsyncAction(HRESULT hr)
        : id(g_async_id.fetch_add(1)), err_hr(hr), info_iface(this) {}
    ~CompletedWsAsyncAction()
    {
        if (handler) handler->release();
        pthread_mutex_destroy(&lock);
    }
    void close()
    {
        tt::ComBoxNode<IAsyncOpCompletedHandler_> *drop_h = nullptr;
        {
            tt::ScopedLock lk(lock);
            closed.store(true, std::memory_order_release);
            drop_h = handler; handler = nullptr;
        }
        if (drop_h) drop_h->release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == IID_IAsyncAction_ws) {
            AddRef(); *out = static_cast<IAsyncAction_ws *>(this); return S_OK;
        }
        if (*piid == IID_IAsyncInfo) {
            AddRef(); *out = static_cast<IAsyncInfo_ *>(&info_iface); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return ws_get_iids(c, iids, { &IID_IAsyncAction_ws, &IID_IAsyncInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Foundation.IAsyncAction", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }
    HRESULT WINAPI put_Completed(IAsyncOpCompletedHandler_ *h) override
    {
        if (h && !tt_probe_com_iface(h, 4, true)) return E_INVALIDARG;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        tt::ComBoxNode<IAsyncOpCompletedHandler_> *box = h ? tt::ComBoxNode<IAsyncOpCompletedHandler_>::retain(h) : nullptr;
        if (h && !box) return E_OUTOFMEMORY;
        if (box) self_refs.hold(box, [](void *p) { static_cast<tt::ComBoxNode<IAsyncOpCompletedHandler_> *>(p)->release(); });
        HRESULT err = S_OK;
        {
            tt::ScopedLock lk(lock);
            if (closed.load(std::memory_order_acquire)) err = E_ILLEGAL_METHOD_CALL_WS;
            else if (handler_assigned) err = (HRESULT)0x80000018u;
            else {
                handler_assigned = true;
                handler = box;
                if (box) box->pin();
            }
        }
        if (FAILED(err)) return err;
        if (box) {
            int st = FAILED(err_hr) ? 3 : 1;
            { tt::AppCall app; box->ptr->Invoke(this, st); }
        }
        return S_OK;
    }
    HRESULT WINAPI get_Completed(IAsyncOpCompletedHandler_ **h) override
    {
        if (!h || !tt_mem_writable(h, sizeof(*h))) return E_POINTER;
        *h = nullptr;
        tt::ComBoxNode<IAsyncOpCompletedHandler_> *cur = nullptr;
        {
            tt::ScopedLock lk(lock);
            if (closed.load(std::memory_order_acquire)) return E_ILLEGAL_METHOD_CALL_WS;
            cur = handler;
            if (cur) cur->pin();
        }
        if (cur) {
            tt::UnwindUndo c_undo(cur, [](void *p) { static_cast<tt::ComBoxNode<IAsyncOpCompletedHandler_> *>(p)->release(); });
            IAsyncOpCompletedHandler_ *out_h = cur->ptr;
            { tt::AppCall app; out_h->AddRef(); }
            if (!tt_probe_poke_copy(h, &out_h, sizeof(out_h))) {
                tt::com_release_safe(out_h);
                c_undo.end();
                cur->release();
                return E_POINTER;
            }
            c_undo.end();
            cur->release();
        }
        return S_OK;
    }
    HRESULT WINAPI GetResults(void) override
    {
        if (closed.load(std::memory_order_acquire)) return E_ILLEGAL_METHOD_CALL_WS;
        return err_hr;
    }
};

struct BasicPropertiesObj final : IBasicProperties_ws {
    std::atomic<ULONG> ref{1};
    uint64_t size = 0;
    int64_t date_modified = 0;

    BasicPropertiesObj(uint64_t sz, int64_t dm) : size(sz), date_modified(dm) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == IID_IBasicProperties_ws) {
            AddRef(); *out = static_cast<IBasicProperties_ws *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return ws_get_iids(c, iids, { &IID_IBasicProperties_ws }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Storage.FileProperties.BasicProperties", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }
    HRESULT WINAPI get_Size(uint64_t *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        memcpy(v, &size, sizeof(size));
        return S_OK;
    }
    HRESULT WINAPI get_DateModified(int64_t *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        memcpy(v, &date_modified, sizeof(date_modified));
        return S_OK;
    }
    HRESULT WINAPI get_ItemDate(int64_t *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        memcpy(v, &date_modified, sizeof(date_modified));
        return S_OK;
    }
};

static bool ws_has_package_identity()
{
    auto pkg_fn = (LONG (WINAPI *)(UINT32 *, WCHAR *))tt_builtin_lookup("kernelbase", "GetCurrentPackageFullName");
    if (!pkg_fn) return false;
    UINT32 plen = 0;
    LONG pr = pkg_fn(&plen, nullptr);
    return pr == 0 || pr == 122 /* ERROR_INSUFFICIENT_BUFFER */;
}

static bool ws_is_appdata_uri(const std::u16string &raw)
{
    size_t scheme_end = raw.find(u"://");
    if (scheme_end != 10) return false;
    static constexpr char16_t kAppData[] = u"ms-appdata";
    for (size_t i = 0; i < 10; i++) {
        char16_t c = raw[i];
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
        if (c != kAppData[i]) return false;
    }
    return true;
}

static constexpr HRESULT RPC_E_WRONG_THREAD_WS = (HRESULT)0x8001010Eu;
static constexpr GUID IID_IMarshal_ws = { 0x00000003, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
template <class T> struct WsUnwindBox {
    T *ptr = nullptr;
    tt::UnwindUndo undo;
    static void drop(void *p) { delete static_cast<T *>(p); }
    __attribute__((always_inline)) WsUnwindBox() : ptr(new (std::nothrow) T()), undo(ptr, drop, false) {}
    ~WsUnwindBox() { undo.end(); delete ptr; }
    T *operator->() const { return ptr; }
    T &operator*() const { return *ptr; }
    explicit operator bool() const { return ptr != nullptr; }
    WsUnwindBox(const WsUnwindBox &) = delete;
    WsUnwindBox &operator=(const WsUnwindBox &) = delete;
};

static bool ws_streamed_handler_wrong_thread(tt::IUnknown *handler)
{
    /* Win11 26100: classic STA callers without IMarshal on the streamed-file delegate fault with RPC_E_WRONG_THREAD. */
    if (tt_com_apartment() <= 0) return false;
    void *m = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    GUID iid = IID_IMarshal_ws;
    { tt::AppCall app; qhr = handler->QueryInterface(iid, &m); }
    if (SUCCEEDED(qhr) && m) {
        tt::com_release_safe(static_cast<tt::IUnknown *>(m));
        return false;
    }
    return true;
}

/* Resolve ms-appx://, ms-appx-web://, and ms-appdata://local|roaming|temp|localcache/ URIs to local Windows paths. */
static bool resolve_app_uri(const std::u16string &raw, std::u16string &out_win_path)
{
    out_win_path.clear();
    if (raw.empty()) return false;
    size_t scheme_end = raw.find(u"://");
    if (scheme_end == std::u16string::npos) return false;
    std::u16string scheme;
    scheme.reserve(scheme_end);
    for (size_t i = 0; i < scheme_end; i++) {
        char16_t c = raw[i];
        scheme.push_back((c >= u'A' && c <= u'Z') ? (char16_t)(c + 32) : c);
    }
    bool is_appx = (scheme == u"ms-appx" || scheme == u"ms-appx-web");
    bool is_appdata = (scheme == u"ms-appdata");
    if (!is_appx && !is_appdata) return false;

    size_t rest_start = scheme_end + 3;
    size_t qpos = raw.find_first_of(u"?#", rest_start);
    std::u16string body = (qpos == std::u16string::npos) ? raw.substr(rest_start) : raw.substr(rest_start, qpos - rest_start);
    std::u16string base_dir;
    std::u16string rel;

    if (is_appx) {
        size_t slash = body.find(u'/');
        if (slash == std::u16string::npos) return false;
        rel = body.substr(slash + 1);
        auto gmf = (DWORD (WINAPI *)(HANDLE, WCHAR *, DWORD))tt_builtin_lookup("kernel32", "GetModuleFileNameW");
        if (!gmf) return false;
        std::vector<WCHAR> mbuf;
        size_t cap = 512;
        DWORD n = 0;
        for (;;) {
            if (cap > UINT32_MAX || !tt::try_vec_grow(mbuf, cap)) return false;
            mbuf.assign(cap, 0);
            n = gmf(nullptr, mbuf.data(), (DWORD)cap);
            if (!n) return false;
            if (n < cap) break;
            if (!tt::checked_mul(cap, (size_t)2, &cap)) return false;
        }
        base_dir.assign((const char16_t *)mbuf.data(), n);
        size_t sep = base_dir.find_last_of(u"\\/");
        if (sep == std::u16string::npos) return false;
        base_dir.resize(sep);
    } else {
        /* ms-appdata:///local/..., ms-appdata://local/..., ms-appdata:///roaming/..., ms-appdata:///temp/... */
        size_t p = 0;
        while (p < body.size() && body[p] == u'/') p++;
        size_t slash = body.find(u'/', p);
        std::u16string bucket_raw = (slash == std::u16string::npos) ? body.substr(p) : body.substr(p, slash - p);
        rel = (slash == std::u16string::npos) ? u"" : body.substr(slash + 1);
        std::u16string bucket;
        for (char16_t c : bucket_raw) bucket.push_back((c >= u'A' && c <= u'Z') ? (char16_t)(c + 32) : c);
        if (bucket == u"temp") {
            auto gtp = (DWORD (WINAPI *)(DWORD, WCHAR *))tt_builtin_lookup("kernel32", "GetTempPathW");
            if (!gtp) return false;
            DWORD need = gtp(0, nullptr);
            if (!need) return false;
            std::vector<WCHAR> tbuf;
            for (;;) {
                size_t cap = (size_t)need + 1;
                if (cap > UINT32_MAX || !tt::try_vec_grow(tbuf, cap)) return false;
                tbuf.assign(cap, 0);
                DWORD n = gtp((DWORD)cap, tbuf.data());
                if (!n) return false;
                if (n < cap) {
                    base_dir.assign((const char16_t *)tbuf.data(), n);
                    break;
                }
                need = n;
            }
        } else if (bucket == u"local" || bucket == u"roaming" || bucket == u"localcache") {
            static const GUID kLocalAppData = { 0xf1b32785, 0x6fba, 0x4fcf, { 0x9d, 0x55, 0x7b, 0x8e, 0x7f, 0x15, 0x70, 0x91 } };
            static const GUID kRoamingAppData = { 0x3eb685db, 0x65f9, 0x4cf6, { 0xa0, 0x3a, 0xe3, 0xef, 0x65, 0x72, 0x9f, 0x3d } };
            auto gkf = (HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, WCHAR **))tt_builtin_lookup("shell32", "SHGetKnownFolderPath");
            if (!gkf) return false;
            WCHAR *kf = nullptr;
            if (FAILED(gkf(bucket == u"roaming" ? &kRoamingAppData : &kLocalAppData, 0, nullptr, &kf)) || !kf)
                return false;
            base_dir.assign((const char16_t *)kf);
            tt_CoTaskMemFree(kf);
        } else {
            return false;
        }
    }

    /* Percent-decode relative path and reject traversal components */
    std::u16string dec = tt_pct_decode_utf8_u16(rel.data(), rel.size());
    for (char16_t &c : dec) if (c == u'/') c = u'\\';
    size_t seg_start = 0;
    while (seg_start <= dec.size()) {
        size_t sep = dec.find(u'\\', seg_start);
        std::u16string seg = (sep == std::u16string::npos) ? dec.substr(seg_start) : dec.substr(seg_start, sep - seg_start);
        if (seg == u".." || seg.find(u'\0') != std::u16string::npos || seg.find(u':') != std::u16string::npos)
            return false;
        if (sep == std::u16string::npos) break;
        seg_start = sep + 1;
    }
    while (base_dir.size() > 3 && (base_dir.back() == u'\\' || base_dir.back() == u'/')) base_dir.pop_back();
    while (!dec.empty() && dec.front() == u'\\') dec.erase(dec.begin());
    if (base_dir.empty() || dec.empty()) return false;
    out_win_path = (base_dir.back() == u'\\') ? (base_dir + dec) : (base_dir + u"\\" + dec);
    return true;
}

/* Fetch an http(s):// URI via winhttp into an InMemoryRandomAccessStream (positioned at 0). */
static HRESULT ws_http_fetch_to_ras(const std::u16string &url, IRandomAccessStream_ **out_ras, std::u16string &out_ct)
{
    *out_ras = nullptr;
    out_ct = u"application/octet-stream";
    if (!tt_load_library("winhttp.dll", nullptr)) return hr_from_win32(50);
    struct UrlCompW_ {
        DWORD dwStructSize;
        WCHAR *lpszScheme; DWORD dwSchemeLength; int nScheme;
        WCHAR *lpszHostName; DWORD dwHostNameLength; WORD nPort;
        WCHAR *lpszUserName; DWORD dwUserNameLength;
        WCHAR *lpszPassword; DWORD dwPasswordLength;
        WCHAR *lpszUrlPath; DWORD dwUrlPathLength;
        WCHAR *lpszExtraInfo; DWORD dwExtraInfoLength;
    };
    auto pCrack = (BOOL (WINAPI *)(const WCHAR *, DWORD, DWORD, UrlCompW_ *))tt_builtin_lookup("winhttp", "WinHttpCrackUrl");
    auto pOpen = (HANDLE (WINAPI *)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD))tt_builtin_lookup("winhttp", "WinHttpOpen");
    auto pConn = (HANDLE (WINAPI *)(HANDLE, const WCHAR *, WORD, DWORD))tt_builtin_lookup("winhttp", "WinHttpConnect");
    auto pReq = (HANDLE (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD))tt_builtin_lookup("winhttp", "WinHttpOpenRequest");
    auto pSend = (BOOL (WINAPI *)(HANDLE, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR))tt_builtin_lookup("winhttp", "WinHttpSendRequest");
    auto pRecv = (BOOL (WINAPI *)(HANDLE, void *))tt_builtin_lookup("winhttp", "WinHttpReceiveResponse");
    auto pQry = (BOOL (WINAPI *)(HANDLE, DWORD, const WCHAR *, void *, DWORD *, DWORD *))tt_builtin_lookup("winhttp", "WinHttpQueryHeaders");
    auto pRead = (BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *))tt_builtin_lookup("winhttp", "WinHttpReadData");
    auto pClose = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("winhttp", "WinHttpCloseHandle");
    if (!pCrack || !pOpen || !pConn || !pReq || !pSend || !pRecv || !pRead || !pClose) return E_FAIL;

    size_t ucap = 0;
    if (url.size() >= UINT32_MAX || !tt::checked_add(url.size(), (size_t)1, &ucap)) return E_OUTOFMEMORY;
    std::vector<WCHAR> host, path;
    if (!tt::try_vec_grow(host, ucap) || !tt::try_vec_grow(path, ucap)) return E_OUTOFMEMORY;
    host.assign(ucap, 0);
    path.assign(ucap, 0);
    UrlCompW_ uc{};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host.data(); uc.dwHostNameLength = (DWORD)ucap;
    uc.lpszUrlPath = path.data();  uc.dwUrlPathLength = (DWORD)ucap;
    if (!pCrack((const WCHAR *)url.c_str(), (DWORD)url.size(), 0, &uc))
        return hr_from_win32(tt_get_last_error() ? tt_get_last_error() : 87);

    HANDLE hs = pOpen((const WCHAR *)u"Titania/1.0", 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */, nullptr, nullptr, 0);
    if (!hs) return hr_from_win32(tt_get_last_error() ? tt_get_last_error() : 12002);
    HANDLE hc = pConn(hs, host.data(), uc.nPort, 0);
    HANDLE hrq = hc ? pReq(hc, (const WCHAR *)u"GET", path[0] ? path.data() : (const WCHAR *)u"/", nullptr, nullptr, nullptr,
                           uc.nScheme == 2 /* INTERNET_SCHEME_HTTPS */ ? 0x00800000u : 0u) : nullptr;
    HRESULT ret = E_FAIL;
    if (hrq && pSend(hrq, nullptr, 0, nullptr, 0, 0, 0) && pRecv(hrq, nullptr)) {
        DWORD status = 0, st_sz = sizeof(status);
        if (pQry && pQry(hrq, 19u | 0x20000000u /* WINHTTP_QUERY_STATUS_CODE | NUMBER */, nullptr, &status, &st_sz, nullptr) &&
            (status < 200 || status >= 300)) {
            ret = hr_from_win32(2 /* ERROR_FILE_NOT_FOUND */);
        } else {
            if (pQry) {
                WCHAR ctbuf[128] = {};
                DWORD ctsz = sizeof(ctbuf);
                if (pQry(hrq, 1u /* WINHTTP_QUERY_CONTENT_TYPE */, nullptr, ctbuf, &ctsz, nullptr) && ctbuf[0]) {
                    std::u16string raw_ct((const char16_t *)ctbuf);
                    size_t semi = raw_ct.find(u';');
                    if (semi != std::u16string::npos) raw_ct.resize(semi);
                    if (!raw_ct.empty()) out_ct = std::move(raw_ct);
                }
            }
            auto create_hglob = (HRESULT (WINAPI *)(HANDLE, BOOL, tt::IUnknown **))tt_builtin_lookup("ole32", "CreateStreamOnHGlobal");
            auto create_ras = (HRESULT (WINAPI *)(tt::IUnknown *, int, const GUID *, void **))tt_builtin_lookup("shcore", "CreateRandomAccessStreamOverStream");
            tt::IUnknown *stm = nullptr;
            if (create_hglob && create_ras && SUCCEEDED(create_hglob(nullptr, TRUE, &stm)) && stm) {
                auto *srw = static_cast<IStmRW_ws *>(stm);
                std::unique_ptr<uint8_t[]> buf(new (std::nothrow) uint8_t[16384]);
                ret = buf ? S_OK : E_OUTOFMEMORY;
                while (SUCCEEDED(ret)) {
                    DWORD got = 0;
                    if (!pRead(hrq, buf.get(), 16384, &got)) { ret = hr_from_win32(tt_get_last_error() ? tt_get_last_error() : 12002); break; }
                    if (got == 0) break;
                    ULONG wr = 0;
                    ret = srw->Write(buf.get(), got, &wr);
                }
                if (SUCCEEDED(ret)) {
                    uint64_t npos = 0;
                    srw->Seek(0, 0 /* STREAM_SEEK_SET */, &npos);
                    ret = create_ras(stm, 0, &IID_IRandomAccessStream, (void **)out_ras);
                }
                stm->Release();
            }
        }
    } else {
        DWORD e = tt_get_last_error();
        ret = hr_from_win32(e ? e : 12002);
    }
    if (hrq) pClose(hrq);
    if (hc) pClose(hc);
    pClose(hs);
    return ret;
}

struct RandomAccessStreamRefObj final : IRandomAccessStreamReference_ {
    std::atomic<ULONG> ref{1};
    IRandomAccessStream_ *stream = nullptr;
    std::u16string file_path;
    std::u16string http_url;
    std::u16string content_type;
    HRESULT deferred_err = S_OK;

    /* Adopts caller's ref on s */
    RandomAccessStreamRefObj(IRandomAccessStream_ *s, std::u16string ct)
        : stream(s), content_type(std::move(ct)) {}
    RandomAccessStreamRefObj(std::u16string path, std::u16string ct, HRESULT err = S_OK, std::u16string url = {})
        : file_path(std::move(path)), http_url(std::move(url)), content_type(std::move(ct)), deferred_err(err) {}
    ~RandomAccessStreamRefObj() { tt::com_release_safe(stream); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == IID_IRandomAccessStreamReference) {
            AddRef();
            *out = static_cast<IRandomAccessStreamReference_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override
    {
        ULONG r = --ref;
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override
    {
        return ws_get_iids(c, iids, { &IID_IRandomAccessStreamReference });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return tt_hstring_create(u"Windows.Storage.Streams.RandomAccessStreamReference", n);
    }
    HRESULT WINAPI GetTrustLevel(int *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER;
        *l = 0;
        return S_OK;
    }
    HRESULT WINAPI OpenReadAsync(IAsyncOpRasWithCT_ **op) override
    {
        if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
        *op = nullptr;
        if (FAILED(deferred_err)) {
            auto *res_op = new (std::nothrow) CompletedOpenReadOp(nullptr, deferred_err);
            if (!res_op) return E_OUTOFMEMORY;
            IAsyncOpRasWithCT_ *out_op = res_op;
            if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res_op->Release(); return E_POINTER; }
            return S_OK;
        }
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IRandomAccessStream_ *opened = nullptr;
        if (stream) {
            HRESULT hr = E_FAIL;
            if (tt_probe_com_slots(stream, { 12 }, false)) {
                tt::AppCall app;
                hr = stream->CloneStream(&opened);
            }
            if (FAILED(hr) || !opened) {
                if (!tt::com_addref_safe(stream)) return E_FAIL;
                opened = stream;
            }
            refs.hold(opened, [](void *x) { tt::com_release_safe(static_cast<IRandomAccessStream_ *>(x)); });
        } else if (!file_path.empty()) {
            auto create_on_file = (HRESULT (WINAPI *)(const WCHAR *, DWORD, const GUID *, void **))
                tt_builtin_lookup("shcore", "CreateRandomAccessStreamOnFile");
            if (!create_on_file) {
                auto *res_op = new (std::nothrow) CompletedOpenReadOp(nullptr, E_FAIL);
                if (!res_op) return E_OUTOFMEMORY;
                IAsyncOpRasWithCT_ *out_op = res_op;
                if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res_op->Release(); return E_POINTER; }
                return S_OK;
            }
            HRESULT hr = create_on_file((const WCHAR *)file_path.c_str(), 0 /* FileAccessMode_Read */,
                                        &IID_IRandomAccessStream, (void **)&opened);
            if (FAILED(hr) || !opened) {
                auto *res_op = new (std::nothrow) CompletedOpenReadOp(nullptr, FAILED(hr) ? hr : E_FAIL);
                if (!res_op) return E_OUTOFMEMORY;
                IAsyncOpRasWithCT_ *out_op = res_op;
                if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res_op->Release(); return E_POINTER; }
                return S_OK;
            }
            refs.hold(opened, [](void *x) { tt::com_release_safe(static_cast<IRandomAccessStream_ *>(x)); });
        } else if (!http_url.empty()) {
            WsUnwindBox<std::u16string> fetched_ct;
            if (!fetched_ct) return E_OUTOFMEMORY;
            HRESULT hr = ws_http_fetch_to_ras(http_url, &opened, *fetched_ct);
            if (FAILED(hr) || !opened) {
                auto *res_op = new (std::nothrow) CompletedOpenReadOp(nullptr, FAILED(hr) ? hr : E_FAIL);
                if (!res_op) return E_OUTOFMEMORY;
                IAsyncOpRasWithCT_ *out_op = res_op;
                if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res_op->Release(); return E_POINTER; }
                return S_OK;
            }
            refs.hold(opened, [](void *x) { tt::com_release_safe(static_cast<IRandomAccessStream_ *>(x)); });
            auto *wrapped = RasWithContentTypeObj::create(opened, *fetched_ct);
            if (!wrapped) return E_OUTOFMEMORY;
            refs.hold(wrapped);
            refs.undo(opened);
            auto *res_op = new (std::nothrow) CompletedOpenReadOp(wrapped);
            if (!res_op) return E_OUTOFMEMORY;
            IAsyncOpRasWithCT_ *out_op = res_op;
            if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res_op->Release(); return E_POINTER; }
            return S_OK;
        } else {
            return E_FAIL;
        }
        auto *wrapped = RasWithContentTypeObj::create(opened, content_type);
        if (!wrapped) return E_OUTOFMEMORY;
        refs.hold(wrapped);
        refs.undo(opened);
        auto *res_op = new (std::nothrow) CompletedOpenReadOp(wrapped);
        if (!res_op) return E_OUTOFMEMORY;
        IAsyncOpRasWithCT_ *out_op = res_op;
        if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) {
            res_op->Release();
            return E_POINTER;
        }
        return S_OK;
    }
};

/* Activation factory for Windows.Storage.Streams.InMemoryRandomAccessStream */
struct InMemoryRasFactory final : tt::IActivationFactory {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IActivationFactory) {   /* not agile on Windows */
            *out = static_cast<tt::IActivationFactory *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return ws_get_iids(c, iids, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return tt_winrt_factory_class_name(n);
    }
    HRESULT WINAPI GetTrustLevel(int *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER;
        *l = 0;
        return S_OK;
    }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        auto create_hglob = (HRESULT (WINAPI *)(HANDLE, BOOL, tt::IUnknown **))tt_builtin_lookup("ole32", "CreateStreamOnHGlobal");
        auto create_ras = (HRESULT (WINAPI *)(tt::IUnknown *, int, const GUID *, void **))tt_builtin_lookup("shcore", "CreateRandomAccessStreamOverStream");
        if (!create_hglob || !create_ras) return E_FAIL;
        tt::IUnknown *stm = nullptr;
        HRESULT hr = create_hglob(nullptr, TRUE, &stm);
        if (FAILED(hr) || !stm) return FAILED(hr) ? hr : E_OUTOFMEMORY;
        IRandomAccessStream_ *inner_ras = nullptr;
        hr = create_ras(stm, 0 /* BSOS_DEFAULT */, &IID_IRandomAccessStream, (void **)&inner_ras);
        stm->Release();
        if (FAILED(hr) || !inner_ras) return FAILED(hr) ? hr : E_OUTOFMEMORY;
        *out = new (std::nothrow) InMemoryRasObj(inner_ras);
        inner_ras->Release();
        return *out ? S_OK : E_OUTOFMEMORY;
    }
};

/* Activation factory + statics for Windows.Storage.Streams.RandomAccessStreamReference */
struct RasRefFactory final : tt::IActivationFactory {
    struct StaticsTearOff final : IRandomAccessStreamReferenceStatics_ {
        RasRefFactory *p;
        explicit StaticsTearOff(RasRefFactory *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI CreateFromFile(tt::IInspectable *file, IRandomAccessStreamReference_ **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            if (!file) return E_INVALIDARG;
            if (!tt_probe_com_iface(file, 3, true)) return E_POINTER;
            /* Extract path via IStorageItem::get_Path (vtable slot 12) */
            IStorageItemPath_ws *si = nullptr;
            HRESULT hr = E_NOINTERFACE;
            GUID giid = IID_IStorageItem_;
            { tt::AppCall app; hr = file->QueryInterface(giid, (void **)&si); }
            if (FAILED(hr) || !si) return E_INVALIDARG;
            HSTRING hp = nullptr;
            if (tt_probe_com_iface(si, 13, true)) {
                tt::UnwindUndo si_undo(si, [](void *p) { tt::com_release_safe(static_cast<IStorageItemPath_ws *>(p)); });
                { tt::AppCall app; hr = si->get_Path(&hp); }
                si_undo.end();
                tt::com_release_safe(si);
            } else {
                tt::com_release_safe(si);
                hr = E_INVALIDARG;
            }
            if (FAILED(hr) || !hp) return E_INVALIDARG;
            uint32_t len = 0;
            const WCHAR *buf = tt_hstring_buffer(hp, &len);
            std::u16string path;
            if (buf && len) path.assign((const char16_t *)buf, len);
            auto del = (HRESULT (WINAPI *)(HSTRING))tt_builtin_lookup("combase", "WindowsDeleteString");
            if (del) del(hp);
            if (path.empty()) return E_INVALIDARG;
            std::u16string ct = ws_content_type_for_path(path);
            auto *obj = new (std::nothrow) RandomAccessStreamRefObj(std::move(path), std::move(ct));
            if (!obj) return E_OUTOFMEMORY;
            IRandomAccessStreamReference_ *out_ref = obj;
            if (!tt_probe_poke_copy(out, &out_ref, sizeof(out_ref))) { obj->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI CreateFromUri(tt::IInspectable *uri, IRandomAccessStreamReference_ **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            if (!uri) return E_INVALIDARG;
            if (!tt_probe_com_iface(uri, 3, true)) return E_POINTER;
            IUriRuntimeClass_ws *u = nullptr;
            HRESULT hr = E_NOINTERFACE;
            GUID giid = IID_IUriRuntimeClass_ws;
            { tt::AppCall app; hr = uri->QueryInterface(giid, (void **)&u); }
            if (FAILED(hr) || !u) return E_INVALIDARG;
            HSTRING hu = nullptr;
            if (tt_probe_com_iface(u, 7, true)) {
                tt::UnwindUndo u_undo(u, [](void *p) { tt::com_release_safe(static_cast<IUriRuntimeClass_ws *>(p)); });
                { tt::AppCall app; hr = u->get_AbsoluteUri(&hu); }
                u_undo.end();
                tt::com_release_safe(u);
            } else {
                tt::com_release_safe(u);
                hr = E_INVALIDARG;
            }
            if (FAILED(hr) || !hu) return E_INVALIDARG;
            uint32_t len = 0;
            const WCHAR *buf = tt_hstring_buffer(hu, &len);
            std::u16string raw;
            if (buf && len) raw.assign((const char16_t *)buf, len);
            auto del = (HRESULT (WINAPI *)(HSTRING))tt_builtin_lookup("combase", "WindowsDeleteString");
            if (del) del(hu);
            if (raw.empty()) return E_INVALIDARG;
            std::u16string win_path;
            bool is_file = false;
            RandomAccessStreamRefObj *obj = nullptr;
            std::u16string lo;
            for (char16_t c : raw) lo.push_back((c >= u'A' && c <= u'Z') ? (char16_t)(c + 32) : c);
            if (tt_file_url_to_win_path(raw, &win_path, nullptr, &is_file) && is_file && !win_path.empty()) {
                std::u16string ct = ws_content_type_for_path(win_path);
                obj = new (std::nothrow) RandomAccessStreamRefObj(std::move(win_path), std::move(ct));
            } else if (resolve_app_uri(raw, win_path)) {
                std::u16string ct = ws_content_type_for_path(win_path);
                obj = new (std::nothrow) RandomAccessStreamRefObj(std::move(win_path), std::move(ct));
            } else if (lo.rfind(u"http://", 0) == 0 || lo.rfind(u"https://", 0) == 0) {
                obj = new (std::nothrow) RandomAccessStreamRefObj(std::u16string(), u"application/octet-stream", S_OK, std::move(raw));
            } else {
                obj = new (std::nothrow) RandomAccessStreamRefObj(std::u16string(), u"application/octet-stream",
                                                                  hr_from_win32(50 /* ERROR_NOT_SUPPORTED */));
            }
            if (!obj) return E_OUTOFMEMORY;
            IRandomAccessStreamReference_ *out_ref = obj;
            if (!tt_probe_poke_copy(out, &out_ref, sizeof(out_ref))) { obj->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI CreateFromStream(IRandomAccessStream_ *stream, IRandomAccessStreamReference_ **out) override
        {
            /* Win11 26100 (run18/p27_sweep269:58-63, W19-82): zero *out first (faults on NULL/bad out),
             * NULL stream -> E_POINTER, unreadable stream -> C0000005, non-IRandomAccessStream -> E_NOINTERFACE. */
            IRandomAccessStreamReference_ *zero = nullptr;
            while (__builtin_expect(!tt_probe_poke_copy(out, &zero, sizeof(zero)), 0)) tt_raise_guest_fault(true);
            if (!stream) return E_POINTER;
            void *vtbl = nullptr;
            while (__builtin_expect(!tt_probe_peek_copy(&vtbl, stream, sizeof(vtbl)), 0)) tt_raise_guest_fault(false);
            void *qi_fn = nullptr;
            while (__builtin_expect(!tt_probe_peek_copy(&qi_fn, vtbl, sizeof(qi_fn)), 0)) tt_raise_guest_fault(false);
            if (!tt_code_callable(qi_fn)) tt_raise_av(false, qi_fn);
            IRandomAccessStream_ *ras = nullptr;
            HRESULT hr = E_NOINTERFACE;
            GUID giid = IID_IRandomAccessStream;
            { tt::AppCall app; hr = stream->QueryInterface(giid, (void **)&ras); }
            if (FAILED(hr)) return hr;
            if (!ras) return E_NOINTERFACE;
            auto *obj = new (std::nothrow) RandomAccessStreamRefObj(ras, u"application/octet-stream");
            if (!obj) { tt::com_release_safe(ras); return E_OUTOFMEMORY; }
            IRandomAccessStreamReference_ *out_ref = obj;
            if (!tt_probe_poke_copy(out, &out_ref, sizeof(out_ref))) {
                obj->Release();
                tt_raise_guest_fault(true);
                return E_POINTER;
            }
            return S_OK;
        }
    };

    std::atomic<ULONG> ref{1};
    StaticsTearOff statics{this};

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == IID_IActivationFactory) {
            AddRef();
            *out = static_cast<tt::IActivationFactory *>(this);
            return S_OK;
        }
        if (*piid == IID_IRandomAccessStreamReferenceStatics) {
            AddRef();
            *out = static_cast<IRandomAccessStreamReferenceStatics_ *>(&statics);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        ULONG r = ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override
    {
        return ws_get_iids(c, iids, { &IID_IActivationFactory, &IID_IRandomAccessStreamReferenceStatics });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return tt_winrt_factory_class_name(n);
    }
    HRESULT WINAPI GetTrustLevel(int *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER;
        *l = 0;
        return S_OK;
    }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
        return (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */;
    }
};

static InMemoryRasFactory g_inmem_ras_factory;

static HRESULT get_inmem_ras_factory(const GUID &iid, void **out) { return g_inmem_ras_factory.QueryInterface(iid, out); }
static HRESULT get_ras_ref_factory(const GUID &iid, void **out)
{
    auto *f = new (std::nothrow) RasRefFactory();
    if (!f) { if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}

/* Bidirectional KNOWNFOLDERID <-> CSIDL map for SHKnownFolderFromCSIDL / SHKnownFolderToCSIDL */
struct KfCsidlEntry {
    int csidl;
    GUID id;
};
static const KfCsidlEntry kKfCsidlMap[] = {
    { 0x00, { 0xB4BFCC3A, 0xDB2C, 0x424C, { 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41 } } }, /* Desktop */
    { 0x10, { 0xB4BFCC3A, 0xDB2C, 0x424C, { 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41 } } }, /* DesktopDirectory */
    { 0x05, { 0xFDD39AD0, 0x238F, 0x46AF, { 0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7 } } }, /* Documents */
    { 0x1A, { 0x3EB685DB, 0x65F9, 0x4CF6, { 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D } } }, /* RoamingAppData */
    { 0x1C, { 0xF1B32785, 0x6FBA, 0x4FCF, { 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91 } } }, /* LocalAppData */
    { 0x23, { 0x62AB5D82, 0xFDC1, 0x4DC3, { 0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97 } } }, /* ProgramData */
    { 0x24, { 0xF38BF404, 0x1D43, 0x42F2, { 0x93, 0x05, 0x67, 0xDE, 0x0B, 0x28, 0xFC, 0x23 } } }, /* Windows */
    { 0x25, { 0x1AC14E77, 0x02E7, 0x4E5D, { 0xB7, 0x44, 0x2E, 0xB1, 0xAE, 0x51, 0x98, 0xB7 } } }, /* System */
    { 0x26, { 0x905E63B6, 0xC1BF, 0x494E, { 0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A } } }, /* ProgramFiles */
    { 0x27, { 0x33E28130, 0x4E1E, 0x4676, { 0x83, 0x5A, 0x98, 0x39, 0x5C, 0x3B, 0xC3, 0xBB } } }, /* Pictures */
    { 0x28, { 0x5E6C858F, 0x0E22, 0x4760, { 0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73 } } }, /* Profile */
    { 0x29, { 0xD65231B0, 0xB2F1, 0x4857, { 0xA4, 0xCE, 0xA8, 0xE7, 0xC6, 0xEA, 0x7D, 0x27 } } }, /* SystemX86 */
    { 0x2A, { 0x7C5A40EF, 0xA0FB, 0x4BFC, { 0x87, 0x4A, 0xC0, 0xF2, 0xE0, 0xB9, 0xFA, 0x8E } } }, /* ProgramFilesX86 */
    { 0x2B, { 0xF7F1ED05, 0x9F6D, 0x47A2, { 0xAA, 0xAE, 0x29, 0xD3, 0x17, 0xC6, 0xF0, 0x66 } } }, /* ProgramFilesCommon */
    { 0x2C, { 0xDE974D24, 0xD9C6, 0x4D3E, { 0xBF, 0x91, 0xF4, 0x45, 0x51, 0x20, 0xB9, 0x17 } } }, /* ProgramFilesCommonX86 */
    { 0x0D, { 0x4BD8D571, 0x6D19, 0x48D3, { 0xBE, 0x97, 0x42, 0x22, 0x20, 0x08, 0x0E, 0x43 } } }, /* Music */
    { 0x0E, { 0x18989B1D, 0x99B5, 0x455B, { 0x84, 0x1C, 0xAB, 0x7C, 0x74, 0xE4, 0xDD, 0xFC } } }, /* Videos */
    { 0x14, { 0xFD228CB7, 0xAE11, 0x4AE3, { 0x86, 0x4C, 0x16, 0xF3, 0x91, 0x0A, 0xB8, 0xFE } } }, /* Fonts */
    { 0x06, { 0x1777F761, 0x68AD, 0x4D8A, { 0x87, 0xBD, 0x30, 0xB7, 0x59, 0xFA, 0x33, 0xDD } } }, /* Favorites */
    { 0x0B, { 0x625B53C3, 0xAB48, 0x4EC1, { 0xBA, 0x1F, 0xA1, 0xEF, 0x41, 0x46, 0xFC, 0x19 } } }, /* StartMenu */
    { 0x02, { 0xA77F5D77, 0x2E2B, 0x44C3, { 0xA6, 0xA2, 0xAB, 0xA6, 0x01, 0x05, 0x4A, 0x51 } } }, /* Programs */
    { 0x07, { 0xB97D20BB, 0xF46A, 0x4C97, { 0xBA, 0x10, 0x5E, 0x36, 0x08, 0x43, 0x08, 0x54 } } }, /* Startup */
    { 0x19, { 0xC4AA340D, 0xF20F, 0x4863, { 0xAF, 0xEF, 0xF8, 0x7E, 0xF2, 0xE6, 0xBA, 0x25 } } }, /* PublicDesktop */
    { 0x2E, { 0xED4824AF, 0xDCE4, 0x45A8, { 0x81, 0xE2, 0xFC, 0x79, 0x65, 0x08, 0x36, 0x34 } } }, /* PublicDocuments */
};

static std::atomic<int32_t> g_scn_suspend_count{0};
static thread_local DWORD g_ws_thread_flags = 0;

/* Standard Shell / Storage GUIDs used across windows.storage exports */
TT_GUID(IID_IShellItem_,                  0x43826d1e, 0xe718, 0x42ee, 0xbc,0x55, 0xa1,0xe2,0x61,0xc3,0x7b,0xfe);
TT_GUID(IID_IShellItemArray_,             0xb63ea76d, 0x1f85, 0x456f, 0xa1,0x9c, 0x48,0x15,0x9e,0xfa,0x85,0x8b);
TT_GUID(IID_IEnumShellItems_,             0x70629033, 0xe363, 0x4a28, 0xa5,0x67, 0x0d,0xb7,0x80,0x06,0xe6,0xd7);
TT_GUID(IID_IShellFolder_,                0x000214e6, 0x0000, 0x0000, 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IEnumIDList_,                 0x000214f2, 0x0000, 0x0000, 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IShellLinkW_,                 0x000214f9, 0x0000, 0x0000, 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IObjectArray_,                0x92ca9dcd, 0x5622, 0x4bba, 0xa8,0x05, 0x5e,0x9f,0x54,0x1b,0xd8,0xc9);
TT_GUID(IID_IObjectCollection_,           0x5632b1a4, 0xe38a, 0x400a, 0x92,0x8a, 0xd4,0xcd,0x63,0x23,0x02,0x95);
TT_GUID(IID_IPropertyStore_,              0x886d8eeb, 0x8cf2, 0x4446, 0x8d,0x02, 0xcd,0xba,0x1d,0xbd,0xcf,0x99);
TT_GUID(IID_ISortColumnArray_,            0x6dfc60fb, 0xf2e9, 0x459b, 0xbe,0xb5, 0x28,0x8f,0x1a,0x7c,0x7d,0x54);
TT_GUID(IID_IStorageItemAccessList_,      0x2caff6ad, 0xde90, 0x47f5, 0xb2,0xc3, 0xdd,0x36,0xc9,0xfd,0xd4,0x53);
TT_GUID(IID_IRunnableTask_,               0x85788d00, 0x6807, 0x11d0, 0xb8,0x10, 0x00,0xc0,0x4f,0xd7,0x06,0xec);
TT_GUID(CLSID_ShellDesktop_,              0x00021400, 0x0000, 0x0000, 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(CLSID_ShellLink_,                 0x00021401, 0x0000, 0x0000, 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(CLSID_ShellItem_,                 0x9ac9fbe1, 0xe0a2, 0x4ad6, 0xb4,0xee, 0xe2,0x12,0x01,0x3e,0xa9,0x17);
TT_GUID(CLSID_EnumerableObjectCollection_,0x2d3468c1, 0x36a7, 0x43b6, 0xac,0x24, 0xd3,0xf0,0x2f,0xd9,0x60,0x7a);
TT_GUID(CLSID_MruLongList_,               0x53bd6b4e, 0x3780, 0x4693, 0xaf,0xc3, 0x71,0x61,0xc2,0xf3,0xee,0x9c);
TT_GUID(CLSID_FileOperation_,             0x3ad05575, 0x8857, 0x4850, 0x92,0x77, 0x11,0xb8,0x5b,0xdb,0x8e,0x09);
TT_GUID(CLSID_InMemoryPropertyStore_,     0x9a02e012, 0x6303, 0x4e1e, 0xb9,0xa1, 0x63,0x0f,0x80,0x25,0x92,0xc5);

static constexpr HRESULT CLASS_E_NOAGGREGATION_ = (HRESULT)0x80040110u;

static inline bool read_wstr(const WCHAR *s, std::u16string &out, size_t max_len = 32767)
{
    return tt_read_guest_wstr(s, out, max_len + 1);
}

static inline std::u16string lower_u16(const std::u16string &s)
{
    return tt_u16_ascii_lower(s);
}

static inline WCHAR *cotask_dup(const std::u16string &s)
{
    size_t bytes = (s.size() + 1) * sizeof(WCHAR);
    WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc(bytes);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

static inline void cotask_free(void *p)
{
    if (p) tt_CoTaskMemFree(p);
}

static HRESULT ws_cocreate(const GUID &clsid, tt::IUnknown *outer, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    if (outer && *riid != IID_IUnknown) return CLASS_E_NOAGGREGATION_;
    auto fn = (HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **))tt_builtin_lookup("ole32", "CoCreateInstance");
    if (!fn) return E_FAIL;
    return fn(&clsid, outer, 1 /* CLSCTX_INPROC_SERVER */, riid, ppv);
}

struct IShellItem_ws : tt::IUnknown {
    virtual HRESULT WINAPI BindToHandler(void *pbc, const GUID *bhid, const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetParent(IShellItem_ws **ppsi) = 0;
    virtual HRESULT WINAPI GetDisplayName(DWORD sigdnName, WCHAR **ppszName) = 0;
    virtual HRESULT WINAPI GetAttributes(ULONG sfgaoMask, ULONG *psfgaoAttribs) = 0;
    virtual HRESULT WINAPI Compare(IShellItem_ws *psi, DWORD hint, int *piOrder) = 0;
};

struct IShellItemArray_ws : tt::IUnknown {
    virtual HRESULT WINAPI BindToHandler(void *pbc, const GUID *bhid, const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetPropertyStore(DWORD flags, const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetPropertyDescriptionList(const void *keyType, const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetAttributes(DWORD attribFlags, ULONG sfgaoMask, ULONG *psfgaoAttribs) = 0;
    virtual HRESULT WINAPI GetCount(DWORD *pdwNumItems) = 0;
    virtual HRESULT WINAPI GetItemAt(DWORD dwIndex, IShellItem_ws **ppsi) = 0;
    virtual HRESULT WINAPI EnumItems(void **ppenum) = 0;
};

struct IObjectArray_ws : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(UINT *pcObjects) = 0;
    virtual HRESULT WINAPI GetAt(UINT uiIndex, const GUID &riid, void **ppv) = 0;
};

struct IEnumIDList_ws : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, void **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset(void) = 0;
    virtual HRESULT WINAPI Clone(IEnumIDList_ws **ppenum) = 0;
};

struct IEnumShellItems_ws : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, IShellItem_ws **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset(void) = 0;
    virtual HRESULT WINAPI Clone(IEnumShellItems_ws **ppenum) = 0;
};

struct IShellLinkW_ws : tt::IUnknown {
    virtual HRESULT WINAPI GetPath(WCHAR *pszFile, int cch, void *pfd, DWORD fFlags) = 0;
    virtual HRESULT WINAPI GetIDList(void **ppidl) = 0;
    virtual HRESULT WINAPI SetIDList(const void *pidl) = 0;
    virtual HRESULT WINAPI GetDescription(WCHAR *pszName, int cch) = 0;
    virtual HRESULT WINAPI SetDescription(const WCHAR *pszName) = 0;
    virtual HRESULT WINAPI GetWorkingDirectory(WCHAR *pszDir, int cch) = 0;
    virtual HRESULT WINAPI SetWorkingDirectory(const WCHAR *pszDir) = 0;
    virtual HRESULT WINAPI GetArguments(WCHAR *pszArgs, int cch) = 0;
    virtual HRESULT WINAPI SetArguments(const WCHAR *pszArgs) = 0;
    virtual HRESULT WINAPI GetHotkey(WORD *pwHotkey) = 0;
    virtual HRESULT WINAPI SetHotkey(WORD wHotkey) = 0;
    virtual HRESULT WINAPI GetShowCmd(int *piShowCmd) = 0;
    virtual HRESULT WINAPI SetShowCmd(int iShowCmd) = 0;
    virtual HRESULT WINAPI GetIconLocation(WCHAR *pszIconPath, int cch, int *piIcon) = 0;
    virtual HRESULT WINAPI SetIconLocation(const WCHAR *pszIconPath, int iIcon) = 0;
    virtual HRESULT WINAPI SetRelativePath(const WCHAR *pszPathRel, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI Resolve(HWND hwnd, DWORD fFlags) = 0;
    virtual HRESULT WINAPI SetPath(const WCHAR *pszFile) = 0;
};

struct PROPERTYKEY_ws { GUID fmtid; DWORD pid; };
struct SORTCOLUMN_ws { PROPERTYKEY_ws propkey; int direction; };

struct IPropertyStore_ws : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(DWORD *cProps) = 0;
    virtual HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY_ws *pkey) = 0;
    virtual HRESULT WINAPI GetValue(const PROPERTYKEY_ws *key, void *pv) = 0;
    virtual HRESULT WINAPI SetValue(const PROPERTYKEY_ws *key, const void *propvar) = 0;
    virtual HRESULT WINAPI Commit(void) = 0;
};

struct ISortColumnArray_ws : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(UINT *columnCount) = 0;
    virtual HRESULT WINAPI GetAt(UINT index, SORTCOLUMN_ws *sortColumn) = 0;
    virtual HRESULT WINAPI GetSortType(int *type) = 0;
};

struct IStorageStreamTransaction_ws : tt::IInspectable {
    virtual HRESULT WINAPI get_Stream(IRandomAccessStream_ **value) = 0;
    virtual HRESULT WINAPI CommitAsync(tt::IInspectable **operation) = 0;
};

struct IStorageFolder_ws;

struct IStorageFile_ws : tt::IInspectable {
    virtual HRESULT WINAPI get_FileType(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_ContentType(HSTRING *value) = 0;
    virtual HRESULT WINAPI OpenAsync(int32_t accessMode, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI OpenTransactedWriteAsync(tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI CopyOverloadDefaultNameAndOptions(IStorageFolder_ws *dst, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI CopyOverloadDefaultOptions(IStorageFolder_ws *dst, HSTRING newName, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI CopyOverload(IStorageFolder_ws *dst, HSTRING newName, int32_t option, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI CopyAndReplaceAsync(IStorageFile_ws *dst, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI MoveOverloadDefaultNameAndOptions(IStorageFolder_ws *dst, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI MoveOverloadDefaultOptions(IStorageFolder_ws *dst, HSTRING newName, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI MoveOverload(IStorageFolder_ws *dst, HSTRING newName, int32_t option, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI MoveAndReplaceAsync(IStorageFile_ws *dst, tt::IInspectable **op) = 0;
};

struct IStorageFolder_ws : tt::IInspectable {
    virtual HRESULT WINAPI CreateFileAsyncOverloadDefaultOptions(HSTRING name, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI CreateFileAsync(HSTRING name, int32_t option, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI CreateFolderAsyncOverloadDefaultOptions(HSTRING name, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI CreateFolderAsync(HSTRING name, int32_t option, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetFileAsync(HSTRING name, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetFolderAsync(HSTRING name, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetItemAsync(HSTRING name, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetFilesAsync(tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetFoldersAsync(tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetItemsAsync(tt::IInspectable **op) = 0;
};

struct IIterator_Inspectable_ws : tt::IInspectable {
    virtual HRESULT WINAPI get_Current(tt::IInspectable **current) = 0;
    virtual HRESULT WINAPI get_HasCurrent(uint8_t *hasCurrent) = 0;
    virtual HRESULT WINAPI MoveNext(uint8_t *hasCurrent) = 0;
    virtual HRESULT WINAPI GetMany(uint32_t cap, tt::IInspectable **items, uint32_t *actual) = 0;
};

struct IIterable_Inspectable_ws : tt::IInspectable {
    virtual HRESULT WINAPI First(IIterator_Inspectable_ws **first) = 0;
};

struct IVectorView_Inspectable_ws : tt::IInspectable {
    virtual HRESULT WINAPI GetAt(uint32_t index, tt::IInspectable **item) = 0;
    virtual HRESULT WINAPI get_Size(uint32_t *size) = 0;
    virtual HRESULT WINAPI IndexOf(tt::IInspectable *value, uint32_t *index, uint8_t *found) = 0;
    virtual HRESULT WINAPI GetMany(uint32_t startIndex, uint32_t cap, tt::IInspectable **items, uint32_t *actual) = 0;
};

struct IStorageItem_ws : tt::IInspectable {
    virtual HRESULT WINAPI RenameAsyncOverloadDefaultOptions(HSTRING desiredName, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI RenameAsync(HSTRING desiredName, int option, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI DeleteAsyncOverloadDefaultOptions(tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI DeleteAsync(int option, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetBasicPropertiesAsync(tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI get_Name(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_Path(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_Attributes(DWORD *value) = 0;
    virtual HRESULT WINAPI get_DateCreated(int64_t *value) = 0;
    virtual HRESULT WINAPI IsOfType(int type, uint8_t *value) = 0;
};

struct IStorageItemAccessList_ws : tt::IInspectable {
    virtual HRESULT WINAPI AddOverloadDefaultMetadata(IStorageItem_ws *file, HSTRING *token) = 0;
    virtual HRESULT WINAPI Add(IStorageItem_ws *file, HSTRING metadata, HSTRING *token) = 0;
    virtual HRESULT WINAPI AddOrReplaceOverloadDefaultMetadata(HSTRING token, IStorageItem_ws *file) = 0;
    virtual HRESULT WINAPI AddOrReplace(HSTRING token, IStorageItem_ws *file, HSTRING metadata) = 0;
    virtual HRESULT WINAPI GetItemAsync(HSTRING token, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetFileAsync(HSTRING token, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetFolderAsync(HSTRING token, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetItemWithOptionsAsync(HSTRING token, DWORD options, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetFileWithOptionsAsync(HSTRING token, DWORD options, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetFolderWithOptionsAsync(HSTRING token, DWORD options, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI Remove(HSTRING token) = 0;
    virtual HRESULT WINAPI ContainsItem(HSTRING token, uint8_t *value) = 0;
    virtual HRESULT WINAPI Clear(void) = 0;
    virtual HRESULT WINAPI CheckAccess(IStorageItem_ws *file, uint8_t *value) = 0;
    virtual HRESULT WINAPI get_Entries(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI get_MaximumItemsAllowed(uint32_t *value) = 0;
};

struct IRunnableTask_ws : tt::IUnknown {
    virtual HRESULT WINAPI Run(void) = 0;
    virtual HRESULT WINAPI Kill(BOOL bWait) = 0;
    virtual HRESULT WINAPI Suspend(void) = 0;
    virtual HRESULT WINAPI Resume(void) = 0;
    virtual ULONG WINAPI IsRunning(void) = 0;
};

static bool ws_extract_storage_item_path(tt::IInspectable *obj, std::u16string &out)
{
    if (!obj || !tt_probe_com_iface(obj, 3, true)) return false;
    IStorageItemPath_ws *si = nullptr;
    HRESULT hr = E_NOINTERFACE;
    GUID giid = IID_IStorageItem_;
    { tt::AppCall app; hr = obj->QueryInterface(giid, (void **)&si); }
    if (FAILED(hr) || !si) return false;
    HSTRING hp = nullptr;
    if (tt_probe_com_iface(si, 13, true)) {
        tt::UnwindUndo si_undo(si, [](void *p) { tt::com_release_safe(static_cast<IStorageItemPath_ws *>(p)); });
        { tt::AppCall app; hr = si->get_Path(&hp); }
        si_undo.end();
        tt::com_release_safe(si);
    } else {
        tt::com_release_safe(si);
        return false;
    }
    if (FAILED(hr) || !hp) return false;
    uint32_t len = 0;
    const WCHAR *buf = tt_hstring_buffer(hp, &len);
    if (buf && len) out.assign((const char16_t *)buf, len);
    auto del = (HRESULT (WINAPI *)(HSTRING))tt_builtin_lookup("combase", "WindowsDeleteString");
    if (del) del(hp);
    return !out.empty();
}

struct StorageStreamTransactionWsObj final : IStorageStreamTransaction_ws {
    struct ClosableTearOff final : IClosable_ {
        StorageStreamTransactionWsObj *p;
        explicit ClosableTearOff(StorageStreamTransactionWsObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI Close() override { p->tx.close(); return S_OK; }
    };
    std::atomic<ULONG> ref{1};
    tt::WinRtTxStream tx;
    ClosableTearOff close_iface{this};

    explicit StorageStreamTransactionWsObj(IRandomAccessStream_ *s) : tx(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == IID_IStorageStreamTransaction_ws) {
            AddRef(); *out = static_cast<IStorageStreamTransaction_ws *>(this); return S_OK;
        }
        if (*piid == IID_IClosable) {
            AddRef(); *out = static_cast<IClosable_ *>(&close_iface); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return ws_get_iids(c, iids, { &IID_IStorageStreamTransaction_ws, &IID_IClosable }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Storage.StorageStreamTransaction", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }
    HRESULT WINAPI get_Stream(IRandomAccessStream_ **value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        *value = nullptr;
        tt::IInspectable *s = tx.borrow();
        if (!s) return (HRESULT)0x80000013u /* RO_E_CLOSED */;
        *value = static_cast<IRandomAccessStream_ *>(s);
        return S_OK;
    }
    HRESULT WINAPI CommitAsync(tt::IInspectable **op) override
    {
        if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
        *op = nullptr;
        if (!tx.flush_committed()) return (HRESULT)0x80000013u /* RO_E_CLOSED */;
        *op = new (std::nothrow) CompletedWsAsyncAction(S_OK);
        return *op ? S_OK : E_OUTOFMEMORY;
    }
};

struct WsInspectableIterObj final : IIterator_Inspectable_ws {
    std::atomic<ULONG> ref{1};
    GUID iid;
    std::vector<tt::IInspectable *> items;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    size_t idx = 0;

    WsInspectableIterObj(const GUID &g, std::vector<tt::IInspectable *> &&retained) : iid(g), items(std::move(retained)) {}
    static WsInspectableIterObj *make(const GUID &g, const std::vector<tt::IInspectable *> &src)
    {
        tt::CallRefs refs;
        tt::BoxVec<tt::IInspectable *> retained;
        if (!retained.v || !tt::try_vec_grow(*retained.v, src.size())) return nullptr;
        for (auto *p : src) {
            if (p) {
                if (!tt::com_addref_safe(p)) return nullptr;
                refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IInspectable *>(q)); });
            }
            retained.v->push_back(p);
        }
        auto *obj = new (std::nothrow) WsInspectableIterObj(g, std::move(*retained.v));
        if (!obj) return nullptr;
        for (auto *p : obj->items) if (p) refs.give(p);
        return obj;
    }
    ~WsInspectableIterObj()
    {
        tt::CallRefs refs;
        for (auto *p : items) if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IInspectable *>(q)); });
        items.clear();
        pthread_mutex_destroy(&mu);
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(riid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject || *piid == iid) {
            AddRef(); *out = static_cast<IIterator_Inspectable_ws *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return ws_get_iids(c, iids, { &iid }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Foundation.Collections.IIterator", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }
    HRESULT WINAPI get_Current(tt::IInspectable **cur) override
    {
        if (!cur || !tt_mem_writable(cur, sizeof(*cur))) return E_POINTER;
        *cur = nullptr;
        tt::UnwindUndo self_undo(static_cast<IIterator_Inspectable_ws *>(this), [](void *p) { static_cast<IIterator_Inspectable_ws *>(p)->Release(); });
        AddRef();
        size_t i = 0;
        { tt::ScopedLock lk(mu); i = idx; }
        HRESULT hr = S_OK;
        if (i >= items.size()) {
            hr = (HRESULT)0x8000000Bu /* E_BOUNDS */;
        } else {
            tt::IInspectable *elem = items[i];
            if (elem) { tt::AppCall app; elem->AddRef(); }
            if (!tt_probe_poke_copy(cur, &elem, sizeof(elem))) {
                if (elem) { tt::AppCall app; elem->Release(); }
                hr = E_POINTER;
            }
        }
        self_undo.end();
        Release();
        return hr;
    }
    HRESULT WINAPI get_HasCurrent(uint8_t *has) override
    {
        if (!has || !tt_mem_writable(has, sizeof(*has))) return E_POINTER;
        uint8_t v = 0;
        { tt::ScopedLock lk(mu); v = idx < items.size() ? 1 : 0; }
        *has = v;
        return S_OK;
    }
    HRESULT WINAPI MoveNext(uint8_t *has) override
    {
        if (!has || !tt_mem_writable(has, sizeof(*has))) return E_POINTER;
        uint8_t v = 0;
        {
            tt::ScopedLock lk(mu);
            if (idx < items.size()) ++idx;
            v = idx < items.size() ? 1 : 0;
        }
        *has = v;
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t cap, tt::IInspectable **out, uint32_t *actual) override
    {
        tt::WinRtSelfPin self_pin(static_cast<IIterator_Inspectable_ws *>(this));
        return tt_winrt_iter_get_many(mu, idx, items, cap, out, actual);
    }
};

struct WsInspectableVecViewObj final : IVectorView_Inspectable_ws {
    struct IterTearOff final : IIterable_Inspectable_ws {
        WsInspectableVecViewObj *p;
        explicit IterTearOff(WsInspectableVecViewObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI First(IIterator_Inspectable_ws **first) override
        {
            if (!first || !tt_mem_writable(first, sizeof(*first))) return E_POINTER;
            *first = nullptr;
            tt::CallRefs self_pin;
            p->AddRef();
            self_pin.hold(static_cast<IVectorView_Inspectable_ws *>(p));
            *first = WsInspectableIterObj::make(p->itor_iid, p->items);
            return *first ? S_OK : E_OUTOFMEMORY;
        }
    };
    std::atomic<ULONG> ref{1};
    GUID vec_iid, iter_iid, itor_iid;
    std::vector<tt::IInspectable *> items;
    IterTearOff iter{this};

    WsInspectableVecViewObj(const GUID &v, const GUID &it, const GUID &itor, std::vector<tt::IInspectable *> src)
        : vec_iid(v), iter_iid(it), itor_iid(itor), items(std::move(src)) {}
    ~WsInspectableVecViewObj()
    {
        tt::CallRefs refs;
        for (auto *p : items) if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IInspectable *>(q)); });
        items.clear();
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(riid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject || *piid == vec_iid) {
            AddRef(); *out = static_cast<IVectorView_Inspectable_ws *>(this); return S_OK;
        }
        if (*piid == iter_iid) { AddRef(); *out = static_cast<IIterable_Inspectable_ws *>(&iter); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return ws_get_iids(c, iids, { &vec_iid, &iter_iid }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Foundation.Collections.IVectorView", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }
    HRESULT WINAPI GetAt(uint32_t index, tt::IInspectable **item) override
    {
        if (!item || !tt_mem_writable(item, sizeof(*item))) return E_POINTER;
        *item = nullptr;
        if (index >= items.size()) return (HRESULT)0x8000000Bu /* E_BOUNDS */;
        tt::UnwindUndo self_undo(static_cast<IVectorView_Inspectable_ws *>(this), [](void *p) { static_cast<IVectorView_Inspectable_ws *>(p)->Release(); });
        AddRef();
        tt::IInspectable *elem = items[index];
        if (elem) { tt::AppCall app; elem->AddRef(); }
        HRESULT hr = S_OK;
        if (!tt_probe_poke_copy(item, &elem, sizeof(elem))) {
            if (elem) { tt::AppCall app; elem->Release(); }
            hr = E_POINTER;
        }
        self_undo.end();
        Release();
        return hr;
    }
    HRESULT WINAPI get_Size(uint32_t *sz) override
    {
        if (!sz || !tt_mem_writable(sz, sizeof(*sz))) return E_POINTER;
        *sz = (uint32_t)items.size();
        return S_OK;
    }
    HRESULT WINAPI IndexOf(tt::IInspectable *val, uint32_t *index, uint8_t *found) override
    {
        if (!index || !tt_mem_writable(index, sizeof(*index)) || !found || !tt_mem_writable(found, sizeof(*found)))
            return E_POINTER;
        *index = 0; *found = 0;
        for (size_t i = 0; i < items.size(); ++i) {
            if (items[i] == val) { *index = (uint32_t)i; *found = 1; return S_OK; }
        }
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t start, uint32_t cap, tt::IInspectable **out, uint32_t *actual) override
    {
        tt::WinRtSelfPin self_pin(static_cast<IVectorView_Inspectable_ws *>(this));
        return tt_winrt_vec_get_many(items, start, cap, out, actual, true);
    }
};

/* IStreamedFileDataRequest wrapper over an IOutputStream + IClosable */
struct StreamedFileDataRequestObj final : IOutputStream_ {
    struct ClosableTearOff final : IClosable_ {
        StreamedFileDataRequestObj *p;
        explicit ClosableTearOff(StreamedFileDataRequestObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI Close(void) override { p->closed = true; return S_OK; }
    };
    struct ReqTearOff final : IStreamedFileDataRequest_ws {
        StreamedFileDataRequestObj *p;
        explicit ReqTearOff(StreamedFileDataRequestObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI FailAndClose(int32_t) override { p->failed = true; p->closed = true; return S_OK; }
    };
    std::atomic<ULONG> ref{1};
    IOutputStream_ *inner = nullptr;
    bool closed = false;
    bool failed = false;
    ClosableTearOff cl{this};
    ReqTearOff rq{this};
    /* Adopts caller's pre-retained ref on os (no guest AddRef inside operator new). */
    explicit StreamedFileDataRequestObj(IOutputStream_ *os) : inner(os) {}
    ~StreamedFileDataRequestObj() { tt::com_release_safe(inner); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject || *piid == IID_IOutputStream) {
            AddRef(); *out = static_cast<IOutputStream_ *>(this); return S_OK;
        }
        if (*piid == IID_IClosable) { AddRef(); *out = static_cast<IClosable_ *>(&cl); return S_OK; }
        if (*piid == IID_IStreamedFileDataRequest_ws) { AddRef(); *out = static_cast<IStreamedFileDataRequest_ws *>(&rq); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override
    { return ws_get_iids(c, iids, { &IID_IOutputStream, &IID_IClosable, &IID_IStreamedFileDataRequest_ws }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    { return tt_hstring_create(u"Windows.Storage.StreamedFileDataRequest", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }
    HRESULT WINAPI WriteAsync(tt::IInspectable *buf, tt::IInspectable **op) override
    {
        if (closed || !inner) return (HRESULT)0x80000013u /* RO_E_CLOSED */;
        return inner->WriteAsync(buf, op);
    }
    HRESULT WINAPI FlushAsync(tt::IInspectable **op) override
    {
        if (closed || !inner) return (HRESULT)0x80000013u /* RO_E_CLOSED */;
        return inner->FlushAsync(op);
    }
};

/* Real IStorageItem (+ IStorageFile / IStorageFolder) implementation backed by filesystem path or streamed source */
struct StorageItemObj final : IStorageItem_ws {
    struct FileTearOff final : IStorageFile_ws {
        StorageItemObj *p;
        explicit FileTearOff(StorageItemObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI get_FileType(HSTRING *v) override
        {
            if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
            std::u16string n;
            { tt::ScopedLock lk(p->mu); n = p->name; }
            size_t dot = n.find_last_of(u'.');
            return tt_hstring_create(dot != std::u16string::npos ? n.substr(dot).c_str() : u"", v);
        }
        HRESULT WINAPI get_ContentType(HSTRING *v) override
        {
            if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
            std::u16string cur;
            { tt::ScopedLock lk(p->mu); cur = p->path; }
            std::u16string ct = ws_content_type_for_path(cur);
            return tt_hstring_create(ct.c_str(), v);
        }
        HRESULT WINAPI OpenAsync(int32_t accessMode, tt::IInspectable **op) override
        {
            if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
            *op = nullptr;
            if (accessMode < 0 || accessMode > 1) return E_INVALIDARG;
            tt::CallRefs refs;
            p->AddRef();
            refs.hold(p);
            struct OpenBufs { std::u16string cur, suri, wp, lo; };
            WsUnwindBox<OpenBufs> ob;
            if (!ob) return E_OUTOFMEMORY;
            IStreamedFileDataRequestedHandler_ws *shnd = nullptr;
            {
                tt::ScopedLock lk(p->mu);
                ob->cur = p->path;
                ob->suri = p->streamed_uri;
                shnd = p->streamed_handler;
            }
            if (shnd) {
                if (!tt::com_addref_safe(shnd)) return E_FAIL;
                refs.hold(shnd, [](void *x) { tt::com_release_safe(static_cast<IStreamedFileDataRequestedHandler_ws *>(x)); });
                auto create_hglob = (HRESULT (WINAPI *)(HANDLE, BOOL, tt::IUnknown **))tt_builtin_lookup("ole32", "CreateStreamOnHGlobal");
                auto create_ras = (HRESULT (WINAPI *)(tt::IUnknown *, int, const GUID *, void **))tt_builtin_lookup("shcore", "CreateRandomAccessStreamOverStream");
                tt::IUnknown *hstm = nullptr;
                IRandomAccessStream_ *ras = nullptr;
                HRESULT hr = (create_hglob && create_ras) ? create_hglob(nullptr, TRUE, &hstm) : E_FAIL;
                if (SUCCEEDED(hr) && hstm) {
                    hr = create_ras(hstm, 0, &IID_IRandomAccessStream, (void **)&ras);
                    hstm->Release();
                }
                if (FAILED(hr) || !ras) {
                    *op = new (std::nothrow) CompletedOpenReadOp(nullptr, FAILED(hr) ? hr : E_OUTOFMEMORY, IID_IAsyncOp_Ras_ws,
                        u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.Streams.IRandomAccessStream>");
                    return *op ? S_OK : E_OUTOFMEMORY;
                }
                refs.hold(ras, [](void *x) { tt::com_release_safe(static_cast<IRandomAccessStream_ *>(x)); });
                IOutputStream_ *os = nullptr;
                GUID g_os = IID_IOutputStream;
                hr = ras->QueryInterface(g_os, (void **)&os);
                if (SUCCEEDED(hr) && os) {
                    auto *req = new (std::nothrow) StreamedFileDataRequestObj(os);
                    if (!req) { tt::com_release_safe(os); return E_OUTOFMEMORY; }
                    refs.hold(req);
                    if (tt_probe_com_slots(shnd, { 3 }, false)) {
                        tt::AppCall app;
                        hr = shnd->Invoke(static_cast<IOutputStream_ *>(req));
                    } else {
                        hr = E_INVALIDARG;
                    }
                    if (req->failed) hr = E_FAIL;
                }
                if (SUCCEEDED(hr)) ras->Seek(0);
                *op = new (std::nothrow) CompletedOpenReadOp(SUCCEEDED(hr) ? ras : nullptr, hr, IID_IAsyncOp_Ras_ws,
                    u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.Streams.IRandomAccessStream>");
                return *op ? S_OK : E_OUTOFMEMORY;
            }
            if (!ob->suri.empty()) {
                for (char16_t c : ob->suri) ob->lo.push_back((c >= u'A' && c <= u'Z') ? (char16_t)(c + 32) : c);
                bool is_file = false;
                IRandomAccessStream_ *ras = nullptr;
                HRESULT hr = E_FAIL;
                if ((tt_file_url_to_win_path(ob->suri, &ob->wp, nullptr, &is_file) && is_file && !ob->wp.empty()) ||
                    resolve_app_uri(ob->suri, ob->wp)) {
                    auto open_fn = (HRESULT (WINAPI *)(const WCHAR *, DWORD, const GUID *, void **))tt_builtin_lookup("shcore", "CreateRandomAccessStreamOnFile");
                    hr = open_fn ? open_fn((const WCHAR *)ob->wp.c_str(), (DWORD)accessMode, &IID_IRandomAccessStream, (void **)&ras) : E_FAIL;
                } else if (ob->lo.rfind(u"http://", 0) == 0 || ob->lo.rfind(u"https://", 0) == 0) {
                    std::u16string ct;
                    hr = ws_http_fetch_to_ras(ob->suri, &ras, ct);
                } else {
                    hr = hr_from_win32(50);
                }
                if (ras) refs.hold(ras, [](void *x) { tt::com_release_safe(static_cast<IRandomAccessStream_ *>(x)); });
                *op = new (std::nothrow) CompletedOpenReadOp(SUCCEEDED(hr) ? ras : nullptr, hr, IID_IAsyncOp_Ras_ws,
                    u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.Streams.IRandomAccessStream>");
                return *op ? S_OK : E_OUTOFMEMORY;
            }
            auto open_fn = (HRESULT (WINAPI *)(const WCHAR *, DWORD, const GUID *, void **))tt_builtin_lookup("shcore", "CreateRandomAccessStreamOnFile");
            tt::IInspectable *ras = nullptr;
            HRESULT hr = open_fn ? open_fn((const WCHAR *)ob->cur.c_str(), (DWORD)accessMode, &IID_IRandomAccessStream, (void **)&ras) : E_FAIL;
            if (ras) refs.hold(ras, [](void *x) { tt::com_release_safe(static_cast<tt::IInspectable *>(x)); });
            *op = new (std::nothrow) CompletedOpenReadOp(ras, hr, IID_IAsyncOp_Ras_ws,
                u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.Streams.IRandomAccessStream>");
            return *op ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI OpenTransactedWriteAsync(tt::IInspectable **op) override
        {
            if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
            *op = nullptr;
            IRandomAccessStream_ *ras = nullptr;
            HRESULT hr = E_FAIL;
            {
                std::u16string cur;
                { tt::ScopedLock lk(p->mu); cur = p->path; }
                auto open_fn = (HRESULT (WINAPI *)(const WCHAR *, DWORD, const GUID *, void **))tt_builtin_lookup("shcore", "CreateRandomAccessStreamOnFile");
                hr = open_fn ? open_fn((const WCHAR *)cur.c_str(), 1u /* ReadWrite */, &IID_IRandomAccessStream, (void **)&ras) : E_FAIL;
            }
            StorageStreamTransactionWsObj *tx = (SUCCEEDED(hr) && ras) ? new (std::nothrow) StorageStreamTransactionWsObj(ras) : nullptr;
            if (ras) tt::com_release_safe(ras);
            if (SUCCEEDED(hr) && !tx) return E_OUTOFMEMORY;
            auto *res = new (std::nothrow) CompletedOpenReadOp(tx, SUCCEEDED(hr) ? S_OK : hr, IID_IAsyncOp_StorageStreamTx_ws,
                u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageStreamTransaction>");
            if (tx) tx->Release();
            if (!res) return E_OUTOFMEMORY;
            { tt::IInspectable *out_op = res; if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res->Release(); return E_POINTER; } }
            return S_OK;
        }
        HRESULT copy_or_move(IStorageFolder_ws *dst, HSTRING newName, int32_t option, bool is_move, tt::IInspectable **op)
        {
            if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
            *op = nullptr;
            if (!dst || option < 0 || option > 2) return E_INVALIDARG;
            tt::CallRefs self_refs;
            p->AddRef();
            self_refs.hold(p);
            std::u16string dst_dir;
            if (!ws_extract_storage_item_path(dst, dst_dir)) return E_INVALIDARG;
            std::u16string src_path, desired;
            { tt::ScopedLock lk(p->mu); src_path = p->path; desired = p->name; }
            if (newName) {
                uint32_t len = 0;
                const WCHAR *buf = tt_hstring_buffer(newName, &len);
                if (!buf || !len) return E_INVALIDARG;
                desired.assign((const char16_t *)buf, len);
                if (!tt_is_safe_win_child_name(desired)) return E_INVALIDARG;
            }
            std::u16string dst_path = (option == 0)
                ? tt_win_unique_sibling_path(dst_dir, desired, false)
                : (dst_dir.back() == u'\\' || dst_dir.back() == u'/' ? dst_dir + desired : dst_dir + u"\\" + desired);
            if (is_move) {
                auto mv = (BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD))tt_builtin_lookup("kernel32", "MoveFileExW");
                HRESULT hr = E_FAIL;
                if (mv && mv((const WCHAR *)src_path.c_str(), (const WCHAR *)dst_path.c_str(), option == 1 ? 1u : 0u)) {
                    size_t sep = dst_path.find_last_of(u"\\/");
                    std::u16string nn = (sep == std::u16string::npos) ? dst_path : dst_path.substr(sep + 1);
                    { tt::ScopedLock lk(p->mu); p->path = dst_path; p->name = nn; }
                    hr = S_OK;
                } else {
                    DWORD e = tt_get_last_error();
                    hr = hr_from_win32(e ? e : 2);
                }
                auto *res = new (std::nothrow) CompletedWsAsyncAction(hr);
                if (!res) return E_OUTOFMEMORY;
                { tt::IInspectable *out_op = res; if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res->Release(); return E_POINTER; } }
                return S_OK;
            }
            auto cp = tt_copy_file_over;
            if (cp && cp((const WCHAR *)src_path.c_str(), (const WCHAR *)dst_path.c_str(), option == 1 ? FALSE : TRUE)) {
                struct { DWORD attrs; DWORD ctLo, ctHi; DWORD atLo, atHi; DWORD wtLo, wtHi; DWORD szHi, szLo; } fad = {};
                auto gx = (BOOL (WINAPI *)(const WCHAR *, int, void *))tt_builtin_lookup("kernel32", "GetFileAttributesExW");
                DWORD a = 0x20u; int64_t cr = 0;
                if (gx && gx((const WCHAR *)dst_path.c_str(), 0, &fad)) {
                    a = fad.attrs; cr = (int64_t)(((uint64_t)fad.ctHi << 32) | fad.ctLo);
                }
                auto *nf = new (std::nothrow) StorageItemObj(std::move(dst_path), a, cr);
                if (!nf) return E_OUTOFMEMORY;
                auto *res = new (std::nothrow) CompletedOpenReadOp(nf->as_file(), S_OK, IID_IAsyncOp_StorageFile_ws,
                    u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFile>");
                nf->Release();
                if (!res) return E_OUTOFMEMORY;
                { tt::IInspectable *out_op = res; if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res->Release(); return E_POINTER; } }
                return S_OK;
            }
            DWORD e = tt_get_last_error();
            auto *res = new (std::nothrow) CompletedOpenReadOp(nullptr, hr_from_win32(e ? e : 2), IID_IAsyncOp_StorageFile_ws,
                u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFile>");
            if (!res) return E_OUTOFMEMORY;
            { tt::IInspectable *out_op = res; if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res->Release(); return E_POINTER; } }
            return S_OK;
        }
        HRESULT WINAPI CopyOverloadDefaultNameAndOptions(IStorageFolder_ws *dst, tt::IInspectable **op) override { return copy_or_move(dst, nullptr, 2, false, op); }
        HRESULT WINAPI CopyOverloadDefaultOptions(IStorageFolder_ws *dst, HSTRING n, tt::IInspectable **op) override { return copy_or_move(dst, n, 2, false, op); }
        HRESULT WINAPI CopyOverload(IStorageFolder_ws *dst, HSTRING n, int32_t opt, tt::IInspectable **op) override { return copy_or_move(dst, n, opt, false, op); }
        HRESULT WINAPI CopyAndReplaceAsync(IStorageFile_ws *dst, tt::IInspectable **op) override
        {
            if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
            *op = nullptr;
            tt::CallRefs self_refs;
            p->AddRef();
            self_refs.hold(p);
            std::u16string dst_path, src_path;
            if (!ws_extract_storage_item_path(dst, dst_path)) return E_INVALIDARG;
            { tt::ScopedLock lk(p->mu); src_path = p->path; }
            auto cp = tt_copy_file_over;
            HRESULT hr = (cp && cp((const WCHAR *)src_path.c_str(), (const WCHAR *)dst_path.c_str(), FALSE))
                ? S_OK : hr_from_win32(tt_get_last_error() ? tt_get_last_error() : 2);
            auto *res = new (std::nothrow) CompletedWsAsyncAction(hr);
            if (!res) return E_OUTOFMEMORY;
            { tt::IInspectable *out_op = res; if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res->Release(); return E_POINTER; } }
            return S_OK;
        }
        HRESULT WINAPI MoveOverloadDefaultNameAndOptions(IStorageFolder_ws *dst, tt::IInspectable **op) override { return copy_or_move(dst, nullptr, 2, true, op); }
        HRESULT WINAPI MoveOverloadDefaultOptions(IStorageFolder_ws *dst, HSTRING n, tt::IInspectable **op) override { return copy_or_move(dst, n, 2, true, op); }
        HRESULT WINAPI MoveOverload(IStorageFolder_ws *dst, HSTRING n, int32_t opt, tt::IInspectable **op) override { return copy_or_move(dst, n, opt, true, op); }
        HRESULT WINAPI MoveAndReplaceAsync(IStorageFile_ws *dst, tt::IInspectable **op) override
        {
            if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
            *op = nullptr;
            tt::CallRefs self_refs;
            p->AddRef();
            self_refs.hold(p);
            std::u16string dst_path, src_path;
            if (!ws_extract_storage_item_path(dst, dst_path)) return E_INVALIDARG;
            { tt::ScopedLock lk(p->mu); src_path = p->path; }
            auto mv = (BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD))tt_builtin_lookup("kernel32", "MoveFileExW");
            HRESULT hr = E_FAIL;
            if (mv && mv((const WCHAR *)src_path.c_str(), (const WCHAR *)dst_path.c_str(), 1u)) {
                size_t sep = dst_path.find_last_of(u"\\/");
                std::u16string nn = (sep == std::u16string::npos) ? dst_path : dst_path.substr(sep + 1);
                { tt::ScopedLock lk(p->mu); p->path = std::move(dst_path); p->name = std::move(nn); }
                hr = S_OK;
            } else {
                hr = hr_from_win32(tt_get_last_error() ? tt_get_last_error() : 2);
            }
            auto *res = new (std::nothrow) CompletedWsAsyncAction(hr);
            if (!res) return E_OUTOFMEMORY;
            { tt::IInspectable *out_op = res; if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res->Release(); return E_POINTER; } }
            return S_OK;
        }
    };

    struct FolderTearOff final : IStorageFolder_ws {
        StorageItemObj *p;
        explicit FolderTearOff(StorageItemObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        static std::u16string join_dir(const std::u16string &dir, const std::u16string &child)
        {
            if (dir.empty()) return child;
            return (dir.back() == u'\\' || dir.back() == u'/') ? (dir + child) : (dir + u"\\" + child);
        }
        HRESULT WINAPI CreateFileAsyncOverloadDefaultOptions(HSTRING name, tt::IInspectable **op) override
        { return CreateFileAsync(name, 2, op); }
        HRESULT WINAPI CreateFileAsync(HSTRING name, int32_t opt, tt::IInspectable **op) override
        {
            if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
            *op = nullptr;
            if (opt < 0 || opt > 3) return E_INVALIDARG;
            uint32_t len = 0;
            const WCHAR *buf = name ? tt_hstring_buffer(name, &len) : nullptr;
            if (!buf || !len) return E_INVALIDARG;
            std::u16string child((const char16_t *)buf, len);
            if (!tt_is_safe_win_child_name(child)) return E_INVALIDARG;
            std::u16string dir;
            { tt::ScopedLock lk(p->mu); dir = p->path; }
            std::u16string full = (opt == 0) ? tt_win_unique_sibling_path(dir, child, false) : join_dir(dir, child);
            DWORD disp = (opt == 1) ? 2u : (opt == 3) ? 4u : 1u;
            auto cf = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))tt_builtin_lookup("kernel32", "CreateFileW");
            auto ch = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "CloseHandle");
            HANDLE h = cf ? cf((const WCHAR *)full.c_str(), 0xC0000000u, 7u, nullptr, disp, 0x80u, nullptr) : (HANDLE)(intptr_t)-1;
            if (!h || h == (HANDLE)(intptr_t)-1) {
                DWORD e = tt_get_last_error();
                *op = new (std::nothrow) CompletedOpenReadOp(nullptr, hr_from_win32(e ? e : 183), IID_IAsyncOp_StorageFile_ws,
                    u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFile>");
                return *op ? S_OK : E_OUTOFMEMORY;
            }
            if (ch) ch(h);
            auto *nf = new (std::nothrow) StorageItemObj(std::move(full), 0x20u, 0);
            if (!nf) return E_OUTOFMEMORY;
            *op = new (std::nothrow) CompletedOpenReadOp(nf->as_file(), S_OK, IID_IAsyncOp_StorageFile_ws,
                u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFile>");
            nf->Release();
            return *op ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI CreateFolderAsyncOverloadDefaultOptions(HSTRING name, tt::IInspectable **op) override
        { return CreateFolderAsync(name, 2, op); }
        HRESULT WINAPI CreateFolderAsync(HSTRING name, int32_t opt, tt::IInspectable **op) override
        {
            if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
            *op = nullptr;
            if (opt < 0 || opt > 3) return E_INVALIDARG;
            uint32_t len = 0;
            const WCHAR *buf = name ? tt_hstring_buffer(name, &len) : nullptr;
            if (!buf || !len) return E_INVALIDARG;
            std::u16string child((const char16_t *)buf, len);
            if (!tt_is_safe_win_child_name(child)) return E_INVALIDARG;
            std::u16string dir;
            { tt::ScopedLock lk(p->mu); dir = p->path; }
            std::u16string full = (opt == 0) ? tt_win_unique_sibling_path(dir, child, true) : join_dir(dir, child);
            if (opt == 1) tt_win_delete_dir_tree(full);
            auto cd = (BOOL (WINAPI *)(const WCHAR *, void *))tt_builtin_lookup("kernel32", "CreateDirectoryW");
            BOOL ok = cd ? cd((const WCHAR *)full.c_str(), nullptr) : FALSE;
            DWORD err = ok ? 0 : tt_get_last_error();
            bool open_existing_dir = false;
            if (!ok && opt == 3 && err == 183) {
                auto ga = (DWORD (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "GetFileAttributesW");
                DWORD a = ga ? ga((const WCHAR *)full.c_str()) : 0xFFFFFFFFu;
                open_existing_dir = (a != 0xFFFFFFFFu && (a & 0x10u) != 0);
            }
            if (!ok && !open_existing_dir) {
                *op = new (std::nothrow) CompletedOpenReadOp(nullptr, hr_from_win32(err ? err : 183), IID_IAsyncOp_StorageFolder_ws,
                    u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFolder>");
                return *op ? S_OK : E_OUTOFMEMORY;
            }
            auto *nf = new (std::nothrow) StorageItemObj(std::move(full), 0x10u, 0);
            if (!nf) return E_OUTOFMEMORY;
            *op = new (std::nothrow) CompletedOpenReadOp(nf->as_folder(), S_OK, IID_IAsyncOp_StorageFolder_ws,
                u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFolder>");
            nf->Release();
            return *op ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT get_child_async(HSTRING name, int want_kind, tt::IInspectable **op)
        {
            if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
            *op = nullptr;
            uint32_t len = 0;
            const WCHAR *buf = name ? tt_hstring_buffer(name, &len) : nullptr;
            if (!buf || !len) return E_INVALIDARG;
            std::u16string child((const char16_t *)buf, len);
            if (!tt_win_is_safe_rel_path(child)) return E_INVALIDARG;
            std::u16string dir;
            { tt::ScopedLock lk(p->mu); dir = p->path; }
            std::u16string full = join_dir(dir, child);
            const GUID &op_iid = (want_kind == 1) ? IID_IAsyncOp_StorageFile_ws
                               : (want_kind == 2) ? IID_IAsyncOp_StorageFolder_ws
                                                  : IID_IAsyncOp_StorageItem_ws;
            const char16_t *cls = (want_kind == 1) ? u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFile>"
                                : (want_kind == 2) ? u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFolder>"
                                                   : u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.IStorageItem>";
            struct { DWORD attrs; DWORD ctLo, ctHi; DWORD atLo, atHi; DWORD wtLo, wtHi; DWORD szHi, szLo; } fad = {};
            auto gx = (BOOL (WINAPI *)(const WCHAR *, int, void *))tt_builtin_lookup("kernel32", "GetFileAttributesExW");
            if (!gx || !gx((const WCHAR *)full.c_str(), 0, &fad)) {
                DWORD e = tt_get_last_error();
                *op = new (std::nothrow) CompletedOpenReadOp(nullptr, hr_from_win32(e ? e : 2), op_iid, cls);
                return *op ? S_OK : E_OUTOFMEMORY;
            }
            bool is_dir = (fad.attrs & 0x10u) != 0;
            if ((want_kind == 1 && is_dir) || (want_kind == 2 && !is_dir)) {
                *op = new (std::nothrow) CompletedOpenReadOp(nullptr, hr_from_win32(2), op_iid, cls);
                return *op ? S_OK : E_OUTOFMEMORY;
            }
            int64_t created = (int64_t)(((uint64_t)fad.ctHi << 32) | fad.ctLo);
            auto *obj = new (std::nothrow) StorageItemObj(std::move(full), fad.attrs, created);
            if (!obj) return E_OUTOFMEMORY;
            tt::IInspectable *res = (want_kind == 1) ? static_cast<tt::IInspectable *>(obj->as_file())
                                  : (want_kind == 2) ? static_cast<tt::IInspectable *>(obj->as_folder())
                                                     : static_cast<tt::IInspectable *>(obj);
            *op = new (std::nothrow) CompletedOpenReadOp(res, S_OK, op_iid, cls);
            obj->Release();
            return *op ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT enum_children_async(int kind, tt::IInspectable **op)
        {
            if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
            *op = nullptr;
            std::u16string dir;
            { tt::ScopedLock lk(p->mu); dir = p->path; }
            struct FindDataW_ws {
                DWORD attrs, ctLo, ctHi, atLo, atHi, wtLo, wtHi, szHi, szLo, r0, r1;
                WCHAR fileName[260];
                WCHAR altName[14];
            };
            auto ff = (HANDLE (WINAPI *)(const WCHAR *, void *))tt_builtin_lookup("kernel32", "FindFirstFileW");
            auto fn = (BOOL (WINAPI *)(HANDLE, void *))tt_builtin_lookup("kernel32", "FindNextFileW");
            auto fc = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "FindClose");
            std::vector<tt::IInspectable *> found;
            if (ff && fn && fc) {
                std::u16string pat = join_dir(dir, u"*");
                FindDataW_ws fd = {};
                HANDLE h = ff((const WCHAR *)pat.c_str(), &fd);
                if (h && h != (HANDLE)(intptr_t)-1) {
                    do {
                        std::u16string ch((const char16_t *)fd.fileName);
                        if (ch == u"." || ch == u"..") continue;
                        bool is_dir = (fd.attrs & 0x10u) != 0;
                        if (kind == 1 && is_dir) continue;
                        if (kind == 2 && !is_dir) continue;
                        int64_t cr = (int64_t)(((uint64_t)fd.ctHi << 32) | fd.ctLo);
                        auto *obj = new (std::nothrow) StorageItemObj(join_dir(dir, ch), fd.attrs, cr);
                        if (obj) {
                            tt::IInspectable *iface = (kind == 1) ? static_cast<tt::IInspectable *>(obj->as_file())
                                                    : (kind == 2) ? static_cast<tt::IInspectable *>(obj->as_folder())
                                                                  : static_cast<tt::IInspectable *>(obj);
                            if (!tt::try_vec_grow(found, found.size() + 1)) {
                                obj->Release();
                                fc(h);
                                for (auto *x : found) x->Release();
                                return E_OUTOFMEMORY;
                            }
                            found.push_back(iface);
                        }
                    } while (fn(h, &fd));
                    fc(h);
                }
            }
            const GUID &vec_iid = (kind == 1) ? IID_IVectorView_StorageFile_ws : (kind == 2) ? IID_IVectorView_StorageFolder_ws : IID_IVectorView_StorageItem_ws;
            const GUID &it_iid  = (kind == 1) ? IID_IIterable_StorageFile_ws   : (kind == 2) ? IID_IIterable_StorageFolder_ws   : IID_IIterable_StorageItem_ws;
            const GUID &ir_iid  = (kind == 1) ? IID_IIterator_StorageFile_ws   : (kind == 2) ? IID_IIterator_StorageFolder_ws   : IID_IIterator_StorageItem_ws;
            const GUID &op_iid  = (kind == 1) ? IID_IAsyncOp_VecStorageFile_ws : (kind == 2) ? IID_IAsyncOp_VecStorageFolder_ws : IID_IAsyncOp_VecStorageItem_ws;
            auto *view = new (std::nothrow) WsInspectableVecViewObj(vec_iid, it_iid, ir_iid, std::move(found));
            if (!view) { for (auto *x : found) x->Release(); return E_OUTOFMEMORY; }
            *op = new (std::nothrow) CompletedOpenReadOp(view, S_OK, op_iid,
                u"Windows.Foundation.IAsyncOperation`1<Windows.Foundation.Collections.IVectorView>");
            view->Release();
            return *op ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI GetFileAsync(HSTRING name, tt::IInspectable **op) override { return get_child_async(name, 1, op); }
        HRESULT WINAPI GetFolderAsync(HSTRING name, tt::IInspectable **op) override { return get_child_async(name, 2, op); }
        HRESULT WINAPI GetItemAsync(HSTRING name, tt::IInspectable **op) override { return get_child_async(name, 0, op); }
        HRESULT WINAPI GetFilesAsync(tt::IInspectable **op) override { return enum_children_async(1, op); }
        HRESULT WINAPI GetFoldersAsync(tt::IInspectable **op) override { return enum_children_async(2, op); }
        HRESULT WINAPI GetItemsAsync(tt::IInspectable **op) override { return enum_children_async(3, op); }
    };

    std::atomic<ULONG> ref{1};
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::u16string path;
    std::u16string name;
    IStreamedFileDataRequestedHandler_ws *streamed_handler = nullptr;
    std::u16string streamed_uri;
    DWORD attrs = 0;
    int64_t created = 0;
    bool is_folder = false;
    FileTearOff file_iface{this};
    FolderTearOff folder_iface{this};

    IStorageFile_ws *as_file() { return &file_iface; }
    IStorageFolder_ws *as_folder() { return &folder_iface; }

    StorageItemObj(std::u16string p, DWORD a, int64_t c, IStreamedFileDataRequestedHandler_ws *owned_shnd = nullptr, std::u16string suri = {})
        : path(std::move(p)), streamed_handler(owned_shnd), streamed_uri(std::move(suri)),
          attrs(a), created(c), is_folder((a & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) != 0)
    {
        while (path.size() > 1 && (path.back() == u'\\' || path.back() == u'/') &&
               !(path.size() == 3 && path[1] == u':'))
            path.pop_back();
        size_t pos = path.find_last_of(u"\\/");
        name = (pos == std::u16string::npos) ? path : path.substr(pos + 1);
    }
    ~StorageItemObj() { tt::com_release_safe(streamed_handler); pthread_mutex_destroy(&mu); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject || *piid == IID_IStorageItem_) {
            AddRef(); *out = static_cast<IStorageItem_ws *>(this); return S_OK;
        }
        if (!is_folder && *piid == IID_IStorageFile_ws) {
            AddRef(); *out = static_cast<IStorageFile_ws *>(&file_iface); return S_OK;
        }
        if (is_folder && *piid == IID_IStorageFolder_ws) {
            AddRef(); *out = static_cast<IStorageFolder_ws *>(&folder_iface); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override
    {
        if (is_folder) return ws_get_iids(c, iids, { &IID_IStorageFolder_ws, &IID_IStorageItem_ });
        return ws_get_iids(c, iids, { &IID_IStorageFile_ws, &IID_IStorageItem_ });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return tt_hstring_create(is_folder ? u"Windows.Storage.StorageFolder" : u"Windows.Storage.StorageFile", n);
    }
    HRESULT WINAPI GetTrustLevel(int *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER;
        *l = 0; return S_OK;
    }
    HRESULT WINAPI RenameAsyncOverloadDefaultOptions(HSTRING desiredName, tt::IInspectable **op) override
    {
        return RenameAsync(desiredName, 2 /* FailIfExists */, op);
    }
    HRESULT WINAPI RenameAsync(HSTRING desiredName, int option, tt::IInspectable **op) override
    {
        if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
        *op = nullptr;
        if (option < 0 || option > 2) return E_INVALIDARG;
        uint32_t len = 0;
        const WCHAR *buf = desiredName ? tt_hstring_buffer(desiredName, &len) : nullptr;
        if (!buf || !len) return E_INVALIDARG;
        std::u16string desired((const char16_t *)buf, len);
        if (!tt_is_safe_win_child_name(desired)) return E_INVALIDARG;
        std::u16string old_path;
        { tt::ScopedLock lk(mu); old_path = path; }
        size_t sep = old_path.find_last_of(u"\\/");
        std::u16string parent = (sep == std::u16string::npos) ? std::u16string() : old_path.substr(0, sep);
        std::u16string new_path = (option == 0)
            ? tt_win_unique_sibling_path(parent, desired, is_folder)
            : (parent.empty() ? desired : (parent + u"\\" + desired));
        auto move_ex = (BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD))tt_builtin_lookup("kernel32", "MoveFileExW");
        HRESULT res_hr = E_FAIL;
        if (move_ex) {
            DWORD flags = (option == 1 /* ReplaceExisting */) ? 1u /* MOVEFILE_REPLACE_EXISTING */ : 0u;
            if (move_ex((const WCHAR *)old_path.c_str(), (const WCHAR *)new_path.c_str(), flags)) {
                size_t npos = new_path.find_last_of(u"\\/");
                std::u16string new_name = (npos == std::u16string::npos) ? new_path : new_path.substr(npos + 1);
                { tt::ScopedLock lk(mu); path = std::move(new_path); name = std::move(new_name); }
                res_hr = S_OK;
            } else {
                DWORD err = tt_get_last_error();
                res_hr = hr_from_win32(err ? err : 2 /* ERROR_FILE_NOT_FOUND */);
            }
        }
        *op = new (std::nothrow) CompletedWsAsyncAction(res_hr);
        return *op ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI DeleteAsyncOverloadDefaultOptions(tt::IInspectable **op) override
    {
        return DeleteAsync(0 /* StorageDeleteOption::Default */, op);
    }
    HRESULT WINAPI DeleteAsync(int option, tt::IInspectable **op) override
    {
        if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
        *op = nullptr;
        if (option < 0 || option > 1) return E_INVALIDARG;
        std::u16string cur_path;
        { tt::ScopedLock lk(mu); cur_path = path; }
        HRESULT res_hr = E_FAIL;
        if (is_folder) {
            if (tt_win_delete_dir_tree(cur_path)) res_hr = S_OK;
            else { DWORD err = tt_get_last_error(); res_hr = hr_from_win32(err ? err : 2); }
        } else {
            auto del_file = (BOOL (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "DeleteFileW");
            if (del_file && del_file((const WCHAR *)cur_path.c_str())) res_hr = S_OK;
            else { DWORD err = tt_get_last_error(); res_hr = hr_from_win32(err ? err : 2); }
        }
        *op = new (std::nothrow) CompletedWsAsyncAction(res_hr);
        return *op ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetBasicPropertiesAsync(tt::IInspectable **op) override
    {
        if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
        *op = nullptr;
        std::u16string cur_path;
        { tt::ScopedLock lk(mu); cur_path = path; }
        struct { DWORD attrs; DWORD ctLo, ctHi; DWORD atLo, atHi; DWORD wtLo, wtHi; DWORD szHi, szLo; } fad = {};
        auto get_attr_ex = (BOOL (WINAPI *)(const WCHAR *, int, void *))tt_builtin_lookup("kernel32", "GetFileAttributesExW");
        if (!get_attr_ex || !get_attr_ex((const WCHAR *)cur_path.c_str(), 0, &fad)) {
            DWORD err = tt_get_last_error();
            *op = new (std::nothrow) CompletedOpenReadOp(
                nullptr, hr_from_win32(err ? err : 2), IID_IAsyncOp_BasicProperties_ws,
                u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.FileProperties.BasicProperties>");
            return *op ? S_OK : E_OUTOFMEMORY;
        }
        uint64_t sz = ((uint64_t)fad.szHi << 32) | fad.szLo;
        int64_t dm = (int64_t)(((uint64_t)fad.wtHi << 32) | fad.wtLo);
        auto *bp = new (std::nothrow) BasicPropertiesObj(sz, dm);
        if (!bp) return E_OUTOFMEMORY;
        *op = new (std::nothrow) CompletedOpenReadOp(
            bp, S_OK, IID_IAsyncOp_BasicProperties_ws,
            u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.FileProperties.BasicProperties>");
        bp->Release();
        return *op ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_Name(HSTRING *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        std::u16string n;
        { tt::ScopedLock lk(mu); n = name; }
        return tt_hstring_create(n.c_str(), value);
    }
    HRESULT WINAPI get_Path(HSTRING *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        std::u16string p;
        { tt::ScopedLock lk(mu); p = path; }
        return tt_hstring_create(p.c_str(), value);
    }
    HRESULT WINAPI get_Attributes(DWORD *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        *value = attrs; return S_OK;
    }
    HRESULT WINAPI get_DateCreated(int64_t *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        memcpy(value, &created, sizeof(created)); return S_OK;
    }
    HRESULT WINAPI IsOfType(int type, uint8_t *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        /* StorageItemTypes: None=0, File=1, Folder=2 */
        *value = ((type == 1 && !is_folder) || (type == 2 && is_folder)) ? 1 : 0;
        return S_OK;
    }
};

struct AccessListEntryIterObj final : IIterator_AccessListEntry_ws {
    std::atomic<ULONG> ref{1};
    std::vector<std::pair<std::u16string, std::u16string>> items;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    size_t idx = 0;

    explicit AccessListEntryIterObj(std::vector<std::pair<std::u16string, std::u16string>> v) : items(std::move(v)) {}
    ~AccessListEntryIterObj() { pthread_mutex_destroy(&mu); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == IID_IIterator_AccessListEntry_ws) {
            AddRef(); *out = static_cast<IIterator_AccessListEntry_ws *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return ws_get_iids(c, iids, { &IID_IIterator_AccessListEntry_ws }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Foundation.Collections.IIterator`1<Windows.Storage.AccessCache.AccessListEntry>", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }
    HRESULT WINAPI get_Current(AccessListEntry_ws *cur) override
    {
        if (!cur || !tt_mem_writable(cur, sizeof(*cur))) return E_POINTER;
        cur->Token = nullptr; cur->Metadata = nullptr;
        size_t i = 0;
        { tt::ScopedLock lk(mu); i = idx; }
        if (i >= items.size()) return (HRESULT)0x8000000Bu /* E_BOUNDS */;
        HRESULT hr = tt_hstring_create(items[i].first.c_str(), &cur->Token);
        if (FAILED(hr)) return hr;
        hr = tt_hstring_create(items[i].second.c_str(), &cur->Metadata);
        if (FAILED(hr)) {
            auto del = (HRESULT (WINAPI *)(HSTRING))tt_builtin_lookup("combase", "WindowsDeleteString");
            if (del && cur->Token) del(cur->Token);
            cur->Token = nullptr;
        }
        return hr;
    }
    HRESULT WINAPI get_HasCurrent(uint8_t *has) override
    {
        if (!has || !tt_mem_writable(has, sizeof(*has))) return E_POINTER;
        uint8_t v = 0;
        { tt::ScopedLock lk(mu); v = idx < items.size() ? 1 : 0; }
        *has = v;
        return S_OK;
    }
    HRESULT WINAPI MoveNext(uint8_t *has) override
    {
        if (!has || !tt_mem_writable(has, sizeof(*has))) return E_POINTER;
        uint8_t v = 0;
        {
            tt::ScopedLock lk(mu);
            if (idx < items.size()) ++idx;
            v = idx < items.size() ? 1 : 0;
        }
        *has = v;
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t cap, AccessListEntry_ws *out, uint32_t *actual) override
    {
        if (!actual || !tt_mem_writable(actual, sizeof(*actual))) return E_POINTER;
        *actual = 0;
        if (!cap) return S_OK;
        size_t bytes = 0;
        if (!out || !tt::checked_mul((size_t)cap, sizeof(AccessListEntry_ws), &bytes) || !tt_mem_writable(out, bytes))
            return E_POINTER;
        auto del = (HRESULT (WINAPI *)(HSTRING))tt_builtin_lookup("combase", "WindowsDeleteString");
        size_t start = 0, take = 0;
        {
            tt::ScopedLock lk(mu);
            start = idx;
            take = std::min((size_t)cap, items.size() - start);
            idx = start + take;
        }
        uint32_t n = 0;
        for (size_t k = 0; k < take; ++k) {
            out[n].Token = nullptr; out[n].Metadata = nullptr;
            if (FAILED(tt_hstring_create(items[start + k].first.c_str(), &out[n].Token))) break;
            if (FAILED(tt_hstring_create(items[start + k].second.c_str(), &out[n].Metadata))) {
                if (del && out[n].Token) del(out[n].Token);
                out[n].Token = nullptr;
                break;
            }
            ++n;
        }
        *actual = n;
        return S_OK;
    }
};

struct AccessListEntryViewObj final : IVectorView_AccessListEntry_ws {
    struct IterTearOff final : IIterable_AccessListEntry_ws {
        AccessListEntryViewObj *p;
        explicit IterTearOff(AccessListEntryViewObj *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI First(IIterator_AccessListEntry_ws **first) override
        {
            if (!first || !tt_mem_writable(first, sizeof(*first))) return E_POINTER;
            *first = new (std::nothrow) AccessListEntryIterObj(p->items);
            return *first ? S_OK : E_OUTOFMEMORY;
        }
    };
    std::atomic<ULONG> ref{1};
    std::vector<std::pair<std::u16string, std::u16string>> items;
    IterTearOff iter{this};

    explicit AccessListEntryViewObj(std::vector<std::pair<std::u16string, std::u16string>> v) : items(std::move(v)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject ||
            *piid == IID_IVectorView_AccessListEntry_ws) {
            AddRef(); *out = static_cast<IVectorView_AccessListEntry_ws *>(this); return S_OK;
        }
        if (*piid == IID_IIterable_AccessListEntry_ws) {
            AddRef(); *out = static_cast<IIterable_AccessListEntry_ws *>(&iter); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return ws_get_iids(c, iids, { &IID_IVectorView_AccessListEntry_ws, &IID_IIterable_AccessListEntry_ws }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Storage.AccessCache.AccessListEntryView", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }
    HRESULT WINAPI GetAt(uint32_t index, AccessListEntry_ws *item) override
    {
        if (!item || !tt_mem_writable(item, sizeof(*item))) return E_POINTER;
        item->Token = nullptr; item->Metadata = nullptr;
        if (index >= items.size()) return (HRESULT)0x8000000Bu /* E_BOUNDS */;
        HRESULT hr = tt_hstring_create(items[index].first.c_str(), &item->Token);
        if (FAILED(hr)) return hr;
        hr = tt_hstring_create(items[index].second.c_str(), &item->Metadata);
        if (FAILED(hr)) {
            auto del = (HRESULT (WINAPI *)(HSTRING))tt_builtin_lookup("combase", "WindowsDeleteString");
            if (del && item->Token) del(item->Token);
            item->Token = nullptr;
        }
        return hr;
    }
    HRESULT WINAPI get_Size(uint32_t *sz) override
    {
        if (!sz || !tt_mem_writable(sz, sizeof(*sz))) return E_POINTER;
        *sz = (uint32_t)items.size();
        return S_OK;
    }
    HRESULT WINAPI IndexOf(AccessListEntry_ws val, uint32_t *index, uint8_t *found) override
    {
        if (!index || !tt_mem_writable(index, sizeof(*index)) || !found || !tt_mem_writable(found, sizeof(*found)))
            return E_POINTER;
        *index = 0; *found = 0;
        uint32_t tl = 0, ml = 0;
        const WCHAR *tb = val.Token ? tt_hstring_buffer(val.Token, &tl) : nullptr;
        const WCHAR *mb = val.Metadata ? tt_hstring_buffer(val.Metadata, &ml) : nullptr;
        std::u16string ts(tb ? (const char16_t *)tb : u"", tb ? tl : 0);
        std::u16string ms(mb ? (const char16_t *)mb : u"", mb ? ml : 0);
        for (size_t i = 0; i < items.size(); ++i) {
            if (items[i].first == ts && items[i].second == ms) {
                *index = (uint32_t)i; *found = 1; return S_OK;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t start, uint32_t cap, AccessListEntry_ws *out, uint32_t *actual) override
    {
        if (!actual || !tt_mem_writable(actual, sizeof(*actual))) return E_POINTER;
        *actual = 0;
        if (cap) {
            size_t bytes = 0;
            if (!out || !tt::checked_mul((size_t)cap, sizeof(AccessListEntry_ws), &bytes) || !tt_mem_writable(out, bytes))
                return E_POINTER;
            memset(out, 0, bytes);
        }
        if (start > items.size()) return (HRESULT)0x8000000Bu /* E_BOUNDS */;
        if (!cap || start == items.size()) return S_OK;
        auto del = (HRESULT (WINAPI *)(HSTRING))tt_builtin_lookup("combase", "WindowsDeleteString");
        uint32_t n = 0;
        for (size_t i = start; i < items.size() && n < cap; ++i, ++n) {
            out[n].Token = nullptr; out[n].Metadata = nullptr;
            if (FAILED(tt_hstring_create(items[i].first.c_str(), &out[n].Token))) break;
            if (FAILED(tt_hstring_create(items[i].second.c_str(), &out[n].Metadata))) {
                if (del && out[n].Token) del(out[n].Token);
                out[n].Token = nullptr;
                break;
            }
        }
        *actual = n;
        return S_OK;
    }
};

/* Real IStorageItemAccessList backed by a mutex-protected token map */
struct StorageItemAccessListObj final : IStorageItemAccessList_ws {
    struct AccessRec {
        std::u16string path;
        std::u16string metadata;
    };
    std::atomic<ULONG> ref{1};
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::map<std::u16string, AccessRec> entries;
    std::atomic<uint32_t> next_tok{1};

    ~StorageItemAccessListObj() { pthread_mutex_destroy(&mu); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IInspectable || *piid == IID_IAgileObject || *piid == IID_IStorageItemAccessList_) {
            AddRef(); *out = static_cast<IStorageItemAccessList_ws *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return ws_get_iids(c, iids, { &IID_IStorageItemAccessList_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Storage.AccessCache.StorageItemAccessList", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }

    static bool extract_item_path(IStorageItem_ws *item, std::u16string &out)
    {
        if (!item || !tt_probe_com_iface(item, 13, true)) return false;
        HSTRING hp = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = item->get_Path(&hp); }
        if (FAILED(hr) || !hp) return false;
        uint32_t len = 0;
        const WCHAR *buf = tt_hstring_buffer(hp, &len);
        if (buf && len) out.assign((const char16_t *)buf, len);
        auto del = (HRESULT (WINAPI *)(HSTRING))tt_builtin_lookup("combase", "WindowsDeleteString");
        if (del) del(hp);
        return !out.empty();
    }
    static std::u16string read_opt_hstr(HSTRING h)
    {
        if (!h) return {};
        uint32_t len = 0;
        const WCHAR *buf = tt_hstring_buffer(h, &len);
        return (buf && len) ? std::u16string((const char16_t *)buf, len) : std::u16string();
    }
    HRESULT get_item_async_impl(HSTRING token, int want_kind, tt::IInspectable **op)
    {
        if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
        *op = nullptr;
        uint32_t len = 0;
        const WCHAR *buf = token ? tt_hstring_buffer(token, &len) : nullptr;
        if (!buf || !len) return E_INVALIDARG;
        std::u16string key((const char16_t *)buf, len);
        std::u16string path;
        bool found = false;
        {
            tt::ScopedLock lk(mu);
            auto it = entries.find(key);
            if (it != entries.end()) { path = it->second.path; found = true; }
        }
        if (!found) return hr_from_win32(2 /* ERROR_FILE_NOT_FOUND */);
        const GUID &op_iid = (want_kind == 1) ? IID_IAsyncOp_StorageFile_ws
                           : (want_kind == 2) ? IID_IAsyncOp_StorageFolder_ws
                                              : IID_IAsyncOp_StorageItem_ws;
        const char16_t *cls = (want_kind == 1) ? u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFile>"
                            : (want_kind == 2) ? u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFolder>"
                                               : u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.IStorageItem>";
        struct { DWORD attrs; DWORD ctLo, ctHi; DWORD atLo, atHi; DWORD wtLo, wtHi; DWORD szHi, szLo; } fad = {};
        auto get_attr_ex = (BOOL (WINAPI *)(const WCHAR *, int, void *))tt_builtin_lookup("kernel32", "GetFileAttributesExW");
        if (!get_attr_ex || !get_attr_ex((const WCHAR *)path.c_str(), 0, &fad)) {
            DWORD err = tt_get_last_error();
            *op = new (std::nothrow) CompletedOpenReadOp(nullptr, hr_from_win32(err ? err : 2), op_iid, cls);
            return *op ? S_OK : E_OUTOFMEMORY;
        }
        bool is_dir = (fad.attrs & 0x10u) != 0;
        if ((want_kind == 1 && is_dir) || (want_kind == 2 && !is_dir)) {
            *op = new (std::nothrow) CompletedOpenReadOp(nullptr, hr_from_win32(2 /* ERROR_FILE_NOT_FOUND */), op_iid, cls);
            return *op ? S_OK : E_OUTOFMEMORY;
        }
        int64_t created = (int64_t)(((uint64_t)fad.ctHi << 32) | fad.ctLo);
        auto *item = new (std::nothrow) StorageItemObj(std::move(path), fad.attrs, created);
        if (!item) return E_OUTOFMEMORY;
        tt::IInspectable *res = (want_kind == 1) ? static_cast<tt::IInspectable *>(item->as_file())
                              : (want_kind == 2) ? static_cast<tt::IInspectable *>(item->as_folder())
                                                 : static_cast<tt::IInspectable *>(item);
        *op = new (std::nothrow) CompletedOpenReadOp(res, S_OK, op_iid, cls);
        item->Release();
        return *op ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI AddOverloadDefaultMetadata(IStorageItem_ws *file, HSTRING *token) override
    { return Add(file, nullptr, token); }
    HRESULT WINAPI Add(IStorageItem_ws *file, HSTRING metadata, HSTRING *token) override
    {
        if (!token || !tt_mem_writable(token, sizeof(*token))) return E_POINTER;
        *token = nullptr;
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);
        struct AddBufs { std::u16string meta, path; };
        WsUnwindBox<AddBufs> ab;
        if (!ab) return E_OUTOFMEMORY;
        ab->meta = read_opt_hstr(metadata);
        if (!extract_item_path(file, ab->path)) return E_INVALIDARG;
        char buf[32];
        snprintf(buf, sizeof(buf), "tok_%u", next_tok.fetch_add(1));
        std::u16string t;
        for (const char *p = buf; *p; p++) t.push_back((char16_t)*p);
        {
            tt::ScopedLock lk(mu);
            entries[t] = { std::move(ab->path), std::move(ab->meta) };
        }
        return tt_hstring_create(t.c_str(), token);
    }
    HRESULT WINAPI AddOrReplaceOverloadDefaultMetadata(HSTRING token, IStorageItem_ws *file) override
    { return AddOrReplace(token, file, nullptr); }
    HRESULT WINAPI AddOrReplace(HSTRING token, IStorageItem_ws *file, HSTRING metadata) override
    {
        uint32_t len = 0;
        const WCHAR *buf = token ? tt_hstring_buffer(token, &len) : nullptr;
        if (!buf || !len) return E_INVALIDARG;
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);
        struct RepBufs { std::u16string key, meta, path; };
        WsUnwindBox<RepBufs> rb;
        if (!rb) return E_OUTOFMEMORY;
        if (!tt::try_str_reset_resize(rb->key, len)) return E_OUTOFMEMORY;
        memcpy(&rb->key[0], buf, (size_t)len * sizeof(char16_t));
        rb->meta = read_opt_hstr(metadata);
        if (!extract_item_path(file, rb->path)) return E_INVALIDARG;
        tt::ScopedLock lk(mu);
        entries[std::move(rb->key)] = { std::move(rb->path), std::move(rb->meta) };
        return S_OK;
    }
    HRESULT WINAPI GetItemAsync(HSTRING token, tt::IInspectable **op) override { return get_item_async_impl(token, 0, op); }
    HRESULT WINAPI GetFileAsync(HSTRING token, tt::IInspectable **op) override { return get_item_async_impl(token, 1, op); }
    HRESULT WINAPI GetFolderAsync(HSTRING token, tt::IInspectable **op) override { return get_item_async_impl(token, 2, op); }
    HRESULT WINAPI GetItemWithOptionsAsync(HSTRING token, DWORD, tt::IInspectable **op) override { return get_item_async_impl(token, 0, op); }
    HRESULT WINAPI GetFileWithOptionsAsync(HSTRING token, DWORD, tt::IInspectable **op) override { return get_item_async_impl(token, 1, op); }
    HRESULT WINAPI GetFolderWithOptionsAsync(HSTRING token, DWORD, tt::IInspectable **op) override { return get_item_async_impl(token, 2, op); }
    HRESULT WINAPI Remove(HSTRING token) override
    {
        uint32_t len = 0;
        const WCHAR *buf = token ? tt_hstring_buffer(token, &len) : nullptr;
        if (!buf || !len) return E_INVALIDARG;
        std::u16string key((const char16_t *)buf, len);
        tt::ScopedLock lk(mu);
        auto it = entries.find(key);
        if (it == entries.end()) return hr_from_win32(2 /* ERROR_FILE_NOT_FOUND */);
        entries.erase(it);
        return S_OK;
    }
    HRESULT WINAPI ContainsItem(HSTRING token, uint8_t *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        *value = 0;
        uint32_t len = 0;
        const WCHAR *buf = token ? tt_hstring_buffer(token, &len) : nullptr;
        if (!buf || !len) return S_OK;
        std::u16string key((const char16_t *)buf, len);
        uint8_t found = 0;
        {
            tt::ScopedLock lk(mu);
            found = entries.count(key) ? 1 : 0;
        }
        *value = found;
        return S_OK;
    }
    HRESULT WINAPI Clear(void) override
    {
        tt::ScopedLock lk(mu);
        entries.clear();
        return S_OK;
    }
    HRESULT WINAPI CheckAccess(IStorageItem_ws *file, uint8_t *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        *value = 0;
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);
        std::u16string path;
        if (!extract_item_path(file, path)) return E_INVALIDARG;
        std::u16string lp = lower_u16(path);
        uint8_t allowed = 0;
        {
            tt::ScopedLock lk(mu);
            for (const auto &kv : entries) {
                if (lower_u16(kv.second.path) == lp) { allowed = 1; break; }
            }
        }
        *value = allowed;
        return S_OK;
    }
    HRESULT WINAPI get_Entries(tt::IInspectable **value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        *value = nullptr;
        std::vector<std::pair<std::u16string, std::u16string>> snap;
        {
            tt::ScopedLock lk(mu);
            snap.reserve(entries.size());
            for (const auto &kv : entries) snap.emplace_back(kv.first, kv.second.metadata);
        }
        *value = new (std::nothrow) AccessListEntryViewObj(std::move(snap));
        return *value ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_MaximumItemsAllowed(uint32_t *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        *value = 1000;
        return S_OK;
    }
};

/* Real ISortColumnArray implementation */
struct SortColumnArrayObj final : ISortColumnArray_ws {
    std::atomic<ULONG> ref{1};
    int sort_type = 0;
    std::vector<SORTCOLUMN_ws> cols;

    explicit SortColumnArrayObj(int st) : sort_type(st) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_ISortColumnArray_) {
            AddRef(); *out = static_cast<ISortColumnArray_ws *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI GetCount(UINT *columnCount) override
    {
        if (!columnCount || !tt_mem_writable(columnCount, sizeof(*columnCount))) return E_POINTER;
        *columnCount = (UINT)cols.size();
        return S_OK;
    }
    HRESULT WINAPI GetAt(UINT index, SORTCOLUMN_ws *sortColumn) override
    {
        if (!sortColumn || !tt_mem_writable(sortColumn, sizeof(*sortColumn))) return E_POINTER;
        if (index >= cols.size()) { memset(sortColumn, 0, sizeof(*sortColumn)); return E_INVALIDARG; }
        *sortColumn = cols[index];
        return S_OK;
    }
    HRESULT WINAPI GetSortType(int *type) override
    {
        if (!type || !tt_mem_writable(type, sizeof(*type))) return E_POINTER;
        *type = sort_type;
        return S_OK;
    }
};

/* Real IEnumShellItems wrapping an IEnumIDList */
struct EnumShellItemsObj final : IEnumShellItems_ws {
    std::atomic<ULONG> ref{1};
    IEnumIDList_ws *inner;
    /* Takes pre-retained ownership of e (no guest AddRef inside new ctor). */
    explicit EnumShellItemsObj(IEnumIDList_ws *e) : inner(e) {}
    ~EnumShellItemsObj() { if (inner) tt::com_release_safe(inner); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IEnumShellItems_) {
            AddRef(); *out = static_cast<IEnumShellItems_ws *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI Next(ULONG celt, IShellItem_ws **rgelt, ULONG *pceltFetched) override
    {
        if (!rgelt || (celt > 1 && !pceltFetched)) return E_INVALIDARG;
        if (celt) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)celt, sizeof(*rgelt), &bytes) || !tt_mem_writable(rgelt, bytes))
                return E_POINTER;
            memset(rgelt, 0, bytes);
        }
        if (pceltFetched) {
            if (!tt_mem_writable(pceltFetched, sizeof(*pceltFetched))) return E_POINTER;
            *pceltFetched = 0;
        }
        if (!inner) return S_FALSE;
        if (!tt_probe_com_slots(inner, { 3 }, false)) return E_FAIL;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        auto create_item = (HRESULT (WINAPI *)(const void *, const GUID *, void **))tt_builtin_lookup("shell32", "SHCreateItemFromIDList");
        auto il_free = (void (WINAPI *)(void *))tt_builtin_lookup("shell32", "ILFree");
        auto *items = new (std::nothrow) std::vector<IShellItem_ws *>;
        if (!items) return E_OUTOFMEMORY;
        refs.hold(items, [](void *p) { delete static_cast<std::vector<IShellItem_ws *> *>(p); });
        for (ULONG i = 0; i < celt; i++) {
            void *pidl = nullptr;
            ULONG f = 0;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = inner->Next(1, &pidl, &f); }
            if (hr != S_OK || !f || !pidl) break;
            IShellItem_ws *si = nullptr;
            if (create_item) create_item(pidl, &IID_IShellItem_, (void **)&si);
            if (il_free) il_free(pidl);
            if (!si) continue;
            refs.hold(si, [](void *p) { tt::com_release_safe(static_cast<IShellItem_ws *>(p)); });
            items->push_back(si);
        }
        ULONG got = (ULONG)items->size();
        if (got && !tt_probe_poke_copy(rgelt, items->data(), (size_t)got * sizeof(*rgelt))) return E_POINTER;
        if (pceltFetched && !tt_probe_poke_copy(pceltFetched, &got, sizeof(got))) {
            IShellItem_ws *z = nullptr;
            for (ULONG i = 0; i < got; i++) (void)tt_probe_poke_copy(&rgelt[i], &z, sizeof(z));
            return E_POINTER;
        }
        for (ULONG i = 0; i < got; i++) refs.give((*items)[i]);
        return got == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        if (!inner) return S_FALSE;
        if (!tt_probe_com_slots(inner, { 4 }, false)) return E_FAIL;
        tt::AppCall app;
        return inner->Skip(celt);
    }
    HRESULT WINAPI Reset(void) override
    {
        if (!inner) return S_OK;
        if (!tt_probe_com_slots(inner, { 5 }, false)) return E_FAIL;
        tt::AppCall app;
        return inner->Reset();
    }
    HRESULT WINAPI Clone(IEnumShellItems_ws **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        *ppenum = nullptr;
        if (!inner || !tt_probe_com_slots(inner, { 6 }, false)) return E_FAIL;
        IEnumIDList_ws *cl = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = inner->Clone(&cl); }
        if (SUCCEEDED(hr) && cl) {
            if (!tt_probe_com_slots(cl, { 1, 2 }, false)) { tt::com_release_safe(cl); return E_FAIL; }
            auto *obj = new (std::nothrow) EnumShellItemsObj(cl);
            if (!obj) { tt::com_release_safe(cl); return E_OUTOFMEMORY; }
            IEnumShellItems_ws *out_enum = obj;
            if (!tt_probe_poke_copy(ppenum, &out_enum, sizeof(out_enum))) { obj->Release(); return E_POINTER; }
            return S_OK;
        }
        return E_FAIL;
    }
};

/* Real IEnumIDList (empty/enumerable file enumerator for STORAGE_CEnumFiles_CreateInstance) */
struct EmptyEnumIDListObj final : IEnumIDList_ws {
    std::atomic<ULONG> ref{1};
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IEnumIDList_) {
            AddRef(); *out = static_cast<IEnumIDList_ws *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI Next(ULONG celt, void **rgelt, ULONG *pceltFetched) override
    {
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        if (celt) {
            size_t bytes = 0;
            if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(*rgelt), &bytes) || !tt_mem_writable(rgelt, bytes))
                return E_POINTER;
        }
        if (pceltFetched) {
            if (!tt_mem_writable(pceltFetched, sizeof(*pceltFetched))) return E_POINTER;
            *pceltFetched = 0;
        }
        return celt == 0 ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override { return celt == 0 ? S_OK : S_FALSE; }
    HRESULT WINAPI Reset(void) override { return S_OK; }
    HRESULT WINAPI Clone(IEnumIDList_ws **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        *ppenum = new (std::nothrow) EmptyEnumIDListObj();
        return *ppenum ? S_OK : E_OUTOFMEMORY;
    }
};

/* Real empty IShellItemArray (+ IObjectArray tear-off) for CShellItemArray_CreateInstance */
struct EmptyShellItemArrayObj final : IShellItemArray_ws {
    struct ObjectArrayTearOff final : IObjectArray_ws {
        EmptyShellItemArrayObj *outer;
        explicit ObjectArrayTearOff(EmptyShellItemArrayObj *o) : outer(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return outer->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetCount(UINT *pcObjects) override
        {
            if (!pcObjects || !tt_mem_writable(pcObjects, sizeof(*pcObjects))) return E_POINTER;
            *pcObjects = 0;
            return S_OK;
        }
        HRESULT WINAPI GetAt(UINT, const GUID &riid, void **ppv) override
        {
            if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
            *ppv = nullptr;
            const GUID *piid = tt_refiid_ptr(riid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
            return E_INVALIDARG;
        }
    };
    std::atomic<ULONG> ref{1};
    ObjectArrayTearOff oa{this};

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IShellItemArray_) {
            AddRef(); *out = static_cast<IShellItemArray_ws *>(this); return S_OK;
        }
        if (*piid == IID_IObjectArray_) {
            AddRef(); *out = static_cast<IObjectArray_ws *>(&oa); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI BindToHandler(void *, const GUID *bhid, const GUID *riid, void **ppv) override
    {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
        *ppv = nullptr;
        if (!bhid || !tt_mem_readable(bhid, sizeof(*bhid)) || !riid || !tt_mem_readable(riid, sizeof(*riid)))
            return E_INVALIDARG;
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetPropertyStore(DWORD, const GUID *riid, void **ppv) override
    {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
        *ppv = nullptr;
        if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
        auto fn = (HRESULT (WINAPI *)(const GUID *, void **))tt_builtin_lookup("propsys", "PSCreateMemoryPropertyStore");
        return fn ? fn(riid, ppv) : E_FAIL;
    }
    HRESULT WINAPI GetPropertyDescriptionList(const void *keyType, const GUID *riid, void **ppv) override
    {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
        *ppv = nullptr;
        if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
        if (keyType && !tt_mem_readable(keyType, sizeof(PROPERTYKEY_ws))) return E_INVALIDARG;
        auto fn = (HRESULT (WINAPI *)(const WCHAR *, const GUID *, void **))
            tt_builtin_lookup("propsys", "PSGetPropertyDescriptionListFromString");
        return fn ? fn((const WCHAR *)u"prop:", riid, ppv) : E_FAIL;
    }
    HRESULT WINAPI GetAttributes(DWORD, ULONG, ULONG *psfgaoAttribs) override
    {
        if (!psfgaoAttribs || !tt_mem_writable(psfgaoAttribs, sizeof(*psfgaoAttribs))) return E_POINTER;
        *psfgaoAttribs = 0;
        return S_FALSE;
    }
    HRESULT WINAPI GetCount(DWORD *pdwNumItems) override
    {
        if (!pdwNumItems || !tt_mem_writable(pdwNumItems, sizeof(*pdwNumItems))) return E_POINTER;
        *pdwNumItems = 0;
        return S_OK;
    }
    HRESULT WINAPI GetItemAt(DWORD, IShellItem_ws **ppsi) override
    {
        if (!ppsi || !tt_mem_writable(ppsi, sizeof(*ppsi))) return E_POINTER;
        *ppsi = nullptr;
        return E_INVALIDARG;
    }
    HRESULT WINAPI EnumItems(void **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        *ppenum = new (std::nothrow) EnumShellItemsObj(nullptr);
        return *ppenum ? S_OK : E_OUTOFMEMORY;
    }
};

/* Real IRunnableTask for CTaskAddDoc_Create */
struct TaskAddDocObj final : IRunnableTask_ws {
    std::atomic<ULONG> ref{1};
    std::atomic<ULONG> state{0}; /* IRTIR_TASK_NOT_RUNNING */
    std::u16string path;
    explicit TaskAddDocObj(std::u16string p) : path(std::move(p)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IRunnableTask_) {
            AddRef(); *out = static_cast<IRunnableTask_ws *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++ref; }
    ULONG WINAPI Release() override { ULONG r = --ref; if (!r) delete this; return r; }
    HRESULT WINAPI Run(void) override
    {
        state.store(1 /* RUNNING */, std::memory_order_release);
        if (!path.empty()) {
            auto add_fn = (void (WINAPI *)(UINT, const void *))tt_builtin_lookup("shell32", "SHAddToRecentDocs");
            if (add_fn) add_fn(3 /* SHARD_PATHW */, path.c_str());
        }
        state.store(4 /* FINISHED */, std::memory_order_release);
        return S_OK;
    }
    HRESULT WINAPI Kill(BOOL) override { state.store(4, std::memory_order_release); return S_OK; }
    HRESULT WINAPI Suspend(void) override { state.store(2 /* SUSPENDED */, std::memory_order_release); return S_OK; }
    HRESULT WINAPI Resume(void) override { state.store(1 /* RUNNING */, std::memory_order_release); return S_OK; }
    ULONG WINAPI IsRunning(void) override { return state.load(std::memory_order_acquire); }
};

/* Shared mutable state backing Global_WindowsStorage_* and storage caches */
static pthread_mutex_t g_ws_state_mu = PTHREAD_MUTEX_INITIALIZER;
static std::set<std::pair<std::u16string, std::u16string>> g_pkg_path_grants;
static std::vector<std::u16string> g_frequent_places;
static std::map<DWORD, tt::TryBuf> g_provider_settings;
static std::map<DWORD, ULONG> g_change_reg_cookies;
static std::atomic<DWORD> g_next_change_cookie{1};
static std::atomic<uint64_t> g_library_cache_gen{1};
static std::atomic<uint64_t> g_verbs_cache_gen{1};

/* Backing globals for Global_WindowsStorage_* accessors */
static int g_ws_MaxIcons = 500;
static void *g_ws_FileClassSRWLock = nullptr;
alignas(8) static BYTE g_ws_MountPoint[64] = {};
static void *g_ws_pFileClassCacheTable = nullptr;
static void *g_ws_pFileHanderMap = nullptr;
static void *g_ws_rgshil[6] = {};
static BOOL g_ws_afNotRedirected[8] = {};
static int g_ws_ccIcon = 0;
alignas(8) static BYTE g_ws_csIconCache[64] = {};
alignas(8) static BYTE g_ws_csSCN[64] = {};
static std::atomic<int> g_ws_cs_init{0};
static DWORD g_ws_dwThreadBindCtx = 0xFFFFFFFFu;
static DWORD g_ws_dwThreadInitializing = 0;
static int g_ws_esServerMode = 0;
static BOOL g_ws_fEndInitialized = FALSE;
static BOOL g_ws_fIconCacheHasBeenSuccessfullyCreated = TRUE;
static BOOL g_ws_fIconCacheIsValid = TRUE;
static BOOL g_ws_fNeedsInitBroadcast = FALSE;
static HWND g_ws_hwndSCN = nullptr;
static int g_ws_iLastSysIcon = 0;
static int g_ws_iLastSystemColorDepth = 32;
static int g_ws_iUseLinkPrefix = -1;
static LONG g_ws_lProcessClassCount = 0;
static UINT g_ws_lrFlags = 0;
static int g_ws_nImageManagerVersion = 1;
static DWORD g_ws_tlsChangeClientProxy = 0xFFFFFFFFu;
static DWORD g_ws_tlsIconCache = 0xFFFFFFFFu;
static DWORD g_ws_tlsThreadFlags = 0xFFFFFFFFu;
static ULONG g_ws_ulNextID = 1;

static void ensure_ws_critical_sections()
{
    if (g_ws_cs_init.load(std::memory_order_acquire) == 2) return;
    tt::ScopedLock lk(g_ws_state_mu);
    if (g_ws_cs_init.load(std::memory_order_relaxed) == 2) return;
    auto init_cs = (void (WINAPI *)(void *))tt_builtin_lookup("kernel32", "InitializeCriticalSection");
    if (init_cs) {
        init_cs(g_ws_csIconCache);
        init_cs(g_ws_csSCN);
    }
    g_ws_cs_init.store(2, std::memory_order_release);
}

static DWORD *ensure_ws_tls_slot(DWORD &slot)
{
    if (__atomic_load_n(&slot, __ATOMIC_ACQUIRE) == 0xFFFFFFFFu) {
        tt::ScopedLock lk(g_ws_state_mu);
        if (__atomic_load_n(&slot, __ATOMIC_RELAXED) == 0xFFFFFFFFu) {
            auto tls_alloc = (DWORD (WINAPI *)(void))tt_builtin_lookup("kernel32", "TlsAlloc");
            if (tls_alloc) __atomic_store_n(&slot, tls_alloc(), __ATOMIC_RELEASE);
        }
    }
    return &slot;
}

static HRESULT create_storage_item_from_path_impl(const WCHAR *pszPath, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    std::u16string path;
    if (!read_wstr(pszPath, path) || path.empty()) return E_INVALIDARG;

    struct { DWORD attrs; DWORD ctLo, ctHi; DWORD atLo, atHi; DWORD wtLo, wtHi; DWORD szHi, szLo; } fad = {};
    auto get_attr_ex = (BOOL (WINAPI *)(const WCHAR *, int, void *))tt_builtin_lookup("kernel32", "GetFileAttributesExW");
    if (!get_attr_ex || !get_attr_ex((const WCHAR *)path.c_str(), 0 /* GetFileExInfoStandard */, &fad)) {
        DWORD err = tt_get_last_error();
        return hr_from_win32(err ? err : 2 /* ERROR_FILE_NOT_FOUND */);
    }
    int64_t created = (int64_t)(((uint64_t)fad.ctHi << 32) | fad.ctLo);
    auto *item = new (std::nothrow) StorageItemObj(std::move(path), fad.attrs, created);
    if (!item) return E_OUTOFMEMORY;
    HRESULT hr = item->QueryInterface(*riid, ppv);
    item->Release();
    return hr;
}

static HRESULT create_storage_item_from_shell_item_impl(IShellItem_ws *psi, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!psi || !tt_probe_com_slots(psi, { 5 }, false)) return E_INVALIDARG;
    GUID iid{};
    if (!riid || !tt_peek_copy(&iid, riid, sizeof(iid))) return E_INVALIDARG;
    WCHAR *pszPath = nullptr;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = psi->GetDisplayName(0x80058000u /* SIGDN_FILESYSPATH */, &pszPath); }
    if (FAILED(hr) || !pszPath) return FAILED(hr) ? hr : E_INVALIDARG;
    hr = create_storage_item_from_path_impl(pszPath, &iid, ppv);
    cotask_free(pszPath);
    return hr;
}

static bool path_is_equal_or_under(const std::u16string &cand_raw, const std::u16string &root_raw)
{
    std::u16string c = lower_u16(cand_raw), r = lower_u16(root_raw);
    for (char16_t &ch : c) if (ch == u'/') ch = u'\\';
    for (char16_t &ch : r) if (ch == u'/') ch = u'\\';
    while (r.size() > 3 && r.back() == u'\\') r.pop_back();
    while (c.size() > 3 && c.back() == u'\\') c.pop_back();
    if (r.empty() || c.size() < r.size()) return false;
    if (c.compare(0, r.size(), r) != 0) return false;
    return c.size() == r.size() || r.back() == u'\\' || c[r.size()] == u'\\';
}

struct IStorageFolderStatics_ws : tt::IInspectable {
    virtual HRESULT WINAPI GetFolderFromPathAsync(HSTRING path, tt::IInspectable **operation) = 0;
};

struct IStorageFileStatics_ws : tt::IInspectable {
    virtual HRESULT WINAPI GetFileFromPathAsync(HSTRING path, tt::IInspectable **operation) = 0;
    virtual HRESULT WINAPI GetFileFromApplicationUriAsync(IUriRuntimeClass_ws *uri, tt::IInspectable **operation) = 0;
    virtual HRESULT WINAPI CreateStreamedFileAsync(HSTRING displayName, tt::IUnknown *dataRequested, tt::IInspectable *thumbnail, tt::IInspectable **operation) = 0;
    virtual HRESULT WINAPI ReplaceWithStreamedFileAsync(IStorageFile_ws *fileToReplace, tt::IUnknown *dataRequested, tt::IInspectable *thumbnail, tt::IInspectable **operation) = 0;
    virtual HRESULT WINAPI CreateStreamedFileFromUriAsync(HSTRING displayName, IUriRuntimeClass_ws *uri, tt::IInspectable *thumbnail, tt::IInspectable **operation) = 0;
    virtual HRESULT WINAPI ReplaceWithStreamedFileFromUriAsync(IStorageFile_ws *fileToReplace, IUriRuntimeClass_ws *uri, tt::IInspectable *thumbnail, tt::IInspectable **operation) = 0;
};

static bool is_valid_storage_abs_path(const std::u16string &full)
{
    if (full.empty() || full.find(u'\0') != std::u16string::npos || full.find(u'/') != std::u16string::npos)
        return false;
    const char16_t *p = full.c_str();
    size_t n = full.size();
    if (tt_win_path_is_drive(p, n))
        return n >= 3 && p[2] == u'\\';
    if (tt_win_path_is_unc(p, n))
        return n >= 3 && p[2] != u'\\';
    if (tt_win_path_is_prefixed_disk(p, n))
        return n >= 7 && p[6] == u'\\';
    if (tt_win_path_is_prefixed_unc(p, n))
        return n >= 9 && p[8] != u'\\';
    return false;
}

static HRESULT get_storage_item_from_path_async(HSTRING path, bool want_folder, tt::IInspectable **op)
{
    if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
    *op = nullptr;
    const GUID &op_iid = want_folder ? IID_IAsyncOp_StorageFolder_ws : IID_IAsyncOp_StorageFile_ws;
    const char16_t *op_cls = want_folder
        ? u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFolder>"
        : u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFile>";
    uint32_t len = 0;
    const WCHAR *buf = path ? tt_hstring_buffer(path, &len) : nullptr;
    if (!buf || !len) {
        /* Win11 26100 (S142-RP-18): empty/NULL path returns S_OK with faulted IAsyncOperation (E_INVALIDARG). */
        *op = new (std::nothrow) CompletedOpenReadOp(nullptr, E_INVALIDARG, op_iid, op_cls);
        return *op ? S_OK : E_OUTOFMEMORY;
    }
    std::u16string full((const char16_t *)buf, len);
    if (!is_valid_storage_abs_path(full)) {
        *op = new (std::nothrow) CompletedOpenReadOp(nullptr, E_INVALIDARG, op_iid, op_cls);
        return *op ? S_OK : E_OUTOFMEMORY;
    }
    struct { DWORD attrs; DWORD ctLo, ctHi; DWORD atLo, atHi; DWORD wtLo, wtHi; DWORD szHi, szLo; } fad = {};
    auto gx = (BOOL (WINAPI *)(const WCHAR *, int, void *))tt_builtin_lookup("kernel32", "GetFileAttributesExW");
    if (!gx || !gx((const WCHAR *)full.c_str(), 0, &fad)) {
        DWORD e = tt_get_last_error();
        *op = new (std::nothrow) CompletedOpenReadOp(nullptr, hr_from_win32(e ? e : 2), op_iid, op_cls);
        return *op ? S_OK : E_OUTOFMEMORY;
    }
    bool is_dir = (fad.attrs & 0x10u) != 0;
    if (is_dir != want_folder) {
        *op = new (std::nothrow) CompletedOpenReadOp(nullptr, hr_from_win32(2), op_iid, op_cls);
        return *op ? S_OK : E_OUTOFMEMORY;
    }
    int64_t created = (int64_t)(((uint64_t)fad.ctHi << 32) | fad.ctLo);
    auto *obj = new (std::nothrow) StorageItemObj(std::move(full), fad.attrs, created);
    if (!obj) return E_OUTOFMEMORY;
    tt::IInspectable *res = want_folder
        ? static_cast<tt::IInspectable *>(obj->as_folder())
        : static_cast<tt::IInspectable *>(obj->as_file());
    *op = new (std::nothrow) CompletedOpenReadOp(res, S_OK, op_iid, op_cls);
    obj->Release();
    return *op ? S_OK : E_OUTOFMEMORY;
}

class StorageFolderFactory final : public tt::IActivationFactory {
    struct StaticsTearOff final : IStorageFolderStatics_ws {
        StorageFolderFactory *p;
        explicit StaticsTearOff(StorageFolderFactory *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI GetFolderFromPathAsync(HSTRING path, tt::IInspectable **op) override
        {
            return get_storage_item_from_path_async(path, true, op);
        }
    };
    std::atomic<ULONG> ref{1};
    StaticsTearOff statics{this};
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        GUID g{};
        memcpy(&g, piid, sizeof(g));
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject ||
            g == IID_IActivationFactory) {
            AddRef(); *out = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (g == IID_IStorageFolderStatics_ws) {
            AddRef(); *out = static_cast<IStorageFolderStatics_ws *>(&statics); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (!r) delete this; return r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return ws_get_iids(c, iids, { &IID_IActivationFactory, &IID_IStorageFolderStatics_ws }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        return E_NOTIMPL;
    }
};

class StorageFileFactory final : public tt::IActivationFactory {
    struct StaticsTearOff final : IStorageFileStatics_ws {
        StorageFileFactory *p;
        explicit StaticsTearOff(StorageFileFactory *o) : p(o) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **o) override { return p->QueryInterface(i, o); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI GetFileFromPathAsync(HSTRING path, tt::IInspectable **op) override
        {
            return get_storage_item_from_path_async(path, false, op);
        }
        static HRESULT extract_uri_string(IUriRuntimeClass_ws *uri, std::u16string &raw)
        {
            raw.clear();
            if (!uri) return E_INVALIDARG;
            if (!tt_probe_com_iface(uri, 7, true)) return E_POINTER;
            HSTRING hu = nullptr;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = uri->get_AbsoluteUri(&hu); }
            if (FAILED(hr) || !hu) return FAILED(hr) ? hr : E_INVALIDARG;
            uint32_t len = 0;
            const WCHAR *buf = tt_hstring_buffer(hu, &len);
            if (buf && len) raw.assign((const char16_t *)buf, len);
            auto del = (HRESULT (WINAPI *)(HSTRING))tt_builtin_lookup("combase", "WindowsDeleteString");
            if (del) del(hu);
            return raw.empty() ? E_INVALIDARG : S_OK;
        }
        HRESULT WINAPI GetFileFromApplicationUriAsync(IUriRuntimeClass_ws *uri, tt::IInspectable **op) override
        {
            if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
            *op = nullptr;
            std::u16string raw, win_path;
            HRESULT hr = extract_uri_string(uri, raw);
            if (FAILED(hr)) return hr;
            /* Win11 26100: ms-appdata:// requires package identity; unpackaged processes return faulted E_INVALIDARG op. */
            if (ws_is_appdata_uri(raw) && !ws_has_package_identity()) {
                auto *res = new (std::nothrow) CompletedOpenReadOp(nullptr, E_INVALIDARG, IID_IAsyncOp_StorageFile_ws,
                    u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFile>");
                if (!res) return E_OUTOFMEMORY;
                tt::IInspectable *out_op = res;
                if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res->Release(); return E_POINTER; }
                return S_OK;
            }
            if (!resolve_app_uri(raw, win_path)) return E_INVALIDARG;
            HSTRING hp = nullptr;
            hr = tt_hstring_create(win_path.c_str(), &hp);
            if (FAILED(hr) || !hp) return FAILED(hr) ? hr : E_OUTOFMEMORY;
            hr = get_storage_item_from_path_async(hp, false, op);
            auto del = (HRESULT (WINAPI *)(HSTRING))tt_builtin_lookup("combase", "WindowsDeleteString");
            if (del) del(hp);
            return hr;
        }
        HRESULT WINAPI CreateStreamedFileAsync(HSTRING displayName, tt::IUnknown *dataRequested, tt::IInspectable *, tt::IInspectable **op) override
        {
            if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
            *op = nullptr;
            uint32_t len = 0;
            const WCHAR *buf = displayName ? tt_hstring_buffer(displayName, &len) : nullptr;
            if (!buf || !len || !dataRequested) return E_INVALIDARG;
            WsUnwindBox<std::u16string> dn;
            if (!dn) return E_OUTOFMEMORY;
            if (!tt::try_str_reset_resize(*dn, len)) return E_OUTOFMEMORY;
            memcpy(&(*dn)[0], buf, (size_t)len * sizeof(char16_t));
            if (!tt_is_safe_win_child_name(*dn)) return E_INVALIDARG;
            if (!tt_probe_com_slots(dataRequested, { 0, 1, 2, 3 }, false)) return E_INVALIDARG;
            if (ws_streamed_handler_wrong_thread(dataRequested)) {
                auto *res = new (std::nothrow) CompletedOpenReadOp(nullptr, RPC_E_WRONG_THREAD_WS, IID_IAsyncOp_StorageFile_ws,
                    u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFile>");
                if (!res) return E_OUTOFMEMORY;
                tt::IInspectable *out_op = res;
                if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res->Release(); return E_POINTER; }
                return S_OK;
            }
            if (!tt::com_addref_safe(dataRequested)) return E_INVALIDARG;
            auto *sf = new (std::nothrow) StorageItemObj(std::move(*dn), 0x80u, 0,
                static_cast<IStreamedFileDataRequestedHandler_ws *>(dataRequested));
            if (!sf) { tt::com_release_safe(dataRequested); return E_OUTOFMEMORY; }
            auto *res = new (std::nothrow) CompletedOpenReadOp(sf->as_file(), S_OK, IID_IAsyncOp_StorageFile_ws,
                u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFile>");
            sf->Release();
            if (!res) return E_OUTOFMEMORY;
            tt::IInspectable *out_op = res;
            if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI ReplaceWithStreamedFileAsync(IStorageFile_ws *fileToReplace, tt::IUnknown *dataRequested, tt::IInspectable *, tt::IInspectable **op) override
        {
            if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
            *op = nullptr;
            if (!fileToReplace || !dataRequested) return E_INVALIDARG;
            if (!tt_probe_com_slots(dataRequested, { 0, 1, 2, 3 }, false)) return E_INVALIDARG;
            WsUnwindBox<std::u16string> target_path;
            if (!target_path) return E_OUTOFMEMORY;
            if (!ws_extract_storage_item_path(fileToReplace, *target_path) || target_path->empty())
                return E_INVALIDARG;
            if (ws_streamed_handler_wrong_thread(dataRequested)) {
                auto *res = new (std::nothrow) CompletedOpenReadOp(nullptr, RPC_E_WRONG_THREAD_WS, IID_IAsyncOp_StorageFile_ws,
                    u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFile>");
                if (!res) return E_OUTOFMEMORY;
                tt::IInspectable *out_op = res;
                if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res->Release(); return E_POINTER; }
                return S_OK;
            }
            if (!tt::com_addref_safe(dataRequested)) return E_INVALIDARG;
            auto *sf = new (std::nothrow) StorageItemObj(std::move(*target_path), 0x80u, 0,
                static_cast<IStreamedFileDataRequestedHandler_ws *>(dataRequested));
            if (!sf) { tt::com_release_safe(dataRequested); return E_OUTOFMEMORY; }
            auto *res = new (std::nothrow) CompletedOpenReadOp(sf->as_file(), S_OK, IID_IAsyncOp_StorageFile_ws,
                u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFile>");
            sf->Release();
            if (!res) return E_OUTOFMEMORY;
            tt::IInspectable *out_op = res;
            if (!tt_probe_poke_copy(op, &out_op, sizeof(out_op))) { res->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI CreateStreamedFileFromUriAsync(HSTRING displayName, IUriRuntimeClass_ws *uri, tt::IInspectable *, tt::IInspectable **op) override
        {
            if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
            *op = nullptr;
            uint32_t len = 0;
            const WCHAR *buf = displayName ? tt_hstring_buffer(displayName, &len) : nullptr;
            if (!buf || !len) return E_INVALIDARG;
            WsUnwindBox<std::u16string> dn;
            if (!dn) return E_OUTOFMEMORY;
            if (!tt::try_str_reset_resize(*dn, len)) return E_OUTOFMEMORY;
            memcpy(&(*dn)[0], buf, (size_t)len * sizeof(char16_t));
            if (!tt_is_safe_win_child_name(*dn)) return E_INVALIDARG;
            std::u16string raw;
            HRESULT hr = extract_uri_string(uri, raw);
            if (FAILED(hr)) return hr;
            auto *sf = new (std::nothrow) StorageItemObj(std::move(*dn), 0x80u, 0, nullptr, std::move(raw));
            if (!sf) return E_OUTOFMEMORY;
            *op = new (std::nothrow) CompletedOpenReadOp(sf->as_file(), S_OK, IID_IAsyncOp_StorageFile_ws,
                u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFile>");
            sf->Release();
            return *op ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI ReplaceWithStreamedFileFromUriAsync(IStorageFile_ws *fileToReplace, IUriRuntimeClass_ws *uri, tt::IInspectable *, tt::IInspectable **op) override
        {
            if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
            *op = nullptr;
            if (!fileToReplace) return E_INVALIDARG;
            WsUnwindBox<std::u16string> target_path;
            if (!target_path) return E_OUTOFMEMORY;
            if (!ws_extract_storage_item_path(fileToReplace, *target_path) || target_path->empty())
                return E_INVALIDARG;
            std::u16string raw;
            HRESULT hr = extract_uri_string(uri, raw);
            if (FAILED(hr)) return hr;
            auto *sf = new (std::nothrow) StorageItemObj(std::move(*target_path), 0x80u, 0, nullptr, std::move(raw));
            if (!sf) return E_OUTOFMEMORY;
            *op = new (std::nothrow) CompletedOpenReadOp(sf->as_file(), S_OK, IID_IAsyncOp_StorageFile_ws,
                u"Windows.Foundation.IAsyncOperation`1<Windows.Storage.StorageFile>");
            sf->Release();
            return *op ? S_OK : E_OUTOFMEMORY;
        }
    };
    std::atomic<ULONG> ref{1};
    StaticsTearOff statics{this};
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        GUID g{};
        memcpy(&g, piid, sizeof(g));
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject ||
            g == IID_IActivationFactory) {
            AddRef(); *out = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (g == IID_IStorageFileStatics_ws) {
            AddRef(); *out = static_cast<IStorageFileStatics_ws *>(&statics); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (!r) delete this; return r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return ws_get_iids(c, iids, { &IID_IActivationFactory, &IID_IStorageFileStatics_ws }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        return E_NOTIMPL;
    }
};

static HRESULT get_storage_folder_factory(const GUID &iid, void **out)
{
    auto *f = new (std::nothrow) StorageFolderFactory();
    if (!f) { if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}

static HRESULT get_storage_file_factory(const GUID &iid, void **out)
{
    auto *f = new (std::nothrow) StorageFileFactory();
    if (!f) { if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}

} // namespace tt_windows_storage

void *tt_ras_inside(void *ras)
{
    using namespace tt_windows_storage;
    void *v = g_inmem_vtbl.load(std::memory_order_relaxed);
    return v && *(void **)ras == v ? static_cast<InMemoryRasObj *>(static_cast<IRandomAccessStream_ *>(ras))->inner : ras;
}
TT_WINRT_CLASS(ws_inmem_ras, u"Windows.Storage.Streams.InMemoryRandomAccessStream", tt_windows_storage::get_inmem_ras_factory)
TT_WINRT_CLASS(ws_ras_ref, u"Windows.Storage.Streams.RandomAccessStreamReference", tt_windows_storage::get_ras_ref_factory)
TT_WINRT_CLASS(ws_storage_folder, u"Windows.Storage.StorageFolder", tt_windows_storage::get_storage_folder_factory)
TT_WINRT_CLASS(ws_storage_file, u"Windows.Storage.StorageFile", tt_windows_storage::get_storage_file_factory)

/* ------------------------------------------------------------------ DLL entry points */

static WINAPI BOOL tt_ws_DllMain(HMODULE hinst, DWORD reason, void *reserved)
{
    (void)hinst; (void)reason; (void)reserved;
    return TRUE;
}

static WINAPI HRESULT tt_ws_DllCanUnloadNow(void)
{
    return S_FALSE;
}

static WINAPI HRESULT tt_ws_DllRegisterServer(void)
{
    return S_OK;
}

static WINAPI HRESULT tt_ws_DllUnregisterServer(void)
{
    return S_OK;
}

static WINAPI HRESULT tt_ws_DllGetClassObject(const GUID *clsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!clsid || !riid || !tt_mem_readable(clsid, sizeof(*clsid)) || !tt_mem_readable(riid, sizeof(*riid)))
        return E_INVALIDARG;
    auto sh_gco = (HRESULT (WINAPI *)(const GUID *, const GUID *, void **))tt_builtin_lookup("shell32", "DllGetClassObject");
    if (sh_gco) {
        HRESULT hr = sh_gco(clsid, riid, ppv);
        if (SUCCEEDED(hr)) return hr;
    }
    return CLASS_E_CLASSNOTAVAILABLE;
}

static WINAPI HRESULT tt_ws_DllGetActivationFactory(HSTRING classid, tt::IActivationFactory **factory)
{
    if (!factory || !tt_mem_writable(factory, sizeof(*factory))) return E_POINTER;
    *factory = nullptr;
    if (!classid) return E_INVALIDARG;
    uint32_t len = 0;
    const WCHAR *buf = tt_hstring_buffer(classid, &len);
    if (!buf || !len) return CLASS_E_CLASSNOTAVAILABLE;
    std::u16string cls((const char16_t *)buf, len);
    if (cls == u"Windows.Storage.Streams.InMemoryRandomAccessStream") {
        return tt_windows_storage::get_inmem_ras_factory(IID_IActivationFactory, (void **)factory);
    }
    if (cls == u"Windows.Storage.Streams.RandomAccessStreamReference") {
        return tt_windows_storage::get_ras_ref_factory(IID_IActivationFactory, (void **)factory);
    }
    if (cls == u"Windows.Storage.StorageFolder") {
        return tt_windows_storage::get_storage_folder_factory(IID_IActivationFactory, (void **)factory);
    }
    if (cls == u"Windows.Storage.StorageFile") {
        return tt_windows_storage::get_storage_file_factory(IID_IActivationFactory, (void **)factory);
    }
    if (cls == u"Windows.Storage.KnownFolders" || cls == u"Windows.Storage.PathIO") {
        return tt_winrt_get_class_factory(cls.c_str(), IID_IActivationFactory, (void **)factory);
    }
    return CLASS_E_CLASSNOTAVAILABLE;
}

/* ------------------------------------------------------------------ 82 Wine-implemented forwards */

static WINAPI ULONG tt_ws_SHChangeNotifyRegister(HWND hwnd, int sources, LONG events, UINT msg, int entries, const void *shcne)
{
    WS_FN("shell32", SHChangeNotifyRegister, ULONG (WINAPI *)(HWND, int, LONG, UINT, int, const void *));
    return fn ? fn(hwnd, sources, events, msg, entries, shcne) : 0;
}
static WINAPI BOOL tt_ws_SHChangeNotifyDeregister(ULONG id)
{
    WS_FN("shell32", SHChangeNotifyDeregister, BOOL (WINAPI *)(ULONG));
    return fn ? fn(id) : FALSE;
}
static WINAPI HRESULT tt_ws_ILSaveToStream(void *pstm, const void *pidl)
{
    WS_FN("shell32", ILSaveToStream, HRESULT (WINAPI *)(void *, const void *));
    return fn ? fn(pstm, pidl) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHILCreateFromPath(const WCHAR *path, void **ppidl, ULONG *attrs)
{
    WS_FN("shell32", SHILCreateFromPath, HRESULT (WINAPI *)(const WCHAR *, void **, ULONG *));
    return fn ? fn(path, ppidl, attrs) : E_FAIL;
}
static WINAPI BOOL tt_ws_IsLFNDriveW(const WCHAR *root)
{
    WS_FN("shell32", IsLFNDriveW, BOOL (WINAPI *)(const WCHAR *));
    return fn ? fn(root) : FALSE;
}
static WINAPI void tt_ws_SHGetSetSettings(void *lpss, DWORD mask, BOOL bSet)
{
    WS_FN("shell32", SHGetSetSettings, void (WINAPI *)(void *, DWORD, BOOL));
    if (fn) fn(lpss, mask, bSet);
}
static WINAPI HRESULT tt_ws_SHCreateStdEnumFmtEtc(UINT cfmt, const void *afmt, void **ppenum)
{
    WS_FN("shell32", SHCreateStdEnumFmtEtc, HRESULT (WINAPI *)(UINT, const void *, void **));
    return fn ? fn(cfmt, afmt, ppenum) : E_FAIL;
}
static WINAPI BOOL tt_ws_PathYetAnotherMakeUniqueName(WCHAR *dst, const WCHAR *path, const WCHAR *short_name, const WCHAR *long_name)
{
    WS_FN("shell32", PathYetAnotherMakeUniqueName, BOOL (WINAPI *)(WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *));
    return fn ? fn(dst, path, short_name, long_name) : FALSE;
}
static WINAPI BOOL tt_ws_SHFindFiles(const void *pidlFolder, const void *pidlSaveFile)
{
    WS_FN("shell32", SHFindFiles, BOOL (WINAPI *)(const void *, const void *));
    return fn ? fn(pidlFolder, pidlSaveFile) : FALSE;
}
static WINAPI DWORD tt_ws_SHRestricted(DWORD rest)
{
    WS_FN("shell32", SHRestricted, DWORD (WINAPI *)(DWORD));
    return fn ? fn(rest) : 0;
}
static WINAPI HRESULT tt_ws_SHCLSIDFromString(const WCHAR *str, GUID *clsid)
{
    WS_FN("shell32", SHCLSIDFromString, HRESULT (WINAPI *)(const WCHAR *, GUID *));
    return fn ? fn(str, clsid) : E_FAIL;
}
static WINAPI HANDLE tt_ws_SHChangeNotification_Lock(HANDLE hChange, DWORD dwProcId, void ***pppidl, LONG *plEvent)
{
    WS_FN("shell32", SHChangeNotification_Lock, HANDLE (WINAPI *)(HANDLE, DWORD, void ***, LONG *));
    return fn ? fn(hChange, dwProcId, pppidl, plEvent) : nullptr;
}
static WINAPI BOOL tt_ws_SHChangeNotification_Unlock(HANDLE hLock)
{
    WS_FN("shell32", SHChangeNotification_Unlock, BOOL (WINAPI *)(HANDLE));
    return fn ? fn(hLock) : FALSE;
}
static WINAPI BOOL tt_ws_IsUserAnAdmin(void)
{
    WS_FN("shell32", IsUserAnAdmin, BOOL (WINAPI *)(void));
    return fn ? fn() : FALSE;
}
static WINAPI UINT tt_ws_DragQueryFileW(HANDLE hDrop, UINT iFile, WCHAR *lpszFile, UINT cch)
{
    WS_FN("shell32", DragQueryFileW, UINT (WINAPI *)(HANDLE, UINT, WCHAR *, UINT));
    return fn ? fn(hDrop, iFile, lpszFile, cch) : 0;
}
static WINAPI void *tt_ws_ILAppendID(void *pidl, const void *pmkid, BOOL fAppend)
{
    WS_FN("shell32", ILAppendID, void *(WINAPI *)(void *, const void *, BOOL));
    return fn ? fn(pidl, pmkid, fAppend) : nullptr;
}
static WINAPI void *tt_ws_ILClone(const void *pidl)
{
    WS_FN("shell32", ILClone, void *(WINAPI *)(const void *));
    return fn ? fn(pidl) : nullptr;
}
static WINAPI void *tt_ws_ILCloneFirst(const void *pidl)
{
    WS_FN("shell32", ILCloneFirst, void *(WINAPI *)(const void *));
    return fn ? fn(pidl) : nullptr;
}
static WINAPI void *tt_ws_ILCombine(const void *pidl1, const void *pidl2)
{
    WS_FN("shell32", ILCombine, void *(WINAPI *)(const void *, const void *));
    return fn ? fn(pidl1, pidl2) : nullptr;
}
static WINAPI void *tt_ws_ILFindChild(const void *pidlParent, const void *pidlChild)
{
    WS_FN("shell32", ILFindChild, void *(WINAPI *)(const void *, const void *));
    return fn ? fn(pidlParent, pidlChild) : nullptr;
}
static WINAPI void *tt_ws_ILFindLastID(const void *pidl)
{
    WS_FN("shell32", ILFindLastID, void *(WINAPI *)(const void *));
    return fn ? fn(pidl) : nullptr;
}
static WINAPI void tt_ws_ILFree(void *pidl)
{
    WS_FN("shell32", ILFree, void (WINAPI *)(void *));
    if (fn) fn(pidl);
}
static WINAPI void *tt_ws_ILGetNext(const void *pidl)
{
    WS_FN("shell32", ILGetNext, void *(WINAPI *)(const void *));
    return fn ? fn(pidl) : nullptr;
}
static WINAPI UINT tt_ws_ILGetSize(const void *pidl)
{
    WS_FN("shell32", ILGetSize, UINT (WINAPI *)(const void *));
    return fn ? fn(pidl) : 0;
}
static WINAPI BOOL tt_ws_ILIsEqual(const void *pidl1, const void *pidl2)
{
    WS_FN("shell32", ILIsEqual, BOOL (WINAPI *)(const void *, const void *));
    return fn ? fn(pidl1, pidl2) : FALSE;
}
static WINAPI BOOL tt_ws_ILIsParent(const void *pidl1, const void *pidl2, BOOL fImmediate)
{
    WS_FN("shell32", ILIsParent, BOOL (WINAPI *)(const void *, const void *, BOOL));
    return fn ? fn(pidl1, pidl2, fImmediate) : FALSE;
}
static WINAPI BOOL tt_ws_ILRemoveLastID(void *pidl)
{
    WS_FN("shell32", ILRemoveLastID, BOOL (WINAPI *)(void *));
    return fn ? fn(pidl) : FALSE;
}
static WINAPI int tt_ws_PathCleanupSpec(const WCHAR *pszDir, WCHAR *pszSpec)
{
    WS_FN("shell32", PathCleanupSpec, int (WINAPI *)(const WCHAR *, WCHAR *));
    return fn ? fn(pszDir, pszSpec) : 0;
}
static WINAPI BOOL tt_ws_PathIsExe(const WCHAR *szfile)
{
    WS_FN("shell32", PathIsExe, BOOL (WINAPI *)(const WCHAR *));
    return fn ? fn(szfile) : FALSE;
}
static WINAPI BOOL tt_ws_PathMakeUniqueName(WCHAR *pszUniqueName, UINT cchMax, const WCHAR *pszTemplate, const WCHAR *pszLongPlate, const WCHAR *pszDir)
{
    WS_FN("shell32", PathMakeUniqueName, BOOL (WINAPI *)(WCHAR *, UINT, const WCHAR *, const WCHAR *, const WCHAR *));
    return fn ? fn(pszUniqueName, cchMax, pszTemplate, pszLongPlate, pszDir) : FALSE;
}
static WINAPI HRESULT tt_ws_SHAssocEnumHandlers(const WCHAR *pszExtra, DWORD afFilter, void **ppEnumHandler)
{
    WS_FN("shell32", SHAssocEnumHandlers, HRESULT (WINAPI *)(const WCHAR *, DWORD, void **));
    return fn ? fn(pszExtra, afFilter, ppEnumHandler) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHAssocEnumHandlersForProtocolByApplication(const WCHAR *protocol, const GUID *riid, void **enumHandlers)
{
    WS_FN("shell32", SHAssocEnumHandlersForProtocolByApplication, HRESULT (WINAPI *)(const WCHAR *, const GUID *, void **));
    return fn ? fn(protocol, riid, enumHandlers) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHBindToFolderIDListParent(void *psfRoot, const void *pidl, const GUID *riid, void **ppv, const void **ppidlLast)
{
    WS_FN("shell32", SHBindToFolderIDListParent, HRESULT (WINAPI *)(void *, const void *, const GUID *, void **, const void **));
    return fn ? fn(psfRoot, pidl, riid, ppv, ppidlLast) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHBindToObject(void *psf, const void *pidl, void *pbc, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHBindToObject, HRESULT (WINAPI *)(void *, const void *, void *, const GUID *, void **));
    return fn ? fn(psf, pidl, pbc, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHBindToParent(const void *pidl, const GUID *riid, void **ppv, const void **ppidlLast)
{
    WS_FN("shell32", SHBindToParent, HRESULT (WINAPI *)(const void *, const GUID *, void **, const void **));
    return fn ? fn(pidl, riid, ppv, ppidlLast) : E_FAIL;
}
static WINAPI void tt_ws_SHChangeNotify(LONG wEventId, UINT uFlags, const void *dwItem1, const void *dwItem2)
{
    WS_FN("shell32", SHChangeNotify, void (WINAPI *)(LONG, UINT, const void *, const void *));
    if (fn) fn(wEventId, uFlags, dwItem1, dwItem2);
}
static WINAPI HRESULT tt_ws_SHCreateAssociationRegistration(const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateAssociationRegistration, HRESULT (WINAPI *)(const GUID *, void **));
    return fn ? fn(riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateDataObject(const void *pidlFolder, UINT cidl, const void *const *apidl, void *pdtInner, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateDataObject, HRESULT (WINAPI *)(const void *, UINT, const void *const *, void *, const GUID *, void **));
    return fn ? fn(pidlFolder, cidl, apidl, pdtInner, riid, ppv) : E_FAIL;
}
static WINAPI int tt_ws_SHCreateDirectory(HWND hwnd, const WCHAR *pszPath)
{
    WS_FN("shell32", SHCreateDirectory, int (WINAPI *)(HWND, const WCHAR *));
    return fn ? fn(hwnd, pszPath) : ERROR_INVALID_PARAMETER;
}
static WINAPI int tt_ws_SHCreateDirectoryExA(HWND hwnd, const char *pszPath, const void *psa)
{
    WS_FN("shell32", SHCreateDirectoryExA, int (WINAPI *)(HWND, const char *, const void *));
    return fn ? fn(hwnd, pszPath, psa) : ERROR_INVALID_PARAMETER;
}
static WINAPI int tt_ws_SHCreateDirectoryExW(HWND hwnd, const WCHAR *pszPath, const void *psa)
{
    WS_FN("shell32", SHCreateDirectoryExW, int (WINAPI *)(HWND, const WCHAR *, const void *));
    return fn ? fn(hwnd, pszPath, psa) : ERROR_INVALID_PARAMETER;
}
static WINAPI HRESULT tt_ws_SHCreateItemFromIDList(const void *pidl, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateItemFromIDList, HRESULT (WINAPI *)(const void *, const GUID *, void **));
    return fn ? fn(pidl, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateItemFromParsingName(const WCHAR *pszPath, void *pbc, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateItemFromParsingName, HRESULT (WINAPI *)(const WCHAR *, void *, const GUID *, void **));
    return fn ? fn(pszPath, pbc, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateItemFromRelativeName(void *psiParent, const WCHAR *pszName, void *pbc, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateItemFromRelativeName, HRESULT (WINAPI *)(void *, const WCHAR *, void *, const GUID *, void **));
    return fn ? fn(psiParent, pszName, pbc, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateItemInKnownFolder(const GUID *kfid, DWORD dwKFFlags, const WCHAR *pszItem, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateItemInKnownFolder, HRESULT (WINAPI *)(const GUID *, DWORD, const WCHAR *, const GUID *, void **));
    return fn ? fn(kfid, dwKFFlags, pszItem, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateItemWithParent(const void *pidlParent, void *psfParent, const void *pidl, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateItemWithParent, HRESULT (WINAPI *)(const void *, void *, const void *, const GUID *, void **));
    return fn ? fn(pidlParent, psfParent, pidl, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateShellItemArray(const void *pidlParent, void *psf, UINT cidl, const void *const *ppidl, void **ppsiItemArray)
{
    WS_FN("shell32", SHCreateShellItemArray, HRESULT (WINAPI *)(const void *, void *, UINT, const void *const *, void **));
    return fn ? fn(pidlParent, psf, cidl, ppidl, ppsiItemArray) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateShellItemArrayFromDataObject(void *pdo, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateShellItemArrayFromDataObject, HRESULT (WINAPI *)(void *, const GUID *, void **));
    return fn ? fn(pdo, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateShellItemArrayFromIDLists(UINT cidl, const void *const *rgpidl, void **ppsiItemArray)
{
    WS_FN("shell32", SHCreateShellItemArrayFromIDLists, HRESULT (WINAPI *)(UINT, const void *const *, void **));
    return fn ? fn(cidl, rgpidl, ppsiItemArray) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCreateShellItemArrayFromShellItem(void *psi, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateShellItemArrayFromShellItem, HRESULT (WINAPI *)(void *, const GUID *, void **));
    return fn ? fn(psi, riid, ppv) : E_FAIL;
}
static WINAPI void tt_ws_SHFlushSFCache(void)
{
    WS_FN("shell32", SHFlushSFCache, void (WINAPI *)(void));
    if (fn) fn();
}
static WINAPI HRESULT tt_ws_SHGetDesktopFolder(void **ppshf)
{
    WS_FN("shell32", SHGetDesktopFolder, HRESULT (WINAPI *)(void **));
    return fn ? fn(ppshf) : E_FAIL;
}
static WINAPI DWORD_PTR tt_ws_SHGetFileInfoW(const WCHAR *pszPath, DWORD dwFileAttributes, void *psfi, UINT cbFileInfo, UINT uFlags)
{
    WS_FN("shell32", SHGetFileInfoW, DWORD_PTR (WINAPI *)(const WCHAR *, DWORD, void *, UINT, UINT));
    return fn ? fn(pszPath, dwFileAttributes, psfi, cbFileInfo, uFlags) : 0;
}
static WINAPI HRESULT tt_ws_SHGetFolderLocation(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, void **ppidl)
{
    WS_FN("shell32", SHGetFolderLocation, HRESULT (WINAPI *)(HWND, int, HANDLE, DWORD, void **));
    return fn ? fn(hwnd, csidl, hToken, dwFlags, ppidl) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetFolderPathA(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, char *pszPath)
{
    WS_FN("shell32", SHGetFolderPathA, HRESULT (WINAPI *)(HWND, int, HANDLE, DWORD, char *));
    return fn ? fn(hwnd, csidl, hToken, dwFlags, pszPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetFolderPathAndSubDirA(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, const char *pszSubDir, char *pszPath)
{
    WS_FN("shell32", SHGetFolderPathAndSubDirA, HRESULT (WINAPI *)(HWND, int, HANDLE, DWORD, const char *, char *));
    return fn ? fn(hwnd, csidl, hToken, dwFlags, pszSubDir, pszPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetFolderPathAndSubDirW(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, const WCHAR *pszSubDir, WCHAR *pszPath)
{
    WS_FN("shell32", SHGetFolderPathAndSubDirW, HRESULT (WINAPI *)(HWND, int, HANDLE, DWORD, const WCHAR *, WCHAR *));
    return fn ? fn(hwnd, csidl, hToken, dwFlags, pszSubDir, pszPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetFolderPathEx(const GUID *rfid, DWORD dwFlags, HANDLE hToken, WCHAR *pszPath, DWORD cchPath)
{
    WS_FN("shell32", SHGetFolderPathEx, HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, WCHAR *, DWORD));
    return fn ? fn(rfid, dwFlags, hToken, pszPath, cchPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetFolderPathW(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, WCHAR *pszPath)
{
    WS_FN("shell32", SHGetFolderPathW, HRESULT (WINAPI *)(HWND, int, HANDLE, DWORD, WCHAR *));
    return fn ? fn(hwnd, csidl, hToken, dwFlags, pszPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetIDListFromObject(void *punk, void **ppidl)
{
    WS_FN("shell32", SHGetIDListFromObject, HRESULT (WINAPI *)(void *, void **));
    return fn ? fn(punk, ppidl) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetInstanceExplorer(void **ppunk)
{
    WS_FN("shell32", SHGetInstanceExplorer, HRESULT (WINAPI *)(void **));
    return fn ? fn(ppunk) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetItemFromObject(void *punk, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHGetItemFromObject, HRESULT (WINAPI *)(void *, const GUID *, void **));
    return fn ? fn(punk, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetKnownFolderIDList(const GUID *rfid, DWORD dwFlags, HANDLE hToken, void **ppidl)
{
    WS_FN("shell32", SHGetKnownFolderIDList, HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, void **));
    return fn ? fn(rfid, dwFlags, hToken, ppidl) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetKnownFolderItem(const GUID *rfid, DWORD dwFlags, HANDLE hToken, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHGetKnownFolderItem, HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, const GUID *, void **));
    return fn ? fn(rfid, dwFlags, hToken, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetKnownFolderPath(const GUID *rfid, DWORD dwFlags, HANDLE hToken, WCHAR **ppszPath)
{
    WS_FN("shell32", SHGetKnownFolderPath, HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, WCHAR **));
    return fn ? fn(rfid, dwFlags, hToken, ppszPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetNameFromIDList(const void *pidl, DWORD sigdnName, WCHAR **ppszName)
{
    WS_FN("shell32", SHGetNameFromIDList, HRESULT (WINAPI *)(const void *, DWORD, WCHAR **));
    return fn ? fn(pidl, sigdnName, ppszName) : E_FAIL;
}
static WINAPI BOOL tt_ws_SHGetPathFromIDListEx(const void *pidl, WCHAR *pszPath, DWORD cchPath, DWORD uOpts)
{
    WS_FN("shell32", SHGetPathFromIDListEx, BOOL (WINAPI *)(const void *, WCHAR *, DWORD, DWORD));
    return fn ? fn(pidl, pszPath, cchPath, uOpts) : FALSE;
}
static WINAPI BOOL tt_ws_SHGetPathFromIDListW(const void *pidl, WCHAR *pszPath)
{
    WS_FN("shell32", SHGetPathFromIDListW, BOOL (WINAPI *)(const void *, WCHAR *));
    return fn ? fn(pidl, pszPath) : FALSE;
}
static WINAPI HRESULT tt_ws_SHGetSpecialFolderLocation(HWND hwnd, int csidl, void **ppidl)
{
    WS_FN("shell32", SHGetSpecialFolderLocation, HRESULT (WINAPI *)(HWND, int, void **));
    return fn ? fn(hwnd, csidl, ppidl) : E_FAIL;
}
static WINAPI BOOL tt_ws_SHGetSpecialFolderPathA(HWND hwnd, char *pszPath, int csidl, BOOL fCreate)
{
    WS_FN("shell32", SHGetSpecialFolderPathA, BOOL (WINAPI *)(HWND, char *, int, BOOL));
    return fn ? fn(hwnd, pszPath, csidl, fCreate) : FALSE;
}
static WINAPI BOOL tt_ws_SHGetSpecialFolderPathW(HWND hwnd, WCHAR *pszPath, int csidl, BOOL fCreate)
{
    WS_FN("shell32", SHGetSpecialFolderPathW, BOOL (WINAPI *)(HWND, WCHAR *, int, BOOL));
    return fn ? fn(hwnd, pszPath, csidl, fCreate) : FALSE;
}
static WINAPI HRESULT tt_ws_SHGetStockIconInfo(UINT siid, UINT uFlags, void *psii)
{
    WS_FN("shell32", SHGetStockIconInfo, HRESULT (WINAPI *)(UINT, UINT, void *));
    return fn ? fn(siid, uFlags, psii) : E_FAIL;
}
static WINAPI int tt_ws_SHHandleUpdateImage(const void *pidlExtra)
{
    WS_FN("shell32", SHHandleUpdateImage, int (WINAPI *)(const void *));
    return fn ? fn(pidlExtra) : -1;
}
static WINAPI HRESULT tt_ws_SHOpenFolderAndSelectItems(const void *pidlFolder, UINT cidl, const void *const *apidl, DWORD dwFlags)
{
    WS_FN("shell32", SHOpenFolderAndSelectItems, HRESULT (WINAPI *)(const void *, UINT, const void *const *, DWORD));
    return fn ? fn(pidlFolder, cidl, apidl, dwFlags) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHParseDisplayName(const WCHAR *pszName, void *pbc, void **ppidl, ULONG sfgaoIn, ULONG *psfgaoOut)
{
    WS_FN("shell32", SHParseDisplayName, HRESULT (WINAPI *)(const WCHAR *, void *, void **, ULONG, ULONG *));
    return fn ? fn(pszName, pbc, ppidl, sfgaoIn, psfgaoOut) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHSetLocalizedName(const WCHAR *pszPath, const WCHAR *pszResModule, int idsRes)
{
    WS_FN("shell32", SHSetLocalizedName, HRESULT (WINAPI *)(const WCHAR *, const WCHAR *, int));
    return fn ? fn(pszPath, pszResModule, idsRes) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHSetTemporaryPropertyForItem(void *psi, const void *propkey, const void *propvar)
{
    WS_FN("shell32", SHSetTemporaryPropertyForItem, HRESULT (WINAPI *)(void *, const void *, const void *));
    return fn ? fn(psi, propkey, propvar) : E_FAIL;
}
static WINAPI void tt_ws_SHUpdateImageA(const char *pszHashItem, int iIndex, UINT uFlags, int iImageIndex)
{
    WS_FN("shell32", SHUpdateImageA, void (WINAPI *)(const char *, int, UINT, int));
    if (fn) fn(pszHashItem, iIndex, uFlags, iImageIndex);
}
static WINAPI void tt_ws_SHUpdateImageW(const WCHAR *pszHashItem, int iIndex, UINT uFlags, int iImageIndex)
{
    WS_FN("shell32", SHUpdateImageW, void (WINAPI *)(const WCHAR *, int, UINT, int));
    if (fn) fn(pszHashItem, iIndex, uFlags, iImageIndex);
}
static WINAPI HINSTANCE tt_ws_ShellExecuteA(HWND hwnd, const char *op, const char *file, const char *params, const char *dir, int show)
{
    WS_FN("shell32", ShellExecuteA, HINSTANCE (WINAPI *)(HWND, const char *, const char *, const char *, const char *, int));
    return fn ? fn(hwnd, op, file, params, dir, show) : (HINSTANCE)(uintptr_t)2;
}
static WINAPI BOOL tt_ws_ShellExecuteExW(void *pExecInfo)
{
    WS_FN("shell32", ShellExecuteExW, BOOL (WINAPI *)(void *));
    return fn ? fn(pExecInfo) : FALSE;
}
static WINAPI HINSTANCE tt_ws_ShellExecuteW(HWND hwnd, const WCHAR *op, const WCHAR *file, const WCHAR *params, const WCHAR *dir, int show)
{
    WS_FN("shell32", ShellExecuteW, HINSTANCE (WINAPI *)(HWND, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, int));
    return fn ? fn(hwnd, op, file, params, dir, show) : (HINSTANCE)(uintptr_t)2;
}

/* ------------------------------------------------------------------ Additional Windows 10 storage exports */

static WINAPI HRESULT tt_ws_SHKnownFolderFromCSIDL(int csidl, GUID *rfid)
{
    if (!rfid || !tt_mem_writable(rfid, sizeof(*rfid))) return E_POINTER;
    int id = csidl & 0xFF;
    for (const auto &e : tt_windows_storage::kKfCsidlMap) {
        if (e.csidl == id) { *rfid = e.id; return S_OK; }
    }
    memset(rfid, 0, sizeof(*rfid));
    return E_INVALIDARG;
}

static WINAPI HRESULT tt_ws_SHKnownFolderToCSIDL(const GUID *rfid, int *csidl)
{
    if (!csidl || !tt_mem_writable(csidl, sizeof(*csidl))) return E_POINTER;
    *csidl = -1;
    if (!rfid || !tt_mem_readable(rfid, sizeof(*rfid))) return E_INVALIDARG;
    for (const auto &e : tt_windows_storage::kKfCsidlMap) {
        if (e.id == *rfid) { *csidl = e.csidl; return S_OK; }
    }
    return E_INVALIDARG;
}

static WINAPI BOOL tt_ws_SHTestTokenMembership(HANDLE hToken, ULONG ulRID)
{
    (void)hToken;
    /* DOMAIN_ALIAS_RID_ADMINS (544) -> tt_elevated; DOMAIN_ALIAS_RID_USERS (545) -> TRUE */
    if (ulRID == 544) return tt_ws_IsUserAnAdmin();
    if (ulRID == 545) return TRUE;
    return FALSE;
}

static WINAPI HRESULT tt_ws_GetFindDataForPath(const WCHAR *pszPath, void *pfd)
{
    size_t len = 0;
    if (!pszPath || !tt_safe_wcsnlen(pszPath, 32768, &len) || len == 0 || len == 32768) return E_INVALIDARG;
    if (!pfd || !tt_mem_writable(pfd, 592 /* sizeof(WIN32_FIND_DATAW) */)) return E_POINTER;
    auto ff = (HANDLE (WINAPI *)(const WCHAR *, void *))tt_builtin_lookup("kernel32", "FindFirstFileW");
    auto fc = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "FindClose");
    if (!ff || !fc) return E_FAIL;
    std::u16string path_copy((const char16_t *)pszPath, len);
    HANDLE h = ff((const WCHAR *)path_copy.c_str(), pfd);
    if (h == (HANDLE)(intptr_t)-1) {
        DWORD err = tt_get_last_error();
        return err ? (HRESULT)(0x80070000u | (err & 0xFFFFu)) : E_FAIL;
    }
    fc(h);
    return S_OK;
}

static WINAPI HRESULT tt_ws_CreateVolatilePropertyStore(const GUID *riid, void **ppv)
{
    WS_FN("propsys", PSCreateMemoryPropertyStore, HRESULT (WINAPI *)(const GUID *, void **));
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    return fn ? fn(riid, ppv) : E_FAIL;
}

static WINAPI HRESULT tt_ws_SHBindToFolderIDListParentEx(void *psfRoot, const void *pidl, void *ppbc, const GUID *riid, void **ppv, const void **ppidlLast)
{
    (void)ppbc;
    return tt_ws_SHBindToFolderIDListParent(psfRoot, pidl, riid, ppv, ppidlLast);
}

static WINAPI HRESULT tt_ws_SHChangeNotifySuspendResume(BOOL bSuspend, const void *pidl, BOOL bRecursive, DWORD dwReserved)
{
    (void)bRecursive; (void)dwReserved;
    if (pidl && !tt_mem_readable(pidl, sizeof(WORD))) return E_INVALIDARG;
    if (bSuspend) {
        tt_windows_storage::g_scn_suspend_count.fetch_add(1, std::memory_order_relaxed);
    } else {
        int32_t cur = tt_windows_storage::g_scn_suspend_count.load(std::memory_order_relaxed);
        while (cur > 0 && !tt_windows_storage::g_scn_suspend_count.compare_exchange_weak(cur, cur - 1, std::memory_order_relaxed)) {}
    }
    return S_OK;
}

static WINAPI DWORD tt_ws_GetThreadFlags(DWORD mask)
{
    return tt_windows_storage::g_ws_thread_flags & mask;
}

static WINAPI void tt_ws_SetThreadFlags(DWORD mask, DWORD values)
{
    tt_windows_storage::g_ws_thread_flags = (tt_windows_storage::g_ws_thread_flags & ~mask) | (values & mask);
}

static WINAPI void tt_ws_STORAGE_SHAddToRecentDocs(UINT uFlags, const void *pv)
{
    WS_FN("shell32", SHAddToRecentDocs, void (WINAPI *)(UINT, const void *));
    if (fn) fn(uFlags, pv);
}

static WINAPI int tt_ws_STORAGE_SHFileOperationW(void *lpFileOp)
{
    WS_FN("shell32", SHFileOperationW, int (WINAPI *)(void *));
    return fn ? fn(lpFileOp) : ERROR_INVALID_PARAMETER;
}

static WINAPI int tt_ws_STORAGE_SHFileOperationA(void *lpFileOp)
{
    WS_FN("shell32", SHFileOperationA, int (WINAPI *)(void *));
    return fn ? fn(lpFileOp) : ERROR_INVALID_PARAMETER;
}

static WINAPI void tt_ws_STORAGE_SHFreeNameMappings(HANDLE hNameMappings)
{
    WS_FN("shell32", SHFreeNameMappings, void (WINAPI *)(HANDLE));
    if (fn) fn(hNameMappings);
}

static WINAPI DWORD tt_ws_STORAGE_SHPathPrepareForWriteA(HWND hwnd, void *punk, const char *path, DWORD flags)
{
    WS_FN("shell32", SHPathPrepareForWriteA, DWORD (WINAPI *)(HWND, void *, const char *, DWORD));
    return fn ? fn(hwnd, punk, path, flags) : E_FAIL;
}

static WINAPI DWORD tt_ws_STORAGE_SHPathPrepareForWriteW(HWND hwnd, void *punk, const WCHAR *path, DWORD flags)
{
    WS_FN("shell32", SHPathPrepareForWriteW, DWORD (WINAPI *)(HWND, void *, const WCHAR *, DWORD));
    return fn ? fn(hwnd, punk, path, flags) : E_FAIL;
}

static WINAPI HRESULT tt_ws_ILLoadFromStreamEx(void *pstm, void **ppidl)
{
    if (!ppidl || !tt_mem_writable(ppidl, sizeof(*ppidl))) return E_POINTER;
    *ppidl = nullptr;
    if (!pstm) return E_INVALIDARG;
    {
        WS_FN("shell32", ILLoadFromStreamEx, HRESULT (WINAPI *)(void *, void **));
        if (fn) return fn(pstm, ppidl);
    }
    {
        WS_FN("shell32", ILLoadFromStream, HRESULT (WINAPI *)(void *, void **));
        return fn ? fn(pstm, ppidl) : E_FAIL;
    }
}

/* ------------------------------------------------------------------ Group A: Canonical shell32 forwards & thread/file-op helpers */

static WINAPI HRESULT tt_ws_AssocCreateForClasses(const void *rgClasses, ULONG cClasses, const GUID *riid, void **ppv)
{
    WS_FN("shell32", AssocCreateForClasses, HRESULT (WINAPI *)(const void *, ULONG, const GUID *, void **));
    return fn ? fn(rgClasses, cClasses, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_AssocGetDetailsOfPropKey(void *psf, const void *pidl, const void *pkey, void *pv, BOOL *pfFoundPropKey)
{
    WS_FN("shell32", AssocGetDetailsOfPropKey, HRESULT (WINAPI *)(void *, const void *, const void *, void *, BOOL *));
    return fn ? fn(psf, pidl, pkey, pv, pfFoundPropKey) : E_FAIL;
}
/* SCNRT_ENABLE 0, SCNRT_DISABLE 1: only whether registrations may run on another thread, which never happens here (as in shell32) */
static WINAPI void tt_ws_SHChangeNotifyRegisterThread(DWORD status) { (void)status; }
static WINAPI HRESULT tt_ws_SHCreateDefaultExtractIcon(const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCreateDefaultExtractIcon, HRESULT (WINAPI *)(const GUID *, void **));
    return fn ? fn(riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHGetTemporaryPropertyForItem(void *psi, const void *propkey, void *ppropvar)
{
    WS_FN("shell32", SHGetTemporaryPropertyForItem, HRESULT (WINAPI *)(void *, const void *, void *));
    return fn ? fn(psi, propkey, ppropvar) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHResolveLibrary(void *psiLibrary)
{
    WS_FN("shell32", SHResolveLibrary, HRESULT (WINAPI *)(void *));
    return fn ? fn(psiLibrary) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHSetFolderPathA(int csidl, HANDLE hToken, DWORD dwFlags, const char *pszPath)
{
    WS_FN("shell32", SHSetFolderPathA, HRESULT (WINAPI *)(int, HANDLE, DWORD, const char *));
    return fn ? fn(csidl, hToken, dwFlags, pszPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHSetFolderPathW(int csidl, HANDLE hToken, DWORD dwFlags, const WCHAR *pszPath)
{
    WS_FN("shell32", SHSetFolderPathW, HRESULT (WINAPI *)(int, HANDLE, DWORD, const WCHAR *));
    return fn ? fn(csidl, hToken, dwFlags, pszPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHSetKnownFolderPath(const GUID *rfid, DWORD dwFlags, HANDLE hToken, const WCHAR *pszPath)
{
    WS_FN("shell32", SHSetKnownFolderPath, HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, const WCHAR *));
    return fn ? fn(rfid, dwFlags, hToken, pszPath) : E_FAIL;
}
static WINAPI HRESULT tt_ws_SHCoCreateInstanceWorker(const WCHAR *pszCLSID, const GUID *pclsid, tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    WS_FN("shell32", SHCoCreateInstanceWorker, HRESULT (WINAPI *)(const WCHAR *, const GUID *, tt::IUnknown *, const GUID *, void **));
    return fn ? fn(pszCLSID, pclsid, pUnkOuter, riid, ppv) : E_FAIL;
}
static WINAPI int tt_ws_SHFileOperationWithAdditionalFlags(void *lpFileOp, DWORD dwAdditionalFlags)
{
    (void)dwAdditionalFlags;
    if (!lpFileOp || !tt_mem_readable(lpFileOp, sizeof(void *) * 4)) return ERROR_INVALID_PARAMETER;
    return tt_ws_STORAGE_SHFileOperationW(lpFileOp);
}

/* ------------------------------------------------------------------ Group B: Global_WindowsStorage_* accessors (28) */

static WINAPI int *tt_ws_Global_WindowsStorage_MaxIcons(void) { return &tt_windows_storage::g_ws_MaxIcons; }
static WINAPI void *tt_ws_Global_WindowsStorage_Untyped_FileClassSRWLock(void) { return &tt_windows_storage::g_ws_FileClassSRWLock; }
static WINAPI void *tt_ws_Global_WindowsStorage_Untyped_MountPoint(void) { return tt_windows_storage::g_ws_MountPoint; }
static WINAPI void **tt_ws_Global_WindowsStorage_Untyped_pFileClassCacheTable(void) { return &tt_windows_storage::g_ws_pFileClassCacheTable; }
static WINAPI void **tt_ws_Global_WindowsStorage_Untyped_pFileHanderMap(void) { return &tt_windows_storage::g_ws_pFileHanderMap; }
static WINAPI void *tt_ws_Global_WindowsStorage_Untyped_rgshil(void) { return tt_windows_storage::g_ws_rgshil; }
static WINAPI BOOL *tt_ws_Global_WindowsStorage_afNotRedirected(void) { return tt_windows_storage::g_ws_afNotRedirected; }
static WINAPI int *tt_ws_Global_WindowsStorage_ccIcon(void) { return &tt_windows_storage::g_ws_ccIcon; }
static WINAPI void *tt_ws_Global_WindowsStorage_csIconCache(void) { tt_windows_storage::ensure_ws_critical_sections(); return tt_windows_storage::g_ws_csIconCache; }
static WINAPI void *tt_ws_Global_WindowsStorage_csSCN(void) { tt_windows_storage::ensure_ws_critical_sections(); return tt_windows_storage::g_ws_csSCN; }
static WINAPI DWORD *tt_ws_Global_WindowsStorage_dwThreadBindCtx(void) { return tt_windows_storage::ensure_ws_tls_slot(tt_windows_storage::g_ws_dwThreadBindCtx); }
static WINAPI DWORD *tt_ws_Global_WindowsStorage_dwThreadInitializing(void) { return &tt_windows_storage::g_ws_dwThreadInitializing; }
static WINAPI int *tt_ws_Global_WindowsStorage_esServerMode(void) { return &tt_windows_storage::g_ws_esServerMode; }
static WINAPI BOOL *tt_ws_Global_WindowsStorage_fEndInitialized(void) { return &tt_windows_storage::g_ws_fEndInitialized; }
static WINAPI BOOL *tt_ws_Global_WindowsStorage_fIconCacheHasBeenSuccessfullyCreated(void) { return &tt_windows_storage::g_ws_fIconCacheHasBeenSuccessfullyCreated; }
static WINAPI BOOL *tt_ws_Global_WindowsStorage_fIconCacheIsValid(void) { return &tt_windows_storage::g_ws_fIconCacheIsValid; }
static WINAPI BOOL *tt_ws_Global_WindowsStorage_fNeedsInitBroadcast(void) { return &tt_windows_storage::g_ws_fNeedsInitBroadcast; }
static WINAPI HWND *tt_ws_Global_WindowsStorage_hwndSCN(void) { return &tt_windows_storage::g_ws_hwndSCN; }
static WINAPI int *tt_ws_Global_WindowsStorage_iLastSysIcon(void) { return &tt_windows_storage::g_ws_iLastSysIcon; }
static WINAPI int *tt_ws_Global_WindowsStorage_iLastSystemColorDepth(void) { return &tt_windows_storage::g_ws_iLastSystemColorDepth; }
static WINAPI int *tt_ws_Global_WindowsStorage_iUseLinkPrefix(void) { return &tt_windows_storage::g_ws_iUseLinkPrefix; }
static WINAPI LONG *tt_ws_Global_WindowsStorage_lProcessClassCount(void) { return &tt_windows_storage::g_ws_lProcessClassCount; }
static WINAPI UINT *tt_ws_Global_WindowsStorage_lrFlags(void) { return &tt_windows_storage::g_ws_lrFlags; }
static WINAPI int *tt_ws_Global_WindowsStorage_nImageManagerVersion(void) { return &tt_windows_storage::g_ws_nImageManagerVersion; }
static WINAPI DWORD *tt_ws_Global_WindowsStorage_tlsChangeClientProxy(void) { return tt_windows_storage::ensure_ws_tls_slot(tt_windows_storage::g_ws_tlsChangeClientProxy); }
static WINAPI DWORD *tt_ws_Global_WindowsStorage_tlsIconCache(void) { return tt_windows_storage::ensure_ws_tls_slot(tt_windows_storage::g_ws_tlsIconCache); }
static WINAPI DWORD *tt_ws_Global_WindowsStorage_tlsThreadFlags(void) { return tt_windows_storage::ensure_ws_tls_slot(tt_windows_storage::g_ws_tlsThreadFlags); }
static WINAPI ULONG *tt_ws_Global_WindowsStorage_ulNextID(void) { return &tt_windows_storage::g_ws_ulNextID; }

/* ------------------------------------------------------------------ Group C: COM Class / Folder / ItemArray / Collection creation (21) */

static WINAPI HRESULT tt_ws_CShellItem_CreateInstance(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    return tt_windows_storage::ws_cocreate(tt_windows_storage::CLSID_ShellItem_, pUnkOuter, riid, ppv);
}
static WINAPI HRESULT tt_ws_CCachedShellItem_CreateInstance(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    return tt_windows_storage::ws_cocreate(tt_windows_storage::CLSID_ShellItem_, pUnkOuter, riid, ppv);
}
static WINAPI HRESULT tt_ws_CDesktopFolder_CreateInstanceWithBindContext(tt::IUnknown *pUnkOuter, void *pbc, const GUID *riid, void **ppv)
{
    (void)pbc;
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    if (pUnkOuter && *riid != IID_IUnknown) return tt_windows_storage::CLASS_E_NOAGGREGATION_;
    tt::IUnknown *desk = nullptr;
    HRESULT hr = tt_ws_SHGetDesktopFolder((void **)&desk);
    if (FAILED(hr) || !desk) return FAILED(hr) ? hr : E_FAIL;
    hr = desk->QueryInterface(*riid, ppv);
    desk->Release();
    return hr;
}
static WINAPI HRESULT tt_ws_CFSFolder_CreateFolder(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    return tt_ws_CDesktopFolder_CreateInstanceWithBindContext(pUnkOuter, nullptr, riid, ppv);
}
static WINAPI HRESULT tt_ws_CRegFolder_CreateInstance(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    return tt_ws_CDesktopFolder_CreateInstanceWithBindContext(pUnkOuter, nullptr, riid, ppv);
}
static WINAPI HRESULT tt_ws_CRegFolder_CreateAndInit(const void *pRegInfo, tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (pRegInfo && !tt_mem_readable(pRegInfo, sizeof(void *))) return E_INVALIDARG;
    return tt_ws_CDesktopFolder_CreateInstanceWithBindContext(pUnkOuter, nullptr, riid, ppv);
}
static WINAPI HRESULT tt_ws_CShellItemArray_CreateInstance(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    if (pUnkOuter && *riid != IID_IUnknown) return tt_windows_storage::CLASS_E_NOAGGREGATION_;
    auto *obj = new (std::nothrow) tt_windows_storage::EmptyShellItemArrayObj();
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(*riid, ppv);
    obj->Release();
    if (SUCCEEDED(hr)) return hr;
    return tt_windows_storage::ws_cocreate(tt_windows_storage::CLSID_EnumerableObjectCollection_, pUnkOuter, riid, ppv);
}
static WINAPI HRESULT tt_ws_CShellItemArrayAsCollection_CreateInstance(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    return tt_windows_storage::ws_cocreate(tt_windows_storage::CLSID_EnumerableObjectCollection_, pUnkOuter, riid, ppv);
}
static WINAPI HRESULT tt_ws_CShellItemArrayAsVirtualizedObjectArray_CreateInstance(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    return tt_windows_storage::ws_cocreate(tt_windows_storage::CLSID_EnumerableObjectCollection_, pUnkOuter, riid, ppv);
}
static WINAPI HRESULT tt_ws_CShellItemArrayWithCommonParent_CreateInstance(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    return tt_ws_CShellItemArray_CreateInstance(pUnkOuter, riid, ppv);
}
static WINAPI HRESULT tt_ws_CCollectionFactory_CreateInstance(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    return tt_windows_storage::ws_cocreate(tt_windows_storage::CLSID_EnumerableObjectCollection_, pUnkOuter, riid, ppv);
}
static WINAPI HRESULT tt_ws_CFreeThreadedItemContainer_CreateInstance(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    return tt_windows_storage::ws_cocreate(tt_windows_storage::CLSID_EnumerableObjectCollection_, pUnkOuter, riid, ppv);
}
static WINAPI HRESULT tt_ws_CFileOperationRecorder_CreateInstance(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    return tt_windows_storage::ws_cocreate(tt_windows_storage::CLSID_FileOperation_, pUnkOuter, riid, ppv);
}
static WINAPI HRESULT tt_ws_CMruLongList_CreateInstance(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    return tt_windows_storage::ws_cocreate(tt_windows_storage::CLSID_MruLongList_, pUnkOuter, riid, ppv);
}
static WINAPI HRESULT tt_ws_CViewSettings_CreateInstance(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    return tt_windows_storage::ws_cocreate(tt_windows_storage::CLSID_InMemoryPropertyStore_, pUnkOuter, riid, ppv);
}
static WINAPI HRESULT tt_ws_STORAGE_CEnumFiles_CreateInstance(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    if (pUnkOuter && *riid != IID_IUnknown) return tt_windows_storage::CLASS_E_NOAGGREGATION_;
    auto *obj = new (std::nothrow) tt_windows_storage::EmptyEnumIDListObj();
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(*riid, ppv);
    obj->Release();
    return hr;
}
static WINAPI HRESULT tt_ws_STORAGE_CStatusProvider_CreateInstance(tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    return tt_windows_storage::ws_cocreate(tt_windows_storage::CLSID_InMemoryPropertyStore_, pUnkOuter, riid, ppv);
}
static WINAPI HRESULT tt_ws_CreateItemArrayFromItemStore(tt::IUnknown *pStore, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!pStore || !tt_mem_readable(pStore, sizeof(void *))) return E_INVALIDARG;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    return tt_ws_CShellItemArray_CreateInstance(nullptr, riid, ppv);
}
static WINAPI HRESULT tt_ws_CreateItemArrayFromObjectArray(tt_windows_storage::IObjectArray_ws *poa, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!poa || !tt_probe_com_slots(poa, { 3, 4 }, false)) return E_INVALIDARG;
    GUID iid{};
    if (!riid || !tt_peek_copy(&iid, riid, sizeof(iid))) return E_INVALIDARG;
    UINT count = 0;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = poa->GetCount(&count); }
    if (FAILED(hr)) return hr;
    struct PidlGuard {
        tt::TryBuf *p;
        tt::UnwindUndo undo;
        static void drop(void *x)
        {
            auto *v = static_cast<tt::TryBuf *>(x);
            if (!v) return;
            size_t n = v->size() / sizeof(void *);
            void *const *a = reinterpret_cast<void *const *>(v->data());
            if (!tt_unwind_ending) { for (size_t j = 0; j < n; j++) tt_ws_ILFree(a[j]); }
            delete v;
        }
        __attribute__((always_inline)) explicit PidlGuard(tt::TryBuf *x) : p(x), undo(x, drop) {}
        __attribute__((always_inline)) ~PidlGuard() { undo.end(); drop(p); }
        PidlGuard(const PidlGuard &) = delete;
        PidlGuard &operator=(const PidlGuard &) = delete;
    };
    auto *pidls = new (std::nothrow) tt::TryBuf();
    if (!pidls) return E_OUTOFMEMORY;
    PidlGuard pidls_guard(pidls);
    GUID g_si = tt_windows_storage::IID_IShellItem_;
    for (UINT i = 0; i < count; i++) {
        tt::IUnknown *item = nullptr;
        HRESULT ghr = E_FAIL;
        { tt::AppCall app; ghr = poa->GetAt(i, g_si, (void **)&item); }
        if (SUCCEEDED(ghr) && item) {
            tt::UnwindUndo item_undo(static_cast<void *>(item), [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            void *pidl = nullptr;
            bool oom = false;
            if (tt_probe_com_slots(item, { 0 }, false) && SUCCEEDED(tt_ws_SHGetIDListFromObject(item, &pidl)) && pidl) {
                if (!pidls->append(&pidl, sizeof(pidl))) { tt_ws_ILFree(pidl); oom = true; }
            }
            item_undo.end();
            tt::com_release_safe(item);
            if (oom) return E_OUTOFMEMORY;
        }
    }
    void *arr = nullptr;
    size_t npidls = pidls->size() / sizeof(void *);
    if (npidls == 0)
        return tt_ws_CShellItemArray_CreateInstance(nullptr, &iid, ppv);
    hr = tt_ws_SHCreateShellItemArrayFromIDLists((UINT)npidls, reinterpret_cast<const void *const *>(pidls->data()), &arr);
    if (FAILED(hr) || !arr) return FAILED(hr) ? hr : E_FAIL;
    hr = ((tt::IUnknown *)arr)->QueryInterface(iid, ppv);
    ((tt::IUnknown *)arr)->Release();
    return hr;
}
static WINAPI HRESULT tt_ws_SHCreateShellItemArrayWithFolderParent(void *psfParent, UINT cidl, const void *const *ppidl, void **ppsiItemArray)
{
    if (!ppsiItemArray || !tt_mem_writable(ppsiItemArray, sizeof(*ppsiItemArray))) return E_POINTER;
    *ppsiItemArray = nullptr;
    if (!psfParent || !tt_mem_readable(psfParent, sizeof(void *))) return E_INVALIDARG;
    return tt_ws_SHCreateShellItemArray(nullptr, psfParent, cidl, ppidl, ppsiItemArray);
}
static WINAPI HRESULT tt_ws_EnumShellItemsFromEnumFullIdList(tt_windows_storage::IEnumIDList_ws *penum, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!penum || !tt_probe_com_slots(penum, { 1, 2 }, false)) return E_INVALIDARG;
    GUID iid{};
    if (!riid || !tt_peek_copy(&iid, riid, sizeof(iid))) return E_INVALIDARG;
    if (!tt::com_addref_safe(penum)) return E_INVALIDARG;
    auto *obj = new (std::nothrow) tt_windows_storage::EnumShellItemsObj(penum);
    if (!obj) { tt::com_release_safe(penum); return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, ppv);
    obj->Release();
    return hr;
}

/* ------------------------------------------------------------------ Group D: StorageItem, AccessList & Package/Broker helpers (25) */

static WINAPI HRESULT tt_ws_CreateStorageItemFromPath_FullTrustCaller(const WCHAR *pszPath, DWORD options, const GUID *riid, void **ppv)
{
    (void)options;
    return tt_windows_storage::create_storage_item_from_path_impl(pszPath, riid, ppv);
}
static WINAPI HRESULT tt_ws_CreateStorageItemFromPath_FullTrustCaller_ForPackage(const WCHAR *pszPath, DWORD options, const WCHAR *pszPkg, const GUID *riid, void **ppv)
{
    (void)options;
    if (pszPkg) {
        std::u16string pkg;
        if (!tt_windows_storage::read_wstr(pszPkg, pkg, 1024)) {
            if (ppv && tt_mem_writable(ppv, sizeof(*ppv))) *ppv = nullptr;
            return E_INVALIDARG;
        }
    }
    return tt_windows_storage::create_storage_item_from_path_impl(pszPath, riid, ppv);
}
static WINAPI HRESULT tt_ws_CreateStorageItemFromPath_PartialTrustCaller(const WCHAR *pszPath, DWORD options, const GUID *riid, void **ppv)
{
    (void)options;
    return tt_windows_storage::create_storage_item_from_path_impl(pszPath, riid, ppv);
}
static WINAPI HRESULT tt_ws_CreateStorageItemFromShellItem(tt_windows_storage::IShellItem_ws *psi, void *pbc, const GUID *riid, void **ppv)
{
    (void)pbc;
    return tt_windows_storage::create_storage_item_from_shell_item_impl(psi, riid, ppv);
}
static WINAPI HRESULT tt_ws_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage(tt_windows_storage::IShellItem_ws *psi, DWORD options, const WCHAR *pszPkg, const GUID *riid, void **ppv)
{
    (void)options;
    if (pszPkg) {
        std::u16string pkg;
        if (!tt_windows_storage::read_wstr(pszPkg, pkg, 1024)) {
            if (ppv && tt_mem_writable(ppv, sizeof(*ppv))) *ppv = nullptr;
            return E_INVALIDARG;
        }
    }
    return tt_windows_storage::create_storage_item_from_shell_item_impl(psi, riid, ppv);
}
static WINAPI HRESULT tt_ws_STORAGE_CreateStorageItemFromShellItem_FullTrustCaller(tt_windows_storage::IShellItem_ws *psi, DWORD options, const GUID *riid, void **ppv)
{
    (void)options;
    return tt_windows_storage::create_storage_item_from_shell_item_impl(psi, riid, ppv);
}
static WINAPI HRESULT tt_ws_STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage_WithProcessHandle(
    tt_windows_storage::IShellItem_ws *psi, DWORD options, const WCHAR *pszPkg, HANDLE hProc, const GUID *riid, void **ppv)
{
    (void)hProc;
    return tt_ws_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage(psi, options, pszPkg, riid, ppv);
}
static WINAPI HRESULT tt_ws_STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage_WithProcessHandleAndSecondaryStreamName(
    tt_windows_storage::IShellItem_ws *psi, DWORD options, const WCHAR *pszPkg, HANDLE hProc, const WCHAR *pszStream, const GUID *riid, void **ppv)
{
    (void)hProc;
    if (pszStream) {
        std::u16string stream;
        if (!tt_windows_storage::read_wstr(pszStream, stream, 1024)) {
            if (ppv && tt_mem_writable(ppv, sizeof(*ppv))) *ppv = nullptr;
            return E_INVALIDARG;
        }
    }
    return tt_ws_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage(psi, options, pszPkg, riid, ppv);
}
static WINAPI HRESULT tt_ws_STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_UseImplicitFlagsAndPackage(
    tt_windows_storage::IShellItem_ws *psi, DWORD options, const GUID *riid, void **ppv)
{
    return tt_ws_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage(psi, options, nullptr, riid, ppv);
}
static WINAPI HRESULT tt_ws_STORAGE_GetShellItemFromStorageItem(tt::IUnknown *pStorageItem, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!pStorageItem || !tt_probe_com_slots(pStorageItem, { 0 }, false)) return E_INVALIDARG;
    GUID iid{};
    if (!riid || !tt_peek_copy(&iid, riid, sizeof(iid))) return E_INVALIDARG;
    tt_windows_storage::IStorageItem_ws *si = nullptr;
    HRESULT hr = E_NOINTERFACE;
    GUID giid = tt_windows_storage::IID_IStorageItem_;
    { tt::AppCall app; hr = pStorageItem->QueryInterface(giid, (void **)&si); }
    if (FAILED(hr) || !si) return FAILED(hr) ? hr : E_NOINTERFACE;
    if (!tt_probe_com_slots(si, { 12 }, false)) { tt::com_release_safe(si); return E_INVALIDARG; }
    tt::UnwindUndo si_undo(static_cast<void *>(si), [](void *p) { tt::com_release_safe(static_cast<tt_windows_storage::IStorageItem_ws *>(p)); });
    HSTRING hp = nullptr;
    { tt::AppCall app; hr = si->get_Path(&hp); }
    si_undo.end();
    tt::com_release_safe(si);
    if (FAILED(hr) || !hp) return FAILED(hr) ? hr : E_FAIL;
    uint32_t len = 0;
    const WCHAR *buf = tt_hstring_buffer(hp, &len);
    std::u16string path;
    if (buf && len) path.assign((const char16_t *)buf, len);
    auto del = (HRESULT (WINAPI *)(HSTRING))tt_builtin_lookup("combase", "WindowsDeleteString");
    if (del) del(hp);
    if (path.empty()) return E_INVALIDARG;
    return tt_ws_SHCreateItemFromParsingName((const WCHAR *)path.c_str(), nullptr, &iid, ppv);
}
static WINAPI HRESULT tt_ws_CStorageItem_GetValidatedStorageItemObject(tt::IUnknown *pItem, const WCHAR *pszCaller, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!pItem || !tt_probe_com_slots(pItem, { 0 }, false)) return E_INVALIDARG;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    if (pszCaller) {
        std::u16string caller;
        if (!tt_windows_storage::read_wstr(pszCaller, caller, 1024)) return E_INVALIDARG;
    }
    tt::AppCall app;
    return pItem->QueryInterface(*riid, ppv);
}
static WINAPI HRESULT tt_ws_GetSystemPersistedStorageItemList(const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    auto *list = new (std::nothrow) tt_windows_storage::StorageItemAccessListObj();
    if (!list) return E_OUTOFMEMORY;
    HRESULT hr = list->QueryInterface(*riid, ppv);
    list->Release();
    return hr;
}
static WINAPI HRESULT tt_ws_GetSystemPersistedStorageItemListForUser(tt::IUnknown *pUser, const GUID *riid, void **ppv)
{
    if (pUser && !tt_mem_readable(pUser, sizeof(void *))) {
        if (ppv && tt_mem_writable(ppv, sizeof(*ppv))) *ppv = nullptr;
        return E_INVALIDARG;
    }
    return tt_ws_GetSystemPersistedStorageItemList(riid, ppv);
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static inline void ws_raise_av(ULONG_PTR rw, ULONG_PTR addr)
{
    ULONG_PTR info[2] = { rw, addr };
    tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
}

static WINAPI HRESULT tt_ws_Storage_Internal_GetAccessListForPackage(const WCHAR *pszPkg, const GUID *riid, void **ppv)
{
    /* Win11 26100 dereferences NULL pszPkg directly. */
    if (!pszPkg) { ws_raise_av(0, 0); return E_INVALIDARG; }
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    std::u16string pkg;
    if (!tt_windows_storage::read_wstr(pszPkg, pkg, 1024) || pkg.empty()) return E_INVALIDARG;
    return tt_ws_GetSystemPersistedStorageItemList(riid, ppv);
}
static WINAPI HRESULT tt_ws_BrokerAppSiloShellItemsForApplicationUserModelId(const WCHAR *pszAumid, tt::IUnknown *psia, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    {
        std::u16string aumid;
        if (!tt_windows_storage::read_wstr(pszAumid, aumid, 1024) || aumid.empty()) return E_INVALIDARG;
    }
    if (!psia || !tt_probe_com_slots(psia, { 0 }, false)) return E_INVALIDARG;
    GUID iid{};
    if (!riid || !tt_peek_copy(&iid, riid, sizeof(iid))) return E_INVALIDARG;
    tt::AppCall app;
    return psia->QueryInterface(iid, ppv);
}
static WINAPI HRESULT tt_ws_BrokerAppSiloShellItemsForPackageFamilyName(const WCHAR *pszPfn, tt::IUnknown *psia, const GUID *riid, void **ppv)
{
    return tt_ws_BrokerAppSiloShellItemsForApplicationUserModelId(pszPfn, psia, riid, ppv);
}
static WINAPI HRESULT tt_ws_GrantPathAccess_FullTrustCaller_ForPackage(const WCHAR *pszPath, const WCHAR *pszPkg, DWORD dwAccess)
{
    (void)dwAccess;
    std::u16string path, pkg;
    if (!tt_windows_storage::read_wstr(pszPath, path) || path.empty()) return E_INVALIDARG;
    if (!tt_windows_storage::read_wstr(pszPkg, pkg, 1024) || pkg.empty()) return E_INVALIDARG;
    tt::ScopedLock lk(tt_windows_storage::g_ws_state_mu);
    tt_windows_storage::g_pkg_path_grants.insert({ tt_windows_storage::lower_u16(pkg), tt_windows_storage::lower_u16(path) });
    return S_OK;
}
static WINAPI HRESULT tt_ws_GrantWorkingDirectoryAccess_FullTrustCaller_ForPackage(const WCHAR *pszPath, const WCHAR *pszPkg)
{
    return tt_ws_GrantPathAccess_FullTrustCaller_ForPackage(pszPath, pszPkg, 1);
}
static WINAPI HRESULT tt_ws_QueryStorageAccess_FullTrustCaller_ForPackage(const WCHAR *pszPath, const WCHAR *pszPkg, DWORD dwFlags, BOOL *pfAccess)
{
    (void)dwFlags;
    /* Win11 26100 dereferences NULL pszPath / pszPkg directly. */
    if (!pszPath || !pszPkg) { ws_raise_av(0, 0); return E_INVALIDARG; }
    if (!pfAccess || !tt_mem_writable(pfAccess, sizeof(*pfAccess))) return E_POINTER;
    *pfAccess = FALSE;
    std::u16string path, pkg;
    if (!tt_windows_storage::read_wstr(pszPath, path) || path.empty()) return E_INVALIDARG;
    if (!tt_windows_storage::read_wstr(pszPkg, pkg, 1024) || pkg.empty()) return E_INVALIDARG;
    std::u16string lp = tt_windows_storage::lower_u16(pkg);
    BOOL allowed = FALSE;
    {
        tt::ScopedLock lk(tt_windows_storage::g_ws_state_mu);
        for (const auto &kv : tt_windows_storage::g_pkg_path_grants) {
            if (kv.first == lp && tt_windows_storage::path_is_equal_or_under(path, kv.second)) {
                allowed = TRUE;
                break;
            }
        }
    }
    *pfAccess = allowed;
    return S_OK;
}
static WINAPI HRESULT tt_ws_QueryStorageAccess_FullTrustCaller_ForToken(const WCHAR *pszPath, HANDLE hToken, DWORD dwFlags, BOOL *pfAccess)
{
    (void)hToken; (void)dwFlags;
    if (!pfAccess || !tt_mem_writable(pfAccess, sizeof(*pfAccess))) return E_POINTER;
    *pfAccess = FALSE;
    std::u16string path;
    if (!tt_windows_storage::read_wstr(pszPath, path) || path.empty()) return E_INVALIDARG;
    auto get_attr = (DWORD (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "GetFileAttributesW");
    if (get_attr && get_attr((const WCHAR *)path.c_str()) != 0xFFFFFFFFu) *pfAccess = TRUE;
    return S_OK;
}
static WINAPI HRESULT tt_ws_PathContainedByManifestedKnownFolder_FullTrustCaller_ForPackage(const WCHAR *pszPath, const WCHAR *pszPkg, BOOL *pfContained)
{
    if (!pfContained || !tt_mem_writable(pfContained, sizeof(*pfContained))) return E_POINTER;
    *pfContained = FALSE;
    std::u16string path;
    if (!tt_windows_storage::read_wstr(pszPath, path) || path.empty()) return E_INVALIDARG;
    if (pszPkg) {
        std::u16string pkg;
        if (!tt_windows_storage::read_wstr(pszPkg, pkg, 1024)) return E_INVALIDARG;
    }
    for (const auto &e : tt_windows_storage::kKfCsidlMap) {
        WCHAR *kf = nullptr;
        if (SUCCEEDED(tt_ws_SHGetKnownFolderPath(&e.id, 0, nullptr, &kf)) && kf) {
            std::u16string kfs;
            bool hit = tt_windows_storage::read_wstr(kf, kfs) && tt_windows_storage::path_is_equal_or_under(path, kfs);
            tt_windows_storage::cotask_free(kf);
            if (hit) { *pfContained = TRUE; return S_OK; }
        }
    }
    return S_OK;
}

/* ------------------------------------------------------------------ Group E: Path, URI, File-Info, Known-Folder & Drive helpers (15) */

static WINAPI HRESULT tt_ws_GetFindDataFromFileInformationByHandle(HANDLE hFile, const WCHAR *pszPath, void *pfd, SIZE_T cbFd)
{
    if (!pfd || cbFd < 592 || !tt_mem_writable(pfd, 592)) return E_POINTER;
    memset(pfd, 0, 592);
    if (!hFile || hFile == (HANDLE)(intptr_t)-1) return E_INVALIDARG;
    struct {
        DWORD attrs;
        DWORD ctLo, ctHi, atLo, atHi, wtLo, wtHi;
        DWORD volSerial;
        DWORD szHi, szLo;
        DWORD nLinks;
        DWORD idxHi, idxLo;
    } bhfi = {};
    auto get_info = (BOOL (WINAPI *)(HANDLE, void *))tt_builtin_lookup("kernel32", "GetFileInformationByHandle");
    if (!get_info || !get_info(hFile, &bhfi)) {
        DWORD err = tt_get_last_error();
        return tt_windows_storage::hr_from_win32(err ? err : ERROR_INVALID_HANDLE);
    }
    struct {
        DWORD attrs;
        DWORD ctLo, ctHi, atLo, atHi, wtLo, wtHi;
        DWORD szHi, szLo;
        DWORD r0, r1;
        WCHAR fileName[260];
        WCHAR altName[14];
    } *fd = (decltype(fd))pfd;
    fd->attrs = bhfi.attrs;
    fd->ctLo = bhfi.ctLo; fd->ctHi = bhfi.ctHi;
    fd->atLo = bhfi.atLo; fd->atHi = bhfi.atHi;
    fd->wtLo = bhfi.wtLo; fd->wtHi = bhfi.wtHi;
    fd->szHi = bhfi.szHi; fd->szLo = bhfi.szLo;
    std::u16string path;
    if (pszPath && tt_windows_storage::read_wstr(pszPath, path) && !path.empty()) {
        size_t pos = path.find_last_of(u"\\/");
        std::u16string base = (pos == std::u16string::npos) ? path : path.substr(pos + 1);
        size_t n = std::min<size_t>(base.size(), 259);
        if (n) memcpy(fd->fileName, base.data(), n * sizeof(WCHAR));
        fd->fileName[n] = 0;
    }
    return S_OK;
}
static WINAPI HRESULT tt_ws_STORAGE_PathIsEqualOrSubFolderOfKnownFolders(const WCHAR *pszPath, const GUID *pKnownFolders, UINT cKnownFolders, BOOL *pfMatch)
{
    if (!pfMatch || !tt_mem_writable(pfMatch, sizeof(*pfMatch))) return E_POINTER;
    *pfMatch = FALSE;
    std::u16string path;
    if (!tt_windows_storage::read_wstr(pszPath, path) || path.empty()) return E_INVALIDARG;
    if (cKnownFolders == 0) return S_OK;
    size_t kf_bytes = 0;
    if (!pKnownFolders || !tt::checked_mul((size_t)cKnownFolders, sizeof(GUID), &kf_bytes) ||
        !tt_mem_readable(pKnownFolders, kf_bytes)) return E_INVALIDARG;
    for (UINT i = 0; i < cKnownFolders; i++) {
        GUID kf_id{};
        if (!tt_peek_copy(&kf_id, &pKnownFolders[i], sizeof(kf_id))) return E_INVALIDARG;
        WCHAR *kf = nullptr;
        if (SUCCEEDED(tt_ws_SHGetKnownFolderPath(&kf_id, 0, nullptr, &kf)) && kf) {
            std::u16string kfs;
            bool hit = tt_windows_storage::read_wstr(kf, kfs) && tt_windows_storage::path_is_equal_or_under(path, kfs);
            tt_windows_storage::cotask_free(kf);
            if (hit) { *pfMatch = TRUE; return S_OK; }
        }
    }
    return S_OK;
}
static WINAPI HRESULT tt_ws_STORAGE_SHValidateMSUri(const WCHAR *pszUri)
{
    std::u16string uri;
    if (!tt_windows_storage::read_wstr(pszUri, uri, 4096) || uri.empty()) return E_INVALIDARG;
    std::u16string lo = tt_windows_storage::lower_u16(uri);
    if (lo.rfind(u"ms-appx://", 0) == 0 || lo.rfind(u"ms-appx-web://", 0) == 0 ||
        lo.rfind(u"ms-appdata://", 0) == 0 || lo.rfind(u"ms-resource://", 0) == 0) {
        return S_OK;
    }
    return E_INVALIDARG;
}
static WINAPI HRESULT tt_ws_STORAGE_SHGetPathFromMsUri(const WCHAR *pszUri, const WCHAR *pszPkg, WCHAR **ppszPath)
{
    if (!ppszPath || !tt_mem_writable(ppszPath, sizeof(*ppszPath))) return E_POINTER;
    *ppszPath = nullptr;
    std::u16string uri;
    if (!tt_windows_storage::read_wstr(pszUri, uri, 4096) || uri.empty()) return E_INVALIDARG;
    if (pszPkg) {
        std::u16string pkg;
        if (!tt_windows_storage::read_wstr(pszPkg, pkg, 1024)) return E_INVALIDARG;
    }
    std::u16string lo = tt_windows_storage::lower_u16(uri);
    size_t scheme_end = lo.find(u"://");
    if (scheme_end == std::u16string::npos) return E_INVALIDARG;
    std::u16string scheme = lo.substr(0, scheme_end);
    if (scheme != u"ms-appdata" && scheme != u"ms-appx" && scheme != u"ms-appx-web") return E_INVALIDARG;
    size_t path_pos = uri.find(u'/', scheme_end + 3);
    std::u16string rel = (path_pos == std::u16string::npos) ? u"" : uri.substr(path_pos + 1);
    for (char16_t &c : rel) if (c == u'/') c = u'\\';
    if (rel.find(u"..") != std::u16string::npos) return E_INVALIDARG;
    WCHAR *base = nullptr;
    const GUID &kf = (scheme == u"ms-appdata" && lo.find(u"/roaming/") != std::u16string::npos)
                   ? tt_windows_storage::kKfCsidlMap[3].id /* RoamingAppData */
                   : tt_windows_storage::kKfCsidlMap[4].id /* LocalAppData */;
    HRESULT hr = tt_ws_SHGetKnownFolderPath(&kf, 0, nullptr, &base);
    if (FAILED(hr) || !base) return FAILED(hr) ? hr : E_FAIL;
    std::u16string full((const char16_t *)base);
    tt_windows_storage::cotask_free(base);
    if (!rel.empty()) {
        if (!full.empty() && full.back() != u'\\') full.push_back(u'\\');
        full += rel;
    }
    *ppszPath = tt_windows_storage::cotask_dup(full);
    return *ppszPath ? S_OK : E_OUTOFMEMORY;
}
static WINAPI HRESULT tt_ws_StorageItemHelpers_IsSupportedRemovablePath(const WCHAR *pszPath, BOOL *pfSupported)
{
    if (!pfSupported || !tt_mem_writable(pfSupported, sizeof(*pfSupported))) return E_POINTER;
    *pfSupported = FALSE;
    std::u16string path;
    if (!tt_windows_storage::read_wstr(pszPath, path) || path.size() < 2 || path[1] != u':') return E_INVALIDARG;
    WCHAR root[4] = { (WCHAR)path[0], (WCHAR)u':', (WCHAR)u'\\', 0 };
    auto get_dt = (UINT (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "GetDriveTypeW");
    if (get_dt && get_dt(root) == 2 /* DRIVE_REMOVABLE */) *pfSupported = TRUE;
    return S_OK;
}
static WINAPI BOOL tt_ws_HideExtension(const WCHAR *pszPath)
{
    std::u16string path;
    if (!tt_windows_storage::read_wstr(pszPath, path) || path.empty()) return FALSE;
    size_t dot = path.find_last_of(u'.');
    size_t sep = path.find_last_of(u"\\/");
    if (dot == std::u16string::npos || (sep != std::u16string::npos && dot < sep)) return FALSE;
    std::u16string ext = tt_windows_storage::lower_u16(path.substr(dot));
    if (ext == u".lnk" || ext == u".pif" || ext == u".url") return TRUE;
    DWORD hide = 1, cb = sizeof(hide), type = 0;
    auto reg_gv = (LONG (WINAPI *)(HKEY_ws, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *))tt_builtin_lookup("advapi32", "RegGetValueW");
    if (reg_gv && reg_gv((HKEY_ws)(uintptr_t)0x80000001u /* HKCU */,
                         (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
                         (const WCHAR *)u"HideFileExt", 0x10 /* RRF_RT_REG_DWORD */, &type, &hide, &cb) == 0) {
        return hide != 0;
    }
    return TRUE;
}
static WINAPI HRESULT tt_ws_RebaseOnDriveLetter(const WCHAR *pszOldPath, const WCHAR *pszNewDrive, WCHAR *pszOut, UINT cchOut)
{
    size_t bytes = 0;
    if (!pszOut || cchOut == 0 || !tt::checked_mul((size_t)cchOut, sizeof(WCHAR), &bytes) || !tt_mem_writable(pszOut, bytes))
        return E_POINTER;
    pszOut[0] = 0;
    std::u16string oldp, drv;
    if (!tt_windows_storage::read_wstr(pszOldPath, oldp) || oldp.size() < 2 || oldp[1] != u':') return E_INVALIDARG;
    if (!tt_windows_storage::read_wstr(pszNewDrive, drv, 16) || drv.empty()) return E_INVALIDARG;
    std::u16string res = oldp;
    res[0] = drv[0];
    if (res.size() + 1 > cchOut) return tt_windows_storage::hr_from_win32(ERROR_INSUFFICIENT_BUFFER);
    memcpy(pszOut, res.data(), res.size() * sizeof(WCHAR));
    pszOut[res.size()] = 0;
    return S_OK;
}
static WINAPI HRESULT tt_ws_RebaseOnVolumeID(const WCHAR *pszPath, const GUID *pVolumeGuid, WCHAR *pszOut, UINT cchOut)
{
    size_t bytes = 0;
    if (!pszOut || cchOut == 0 || !tt::checked_mul((size_t)cchOut, sizeof(WCHAR), &bytes) || !tt_mem_writable(pszOut, bytes))
        return E_POINTER;
    pszOut[0] = 0;
    std::u16string path;
    if (!tt_windows_storage::read_wstr(pszPath, path) || path.empty()) return E_INVALIDARG;
    if (!pVolumeGuid || !tt_mem_readable(pVolumeGuid, sizeof(*pVolumeGuid))) return E_INVALIDARG;
    if (path.size() + 1 > cchOut) return tt_windows_storage::hr_from_win32(ERROR_INSUFFICIENT_BUFFER);
    memcpy(pszOut, path.data(), path.size() * sizeof(WCHAR));
    pszOut[path.size()] = 0;
    return S_OK;
}
static WINAPI BOOL tt_ws_NeverProvidedByJunction(const WCHAR *pszPath)
{
    std::u16string path;
    if (!tt_windows_storage::read_wstr(pszPath, path) || path.empty()) return FALSE;
    auto get_attr = (DWORD (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "GetFileAttributesW");
    if (!get_attr) return TRUE;
    DWORD a = get_attr((const WCHAR *)path.c_str());
    if (a == 0xFFFFFFFFu) return TRUE;
    return (a & 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */) == 0;
}
static WINAPI HRESULT tt_ws_SHPrepareKnownFoldersCommon(DWORD dwFlags)
{
    WCHAR *p = nullptr;
    HRESULT hr = tt_ws_SHGetKnownFolderPath(&tt_windows_storage::kKfCsidlMap[5].id /* ProgramData */, dwFlags | 0x8000u /* KF_FLAG_CREATE */, nullptr, &p);
    if (p) tt_windows_storage::cotask_free(p);
    return hr;
}
static WINAPI HRESULT tt_ws_SHPrepareKnownFoldersUser(HANDLE hToken, DWORD dwFlags)
{
    const int idxs[] = { 0 /* Desktop */, 2 /* Documents */, 3 /* RoamingAppData */, 4 /* LocalAppData */ };
    HRESULT last_hr = S_OK;
    for (int idx : idxs) {
        WCHAR *p = nullptr;
        HRESULT hr = tt_ws_SHGetKnownFolderPath(&tt_windows_storage::kKfCsidlMap[idx].id, dwFlags | 0x8000u /* KF_FLAG_CREATE */, hToken, &p);
        if (p) tt_windows_storage::cotask_free(p);
        if (FAILED(hr)) last_hr = hr;
    }
    return last_hr;
}
static WINAPI HRESULT tt_ws_CreateLocalizationDesktopIni(const WCHAR *pszDir, const WCHAR *pszModule, int idsRes)
{
    std::u16string dir, mod;
    if (!tt_windows_storage::read_wstr(pszDir, dir) || dir.empty()) return E_INVALIDARG;
    if (!tt_windows_storage::read_wstr(pszModule, mod) || mod.empty()) return E_INVALIDARG;
    return tt_ws_SHSetLocalizedName((const WCHAR *)dir.c_str(), (const WCHAR *)mod.c_str(), idsRes);
}
static WINAPI HRESULT tt_ws_GetInfoForFileInUse(const WCHAR *pszPath, void *pInfo)
{
    std::u16string path;
    if (!tt_windows_storage::read_wstr(pszPath, path) || path.empty()) return E_INVALIDARG;
    if (!pInfo || !tt_mem_writable(pInfo, sizeof(void *))) return E_POINTER;
    *(void **)pInfo = nullptr;
    auto cf = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))tt_builtin_lookup("kernel32", "CreateFileW");
    auto ch = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "CloseHandle");
    if (!cf || !ch) return E_FAIL;
    HANDLE h = cf((const WCHAR *)path.c_str(), 0x80000000u /* GENERIC_READ */, 0 /* exclusive */, nullptr, 3 /* OPEN_EXISTING */, 0x80u, nullptr);
    if (h == (HANDLE)(intptr_t)-1) {
        DWORD err = tt_get_last_error();
        return tt_windows_storage::hr_from_win32(err ? err : ERROR_SHARING_VIOLATION);
    }
    ch(h);
    return tt_windows_storage::hr_from_win32(ERROR_NOT_FOUND); /* File exists and is not locked by another process */
}
static WINAPI HRESULT tt_ws_GetCachedFileUpdateInformation(const WCHAR *pszPath, void *pInfo)
{
    std::u16string path;
    if (!tt_windows_storage::read_wstr(pszPath, path) || path.empty()) return E_INVALIDARG;
    if (!pInfo || !tt_mem_writable(pInfo, sizeof(DWORD))) return E_POINTER;
    *(DWORD *)pInfo = 0;
    auto get_attr = (DWORD (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "GetFileAttributesW");
    if (!get_attr || get_attr((const WCHAR *)path.c_str()) == 0xFFFFFFFFu) {
        DWORD err = tt_get_last_error();
        return tt_windows_storage::hr_from_win32(err ? err : 2 /* ERROR_FILE_NOT_FOUND */);
    }
    return tt_windows_storage::hr_from_win32(ERROR_NOT_FOUND);
}
static WINAPI HRESULT tt_ws_CheckSmartScreenWithAltFile(HWND hwnd, const WCHAR *pszFile, const WCHAR *pszAltFile, const WCHAR *pszZone, DWORD dwFlags)
{
    (void)hwnd; (void)pszZone; (void)dwFlags;
    std::u16string file;
    if (!tt_windows_storage::read_wstr(pszFile, file) || file.empty()) return E_INVALIDARG;
    if (pszAltFile) {
        std::u16string alt;
        if (!tt_windows_storage::read_wstr(pszAltFile, alt)) return E_INVALIDARG;
    }
    auto get_attr = (DWORD (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "GetFileAttributesW");
    if (get_attr && get_attr((const WCHAR *)file.c_str()) == 0xFFFFFFFFu) {
        DWORD err = tt_get_last_error();
        return tt_windows_storage::hr_from_win32(err ? err : 2 /* ERROR_FILE_NOT_FOUND */);
    }
    return S_OK;
}

/* ------------------------------------------------------------------ Group F: PropertyStore, SortColumnArray & Shell Metadata (11) */

static WINAPI HRESULT tt_ws_CreateStorageProviderPropertyStore(tt::IUnknown *pItem, const GUID *riid, void **ppv)
{
    if (pItem && !tt_mem_readable(pItem, sizeof(void *))) {
        if (ppv && tt_mem_writable(ppv, sizeof(*ppv))) *ppv = nullptr;
        return E_INVALIDARG;
    }
    return tt_ws_CreateVolatilePropertyStore(riid, ppv);
}
static WINAPI HRESULT tt_ws_CustomStatePropertyDescription_CreateWithItemPropertyStore(tt::IUnknown *pStore, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!pStore || !tt_mem_readable(pStore, sizeof(void *))) return E_INVALIDARG;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    return tt_ws_CreateVolatilePropertyStore(riid, ppv);
}
static WINAPI HRESULT tt_ws_CustomStatePropertyDescription_CreateWithStateIdentifier(const WCHAR *pszStateId, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    std::u16string sid;
    if (!tt_windows_storage::read_wstr(pszStateId, sid, 1024) || sid.empty()) return E_INVALIDARG;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    return tt_ws_CreateVolatilePropertyStore(riid, ppv);
}
static WINAPI HRESULT tt_ws_CreateSortColumnArray(int flags, const tt_windows_storage::SORTCOLUMN_ws *rgSortColumns, UINT cSortColumns, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    size_t col_bytes = 0;
    if (cSortColumns > 0 && (!rgSortColumns ||
        !tt::checked_mul((size_t)cSortColumns, sizeof(*rgSortColumns), &col_bytes) ||
        !tt_mem_readable(rgSortColumns, col_bytes)))
        return E_INVALIDARG;
    auto *obj = new (std::nothrow) tt_windows_storage::SortColumnArrayObj(flags);
    if (!obj) return E_OUTOFMEMORY;
    if (cSortColumns > 0) {
        if (!tt::try_vec_grow(obj->cols, cSortColumns)) { obj->Release(); return E_OUTOFMEMORY; }
        obj->cols.resize(cSortColumns);
        if (!tt_peek_copy(obj->cols.data(), rgSortColumns, col_bytes)) { obj->Release(); return E_INVALIDARG; }
    }
    HRESULT hr = obj->QueryInterface(*riid, ppv);
    obj->Release();
    return hr;
}
static WINAPI HRESULT tt_ws_STORAGE_CreateSortColumnArrayFromListDesc(const WCHAR *pszDesc, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (pszDesc) {
        std::u16string desc;
        if (!tt_windows_storage::read_wstr(pszDesc, desc, 4096)) return E_INVALIDARG;
    }
    return tt_ws_CreateSortColumnArray(0, nullptr, 0, riid, ppv);
}
static WINAPI HRESULT tt_ws_STORAGE_FillResultWithNullForKeys(tt_windows_storage::IPropertyStore_ws *pStore, const tt_windows_storage::PROPERTYKEY_ws *rgKeys, UINT cKeys)
{
    if (!pStore || !tt_probe_com_slots(pStore, { 6 }, false)) return E_INVALIDARG;
    if (cKeys == 0) return S_OK;
    size_t key_bytes = 0;
    if (!rgKeys || !tt::checked_mul((size_t)cKeys, sizeof(*rgKeys), &key_bytes) ||
        !tt_mem_readable(rgKeys, key_bytes)) return E_INVALIDARG;
    BYTE empty_pv[24] = {}; /* VT_EMPTY PROPVARIANT */
    for (UINT i = 0; i < cKeys; i++) {
        tt_windows_storage::PROPERTYKEY_ws key{};
        if (!tt_peek_copy(&key, &rgKeys[i], sizeof(key))) return E_INVALIDARG;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = pStore->SetValue(&key, empty_pv); }
        if (FAILED(hr)) return hr;
    }
    return S_OK;
}
static WINAPI HRESULT tt_ws_CFSFolder_AdjustForSlowColumn(const tt_windows_storage::PROPERTYKEY_ws *pKey, DWORD *pdwFlags)
{
    if (!pKey || !tt_mem_readable(pKey, sizeof(*pKey))) return E_INVALIDARG;
    if (!pdwFlags || !tt_mem_writable(pdwFlags, sizeof(*pdwFlags))) return E_POINTER;
    *pdwFlags &= ~0x20u; /* Clear SHCOLSTATE_SLOW for local filesystem items */
    return S_OK;
}
static WINAPI BOOL tt_ws_CFSFolder_IsCommonItem(const void *pidl)
{
    if (!pidl || !tt_mem_readable(pidl, sizeof(WORD))) return FALSE;
    WCHAR stack_path[260] = {};
    std::vector<WCHAR> dyn_path;
    WCHAR *buf = stack_path;
    DWORD cap = 260;
    for (;;) {
        if (tt_ws_SHGetPathFromIDListEx(pidl, buf, cap, 0)) break;
        if (!buf[0] || buf[cap - 2] == 0) return FALSE;
        if (cap > (DWORD)(0x7FFFFFFFu / 2u)) return FALSE;
        DWORD ncap = cap * 2u;
        if (!tt::try_vec_grow(dyn_path, ncap)) return FALSE;
        dyn_path.resize(ncap);
        buf = dyn_path.data();
        cap = ncap;
    }
    if (!buf[0]) return FALSE;
    std::u16string ps((const char16_t *)buf);
    const int common_idxs[] = { 5 /* ProgramData */, 22 /* PublicDesktop */, 23 /* PublicDocuments */ };
    for (int idx : common_idxs) {
        WCHAR *kf = nullptr;
        if (SUCCEEDED(tt_ws_SHGetKnownFolderPath(&tt_windows_storage::kKfCsidlMap[idx].id, 0, nullptr, &kf)) && kf) {
            std::u16string kfs;
            bool hit = tt_windows_storage::read_wstr(kf, kfs) && tt_windows_storage::path_is_equal_or_under(ps, kfs);
            tt_windows_storage::cotask_free(kf);
            if (hit) return TRUE;
        }
    }
    return FALSE;
}
static WINAPI DWORD tt_ws_GetSelectionStateFromItemArray(tt_windows_storage::IShellItemArray_ws *psia)
{
    /* Win11 26100 returns SELECTION_STATE DWORD directly (0 = none, 4 = single item/folder), no out-param. */
    if (!psia || !tt_probe_com_slots(psia, { 7 }, false)) return 0u;
    DWORD count = 0;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = psia->GetCount(&count); }
    if (FAILED(hr) || count == 0) return 0u;
    return (count == 1) ? 4u : 2u;
}
static WINAPI HRESULT tt_ws_DetermineFolderDestinationParentAppID(tt::IUnknown *pItem, WCHAR **ppszAppID)
{
    if (!ppszAppID || !tt_mem_writable(ppszAppID, sizeof(*ppszAppID))) return E_POINTER;
    *ppszAppID = nullptr;
    if (!pItem || !tt_mem_readable(pItem, sizeof(void *))) return E_INVALIDARG;
    return tt_windows_storage::hr_from_win32(ERROR_NOT_FOUND);
}
static WINAPI HRESULT tt_ws_STORAGE_MakeDestinationItem(tt::IUnknown *pItem, tt::IUnknown *pStore, const WCHAR *pszAppID, const GUID *riid, void **ppv)
{
    (void)pStore;
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!pItem || !tt_probe_com_slots(pItem, { 0 }, false)) return E_INVALIDARG;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    if (pszAppID) {
        std::u16string app;
        if (!tt_windows_storage::read_wstr(pszAppID, app, 1024)) return E_INVALIDARG;
    }
    tt::AppCall app;
    return pItem->QueryInterface(*riid, ppv);
}

/* ------------------------------------------------------------------ Group G: Associations, Verbs & Registry Commands (11) */

static WINAPI BOOL tt_ws_AssocShouldProcessUseAppToAppLaunching(DWORD dwFlags)
{
    UINT32 len = 0;
    auto get_pkg = (LONG (WINAPI *)(UINT32 *, WCHAR *))tt_builtin_lookup("kernel32", "GetCurrentPackageFullName");
    if (get_pkg && get_pkg(&len, nullptr) == 122 /* ERROR_INSUFFICIENT_BUFFER */) return (dwFlags & 1u) != 0;
    return FALSE;
}
static WINAPI HRESULT tt_ws_GetUserChoiceForUrl(const WCHAR *pszScheme, WCHAR **ppszProgId)
{
    if (!ppszProgId || !tt_mem_writable(ppszProgId, sizeof(*ppszProgId))) return E_POINTER;
    *ppszProgId = nullptr;
    std::u16string scheme;
    if (!tt_windows_storage::read_wstr(pszScheme, scheme, 256) || scheme.empty()) return E_INVALIDARG;
    std::u16string sub = u"Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\" + scheme + u"\\UserChoice";
    WCHAR buf[256] = {};
    DWORD cb = sizeof(buf), type = 0;
    auto reg_gv = (LONG (WINAPI *)(HKEY_ws, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *))tt_builtin_lookup("advapi32", "RegGetValueW");
    if (reg_gv && reg_gv((HKEY_ws)(uintptr_t)0x80000001u /* HKCU */, (const WCHAR *)sub.c_str(),
                         (const WCHAR *)u"ProgId", 2 /* RRF_RT_REG_SZ */, &type, buf, &cb) == 0 && buf[0]) {
        *ppszProgId = tt_windows_storage::cotask_dup((const char16_t *)buf);
        return *ppszProgId ? S_OK : E_OUTOFMEMORY;
    }
    return tt_windows_storage::hr_from_win32(2 /* ERROR_FILE_NOT_FOUND */);
}
static WINAPI HRESULT tt_ws_SHCreateAssocHandler(DWORD dwFlags, const WCHAR *pszExt, const WCHAR *pszApp, void **ppHandler)
{
    (void)dwFlags;
    if (!ppHandler || !tt_mem_writable(ppHandler, sizeof(*ppHandler))) return E_POINTER;
    *ppHandler = nullptr;
    std::u16string ext, app;
    if (!tt_windows_storage::read_wstr(pszExt, ext, 256) || ext.empty()) return E_INVALIDARG;
    if (!tt_windows_storage::read_wstr(pszApp, app, 1024) || app.empty()) return E_INVALIDARG;
    return tt_windows_storage::hr_from_win32(2 /* ERROR_FILE_NOT_FOUND */);
}
static WINAPI HRESULT tt_ws_GetCommandProviderForFolderType(const GUID *pftid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!pftid || !tt_mem_readable(pftid, sizeof(*pftid))) return E_INVALIDARG;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    return tt_windows_storage::ws_cocreate(tt_windows_storage::CLSID_EnumerableObjectCollection_, nullptr, riid, ppv);
}
static WINAPI HRESULT tt_ws_GetRegDataDrivenCommand(HKEY_ws hkey, const WCHAR *pszVerb, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!hkey || !riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    std::u16string verb;
    if (!tt_windows_storage::read_wstr(pszVerb, verb, 256) || verb.empty()) return E_INVALIDARG;
    return tt_windows_storage::hr_from_win32(2 /* ERROR_FILE_NOT_FOUND */);
}
static WINAPI HRESULT tt_ws_GetRegDataDrivenCommandWithAssociation(tt::IUnknown *pAssoc, const WCHAR *pszVerb, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!pAssoc || !tt_mem_readable(pAssoc, sizeof(void *))) return E_INVALIDARG;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    std::u16string verb;
    if (!tt_windows_storage::read_wstr(pszVerb, verb, 256) || verb.empty()) return E_INVALIDARG;
    return tt_windows_storage::hr_from_win32(2 /* ERROR_FILE_NOT_FOUND */);
}
static WINAPI HRESULT tt_ws_RegistryVerbs_GetHandlerMultiSelectModel(HKEY_ws hkey, const WCHAR *pszVerb, DWORD *pModel)
{
    if (!pModel || !tt_mem_writable(pModel, sizeof(*pModel))) return E_POINTER;
    *pModel = 1; /* Player */
    if (!hkey) return E_INVALIDARG;
    std::u16string sub;
    if (pszVerb && !tt_windows_storage::read_wstr(pszVerb, sub, 256)) return E_INVALIDARG;
    WCHAR val[64] = {};
    DWORD cb = sizeof(val), type = 0;
    auto reg_gv = (LONG (WINAPI *)(HKEY_ws, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *))tt_builtin_lookup("advapi32", "RegGetValueW");
    if (reg_gv && reg_gv(hkey, sub.empty() ? nullptr : (const WCHAR *)sub.c_str(),
                         (const WCHAR *)u"MultiSelectModel", 2 /* RRF_RT_REG_SZ */, &type, val, &cb) == 0 && val[0]) {
        std::u16string lo = tt_windows_storage::lower_u16((const char16_t *)val);
        if (lo == u"single") *pModel = 0;
        else if (lo == u"player") *pModel = 1;
        else if (lo == u"document") *pModel = 2;
    }
    return S_OK;
}
static WINAPI void tt_ws_StateRepoVerbsCache_Destroy(void *pCache)
{
    if (pCache && tt_mem_writable(pCache, sizeof(void *))) *(void **)pCache = nullptr;
}
static WINAPI HRESULT tt_ws_StateRepoVerbsCache_GetContextMenuVerbs(void *pCache, const WCHAR *pszExt, DWORD dwFlags, void **pVerbs, UINT *pcVerbs)
{
    (void)pCache; (void)dwFlags;
    if (pVerbs && tt_mem_writable(pVerbs, sizeof(*pVerbs))) *pVerbs = nullptr;
    if (!pcVerbs || !tt_mem_writable(pcVerbs, sizeof(*pcVerbs))) return E_POINTER;
    *pcVerbs = 0;
    if (pszExt) {
        std::u16string ext;
        if (!tt_windows_storage::read_wstr(pszExt, ext, 256)) return E_INVALIDARG;
    }
    return S_OK;
}
static WINAPI HRESULT tt_ws_StateRepoVerbsCache_RebuildCacheAsync(void *pCache)
{
    (void)pCache;
    tt_windows_storage::g_verbs_cache_gen.fetch_add(1, std::memory_order_relaxed);
    return S_OK;
}
static WINAPI BOOL tt_ws_IsNameListedUnderKey(const WCHAR *pszName, HKEY_ws hkey)
{
    std::u16string name;
    if (!hkey || !tt_windows_storage::read_wstr(pszName, name, 256) || name.empty()) return FALSE;
    auto reg_gv = (LONG (WINAPI *)(HKEY_ws, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *))tt_builtin_lookup("advapi32", "RegGetValueW");
    DWORD cb = 0;
    if (reg_gv && reg_gv(hkey, nullptr, (const WCHAR *)name.c_str(), 0xFFFF /* RRF_RT_ANY */, nullptr, nullptr, &cb) == 0)
        return TRUE;
    auto reg_open = (LONG (WINAPI *)(HKEY_ws, const WCHAR *, DWORD, DWORD, HKEY_ws *))tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    auto reg_close = (LONG (WINAPI *)(HKEY_ws))tt_builtin_lookup("advapi32", "RegCloseKey");
    HKEY_ws sub = nullptr;
    if (reg_open && reg_open(hkey, (const WCHAR *)name.c_str(), 0, 0x20019 /* KEY_READ */, &sub) == 0 && sub) {
        if (reg_close) reg_close(sub);
        return TRUE;
    }
    return FALSE;
}

/* ------------------------------------------------------------------ Group H: Change Notifications, Recent Docs, Libraries, Links & Misc (22) */

static WINAPI HRESULT tt_ws_RegisterChangeNotifications(HWND hwnd, DWORD dwFlags, const void *pidl, DWORD *pCookie)
{
    (void)hwnd; (void)dwFlags;
    if (!pCookie || !tt_mem_writable(pCookie, sizeof(*pCookie))) return E_POINTER;
    *pCookie = 0;
    if (pidl && !tt_mem_readable(pidl, sizeof(WORD))) return E_INVALIDARG;
    DWORD cookie = tt_windows_storage::g_next_change_cookie.fetch_add(1, std::memory_order_relaxed);
    if (cookie == 0) cookie = tt_windows_storage::g_next_change_cookie.fetch_add(1, std::memory_order_relaxed);
    {
        tt::ScopedLock lk(tt_windows_storage::g_ws_state_mu);
        tt_windows_storage::g_change_reg_cookies[cookie] = 0;
    }
    *pCookie = cookie;
    return S_OK;
}
static WINAPI HRESULT tt_ws_UnregisterChangeNotifications(DWORD cookie)
{
    if (cookie == 0) return E_INVALIDARG;
    tt::ScopedLock lk(tt_windows_storage::g_ws_state_mu);
    auto it = tt_windows_storage::g_change_reg_cookies.find(cookie);
    if (it == tt_windows_storage::g_change_reg_cookies.end()) return E_INVALIDARG;
    tt_windows_storage::g_change_reg_cookies.erase(it);
    return S_OK;
}
static WINAPI HRESULT tt_ws_SendNotificationsForLibraryItem(LONG wEventId, tt::IUnknown *pItem)
{
    if (!pItem || !tt_mem_readable(pItem, sizeof(void *))) return E_INVALIDARG;
    void *pidl = nullptr;
    if (SUCCEEDED(tt_ws_SHGetIDListFromObject(pItem, &pidl)) && pidl) {
        tt_ws_SHChangeNotify(wEventId, 0 /* SHCNF_IDLIST */, pidl, nullptr);
        tt_ws_ILFree(pidl);
    }
    return S_OK;
}
static WINAPI HRESULT tt_ws_DataAccessCaches_InvalidateForLibrary(const WCHAR *pszLibrary)
{
    if (pszLibrary) {
        std::u16string lib;
        if (!tt_windows_storage::read_wstr(pszLibrary, lib, 1024)) return E_INVALIDARG;
    }
    tt_windows_storage::g_library_cache_gen.fetch_add(1, std::memory_order_relaxed);
    return S_OK;
}
static WINAPI BOOL tt_ws_IsLibraryCreatedByPolicy(const WCHAR *pszPath)
{
    std::u16string path;
    if (!tt_windows_storage::read_wstr(pszPath, path) || path.empty()) return FALSE;
    return FALSE;
}
static WINAPI BOOL tt_ws_IsLibraryPolicyEnabled(DWORD dwPolicy)
{
    DWORD val = 0, cb = sizeof(val), type = 0;
    auto reg_gv = (LONG (WINAPI *)(HKEY_ws, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *))tt_builtin_lookup("advapi32", "RegGetValueW");
    if (reg_gv && reg_gv((HKEY_ws)(uintptr_t)0x80000002u /* HKLM */,
                         (const WCHAR *)u"Software\\Policies\\Microsoft\\Windows\\Explorer",
                         (const WCHAR *)u"EnableLibraryPolicies", 0x10 /* RRF_RT_REG_DWORD */, &type, &val, &cb) == 0) {
        return (val & (dwPolicy ? dwPolicy : 1u)) != 0;
    }
    return FALSE;
}
static WINAPI HRESULT tt_ws_CopyDefaultLibrariesFromGroupPolicy(DWORD dwFlags)
{
    return tt_ws_IsLibraryPolicyEnabled(dwFlags) ? S_OK : S_FALSE;
}
static WINAPI HRESULT tt_ws_STORAGE_AddItemToRecentDocs(tt::IUnknown *pItem, const WCHAR *pszAppId, DWORD dwFlags)
{
    (void)dwFlags;
    if (!pItem || !tt_mem_readable(pItem, sizeof(void *))) return E_INVALIDARG;
    if (pszAppId) {
        std::u16string app;
        if (!tt_windows_storage::read_wstr(pszAppId, app, 1024)) return E_INVALIDARG;
    }
    void *pidl = nullptr;
    if (SUCCEEDED(tt_ws_SHGetIDListFromObject(pItem, &pidl)) && pidl) {
        tt_ws_STORAGE_SHAddToRecentDocs(1 /* SHARD_PIDL */, pidl);
        tt_ws_ILFree(pidl);
    }
    return S_OK;
}
static WINAPI HRESULT tt_ws_STORAGE_SHAddToRecentDocsEx(UINT uFlags, const void *pv, const WCHAR *pszAppId, DWORD dwFlags)
{
    (void)dwFlags;
    if (pszAppId) {
        std::u16string app;
        if (!tt_windows_storage::read_wstr(pszAppId, app, 1024)) return E_INVALIDARG;
    }
    tt_ws_STORAGE_SHAddToRecentDocs(uFlags, pv);
    return S_OK;
}
static WINAPI HRESULT tt_ws_STORAGE_AddNewFolderToFrequentPlaces(tt_windows_storage::IShellItem_ws *pItem, DWORD dwFlags)
{
    (void)dwFlags;
    if (!pItem || !tt_probe_com_slots(pItem, { 5 }, false)) return E_INVALIDARG;
    WCHAR *pszPath = nullptr;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = pItem->GetDisplayName(0x80058000u /* SIGDN_FILESYSPATH */, &pszPath); }
    if (SUCCEEDED(hr) && pszPath) {
        std::u16string path;
        bool ok = tt_windows_storage::read_wstr(pszPath, path);
        tt_windows_storage::cotask_free(pszPath);
        if (ok) {
            tt::ScopedLock lk(tt_windows_storage::g_ws_state_mu);
            if (tt_windows_storage::g_frequent_places.size() < 256)
                tt_windows_storage::g_frequent_places.push_back(std::move(path));
        }
    }
    return S_OK;
}
static WINAPI HRESULT tt_ws_STORAGE_ClearDestinationsForAllApps(DWORD dwFlags)
{
    (void)dwFlags;
    tt::ScopedLock lk(tt_windows_storage::g_ws_state_mu);
    tt_windows_storage::g_frequent_places.clear();
    return S_OK;
}
static WINAPI HRESULT tt_ws__CleanRecentDocs(DWORD dwFlags)
{
    tt_ws_STORAGE_SHAddToRecentDocs(0, nullptr);
    return tt_ws_STORAGE_ClearDestinationsForAllApps(dwFlags);
}
static WINAPI HRESULT tt_ws_CTaskAddDoc_Create(tt_windows_storage::IShellItem_ws *pItem, const WCHAR *pszAppId, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!pItem || !tt_probe_com_slots(pItem, { 5 }, false)) return E_INVALIDARG;
    GUID iid{};
    if (!riid || !tt_peek_copy(&iid, riid, sizeof(iid))) return E_INVALIDARG;
    if (pszAppId) {
        std::u16string app;
        if (!tt_windows_storage::read_wstr(pszAppId, app, 1024)) return E_INVALIDARG;
    }
    std::u16string path;
    WCHAR *pszPath = nullptr;
    HRESULT ghr = E_FAIL;
    { tt::AppCall app; ghr = pItem->GetDisplayName(0x80058000u /* SIGDN_FILESYSPATH */, &pszPath); }
    if (SUCCEEDED(ghr) && pszPath) {
        tt_windows_storage::read_wstr(pszPath, path);
        tt_windows_storage::cotask_free(pszPath);
    }
    auto *task = new (std::nothrow) tt_windows_storage::TaskAddDocObj(std::move(path));
    if (!task) return E_OUTOFMEMORY;
    HRESULT hr = task->QueryInterface(iid, ppv);
    task->Release();
    return hr;
}
static WINAPI HRESULT tt_ws_SerializeLinkToText(tt::IUnknown *pLink, WCHAR **ppszText)
{
    if (!ppszText || !tt_mem_writable(ppszText, sizeof(*ppszText))) return E_POINTER;
    *ppszText = nullptr;
    if (!pLink || !tt_probe_com_slots(pLink, { 0 }, false)) return E_INVALIDARG;
    tt_windows_storage::IShellLinkW_ws *sl = nullptr;
    HRESULT hr = E_NOINTERFACE;
    GUID giid = tt_windows_storage::IID_IShellLinkW_;
    { tt::AppCall app; hr = pLink->QueryInterface(giid, (void **)&sl); }
    if (FAILED(hr) || !sl) return FAILED(hr) ? hr : E_NOINTERFACE;
    if (!tt_probe_com_slots(sl, { 3, 10 }, false)) { tt::com_release_safe(sl); return E_INVALIDARG; }
    tt::UnwindUndo sl_undo(static_cast<void *>(sl), [](void *p) { tt::com_release_safe(static_cast<tt_windows_storage::IShellLinkW_ws *>(p)); });
    struct LinkBuf {
        WCHAR path[1024];
        WCHAR args[1024];
    };
    auto *lb = (LinkBuf *)tt_heap_alloc(sizeof(LinkBuf), true);
    if (!lb) {
        sl_undo.end();
        tt::com_release_safe(sl);
        return E_OUTOFMEMORY;
    }
    tt::UnwindUndo lb_undo(lb, tt_heap_free);
    { tt::AppCall app; sl->GetPath(lb->path, 1024, nullptr, 0); }
    { tt::AppCall app; sl->GetArguments(lb->args, 1024); }
    sl_undo.end();
    tt::com_release_safe(sl);
    lb->path[1023] = 0;
    lb->args[1023] = 0;
    std::u16string serialized = u"LNK1|";
    serialized += (const char16_t *)lb->path;
    if (lb->args[0]) { serialized.push_back(u'|'); serialized += (const char16_t *)lb->args; }
    lb_undo.end();
    tt_heap_free(lb);
    WCHAR *out = tt_windows_storage::cotask_dup(serialized);
    if (!out) return E_OUTOFMEMORY;
    if (!tt_poke(ppszText, out)) { tt_windows_storage::cotask_free(out); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_ws_DeserializeTextToLink(const WCHAR *pszText, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    std::u16string txt;
    if (!tt_windows_storage::read_wstr(pszText, txt) || txt.empty()) return E_INVALIDARG;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG;
    tt_windows_storage::IShellLinkW_ws *sl = nullptr;
    HRESULT hr = tt_windows_storage::ws_cocreate(tt_windows_storage::CLSID_ShellLink_, nullptr, &tt_windows_storage::IID_IShellLinkW_, (void **)&sl);
    if (FAILED(hr) || !sl) return FAILED(hr) ? hr : E_FAIL;
    std::u16string path = txt, args;
    if (txt.rfind(u"LNK1|", 0) == 0) {
        std::u16string rest = txt.substr(5);
        size_t sep = rest.find(u'|');
        if (sep != std::u16string::npos) {
            path = rest.substr(0, sep);
            args = rest.substr(sep + 1);
        } else {
            path = rest;
        }
    }
    if (!path.empty()) sl->SetPath((const WCHAR *)path.c_str());
    if (!args.empty()) sl->SetArguments((const WCHAR *)args.c_str());
    hr = sl->QueryInterface(*riid, ppv);
    sl->Release();
    return hr;
}
static WINAPI HRESULT tt_ws_ApplyProviderSettings(const void *pSettings, DWORD cbSettings)
{
    if (!pSettings || cbSettings == 0 || !tt_mem_readable(pSettings, cbSettings))
        return E_INVALIDARG;
    tt::TryBuf copy;
    if (!copy.append(pSettings, cbSettings))
        return E_OUTOFMEMORY;
    tt::ScopedLock lk(tt_windows_storage::g_ws_state_mu);
    tt_windows_storage::g_provider_settings[0] = std::move(copy);
    return S_OK;
}
static WINAPI HRESULT tt_ws_GatherProviderSettings(DWORD dwFlags, void **ppSettings, DWORD *pcbSettings)
{
    if (!ppSettings || !tt_mem_writable(ppSettings, sizeof(*ppSettings))) return E_POINTER;
    *ppSettings = nullptr;
    if (pcbSettings) {
        if (!tt_mem_writable(pcbSettings, sizeof(*pcbSettings))) return E_POINTER;
        *pcbSettings = 0;
    }
    tt::TryBuf data;
    {
        tt::ScopedLock lk(tt_windows_storage::g_ws_state_mu);
        auto it = tt_windows_storage::g_provider_settings.find(dwFlags);
        if (it == tt_windows_storage::g_provider_settings.end())
            return tt_windows_storage::hr_from_win32(ERROR_NOT_FOUND);
        if (!data.append(it->second.data(), it->second.size()))
            return E_OUTOFMEMORY;
    }
    void *buf = tt_CoTaskMemAlloc(data.size());
    if (!buf) return E_OUTOFMEMORY;
    if (data.size()) memcpy(buf, data.data(), data.size());
    *ppSettings = buf;
    if (pcbSettings) *pcbSettings = (DWORD)data.size();
    return S_OK;
}
static WINAPI HRESULT tt_ws_CPrivateProfileCache_Save(const WCHAR *pszFile)
{
    std::u16string file;
    if (pszFile && !tt_windows_storage::read_wstr(pszFile, file)) return E_INVALIDARG;
    auto wp = (BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *))tt_builtin_lookup("kernel32", "WritePrivateProfileStringW");
    if (wp && !file.empty()) wp(nullptr, nullptr, nullptr, (const WCHAR *)file.c_str());
    return S_OK;
}
static WINAPI HRESULT tt_ws_GetFileUndoText(DWORD dwOp, WCHAR *pszBuf, UINT cchBuf)
{
    size_t bytes = 0;
    if (!pszBuf || cchBuf == 0 || !tt::checked_mul((size_t)cchBuf, sizeof(WCHAR), &bytes) || !tt_mem_writable(pszBuf, bytes))
        return E_POINTER;
    const char16_t *label = u"Undo";
    switch (dwOp) {
    case 1: label = u"Move"; break;
    case 2: label = u"Copy"; break;
    case 3: label = u"Delete"; break;
    case 4: label = u"Rename"; break;
    default: break;
    }
    size_t len = 0;
    while (label[len]) len++;
    if (len + 1 > cchBuf) return tt_windows_storage::hr_from_win32(ERROR_INSUFFICIENT_BUFFER);
    memcpy(pszBuf, label, (len + 1) * sizeof(WCHAR));
    return S_OK;
}
static WINAPI HRESULT tt_ws_STORAGE_SHConfirmOperation(HWND hwnd, DWORD dwOp, const WCHAR *pszSrc, const WCHAR *pszDst, BOOL *pfConfirmed)
{
    (void)hwnd; (void)dwOp;
    if (!pfConfirmed || !tt_mem_writable(pfConfirmed, sizeof(*pfConfirmed))) return E_POINTER;
    *pfConfirmed = FALSE;
    std::u16string src;
    if (!tt_windows_storage::read_wstr(pszSrc, src) || src.empty()) return E_INVALIDARG;
    if (pszDst) {
        std::u16string dst;
        if (!tt_windows_storage::read_wstr(pszDst, dst)) return E_INVALIDARG;
    }
    *pfConfirmed = TRUE;
    return S_OK;
}
static WINAPI int tt_ws_SHSysErrorMessageBox(HWND hwnd, const WCHAR *pszTitle, UINT idTemplate, DWORD dwErr, const WCHAR *pszArg, UINT uType)
{
    (void)hwnd; (void)idTemplate; (void)uType;
    if (pszTitle) {
        std::u16string t;
        if (!tt_windows_storage::read_wstr(pszTitle, t, 1024)) return 0;
    }
    if (pszArg) {
        std::u16string a;
        if (!tt_windows_storage::read_wstr(pszArg, a, 1024)) return 0;
    }
    WCHAR msg[256] = {};
    auto fm = (DWORD (WINAPI *)(DWORD, const void *, DWORD, DWORD, WCHAR *, DWORD, void *))tt_builtin_lookup("kernel32", "FormatMessageW");
    if (fm) fm(0x1000u /* FORMAT_MESSAGE_FROM_SYSTEM */ | 0x200u /* IGNORE_INSERTS */, nullptr, dwErr, 0, msg, 256, nullptr);
    return 1 /* IDOK */;
}
static WINAPI HRESULT tt_ws__PredictReasonableImpact(const void *pOps, UINT cOps, DWORD *pdwImpact)
{
    if (!pdwImpact || !tt_mem_writable(pdwImpact, sizeof(*pdwImpact))) return E_POINTER;
    *pdwImpact = 0;
    if (cOps > 0 && (!pOps || !tt_mem_readable(pOps, sizeof(void *)))) return E_INVALIDARG;
    *pdwImpact = (cOps == 0) ? 0u : (cOps <= 10 ? 1u : (cOps <= 100 ? 2u : 3u));
    return S_OK;
}

TT_EXPORTS("windows.storage", windows_storage,
    { "DllMain",                                   (void *)tt_ws_DllMain },
    { "DllCanUnloadNow",                           (void *)tt_ws_DllCanUnloadNow },
    { "DllGetActivationFactory",                   (void *)tt_ws_DllGetActivationFactory },
    { "DllGetClassObject",                         (void *)tt_ws_DllGetClassObject },
    { "DllRegisterServer",                         (void *)tt_ws_DllRegisterServer },
    { "DllUnregisterServer",                       (void *)tt_ws_DllUnregisterServer },
    /* 82 Wine-implemented exports */
    { "SHChangeNotifyRegister",                    (void *)tt_ws_SHChangeNotifyRegister },
    { "SHChangeNotifyDeregister",                  (void *)tt_ws_SHChangeNotifyDeregister },
    { "ILSaveToStream",                            (void *)tt_ws_ILSaveToStream },
    { "SHILCreateFromPath",                        (void *)tt_ws_SHILCreateFromPath },
    { "IsLFNDriveW",                               (void *)tt_ws_IsLFNDriveW },
    { "SHGetSetSettings",                          (void *)tt_ws_SHGetSetSettings },
    { "SHCreateStdEnumFmtEtc",                     (void *)tt_ws_SHCreateStdEnumFmtEtc },
    { "PathYetAnotherMakeUniqueName",              (void *)tt_ws_PathYetAnotherMakeUniqueName },
    { "SHFindFiles",                               (void *)tt_ws_SHFindFiles },
    { "SHRestricted",                              (void *)tt_ws_SHRestricted },
    { "SHCLSIDFromString",                         (void *)tt_ws_SHCLSIDFromString },
    { "SHChangeNotification_Lock",                 (void *)tt_ws_SHChangeNotification_Lock },
    { "SHChangeNotification_Unlock",               (void *)tt_ws_SHChangeNotification_Unlock },
    { "IsUserAnAdmin",                             (void *)tt_ws_IsUserAnAdmin },
    { "DragQueryFileW",                            (void *)tt_ws_DragQueryFileW },
    { "ILAppendID",                                (void *)tt_ws_ILAppendID },
    { "ILClone",                                   (void *)tt_ws_ILClone },
    { "ILCloneFirst",                              (void *)tt_ws_ILCloneFirst },
    { "ILCombine",                                 (void *)tt_ws_ILCombine },
    { "ILFindChild",                               (void *)tt_ws_ILFindChild },
    { "ILFindLastID",                              (void *)tt_ws_ILFindLastID },
    { "ILFree",                                    (void *)tt_ws_ILFree },
    { "ILGetNext",                                 (void *)tt_ws_ILGetNext },
    { "ILGetSize",                                 (void *)tt_ws_ILGetSize },
    { "ILIsEqual",                                 (void *)tt_ws_ILIsEqual },
    { "ILIsParent",                                (void *)tt_ws_ILIsParent },
    { "ILRemoveLastID",                            (void *)tt_ws_ILRemoveLastID },
    { "PathCleanupSpec",                           (void *)tt_ws_PathCleanupSpec },
    { "PathIsExe",                                 (void *)tt_ws_PathIsExe },
    { "PathMakeUniqueName",                        (void *)tt_ws_PathMakeUniqueName },
    { "SHAssocEnumHandlers",                       (void *)tt_ws_SHAssocEnumHandlers },
    { "SHAssocEnumHandlersForProtocolByApplication", (void *)tt_ws_SHAssocEnumHandlersForProtocolByApplication },
    { "SHBindToFolderIDListParent",                (void *)tt_ws_SHBindToFolderIDListParent },
    { "SHBindToObject",                            (void *)tt_ws_SHBindToObject },
    { "SHBindToParent",                            (void *)tt_ws_SHBindToParent },
    { "SHChangeNotify",                            (void *)tt_ws_SHChangeNotify },
    { "SHCreateAssociationRegistration",           (void *)tt_ws_SHCreateAssociationRegistration },
    { "SHCreateDataObject",                        (void *)tt_ws_SHCreateDataObject },
    { "SHCreateDirectory",                         (void *)tt_ws_SHCreateDirectory },
    { "SHCreateDirectoryExA",                      (void *)tt_ws_SHCreateDirectoryExA },
    { "SHCreateDirectoryExW",                      (void *)tt_ws_SHCreateDirectoryExW },
    { "SHCreateItemFromIDList",                    (void *)tt_ws_SHCreateItemFromIDList },
    { "SHCreateItemFromParsingName",               (void *)tt_ws_SHCreateItemFromParsingName },
    { "SHCreateItemFromRelativeName",              (void *)tt_ws_SHCreateItemFromRelativeName },
    { "SHCreateItemInKnownFolder",                 (void *)tt_ws_SHCreateItemInKnownFolder },
    { "SHCreateItemWithParent",                    (void *)tt_ws_SHCreateItemWithParent },
    { "SHCreateShellItemArray",                    (void *)tt_ws_SHCreateShellItemArray },
    { "SHCreateShellItemArrayFromDataObject",      (void *)tt_ws_SHCreateShellItemArrayFromDataObject },
    { "SHCreateShellItemArrayFromIDLists",         (void *)tt_ws_SHCreateShellItemArrayFromIDLists },
    { "SHCreateShellItemArrayFromShellItem",       (void *)tt_ws_SHCreateShellItemArrayFromShellItem },
    { "SHFlushSFCache",                            (void *)tt_ws_SHFlushSFCache },
    { "SHGetDesktopFolder",                        (void *)tt_ws_SHGetDesktopFolder },
    { "SHGetFileInfoW",                            (void *)tt_ws_SHGetFileInfoW },
    { "SHGetFolderLocation",                       (void *)tt_ws_SHGetFolderLocation },
    { "SHGetFolderPathA",                          (void *)tt_ws_SHGetFolderPathA },
    { "SHGetFolderPathAndSubDirA",                 (void *)tt_ws_SHGetFolderPathAndSubDirA },
    { "SHGetFolderPathAndSubDirW",                 (void *)tt_ws_SHGetFolderPathAndSubDirW },
    { "SHGetFolderPathEx",                         (void *)tt_ws_SHGetFolderPathEx },
    { "SHGetFolderPathW",                          (void *)tt_ws_SHGetFolderPathW },
    { "SHGetIDListFromObject",                     (void *)tt_ws_SHGetIDListFromObject },
    { "SHGetInstanceExplorer",                     (void *)tt_ws_SHGetInstanceExplorer },
    { "SHGetItemFromObject",                       (void *)tt_ws_SHGetItemFromObject },
    { "SHGetKnownFolderIDList",                    (void *)tt_ws_SHGetKnownFolderIDList },
    { "SHGetKnownFolderItem",                      (void *)tt_ws_SHGetKnownFolderItem },
    { "SHGetKnownFolderPath",                      (void *)tt_ws_SHGetKnownFolderPath },
    { "SHGetNameFromIDList",                       (void *)tt_ws_SHGetNameFromIDList },
    { "SHGetPathFromIDListEx",                     (void *)tt_ws_SHGetPathFromIDListEx },
    { "SHGetPathFromIDListW",                      (void *)tt_ws_SHGetPathFromIDListW },
    { "SHGetSpecialFolderLocation",                (void *)tt_ws_SHGetSpecialFolderLocation },
    { "SHGetSpecialFolderPathA",                   (void *)tt_ws_SHGetSpecialFolderPathA },
    { "SHGetSpecialFolderPathW",                   (void *)tt_ws_SHGetSpecialFolderPathW },
    { "SHGetStockIconInfo",                        (void *)tt_ws_SHGetStockIconInfo },
    { "SHHandleUpdateImage",                       (void *)tt_ws_SHHandleUpdateImage },
    { "SHOpenFolderAndSelectItems",                (void *)tt_ws_SHOpenFolderAndSelectItems },
    { "SHParseDisplayName",                        (void *)tt_ws_SHParseDisplayName },
    { "SHSetLocalizedName",                        (void *)tt_ws_SHSetLocalizedName },
    { "SHSetTemporaryPropertyForItem",             (void *)tt_ws_SHSetTemporaryPropertyForItem },
    { "SHUpdateImageA",                            (void *)tt_ws_SHUpdateImageA },
    { "SHUpdateImageW",                            (void *)tt_ws_SHUpdateImageW },
    { "ShellExecuteA",                             (void *)tt_ws_ShellExecuteA },
    { "ShellExecuteExW",                           (void *)tt_ws_ShellExecuteExW },
    { "ShellExecuteW",                             (void *)tt_ws_ShellExecuteW },
    /* Additional Windows 10 storage exports */
    { "SHKnownFolderFromCSIDL",                    (void *)tt_ws_SHKnownFolderFromCSIDL },
    { "SHKnownFolderToCSIDL",                      (void *)tt_ws_SHKnownFolderToCSIDL },
    { "SHTestTokenMembership",                     (void *)tt_ws_SHTestTokenMembership },
    { "GetFindDataForPath",                        (void *)tt_ws_GetFindDataForPath },
    { "CreateVolatilePropertyStore",               (void *)tt_ws_CreateVolatilePropertyStore },
    { "CreateExtrinsicPropertyStore",              (void *)tt_ws_CreateVolatilePropertyStore },
    { "SHBindToFolderIDListParentEx",              (void *)tt_ws_SHBindToFolderIDListParentEx },
    { "SHCreateItemWithParentAndChildId",          (void *)tt_ws_SHCreateItemWithParent },
    { "SHChangeNotifySuspendResume",               (void *)tt_ws_SHChangeNotifySuspendResume },
    { "SHGetKnownFolderIDList_Internal",           (void *)tt_ws_SHGetKnownFolderIDList },
    { "GetThreadFlags",                            (void *)tt_ws_GetThreadFlags },
    { "SetThreadFlags",                            (void *)tt_ws_SetThreadFlags },
    { "ILLoadFromStreamEx",                        (void *)tt_ws_ILLoadFromStreamEx },
    { "STORAGE_SHAddToRecentDocs",                 (void *)tt_ws_STORAGE_SHAddToRecentDocs },
    { "STORAGE_SHCreateDirectory",                 (void *)tt_ws_SHCreateDirectory },
    { "STORAGE_SHCreateDirectoryExA",              (void *)tt_ws_SHCreateDirectoryExA },
    { "STORAGE_SHCreateDirectoryExWWorker",        (void *)tt_ws_SHCreateDirectoryExW },
    { "STORAGE_SHCreateShellItemArray",            (void *)tt_ws_SHCreateShellItemArray },
    { "STORAGE_SHCreateShellItemArrayFromDataObject", (void *)tt_ws_SHCreateShellItemArrayFromDataObject },
    { "STORAGE_SHCreateShellItemArrayFromIDLists", (void *)tt_ws_SHCreateShellItemArrayFromIDLists },
    { "STORAGE_SHCreateShellItemArrayFromShellItem", (void *)tt_ws_SHCreateShellItemArrayFromShellItem },
    { "STORAGE_SHFileOperation",                   (void *)tt_ws_STORAGE_SHFileOperationW },
    { "STORAGE_SHFileOperationA",                  (void *)tt_ws_STORAGE_SHFileOperationA },
    { "STORAGE_SHFreeNameMappings",                (void *)tt_ws_STORAGE_SHFreeNameMappings },
    { "STORAGE_SHGetDesktopFolderWorker",          (void *)tt_ws_SHGetDesktopFolder },
    { "STORAGE_SHOpenFolderAndSelectItems",        (void *)tt_ws_SHOpenFolderAndSelectItems },
    { "STORAGE_SHPathPrepareForWriteA",            (void *)tt_ws_STORAGE_SHPathPrepareForWriteA },
    { "STORAGE_SHPathPrepareForWriteW",            (void *)tt_ws_STORAGE_SHPathPrepareForWriteW },
    /* Group A: Canonical shell32 forwards & thread/file-op helpers */
    { "AssocCreateForClasses",                     (void *)tt_ws_AssocCreateForClasses },
    { "AssocGetDetailsOfPropKey",                  (void *)tt_ws_AssocGetDetailsOfPropKey },
    { "SHChangeNotifyRegisterThread",              (void *)tt_ws_SHChangeNotifyRegisterThread },
    { "SHCreateDefaultExtractIcon",                (void *)tt_ws_SHCreateDefaultExtractIcon },
    { "SHGetTemporaryPropertyForItem",             (void *)tt_ws_SHGetTemporaryPropertyForItem },
    { "SHResolveLibrary",                          (void *)tt_ws_SHResolveLibrary },
    { "SHSetFolderPathA",                          (void *)tt_ws_SHSetFolderPathA },
    { "SHSetFolderPathW",                          (void *)tt_ws_SHSetFolderPathW },
    { "SHSetKnownFolderPath",                      (void *)tt_ws_SHSetKnownFolderPath },
    { "SHCoCreateInstanceWorker",                  (void *)tt_ws_SHCoCreateInstanceWorker },
    { "SHFileOperationWithAdditionalFlags",        (void *)tt_ws_SHFileOperationWithAdditionalFlags },
    /* Group B: Global_WindowsStorage_* shared state accessors */
    { "Global_WindowsStorage_MaxIcons",                             (void *)tt_ws_Global_WindowsStorage_MaxIcons },
    { "Global_WindowsStorage_Untyped_FileClassSRWLock",             (void *)tt_ws_Global_WindowsStorage_Untyped_FileClassSRWLock },
    { "Global_WindowsStorage_Untyped_MountPoint",                   (void *)tt_ws_Global_WindowsStorage_Untyped_MountPoint },
    { "Global_WindowsStorage_Untyped_pFileClassCacheTable",         (void *)tt_ws_Global_WindowsStorage_Untyped_pFileClassCacheTable },
    { "Global_WindowsStorage_Untyped_pFileHanderMap",               (void *)tt_ws_Global_WindowsStorage_Untyped_pFileHanderMap },
    { "Global_WindowsStorage_Untyped_rgshil",                       (void *)tt_ws_Global_WindowsStorage_Untyped_rgshil },
    { "Global_WindowsStorage_afNotRedirected",                      (void *)tt_ws_Global_WindowsStorage_afNotRedirected },
    { "Global_WindowsStorage_ccIcon",                               (void *)tt_ws_Global_WindowsStorage_ccIcon },
    { "Global_WindowsStorage_csIconCache",                          (void *)tt_ws_Global_WindowsStorage_csIconCache },
    { "Global_WindowsStorage_csSCN",                                (void *)tt_ws_Global_WindowsStorage_csSCN },
    { "Global_WindowsStorage_dwThreadBindCtx",                      (void *)tt_ws_Global_WindowsStorage_dwThreadBindCtx },
    { "Global_WindowsStorage_dwThreadInitializing",                 (void *)tt_ws_Global_WindowsStorage_dwThreadInitializing },
    { "Global_WindowsStorage_esServerMode",                         (void *)tt_ws_Global_WindowsStorage_esServerMode },
    { "Global_WindowsStorage_fEndInitialized",                      (void *)tt_ws_Global_WindowsStorage_fEndInitialized },
    { "Global_WindowsStorage_fIconCacheHasBeenSuccessfullyCreated", (void *)tt_ws_Global_WindowsStorage_fIconCacheHasBeenSuccessfullyCreated },
    { "Global_WindowsStorage_fIconCacheIsValid",                    (void *)tt_ws_Global_WindowsStorage_fIconCacheIsValid },
    { "Global_WindowsStorage_fNeedsInitBroadcast",                  (void *)tt_ws_Global_WindowsStorage_fNeedsInitBroadcast },
    { "Global_WindowsStorage_hwndSCN",                              (void *)tt_ws_Global_WindowsStorage_hwndSCN },
    { "Global_WindowsStorage_iLastSysIcon",                         (void *)tt_ws_Global_WindowsStorage_iLastSysIcon },
    { "Global_WindowsStorage_iLastSystemColorDepth",                (void *)tt_ws_Global_WindowsStorage_iLastSystemColorDepth },
    { "Global_WindowsStorage_iUseLinkPrefix",                       (void *)tt_ws_Global_WindowsStorage_iUseLinkPrefix },
    { "Global_WindowsStorage_lProcessClassCount",                   (void *)tt_ws_Global_WindowsStorage_lProcessClassCount },
    { "Global_WindowsStorage_lrFlags",                              (void *)tt_ws_Global_WindowsStorage_lrFlags },
    { "Global_WindowsStorage_nImageManagerVersion",                 (void *)tt_ws_Global_WindowsStorage_nImageManagerVersion },
    { "Global_WindowsStorage_tlsChangeClientProxy",                 (void *)tt_ws_Global_WindowsStorage_tlsChangeClientProxy },
    { "Global_WindowsStorage_tlsIconCache",                         (void *)tt_ws_Global_WindowsStorage_tlsIconCache },
    { "Global_WindowsStorage_tlsThreadFlags",                       (void *)tt_ws_Global_WindowsStorage_tlsThreadFlags },
    { "Global_WindowsStorage_ulNextID",                             (void *)tt_ws_Global_WindowsStorage_ulNextID },
    /* Group C: COM Class / Folder / ItemArray / Collection creation */
    { "CShellItem_CreateInstance",                                  (void *)tt_ws_CShellItem_CreateInstance },
    { "CCachedShellItem_CreateInstance",                            (void *)tt_ws_CCachedShellItem_CreateInstance },
    { "CDesktopFolder_CreateInstanceWithBindContext",               (void *)tt_ws_CDesktopFolder_CreateInstanceWithBindContext },
    { "CFSFolder_CreateFolder",                                     (void *)tt_ws_CFSFolder_CreateFolder },
    { "CRegFolder_CreateInstance",                                  (void *)tt_ws_CRegFolder_CreateInstance },
    { "CRegFolder_CreateAndInit",                                   (void *)tt_ws_CRegFolder_CreateAndInit },
    { "CShellItemArray_CreateInstance",                             (void *)tt_ws_CShellItemArray_CreateInstance },
    { "CShellItemArrayAsCollection_CreateInstance",                 (void *)tt_ws_CShellItemArrayAsCollection_CreateInstance },
    { "CShellItemArrayAsVirtualizedObjectArray_CreateInstance",     (void *)tt_ws_CShellItemArrayAsVirtualizedObjectArray_CreateInstance },
    { "CShellItemArrayWithCommonParent_CreateInstance",             (void *)tt_ws_CShellItemArrayWithCommonParent_CreateInstance },
    { "CCollectionFactory_CreateInstance",                          (void *)tt_ws_CCollectionFactory_CreateInstance },
    { "CFreeThreadedItemContainer_CreateInstance",                  (void *)tt_ws_CFreeThreadedItemContainer_CreateInstance },
    { "CFileOperationRecorder_CreateInstance",                      (void *)tt_ws_CFileOperationRecorder_CreateInstance },
    { "CMruLongList_CreateInstance",                                (void *)tt_ws_CMruLongList_CreateInstance },
    { "CViewSettings_CreateInstance",                               (void *)tt_ws_CViewSettings_CreateInstance },
    { "STORAGE_CEnumFiles_CreateInstance",                          (void *)tt_ws_STORAGE_CEnumFiles_CreateInstance },
    { "STORAGE_CStatusProvider_CreateInstance",                     (void *)tt_ws_STORAGE_CStatusProvider_CreateInstance },
    { "CreateItemArrayFromItemStore",                               (void *)tt_ws_CreateItemArrayFromItemStore },
    { "CreateItemArrayFromObjectArray",                             (void *)tt_ws_CreateItemArrayFromObjectArray },
    { "SHCreateShellItemArrayWithFolderParent",                     (void *)tt_ws_SHCreateShellItemArrayWithFolderParent },
    { "EnumShellItemsFromEnumFullIdList",                           (void *)tt_ws_EnumShellItemsFromEnumFullIdList },
    /* Group D: StorageItem, AccessList & Package/Broker helpers */
    { "CreateStorageItemFromPath_FullTrustCaller",                  (void *)tt_ws_CreateStorageItemFromPath_FullTrustCaller },
    { "CreateStorageItemFromPath_FullTrustCaller_ForPackage",       (void *)tt_ws_CreateStorageItemFromPath_FullTrustCaller_ForPackage },
    { "CreateStorageItemFromPath_PartialTrustCaller",               (void *)tt_ws_CreateStorageItemFromPath_PartialTrustCaller },
    { "STORAGE_CreateStorageItemFromPath_FullTrustCaller",          (void *)tt_ws_CreateStorageItemFromPath_FullTrustCaller },
    { "STORAGE_CreateStorageItemFromPath_FullTrustCaller_ForPackage",(void *)tt_ws_CreateStorageItemFromPath_FullTrustCaller_ForPackage },
    { "STORAGE_CreateStorageItemFromPath_PartialTrustCaller",       (void *)tt_ws_CreateStorageItemFromPath_PartialTrustCaller },
    { "CreateStorageItemFromShellItem",                             (void *)tt_ws_CreateStorageItemFromShellItem },
    { "CreateStorageItemFromShellItem_FullTrustCaller_ForPackage",  (void *)tt_ws_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage },
    { "STORAGE_CreateStorageItemFromShellItem_FullTrustCaller",     (void *)tt_ws_STORAGE_CreateStorageItemFromShellItem_FullTrustCaller },
    { "STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage", (void *)tt_ws_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage },
    { "STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage_WithProcessHandle", (void *)tt_ws_STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage_WithProcessHandle },
    { "STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage_WithProcessHandleAndSecondaryStreamName", (void *)tt_ws_STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage_WithProcessHandleAndSecondaryStreamName },
    { "STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_UseImplicitFlagsAndPackage", (void *)tt_ws_STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_UseImplicitFlagsAndPackage },
    { "STORAGE_GetShellItemFromStorageItem",                        (void *)tt_ws_STORAGE_GetShellItemFromStorageItem },
    { "CStorageItem_GetValidatedStorageItemObject",                 (void *)tt_ws_CStorageItem_GetValidatedStorageItemObject },
    { "STORAGE_CStorageItem_GetValidatedStorageItem",               (void *)tt_ws_CStorageItem_GetValidatedStorageItemObject },
    { "STORAGE_CStorageItem_GetValidatedStorageItemObject",         (void *)tt_ws_CStorageItem_GetValidatedStorageItemObject },
    { "GetSystemPersistedStorageItemList",                          (void *)tt_ws_GetSystemPersistedStorageItemList },
    { "GetSystemPersistedStorageItemListForUser",                   (void *)tt_ws_GetSystemPersistedStorageItemListForUser },
    { "STORAGE_GetSystemPersistedStorageItemList",                  (void *)tt_ws_GetSystemPersistedStorageItemList },
    { "Storage_Internal_GetAccessListForPackage",                   (void *)tt_ws_Storage_Internal_GetAccessListForPackage },
    { "BrokerAppSiloShellItemsForApplicationUserModelId",           (void *)tt_ws_BrokerAppSiloShellItemsForApplicationUserModelId },
    { "BrokerAppSiloShellItemsForPackageFamilyName",                (void *)tt_ws_BrokerAppSiloShellItemsForPackageFamilyName },
    { "GrantPathAccess_FullTrustCaller_ForPackage",                 (void *)tt_ws_GrantPathAccess_FullTrustCaller_ForPackage },
    { "GrantWorkingDirectoryAccess_FullTrustCaller_ForPackage",     (void *)tt_ws_GrantWorkingDirectoryAccess_FullTrustCaller_ForPackage },
    { "QueryStorageAccess_FullTrustCaller_ForPackage",              (void *)tt_ws_QueryStorageAccess_FullTrustCaller_ForPackage },
    { "QueryStorageAccess_FullTrustCaller_ForToken",                (void *)tt_ws_QueryStorageAccess_FullTrustCaller_ForToken },
    { "PathContainedByManifestedKnownFolder_FullTrustCaller_ForPackage", (void *)tt_ws_PathContainedByManifestedKnownFolder_FullTrustCaller_ForPackage },
    /* Group E: Path, URI, File-Info, Known-Folder & Drive helpers */
    { "GetFindDataFromFileInformationByHandle",                     (void *)tt_ws_GetFindDataFromFileInformationByHandle },
    { "STORAGE_PathIsEqualOrSubFolderOfKnownFolders",               (void *)tt_ws_STORAGE_PathIsEqualOrSubFolderOfKnownFolders },
    { "STORAGE_SHValidateMSUri",                                    (void *)tt_ws_STORAGE_SHValidateMSUri },
    { "STORAGE_SHGetPathFromMsUri",                                 (void *)tt_ws_STORAGE_SHGetPathFromMsUri },
    { "StorageItemHelpers_IsSupportedRemovablePath",                (void *)tt_ws_StorageItemHelpers_IsSupportedRemovablePath },
    { "HideExtension",                                              (void *)tt_ws_HideExtension },
    { "RebaseOnDriveLetter",                                        (void *)tt_ws_RebaseOnDriveLetter },
    { "RebaseOnVolumeID",                                           (void *)tt_ws_RebaseOnVolumeID },
    { "NeverProvidedByJunction",                                    (void *)tt_ws_NeverProvidedByJunction },
    { "SHPrepareKnownFoldersCommon",                                (void *)tt_ws_SHPrepareKnownFoldersCommon },
    { "SHPrepareKnownFoldersUser",                                  (void *)tt_ws_SHPrepareKnownFoldersUser },
    { "CreateLocalizationDesktopIni",                               (void *)tt_ws_CreateLocalizationDesktopIni },
    { "GetInfoForFileInUse",                                        (void *)tt_ws_GetInfoForFileInUse },
    { "GetCachedFileUpdateInformation",                             (void *)tt_ws_GetCachedFileUpdateInformation },
    { "CheckSmartScreenWithAltFile",                                (void *)tt_ws_CheckSmartScreenWithAltFile },
    /* Group F: PropertyStore, SortColumnArray & Shell Metadata */
    { "CreateStorageProviderPropertyStore",                         (void *)tt_ws_CreateStorageProviderPropertyStore },
    { "CustomStatePropertyDescription_CreateWithItemPropertyStore", (void *)tt_ws_CustomStatePropertyDescription_CreateWithItemPropertyStore },
    { "CustomStatePropertyDescription_CreateWithStateIdentifier",   (void *)tt_ws_CustomStatePropertyDescription_CreateWithStateIdentifier },
    { "CreateSortColumnArray",                                      (void *)tt_ws_CreateSortColumnArray },
    { "STORAGE_CreateSortColumnArrayFromListDesc",                  (void *)tt_ws_STORAGE_CreateSortColumnArrayFromListDesc },
    { "STORAGE_FillResultWithNullForKeys",                          (void *)tt_ws_STORAGE_FillResultWithNullForKeys },
    { "CFSFolder_AdjustForSlowColumn",                              (void *)tt_ws_CFSFolder_AdjustForSlowColumn },
    { "CFSFolder_IsCommonItem",                                     (void *)tt_ws_CFSFolder_IsCommonItem },
    { "GetSelectionStateFromItemArray",                             (void *)tt_ws_GetSelectionStateFromItemArray },
    { "DetermineFolderDestinationParentAppID",                      (void *)tt_ws_DetermineFolderDestinationParentAppID },
    { "STORAGE_MakeDestinationItem",                                (void *)tt_ws_STORAGE_MakeDestinationItem },
    /* Group G: Associations, Verbs & Registry Commands */
    { "AssocShouldProcessUseAppToAppLaunching",                     (void *)tt_ws_AssocShouldProcessUseAppToAppLaunching },
    { "GetUserChoiceForUrl",                                        (void *)tt_ws_GetUserChoiceForUrl },
    { "SHCreateAssocHandler",                                       (void *)tt_ws_SHCreateAssocHandler },
    { "GetCommandProviderForFolderType",                            (void *)tt_ws_GetCommandProviderForFolderType },
    { "GetRegDataDrivenCommand",                                    (void *)tt_ws_GetRegDataDrivenCommand },
    { "GetRegDataDrivenCommandWithAssociation",                     (void *)tt_ws_GetRegDataDrivenCommandWithAssociation },
    { "RegistryVerbs_GetHandlerMultiSelectModel",                   (void *)tt_ws_RegistryVerbs_GetHandlerMultiSelectModel },
    { "StateRepoVerbsCache_Destroy",                                (void *)tt_ws_StateRepoVerbsCache_Destroy },
    { "StateRepoVerbsCache_GetContextMenuVerbs",                    (void *)tt_ws_StateRepoVerbsCache_GetContextMenuVerbs },
    { "StateRepoVerbsCache_RebuildCacheAsync",                      (void *)tt_ws_StateRepoVerbsCache_RebuildCacheAsync },
    { "IsNameListedUnderKey",                                       (void *)tt_ws_IsNameListedUnderKey },
    /* Group H: Change Notifications, Recent Docs, Libraries, Links & Misc */
    { "RegisterChangeNotifications",                                (void *)tt_ws_RegisterChangeNotifications },
    { "UnregisterChangeNotifications",                              (void *)tt_ws_UnregisterChangeNotifications },
    { "SendNotificationsForLibraryItem",                            (void *)tt_ws_SendNotificationsForLibraryItem },
    { "DataAccessCaches_InvalidateForLibrary",                      (void *)tt_ws_DataAccessCaches_InvalidateForLibrary },
    { "IsLibraryCreatedByPolicy",                                   (void *)tt_ws_IsLibraryCreatedByPolicy },
    { "IsLibraryPolicyEnabled",                                     (void *)tt_ws_IsLibraryPolicyEnabled },
    { "CopyDefaultLibrariesFromGroupPolicy",                        (void *)tt_ws_CopyDefaultLibrariesFromGroupPolicy },
    { "STORAGE_AddItemToRecentDocs",                                (void *)tt_ws_STORAGE_AddItemToRecentDocs },
    { "STORAGE_SHAddToRecentDocsEx",                                (void *)tt_ws_STORAGE_SHAddToRecentDocsEx },
    { "STORAGE_AddNewFolderToFrequentPlaces",                       (void *)tt_ws_STORAGE_AddNewFolderToFrequentPlaces },
    { "STORAGE_ClearDestinationsForAllApps",                        (void *)tt_ws_STORAGE_ClearDestinationsForAllApps },
    { "_CleanRecentDocs",                                           (void *)tt_ws__CleanRecentDocs },
    { "CTaskAddDoc_Create",                                         (void *)tt_ws_CTaskAddDoc_Create },
    { "SerializeLinkToText",                                        (void *)tt_ws_SerializeLinkToText },
    { "DeserializeTextToLink",                                      (void *)tt_ws_DeserializeTextToLink },
    { "ApplyProviderSettings",                                      (void *)tt_ws_ApplyProviderSettings },
    { "GatherProviderSettings",                                     (void *)tt_ws_GatherProviderSettings },
    { "CPrivateProfileCache_Save",                                  (void *)tt_ws_CPrivateProfileCache_Save },
    { "GetFileUndoText",                                            (void *)tt_ws_GetFileUndoText },
    { "STORAGE_SHConfirmOperation",                                 (void *)tt_ws_STORAGE_SHConfirmOperation },
    { "SHSysErrorMessageBox",                                       (void *)tt_ws_SHSysErrorMessageBox },
    { "_PredictReasonableImpact",                                   (void *)tt_ws__PredictReasonableImpact })
