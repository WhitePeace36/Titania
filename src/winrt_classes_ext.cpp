/*
 * Extended Windows Runtime classes (Topic 488): closes all 57 remaining WinRT runtime classes
 * across 32 WinRT DLLs (50 in p2-2-launcher-web.md, 3 in p3-3-com.md [wintypes], 4 in p4-other.md).
 *
 * All COM/WinRT interfaces and implementations live in named `namespace tt_winrt_ext` (never an
 * anonymous namespace) to prevent GCC -O2 IPA devirtualization on guest-visible COM objects.
 *
 * Built with -fno-exceptions -fno-rtti. All guest pointers are probed before dereference,
 * arithmetic on guest-controlled sizes uses tt::checked_add / tt::checked_mul, and mutexes
 * are never held across guest COM callbacks.
 */
#include "winrt.h"
#include "util/ascii.h"
#include "util/base64.h"
#include "util/com_alloc.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/str_conv.h"
#include "util/url_pct.h"
#include "com_server.h"
#include "util/k32_alloc.h"
#include <algorithm>
#include <atomic>
#include <cmath>
#include <ctype.h>
#include <errno.h>
#include <locale.h>
#include <map>
#include <new>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unordered_map>
#include <string>
#include <utility>
#include <vector>

namespace tt_winrt_ext {

/* ============================================================================
 * 0. Common WinRT Constants, Structs, Probe Helpers & Core Primitives
 * ============================================================================ */

static constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_      = (HRESULT)0x80040111;
static constexpr HRESULT APPMODEL_E_NO_PACKAGE_          = (HRESULT)0x80073D54; /* HRESULT_FROM_WIN32(15700) */
static constexpr HRESULT RO_E_CLOSED_                    = (HRESULT)0x80000013;
static constexpr HRESULT TYPE_E_TYPEMISMATCH_            = (HRESULT)0x80028CA0;
static constexpr HRESULT WEB_E_INVALID_JSON_STRING_      = (HRESULT)0x83750007;
static constexpr HRESULT WEB_E_INVALID_JSON_NUMBER_      = (HRESULT)0x83750008;
static constexpr HRESULT WEB_E_JSON_VALUE_NOT_FOUND_     = (HRESULT)0x83750009;
static constexpr HRESULT E_UNEXPECTED_                   = (HRESULT)0x8000FFFF;
static constexpr HRESULT E_ACCESSDENIED_                 = (HRESULT)0x80070005;
static constexpr HRESULT E_ILLEGAL_METHOD_CALL_          = (HRESULT)0x8000000E;
static constexpr HRESULT E_ILLEGAL_DELEGATE_ASSIGNMENT_  = (HRESULT)0x80000018;
static constexpr HRESULT E_CHANGED_STATE_                = (HRESULT)0x8000000C;
static constexpr HRESULT DISP_E_OVERFLOW_                = (HRESULT)0x8002000A;
static constexpr size_t  kMaxWinRtBytes                  = 64u * 1024u * 1024u;
static constexpr size_t  kMaxJsonParseBytes              = 16u * 1024u * 1024u;
static constexpr size_t  kMaxCollectionItems             = 65536u;
static constexpr int     kMaxJsonDepth                   = 64;

template <class F>
static inline F lookup_api(const char *dll, const char *name)
{
    return (F)tt_builtin_lookup(dll, name);
}

/* Thread-safe agile COM pointer holder: NEVER calls AddRef/Release while holding mu_ (M4) */
template <class T>
class AgileComPtr {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    T *ptr_ = nullptr;
    uint32_t readers_ = 0;
    std::vector<T *> retired_;
public:
    AgileComPtr() = default;
    ~AgileComPtr()
    {
        if (ptr_) ptr_->Release();
        for (T *p : retired_) if (p) p->Release();
        pthread_mutex_destroy(&mu_);
    }
    void set(T *incoming)
    {
        if (incoming) incoming->AddRef();
        T *to_rel = nullptr;
        {
            tt::ScopedLock l(mu_);
            T *old = ptr_;
            ptr_ = incoming;
            if (old) {
                if (readers_ > 0) retired_.push_back(old);
                else to_rel = old;
            }
        }
        if (to_rel) to_rel->Release();
    }
    T *get()
    {
        T *p = nullptr;
        {
            tt::ScopedLock l(mu_);
            p = ptr_;
            if (p) readers_++;
        }
        if (!p) return nullptr;
        p->AddRef();
        std::vector<T *> drain;
        {
            tt::ScopedLock l(mu_);
            readers_--;
            if (readers_ == 0 && !retired_.empty()) drain.swap(retired_);
        }
        for (T *r : drain) if (r) r->Release();
        return p;
    }
    T *detach()
    {
        T *p = nullptr;
        {
            tt::ScopedLock l(mu_);
            p = ptr_;
            ptr_ = nullptr;
            if (p && readers_ > 0) {
                /* Keep alive for in-flight readers; caller still owns 1 ref? Give caller a fresh ref outside lock. */
                retired_.push_back(p);
                readers_++;
            } else {
                return p;
            }
        }
        /* Slow path when concurrent readers existed during detach: add ref for caller, then drain */
        p->AddRef();
        std::vector<T *> drain;
        {
            tt::ScopedLock l(mu_);
            readers_--;
            if (readers_ == 0 && !retired_.empty()) drain.swap(retired_);
        }
        for (T *r : drain) if (r) r->Release();
        return p;
    }
};

static inline HRESULT make_hstring_out(const char16_t *s, HSTRING *out)
{
    if (!out || !tt_mem_writable(out, sizeof(HSTRING))) return E_POINTER;
    *out = nullptr;
    if (!s || !s[0]) return S_OK;
    return tt_hstring_create(s, out);
}

static inline HRESULT make_hstring_u16_out(const std::u16string &s, HSTRING *out)
{
    if (!out || !tt_mem_writable(out, sizeof(HSTRING))) return E_POINTER;
    *out = nullptr;
    if (s.empty()) return S_OK;
    auto fn = lookup_api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString");
    if (!fn) return E_UNEXPECTED_;
    return fn((const WCHAR *)s.data(), (uint32_t)s.size(), out);
}

static inline HRESULT dup_hstring_out(HSTRING h, HSTRING *out)
{
    if (!out || !tt_mem_writable(out, sizeof(HSTRING))) return E_POINTER;
    *out = nullptr;
    if (!h) return S_OK;
    auto fn = lookup_api<HRESULT (WINAPI *)(HSTRING, HSTRING *)>("combase", "WindowsDuplicateString");
    if (!fn) return E_UNEXPECTED_;
    return fn(h, out);
}

static inline HRESULT make_hstring_ascii_out(const char *s, HSTRING *out)
{
    if (!out || !tt_mem_writable(out, sizeof(HSTRING))) return E_POINTER;
    *out = nullptr;
    if (!s || !s[0]) return S_OK;
    std::u16string u;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) u.push_back((char16_t)*p);
    return make_hstring_u16_out(u, out);
}

/* Safely read a guest HSTRING into std::u16string with full header & buffer probing (H1) */
static inline bool read_hstring_u16(HSTRING h, std::u16string &out)
{
    out.clear();
    if (!h) return true;
    /* Probe HSTRING_HEADER layout: flags(4) + len(4) + reserved(8) + buf(sizeof(void*)) */
    if (!tt_mem_readable(h, 16 + sizeof(void *))) return false;
    uint32_t len = 0;
    const WCHAR *buf = tt_hstring_buffer(h, &len);
    if (len == 0) return true;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)len, sizeof(char16_t), &bytes) || bytes > kMaxWinRtBytes) return false;
    if (!buf || !tt_mem_readable(buf, bytes)) return false;
    out.assign((const char16_t *)buf, len);
    return true;
}

static inline HRESULT winrt_iids_out(ULONG *count, GUID **out, std::initializer_list<const GUID *> iids)
{
    if (!count || !tt_mem_writable(count, sizeof(ULONG))) return E_POINTER;
    if (!out || !tt_mem_writable(out, sizeof(GUID *))) return E_POINTER;
    return tt_winrt_iids(count, out, iids);
}

static inline HRESULT winrt_trust_level_out(int *level, int value = 0)
{
    if (!level || !tt_mem_writable(level, sizeof(int))) return E_POINTER;
    *level = value; /* 0=BaseTrust, 1=PartialTrust */
    return S_OK;
}

static inline int64_t next_event_token()
{
    static int64_t tok = 1;
    return __atomic_add_fetch(&tok, 1, __ATOMIC_RELAXED);
}

/* Standard WinRT value structs */
struct WinRtPoint    { float X; float Y; };
struct WinRtSize     { float Width; float Height; };
struct WinRtRect     { float X; float Y; float Width; float Height; };
struct WinRtDateTime { int64_t UniversalTime; };
struct WinRtTimeSpan { int64_t Duration; };
struct WinRtColor    { uint8_t A; uint8_t R; uint8_t G; uint8_t B; };
struct HolographicAdapterId { uint32_t LowPart; int32_t HighPart; };

/* Core WinRT IIDs */
TT_GUID(IID_IClosable_,         0x30d5a829, 0x7fa4, 0x4026, 0x83,0xbb, 0xd7,0x5b,0xae,0x4e,0xa9,0x9e);
TT_GUID(IID_IStringable_,       0x96369f54, 0x8eb6, 0x48f0, 0xab,0xce, 0xc1,0xb2,0x11,0xe6,0x27,0xc3);
TT_GUID(IID_IAsyncInfo_,        0x00000036, 0x0000, 0x0000, 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IWeakReference_,    0x00000037, 0x0000, 0x0000, 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IWeakReferenceSource_, 0x00000038, 0x0000, 0x0000, 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IAsyncAction_,      0x5a648006, 0x843a, 0x4da9, 0x86,0x5b, 0x9d,0x26,0xe5,0xdf,0xad,0x7b);
TT_GUID(IID_IBuffer_,           0x905a0fe0, 0xbc53, 0x11df, 0x8c,0x49, 0x00,0x1e,0x4f,0xc6,0x86,0xda);
TT_GUID(IID_IBufferFactory_,    0x71af914d, 0xc10f, 0x484b, 0xbc,0x50, 0x14,0xbc,0x62,0x3b,0x3a,0x27);
TT_GUID(IID_IBufferStatics_,    0xe901e65b, 0xd716, 0x475a, 0xa9,0x0a, 0xaf,0x72,0x29,0xb1,0xe7,0x41);
TT_GUID(IID_IBufferByteAccess_, 0x905a0fef, 0xbc53, 0x11df, 0x8c,0x49, 0x00,0x1e,0x4f,0xc6,0x86,0xda);

/* Parameterized Windows.Foundation.IReference<T> IIDs */
TT_GUID(IID_IReference_BYTE_,     0xe5198cc8, 0x2873, 0x55f5, 0xb0,0xa1, 0x84,0xff,0x9e,0x4a,0xad,0x62);
TT_GUID(IID_IReference_INT16_,    0x6ec9e41b, 0x6709, 0x5647, 0x99,0x18, 0xa1,0x27,0x01,0x10,0xfc,0x4e);
TT_GUID(IID_IReference_UINT16_,   0x5ab7d2c3, 0x6b62, 0x5e71, 0xa4,0xb6, 0x2d,0x49,0xc4,0xf2,0x38,0xfd);
TT_GUID(IID_IReference_INT32_,    0x548cefbd, 0xbc8a, 0x5fa0, 0x8d,0xf2, 0x95,0x74,0x40,0xfc,0x8b,0xf4);
TT_GUID(IID_IReference_UINT32_,   0x513ef3af, 0xe784, 0x5325, 0xa9,0x1e, 0x97,0xc2,0xb8,0x11,0x1c,0xf3);
TT_GUID(IID_IReference_INT64_,    0x4dda9e24, 0xe69f, 0x5c6a, 0xa0,0xa6, 0x93,0x42,0x73,0x65,0xaf,0x2a);
TT_GUID(IID_IReference_UINT64_,   0x6755e376, 0x53bb, 0x568b, 0xa1,0x1d, 0x17,0x23,0x98,0x68,0x30,0x9e);
TT_GUID(IID_IReference_FLOAT_,    0x719cc2ba, 0x3e76, 0x5def, 0x9f,0x1a, 0x38,0xd8,0x5a,0x14,0x5e,0xa8);
TT_GUID(IID_IReference_DOUBLE_,   0x2f2d6c29, 0x5473, 0x5f3e, 0x92,0xe7, 0x96,0x57,0x2b,0xb9,0x90,0xe2);
TT_GUID(IID_IReference_boolean_,  0x3c00fd60, 0x2950, 0x5939, 0xa2,0x1a, 0x2d,0x12,0xc5,0xa0,0x1b,0x8a);
TT_GUID(IID_IReference_Char16_,   0xfb393ef3, 0xbbac, 0x5bd5, 0x91,0x44, 0x84,0xf2,0x35,0x76,0xf4,0x15);
TT_GUID(IID_IReference_HSTRING_,  0xfd416dfb, 0x2a07, 0x52eb, 0xaa,0xe3, 0xdf,0xce,0x14,0x11,0x6c,0x05);
TT_GUID(IID_IReference_GUID_,     0x7d50f649, 0x632c, 0x51f9, 0x84,0x9a, 0xee,0x49,0x42,0x89,0x33,0xea);
TT_GUID(IID_IReference_DateTime_, 0x5541d8a7, 0x497c, 0x5aa4, 0x86,0xfc, 0x77,0x13,0xad,0xbf,0x2a,0x2c);
TT_GUID(IID_IReference_TimeSpan_, 0x604d0c4c, 0x91de, 0x5c2a, 0x93,0x5f, 0x36,0x2f,0x13,0xea,0xf8,0x00);
TT_GUID(IID_IReference_Point_,    0x84f14c22, 0xa00a, 0x5272, 0x8d,0x3d, 0x82,0x11,0x2e,0x66,0xdf,0x00);
TT_GUID(IID_IReference_Size_,     0x61723086, 0x8e53, 0x5276, 0x9f,0x36, 0x2a,0x4b,0xb9,0x3e,0x2b,0x75);
TT_GUID(IID_IReference_Rect_,     0x80423f11, 0x054f, 0x5eac, 0xaf,0xd3, 0x63,0xb6,0xce,0x15,0xe7,0x7b);

/* Parameterized WinRT IIDs (verified against Windows SDK / mingw-w64) */
TT_GUID(IID_IVectorView_HSTRING,            0x2f13c006, 0xa03a, 0x5f69, 0xb0,0x90, 0x75,0xa4,0x3e,0x33,0x42,0x3e);
TT_GUID(IID_IVector_HSTRING,                0x98b9acc1, 0x4b56, 0x532e, 0xac,0x73, 0x03,0xd5,0x29,0x1c,0xca,0x90);
TT_GUID(IID_IIterable_HSTRING,              0xe2fcc7c1, 0x3bfc, 0x5a0b, 0xb2,0xb0, 0x72,0xe7,0x69,0xd1,0xcb,0x7e);
TT_GUID(IID_IIterator_HSTRING,              0x8c304ebb, 0x6615, 0x50a4, 0x88,0x29, 0x87,0x9e,0xcd,0x44,0x32,0x36);
TT_GUID(IID_IAsyncOp_Boolean,               0xcdb5efb3, 0x5788, 0x509d, 0x9b,0xe1, 0x71,0xcc,0xb8,0xa3,0x36,0x2a);
TT_GUID(IID_IAsyncOp_UINT32,                0xef60385f, 0xbe78, 0x584b, 0xaa,0xef, 0x78,0x29,0xad,0xa2,0xb0,0xde);
TT_GUID(IID_IAsyncOp_DeviceInfoColl,        0x45180254, 0x082e, 0x5274, 0xb2,0xe7, 0xac,0x05,0x17,0xf4,0x4d,0x07);
TT_GUID(IID_IAsyncOp_DeviceInfo,            0x07faa053, 0xeb2f, 0x5cba, 0xb2,0x5b, 0xd9,0xd5,0x7b,0xe6,0x71,0x5f);
TT_GUID(IID_IVectorView_DeviceInfo,         0xe170688f, 0x3495, 0x5bf6, 0xaa,0xb5, 0x9c,0xac,0x17,0xe0,0xf1,0x0f);
TT_GUID(IID_IIterable_DeviceInfo,           0xdd9f8a5d, 0xec98, 0x5f4b, 0xa3,0xea, 0x9c,0x8b,0x5a,0xd5,0x3c,0x4b);
TT_GUID(IID_IIterator_DeviceInfo,           0x6f85d843, 0xe8ab, 0x5b46, 0x85,0xd7, 0x32,0x7c,0x58,0xd1,0x87,0x12);
TT_GUID(IID_IAsyncOp_RadioList,             0x040b54a1, 0x203e, 0x58f5, 0x94,0x3f, 0xc1,0xcc,0xa8,0x6b,0xd5,0x32);
TT_GUID(IID_IAsyncOp_Radio,                 0xeac62c40, 0x8dbc, 0x5854, 0x8b,0xa0, 0xb7,0xb9,0x94,0x0e,0x73,0x89);
TT_GUID(IID_IAsyncOp_RadioAccess,           0x21fb30ef, 0x072f, 0x502c, 0x98,0x98, 0xd0,0xc3,0xb2,0xcd,0x9a,0xc5);
TT_GUID(IID_IVectorView_Radio,              0x65066c36, 0x090b, 0x5466, 0xb8,0xe5, 0xe7,0x56,0x5d,0xc3,0x41,0x75);
TT_GUID(IID_IIterable_Radio,                0xe82500af, 0x1f53, 0x504e, 0xb8,0xbe, 0xda,0xc4,0xfb,0xb6,0x90,0x84);
TT_GUID(IID_IIterator_Radio,                0xcf37ede7, 0xeaec, 0x5b8f, 0xad,0x31, 0x4d,0x51,0xab,0xd9,0xdb,0x05);
TT_GUID(IID_IAsyncOp_BluetoothAdapter,      0x46fce70c, 0x6c07, 0x5a3a, 0xb7,0x75, 0x26,0xf9,0x94,0x02,0x55,0x3f);
TT_GUID(IID_IAsyncOp_BluetoothDevice,       0xb58d8d19, 0x44bd, 0x5ac0, 0xa0,0xd6, 0x1b,0x50,0x80,0x0f,0x31,0x81);
TT_GUID(IID_IAsyncOp_BluetoothLEDevice,     0x375f9d67, 0x74a2, 0x5f91, 0xa1,0x1d, 0x16,0x90,0x93,0x71,0x8d,0x41);
TT_GUID(IID_IAsyncOp_UsbDevice,             0x2138c5ed, 0xb71a, 0x5166, 0x99,0x48, 0xd5,0x57,0x92,0x74,0x8f,0x5c);
TT_GUID(IID_IAsyncOp_Geoposition,           0xee73ecf0, 0x099d, 0x57e5, 0x84,0x07, 0x5b,0x32,0xe5,0xaf,0x1c,0xc4);
TT_GUID(IID_IAsyncOp_ApplicationData,       0x31456b58, 0xa5cb, 0x5c5b, 0xbd,0x6e, 0xcc,0xce,0x3a,0x7b,0xf4,0xb4);
TT_GUID(IID_IAsyncOp_AppCapAccess,          0x827caf42, 0x5fe6, 0x5b5b, 0x84,0xce, 0xc4,0x48,0x34,0x13,0x4d,0x3d);
TT_GUID(IID_IAsyncOp_UserConsentAvail,      0xddd384f3, 0xd818, 0x5d83, 0xab,0x4b, 0x32,0x11,0x9c,0x28,0x58,0x7c);
TT_GUID(IID_IAsyncOp_UserConsentResult,     0xfd596ffd, 0x2318, 0x558f, 0x9d,0xbe, 0xd2,0x1d,0xf4,0x37,0x64,0xa5);
TT_GUID(IID_IAsyncOp_SpatialAccess,         0xb425d126, 0x1069, 0x563f, 0xa8,0x63, 0x44,0xa3,0x0a,0x8f,0x07,0x1d);
TT_GUID(IID_IVectorView_Language,           0x144b0f3d, 0x2d59, 0x5dd2, 0xb0,0x12, 0x90,0x8e,0xc3,0xe0,0x64,0x35);
TT_GUID(IID_IIterable_Language,             0x48409a10, 0x61b6, 0x5db1, 0xa6,0x9d, 0x8a,0xbc,0x46,0xac,0x60,0x8a);
TT_GUID(IID_IIterator_Language,             0x30e99ae6, 0xf414, 0x5243, 0x8d,0xb2, 0xaa,0xb3,0x8e,0xa3,0xf1,0xf1);
TT_GUID(IID_IVectorView_VoiceInfo,          0xee8d63ce, 0x51ac, 0x5984, 0x89,0x1b, 0xd2,0x32,0xfa,0x7f,0x64,0x53);
TT_GUID(IID_IIterable_VoiceInfo,            0x3c33bb52, 0xbd98, 0x5c8c, 0xad,0xee, 0xee,0x8d,0xa0,0x62,0x8e,0xfc);
TT_GUID(IID_IIterator_VoiceInfo,            0x12d40a27, 0xae8d, 0x5fb0, 0x8f,0xed, 0x00,0x16,0x5d,0x59,0xc6,0xab);
TT_GUID(IID_IVectorView_SchedToast,         0xba0aff1f, 0x6a8a, 0x5a7e, 0xa9,0xf7, 0x50,0x5b,0x62,0x66,0xa4,0x36);
TT_GUID(IID_IIterable_SchedToast,           0x7a7b2a51, 0xc182, 0x5846, 0xa8,0x61, 0x4f,0x9c,0x03,0x6f,0x24,0xad);
TT_GUID(IID_IIterator_SchedToast,           0x304238b6, 0x888a, 0x5dd2, 0x96,0xcd, 0xbf,0xca,0x89,0x27,0x48,0x3b);
TT_GUID(IID_IVectorView_IsoHostError,       0xa830f621, 0xa4ae, 0x5f5c, 0xa0,0x03, 0x98,0x5f,0xe3,0xe0,0x1e,0x51);
TT_GUID(IID_IIterable_IsoHostError,         0xe2c0cc79, 0x8015, 0x5196, 0x8b,0x32, 0x7a,0x08,0x87,0xa0,0x91,0xbd);
TT_GUID(IID_IIterator_IsoHostError,         0x63675c12, 0x3214, 0x5510, 0x82,0xd9, 0xcb,0x80,0x7f,0xf8,0x9b,0xc8);
TT_GUID(IID_IVectorView_CoreInputOccl,      0xe0963578, 0xa246, 0x5680, 0x86,0xd1, 0x27,0x51,0x94,0x23,0xe2,0x12);
TT_GUID(IID_IIterable_CoreInputOccl,        0x0a11958b, 0x63da, 0x5566, 0x91,0x3a, 0x18,0x05,0x50,0xda,0xd2,0x6a);
TT_GUID(IID_IIterator_CoreInputOccl,        0x5bb57354, 0x4f40, 0x5ef3, 0xa5,0xd1, 0x6a,0x60,0x49,0xf9,0x05,0xa1);
TT_GUID(IID_IIterable_Package,              0x69ad6aa7, 0x0c49, 0x5f27, 0xa5,0xeb, 0xef,0x4d,0x59,0x46,0x7b,0x6d);
TT_GUID(IID_IIterator_Package,              0x0217f069, 0x025c, 0x5ee6, 0xa8,0x7f, 0xe7,0x82,0xe3,0xb6,0x23,0xae);
TT_GUID(IID_IVectorView_Package,            0x0263c4d4, 0x195c, 0x5dc5, 0xa7,0xca, 0x68,0x06,0xce,0xca,0x42,0x0b);

/* Core WinRT Interfaces */
struct IClosable_ : tt::IInspectable {
    virtual HRESULT WINAPI Close() = 0;
};

struct IStringable_ : tt::IInspectable {
    virtual HRESULT WINAPI ToString(HSTRING *value) = 0;
};

struct IBuffer_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Capacity(uint32_t *value) = 0;
    virtual HRESULT WINAPI get_Length(uint32_t *value) = 0;
    virtual HRESULT WINAPI put_Length(uint32_t value) = 0;
};

struct IBufferFactory_ : tt::IInspectable {
    virtual HRESULT WINAPI Create(uint32_t capacity, IBuffer_ **value) = 0;
};

struct IBufferStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateCopyFromMemoryBuffer(tt::IInspectable *input, IBuffer_ **value) = 0;
    virtual HRESULT WINAPI CreateMemoryBufferOverIBuffer(IBuffer_ *input, tt::IInspectable **value) = 0;
};

struct IBufferByteAccess_ : tt::IUnknown {
    virtual HRESULT WINAPI Buffer(uint8_t **value) = 0;
};

struct IWeakReference_ : tt::IUnknown {
    virtual HRESULT WINAPI Resolve(const GUID &riid, tt::IInspectable **objectReference) = 0;
};

struct IWeakReferenceSource_ : tt::IUnknown {
    virtual HRESULT WINAPI GetWeakReference(IWeakReference_ **weakReference) = 0;
};

struct IReferenceRaw_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Value(void *value) = 0;
};

/* Thread-safe WinRT IWeakReference control block & IWeakReferenceSource tear-off.
 * Owner clears target_ under mu_ in its destructor (after refs_ hits 0); Resolve()
 * promotes strong ref via CAS under mu_, then drops mu_ before calling QI/Release. */
class WeakRefControl final : public IWeakReference_ {
    LONG weak_refs_ = 2; /* 1 for owner + 1 for first GetWeakReference caller */
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    tt::IUnknown *target_;
    LONG *strong_refs_;
    ~WeakRefControl() { pthread_mutex_destroy(&mu_); }
public:
    WeakRefControl(tt::IUnknown *target, LONG *strong_refs) : target_(target), strong_refs_(strong_refs) {}

    void destroy_unused() { delete this; }

    void invalidate_from_owner()
    {
        {
            tt::ScopedLock l(mu_);
            target_ = nullptr;
            strong_refs_ = nullptr;
        }
        Release();
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IWeakReference_) {
            AddRef();
            *ppv = static_cast<IWeakReference_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&weak_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&weak_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI Resolve(const GUID &riid, tt::IInspectable **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        tt::IUnknown *t = nullptr;
        {
            tt::ScopedLock l(mu_);
            if (target_ && strong_refs_) {
                LONG cur = __atomic_load_n(strong_refs_, __ATOMIC_ACQUIRE);
                while (cur > 0 && !__atomic_compare_exchange_n(strong_refs_, &cur, cur + 1, false,
                                                               __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
                if (cur > 0) t = target_;
            }
        }
        if (!t) return S_OK; /* Target destroyed: Windows returns S_OK with *out == nullptr */
        HRESULT hr = t->QueryInterface(id, (void **)out);
        t->Release();
        return hr;
    }
};

struct WeakRefSourceTearOff final : IWeakReferenceSource_ {
    tt::IUnknown *outer = nullptr;
    LONG *strong_refs = nullptr;
    WeakRefControl *ctrl = nullptr;

    void init(tt::IUnknown *o, LONG *r) { outer = o; strong_refs = r; }
    void destroy()
    {
        WeakRefControl *c = __atomic_exchange_n(&ctrl, nullptr, __ATOMIC_ACQ_REL);
        if (c) c->invalidate_from_owner();
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
    ULONG WINAPI AddRef() override { return outer->AddRef(); }
    ULONG WINAPI Release() override { return outer->Release(); }
    HRESULT WINAPI GetWeakReference(IWeakReference_ **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        WeakRefControl *c = __atomic_load_n(&ctrl, __ATOMIC_ACQUIRE);
        if (c) {
            c->AddRef();
            *out = c;
            return S_OK;
        }
        auto *fresh = new (std::nothrow) WeakRefControl(outer, strong_refs);
        if (!fresh) return E_OUTOFMEMORY;
        WeakRefControl *expected = nullptr;
        if (__atomic_compare_exchange_n(&ctrl, &expected, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            *out = fresh; /* fresh starts with weak_refs_ == 2 (1 owner + 1 caller) */
            return S_OK;
        }
        fresh->destroy_unused();
        expected->AddRef();
        *out = expected;
        return S_OK;
    }
};

struct IAsyncInfo_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Id(uint32_t *id) = 0;
    virtual HRESULT WINAPI get_Status(int32_t *status) = 0;
    virtual HRESULT WINAPI get_ErrorCode(HRESULT *errorCode) = 0;
    virtual HRESULT WINAPI Cancel() = 0;
    virtual HRESULT WINAPI Close() = 0;
};

struct IAsyncAction_;
struct IAsyncActionCompletedHandler_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(IAsyncAction_ *asyncInfo, int32_t status) = 0;
};

struct IAsyncAction_ : tt::IInspectable {
    virtual HRESULT WINAPI put_Completed(IAsyncActionCompletedHandler_ *handler) = 0;
    virtual HRESULT WINAPI get_Completed(IAsyncActionCompletedHandler_ **handler) = 0;
    virtual HRESULT WINAPI GetResults() = 0;
};

template <class T>
struct IAsyncOperation_;

template <class T>
struct IAsyncOperationCompletedHandler_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(IAsyncOperation_<T> *asyncInfo, int32_t status) = 0;
};

template <class T>
struct IAsyncOperation_ : tt::IInspectable {
    virtual HRESULT WINAPI put_Completed(IAsyncOperationCompletedHandler_<T> *handler) = 0;
    virtual HRESULT WINAPI get_Completed(IAsyncOperationCompletedHandler_<T> **handler) = 0;
    virtual HRESULT WINAPI GetResults(T *results) = 0;
};

template <class T>
struct IIterator_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Current(T *current) = 0;
    virtual HRESULT WINAPI get_HasCurrent(uint8_t *hasCurrent) = 0;
    virtual HRESULT WINAPI MoveNext(uint8_t *hasCurrent) = 0;
    virtual HRESULT WINAPI GetMany(uint32_t capacity, T *value, uint32_t *actual) = 0;
};

template <class T>
struct IIterable_ : tt::IInspectable {
    virtual HRESULT WINAPI First(IIterator_<T> **first) = 0;
};

template <class T>
struct IVectorView_ : tt::IInspectable {
    virtual HRESULT WINAPI GetAt(uint32_t index, T *value) = 0;
    virtual HRESULT WINAPI get_Size(uint32_t *value) = 0;
    virtual HRESULT WINAPI IndexOf(T value, uint32_t *index, uint8_t *found) = 0;
    virtual HRESULT WINAPI GetMany(uint32_t startIndex, uint32_t capacity, T *value, uint32_t *actual) = 0;
};

/* 18-slot IVector<T> (6 IInspectable + 12 IVector methods matching windows.foundation.collections.h) (C2) */
template <class T>
struct IVector_ : tt::IInspectable {
    virtual HRESULT WINAPI GetAt(uint32_t index, T *value) = 0;
    virtual HRESULT WINAPI get_Size(uint32_t *value) = 0;
    virtual HRESULT WINAPI GetView(IVectorView_<T> **value) = 0;
    virtual HRESULT WINAPI IndexOf(T value, uint32_t *index, uint8_t *found) = 0;
    virtual HRESULT WINAPI SetAt(uint32_t index, T value) = 0;
    virtual HRESULT WINAPI InsertAt(uint32_t index, T value) = 0;
    virtual HRESULT WINAPI RemoveAt(uint32_t index) = 0;
    virtual HRESULT WINAPI Append(T value) = 0;
    virtual HRESULT WINAPI RemoveAtEnd() = 0;
    virtual HRESULT WINAPI Clear() = 0;
    virtual HRESULT WINAPI GetMany(uint32_t startIndex, uint32_t capacity, T *value, uint32_t *actual) = 0;
    virtual HRESULT WINAPI ReplaceAll(uint32_t count, const T *value) = 0;
};

/* Helper to read raw bytes from any WinRT IBuffer (ours or guest-implemented) with full vtable probing (H2) */
static HRESULT read_ibuffer_bytes(IBuffer_ *buf, std::vector<uint8_t> &out)
{
    if (!tt_probe_com_iface(buf, 8)) return E_INVALIDARG;
    uint32_t len = 0;
    HRESULT hr = buf->get_Length(&len);
    if (hr < 0) return hr;
    out.clear();
    if (len == 0) return S_OK;
    if (len > kMaxWinRtBytes) return E_OUTOFMEMORY;
    void *ba_raw = nullptr;
    hr = buf->QueryInterface(IID_IBufferByteAccess_, &ba_raw);
    if (hr < 0 || !ba_raw) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_iface(ba_raw, 4)) return E_INVALIDARG;
    auto *ba = static_cast<IBufferByteAccess_ *>(ba_raw);
    uint8_t *ptr = nullptr;
    hr = ba->Buffer(&ptr);
    ba->Release();
    if (hr < 0) return hr;
    if (!ptr || !tt_mem_readable(ptr, len)) return E_INVALIDARG;
    out.assign(ptr, ptr + len);
    return S_OK;
}

/* Concrete WinRT IBuffer + IBufferByteAccess implementation */
class BufferImpl final : public IBuffer_ {
    LONG refs_ = 1;
    uint8_t *data_ = nullptr;   /* calloc'd: out of memory is E_OUTOFMEMORY, not std::terminate under -fno-exceptions (H3) */
    uint32_t cap_ = 0;
    uint32_t length_ = 0;
    struct ByteAccessTearOff final : IBufferByteAccess_ {
        BufferImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI Buffer(uint8_t **value) override
        {
            if (!value || !tt_mem_writable(value, sizeof(uint8_t *))) return E_POINTER;
            *value = outer->data_ ? outer->data_ : &outer->dummy_;
            return S_OK;
        }
    };
    uint8_t dummy_ = 0;
    ByteAccessTearOff ba_;
    ~BufferImpl() { free(data_); }
    BufferImpl() { ba_.outer = this; }
public:
    /* cap zeroed bytes, length len, the first len copied from src if given; nullptr when out of memory */
    static BufferImpl *make(uint32_t cap, const void *src = nullptr, uint32_t len = 0)
    {
        uint8_t *d = cap ? (uint8_t *)calloc(1, cap) : nullptr;
        BufferImpl *b = cap && !d ? nullptr : new (std::nothrow) BufferImpl();
        if (!b) { free(d); return nullptr; }
        if (src && len) memcpy(d, src, len);
        b->data_ = d; b->cap_ = cap; b->length_ = len;
        return b;
    }
    static BufferImpl *make(const std::vector<uint8_t> &v) { return make((uint32_t)v.size(), v.data(), (uint32_t)v.size()); }
    uint8_t *bytes() { return data_; }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IBuffer_) {
            AddRef(); *ppv = static_cast<IBuffer_ *>(this); return S_OK;
        }
        if (id == IID_IBufferByteAccess_) {
            AddRef(); *ppv = static_cast<IBufferByteAccess_ *>(&ba_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IBuffer_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Storage.Streams.Buffer", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Capacity(uint32_t *value) override
    {
        if (!tt_probe_write_obj(value)) return E_POINTER;
        *value = cap_;
        return S_OK;
    }
    HRESULT WINAPI get_Length(uint32_t *value) override
    {
        if (!tt_probe_write_obj(value)) return E_POINTER;
        *value = length_;
        return S_OK;
    }
    HRESULT WINAPI put_Length(uint32_t value) override
    {
        if (value > cap_) return E_INVALIDARG;
        length_ = value;
        return S_OK;
    }
};

class BufferFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct FactoryTearOff final : IBufferFactory_ {
        BufferFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Create(uint32_t capacity, IBuffer_ **value) override
        {
            if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
            if (capacity > 0x7fffffffu) return E_INVALIDARG;
            auto *b = BufferImpl::make(capacity);
            if (!b) return E_OUTOFMEMORY;
            *value = b;
            return S_OK;
        }
    };
    struct StaticsTearOff final : IBufferStatics_ {
        BufferFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CreateCopyFromMemoryBuffer(tt::IInspectable *, IBuffer_ **value) override
        {
            if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
            return E_NOTIMPL;
        }
        HRESULT WINAPI CreateMemoryBufferOverIBuffer(IBuffer_ *, tt::IInspectable **value) override
        {
            if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
            return E_NOTIMPL;
        }
    };
    FactoryTearOff bf_;
    StaticsTearOff bs_;
    ~BufferFactory() = default;
public:
    BufferFactory() { bf_.outer = this; bs_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IBufferFactory_) { AddRef(); *ppv = static_cast<IBufferFactory_ *>(&bf_); return S_OK; }
        if (id == IID_IBufferStatics_) { AddRef(); *ppv = static_cast<IBufferStatics_ *>(&bs_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IBufferFactory_, &IID_IBufferStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* Thread-safe IAsyncAction: never holds mu_ across guest AddRef/Release/Invoke, enforces single-assignment & state checks (C3) */
class CompletedAsyncAction final : public IAsyncAction_ {
    LONG refs_ = 1;
    uint32_t id_;
    HRESULT hr_;
    int32_t status_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IAsyncActionCompletedHandler_ *handler_ = nullptr;
    bool handler_assigned_ = false;
    uint32_t active_users_ = 0;
    bool deferred_release_ = false;
    struct AsyncInfoTearOff final : IAsyncInfo_ {
        CompletedAsyncAction *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_Id(uint32_t *id) override { if (!tt_probe_write_obj(id)) return E_POINTER; *id = outer->id_; return S_OK; }
        HRESULT WINAPI get_Status(int32_t *st) override
        {
            if (!tt_probe_write_obj(st)) return E_POINTER;
            *st = __atomic_load_n(&outer->status_, __ATOMIC_ACQUIRE);
            return S_OK;
        }
        HRESULT WINAPI get_ErrorCode(HRESULT *ec) override
        {
            if (!tt_probe_write_obj(ec)) return E_POINTER;
            *ec = __atomic_load_n(&outer->hr_, __ATOMIC_ACQUIRE);
            return S_OK;
        }
        HRESULT WINAPI Cancel() override { return S_OK; }
        HRESULT WINAPI Close() override { return S_OK; }
    };
    AsyncInfoTearOff info_;
    ~CompletedAsyncAction()
    {
        if (handler_) handler_->Release();
        pthread_mutex_destroy(&mu_);
    }
public:
    explicit CompletedAsyncAction(HRESULT hr = S_OK, int32_t initial_status = -1) : hr_(hr)
    {
        static uint32_t seq = 1;
        id_ = __atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED);
        status_ = (initial_status >= 0) ? initial_status : (hr >= 0 ? 1 /*Completed*/ : 3 /*Error*/);
        info_.outer = this;
    }

    void Complete(HRESULT hr)
    {
        IAsyncActionCompletedHandler_ *h = nullptr;
        int32_t st = (hr >= 0) ? 1 : 3;
        {
            tt::ScopedLock l(mu_);
            __atomic_store_n(&hr_, hr, __ATOMIC_RELEASE);
            __atomic_store_n(&status_, st, __ATOMIC_RELEASE);
            h = handler_;
            if (h) {
                active_users_++;
                deferred_release_ = true;
            }
        }
        if (h) {
            AddRef();
            h->Invoke(this, st);
            Release();
            IAsyncActionCompletedHandler_ *to_rel = nullptr;
            {
                tt::ScopedLock l(mu_);
                active_users_--;
                if (active_users_ == 0 && deferred_release_) {
                    to_rel = handler_;
                    handler_ = nullptr;
                    deferred_release_ = false;
                }
            }
            if (to_rel) to_rel->Release();
        }
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IAsyncAction_) {
            AddRef(); *ppv = static_cast<IAsyncAction_ *>(this); return S_OK;
        }
        if (id == IID_IAsyncInfo_) {
            AddRef(); *ppv = static_cast<IAsyncInfo_ *>(&info_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IAsyncAction_, &IID_IAsyncInfo_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.IAsyncAction", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI put_Completed(IAsyncActionCompletedHandler_ *handler) override
    {
        if (!handler) return E_POINTER;
        if (!tt_probe_com_iface(handler, 4)) return E_INVALIDARG;
        if (handler) handler->AddRef();
        int32_t st = 0;
        bool already_done = false;
        bool dup = false;
        {
            tt::ScopedLock l(mu_);
            if (handler_assigned_) {
                dup = true;
            } else {
                handler_assigned_ = true;
                st = __atomic_load_n(&status_, __ATOMIC_ACQUIRE);
                if (st != 0) {
                    already_done = true;
                } else {
                    handler_ = handler;
                }
            }
        }
        if (dup) {
            if (handler) handler->Release();
            return E_ILLEGAL_DELEGATE_ASSIGNMENT_;
        }
        if (already_done && handler) {
            AddRef();
            handler->Invoke(this, st);
            handler->Release();
            Release();
        }
        return S_OK;
    }
    HRESULT WINAPI get_Completed(IAsyncActionCompletedHandler_ **handler) override
    {
        if (!tt_probe_out_ptr((void **)handler)) return E_POINTER;
        *handler = nullptr;
        IAsyncActionCompletedHandler_ *h = nullptr;
        {
            tt::ScopedLock l(mu_);
            h = handler_;
            if (h) active_users_++;
        }
        if (!h) return S_OK;
        h->AddRef();
        *handler = h;
        IAsyncActionCompletedHandler_ *to_rel = nullptr;
        {
            tt::ScopedLock l(mu_);
            active_users_--;
            if (active_users_ == 0 && deferred_release_) {
                to_rel = handler_;
                handler_ = nullptr;
                deferred_release_ = false;
            }
        }
        if (to_rel) to_rel->Release();
        return S_OK;
    }
    HRESULT WINAPI GetResults() override
    {
        if (__atomic_load_n(&status_, __ATOMIC_ACQUIRE) == 0) return E_ILLEGAL_METHOD_CALL_;
        return __atomic_load_n(&hr_, __ATOMIC_ACQUIRE);
    }
};

/* Already-completed IAsyncOperation<T> with single-assignment guard & lifetime pin (M3) */
template <class T>
class CompletedAsyncOp final : public IAsyncOperation_<T> {
    LONG refs_ = 1;
    uint32_t id_;
    GUID iid_;
    T result_;
    HRESULT hr_;
    bool is_com_ptr_;
    bool take_once_ = false;
    int32_t assigned_ = 0;
    int32_t closed_ = 0;
    const char16_t *rt_name_ = u"Windows.Foundation.IAsyncOperation";
    AgileComPtr<IAsyncOperationCompletedHandler_<T>> handler_;   /* Close() never frees it under an in-flight get_Completed (H1) */
    struct AsyncInfoTearOff final : IAsyncInfo_ {
        CompletedAsyncOp *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_Id(uint32_t *id) override
        {
            if (!tt_probe_write_obj(id)) return E_POINTER;
            *id = outer->id_;
            return __atomic_load_n(&outer->closed_, __ATOMIC_ACQUIRE) ? E_ILLEGAL_METHOD_CALL_ : S_OK;
        }
        HRESULT WINAPI get_Status(int32_t *st) override
        {
            if (!tt_probe_write_obj(st)) return E_POINTER;
            if (__atomic_load_n(&outer->closed_, __ATOMIC_ACQUIRE)) { *st = 4 /* Closed */; return E_ILLEGAL_METHOD_CALL_; }
            *st = (outer->hr_ >= 0) ? 1 : 3;
            return S_OK;
        }
        HRESULT WINAPI get_ErrorCode(HRESULT *ec) override
        {
            if (!tt_probe_write_obj(ec)) return E_POINTER;
            if (__atomic_load_n(&outer->closed_, __ATOMIC_ACQUIRE)) { *ec = E_ILLEGAL_METHOD_CALL_; return E_ILLEGAL_METHOD_CALL_; }
            *ec = outer->hr_;
            return S_OK;
        }
        HRESULT WINAPI Cancel() override { return S_OK; }
        HRESULT WINAPI Close() override
        {
            __atomic_store_n(&outer->closed_, 1, __ATOMIC_RELEASE);
            outer->handler_.set(nullptr);
            return S_OK;
        }
    };
    AsyncInfoTearOff info_;
    ~CompletedAsyncOp()
    {
        if constexpr (std::is_pointer_v<T>) {
            if (is_com_ptr_ && result_) reinterpret_cast<tt::IUnknown *>(result_)->Release();
        }
    }
public:
    CompletedAsyncOp(const GUID &iid, T val, HRESULT hr = S_OK, bool is_com_ptr = false,
                     const char16_t *rt_name = u"Windows.Foundation.IAsyncOperation",
                     bool take_once = false)
        : id_(1), iid_(iid), result_(val), hr_(hr), is_com_ptr_(is_com_ptr), take_once_(take_once), rt_name_(rt_name)
    {
        if constexpr (std::is_pointer_v<T>) {
            if (is_com_ptr_ && result_) reinterpret_cast<tt::IUnknown *>(result_)->AddRef();
        }
        info_.outer = this;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == iid_) {
            AddRef(); *ppv = static_cast<IAsyncOperation_<T> *>(this); return S_OK;
        }
        if (id == IID_IAsyncInfo_) {
            AddRef(); *ppv = static_cast<IAsyncInfo_ *>(&info_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &iid_, &IID_IAsyncInfo_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(rt_name_, n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI put_Completed(IAsyncOperationCompletedHandler_<T> *handler) override
    {
        if (__atomic_load_n(&closed_, __ATOMIC_ACQUIRE)) return E_ILLEGAL_METHOD_CALL_;
        if (handler && !tt_probe_com_iface(handler, 4)) return E_INVALIDARG;
        if (__atomic_exchange_n(&assigned_, 1, __ATOMIC_ACQ_REL) != 0) return E_ILLEGAL_DELEGATE_ASSIGNMENT_;
        if (handler) {
            handler_.set(handler);
            /* Close() raced in before or while storing: it is closed, nothing is invoked */
            if (__atomic_load_n(&closed_, __ATOMIC_ACQUIRE)) { handler_.set(nullptr); return E_ILLEGAL_METHOD_CALL_; }
            handler->AddRef();
            AddRef();
            handler->Invoke(this, hr_ >= 0 ? 1 : 3);
            handler->Release();
            Release();
        }
        return S_OK;
    }
    HRESULT WINAPI get_Completed(IAsyncOperationCompletedHandler_<T> **handler) override
    {
        if (!tt_probe_out_ptr((void **)handler)) return E_POINTER;
        if (__atomic_load_n(&closed_, __ATOMIC_ACQUIRE)) return E_ILLEGAL_METHOD_CALL_;
        *handler = handler_.get();
        return S_OK;
    }
    HRESULT WINAPI GetResults(T *results) override
    {
        if (!tt_probe_write_obj(results)) return E_POINTER;
        if (__atomic_load_n(&closed_, __ATOMIC_ACQUIRE)) return E_ILLEGAL_METHOD_CALL_;
        if (hr_ < 0) {
            memset(results, 0, sizeof(T));
            return hr_;
        }
        if constexpr (std::is_pointer_v<T>) {
            if (is_com_ptr_ && take_once_) {
                *results = __atomic_exchange_n(&result_, (T)nullptr, __ATOMIC_ACQ_REL);
                return S_OK;
            }
        }
        *results = result_;
        if constexpr (std::is_pointer_v<T>) {
            if (is_com_ptr_ && result_) reinterpret_cast<tt::IUnknown *>(result_)->AddRef();
        }
        return S_OK;
    }
};

/* IVectorView<HSTRING> + IIterable<HSTRING> + IIterator<HSTRING> */
class StringIterator final : public IIterator_<HSTRING> {
    LONG refs_ = 1;
    std::vector<std::u16string> items_;
    size_t idx_ = 0;
    ~StringIterator() = default;
public:
    explicit StringIterator(std::vector<std::u16string> items) : items_(std::move(items)) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IIterator_HSTRING) {
            AddRef(); *ppv = static_cast<IIterator_<HSTRING> *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IIterator_HSTRING }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IIterator`1<String>", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Current(HSTRING *cur) override
    {
        if (!tt_probe_write_obj(cur)) return E_POINTER;
        *cur = nullptr;
        if (idx_ >= items_.size()) return E_BOUNDS;
        return make_hstring_u16_out(items_[idx_], cur);
    }
    HRESULT WINAPI get_HasCurrent(uint8_t *has) override
    {
        if (!tt_probe_write_obj(has)) return E_POINTER;
        *has = (idx_ < items_.size()) ? 1 : 0;
        return S_OK;
    }
    HRESULT WINAPI MoveNext(uint8_t *has) override
    {
        if (!tt_probe_write_obj(has)) return E_POINTER;
        if (idx_ < items_.size()) idx_++;
        *has = (idx_ < items_.size()) ? 1 : 0;
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t cap, HSTRING *val, uint32_t *actual) override
    {
        if (!tt_probe_write_obj(actual)) return E_POINTER;
        *actual = 0;
        size_t bytes = 0;
        if (cap && (!tt::checked_mul((size_t)cap, sizeof(HSTRING), &bytes) || !val || !tt_mem_writable(val, bytes))) return E_POINTER;
        uint32_t n = 0;
        while (n < cap && idx_ < items_.size()) {
            HRESULT hr = make_hstring_u16_out(items_[idx_], &val[n]);
            if (hr < 0) {
                for (uint32_t j = 0; j < n; ++j) tt_hstring_delete(val[j]);
                return hr;
            }
            n++;
            idx_++;
        }
        *actual = n;
        return S_OK;
    }
};

class StringVectorView final : public IVectorView_<HSTRING> {
    LONG refs_ = 1;
    std::vector<std::u16string> items_;
    struct IterableTearOff final : IIterable_<HSTRING> {
        StringVectorView *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI First(IIterator_<HSTRING> **first) override
        {
            if (!tt_probe_out_ptr((void **)first)) return E_POINTER;
            auto *it = new (std::nothrow) StringIterator(outer->items_);
            if (!it) return E_OUTOFMEMORY;
            *first = it;
            return S_OK;
        }
    };
    IterableTearOff iter_;
    ~StringVectorView() = default;
public:
    explicit StringVectorView(std::vector<std::u16string> items) : items_(std::move(items)) { iter_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IVectorView_HSTRING) {
            AddRef(); *ppv = static_cast<IVectorView_<HSTRING> *>(this); return S_OK;
        }
        if (id == IID_IIterable_HSTRING) {
            AddRef(); *ppv = static_cast<IIterable_<HSTRING> *>(&iter_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IVectorView_HSTRING, &IID_IIterable_HSTRING }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IVectorView`1<String>", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI GetAt(uint32_t index, HSTRING *value) override
    {
        if (!tt_probe_write_obj(value)) return E_POINTER;
        *value = nullptr;
        if (index >= items_.size()) return E_BOUNDS;
        return make_hstring_u16_out(items_[index], value);
    }
    HRESULT WINAPI get_Size(uint32_t *value) override
    {
        if (!tt_probe_write_obj(value)) return E_POINTER;
        *value = (uint32_t)items_.size();
        return S_OK;
    }
    HRESULT WINAPI IndexOf(HSTRING value, uint32_t *index, uint8_t *found) override
    {
        if (!tt_probe_write_obj(index) || !tt_probe_write_obj(found)) return E_POINTER;
        *index = 0; *found = 0;
        std::u16string needle;
        if (!read_hstring_u16(value, needle)) return E_INVALIDARG;
        for (size_t i = 0; i < items_.size(); ++i) {
            if (items_[i] == needle) { *index = (uint32_t)i; *found = 1; break; }
        }
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t startIndex, uint32_t cap, HSTRING *val, uint32_t *actual) override
    {
        if (!tt_probe_write_obj(actual)) return E_POINTER;
        *actual = 0;
        size_t bytes = 0;
        if (cap && (!tt::checked_mul((size_t)cap, sizeof(HSTRING), &bytes) || !val || !tt_mem_writable(val, bytes))) return E_POINTER;
        if (cap) memset(val, 0, bytes);
        if (startIndex >= items_.size()) return S_OK;
        uint32_t n = 0;
        while (n < cap && startIndex + n < items_.size()) {
            HRESULT hr = make_hstring_u16_out(items_[startIndex + n], &val[n]);
            if (hr < 0) {
                for (uint32_t j = 0; j < n; ++j) tt_hstring_delete(val[j]);
                return hr;
            }
            n++;
        }
        *actual = n;
        return S_OK;
    }
};

/* Mutable thread-safe IVector<HSTRING> + IIterable<HSTRING> (C2: 18-slot vtable) */
class StringVectorImpl final : public IVector_<HSTRING> {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::u16string> items_;
    struct IterableTearOff final : IIterable_<HSTRING> {
        StringVectorImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI First(IIterator_<HSTRING> **first) override
        {
            if (!tt_probe_out_ptr((void **)first)) return E_POINTER;
            std::vector<std::u16string> snap;
            { tt::ScopedLock l(outer->mu_); snap = outer->items_; }
            auto *it = new (std::nothrow) StringIterator(std::move(snap));
            if (!it) return E_OUTOFMEMORY;
            *first = it;
            return S_OK;
        }
    };
    IterableTearOff iter_;
    ~StringVectorImpl() { pthread_mutex_destroy(&mu_); }
public:
    StringVectorImpl() { iter_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IVector_HSTRING) {
            AddRef(); *ppv = static_cast<IVector_<HSTRING> *>(this); return S_OK;
        }
        if (id == IID_IIterable_HSTRING) {
            AddRef(); *ppv = static_cast<IIterable_<HSTRING> *>(&iter_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IVector_HSTRING, &IID_IIterable_HSTRING }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IVector`1<String>", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI GetAt(uint32_t index, HSTRING *value) override
    {
        if (!tt_probe_write_obj(value)) return E_POINTER;
        *value = nullptr;
        std::u16string copy;
        {
            tt::ScopedLock l(mu_);
            if (index >= items_.size()) return E_BOUNDS;
            copy = items_[index];
        }
        return make_hstring_u16_out(copy, value);
    }
    HRESULT WINAPI get_Size(uint32_t *value) override
    {
        if (!tt_probe_write_obj(value)) return E_POINTER;
        tt::ScopedLock l(mu_);
        *value = (uint32_t)items_.size();
        return S_OK;
    }
    HRESULT WINAPI GetView(IVectorView_<HSTRING> **value) override
    {
        if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
        std::vector<std::u16string> snap;
        { tt::ScopedLock l(mu_); snap = items_; }
        auto *v = new (std::nothrow) StringVectorView(std::move(snap));
        if (!v) return E_OUTOFMEMORY;
        *value = v;
        return S_OK;
    }
    HRESULT WINAPI IndexOf(HSTRING value, uint32_t *index, uint8_t *found) override
    {
        if (!tt_probe_write_obj(index) || !tt_probe_write_obj(found)) return E_POINTER;
        *index = 0; *found = 0;
        std::u16string needle;
        if (!read_hstring_u16(value, needle)) return E_INVALIDARG;
        tt::ScopedLock l(mu_);
        for (size_t i = 0; i < items_.size(); ++i) {
            if (items_[i] == needle) { *index = (uint32_t)i; *found = 1; break; }
        }
        return S_OK;
    }
    HRESULT WINAPI SetAt(uint32_t index, HSTRING value) override
    {
        std::u16string s;
        if (!read_hstring_u16(value, s)) return E_INVALIDARG;
        tt::ScopedLock l(mu_);
        if (index >= items_.size()) return E_BOUNDS;
        items_[index] = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI InsertAt(uint32_t index, HSTRING value) override
    {
        std::u16string s;
        if (!read_hstring_u16(value, s)) return E_INVALIDARG;
        tt::ScopedLock l(mu_);
        if (index > items_.size()) return E_BOUNDS;
        if (items_.size() >= kMaxCollectionItems) return E_OUTOFMEMORY;
        items_.insert(items_.begin() + (ptrdiff_t)index, std::move(s));
        return S_OK;
    }
    HRESULT WINAPI RemoveAt(uint32_t index) override
    {
        tt::ScopedLock l(mu_);
        if (index >= items_.size()) return E_BOUNDS;
        items_.erase(items_.begin() + (ptrdiff_t)index);
        return S_OK;
    }
    HRESULT WINAPI Append(HSTRING value) override
    {
        std::u16string s;
        if (!read_hstring_u16(value, s)) return E_INVALIDARG;
        tt::ScopedLock l(mu_);
        if (items_.size() >= kMaxCollectionItems) return E_OUTOFMEMORY;
        items_.push_back(std::move(s));
        return S_OK;
    }
    HRESULT WINAPI RemoveAtEnd() override
    {
        tt::ScopedLock l(mu_);
        if (items_.empty()) return E_BOUNDS;
        items_.pop_back();
        return S_OK;
    }
    HRESULT WINAPI Clear() override
    {
        tt::ScopedLock l(mu_);
        items_.clear();
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t startIndex, uint32_t cap, HSTRING *val, uint32_t *actual) override
    {
        if (!tt_probe_write_obj(actual)) return E_POINTER;
        *actual = 0;
        size_t bytes = 0;
        if (cap && (!tt::checked_mul((size_t)cap, sizeof(HSTRING), &bytes) || !val || !tt_mem_writable(val, bytes))) return E_POINTER;
        std::vector<std::u16string> snap;
        {
            tt::ScopedLock l(mu_);
            if (startIndex >= items_.size()) return S_OK;
            uint32_t avail = (uint32_t)(items_.size() - startIndex);
            uint32_t take = cap < avail ? cap : avail;
            snap.assign(items_.begin() + startIndex, items_.begin() + startIndex + take);
        }
        uint32_t n = 0;
        for (; n < snap.size(); ++n) {
            HRESULT hr = make_hstring_u16_out(snap[n], &val[n]);
            if (hr < 0) {
                for (uint32_t j = 0; j < n; ++j) tt_hstring_delete(val[j]);
                return hr;
            }
        }
        *actual = n;
        return S_OK;
    }
    HRESULT WINAPI ReplaceAll(uint32_t count, const HSTRING *items) override
    {
        if (count > kMaxCollectionItems) return E_OUTOFMEMORY;
        size_t bytes = 0;
        if (count && (!tt::checked_mul((size_t)count, sizeof(HSTRING), &bytes) || !items || !tt_mem_readable(items, bytes))) return E_POINTER;
        std::vector<std::u16string> next;
        next.reserve(count);
        size_t total_bytes = 0;
        for (uint32_t i = 0; i < count; ++i) {
            std::u16string s;
            if (!read_hstring_u16(items[i], s)) return E_INVALIDARG;
            size_t sb = 0;
            if (!tt::checked_mul(s.size(), sizeof(char16_t), &sb) || !tt::checked_add(total_bytes, sb, &total_bytes) || total_bytes > kMaxWinRtBytes)
                return E_OUTOFMEMORY;
            next.push_back(std::move(s));
        }
        tt::ScopedLock l(mu_);
        items_.swap(next);
        return S_OK;
    }
};

/* Empty typed IVectorView<T> / IIterable<T> / IIterator<T> with full PIID support (M2) */
template <class T>
class EmptyIterator final : public IIterator_<T> {
    LONG refs_ = 1;
    GUID iid_;
    ~EmptyIterator() = default;
public:
    explicit EmptyIterator(const GUID &iid) : iid_(iid) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == iid_) {
            AddRef(); *ppv = static_cast<IIterator_<T> *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &iid_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IIterator", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Current(T *cur) override { if (!tt_probe_write_obj(cur)) return E_POINTER; memset(cur, 0, sizeof(T)); return E_BOUNDS; }
    HRESULT WINAPI get_HasCurrent(uint8_t *has) override { if (!tt_probe_write_obj(has)) return E_POINTER; *has = 0; return S_OK; }
    HRESULT WINAPI MoveNext(uint8_t *has) override { if (!tt_probe_write_obj(has)) return E_POINTER; *has = 0; return S_OK; }
    HRESULT WINAPI GetMany(uint32_t, T *, uint32_t *actual) override { if (!tt_probe_write_obj(actual)) return E_POINTER; *actual = 0; return S_OK; }
};

/* IIterator<IInspectable *> over a snapshot of AddRef'd items it owns (M3) */
class InspectableSnapshotIterator final : public IIterator_<tt::IInspectable *> {
    LONG refs_ = 1;
    GUID iid_;
    std::vector<tt::IInspectable *> items_;
    size_t idx_ = 0;
    ~InspectableSnapshotIterator() { for (auto *p : items_) if (p) p->Release(); }
public:
    InspectableSnapshotIterator(const GUID &iid, std::vector<tt::IInspectable *> items) : iid_(iid), items_(std::move(items)) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == iid_) {
            AddRef(); *ppv = static_cast<IIterator_<tt::IInspectable *> *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &iid_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IIterator", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Current(tt::IInspectable **cur) override
    {
        if (!tt_probe_out_ptr((void **)cur)) return E_POINTER;
        *cur = nullptr;
        if (idx_ >= items_.size()) return E_BOUNDS;
        if ((*cur = items_[idx_])) (*cur)->AddRef();
        return S_OK;
    }
    HRESULT WINAPI get_HasCurrent(uint8_t *has) override { if (!tt_probe_write_obj(has)) return E_POINTER; *has = idx_ < items_.size(); return S_OK; }
    HRESULT WINAPI MoveNext(uint8_t *has) override
    {
        if (!tt_probe_write_obj(has)) return E_POINTER;
        if (idx_ < items_.size()) idx_++;
        *has = idx_ < items_.size();
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t cap, tt::IInspectable **val, uint32_t *actual) override
    {
        if (!tt_probe_write_obj(actual)) return E_POINTER;
        *actual = 0;
        size_t bytes = 0;
        if (cap && (!tt::checked_mul((size_t)cap, sizeof(void *), &bytes) || !val || !tt_mem_writable(val, bytes))) return E_POINTER;
        uint32_t n = 0;
        for (; n < cap && idx_ < items_.size(); n++, idx_++)
            if ((val[n] = items_[idx_])) val[n]->AddRef();
        *actual = n;
        return S_OK;
    }
};
/* First() of a collection of IInspectable *: an iterator owning snap (released here if it cannot be made) */
static HRESULT inspectable_first_out(const GUID &iid, std::vector<tt::IInspectable *> snap, IIterator_<tt::IInspectable *> **first)
{
    /* C++17: the initializer (the move from snap) runs only once the allocation succeeded */
    *first = new (std::nothrow) InspectableSnapshotIterator(iid, std::move(snap));
    if (*first) return S_OK;
    for (auto *p : snap) if (p) p->Release();
    return E_OUTOFMEMORY;
}

template <class T>
class EmptyIterable final : public IIterable_<T> {
    LONG refs_ = 1;
    GUID iter_iid_;
    GUID itor_iid_;
    ~EmptyIterable() = default;
public:
    EmptyIterable(const GUID &iter_iid, const GUID &itor_iid) : iter_iid_(iter_iid), itor_iid_(itor_iid) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == iter_iid_) {
            AddRef(); *ppv = static_cast<IIterable_<T> *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &iter_iid_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IIterable", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI First(IIterator_<T> **first) override
    {
        if (!tt_probe_out_ptr((void **)first)) return E_POINTER;
        auto *it = new (std::nothrow) EmptyIterator<T>(itor_iid_);
        if (!it) return E_OUTOFMEMORY;
        *first = it;
        return S_OK;
    }
};

template <class T>
class EmptyVectorView final : public IVectorView_<T> {
    LONG refs_ = 1;
    GUID vec_iid_;
    GUID iter_iid_;
    GUID itor_iid_;
    struct IterableTearOff final : IIterable_<T> {
        EmptyVectorView *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI First(IIterator_<T> **first) override
        {
            if (!tt_probe_out_ptr((void **)first)) return E_POINTER;
            auto *it = new (std::nothrow) EmptyIterator<T>(outer->itor_iid_);
            if (!it) return E_OUTOFMEMORY;
            *first = it;
            return S_OK;
        }
    };
    IterableTearOff iter_;
    ~EmptyVectorView() = default;
public:
    EmptyVectorView(const GUID &vec_iid, const GUID &iter_iid, const GUID &itor_iid)
        : vec_iid_(vec_iid), iter_iid_(iter_iid), itor_iid_(itor_iid) { iter_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == vec_iid_) {
            AddRef(); *ppv = static_cast<IVectorView_<T> *>(this); return S_OK;
        }
        if (id == iter_iid_) {
            AddRef(); *ppv = static_cast<IIterable_<T> *>(&iter_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &vec_iid_, &iter_iid_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IVectorView", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI GetAt(uint32_t, T *val) override { if (!tt_probe_write_obj(val)) return E_POINTER; memset(val, 0, sizeof(T)); return E_BOUNDS; }
    HRESULT WINAPI get_Size(uint32_t *val) override { if (!tt_probe_write_obj(val)) return E_POINTER; *val = 0; return S_OK; }
    HRESULT WINAPI IndexOf(T, uint32_t *idx, uint8_t *found) override
    {
        if (!tt_probe_write_obj(idx) || !tt_probe_write_obj(found)) return E_POINTER;
        *idx = 0; *found = 0; return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t, uint32_t, T *, uint32_t *actual) override
    {
        if (!tt_probe_write_obj(actual)) return E_POINTER;
        *actual = 0; return S_OK;
    }
};

/* Factory instantiation helper */
template <class T>
static HRESULT create_obj(const GUID &riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID id;
    if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
    auto *obj = new (std::nothrow) T();
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(id, ppv);
    obj->Release();
    return hr;
}

static ULONG singleton_release(LONG *refs)
{
    LONG cur = __atomic_load_n(refs, __ATOMIC_ACQUIRE);
    while (cur > 1) {
        if (__atomic_compare_exchange_n(refs, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return (ULONG)(cur - 1);
    }
    return 1;
}

template <class T>
static HRESULT get_singleton_obj(const GUID &riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID id;
    if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
    static T *cached = nullptr;
    T *obj = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (!obj) {
        T *fresh = new (std::nothrow) T();
        if (!fresh) return E_OUTOFMEMORY;
        T *expected = nullptr;
        if (__atomic_compare_exchange_n(&cached, &expected, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            obj = fresh;
        } else {
            delete fresh;
            obj = expected;
        }
    }
    return obj->QueryInterface(id, ppv);
}

/* ============================================================================
 * 1. wintypes.dll WinRT classes (3):
 *    - Windows.Foundation.Metadata.ApiInformation
 *    - Windows.Storage.Streams.DataWriter
 *    - Windows.Foundation.PropertyValue
 * ============================================================================ */

/* --- 1a. Windows.Foundation.Metadata.ApiInformation --- */
TT_GUID(IID_IApiInformationStatics_, 0x997439fe, 0xf681, 0x4a11, 0xb4,0x16, 0xc1,0x3a,0x47,0xe8,0xba,0x36);

struct IApiInformationStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI IsTypePresent(HSTRING typeName, uint8_t *result) = 0;
    virtual HRESULT WINAPI IsMethodPresent(HSTRING typeName, HSTRING methodName, uint8_t *result) = 0;
    virtual HRESULT WINAPI IsMethodPresentWithArity(HSTRING typeName, HSTRING methodName, uint32_t paramCount, uint8_t *result) = 0;
    virtual HRESULT WINAPI IsEventPresent(HSTRING typeName, HSTRING eventName, uint8_t *result) = 0;
    virtual HRESULT WINAPI IsPropertyPresent(HSTRING typeName, HSTRING propertyName, uint8_t *result) = 0;
    virtual HRESULT WINAPI IsReadOnlyPropertyPresent(HSTRING typeName, HSTRING propertyName, uint8_t *result) = 0;
    virtual HRESULT WINAPI IsWriteablePropertyPresent(HSTRING typeName, HSTRING propertyName, uint8_t *result) = 0;
    virtual HRESULT WINAPI IsEnumNamedValuePresent(HSTRING enumTypeName, HSTRING valueName, uint8_t *result) = 0;
    virtual HRESULT WINAPI IsApiContractPresentByMajor(HSTRING contractName, uint16_t majorVersion, uint8_t *result) = 0;
    virtual HRESULT WINAPI IsApiContractPresentByMajorAndMinor(HSTRING contractName, uint16_t majorVersion, uint16_t minorVersion, uint8_t *result) = 0;
};

extern "C" {
bool tt_winrt_check_api_contract_a(const char *name, uint16_t major, uint16_t minor);
}

static bool check_api_contract(const std::string &contract, uint16_t major, uint16_t minor)
{
    return tt_winrt_check_api_contract_a(contract.c_str(), major, minor);
}

/* Compact WinRT member metadata for interfaces/enums queried via ApiInformation */
struct WinrtMethodMeta { const char *type; const char *name; uint32_t arity; };
struct WinrtPropMeta   { const char *type; const char *name; bool writeable; };
struct WinrtPairMeta   { const char *type; const char *name; };

static const WinrtMethodMeta kApiInfoMethods[] = {
    { "Windows.Foundation.Metadata.IApiInformationStatics", "IsTypePresent", 1 },
    { "Windows.Foundation.Metadata.IApiInformationStatics", "IsMethodPresent", 2 },
    { "Windows.Foundation.Metadata.IApiInformationStatics", "IsMethodPresent", 3 },
    { "Windows.Foundation.Metadata.IApiInformationStatics", "IsEventPresent", 2 },
    { "Windows.Foundation.Metadata.IApiInformationStatics", "IsPropertyPresent", 2 },
    { "Windows.Foundation.Metadata.IApiInformationStatics", "IsReadOnlyPropertyPresent", 2 },
    { "Windows.Foundation.Metadata.IApiInformationStatics", "IsWriteablePropertyPresent", 2 },
    { "Windows.Foundation.Metadata.IApiInformationStatics", "IsEnumNamedValuePresent", 2 },
    { "Windows.Foundation.Metadata.IApiInformationStatics", "IsApiContractPresent", 2 },
    { "Windows.Foundation.Metadata.IApiInformationStatics", "IsApiContractPresent", 3 },
    { "Windows.Devices.Enumeration.IDeviceWatcher", "Start", 0 },
    { "Windows.Devices.Enumeration.IDeviceWatcher", "Stop", 0 },
    { "Windows.Gaming.Input.ForceFeedback.IForceFeedbackEffect", "Start", 0 },
    { "Windows.Gaming.Input.ForceFeedback.IForceFeedbackEffect", "Stop", 0 },
};
static const WinrtPairMeta kApiInfoEvents[] = {
    { "Windows.Devices.Enumeration.IDeviceWatcher", "Added" },
    { "Windows.Devices.Enumeration.IDeviceWatcher", "Updated" },
    { "Windows.Devices.Enumeration.IDeviceWatcher", "Removed" },
    { "Windows.Devices.Enumeration.IDeviceWatcher", "EnumerationCompleted" },
    { "Windows.Devices.Enumeration.IDeviceWatcher", "Stopped" },
};
static const WinrtPropMeta kApiInfoProps[] = {
    { "Windows.Devices.Enumeration.IDeviceWatcher", "Status", false },
    { "Windows.Gaming.Input.ForceFeedback.IForceFeedbackEffect", "Gain", true },
    { "Windows.Gaming.Input.ForceFeedback.IForceFeedbackEffect", "State", false },
};
static const WinrtPairMeta kApiInfoEnumValues[] = {
    { "Windows.Foundation.Metadata.GCPressureAmount", "Low" },
    { "Windows.Foundation.Metadata.GCPressureAmount", "Medium" },
    { "Windows.Foundation.Metadata.GCPressureAmount", "High" },
};

static bool has_explicit_member_meta(const std::string &type)
{
    for (const auto &m : kApiInfoMethods) if (type == m.type) return true;
    for (const auto &e : kApiInfoEvents)  if (type == e.type) return true;
    for (const auto &p : kApiInfoProps)   if (type == p.type) return true;
    for (const auto &v : kApiInfoEnumValues) if (type == v.type) return true;
    return false;
}

static bool check_type_present_u16(const std::u16string &u16, HSTRING typeName)
{
    if (u16.empty()) return false;
    std::string u8 = tt_u16_to_utf8(u16);
    if (u8.empty()) return false;
    if (check_api_contract(u8, 0, 0) || has_explicit_member_meta(u8)) return true;
    /* Probe live activation factory registry first */
    auto ro_get = lookup_api<HRESULT (WINAPI *)(HSTRING, const GUID *, void **)>("combase", "RoGetActivationFactory");
    if (ro_get && typeName) {
        void *f = nullptr;
        if (ro_get(typeName, &IID_IInspectable, &f) == S_OK && f) {
            static_cast<tt::IUnknown *>(f)->Release();
            return true;
        }
    }
    /* Well-known WinRT value types, interfaces, and enums present on Windows 11 */
    static const char *const known_types[] = {
        "Windows.Foundation.IInspectable",
        "Windows.Foundation.IAsyncInfo",
        "Windows.Foundation.IAsyncAction",
        "Windows.Foundation.IClosable",
        "Windows.Foundation.IStringable",
        "Windows.Foundation.IPropertyValue",
        "Windows.Foundation.PropertyType",
        "Windows.Foundation.Point",
        "Windows.Foundation.Size",
        "Windows.Foundation.Rect",
        "Windows.Foundation.DateTime",
        "Windows.Foundation.TimeSpan",
        "Windows.Foundation.Uri",
        "Windows.Storage.Streams.IBuffer",
        "Windows.Storage.Streams.ByteOrder",
        "Windows.Storage.Streams.UnicodeEncoding",
        "Windows.Security.Cryptography.BinaryStringEncoding",
        "Windows.Graphics.Display.DisplayOrientations",
        "Windows.Graphics.Display.ResolutionScale",
        "Windows.Graphics.Display.AdvancedColorKind",
        "Windows.Graphics.Display.HdrMetadataFormat",
        "Windows.UI.Color",
        "Windows.UI.ViewManagement.UIColorType",
        "Windows.UI.ViewManagement.UIElementType",
        "Windows.UI.ViewManagement.UserInteractionMode",
        "Windows.UI.ViewManagement.HandPreference",
        "Windows.Data.Json.JsonValueType",
        "Windows.Devices.Enumeration.DeviceClass",
        "Windows.Devices.Enumeration.DeviceAccessStatus",
        "Windows.Devices.Radios.RadioState",
        "Windows.Devices.Radios.RadioKind",
        "Windows.Devices.Radios.RadioAccessStatus",
        "Windows.Media.MediaPlaybackStatus",
        "Windows.Media.Playback.MediaPlayerState",
        "Windows.System.Threading.WorkItemPriority",
        "Windows.System.Threading.WorkItemOptions",
        "Windows.UI.Notifications.ToastTemplateType",
        "Windows.UI.Notifications.NotificationSetting",
        "Windows.Globalization.DayOfWeek",
    };
    for (const char *t : known_types) {
        if (u8 == t) return true;
    }
    return false;
}

class ApiInformationFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct StaticsTearOff final : IApiInformationStatics_ {
        ApiInformationFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }

        HRESULT WINAPI IsTypePresent(HSTRING typeName, uint8_t *result) override
        {
            if (!tt_probe_write_obj(result)) return E_POINTER;
            std::u16string tn;
            if (!read_hstring_u16(typeName, tn) || tn.empty()) return E_INVALIDARG;
            *result = check_type_present_u16(tn, typeName) ? 1 : 0;
            return S_OK;
        }
        template <typename MatchFn>
        static HRESULT check_member(HSTRING typeName, HSTRING memberName, uint8_t *result, MatchFn match)
        {
            if (!tt_probe_write_obj(result)) return E_POINTER;
            std::u16string tn, mn;
            if (!read_hstring_u16(typeName, tn) || tn.empty() || !read_hstring_u16(memberName, mn)) return E_INVALIDARG;
            if (mn.empty()) { *result = 0; return S_OK; }
            std::string tu = tt_u16_to_utf8(tn), mu = tt_u16_to_utf8(mn);
            *result = (has_explicit_member_meta(tu) ? match(tu, mu) : check_type_present_u16(tn, typeName)) ? 1 : 0;
            return S_OK;
        }
        HRESULT WINAPI IsMethodPresent(HSTRING typeName, HSTRING methodName, uint8_t *result) override
        {
            return check_member(typeName, methodName, result, [](const std::string &t, const std::string &n) {
                for (const auto &m : kApiInfoMethods) if (t == m.type && n == m.name) return true;
                return false;
            });
        }
        HRESULT WINAPI IsMethodPresentWithArity(HSTRING typeName, HSTRING methodName, uint32_t paramCount, uint8_t *result) override
        {
            return check_member(typeName, methodName, result, [paramCount](const std::string &t, const std::string &n) {
                for (const auto &m : kApiInfoMethods) if (t == m.type && n == m.name && m.arity == paramCount) return true;
                return false;
            });
        }
        HRESULT WINAPI IsEventPresent(HSTRING typeName, HSTRING eventName, uint8_t *result) override
        {
            return check_member(typeName, eventName, result, [](const std::string &t, const std::string &n) {
                for (const auto &e : kApiInfoEvents) if (t == e.type && n == e.name) return true;
                return false;
            });
        }
        HRESULT WINAPI IsPropertyPresent(HSTRING typeName, HSTRING propName, uint8_t *result) override
        {
            return check_member(typeName, propName, result, [](const std::string &t, const std::string &n) {
                for (const auto &p : kApiInfoProps) if (t == p.type && n == p.name) return true;
                return false;
            });
        }
        HRESULT WINAPI IsReadOnlyPropertyPresent(HSTRING typeName, HSTRING propName, uint8_t *result) override
        {
            return check_member(typeName, propName, result, [](const std::string &t, const std::string &n) {
                for (const auto &p : kApiInfoProps) if (t == p.type && n == p.name && !p.writeable) return true;
                return false;
            });
        }
        HRESULT WINAPI IsWriteablePropertyPresent(HSTRING typeName, HSTRING propName, uint8_t *result) override
        {
            return check_member(typeName, propName, result, [](const std::string &t, const std::string &n) {
                for (const auto &p : kApiInfoProps) if (t == p.type && n == p.name && p.writeable) return true;
                return false;
            });
        }
        HRESULT WINAPI IsEnumNamedValuePresent(HSTRING enumTypeName, HSTRING valueName, uint8_t *result) override
        {
            return check_member(enumTypeName, valueName, result, [](const std::string &t, const std::string &n) {
                for (const auto &v : kApiInfoEnumValues) if (t == v.type && n == v.name) return true;
                return false;
            });
        }
        HRESULT WINAPI IsApiContractPresentByMajor(HSTRING contractName, uint16_t majorVersion, uint8_t *result) override
        {
            if (!tt_probe_write_obj(result)) return E_POINTER;
            std::u16string cn;
            if (!read_hstring_u16(contractName, cn) || cn.empty()) return E_INVALIDARG;
            *result = check_api_contract(tt_u16_to_utf8(cn), majorVersion, 0) ? 1 : 0;
            return S_OK;
        }
        HRESULT WINAPI IsApiContractPresentByMajorAndMinor(HSTRING contractName, uint16_t majorVersion, uint16_t minorVersion, uint8_t *result) override
        {
            if (!tt_probe_write_obj(result)) return E_POINTER;
            std::u16string cn;
            if (!read_hstring_u16(contractName, cn) || cn.empty()) return E_INVALIDARG;
            *result = check_api_contract(tt_u16_to_utf8(cn), majorVersion, minorVersion) ? 1 : 0;
            return S_OK;
        }
    };
    StaticsTearOff statics_;
    ~ApiInformationFactory() = default;
public:
    ApiInformationFactory() { statics_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IApiInformationStatics_) {
            AddRef(); *ppv = static_cast<IApiInformationStatics_ *>(&statics_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IApiInformationStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* --- 1b. Windows.Storage.Streams.DataWriter --- */
TT_GUID(IID_IDataWriter_,        0x64b89265, 0xd341, 0x4922, 0xb3,0x8a, 0xdd,0x4a,0xf8,0x80,0x8c,0x4e);
TT_GUID(IID_IDataWriterFactory_, 0x338c67c2, 0x8b84, 0x4c2b, 0x9c,0x50, 0x7b,0x87,0x67,0x84,0x7a,0x1f);

struct IDataWriter_ : tt::IInspectable {
    virtual HRESULT WINAPI get_UnstoredBufferLength(uint32_t *value) = 0;
    virtual HRESULT WINAPI get_UnicodeEncoding(int32_t *value) = 0;
    virtual HRESULT WINAPI put_UnicodeEncoding(int32_t value) = 0;
    virtual HRESULT WINAPI get_ByteOrder(int32_t *value) = 0;
    virtual HRESULT WINAPI put_ByteOrder(int32_t value) = 0;
    virtual HRESULT WINAPI WriteByte(uint8_t value) = 0;
    virtual HRESULT WINAPI WriteBytes(uint32_t valueSize, const uint8_t *value) = 0;
    virtual HRESULT WINAPI WriteBuffer(IBuffer_ *buffer) = 0;
    virtual HRESULT WINAPI WriteBufferRange(IBuffer_ *buffer, uint32_t start, uint32_t count) = 0;
    virtual HRESULT WINAPI WriteBoolean(uint8_t value) = 0;
    virtual HRESULT WINAPI WriteGuid(GUID value) = 0;
    virtual HRESULT WINAPI WriteInt16(int16_t value) = 0;
    virtual HRESULT WINAPI WriteInt32(int32_t value) = 0;
    virtual HRESULT WINAPI WriteInt64(int64_t value) = 0;
    virtual HRESULT WINAPI WriteUInt16(uint16_t value) = 0;
    virtual HRESULT WINAPI WriteUInt32(uint32_t value) = 0;
    virtual HRESULT WINAPI WriteUInt64(uint64_t value) = 0;
    virtual HRESULT WINAPI WriteSingle(float value) = 0;
    virtual HRESULT WINAPI WriteDouble(double value) = 0;
    virtual HRESULT WINAPI WriteDateTime(WinRtDateTime value) = 0;
    virtual HRESULT WINAPI WriteTimeSpan(WinRtTimeSpan value) = 0;
    virtual HRESULT WINAPI WriteString(HSTRING value, uint32_t *codeUnitCount) = 0;
    virtual HRESULT WINAPI MeasureString(HSTRING value, uint32_t *codeUnitCount) = 0;
    virtual HRESULT WINAPI StoreAsync(IAsyncOperation_<uint32_t> **operation) = 0;
    virtual HRESULT WINAPI FlushAsync(IAsyncOperation_<uint8_t> **operation) = 0;
    virtual HRESULT WINAPI DetachBuffer(IBuffer_ **buffer) = 0;
    virtual HRESULT WINAPI DetachStream(tt::IInspectable **outputStream) = 0;
};

struct IDataWriterFactory_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateDataWriter(tt::IInspectable *outputStream, IDataWriter_ **dataWriter) = 0;
};

TT_GUID(IID_IOutputStream_wr_, 0x905a0fe6, 0xbc53, 0x11df, 0x8c,0x49, 0x00,0x1e,0x4f,0xc6,0x86,0xda);
struct IOutputStream_wr_ : tt::IInspectable {
    virtual HRESULT WINAPI WriteAsync(IBuffer_ *buffer, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI FlushAsync(tt::IInspectable **op) = 0;
};

/* Must stay at non-anonymous namespace scope (never function-local) so GCC IPA never devirtualizes GetResults(). */
struct IAsyncOpProgU32_dw_ : tt::IInspectable {
    virtual HRESULT WINAPI put_Progress(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI get_Progress(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI put_Completed(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI get_Completed(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI GetResults(uint32_t *) = 0;
};

static void close_and_release_stream(tt::IInspectable *s)
{
    if (!s) return;
    IClosable_ *cl = nullptr;
    if (s->QueryInterface(IID_IClosable_, (void **)&cl) >= 0 && cl) {
        cl->Close();
        cl->Release();
    }
    s->Release();
}

class DataWriterImpl final : public IDataWriter_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<uint8_t> buf_;
    int32_t unicode_encoding_ = 0; /* Utf8=0, Utf16LE=1, Utf16BE=2 */
    int32_t byte_order_ = 1;       /* LittleEndian=0, BigEndian=1 (WinRT default is BigEndian) */
    AgileComPtr<tt::IInspectable> stream_;
    bool closed_ = false;
    struct ClosableTearOff final : IClosable_ {
        DataWriterImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Close() override
        {
            {
                tt::ScopedLock l(outer->mu_);
                outer->closed_ = true;
                outer->buf_.clear();
            }
            tt::IInspectable *to_rel = outer->stream_.detach();
            close_and_release_stream(to_rel);
            return S_OK;
        }
    };
    ClosableTearOff closable_;

    bool can_append_locked(size_t add) const
    {
        size_t nsz = 0;
        return tt::checked_add(buf_.size(), add, &nsz) && nsz <= kMaxWinRtBytes;
    }
    void append_u16_locked(uint16_t v)
    {
        if (byte_order_ == 1) {
            buf_.push_back((uint8_t)(v >> 8));
            buf_.push_back((uint8_t)(v & 0xFF));
        } else {
            buf_.push_back((uint8_t)(v & 0xFF));
            buf_.push_back((uint8_t)(v >> 8));
        }
    }
    void append_u32_locked(uint32_t v)
    {
        if (byte_order_ == 1) {
            buf_.push_back((uint8_t)(v >> 24));
            buf_.push_back((uint8_t)((v >> 16) & 0xFF));
            buf_.push_back((uint8_t)((v >> 8) & 0xFF));
            buf_.push_back((uint8_t)(v & 0xFF));
        } else {
            buf_.push_back((uint8_t)(v & 0xFF));
            buf_.push_back((uint8_t)((v >> 8) & 0xFF));
            buf_.push_back((uint8_t)((v >> 16) & 0xFF));
            buf_.push_back((uint8_t)(v >> 24));
        }
    }
    void append_u64_locked(uint64_t v)
    {
        if (byte_order_ == 1) {
            for (int i = 7; i >= 0; --i) buf_.push_back((uint8_t)((v >> (i * 8)) & 0xFF));
        } else {
            for (int i = 0; i < 8; ++i) buf_.push_back((uint8_t)((v >> (i * 8)) & 0xFF));
        }
    }
    ~DataWriterImpl()
    {
        tt::IInspectable *to_rel = stream_.detach();
        close_and_release_stream(to_rel);
        pthread_mutex_destroy(&mu_);
    }
public:
    explicit DataWriterImpl(tt::IInspectable *stream = nullptr)
    {
        if (stream) stream_.set(stream);
        closable_.outer = this;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IDataWriter_) {
            AddRef(); *ppv = static_cast<IDataWriter_ *>(this); return S_OK;
        }
        if (id == IID_IClosable_) {
            AddRef(); *ppv = static_cast<IClosable_ *>(&closable_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IDataWriter_, &IID_IClosable_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Storage.Streams.DataWriter", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }

    HRESULT WINAPI get_UnstoredBufferLength(uint32_t *value) override
    {
        if (!tt_probe_write_obj(value)) return E_POINTER;
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        *value = (uint32_t)buf_.size();
        return S_OK;
    }
    HRESULT WINAPI get_UnicodeEncoding(int32_t *value) override
    {
        if (!tt_probe_write_obj(value)) return E_POINTER;
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        *value = unicode_encoding_;
        return S_OK;
    }
    HRESULT WINAPI put_UnicodeEncoding(int32_t value) override
    {
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        unicode_encoding_ = value;
        return S_OK;
    }
    HRESULT WINAPI get_ByteOrder(int32_t *value) override
    {
        if (!tt_probe_write_obj(value)) return E_POINTER;
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        *value = byte_order_;
        return S_OK;
    }
    HRESULT WINAPI put_ByteOrder(int32_t value) override
    {
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        byte_order_ = value;
        return S_OK;
    }
    HRESULT WINAPI WriteByte(uint8_t value) override
    {
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        if (!can_append_locked(1)) return E_OUTOFMEMORY;
        buf_.push_back(value);
        return S_OK;
    }
    HRESULT WINAPI WriteBytes(uint32_t valueSize, const uint8_t *value) override
    {
        if (valueSize > 0 && (!value || !tt_mem_readable(value, valueSize))) return E_POINTER;
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        if (valueSize == 0) return S_OK;
        if (!can_append_locked(valueSize)) return E_OUTOFMEMORY;
        buf_.insert(buf_.end(), value, value + valueSize);
        return S_OK;
    }
    HRESULT WINAPI WriteBuffer(IBuffer_ *buffer) override
    {
        std::vector<uint8_t> tmp;
        HRESULT hr = read_ibuffer_bytes(buffer, tmp);
        if (hr < 0) return hr;
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        if (!can_append_locked(tmp.size())) return E_OUTOFMEMORY;
        buf_.insert(buf_.end(), tmp.begin(), tmp.end());
        return S_OK;
    }
    HRESULT WINAPI WriteBufferRange(IBuffer_ *buffer, uint32_t start, uint32_t count) override
    {
        std::vector<uint8_t> tmp;
        HRESULT hr = read_ibuffer_bytes(buffer, tmp);
        if (hr < 0) return hr;
        uint64_t end = 0;
        if (!tt::checked_add((uint64_t)start, (uint64_t)count, &end) || end > tmp.size()) return E_BOUNDS;
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        if (!can_append_locked(count)) return E_OUTOFMEMORY;
        buf_.insert(buf_.end(), tmp.begin() + start, tmp.begin() + (size_t)end);
        return S_OK;
    }
    HRESULT WINAPI WriteBoolean(uint8_t value) override
    {
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        if (!can_append_locked(1)) return E_OUTOFMEMORY;
        buf_.push_back(value ? 1 : 0);
        return S_OK;
    }
    HRESULT WINAPI WriteGuid(GUID value) override
    {
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        if (!can_append_locked(16)) return E_OUTOFMEMORY;
        append_u32_locked(value.d1);
        append_u16_locked(value.d2);
        append_u16_locked(value.d3);
        buf_.insert(buf_.end(), value.d4, value.d4 + 8);
        return S_OK;
    }
    HRESULT WINAPI WriteInt16(int16_t value) override { tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; if (!can_append_locked(2)) return E_OUTOFMEMORY; append_u16_locked((uint16_t)value); return S_OK; }
    HRESULT WINAPI WriteInt32(int32_t value) override { tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; if (!can_append_locked(4)) return E_OUTOFMEMORY; append_u32_locked((uint32_t)value); return S_OK; }
    HRESULT WINAPI WriteInt64(int64_t value) override { tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; if (!can_append_locked(8)) return E_OUTOFMEMORY; append_u64_locked((uint64_t)value); return S_OK; }
    HRESULT WINAPI WriteUInt16(uint16_t value) override { tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; if (!can_append_locked(2)) return E_OUTOFMEMORY; append_u16_locked(value); return S_OK; }
    HRESULT WINAPI WriteUInt32(uint32_t value) override { tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; if (!can_append_locked(4)) return E_OUTOFMEMORY; append_u32_locked(value); return S_OK; }
    HRESULT WINAPI WriteUInt64(uint64_t value) override { tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; if (!can_append_locked(8)) return E_OUTOFMEMORY; append_u64_locked(value); return S_OK; }
    HRESULT WINAPI WriteSingle(float value) override
    {
        uint32_t bits = 0;
        memcpy(&bits, &value, sizeof(bits));
        return WriteUInt32(bits);
    }
    HRESULT WINAPI WriteDouble(double value) override
    {
        uint64_t bits = 0;
        memcpy(&bits, &value, sizeof(bits));
        return WriteUInt64(bits);
    }
    HRESULT WINAPI WriteDateTime(WinRtDateTime value) override { return WriteInt64(value.UniversalTime); }
    HRESULT WINAPI WriteTimeSpan(WinRtTimeSpan value) override { return WriteInt64(value.Duration); }
    HRESULT WINAPI WriteString(HSTRING value, uint32_t *codeUnitCount) override
    {
        if (!tt_probe_write_obj(codeUnitCount)) return E_POINTER;
        std::u16string u;
        if (!read_hstring_u16(value, u)) return E_INVALIDARG;
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        if (unicode_encoding_ == 0) {
            std::string utf8 = tt_u16_to_utf8(u);
            if (!can_append_locked(utf8.size())) return E_OUTOFMEMORY;
            buf_.insert(buf_.end(), (const uint8_t *)utf8.data(), (const uint8_t *)utf8.data() + utf8.size());
            *codeUnitCount = (uint32_t)utf8.size();
        } else if (unicode_encoding_ == 1) {
            size_t nb = 0;
            if (!tt::checked_mul(u.size(), (size_t)2, &nb) || !can_append_locked(nb)) return E_OUTOFMEMORY;
            for (char16_t ch : u) {
                buf_.push_back((uint8_t)(ch & 0xFF));
                buf_.push_back((uint8_t)(ch >> 8));
            }
            *codeUnitCount = (uint32_t)u.size();
        } else if (unicode_encoding_ == 2) {
            size_t nb = 0;
            if (!tt::checked_mul(u.size(), (size_t)2, &nb) || !can_append_locked(nb)) return E_OUTOFMEMORY;
            for (char16_t ch : u) {
                buf_.push_back((uint8_t)(ch >> 8));
                buf_.push_back((uint8_t)(ch & 0xFF));
            }
            *codeUnitCount = (uint32_t)u.size();
        } else {
            std::string utf8 = tt_u16_to_utf8(u);
            if (!can_append_locked(utf8.size())) return E_OUTOFMEMORY;
            buf_.insert(buf_.end(), (const uint8_t *)utf8.data(), (const uint8_t *)utf8.data() + utf8.size());
            *codeUnitCount = (uint32_t)utf8.size();
        }
        return S_OK;
    }
    HRESULT WINAPI MeasureString(HSTRING value, uint32_t *codeUnitCount) override
    {
        if (!tt_probe_write_obj(codeUnitCount)) return E_POINTER;
        std::u16string u;
        if (!read_hstring_u16(value, u)) return E_INVALIDARG;
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        if (unicode_encoding_ == 1 || unicode_encoding_ == 2) {
            *codeUnitCount = (uint32_t)u.size();
        } else {
            *codeUnitCount = (uint32_t)tt_u16_to_utf8(u).size();
        }
        return S_OK;
    }
    HRESULT WINAPI StoreAsync(IAsyncOperation_<uint32_t> **operation) override
    {
        if (!tt_probe_out_ptr((void **)operation)) return E_POINTER;
        tt::IInspectable *stm = stream_.get();
        if (!stm) {
            tt::ScopedLock l(mu_);
            return closed_ ? RO_E_CLOSED_ : (HRESULT)0x800710DD /* HRESULT_FROM_WIN32(ERROR_INVALID_OPERATION) */;
        }
        std::vector<uint8_t> pending;
        bool was_closed = false;
        {
            tt::ScopedLock l(mu_);
            if (closed_) was_closed = true;
            else pending.swap(buf_);
        }
        if (was_closed) { stm->Release(); return RO_E_CLOSED_; }
        HRESULT whr = S_OK;
        uint32_t written = (uint32_t)pending.size();
        if (!pending.empty()) {
            IOutputStream_wr_ *os = nullptr;
            if (stm->QueryInterface(IID_IOutputStream_wr_, (void **)&os) >= 0 && os) {
                auto *b = BufferImpl::make(pending);
                if (!b) {
                    whr = E_OUTOFMEMORY;
                    written = 0;
                } else {
                    tt::IInspectable *wop = nullptr;
                    whr = os->WriteAsync(b, &wop);
                    if (whr >= 0 && wop) {
                        static constexpr GUID kIID_IAsyncOpProgU32 = { 0xeccb574a, 0xc684, 0x5572, { 0xa6,0x79,0x6b,0x08,0x42,0xcf,0xb5,0x7f } };
                        IAsyncOpProgU32_dw_ *op32 = nullptr;
                        if (wop->QueryInterface(kIID_IAsyncOpProgU32, (void **)&op32) >= 0 && op32) {
                            uint32_t got = 0;
                            HRESULT ghr = op32->GetResults(&got);
                            if (ghr < 0) { whr = ghr; written = 0; }
                            else { written = got; }
                            op32->Release();
                        } else {
                            IAsyncInfo_ *ai = nullptr;
                            if (wop->QueryInterface(IID_IAsyncInfo_, (void **)&ai) >= 0 && ai) {
                                HRESULT err = S_OK;
                                if (ai->get_ErrorCode(&err) >= 0 && err < 0) { whr = err; written = 0; }
                                ai->Release();
                            }
                        }
                        wop->Release();
                    }
                    b->Release();
                    if (whr < 0) written = 0;
                }
                os->Release();
            }
        }
        stm->Release();
        auto *op = new (std::nothrow) CompletedAsyncOp<uint32_t>(IID_IAsyncOp_UINT32, written, whr);
        if (!op) return E_OUTOFMEMORY;
        *operation = op;
        return S_OK;
    }
    HRESULT WINAPI FlushAsync(IAsyncOperation_<uint8_t> **operation) override
    {
        if (!tt_probe_out_ptr((void **)operation)) return E_POINTER;
        tt::IInspectable *stm = stream_.get();
        if (!stm) {
            tt::ScopedLock l(mu_);
            return closed_ ? RO_E_CLOSED_ : (HRESULT)0x800710DD /* HRESULT_FROM_WIN32(ERROR_INVALID_OPERATION) */;
        }
        bool was_closed = false;
        {
            tt::ScopedLock l(mu_);
            was_closed = closed_;
        }
        if (was_closed) { stm->Release(); return RO_E_CLOSED_; }
        HRESULT fhr = S_OK;
        IOutputStream_wr_ *os = nullptr;
        if (stm->QueryInterface(IID_IOutputStream_wr_, (void **)&os) >= 0 && os) {
            tt::IInspectable *fop = nullptr;
            fhr = os->FlushAsync(&fop);
            if (fhr >= 0 && fop) {
                IAsyncInfo_ *ai = nullptr;
                if (fop->QueryInterface(IID_IAsyncInfo_, (void **)&ai) >= 0 && ai) {
                    HRESULT err = S_OK;
                    if (ai->get_ErrorCode(&err) >= 0 && err < 0) fhr = err;
                    ai->Release();
                }
                fop->Release();
            }
            os->Release();
        }
        stm->Release();
        if (fhr < 0) {
            auto *op = new (std::nothrow) CompletedAsyncOp<uint8_t>(IID_IAsyncOp_Boolean, 0, fhr);
            if (!op) return E_OUTOFMEMORY;
            *operation = op;
            return S_OK;
        }
        auto *op = new (std::nothrow) CompletedAsyncOp<uint8_t>(IID_IAsyncOp_Boolean, 1, S_OK);
        if (!op) return E_OUTOFMEMORY;
        *operation = op;
        return S_OK;
    }
    HRESULT WINAPI DetachBuffer(IBuffer_ **buffer) override
    {
        if (!tt_probe_out_ptr((void **)buffer)) return E_POINTER;
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        std::vector<uint8_t> tmp;
        tmp.swap(buf_);
        /* Windows DataWriter starts with a non-zero default buffer capacity (wintypes.c:1826, 1866) */
        uint32_t cap = tmp.size() < 4096u ? 4096u : (uint32_t)tmp.size();
        auto *b = BufferImpl::make(cap, tmp.data(), (uint32_t)tmp.size());
        if (!b) {
            buf_.swap(tmp); /* restore unstored bytes on OOM (H3) */
            return E_OUTOFMEMORY;
        }
        *buffer = b;
        return S_OK;
    }
    HRESULT WINAPI DetachStream(tt::IInspectable **outputStream) override
    {
        if (!tt_probe_out_ptr((void **)outputStream)) return E_POINTER;
        {
            tt::ScopedLock l(mu_);
            if (closed_) return RO_E_CLOSED_;
        }
        tt::IInspectable *s = stream_.detach();
        *outputStream = s;
        return S_OK;
    }
};

class DataWriterFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct FactoryTearOff final : IDataWriterFactory_ {
        DataWriterFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CreateDataWriter(tt::IInspectable *stream, IDataWriter_ **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
            if (stream && !tt_probe_com_iface(stream, 3)) return E_INVALIDARG;
            auto *obj = new (std::nothrow) DataWriterImpl(stream);
            if (!obj) return E_OUTOFMEMORY;
            *out = obj;
            return S_OK;
        }
    };
    FactoryTearOff factory_;
public:
    DataWriterFactory() { factory_.outer = this; }
    ~DataWriterFactory() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IDataWriterFactory_) {
            AddRef(); *ppv = static_cast<IDataWriterFactory_ *>(&factory_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IDataWriterFactory_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        auto *obj = new (std::nothrow) DataWriterImpl();
        if (!obj) return E_OUTOFMEMORY;
        *out = obj;
        return S_OK;
    }
};

/* --- 1c. Windows.Foundation.PropertyValue --- */
TT_GUID(IID_IPropertyValueStatics_, 0x629bdbc8, 0xd932, 0x4ff4, 0x96,0xb9, 0x8d,0x96,0xc5,0xc1,0xe8,0x58);
TT_GUID(IID_IPropertyValue_,        0x4bd682dd, 0x7554, 0x40e9, 0x9a,0x9b, 0x82,0x65,0x4e,0xde,0x7e,0x62);

enum PropertyType_ : int32_t {
    PT_Empty = 0, PT_UInt8 = 1, PT_Int16 = 2, PT_UInt16 = 3, PT_Int32 = 4, PT_UInt32 = 5,
    PT_Int64 = 6, PT_UInt64 = 7, PT_Single = 8, PT_Double = 9, PT_Char16 = 10, PT_Boolean = 11,
    PT_String = 12, PT_Inspectable = 13, PT_DateTime = 14, PT_TimeSpan = 15, PT_Guid = 16,
    PT_Point = 17, PT_Size = 18, PT_Rect = 19, PT_OtherType = 20,
    PT_UInt8Array = 1025, PT_Int16Array = 1026, PT_UInt16Array = 1027, PT_Int32Array = 1028,
    PT_UInt32Array = 1029, PT_Int64Array = 1030, PT_UInt64Array = 1031, PT_SingleArray = 1032,
    PT_DoubleArray = 1033, PT_Char16Array = 1034, PT_BooleanArray = 1035, PT_StringArray = 1036,
    PT_InspectableArray = 1037, PT_DateTimeArray = 1038, PT_TimeSpanArray = 1039, PT_GuidArray = 1040,
    PT_PointArray = 1041, PT_SizeArray = 1042, PT_RectArray = 1043,
};

struct IPropertyValue_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Type(int32_t *value) = 0;
    virtual HRESULT WINAPI get_IsNumericScalar(uint8_t *value) = 0;
    virtual HRESULT WINAPI GetUInt8(uint8_t *value) = 0;
    virtual HRESULT WINAPI GetInt16(int16_t *value) = 0;
    virtual HRESULT WINAPI GetUInt16(uint16_t *value) = 0;
    virtual HRESULT WINAPI GetInt32(int32_t *value) = 0;
    virtual HRESULT WINAPI GetUInt32(uint32_t *value) = 0;
    virtual HRESULT WINAPI GetInt64(int64_t *value) = 0;
    virtual HRESULT WINAPI GetUInt64(uint64_t *value) = 0;
    virtual HRESULT WINAPI GetSingle(float *value) = 0;
    virtual HRESULT WINAPI GetDouble(double *value) = 0;
    virtual HRESULT WINAPI GetChar16(WCHAR *value) = 0;
    virtual HRESULT WINAPI GetBoolean(uint8_t *value) = 0;
    virtual HRESULT WINAPI GetString(HSTRING *value) = 0;
    virtual HRESULT WINAPI GetGuid(GUID *value) = 0;
    virtual HRESULT WINAPI GetDateTime(WinRtDateTime *value) = 0;
    virtual HRESULT WINAPI GetTimeSpan(WinRtTimeSpan *value) = 0;
    virtual HRESULT WINAPI GetPoint(WinRtPoint *value) = 0;
    virtual HRESULT WINAPI GetSize(WinRtSize *value) = 0;
    virtual HRESULT WINAPI GetRect(WinRtRect *value) = 0;
    virtual HRESULT WINAPI GetUInt8Array(uint32_t *sz, uint8_t **val) = 0;
    virtual HRESULT WINAPI GetInt16Array(uint32_t *sz, int16_t **val) = 0;
    virtual HRESULT WINAPI GetUInt16Array(uint32_t *sz, uint16_t **val) = 0;
    virtual HRESULT WINAPI GetInt32Array(uint32_t *sz, int32_t **val) = 0;
    virtual HRESULT WINAPI GetUInt32Array(uint32_t *sz, uint32_t **val) = 0;
    virtual HRESULT WINAPI GetInt64Array(uint32_t *sz, int64_t **val) = 0;
    virtual HRESULT WINAPI GetUInt64Array(uint32_t *sz, uint64_t **val) = 0;
    virtual HRESULT WINAPI GetSingleArray(uint32_t *sz, float **val) = 0;
    virtual HRESULT WINAPI GetDoubleArray(uint32_t *sz, double **val) = 0;
    virtual HRESULT WINAPI GetChar16Array(uint32_t *sz, WCHAR **val) = 0;
    virtual HRESULT WINAPI GetBooleanArray(uint32_t *sz, uint8_t **val) = 0;
    virtual HRESULT WINAPI GetStringArray(uint32_t *sz, HSTRING **val) = 0;
    virtual HRESULT WINAPI GetInspectableArray(uint32_t *sz, tt::IInspectable ***val) = 0;
    virtual HRESULT WINAPI GetGuidArray(uint32_t *sz, GUID **val) = 0;
    virtual HRESULT WINAPI GetDateTimeArray(uint32_t *sz, WinRtDateTime **val) = 0;
    virtual HRESULT WINAPI GetTimeSpanArray(uint32_t *sz, WinRtTimeSpan **val) = 0;
    virtual HRESULT WINAPI GetPointArray(uint32_t *sz, WinRtPoint **val) = 0;
    virtual HRESULT WINAPI GetSizeArray(uint32_t *sz, WinRtSize **val) = 0;
    virtual HRESULT WINAPI GetRectArray(uint32_t *sz, WinRtRect **val) = 0;
};

struct IPropertyValueStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateEmpty(tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateUInt8(uint8_t value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateInt16(int16_t value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateUInt16(uint16_t value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateInt32(int32_t value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateUInt32(uint32_t value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateInt64(int64_t value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateUInt64(uint64_t value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateSingle(float value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateDouble(double value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateChar16(WCHAR value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateBoolean(uint8_t value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateString(HSTRING value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateInspectable(tt::IInspectable *value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateGuid(GUID value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateDateTime(WinRtDateTime value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateTimeSpan(WinRtTimeSpan value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreatePoint(WinRtPoint value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateSize(WinRtSize value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateRect(WinRtRect value, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateUInt8Array(uint32_t sz, const uint8_t *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateInt16Array(uint32_t sz, const int16_t *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateUInt16Array(uint32_t sz, const uint16_t *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateInt32Array(uint32_t sz, const int32_t *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateUInt32Array(uint32_t sz, const uint32_t *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateInt64Array(uint32_t sz, const int64_t *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateUInt64Array(uint32_t sz, const uint64_t *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateSingleArray(uint32_t sz, const float *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateDoubleArray(uint32_t sz, const double *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateChar16Array(uint32_t sz, const WCHAR *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateBooleanArray(uint32_t sz, const uint8_t *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateStringArray(uint32_t sz, const HSTRING *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateInspectableArray(uint32_t sz, tt::IInspectable *const *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateGuidArray(uint32_t sz, const GUID *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateDateTimeArray(uint32_t sz, const WinRtDateTime *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateTimeSpanArray(uint32_t sz, const WinRtTimeSpan *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreatePointArray(uint32_t sz, const WinRtPoint *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateSizeArray(uint32_t sz, const WinRtSize *val, tt::IInspectable **pv) = 0;
    virtual HRESULT WINAPI CreateRectArray(uint32_t sz, const WinRtRect *val, tt::IInspectable **pv) = 0;
};

class PropertyValueImpl final : public IPropertyValue_ {
    LONG refs_ = 1;
    int32_t type_ = PT_Empty;
    union {
        uint8_t u8;
        int16_t i16;
        uint16_t u16;
        int32_t i32;
        uint32_t u32;
        int64_t i64;
        uint64_t u64;
        float f32;
        double f64;
        WCHAR ch16;
        uint8_t b;
        GUID guid;
        WinRtDateTime dt;
        WinRtTimeSpan ts;
        WinRtPoint pt;
        WinRtSize sz;
        WinRtRect rc;
    } scalar_ = {};
    HSTRING hstr_ = nullptr;
    std::vector<uint8_t> raw_arr_;
    uint32_t arr_count_ = 0;
    std::vector<HSTRING> hstr_arr_;
    std::vector<tt::IInspectable *> obj_arr_;

    struct RefTearOff final : IReferenceRaw_ {
        PropertyValueImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_Value(void *v) override
        {
            switch (outer->type_) {
            case PT_UInt8:    return outer->GetUInt8((uint8_t *)v);
            case PT_Int16:    return outer->GetInt16((int16_t *)v);
            case PT_UInt16:   return outer->GetUInt16((uint16_t *)v);
            case PT_Int32:    return outer->GetInt32((int32_t *)v);
            case PT_UInt32:   return outer->GetUInt32((uint32_t *)v);
            case PT_Int64:    return outer->GetInt64((int64_t *)v);
            case PT_UInt64:   return outer->GetUInt64((uint64_t *)v);
            case PT_Single:   return outer->GetSingle((float *)v);
            case PT_Double:   return outer->GetDouble((double *)v);
            case PT_Char16:   return outer->GetChar16((WCHAR *)v);
            case PT_Boolean:  return outer->GetBoolean((uint8_t *)v);
            case PT_String:   return outer->GetString((HSTRING *)v);
            case PT_Guid:     return outer->GetGuid((GUID *)v);
            case PT_DateTime: return outer->GetDateTime((WinRtDateTime *)v);
            case PT_TimeSpan: return outer->GetTimeSpan((WinRtTimeSpan *)v);
            case PT_Point:    return outer->GetPoint((WinRtPoint *)v);
            case PT_Size:     return outer->GetSize((WinRtSize *)v);
            case PT_Rect:     return outer->GetRect((WinRtRect *)v);
            default:          return TYPE_E_TYPEMISMATCH_;
            }
        }
    };
    RefTearOff ref_if_;

    bool matches_ireference_iid(const GUID &id) const
    {
        switch (type_) {
        case PT_UInt8:    return id == IID_IReference_BYTE_;
        case PT_Int16:    return id == IID_IReference_INT16_;
        case PT_UInt16:   return id == IID_IReference_UINT16_;
        case PT_Int32:    return id == IID_IReference_INT32_;
        case PT_UInt32:   return id == IID_IReference_UINT32_;
        case PT_Int64:    return id == IID_IReference_INT64_;
        case PT_UInt64:   return id == IID_IReference_UINT64_;
        case PT_Single:   return id == IID_IReference_FLOAT_;
        case PT_Double:   return id == IID_IReference_DOUBLE_;
        case PT_Char16:   return id == IID_IReference_Char16_;
        case PT_Boolean:  return id == IID_IReference_boolean_;
        case PT_String:   return id == IID_IReference_HSTRING_;
        case PT_Guid:     return id == IID_IReference_GUID_;
        case PT_DateTime: return id == IID_IReference_DateTime_;
        case PT_TimeSpan: return id == IID_IReference_TimeSpan_;
        case PT_Point:    return id == IID_IReference_Point_;
        case PT_Size:     return id == IID_IReference_Size_;
        case PT_Rect:     return id == IID_IReference_Rect_;
        default:          return false;
        }
    }

    template <class T>
    HRESULT copy_pod_array(int32_t expected_type, uint32_t *out_sz, T **out_val)
    {
        if (!tt_probe_write_obj(out_sz) || !tt_probe_out_ptr((void **)out_val)) return E_POINTER;
        *out_sz = 0;
        if (type_ != expected_type) return TYPE_E_TYPEMISMATCH_;
        if (arr_count_ == 0) return S_OK;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)arr_count_, sizeof(T), &bytes)) return E_OUTOFMEMORY;
        T *dst = (T *)tt_CoTaskMemAlloc(bytes);
        if (!dst) return E_OUTOFMEMORY;
        memcpy(dst, raw_arr_.data(), bytes);
        *out_sz = arr_count_;
        *out_val = dst;
        return S_OK;
    }

    ~PropertyValueImpl()
    {
        if (hstr_) tt_hstring_delete(hstr_);
        for (HSTRING h : hstr_arr_) if (h) tt_hstring_delete(h);
        for (auto *o : obj_arr_) if (o) o->Release();
    }
public:
    explicit PropertyValueImpl(int32_t t = PT_Empty) : type_(t) { ref_if_.outer = this; }
    void set_u8(uint8_t v) { scalar_.u8 = v; }
    void set_i16(int16_t v) { scalar_.i16 = v; }
    void set_u16(uint16_t v) { scalar_.u16 = v; }
    void set_i32(int32_t v) { scalar_.i32 = v; }
    void set_u32(uint32_t v) { scalar_.u32 = v; }
    void set_i64(int64_t v) { scalar_.i64 = v; }
    void set_u64(uint64_t v) { scalar_.u64 = v; }
    void set_f32(float v) { scalar_.f32 = v; }
    void set_f64(double v) { scalar_.f64 = v; }
    void set_ch16(WCHAR v) { scalar_.ch16 = v; }
    void set_bool(uint8_t v) { scalar_.b = v ? 1 : 0; }
    HRESULT set_hstr(HSTRING h)
    {
        if (hstr_) { tt_hstring_delete(hstr_); hstr_ = nullptr; }
        if (!h) return S_OK;
        std::u16string tmp;
        if (!read_hstring_u16(h, tmp)) return E_INVALIDARG;
        return dup_hstring_out(h, &hstr_);
    }
    void set_guid(GUID g) { scalar_.guid = g; }
    void set_dt(WinRtDateTime v) { scalar_.dt = v; }
    void set_ts(WinRtTimeSpan v) { scalar_.ts = v; }
    void set_pt(WinRtPoint v) { scalar_.pt = v; }
    void set_sz(WinRtSize v) { scalar_.sz = v; }
    void set_rc(WinRtRect v) { scalar_.rc = v; }

    template <class T>
    HRESULT set_pod_array(uint32_t count, const T *src)
    {
        if (count == 0) { arr_count_ = 0; return S_OK; }
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)count, sizeof(T), &bytes) || bytes > 64u * 1024u * 1024u) return E_OUTOFMEMORY;
        if (!src || !tt_mem_readable(src, bytes)) return E_POINTER;
        raw_arr_.assign((const uint8_t *)src, (const uint8_t *)src + bytes);
        arr_count_ = count;
        return S_OK;
    }
    HRESULT set_str_array(uint32_t count, const HSTRING *src)
    {
        if (count == 0) { arr_count_ = 0; return S_OK; }
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)count, sizeof(HSTRING), &bytes) || count > 1000000u) return E_OUTOFMEMORY;
        if (!src || !tt_mem_readable(src, bytes)) return E_POINTER;
        hstr_arr_.reserve(count);
        size_t total_bytes = 0;
        for (uint32_t i = 0; i < count; ++i) {
            std::u16string s;
            if (!read_hstring_u16(src[i], s)) return E_INVALIDARG;
            size_t sb = 0;
            if (!tt::checked_mul(s.size(), sizeof(char16_t), &sb) || !tt::checked_add(total_bytes, sb, &total_bytes) || total_bytes > kMaxWinRtBytes)
                return E_OUTOFMEMORY;
            HSTRING dup = nullptr;
            HRESULT hr = dup_hstring_out(src[i], &dup);
            if (hr < 0) return hr;
            hstr_arr_.push_back(dup);
        }
        arr_count_ = count;
        return S_OK;
    }
    HRESULT set_obj_array(uint32_t count, tt::IInspectable *const *src)
    {
        if (count == 0) { arr_count_ = 0; return S_OK; }
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)count, sizeof(void *), &bytes) || count > 1000000u) return E_OUTOFMEMORY;
        if (!src || !tt_mem_readable(src, bytes)) return E_POINTER;
        for (uint32_t i = 0; i < count; ++i) {
            if (src[i] && !tt_probe_com_iface(src[i], 3)) return E_INVALIDARG;
        }
        obj_arr_.reserve(count);
        for (uint32_t i = 0; i < count; ++i) {
            if (src[i]) src[i]->AddRef();
            obj_arr_.push_back(src[i]);
        }
        arr_count_ = count;
        return S_OK;
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IPropertyValue_) {
            AddRef(); *ppv = static_cast<IPropertyValue_ *>(this); return S_OK;
        }
        if (matches_ireference_iid(id)) {
            AddRef(); *ppv = static_cast<IReferenceRaw_ *>(&ref_if_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IPropertyValue_ }); }
    static const char16_t *runtime_class_name_for_type(int32_t t)
    {
        switch (t) {
        case PT_UInt8:            return u"Windows.Foundation.IReference`1<UInt8>";
        case PT_Int16:            return u"Windows.Foundation.IReference`1<Int16>";
        case PT_UInt16:           return u"Windows.Foundation.IReference`1<UInt16>";
        case PT_Int32:            return u"Windows.Foundation.IReference`1<Int32>";
        case PT_UInt32:           return u"Windows.Foundation.IReference`1<UInt32>";
        case PT_Int64:            return u"Windows.Foundation.IReference`1<Int64>";
        case PT_UInt64:           return u"Windows.Foundation.IReference`1<UInt64>";
        case PT_Single:           return u"Windows.Foundation.IReference`1<Single>";
        case PT_Double:           return u"Windows.Foundation.IReference`1<Double>";
        case PT_Char16:           return u"Windows.Foundation.IReference`1<Char16>";
        case PT_Boolean:          return u"Windows.Foundation.IReference`1<Boolean>";
        case PT_String:           return u"Windows.Foundation.IReference`1<String>";
        case PT_Guid:             return u"Windows.Foundation.IReference`1<Guid>";
        case PT_DateTime:         return u"Windows.Foundation.IReference`1<Windows.Foundation.DateTime>";
        case PT_TimeSpan:         return u"Windows.Foundation.IReference`1<Windows.Foundation.TimeSpan>";
        case PT_Point:            return u"Windows.Foundation.IReference`1<Windows.Foundation.Point>";
        case PT_Size:             return u"Windows.Foundation.IReference`1<Windows.Foundation.Size>";
        case PT_Rect:             return u"Windows.Foundation.IReference`1<Windows.Foundation.Rect>";
        case PT_UInt8Array:       return u"Windows.Foundation.IReferenceArray`1<UInt8>";
        case PT_Int16Array:       return u"Windows.Foundation.IReferenceArray`1<Int16>";
        case PT_UInt16Array:      return u"Windows.Foundation.IReferenceArray`1<UInt16>";
        case PT_Int32Array:       return u"Windows.Foundation.IReferenceArray`1<Int32>";
        case PT_UInt32Array:      return u"Windows.Foundation.IReferenceArray`1<UInt32>";
        case PT_Int64Array:       return u"Windows.Foundation.IReferenceArray`1<Int64>";
        case PT_UInt64Array:      return u"Windows.Foundation.IReferenceArray`1<UInt64>";
        case PT_SingleArray:      return u"Windows.Foundation.IReferenceArray`1<Single>";
        case PT_DoubleArray:      return u"Windows.Foundation.IReferenceArray`1<Double>";
        case PT_Char16Array:      return u"Windows.Foundation.IReferenceArray`1<Char16>";
        case PT_BooleanArray:     return u"Windows.Foundation.IReferenceArray`1<Boolean>";
        case PT_StringArray:      return u"Windows.Foundation.IReferenceArray`1<String>";
        case PT_InspectableArray: return u"Windows.Foundation.IReferenceArray`1<Object>";
        case PT_GuidArray:        return u"Windows.Foundation.IReferenceArray`1<Guid>";
        case PT_DateTimeArray:    return u"Windows.Foundation.IReferenceArray`1<Windows.Foundation.DateTime>";
        case PT_TimeSpanArray:    return u"Windows.Foundation.IReferenceArray`1<Windows.Foundation.TimeSpan>";
        case PT_PointArray:       return u"Windows.Foundation.IReferenceArray`1<Windows.Foundation.Point>";
        case PT_SizeArray:        return u"Windows.Foundation.IReferenceArray`1<Windows.Foundation.Size>";
        case PT_RectArray:        return u"Windows.Foundation.IReferenceArray`1<Windows.Foundation.Rect>";
        default:                  return u"Windows.Foundation.PropertyValue";
        }
    }

    bool read_numeric_as_double(double *out) const
    {
        switch (type_) {
        case PT_UInt8:  *out = (double)scalar_.u8;  return true;
        case PT_Int16:  *out = (double)scalar_.i16; return true;
        case PT_UInt16: *out = (double)scalar_.u16; return true;
        case PT_Int32:  *out = (double)scalar_.i32; return true;
        case PT_UInt32: *out = (double)scalar_.u32; return true;
        case PT_Int64:  *out = (double)scalar_.i64; return true;
        case PT_UInt64: *out = (double)scalar_.u64; return true;
        case PT_Single: *out = (double)scalar_.f32; return true;
        case PT_Double: *out = scalar_.f64;         return true;
        default:        return false;
        }
    }

    template <class IntT>
    HRESULT convert_numeric_int(IntT *v, int64_t lo, uint64_t hi, bool is_signed) const
    {
        *v = 0;
        if (type_ == PT_Int64) {
            if (!is_signed && scalar_.i64 < 0) return TYPE_E_TYPEMISMATCH_;
            if (is_signed && (scalar_.i64 < lo || (scalar_.i64 > 0 && (uint64_t)scalar_.i64 > hi))) return TYPE_E_TYPEMISMATCH_;
            if (!is_signed && (uint64_t)scalar_.i64 > hi) return TYPE_E_TYPEMISMATCH_;
            *v = (IntT)scalar_.i64;
            return S_OK;
        }
        if (type_ == PT_UInt64) {
            if (scalar_.u64 > hi) return TYPE_E_TYPEMISMATCH_;
            *v = (IntT)scalar_.u64;
            return S_OK;
        }
        double d = 0.0;
        if (!read_numeric_as_double(&d)) return TYPE_E_TYPEMISMATCH_;
        if (std::isnan(d) || std::isinf(d) || d != std::trunc(d)) return TYPE_E_TYPEMISMATCH_;
        if (is_signed) {
            if constexpr (sizeof(IntT) == 8) {
                if (d < -9223372036854775808.0 || d >= 9223372036854775808.0) return TYPE_E_TYPEMISMATCH_;
            } else {
                if (d < (double)lo || d > (double)hi) return TYPE_E_TYPEMISMATCH_;
            }
            *v = (IntT)(int64_t)d;
        } else {
            if constexpr (sizeof(IntT) == 8) {
                if (d < 0.0 || d >= 18446744073709551616.0) return TYPE_E_TYPEMISMATCH_;
            } else {
                if (d < 0.0 || d > (double)hi) return TYPE_E_TYPEMISMATCH_;
            }
            *v = (IntT)(uint64_t)d;
        }
        return S_OK;
    }

    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(runtime_class_name_for_type(type_), n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }

    HRESULT WINAPI get_Type(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = type_; return S_OK; }
    HRESULT WINAPI get_IsNumericScalar(uint8_t *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = 0; /* Windows IPropertyValue::get_IsNumericScalar returns FALSE for all built-in types */
        return S_OK;
    }
    HRESULT WINAPI GetUInt8(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; if (type_ == PT_UInt8) { *v = scalar_.u8; return S_OK; } return convert_numeric_int(v, 0, 255u, false); }
    HRESULT WINAPI GetInt16(int16_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; if (type_ == PT_Int16) { *v = scalar_.i16; return S_OK; } return convert_numeric_int(v, -32768, 32767u, true); }
    HRESULT WINAPI GetUInt16(uint16_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; if (type_ == PT_UInt16) { *v = scalar_.u16; return S_OK; } return convert_numeric_int(v, 0, 65535u, false); }
    HRESULT WINAPI GetInt32(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; if (type_ == PT_Int32) { *v = scalar_.i32; return S_OK; } return convert_numeric_int(v, -2147483648LL, 2147483647u, true); }
    HRESULT WINAPI GetUInt32(uint32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; if (type_ == PT_UInt32) { *v = scalar_.u32; return S_OK; } return convert_numeric_int(v, 0, 0xFFFFFFFFu, false); }
    HRESULT WINAPI GetInt64(int64_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; if (type_ == PT_Int64) { *v = scalar_.i64; return S_OK; } return convert_numeric_int(v, INT64_MIN, (uint64_t)INT64_MAX, true); }
    HRESULT WINAPI GetUInt64(uint64_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; if (type_ == PT_UInt64) { *v = scalar_.u64; return S_OK; } return convert_numeric_int(v, 0, UINT64_MAX, false); }
    HRESULT WINAPI GetSingle(float *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0.0f; if (type_ == PT_Single) { *v = scalar_.f32; return S_OK; } double d = 0.0; if (!read_numeric_as_double(&d)) return TYPE_E_TYPEMISMATCH_; *v = (float)d; return S_OK; }
    HRESULT WINAPI GetDouble(double *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0.0; if (type_ == PT_Double) { *v = scalar_.f64; return S_OK; } double d = 0.0; if (!read_numeric_as_double(&d)) return TYPE_E_TYPEMISMATCH_; *v = d; return S_OK; }
    HRESULT WINAPI GetChar16(WCHAR *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; if (type_ != PT_Char16) return TYPE_E_TYPEMISMATCH_; *v = scalar_.ch16; return S_OK; }
    HRESULT WINAPI GetBoolean(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; if (type_ != PT_Boolean) return TYPE_E_TYPEMISMATCH_; *v = scalar_.b; return S_OK; }
    HRESULT WINAPI GetString(HSTRING *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = nullptr; if (type_ != PT_String) return TYPE_E_TYPEMISMATCH_; return dup_hstring_out(hstr_, v); }
    HRESULT WINAPI GetGuid(GUID *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; memset(v, 0, sizeof(*v)); if (type_ != PT_Guid) return TYPE_E_TYPEMISMATCH_; *v = scalar_.guid; return S_OK; }
    HRESULT WINAPI GetDateTime(WinRtDateTime *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; memset(v, 0, sizeof(*v)); if (type_ != PT_DateTime) return TYPE_E_TYPEMISMATCH_; *v = scalar_.dt; return S_OK; }
    HRESULT WINAPI GetTimeSpan(WinRtTimeSpan *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; memset(v, 0, sizeof(*v)); if (type_ != PT_TimeSpan) return TYPE_E_TYPEMISMATCH_; *v = scalar_.ts; return S_OK; }
    HRESULT WINAPI GetPoint(WinRtPoint *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; memset(v, 0, sizeof(*v)); if (type_ != PT_Point) return TYPE_E_TYPEMISMATCH_; *v = scalar_.pt; return S_OK; }
    HRESULT WINAPI GetSize(WinRtSize *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; memset(v, 0, sizeof(*v)); if (type_ != PT_Size) return TYPE_E_TYPEMISMATCH_; *v = scalar_.sz; return S_OK; }
    HRESULT WINAPI GetRect(WinRtRect *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; memset(v, 0, sizeof(*v)); if (type_ != PT_Rect) return TYPE_E_TYPEMISMATCH_; *v = scalar_.rc; return S_OK; }

    HRESULT WINAPI GetUInt8Array(uint32_t *sz, uint8_t **v) override { return copy_pod_array(PT_UInt8Array, sz, v); }
    HRESULT WINAPI GetInt16Array(uint32_t *sz, int16_t **v) override { return copy_pod_array(PT_Int16Array, sz, v); }
    HRESULT WINAPI GetUInt16Array(uint32_t *sz, uint16_t **v) override { return copy_pod_array(PT_UInt16Array, sz, v); }
    HRESULT WINAPI GetInt32Array(uint32_t *sz, int32_t **v) override { return copy_pod_array(PT_Int32Array, sz, v); }
    HRESULT WINAPI GetUInt32Array(uint32_t *sz, uint32_t **v) override { return copy_pod_array(PT_UInt32Array, sz, v); }
    HRESULT WINAPI GetInt64Array(uint32_t *sz, int64_t **v) override { return copy_pod_array(PT_Int64Array, sz, v); }
    HRESULT WINAPI GetUInt64Array(uint32_t *sz, uint64_t **v) override { return copy_pod_array(PT_UInt64Array, sz, v); }
    HRESULT WINAPI GetSingleArray(uint32_t *sz, float **v) override { return copy_pod_array(PT_SingleArray, sz, v); }
    HRESULT WINAPI GetDoubleArray(uint32_t *sz, double **v) override { return copy_pod_array(PT_DoubleArray, sz, v); }
    HRESULT WINAPI GetChar16Array(uint32_t *sz, WCHAR **v) override { return copy_pod_array(PT_Char16Array, sz, v); }
    HRESULT WINAPI GetBooleanArray(uint32_t *sz, uint8_t **v) override { return copy_pod_array(PT_BooleanArray, sz, v); }
    HRESULT WINAPI GetStringArray(uint32_t *sz, HSTRING **v) override
    {
        if (!tt_probe_write_obj(sz) || !tt_probe_out_ptr((void **)v)) return E_POINTER;
        *sz = 0;
        if (type_ != PT_StringArray) return TYPE_E_TYPEMISMATCH_;
        if (hstr_arr_.empty()) return S_OK;
        size_t bytes = 0;
        if (!tt::checked_mul(hstr_arr_.size(), sizeof(HSTRING), &bytes)) return E_OUTOFMEMORY;
        HSTRING *dst = (HSTRING *)tt_CoTaskMemAlloc(bytes);
        if (!dst) return E_OUTOFMEMORY;
        memset(dst, 0, bytes);
        for (size_t i = 0; i < hstr_arr_.size(); ++i) {
            HRESULT hr = dup_hstring_out(hstr_arr_[i], &dst[i]);
            if (hr < 0) {
                for (size_t j = 0; j < i; ++j) tt_hstring_delete(dst[j]);
                tt_CoTaskMemFree(dst);
                return hr;
            }
        }
        *sz = (uint32_t)hstr_arr_.size();
        *v = dst;
        return S_OK;
    }
    HRESULT WINAPI GetInspectableArray(uint32_t *sz, tt::IInspectable ***v) override
    {
        if (!tt_probe_write_obj(sz) || !tt_probe_out_ptr((void **)v)) return E_POINTER;
        *sz = 0;
        if (type_ != PT_InspectableArray) return TYPE_E_TYPEMISMATCH_;
        if (obj_arr_.empty()) return S_OK;
        size_t bytes = 0;
        if (!tt::checked_mul(obj_arr_.size(), sizeof(void *), &bytes)) return E_OUTOFMEMORY;
        auto **dst = (tt::IInspectable **)tt_CoTaskMemAlloc(bytes);
        if (!dst) return E_OUTOFMEMORY;
        memset(dst, 0, bytes);
        for (size_t i = 0; i < obj_arr_.size(); ++i) {
            dst[i] = obj_arr_[i];
            if (dst[i]) dst[i]->AddRef();
        }
        *sz = (uint32_t)obj_arr_.size();
        *v = dst;
        return S_OK;
    }
    HRESULT WINAPI GetGuidArray(uint32_t *sz, GUID **v) override { return copy_pod_array(PT_GuidArray, sz, v); }
    HRESULT WINAPI GetDateTimeArray(uint32_t *sz, WinRtDateTime **v) override { return copy_pod_array(PT_DateTimeArray, sz, v); }
    HRESULT WINAPI GetTimeSpanArray(uint32_t *sz, WinRtTimeSpan **v) override { return copy_pod_array(PT_TimeSpanArray, sz, v); }
    HRESULT WINAPI GetPointArray(uint32_t *sz, WinRtPoint **v) override { return copy_pod_array(PT_PointArray, sz, v); }
    HRESULT WINAPI GetSizeArray(uint32_t *sz, WinRtSize **v) override { return copy_pod_array(PT_SizeArray, sz, v); }
    HRESULT WINAPI GetRectArray(uint32_t *sz, WinRtRect **v) override { return copy_pod_array(PT_RectArray, sz, v); }
};

class PropertyValueFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct StaticsTearOff final : IPropertyValueStatics_ {
        PropertyValueFactory *outer;
        template <class T>
        static HRESULT make_pod_arr(int32_t pt, uint32_t sz, const T *val, tt::IInspectable **pv)
        {
            if (!tt_probe_out_ptr((void **)pv)) return E_POINTER;
            auto *obj = new (std::nothrow) PropertyValueImpl(pt);
            if (!obj) return E_OUTOFMEMORY;
            HRESULT hr = obj->set_pod_array(sz, val);
            if (hr < 0) { obj->Release(); return hr; }
            *pv = obj;
            return S_OK;
        }
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }

        HRESULT WINAPI CreateEmpty(tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; return S_OK; }
        HRESULT WINAPI CreateUInt8(uint8_t v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_UInt8); if (!o) return E_OUTOFMEMORY; o->set_u8(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateInt16(int16_t v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_Int16); if (!o) return E_OUTOFMEMORY; o->set_i16(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateUInt16(uint16_t v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_UInt16); if (!o) return E_OUTOFMEMORY; o->set_u16(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateInt32(int32_t v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_Int32); if (!o) return E_OUTOFMEMORY; o->set_i32(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateUInt32(uint32_t v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_UInt32); if (!o) return E_OUTOFMEMORY; o->set_u32(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateInt64(int64_t v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_Int64); if (!o) return E_OUTOFMEMORY; o->set_i64(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateUInt64(uint64_t v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_UInt64); if (!o) return E_OUTOFMEMORY; o->set_u64(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateSingle(float v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_Single); if (!o) return E_OUTOFMEMORY; o->set_f32(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateDouble(double v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_Double); if (!o) return E_OUTOFMEMORY; o->set_f64(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateChar16(WCHAR v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_Char16); if (!o) return E_OUTOFMEMORY; o->set_ch16(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateBoolean(uint8_t v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_Boolean); if (!o) return E_OUTOFMEMORY; o->set_bool(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateString(HSTRING v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_String); if (!o) return E_OUTOFMEMORY; HRESULT hr = o->set_hstr(v); if (hr < 0) { o->Release(); return hr; } *pv = o; return S_OK; }
        HRESULT WINAPI CreateInspectable(tt::IInspectable *v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; if (v && !tt_probe_com_iface(v, 3)) return E_INVALIDARG; if (v) v->AddRef(); *pv = v; return S_OK; }
        HRESULT WINAPI CreateGuid(GUID v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_Guid); if (!o) return E_OUTOFMEMORY; o->set_guid(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateDateTime(WinRtDateTime v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_DateTime); if (!o) return E_OUTOFMEMORY; o->set_dt(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateTimeSpan(WinRtTimeSpan v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_TimeSpan); if (!o) return E_OUTOFMEMORY; o->set_ts(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreatePoint(WinRtPoint v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_Point); if (!o) return E_OUTOFMEMORY; o->set_pt(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateSize(WinRtSize v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_Size); if (!o) return E_OUTOFMEMORY; o->set_sz(v); *pv = o; return S_OK; }
        HRESULT WINAPI CreateRect(WinRtRect v, tt::IInspectable **pv) override { if (!tt_probe_out_ptr((void **)pv)) return E_POINTER; auto *o = new (std::nothrow) PropertyValueImpl(PT_Rect); if (!o) return E_OUTOFMEMORY; o->set_rc(v); *pv = o; return S_OK; }

        HRESULT WINAPI CreateUInt8Array(uint32_t sz, const uint8_t *v, tt::IInspectable **pv) override { return make_pod_arr(PT_UInt8Array, sz, v, pv); }
        HRESULT WINAPI CreateInt16Array(uint32_t sz, const int16_t *v, tt::IInspectable **pv) override { return make_pod_arr(PT_Int16Array, sz, v, pv); }
        HRESULT WINAPI CreateUInt16Array(uint32_t sz, const uint16_t *v, tt::IInspectable **pv) override { return make_pod_arr(PT_UInt16Array, sz, v, pv); }
        HRESULT WINAPI CreateInt32Array(uint32_t sz, const int32_t *v, tt::IInspectable **pv) override { return make_pod_arr(PT_Int32Array, sz, v, pv); }
        HRESULT WINAPI CreateUInt32Array(uint32_t sz, const uint32_t *v, tt::IInspectable **pv) override { return make_pod_arr(PT_UInt32Array, sz, v, pv); }
        HRESULT WINAPI CreateInt64Array(uint32_t sz, const int64_t *v, tt::IInspectable **pv) override { return make_pod_arr(PT_Int64Array, sz, v, pv); }
        HRESULT WINAPI CreateUInt64Array(uint32_t sz, const uint64_t *v, tt::IInspectable **pv) override { return make_pod_arr(PT_UInt64Array, sz, v, pv); }
        HRESULT WINAPI CreateSingleArray(uint32_t sz, const float *v, tt::IInspectable **pv) override { return make_pod_arr(PT_SingleArray, sz, v, pv); }
        HRESULT WINAPI CreateDoubleArray(uint32_t sz, const double *v, tt::IInspectable **pv) override { return make_pod_arr(PT_DoubleArray, sz, v, pv); }
        HRESULT WINAPI CreateChar16Array(uint32_t sz, const WCHAR *v, tt::IInspectable **pv) override { return make_pod_arr(PT_Char16Array, sz, v, pv); }
        HRESULT WINAPI CreateBooleanArray(uint32_t sz, const uint8_t *v, tt::IInspectable **pv) override { return make_pod_arr(PT_BooleanArray, sz, v, pv); }
        HRESULT WINAPI CreateStringArray(uint32_t sz, const HSTRING *v, tt::IInspectable **pv) override
        {
            if (!tt_probe_out_ptr((void **)pv)) return E_POINTER;
            auto *o = new (std::nothrow) PropertyValueImpl(PT_StringArray);
            if (!o) return E_OUTOFMEMORY;
            HRESULT hr = o->set_str_array(sz, v);
            if (hr < 0) { o->Release(); return hr; }
            *pv = o;
            return S_OK;
        }
        HRESULT WINAPI CreateInspectableArray(uint32_t sz, tt::IInspectable *const *v, tt::IInspectable **pv) override
        {
            if (!tt_probe_out_ptr((void **)pv)) return E_POINTER;
            auto *o = new (std::nothrow) PropertyValueImpl(PT_InspectableArray);
            if (!o) return E_OUTOFMEMORY;
            HRESULT hr = o->set_obj_array(sz, v);
            if (hr < 0) { o->Release(); return hr; }
            *pv = o;
            return S_OK;
        }
        HRESULT WINAPI CreateGuidArray(uint32_t sz, const GUID *v, tt::IInspectable **pv) override { return make_pod_arr(PT_GuidArray, sz, v, pv); }
        HRESULT WINAPI CreateDateTimeArray(uint32_t sz, const WinRtDateTime *v, tt::IInspectable **pv) override { return make_pod_arr(PT_DateTimeArray, sz, v, pv); }
        HRESULT WINAPI CreateTimeSpanArray(uint32_t sz, const WinRtTimeSpan *v, tt::IInspectable **pv) override { return make_pod_arr(PT_TimeSpanArray, sz, v, pv); }
        HRESULT WINAPI CreatePointArray(uint32_t sz, const WinRtPoint *v, tt::IInspectable **pv) override { return make_pod_arr(PT_PointArray, sz, v, pv); }
        HRESULT WINAPI CreateSizeArray(uint32_t sz, const WinRtSize *v, tt::IInspectable **pv) override { return make_pod_arr(PT_SizeArray, sz, v, pv); }
        HRESULT WINAPI CreateRectArray(uint32_t sz, const WinRtRect *v, tt::IInspectable **pv) override { return make_pod_arr(PT_RectArray, sz, v, pv); }
    };
    StaticsTearOff statics_;
    ~PropertyValueFactory() = default;
public:
    PropertyValueFactory() { statics_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IPropertyValueStatics_) {
            AddRef(); *ppv = static_cast<IPropertyValueStatics_ *>(&statics_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IPropertyValueStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */; return E_POINTER; }
};

/* ============================================================================
 * 2. cryptowinrt.dll WinRT classes (2):
 *    - Windows.Security.Cryptography.CryptographicBuffer
 *    - Windows.Security.Credentials.KeyCredentialManager
 * ============================================================================ */

TT_GUID(IID_ICryptographicBufferStatics_,  0x320b7e22, 0x3cb0, 0x4cdf, 0x86,0x63, 0x1d,0x28,0x91,0x00,0x65,0xeb);
TT_GUID(IID_IKeyCredentialManagerStatics_, 0x6aac468b, 0x0ef1, 0x4ce0, 0x82,0x90, 0x41,0x06,0xda,0x6a,0x63,0xb5);

struct ICryptographicBufferStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI Compare(IBuffer_ *obj1, IBuffer_ *obj2, uint8_t *isEqual) = 0;
    virtual HRESULT WINAPI GenerateRandom(uint32_t length, IBuffer_ **buffer) = 0;
    virtual HRESULT WINAPI GenerateRandomNumber(uint32_t *value) = 0;
    virtual HRESULT WINAPI CreateFromByteArray(uint32_t valueSize, const uint8_t *value, IBuffer_ **buffer) = 0;
    virtual HRESULT WINAPI CopyToByteArray(IBuffer_ *buffer, uint32_t *valueSize, uint8_t **value) = 0;
    virtual HRESULT WINAPI DecodeFromHexString(HSTRING value, IBuffer_ **buffer) = 0;
    virtual HRESULT WINAPI EncodeToHexString(IBuffer_ *buffer, HSTRING *value) = 0;
    virtual HRESULT WINAPI DecodeFromBase64String(HSTRING value, IBuffer_ **buffer) = 0;
    virtual HRESULT WINAPI EncodeToBase64String(IBuffer_ *buffer, HSTRING *value) = 0;
    virtual HRESULT WINAPI ConvertStringToBinary(HSTRING value, int32_t encoding, IBuffer_ **buffer) = 0;
    virtual HRESULT WINAPI ConvertBinaryToString(int32_t encoding, IBuffer_ *buffer, HSTRING *value) = 0;
};

class CryptographicBufferFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct StaticsTearOff final : ICryptographicBufferStatics_ {
        CryptographicBufferFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }

        HRESULT WINAPI Compare(IBuffer_ *obj1, IBuffer_ *obj2, uint8_t *isEqual) override
        {
            if (!tt_probe_write_obj(isEqual)) return E_POINTER;
            *isEqual = 0;
            std::vector<uint8_t> a, b;
            HRESULT hr = read_ibuffer_bytes(obj1, a);
            if (hr < 0) return hr;
            hr = read_ibuffer_bytes(obj2, b);
            if (hr < 0) return hr;
            if (a.size() != b.size()) { *isEqual = 0; return S_OK; }
            uint8_t diff = 0;
            for (size_t i = 0; i < a.size(); ++i) diff |= (uint8_t)(a[i] ^ b[i]);
            *isEqual = (diff == 0) ? 1 : 0;
            return S_OK;
        }
        HRESULT WINAPI GenerateRandom(uint32_t length, IBuffer_ **buffer) override
        {
            if (!tt_probe_out_ptr((void **)buffer)) return E_POINTER;
            if (length > 64u * 1024u * 1024u) return E_OUTOFMEMORY;
            auto *b = BufferImpl::make(length, nullptr, length);
            if (!b) return E_OUTOFMEMORY;
            if (length > 0 && RAND_bytes(b->bytes(), (int)length) != 1) { b->Release(); return E_FAIL; }
            *buffer = b;
            return S_OK;
        }
        HRESULT WINAPI GenerateRandomNumber(uint32_t *value) override
        {
            if (!tt_probe_write_obj(value)) return E_POINTER;
            uint32_t v = 0;
            if (RAND_bytes((unsigned char *)&v, sizeof(v)) != 1) return E_FAIL;
            *value = v;
            return S_OK;
        }
        HRESULT WINAPI CreateFromByteArray(uint32_t valueSize, const uint8_t *value, IBuffer_ **buffer) override
        {
            if (!tt_probe_out_ptr((void **)buffer)) return E_POINTER;
            if (valueSize > 64u * 1024u * 1024u) return E_OUTOFMEMORY;
            if (valueSize > 0 && (!value || !tt_mem_readable(value, valueSize))) return E_POINTER;
            auto *b = BufferImpl::make(valueSize, value, valueSize);
            if (!b) return E_OUTOFMEMORY;
            *buffer = b;
            return S_OK;
        }
        HRESULT WINAPI CopyToByteArray(IBuffer_ *buffer, uint32_t *valueSize, uint8_t **value) override
        {
            if (!tt_probe_write_obj(valueSize) || !tt_probe_out_ptr((void **)value)) return E_POINTER;
            *valueSize = 0;
            *value = nullptr;
            std::vector<uint8_t> data;
            HRESULT hr = read_ibuffer_bytes(buffer, data);
            if (hr < 0) return hr;
            if (data.empty()) return S_OK;
            uint8_t *dst = (uint8_t *)tt_CoTaskMemAlloc(data.size());
            if (!dst) return E_OUTOFMEMORY;
            memcpy(dst, data.data(), data.size());
            *valueSize = (uint32_t)data.size();
            *value = dst;
            return S_OK;
        }
        HRESULT WINAPI DecodeFromHexString(HSTRING value, IBuffer_ **buffer) override
        {
            if (!tt_probe_out_ptr((void **)buffer)) return E_POINTER;
            std::u16string s;
            if (!read_hstring_u16(value, s)) return E_INVALIDARG;
            if ((s.size() & 1u) != 0) return E_INVALIDARG;
            std::vector<uint8_t> data;
            data.reserve(s.size() / 2);
            for (size_t i = 0; i < s.size(); i += 2) {
                int hi = tt_hex_val(s[i]);
                int lo = tt_hex_val(s[i + 1]);
                if (hi < 0 || lo < 0) return E_INVALIDARG;
                data.push_back((uint8_t)((hi << 4) | lo));
            }
            auto *b = BufferImpl::make(data);
            if (!b) return E_OUTOFMEMORY;
            *buffer = b;
            return S_OK;
        }
        HRESULT WINAPI EncodeToHexString(IBuffer_ *buffer, HSTRING *value) override
        {
            if (!tt_probe_write_obj(value)) return E_POINTER;
            *value = nullptr;
            if (!buffer) return S_OK;
            std::vector<uint8_t> data;
            HRESULT hr = read_ibuffer_bytes(buffer, data);
            if (hr < 0) return hr;
            static const char16_t hex[] = u"0123456789abcdef";
            std::u16string out;
            out.reserve(data.size() * 2);
            for (uint8_t byte : data) {
                out.push_back(hex[byte >> 4]);
                out.push_back(hex[byte & 0x0F]);
            }
            return make_hstring_u16_out(out, value);
        }
        HRESULT WINAPI DecodeFromBase64String(HSTRING value, IBuffer_ **buffer) override
        {
            if (!tt_probe_out_ptr((void **)buffer)) return E_POINTER;
            std::u16string s;
            if (!read_hstring_u16(value, s)) return E_INVALIDARG;
            constexpr HRESULT NTE_BAD_DATA_ = (HRESULT)0x80090005;
            std::vector<uint8_t> data;
            if (!tt_base64_decode_u16(s.data(), s.size(), data, TT_B64_SKIP_WS)) return NTE_BAD_DATA_;
            if (data.empty()) return S_OK;   /* *buffer already NULL (Win26100) */
            auto *b = BufferImpl::make(data);
            if (!b) return E_OUTOFMEMORY;
            *buffer = b;
            return S_OK;
        }
        HRESULT WINAPI EncodeToBase64String(IBuffer_ *buffer, HSTRING *value) override
        {
            if (!tt_probe_write_obj(value)) return E_POINTER;
            *value = nullptr;
            if (!buffer) return S_OK;
            std::vector<uint8_t> data;
            HRESULT hr = read_ibuffer_bytes(buffer, data);
            if (hr < 0) return hr;
            return make_hstring_u16_out(tt_base64_encode_u16(data.data(), data.size()), value);
        }
        HRESULT WINAPI ConvertStringToBinary(HSTRING value, int32_t encoding, IBuffer_ **buffer) override
        {
            if (!tt_probe_out_ptr((void **)buffer)) return E_POINTER;
            std::u16string s;
            if (!read_hstring_u16(value, s)) return E_INVALIDARG;
            std::vector<uint8_t> data;
            if (encoding == 0 /* Utf8 */) {
                std::string utf8 = tt_u16_to_utf8(s);
                data.assign((const uint8_t *)utf8.data(), (const uint8_t *)utf8.data() + utf8.size());
            } else if (encoding == 1 /* Utf16LE */) {
                data.reserve(s.size() * 2);
                for (char16_t ch : s) {
                    data.push_back((uint8_t)(ch & 0xFF));
                    data.push_back((uint8_t)(ch >> 8));
                }
            } else if (encoding == 2 /* Utf16BE */) {
                data.reserve(s.size() * 2);
                for (char16_t ch : s) {
                    data.push_back((uint8_t)(ch >> 8));
                    data.push_back((uint8_t)(ch & 0xFF));
                }
            } else {
                return E_INVALIDARG;
            }
            auto *b = BufferImpl::make(data);
            if (!b) return E_OUTOFMEMORY;
            *buffer = b;
            return S_OK;
        }
        HRESULT WINAPI ConvertBinaryToString(int32_t encoding, IBuffer_ *buffer, HSTRING *value) override
        {
            if (!tt_probe_write_obj(value)) return E_POINTER;
            *value = nullptr;
            std::vector<uint8_t> data;
            HRESULT hr = read_ibuffer_bytes(buffer, data);
            if (hr < 0) return hr;
            std::u16string out;
            if (encoding == 0 /* Utf8 */) {
                out = tt_utf8_to_u16(data.data(), data.size());
            } else if (encoding == 1 /* Utf16LE */) {
                if ((data.size() & 1u) != 0) return E_INVALIDARG;
                out.reserve(data.size() / 2);
                for (size_t i = 0; i < data.size(); i += 2) {
                    out.push_back((char16_t)((uint16_t)data[i] | ((uint16_t)data[i + 1] << 8)));
                }
            } else if (encoding == 2 /* Utf16BE */) {
                if ((data.size() & 1u) != 0) return E_INVALIDARG;
                out.reserve(data.size() / 2);
                for (size_t i = 0; i < data.size(); i += 2) {
                    out.push_back((char16_t)(((uint16_t)data[i] << 8) | (uint16_t)data[i + 1]));
                }
            } else {
                return E_INVALIDARG;
            }
            return make_hstring_u16_out(out, value);
        }
    };
    StaticsTearOff statics_;
public:
    ~CryptographicBufferFactory() = default;
    CryptographicBufferFactory() { statics_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ICryptographicBufferStatics_) {
            AddRef(); *ppv = static_cast<ICryptographicBufferStatics_ *>(&statics_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ICryptographicBufferStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IKeyCredentialManagerStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI IsSupportedAsync(IAsyncOperation_<uint8_t> **value) = 0;
    virtual HRESULT WINAPI RenewAttestationAsync(IAsyncAction_ **operation) = 0;
    virtual HRESULT WINAPI RequestCreateAsync(HSTRING name, int32_t option, tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI OpenAsync(HSTRING name, tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI DeleteAsync(HSTRING name, IAsyncAction_ **operation) = 0;
};

class KeyCredentialManagerFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct StaticsTearOff final : IKeyCredentialManagerStatics_ {
        KeyCredentialManagerFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI IsSupportedAsync(IAsyncOperation_<uint8_t> **value) override
        {
            if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
            auto *op = new (std::nothrow) CompletedAsyncOp<uint8_t>(
                IID_IAsyncOp_Boolean, 0, S_OK, false, u"Windows.Foundation.IAsyncOperation`1<Boolean>");
            if (!op) return E_OUTOFMEMORY;
            *value = op;
            return S_OK;
        }
        HRESULT WINAPI RenewAttestationAsync(IAsyncAction_ **op) override
        {
            if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
            auto *a = new (std::nothrow) CompletedAsyncAction(S_OK);
            if (!a) return E_OUTOFMEMORY;
            *op = a;
            return S_OK;
        }
        HRESULT WINAPI RequestCreateAsync(HSTRING, int32_t, tt::IInspectable **val) override { if (!tt_probe_out_ptr((void **)val)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI OpenAsync(HSTRING, tt::IInspectable **val) override { if (!tt_probe_out_ptr((void **)val)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI DeleteAsync(HSTRING, IAsyncAction_ **op) override
        {
            if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
            auto *a = new (std::nothrow) CompletedAsyncAction(S_OK);
            if (!a) return E_OUTOFMEMORY;
            *op = a;
            return S_OK;
        }
    };
    StaticsTearOff statics_;
    ~KeyCredentialManagerFactory() = default;
public:
    KeyCredentialManagerFactory() { statics_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IKeyCredentialManagerStatics_) {
            AddRef(); *ppv = static_cast<IKeyCredentialManagerStatics_ *>(&statics_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IKeyCredentialManagerStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ============================================================================
 * 3. windows.globalization.dll WinRT classes (4):
 *    - Windows.Globalization.Language
 *    - Windows.Globalization.GeographicRegion
 *    - Windows.Globalization.ApplicationLanguages
 *    - Windows.System.UserProfile.GlobalizationPreferences
 * ============================================================================ */

TT_GUID(IID_ILanguage_,                      0xea79a752, 0xf7c2, 0x4265, 0xb1,0xbd, 0xc4,0xde,0xc4,0xe4,0xf0,0x80);
TT_GUID(IID_ILanguageFactory_,               0x9b0252ac, 0x0c27, 0x44f8, 0xb7,0x92, 0x97,0x93,0xfb,0x66,0xc6,0x3e);
TT_GUID(IID_ILanguageStatics_,               0xb23cd557, 0x0865, 0x46d4, 0x89,0xb8, 0xd5,0x9b,0xe8,0x99,0x0f,0x0d);
TT_GUID(IID_ILanguageStatics2_,              0x30199f6e, 0x914b, 0x4b2a, 0x9d,0x6e, 0xe3,0xb0,0xe2,0x7d,0xbe,0x4f);
TT_GUID(IID_IGeographicRegion_,              0x01e9a621, 0x4a64, 0x4ed9, 0x95,0x4f, 0x9e,0xde,0xb0,0x7b,0xd9,0x03);
TT_GUID(IID_IGeographicRegionFactory_,       0x53425270, 0x77b4, 0x426b, 0x85,0x9f, 0x81,0xe1,0x9d,0x51,0x25,0x46);
TT_GUID(IID_IGeographicRegionStatics_,       0x29e28974, 0x7ad9, 0x4ef4, 0x87,0x99, 0xb3,0xb4,0x4f,0xad,0xec,0x08);
TT_GUID(IID_IApplicationLanguagesStatics_,   0x75b40847, 0x0a4c, 0x4a92, 0x95,0x65, 0xfd,0x63,0xc9,0x5f,0x7a,0xed);
TT_GUID(IID_IApplicationLanguagesStatics2_,  0x1df0de4f, 0x072b, 0x4d7b, 0x8f,0x06, 0xcb,0x2d,0xb4,0x0f,0x2b,0xb5);
TT_GUID(IID_IGlobalizationPreferencesStatics_, 0x01bf4326, 0xed37, 0x4e96, 0xb0,0xe9, 0xc1,0x34,0x0d,0x1e,0xa1,0x58);

struct ILanguage_ : tt::IInspectable {
    virtual HRESULT WINAPI get_LanguageTag(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_DisplayName(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_NativeName(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_Script(HSTRING *value) = 0;
};

struct ILanguageFactory_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateLanguage(HSTRING tag, ILanguage_ **value) = 0;
};

struct ILanguageStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI IsWellFormed(HSTRING tag, uint8_t *result) = 0;
    virtual HRESULT WINAPI get_CurrentInputMethodLanguageTag(HSTRING *value) = 0;
};

struct ILanguageStatics2_ : tt::IInspectable {
    virtual HRESULT WINAPI TrySetInputMethodLanguageTag(HSTRING tag, uint8_t *result) = 0;
};

static bool is_well_formed_bcp47(const std::u16string &tag)
{
    if (tag.empty() || tag.size() > 85) return false;
    size_t i = 0;
    size_t primary_len = 0;
    while (i < tag.size() && tag[i] != u'-') {
        char16_t c = tag[i++];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) return false;
        primary_len++;
    }
    if (primary_len < 2 || primary_len > 8) return false;
    while (i < tag.size()) {
        if (tag[i] != u'-') return false;
        i++;
        size_t sub_len = 0;
        while (i < tag.size() && tag[i] != u'-') {
            char16_t c = tag[i++];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return false;
            sub_len++;
        }
        if (sub_len == 0 || sub_len > 8) return false;
    }
    return true;
}

TT_GUID(IID_ILanguage2_, 0x6a47e5b5, 0xd94d, 0x4886, 0xa4,0x04, 0xa5,0xa5,0xb9,0xd5,0xb4,0x94);
struct ILanguage2_ : tt::IInspectable {
    virtual HRESULT WINAPI get_LayoutDirection(int32_t *v) = 0;
};

class LanguageImpl final : public ILanguage_ {
    LONG refs_ = 1;
    std::u16string tag_;
    std::u16string display_;
    std::u16string native_;
    std::u16string script_;
    int32_t layout_dir_ = 0; /* 0=Ltr, 1=Rtl */
    struct Lang2TearOff final : ILanguage2_ {
        LanguageImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_LayoutDirection(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = outer->layout_dir_; return S_OK; }
    };
    Lang2TearOff lang2_;
    ~LanguageImpl() = default;
public:
    explicit LanguageImpl(const std::u16string &tag) : tag_(tag)
    {
        lang2_.outer = this;
        std::string u8 = tt_u16_to_utf8(tag);
        std::string lo = u8;
        for (char &c : lo) c = (char)tolower((unsigned char)c);
        std::string primary = lo.substr(0, lo.find('-'));
        if (primary == "ar" || primary == "he" || primary == "iw" || primary == "fa" ||
            primary == "ur" || primary == "yi" || primary == "ps" || primary == "sd" ||
            primary == "syr" || primary == "dv" || primary == "ug")
            layout_dir_ = 1; /* LanguageLayoutDirection_Rtl */
        if (lo == "en-us" || lo == "en") {
            display_ = u"English (United States)";
            native_ = u"English (United States)";
            script_ = u"Latn";
        } else if (lo == "en-gb") {
            display_ = u"English (United Kingdom)";
            native_ = u"English (United Kingdom)";
            script_ = u"Latn";
        } else if (lo == "de-de" || lo == "de") {
            display_ = u"German (Germany)";
            native_ = u"Deutsch (Deutschland)";
            script_ = u"Latn";
        } else if (lo == "fr-fr" || lo == "fr") {
            display_ = u"French (France)";
            native_ = u"fran\u00e7ais (France)";
            script_ = u"Latn";
        } else if (lo == "ja-jp" || lo == "ja") {
            display_ = u"Japanese (Japan)";
            native_ = u"\u65e5\u672c\u8a9e (\u65e5\u672c)";
            script_ = u"Jpan";
        } else if (lo == "zh-cn" || lo == "zh-hans" || lo == "zh-hans-cn") {
            display_ = u"Chinese (Simplified, China)";
            native_ = u"\u4e2d\u6587(\u4e2d\u56fd)";
            script_ = u"Hans";
        } else {
            display_ = tag_;
            native_ = tag_;
            script_ = u"Latn";
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_ILanguage_) {
            AddRef(); *ppv = static_cast<ILanguage_ *>(this); return S_OK;
        }
        if (id == IID_ILanguage2_) {
            AddRef(); *ppv = static_cast<ILanguage2_ *>(&lang2_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ILanguage_, &IID_ILanguage2_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Globalization.Language", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_LanguageTag(HSTRING *v) override { return make_hstring_u16_out(tag_, v); }
    HRESULT WINAPI get_DisplayName(HSTRING *v) override { return make_hstring_u16_out(display_, v); }
    HRESULT WINAPI get_NativeName(HSTRING *v) override { return make_hstring_u16_out(native_, v); }
    HRESULT WINAPI get_Script(HSTRING *v) override { return make_hstring_u16_out(script_, v); }
};

class LanguageFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct FactoryTearOff final : ILanguageFactory_ {
        LanguageFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CreateLanguage(HSTRING tag, ILanguage_ **value) override
        {
            if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
            std::u16string s;
            if (!read_hstring_u16(tag, s) || !is_well_formed_bcp47(s)) return E_INVALIDARG;
            auto get_loc = lookup_api<int (WINAPI *)(const WCHAR *, DWORD, WCHAR *, int)>("kernel32", "GetLocaleInfoEx");
            if (get_loc) {
                WCHAR norm[85] = {};
                if (get_loc((const WCHAR *)s.c_str(), 0x0000005Cu /* LOCALE_SNAME */, norm, 85) <= 0)
                    return E_INVALIDARG;
                s.assign((const char16_t *)norm);
            }
            auto *obj = new (std::nothrow) LanguageImpl(s);
            if (!obj) return E_OUTOFMEMORY;
            *value = obj;
            return S_OK;
        }
    };
    struct StaticsTearOff final : ILanguageStatics_ {
        LanguageFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI IsWellFormed(HSTRING tag, uint8_t *result) override
        {
            if (!tt_probe_write_obj(result)) return E_POINTER;
            std::u16string s;
            if (!read_hstring_u16(tag, s)) return E_INVALIDARG;
            *result = is_well_formed_bcp47(s) ? 1 : 0;
            return S_OK;
        }
        HRESULT WINAPI get_CurrentInputMethodLanguageTag(HSTRING *value) override
        {
            return make_hstring_out(u"en-US", value);
        }
    };
    struct Statics2TearOff final : ILanguageStatics2_ {
        LanguageFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI TrySetInputMethodLanguageTag(HSTRING tag, uint8_t *result) override
        {
            if (!tt_probe_write_obj(result)) return E_POINTER;
            std::u16string s;
            if (!read_hstring_u16(tag, s)) return E_INVALIDARG;
            *result = is_well_formed_bcp47(s) ? 1 : 0;
            return S_OK;
        }
    };
    FactoryTearOff factory_;
    StaticsTearOff statics_;
    Statics2TearOff statics2_;
public:
    ~LanguageFactory() = default;
    LanguageFactory() { factory_.outer = this; statics_.outer = this; statics2_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ILanguageFactory_) { AddRef(); *ppv = static_cast<ILanguageFactory_ *>(&factory_); return S_OK; }
        if (id == IID_ILanguageStatics_) { AddRef(); *ppv = static_cast<ILanguageStatics_ *>(&statics_); return S_OK; }
        if (id == IID_ILanguageStatics2_) { AddRef(); *ppv = static_cast<ILanguageStatics2_ *>(&statics2_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ILanguageFactory_, &IID_ILanguageStatics_, &IID_ILanguageStatics2_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IGeographicRegion_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Code(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_CodeTwoLetter(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_CodeThreeLetter(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_CodeThreeDigit(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_DisplayName(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_NativeName(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_CurrenciesInUse(IVectorView_<HSTRING> **value) = 0;
};

struct IGeographicRegionFactory_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateGeographicRegion(HSTRING code, IGeographicRegion_ **result) = 0;
};

struct IGeographicRegionStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI IsSupported(HSTRING code, uint8_t *result) = 0;
};

struct RegionEntry {
    const char *two;
    const char *three;
    const char *digits;
    const char16_t *display;
    const char16_t *native;
    const char16_t *currency;
};

static const RegionEntry kRegions[] = {
    { "US", "USA", "840", u"United States",  u"United States",  u"USD" },
    { "GB", "GBR", "826", u"United Kingdom", u"United Kingdom", u"GBP" },
    { "DE", "DEU", "276", u"Germany",        u"Deutschland",    u"EUR" },
    { "FR", "FRA", "250", u"France",         u"France",         u"EUR" },
    { "JP", "JPN", "392", u"Japan",          u"\u65e5\u672c",   u"JPY" },
    { "CA", "CAN", "124", u"Canada",         u"Canada",         u"CAD" },
    { "AU", "AUS", "036", u"Australia",      u"Australia",      u"AUD" },
    { "CN", "CHN", "156", u"China",          u"\u4e2d\u56fd",   u"CNY" },
};

static const RegionEntry *find_region(const std::string &code_in)
{
    std::string up = code_in;
    for (char &c : up) c = (char)toupper((unsigned char)c);
    for (const auto &r : kRegions) {
        if (up == r.two || up == r.three || up == r.digits) return &r;
    }
    return nullptr;
}

class GeographicRegionImpl final : public IGeographicRegion_ {
    LONG refs_ = 1;
    std::u16string code_, two_, three_, digits_, display_, native_, currency_;
    ~GeographicRegionImpl() = default;
public:
    explicit GeographicRegionImpl(const std::string &code = "US")
    {
        const RegionEntry *r = find_region(code);
        if (!r) r = &kRegions[0];
        for (const char *p = r->two; *p; ++p) { code_.push_back((char16_t)*p); two_.push_back((char16_t)*p); }
        for (const char *p = r->three; *p; ++p) three_.push_back((char16_t)*p);
        for (const char *p = r->digits; *p; ++p) digits_.push_back((char16_t)*p);
        display_ = r->display;
        native_ = r->native;
        currency_ = r->currency;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IGeographicRegion_) {
            AddRef(); *ppv = static_cast<IGeographicRegion_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IGeographicRegion_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Globalization.GeographicRegion", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Code(HSTRING *v) override { return make_hstring_u16_out(code_, v); }
    HRESULT WINAPI get_CodeTwoLetter(HSTRING *v) override { return make_hstring_u16_out(two_, v); }
    HRESULT WINAPI get_CodeThreeLetter(HSTRING *v) override { return make_hstring_u16_out(three_, v); }
    HRESULT WINAPI get_CodeThreeDigit(HSTRING *v) override { return make_hstring_u16_out(digits_, v); }
    HRESULT WINAPI get_DisplayName(HSTRING *v) override { return make_hstring_u16_out(display_, v); }
    HRESULT WINAPI get_NativeName(HSTRING *v) override { return make_hstring_u16_out(native_, v); }
    HRESULT WINAPI get_CurrenciesInUse(IVectorView_<HSTRING> **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        auto *vec = new (std::nothrow) StringVectorView({ currency_ });
        if (!vec) return E_OUTOFMEMORY;
        *v = vec;
        return S_OK;
    }
};

class GeographicRegionFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct FactoryTearOff final : IGeographicRegionFactory_ {
        GeographicRegionFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CreateGeographicRegion(HSTRING code, IGeographicRegion_ **result) override
        {
            if (!tt_probe_out_ptr((void **)result)) return E_POINTER;
            std::u16string s;
            if (!read_hstring_u16(code, s)) return E_INVALIDARG;
            std::string u8 = tt_u16_to_utf8(s);
            if (u8.empty() || !find_region(u8)) return E_INVALIDARG;
            auto *obj = new (std::nothrow) GeographicRegionImpl(u8);
            if (!obj) return E_OUTOFMEMORY;
            *result = obj;
            return S_OK;
        }
    };
    struct StaticsTearOff final : IGeographicRegionStatics_ {
        GeographicRegionFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI IsSupported(HSTRING code, uint8_t *result) override
        {
            if (!tt_probe_write_obj(result)) return E_POINTER;
            std::u16string s;
            if (!read_hstring_u16(code, s)) return E_INVALIDARG;
            *result = find_region(tt_u16_to_utf8(s)) ? 1 : 0;
            return S_OK;
        }
    };
    FactoryTearOff factory_;
    StaticsTearOff statics_;
public:
    ~GeographicRegionFactory() = default;
    GeographicRegionFactory() { factory_.outer = this; statics_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IGeographicRegionFactory_) { AddRef(); *ppv = static_cast<IGeographicRegionFactory_ *>(&factory_); return S_OK; }
        if (id == IID_IGeographicRegionStatics_) { AddRef(); *ppv = static_cast<IGeographicRegionStatics_ *>(&statics_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IGeographicRegionFactory_, &IID_IGeographicRegionStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        auto *obj = new (std::nothrow) GeographicRegionImpl("US");
        if (!obj) return E_OUTOFMEMORY;
        *out = obj;
        return S_OK;
    }
};

struct IApplicationLanguagesStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_PrimaryLanguageOverride(HSTRING *value) = 0;
    virtual HRESULT WINAPI put_PrimaryLanguageOverride(HSTRING value) = 0;
    virtual HRESULT WINAPI get_Languages(IVectorView_<HSTRING> **value) = 0;
    virtual HRESULT WINAPI get_ManifestLanguages(IVectorView_<HSTRING> **value) = 0;
};

struct IApplicationLanguagesStatics2_ : tt::IInspectable {
    virtual HRESULT WINAPI GetLanguagesForUser(tt::IInspectable *user, IVectorView_<HSTRING> **value) = 0;
};

static pthread_mutex_t g_app_lang_mu = PTHREAD_MUTEX_INITIALIZER;
static std::u16string g_app_lang_override;

class ApplicationLanguagesFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct StaticsTearOff final : IApplicationLanguagesStatics_ {
        ApplicationLanguagesFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_PrimaryLanguageOverride(HSTRING *value) override
        {
            std::u16string copy;
            { tt::ScopedLock l(g_app_lang_mu); copy = g_app_lang_override; }
            return make_hstring_u16_out(copy, value);
        }
        HRESULT WINAPI put_PrimaryLanguageOverride(HSTRING value) override
        {
            std::u16string s;
            if (!read_hstring_u16(value, s)) return E_INVALIDARG;
            if (!s.empty() && !is_well_formed_bcp47(s)) return E_INVALIDARG;
            tt::ScopedLock l(g_app_lang_mu);
            g_app_lang_override = std::move(s);
            return S_OK;
        }
        HRESULT WINAPI get_Languages(IVectorView_<HSTRING> **value) override
        {
            if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
            std::vector<std::u16string> langs;
            {
                tt::ScopedLock l(g_app_lang_mu);
                if (!g_app_lang_override.empty()) langs.push_back(g_app_lang_override);
            }
            if (langs.empty() || langs[0] != u"en-US") langs.push_back(u"en-US");
            auto *vec = new (std::nothrow) StringVectorView(std::move(langs));
            if (!vec) return E_OUTOFMEMORY;
            *value = vec;
            return S_OK;
        }
        HRESULT WINAPI get_ManifestLanguages(IVectorView_<HSTRING> **value) override
        {
            if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
            auto *vec = new (std::nothrow) StringVectorView({ u"en-US" });
            if (!vec) return E_OUTOFMEMORY;
            *value = vec;
            return S_OK;
        }
    };
    struct Statics2TearOff final : IApplicationLanguagesStatics2_ {
        ApplicationLanguagesFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetLanguagesForUser(tt::IInspectable *, IVectorView_<HSTRING> **value) override
        {
            return outer->statics_.get_Languages(value);
        }
    };
    StaticsTearOff statics_;
    Statics2TearOff statics2_;
public:
    ~ApplicationLanguagesFactory() = default;
    ApplicationLanguagesFactory() { statics_.outer = this; statics2_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IApplicationLanguagesStatics_) { AddRef(); *ppv = static_cast<IApplicationLanguagesStatics_ *>(&statics_); return S_OK; }
        if (id == IID_IApplicationLanguagesStatics2_) { AddRef(); *ppv = static_cast<IApplicationLanguagesStatics2_ *>(&statics2_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IApplicationLanguagesStatics_, &IID_IApplicationLanguagesStatics2_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IGlobalizationPreferencesStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Calendars(IVectorView_<HSTRING> **value) = 0;
    virtual HRESULT WINAPI get_Clocks(IVectorView_<HSTRING> **value) = 0;
    virtual HRESULT WINAPI get_Currencies(IVectorView_<HSTRING> **value) = 0;
    virtual HRESULT WINAPI get_Languages(IVectorView_<HSTRING> **value) = 0;
    virtual HRESULT WINAPI get_HomeGeographicRegion(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_WeekStartsOn(int32_t *value) = 0;
};

class GlobalizationPreferencesFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct StaticsTearOff final : IGlobalizationPreferencesStatics_ {
        GlobalizationPreferencesFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_Calendars(IVectorView_<HSTRING> **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) StringVectorView({ u"GregorianCalendar" }); return *v ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI get_Clocks(IVectorView_<HSTRING> **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) StringVectorView({ u"12HourClock" }); return *v ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI get_Currencies(IVectorView_<HSTRING> **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) StringVectorView({ u"USD" }); return *v ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI get_Languages(IVectorView_<HSTRING> **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) StringVectorView({ u"en-US" }); return *v ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI get_HomeGeographicRegion(HSTRING *v) override { return make_hstring_out(u"US", v); }
        HRESULT WINAPI get_WeekStartsOn(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0 /* Sunday */; return S_OK; }
    };
    StaticsTearOff statics_;
public:
    ~GlobalizationPreferencesFactory() = default;
    GlobalizationPreferencesFactory() { statics_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IGlobalizationPreferencesStatics_) { AddRef(); *ppv = static_cast<IGlobalizationPreferencesStatics_ *>(&statics_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IGlobalizationPreferencesStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ============================================================================
 * 4. windows.graphics.dll WinRT classes (2):
 *    - Windows.Graphics.Display.AdvancedColorInfo
 *    - Windows.Graphics.Display.DisplayInformation
 * ============================================================================ */

TT_GUID(IID_IAdvancedColorInfo_,         0x8797dcfb, 0xb229, 0x4081, 0xae,0x9a, 0x2c,0xc8,0x5e,0x34,0xad,0x6a);
TT_GUID(IID_IDisplayInformation_,        0xbed112ae, 0xadc3, 0x4dc9, 0xae,0x65, 0x85,0x1f,0x4d,0x7d,0x47,0x99);
TT_GUID(IID_IDisplayInformationStatics_, 0xc6a02a6c, 0xd452, 0x44dc, 0xba,0x07, 0x96,0xf3,0xc6,0xad,0xf9,0xd1);
TT_GUID(IID_IDisplayInformation2_,       0x4dcd0021, 0xfad1, 0x4b8e, 0x8e,0xdf, 0x77,0x58,0x87,0xb8,0xbf,0x19);
TT_GUID(IID_IDisplayInformation3_,       0xdb15011d, 0x0f09, 0x4466, 0x8f,0xf3, 0x11,0xde,0x9a,0x3c,0x92,0x9a);
TT_GUID(IID_IDisplayInformation4_,       0xc972ce2f, 0x1242, 0x46be, 0xb5,0x36, 0xe1,0xaa,0xfe,0x9e,0x7a,0xcf);
TT_GUID(IID_IDisplayInformation5_,       0x3a5442dc, 0x2cde, 0x4a8d, 0x80,0xd1, 0x21,0xdc,0x5a,0xdc,0xc1,0xaa);

struct IAdvancedColorInfo_ : tt::IInspectable {
    virtual HRESULT WINAPI get_CurrentAdvancedColorKind(int32_t *value) = 0;
    virtual HRESULT WINAPI get_RedPrimary(WinRtPoint *value) = 0;
    virtual HRESULT WINAPI get_GreenPrimary(WinRtPoint *value) = 0;
    virtual HRESULT WINAPI get_BluePrimary(WinRtPoint *value) = 0;
    virtual HRESULT WINAPI get_WhitePoint(WinRtPoint *value) = 0;
    virtual HRESULT WINAPI get_MaxLuminanceInNits(float *value) = 0;
    virtual HRESULT WINAPI get_MinLuminanceInNits(float *value) = 0;
    virtual HRESULT WINAPI get_MaxAverageFullFrameLuminanceInNits(float *value) = 0;
    virtual HRESULT WINAPI get_SdrWhiteLevelInNits(float *value) = 0;
    virtual HRESULT WINAPI IsHdrMetadataFormatCurrentlySupported(int32_t fmt, uint8_t *result) = 0;
    virtual HRESULT WINAPI IsAdvancedColorKindAvailable(int32_t kind, uint8_t *result) = 0;
};

class AdvancedColorInfoImpl final : public IAdvancedColorInfo_ {
    LONG refs_ = 1;
    ~AdvancedColorInfoImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IAdvancedColorInfo_) {
            AddRef(); *ppv = static_cast<IAdvancedColorInfo_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IAdvancedColorInfo_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Graphics.Display.AdvancedColorInfo", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }

    HRESULT WINAPI get_CurrentAdvancedColorKind(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0 /* StandardDynamicRange */; return S_OK; }
    HRESULT WINAPI get_RedPrimary(WinRtPoint *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = { 0.64f, 0.33f }; return S_OK; }
    HRESULT WINAPI get_GreenPrimary(WinRtPoint *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = { 0.30f, 0.60f }; return S_OK; }
    HRESULT WINAPI get_BluePrimary(WinRtPoint *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = { 0.15f, 0.06f }; return S_OK; }
    HRESULT WINAPI get_WhitePoint(WinRtPoint *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = { 0.3127f, 0.3290f }; return S_OK; }
    HRESULT WINAPI get_MaxLuminanceInNits(float *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 80.0f; return S_OK; }
    HRESULT WINAPI get_MinLuminanceInNits(float *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0.0f; return S_OK; }
    HRESULT WINAPI get_MaxAverageFullFrameLuminanceInNits(float *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 80.0f; return S_OK; }
    HRESULT WINAPI get_SdrWhiteLevelInNits(float *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 80.0f; return S_OK; }
    HRESULT WINAPI IsHdrMetadataFormatCurrentlySupported(int32_t, uint8_t *r) override { if (!tt_probe_write_obj(r)) return E_POINTER; *r = 0; return S_OK; }
    HRESULT WINAPI IsAdvancedColorKindAvailable(int32_t kind, uint8_t *r) override { if (!tt_probe_write_obj(r)) return E_POINTER; *r = (kind == 0) ? 1 : 0; return S_OK; }
};

class AdvancedColorInfoFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    ~AdvancedColorInfoFactory() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IDisplayInformation_ : tt::IInspectable {
    virtual HRESULT WINAPI get_CurrentOrientation(int32_t *v) = 0;
    virtual HRESULT WINAPI get_NativeOrientation(int32_t *v) = 0;
    virtual HRESULT WINAPI add_OrientationChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_OrientationChanged(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI get_ResolutionScale(int32_t *v) = 0;
    virtual HRESULT WINAPI get_LogicalDpi(float *v) = 0;
    virtual HRESULT WINAPI get_RawDpiX(float *v) = 0;
    virtual HRESULT WINAPI get_RawDpiY(float *v) = 0;
    virtual HRESULT WINAPI add_DpiChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_DpiChanged(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI get_StereoEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI add_StereoEnabledChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_StereoEnabledChanged(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI GetColorProfileAsync(tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI add_ColorProfileChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_ColorProfileChanged(EventRegistrationToken t) = 0;
};

struct IDisplayInformation2_ : tt::IInspectable {
    virtual HRESULT WINAPI get_RawPixelsPerViewPixel(double *v) = 0;
};

struct IDisplayInformation3_ : tt::IInspectable {
    virtual HRESULT WINAPI get_DiagonalSizeInInches(tt::IInspectable **v) = 0;
};

struct IDisplayInformation4_ : tt::IInspectable {
    virtual HRESULT WINAPI get_ScreenWidthInRawPixels(uint32_t *v) = 0;
    virtual HRESULT WINAPI get_ScreenHeightInRawPixels(uint32_t *v) = 0;
};

struct IDisplayInformation5_ : tt::IInspectable {
    virtual HRESULT WINAPI GetAdvancedColorInfo(IAdvancedColorInfo_ **v) = 0;
    virtual HRESULT WINAPI add_AdvancedColorInfoChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_AdvancedColorInfoChanged(EventRegistrationToken t) = 0;
};

struct IDisplayInformationStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI GetForCurrentView(IDisplayInformation_ **current) = 0;
    virtual HRESULT WINAPI get_AutoRotationPreferences(int32_t *v) = 0;
    virtual HRESULT WINAPI put_AutoRotationPreferences(int32_t v) = 0;
    virtual HRESULT WINAPI add_DisplayContentsInvalidated(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_DisplayContentsInvalidated(EventRegistrationToken t) = 0;
};

class DisplayInformationImpl final : public IDisplayInformation_ {
    LONG refs_ = 1;
    struct Disp2TearOff final : IDisplayInformation2_ {
        DisplayInformationImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_RawPixelsPerViewPixel(double *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 1.0; return S_OK; }
    };
    struct Disp3TearOff final : IDisplayInformation3_ {
        DisplayInformationImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_DiagonalSizeInInches(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    };
    struct Disp4TearOff final : IDisplayInformation4_ {
        DisplayInformationImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_ScreenWidthInRawPixels(uint32_t *v) override
        {
            if (!tt_probe_write_obj(v)) return E_POINTER;
            auto sm = lookup_api<int (WINAPI *)(int)>("user32", "GetSystemMetrics");
            int cx = sm ? sm(0 /* SM_CXSCREEN */) : 0;
            *v = (cx > 0) ? (uint32_t)cx : 1920u;
            return S_OK;
        }
        HRESULT WINAPI get_ScreenHeightInRawPixels(uint32_t *v) override
        {
            if (!tt_probe_write_obj(v)) return E_POINTER;
            auto sm = lookup_api<int (WINAPI *)(int)>("user32", "GetSystemMetrics");
            int cy = sm ? sm(1 /* SM_CYSCREEN */) : 0;
            *v = (cy > 0) ? (uint32_t)cy : 1080u;
            return S_OK;
        }
    };
    struct Disp5TearOff final : IDisplayInformation5_ {
        DisplayInformationImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetAdvancedColorInfo(IAdvancedColorInfo_ **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            auto *aci = new (std::nothrow) AdvancedColorInfoImpl();
            if (!aci) return E_OUTOFMEMORY;
            *v = aci;
            return S_OK;
        }
        HRESULT WINAPI add_AdvancedColorInfoChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
        HRESULT WINAPI remove_AdvancedColorInfoChanged(EventRegistrationToken) override { return S_OK; }
    };
    Disp2TearOff d2_;
    Disp3TearOff d3_;
    Disp4TearOff d4_;
    Disp5TearOff d5_;
    ~DisplayInformationImpl() = default;
public:
    DisplayInformationImpl() { d2_.outer = this; d3_.outer = this; d4_.outer = this; d5_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IDisplayInformation_) {
            AddRef(); *ppv = static_cast<IDisplayInformation_ *>(this); return S_OK;
        }
        if (id == IID_IDisplayInformation2_) { AddRef(); *ppv = static_cast<IDisplayInformation2_ *>(&d2_); return S_OK; }
        if (id == IID_IDisplayInformation3_) { AddRef(); *ppv = static_cast<IDisplayInformation3_ *>(&d3_); return S_OK; }
        if (id == IID_IDisplayInformation4_) { AddRef(); *ppv = static_cast<IDisplayInformation4_ *>(&d4_); return S_OK; }
        if (id == IID_IDisplayInformation5_) { AddRef(); *ppv = static_cast<IDisplayInformation5_ *>(&d5_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IDisplayInformation_, &IID_IDisplayInformation2_, &IID_IDisplayInformation3_, &IID_IDisplayInformation4_, &IID_IDisplayInformation5_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Graphics.Display.DisplayInformation", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }

    HRESULT WINAPI get_CurrentOrientation(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 1 /* Landscape */; return S_OK; }
    HRESULT WINAPI get_NativeOrientation(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 1 /* Landscape */; return S_OK; }
    HRESULT WINAPI add_OrientationChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_OrientationChanged(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI get_ResolutionScale(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 100 /* Scale100Percent */; return S_OK; }
    HRESULT WINAPI get_LogicalDpi(float *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 96.0f; return S_OK; }
    HRESULT WINAPI get_RawDpiX(float *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 96.0f; return S_OK; }
    HRESULT WINAPI get_RawDpiY(float *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 96.0f; return S_OK; }
    HRESULT WINAPI add_DpiChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_DpiChanged(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI get_StereoEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI add_StereoEnabledChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_StereoEnabledChanged(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI GetColorProfileAsync(tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI add_ColorProfileChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_ColorProfileChanged(EventRegistrationToken) override { return S_OK; }
};

class DisplayInformationFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    int32_t auto_rot_ = 0;
    struct StaticsTearOff final : IDisplayInformationStatics_ {
        DisplayInformationFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetForCurrentView(IDisplayInformation_ **cur) override
        {
            if (!tt_probe_out_ptr((void **)cur)) return E_POINTER;
            auto *d = new (std::nothrow) DisplayInformationImpl();
            if (!d) return E_OUTOFMEMORY;
            *cur = d;
            return S_OK;
        }
        HRESULT WINAPI get_AutoRotationPreferences(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = __atomic_load_n(&outer->auto_rot_, __ATOMIC_ACQUIRE); return S_OK; }
        HRESULT WINAPI put_AutoRotationPreferences(int32_t v) override { __atomic_store_n(&outer->auto_rot_, v, __ATOMIC_RELEASE); return S_OK; }
        HRESULT WINAPI add_DisplayContentsInvalidated(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
        HRESULT WINAPI remove_DisplayContentsInvalidated(EventRegistrationToken) override { return S_OK; }
    };
    StaticsTearOff statics_;
public:
    ~DisplayInformationFactory() = default;
    DisplayInformationFactory() { statics_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IDisplayInformationStatics_) { AddRef(); *ppv = static_cast<IDisplayInformationStatics_ *>(&statics_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IDisplayInformationStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* Windows.UI.Core.CoreWindow static activation factory (ICoreWindowStatic) */
TT_GUID(IID_ICoreWindowStatic_, 0x4d239005, 0x3c2a, 0x41b1, 0x90,0x22, 0x53,0x6b,0xb9,0xcf,0x93,0xb1);

struct ICoreWindowStatic_ : tt::IInspectable {
    virtual HRESULT WINAPI GetForCurrentThread(void **window) = 0;
};

class CoreWindowFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct StaticsTearOff final : public ICoreWindowStatic_ {
        CoreWindowFactory *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetForCurrentThread(void **window) override
        {
            if (!tt_probe_out_ptr(window)) return E_POINTER;
            /* Desktop threads have no UWP CoreApplicationView/CoreWindow attached (Windows returns S_OK + NULL). */
            return S_OK;
        }
    };
    StaticsTearOff statics_;
public:
    ~CoreWindowFactory() = default;
    CoreWindowFactory() { statics_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ICoreWindowStatic_) { AddRef(); *ppv = static_cast<ICoreWindowStatic_ *>(&statics_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ICoreWindowStatic_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* Windows.UI.Core.CoreComponentInputSource (CreateControlInput / CreateControlInputEx) */
TT_GUID(IID_ICoreInputSourceBase_, 0x9f488807, 0x4580, 0x4be8, 0xbe,0x68, 0x92,0xa9,0x31,0x17,0x13,0xbb);
TT_GUID(IID_ICoreInputInterop_,    0x40bfe3e3, 0xb75a, 0x4479, 0xac,0x96, 0x47,0x53,0x65,0x74,0x9b,0xb8);

struct ICoreInputSourceBase_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Dispatcher(void **value) = 0;
    virtual HRESULT WINAPI get_IsInputEnabled(uint8_t *value) = 0;
    virtual HRESULT WINAPI put_IsInputEnabled(uint8_t value) = 0;
    virtual HRESULT WINAPI add_InputEnabled(tt::IUnknown *handler, EventRegistrationToken *cookie) = 0;
    virtual HRESULT WINAPI remove_InputEnabled(EventRegistrationToken cookie) = 0;
};

struct ICoreInputInterop_ : tt::IUnknown {
    virtual HRESULT WINAPI SetInputSource(tt::IUnknown *value) = 0;
    virtual HRESULT WINAPI put_MessageHandled(uint8_t value) = 0;
};

class CoreComponentInputSourceImpl final : public ICoreInputSourceBase_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    bool input_enabled_ = true;
    bool msg_handled_ = false;
    tt::IUnknown *core_window_ = nullptr;
    tt::IUnknown *input_source_ = nullptr;
    std::vector<std::pair<int64_t, tt::IUnknown *>> handlers_;
    struct InteropTearOff final : ICoreInputInterop_ {
        CoreComponentInputSourceImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI SetInputSource(tt::IUnknown *value) override
        {
            if (value && !tt_mem_readable(value, sizeof(void *))) return E_INVALIDARG;
            if (value) value->AddRef();
            tt::IUnknown *old = nullptr;
            {
                tt::ScopedLock lk(outer->mu_);
                old = outer->input_source_;
                outer->input_source_ = value;
            }
            if (old) old->Release();
            return S_OK;
        }
        HRESULT WINAPI put_MessageHandled(uint8_t value) override
        {
            tt::ScopedLock lk(outer->mu_);
            outer->msg_handled_ = (value != 0);
            return S_OK;
        }
    };
    InteropTearOff interop_;
public:
    explicit CoreComponentInputSourceImpl(tt::IUnknown *cw) : core_window_(cw)
    {
        interop_.outer = this;
        if (core_window_) core_window_->AddRef();
    }
    ~CoreComponentInputSourceImpl()
    {
        std::vector<std::pair<int64_t, tt::IUnknown *>> old_h;
        tt::IUnknown *old_src = nullptr, *old_cw = nullptr;
        {
            tt::ScopedLock lk(mu_);
            old_h.swap(handlers_);
            old_src = input_source_; input_source_ = nullptr;
            old_cw = core_window_; core_window_ = nullptr;
        }
        for (auto &kv : old_h) if (kv.second) kv.second->Release();
        if (old_src) old_src->Release();
        if (old_cw) old_cw->Release();
        pthread_mutex_destroy(&mu_);
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_ICoreInputSourceBase_) {
            AddRef(); *ppv = static_cast<ICoreInputSourceBase_ *>(this); return S_OK;
        }
        if (id == IID_ICoreInputInterop_) {
            AddRef(); *ppv = static_cast<ICoreInputInterop_ *>(&interop_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        ULONG r = (ULONG)__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ICoreInputSourceBase_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.UI.Core.CoreComponentInputSource", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Dispatcher(void **value) override
    {
        if (!tt_probe_out_ptr(value)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI get_IsInputEnabled(uint8_t *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        uint8_t enabled = 0;
        {
            tt::ScopedLock lk(mu_);
            enabled = input_enabled_ ? 1 : 0;
        }
        *value = enabled;
        return S_OK;
    }
    HRESULT WINAPI put_IsInputEnabled(uint8_t value) override
    {
        tt::ScopedLock lk(mu_);
        input_enabled_ = (value != 0);
        return S_OK;
    }
    HRESULT WINAPI add_InputEnabled(tt::IUnknown *handler, EventRegistrationToken *cookie) override
    {
        if (!tt_probe_write_obj(cookie)) return E_POINTER;
        if (!handler || !tt_mem_readable(handler, sizeof(void *))) return E_INVALIDARG;
        int64_t tok = next_event_token();
        handler->AddRef();
        {
            tt::ScopedLock lk(mu_);
            handlers_.push_back({ tok, handler });
        }
        cookie->value = tok;
        return S_OK;
    }
    HRESULT WINAPI remove_InputEnabled(EventRegistrationToken cookie) override
    {
        tt::IUnknown *drop = nullptr;
        {
            tt::ScopedLock lk(mu_);
            for (size_t i = 0; i < handlers_.size(); i++) {
                if (handlers_[i].first == cookie.value) {
                    drop = handlers_[i].second;
                    handlers_.erase(handlers_.begin() + (ptrdiff_t)i);
                    break;
                }
            }
        }
        if (drop) drop->Release();
        return S_OK;
    }
};

/* ============================================================================
 * 5. windows.applicationmodel.dll WinRT classes (2):
 *    - Windows.ApplicationModel.DesignMode
 *    - Windows.ApplicationModel.Package
 * ============================================================================ */

TT_GUID(IID_IDesignModeStatics_,  0x2c3893cc, 0xf81a, 0x4e7a, 0xb8,0x57, 0x76,0xa8,0x08,0x87,0xe1,0x85);
TT_GUID(IID_IDesignModeStatics2_, 0x80cf8137, 0xb064, 0x4858, 0xbe,0xc8, 0x3e,0xba,0x22,0x35,0x75,0x35);
TT_GUID(IID_IPackageStatics_,     0x4e534bdf, 0x2960, 0x4878, 0x97,0xa4, 0x96,0x24,0xde,0xb7,0x2f,0x2d);

struct IDesignModeStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_DesignModeEnabled(uint8_t *value) = 0;
};
struct IDesignModeStatics2_ : tt::IInspectable {
    virtual HRESULT WINAPI get_DesignMode2Enabled(uint8_t *value) = 0;
};

class DesignModeFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IDesignModeStatics_ {
        DesignModeFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_DesignModeEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
    };
    struct S2 final : IDesignModeStatics2_ {
        DesignModeFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_DesignMode2Enabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
    };
    S1 s1_; S2 s2_;
public:
    ~DesignModeFactory() = default;
    DesignModeFactory() { s1_.outer = this; s2_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IDesignModeStatics_) { AddRef(); *ppv = static_cast<IDesignModeStatics_ *>(&s1_); return S_OK; }
        if (id == IID_IDesignModeStatics2_) { AddRef(); *ppv = static_cast<IDesignModeStatics2_ *>(&s2_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IDesignModeStatics_, &IID_IDesignModeStatics2_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IPackageStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Current(tt::IInspectable **value) = 0;
};

class PackageFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct StaticsTearOff final : IPackageStatics_ {
        PackageFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_Current(tt::IInspectable **value) override
        {
            if (!value) return E_INVALIDARG;
            if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
            return APPMODEL_E_NO_PACKAGE_; /* Win32 unpackaged process has no package identity */
        }
    };
    StaticsTearOff statics_;
public:
    ~PackageFactory() = default;
    PackageFactory() { statics_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IPackageStatics_) { AddRef(); *ppv = static_cast<IPackageStatics_ *>(&statics_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IPackageStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ============================================================================
 * 6. threadpoolwinrt.dll WinRT class (1):
 *    - Windows.System.Threading.ThreadPool
 * ============================================================================ */

TT_GUID(IID_IThreadPoolStatics_, 0xb6bf67dd, 0x84bd, 0x44f8, 0xac,0x1c, 0x93,0xeb,0xcb,0x9d,0xba,0x91);

struct IWorkItemHandler_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(IAsyncAction_ *operation) = 0;
};

struct IThreadPoolStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI RunAsync(IWorkItemHandler_ *handler, IAsyncAction_ **operation) = 0;
    virtual HRESULT WINAPI RunWithPriorityAsync(IWorkItemHandler_ *handler, int32_t priority, IAsyncAction_ **operation) = 0;
    virtual HRESULT WINAPI RunWithPriorityAndOptionsAsync(IWorkItemHandler_ *handler, int32_t priority, int32_t options, IAsyncAction_ **operation) = 0;
};

struct ThreadPoolWorkCtx {
    CompletedAsyncAction *action;
    IWorkItemHandler_ *handler;
};

static WINAPI DWORD tp_worker_proc(void *param)
{
    auto *ctx = static_cast<ThreadPoolWorkCtx *>(param);
    static tt_com_mta_hold mta;   /* Windows' thread pool threads are in the MTA, and keep it */
    HRESULT hr = ctx->handler->Invoke(ctx->action);
    ctx->handler->Release();
    ctx->action->Complete(hr);
    ctx->action->Release();
    delete ctx;
    return 0;
}

class ThreadPoolFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct StaticsTearOff final : IThreadPoolStatics_ {
        ThreadPoolFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }

        HRESULT WINAPI RunAsync(IWorkItemHandler_ *handler, IAsyncAction_ **operation) override
        {
            if (!tt_probe_out_ptr((void **)operation)) return E_POINTER;
            if (!tt_probe_com_iface(handler, 4)) return E_INVALIDARG;
            auto *act = new (std::nothrow) CompletedAsyncAction(S_OK, 0 /* Started */);
            if (!act) return E_OUTOFMEMORY;
            auto *ctx = new (std::nothrow) ThreadPoolWorkCtx{ act, handler };
            if (!ctx) { act->Release(); return E_OUTOFMEMORY; }
            act->AddRef();
            handler->AddRef();
            auto ct = lookup_api<HANDLE (WINAPI *)(void *, size_t, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("kernel32", "CreateThread");
            auto ch = lookup_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
            HANDLE h = ct ? ct(nullptr, 0, tp_worker_proc, ctx, 0, nullptr) : nullptr;
            if (h) {
                if (ch) ch(h);
            } else {
                /* Fallback: run inline so caller never hangs */
                tp_worker_proc(ctx);
            }
            *operation = act;
            return S_OK;
        }
        HRESULT WINAPI RunWithPriorityAsync(IWorkItemHandler_ *handler, int32_t priority, IAsyncAction_ **op) override
        {
            if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
            if (priority < -1 || priority > 1) return E_INVALIDARG;
            return RunAsync(handler, op);
        }
        HRESULT WINAPI RunWithPriorityAndOptionsAsync(IWorkItemHandler_ *handler, int32_t priority, int32_t, IAsyncAction_ **op) override
        {
            if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
            if (priority < -1 || priority > 1) return E_INVALIDARG;
            return RunAsync(handler, op);
        }
    };
    StaticsTearOff statics_;
    ~ThreadPoolFactory() = default;
public:
    ThreadPoolFactory() { statics_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IThreadPoolStatics_) { AddRef(); *ppv = static_cast<IThreadPoolStatics_ *>(&statics_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IThreadPoolStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ============================================================================
 * 7. wpnapps.dll WinRT classes (2):
 *    - Windows.UI.Notifications.ToastNotification
 *    - Windows.UI.Notifications.ToastNotificationManager
 * ============================================================================ */

TT_GUID(IID_IToastNotification_,               0x997e2675, 0x059e, 0x4e60, 0x8b,0x06, 0x17,0x60,0x91,0x7c,0x8b,0x80);
TT_GUID(IID_IToastNotificationFactory_,        0x04124b20, 0x82c6, 0x4229, 0xb1,0x09, 0xfd,0x9e,0xd4,0x66,0x2b,0x53);
TT_GUID(IID_IToastNotificationManagerStatics_, 0x50ac103f, 0xd235, 0x4598, 0xbb,0xef, 0x98,0xfe,0x4d,0x1a,0x3a,0xd4);
TT_GUID(IID_IToastNotifier_,                   0x75927b93, 0x03f3, 0x41ec, 0x91,0xd3, 0x6e,0x5b,0xac,0x1b,0x38,0xe7);
TT_GUID(IID_IXmlDocument_,                     0xf7f3a506, 0x1e87, 0x42d6, 0xbc,0xfb, 0xb8,0xc8,0x09,0xfa,0x54,0x94);

struct IToastNotification_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Content(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI put_ExpirationTime(tt::IInspectable *value) = 0;
    virtual HRESULT WINAPI get_ExpirationTime(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI add_Dismissed(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_Dismissed(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_Activated(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_Activated(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_Failed(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_Failed(EventRegistrationToken t) = 0;
};

struct IToastNotificationFactory_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateToastNotification(tt::IInspectable *content, IToastNotification_ **value) = 0;
};

struct IToastNotifier_ : tt::IInspectable {
    virtual HRESULT WINAPI Show(IToastNotification_ *notification) = 0;
    virtual HRESULT WINAPI Hide(IToastNotification_ *notification) = 0;
    virtual HRESULT WINAPI get_Setting(int32_t *value) = 0;
    virtual HRESULT WINAPI AddToSchedule(tt::IInspectable *scheduledToast) = 0;
    virtual HRESULT WINAPI RemoveFromSchedule(tt::IInspectable *scheduledToast) = 0;
    virtual HRESULT WINAPI GetScheduledToastNotifications(IVectorView_<tt::IInspectable *> **result) = 0;
};

struct IToastNotificationManagerStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateToastNotifier(IToastNotifier_ **result) = 0;
    virtual HRESULT WINAPI CreateToastNotifierWithId(HSTRING appId, IToastNotifier_ **result) = 0;
    virtual HRESULT WINAPI GetTemplateContent(int32_t type, tt::IInspectable **result) = 0;
};

/* Full 23-slot IXmlDocument (6 IInspectable + 17 IXmlDocument methods matching windows.data.xml.dom.h) (C1) */
struct IXmlDocument_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Doctype(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI get_Implementation(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI get_DocumentElement(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI CreateElement(HSTRING tagName, tt::IInspectable **newElement) = 0;
    virtual HRESULT WINAPI CreateDocumentFragment(tt::IInspectable **newDocFragment) = 0;
    virtual HRESULT WINAPI CreateTextNode(HSTRING data, tt::IInspectable **newTextNode) = 0;
    virtual HRESULT WINAPI CreateComment(HSTRING data, tt::IInspectable **newComment) = 0;
    virtual HRESULT WINAPI CreateProcessingInstruction(HSTRING target, HSTRING data, tt::IInspectable **newPI) = 0;
    virtual HRESULT WINAPI CreateAttribute(HSTRING name, tt::IInspectable **newAttr) = 0;
    virtual HRESULT WINAPI CreateEntityReference(HSTRING name, tt::IInspectable **newRef) = 0;
    virtual HRESULT WINAPI GetElementsByTagName(HSTRING tagName, tt::IInspectable **elements) = 0;
    virtual HRESULT WINAPI CreateCDataSection(HSTRING data, tt::IInspectable **newCData) = 0;
    virtual HRESULT WINAPI get_DocumentUri(HSTRING *value) = 0;
    virtual HRESULT WINAPI CreateAttributeNS(tt::IInspectable *nsUri, HSTRING qualName, tt::IInspectable **newAttr) = 0;
    virtual HRESULT WINAPI CreateElementNS(tt::IInspectable *nsUri, HSTRING qualName, tt::IInspectable **newElement) = 0;
    virtual HRESULT WINAPI GetElementById(HSTRING elementId, tt::IInspectable **element) = 0;
    virtual HRESULT WINAPI ImportNode(tt::IInspectable *node, uint8_t deep, tt::IInspectable **newNode) = 0;
};

TT_GUID(IID_IXmlNode_,           0x1c741d59, 0x2122, 0x47d5, 0xa8,0x56, 0x83,0xf3,0xd4,0x21,0x48,0x75);
TT_GUID(IID_IXmlNodeList_,       0x8c60ad77, 0x83a4, 0x4ec1, 0x9c,0x54, 0x7b,0xa4,0x29,0xe1,0x3d,0xa6);
TT_GUID(IID_IXmlNodeSerializer_, 0x5cc5b382, 0xe6dd, 0x4991, 0xab,0xef, 0x06,0xd8,0xd2,0xe7,0xbd,0x0c);

struct IXmlNodeSerializer_ : tt::IInspectable {
    virtual HRESULT WINAPI GetXml(HSTRING *outerXml) = 0;
    virtual HRESULT WINAPI get_InnerText(HSTRING *value) = 0;
    virtual HRESULT WINAPI put_InnerText(HSTRING value) = 0;
};

struct IXmlNode_ : tt::IInspectable {
    virtual HRESULT WINAPI get_NodeValue(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI put_NodeValue(tt::IInspectable *value) = 0;
    virtual HRESULT WINAPI get_NodeType(int32_t *value) = 0;
    virtual HRESULT WINAPI get_NodeName(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_ParentNode(IXmlNode_ **value) = 0;
    virtual HRESULT WINAPI get_ChildNodes(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI get_FirstChild(IXmlNode_ **value) = 0;
    virtual HRESULT WINAPI get_LastChild(IXmlNode_ **value) = 0;
    virtual HRESULT WINAPI get_PreviousSibling(IXmlNode_ **value) = 0;
    virtual HRESULT WINAPI get_NextSibling(IXmlNode_ **value) = 0;
    virtual HRESULT WINAPI get_Attributes(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI HasChildNodes(uint8_t *value) = 0;
    virtual HRESULT WINAPI get_OwnerDocument(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI InsertBefore(IXmlNode_ *n, IXmlNode_ *ref, IXmlNode_ **ins) = 0;
    virtual HRESULT WINAPI ReplaceChild(IXmlNode_ *n, IXmlNode_ *ref, IXmlNode_ **prev) = 0;
    virtual HRESULT WINAPI RemoveChild(IXmlNode_ *c, IXmlNode_ **rem) = 0;
    virtual HRESULT WINAPI AppendChild(IXmlNode_ *c, IXmlNode_ **app) = 0;
    virtual HRESULT WINAPI CloneNode(uint8_t deep, IXmlNode_ **out) = 0;
    virtual HRESULT WINAPI get_NamespaceUri(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI get_LocalName(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI get_Prefix(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI Normalize() = 0;
    virtual HRESULT WINAPI put_Prefix(tt::IInspectable *value) = 0;
};

struct IXmlNodeList_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Length(uint32_t *value) = 0;
    virtual HRESULT WINAPI Item(uint32_t index, IXmlNode_ **node) = 0;
};

class MinimalXmlNodeImpl final : public IXmlNode_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string name_;
    std::u16string inner_text_;
    struct SerializerTearOff final : IXmlNodeSerializer_ {
        MinimalXmlNodeImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetXml(HSTRING *v) override
        {
            std::u16string xml;
            {
                tt::ScopedLock l(outer->mu_);
                xml = u"<" + outer->name_ + u">";
                for (char16_t c : outer->inner_text_)
                    if (c == u'<') xml += u"&lt;"; else if (c == u'>') xml += u"&gt;"; else if (c == u'&') xml += u"&amp;"; else xml.push_back(c);
                xml += u"</" + outer->name_ + u">";
            }
            return make_hstring_u16_out(xml, v);
        }
        HRESULT WINAPI get_InnerText(HSTRING *v) override
        {
            std::u16string t;
            { tt::ScopedLock l(outer->mu_); t = outer->inner_text_; }
            return make_hstring_u16_out(t, v);
        }
        HRESULT WINAPI put_InnerText(HSTRING v) override
        {
            std::u16string t;
            if (!read_hstring_u16(v, t)) return E_INVALIDARG;
            tt::ScopedLock l(outer->mu_);
            outer->inner_text_ = std::move(t);
            return S_OK;
        }
    };
    SerializerTearOff ser_;
    ~MinimalXmlNodeImpl() { pthread_mutex_destroy(&mu_); }
public:
    explicit MinimalXmlNodeImpl(std::u16string name) : name_(std::move(name)) { ser_.outer = this; }
    const std::u16string &tag_name() const { return name_; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IXmlNode_) {
            AddRef(); *ppv = static_cast<IXmlNode_ *>(this); return S_OK;
        }
        if (id == IID_IXmlNodeSerializer_) { AddRef(); *ppv = static_cast<IXmlNodeSerializer_ *>(&ser_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IXmlNode_, &IID_IXmlNodeSerializer_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Data.Xml.Dom.XmlElement", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_NodeValue(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI put_NodeValue(tt::IInspectable *) override { return E_NOTIMPL; }
    HRESULT WINAPI get_NodeType(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 1 /* ElementNode */; return S_OK; }
    HRESULT WINAPI get_NodeName(HSTRING *v) override { return make_hstring_u16_out(name_, v); }
    HRESULT WINAPI get_ParentNode(IXmlNode_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI get_ChildNodes(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI get_FirstChild(IXmlNode_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI get_LastChild(IXmlNode_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI get_PreviousSibling(IXmlNode_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI get_NextSibling(IXmlNode_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI get_Attributes(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI HasChildNodes(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI get_OwnerDocument(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI InsertBefore(IXmlNode_ *, IXmlNode_ *, IXmlNode_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI ReplaceChild(IXmlNode_ *, IXmlNode_ *, IXmlNode_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI RemoveChild(IXmlNode_ *, IXmlNode_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI AppendChild(IXmlNode_ *, IXmlNode_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI CloneNode(uint8_t, IXmlNode_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI get_NamespaceUri(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI get_LocalName(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI get_Prefix(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI Normalize() override { return S_OK; }
    HRESULT WINAPI put_Prefix(tt::IInspectable *) override { return E_NOTIMPL; }
};

class MinimalXmlNodeListImpl final : public IXmlNodeList_ {
    LONG refs_ = 1;
    std::vector<IXmlNode_ *> nodes_;
    ~MinimalXmlNodeListImpl() { for (auto *n : nodes_) if (n) n->Release(); }
public:
    explicit MinimalXmlNodeListImpl(std::vector<IXmlNode_ *> nodes) : nodes_(std::move(nodes)) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IXmlNodeList_) {
            AddRef(); *ppv = static_cast<IXmlNodeList_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IXmlNodeList_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Data.Xml.Dom.XmlNodeList", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Length(uint32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = (uint32_t)nodes_.size(); return S_OK; }
    HRESULT WINAPI Item(uint32_t idx, IXmlNode_ **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        if (idx >= nodes_.size()) return S_OK;
        nodes_[idx]->AddRef();
        *v = nodes_[idx];
        return S_OK;
    }
};

class MinimalXmlDocImpl final : public IXmlDocument_ {
    LONG refs_ = 1;
    std::vector<MinimalXmlNodeImpl *> elements_;
    ~MinimalXmlDocImpl() { for (auto *e : elements_) if (e) e->Release(); }
public:
    MinimalXmlDocImpl()
    {
        auto *text_el = new (std::nothrow) MinimalXmlNodeImpl(u"text");
        if (text_el) elements_.push_back(text_el);
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IXmlDocument_) {
            AddRef(); *ppv = static_cast<IXmlDocument_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IXmlDocument_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Data.Xml.Dom.XmlDocument", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }

    HRESULT WINAPI get_Doctype(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI get_Implementation(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI get_DocumentElement(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI CreateElement(HSTRING tag, tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; std::u16string s; if (!read_hstring_u16(tag, s)) return E_INVALIDARG; return E_NOTIMPL; }
    HRESULT WINAPI CreateDocumentFragment(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI CreateTextNode(HSTRING data, tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; std::u16string s; if (!read_hstring_u16(data, s)) return E_INVALIDARG; return E_NOTIMPL; }
    HRESULT WINAPI CreateComment(HSTRING data, tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; std::u16string s; if (!read_hstring_u16(data, s)) return E_INVALIDARG; return E_NOTIMPL; }
    HRESULT WINAPI CreateProcessingInstruction(HSTRING target, HSTRING data, tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; std::u16string t, d; if (!read_hstring_u16(target, t) || !read_hstring_u16(data, d)) return E_INVALIDARG; return E_NOTIMPL; }
    HRESULT WINAPI CreateAttribute(HSTRING name, tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; std::u16string s; if (!read_hstring_u16(name, s)) return E_INVALIDARG; return E_NOTIMPL; }
    HRESULT WINAPI CreateEntityReference(HSTRING name, tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; std::u16string s; if (!read_hstring_u16(name, s)) return E_INVALIDARG; return E_NOTIMPL; }
    HRESULT WINAPI GetElementsByTagName(HSTRING tag, tt::IInspectable **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        std::u16string s;
        if (!read_hstring_u16(tag, s)) return E_INVALIDARG;
        std::vector<IXmlNode_ *> matched;
        for (auto *e : elements_) {
            if (s == u"*" || e->tag_name() == s) {
                e->AddRef();
                matched.push_back(e);
            }
        }
        auto *list = new (std::nothrow) MinimalXmlNodeListImpl(std::move(matched));
        if (!list) { for (auto *e : matched) e->Release(); return E_OUTOFMEMORY; }   /* not moved from: no allocation, no initialization */
        *v = list;
        return S_OK;
    }
    HRESULT WINAPI CreateCDataSection(HSTRING data, tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; std::u16string s; if (!read_hstring_u16(data, s)) return E_INVALIDARG; return E_NOTIMPL; }
    HRESULT WINAPI get_DocumentUri(HSTRING *v) override { return make_hstring_out(u"", v); }
    HRESULT WINAPI CreateAttributeNS(tt::IInspectable *, HSTRING qn, tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; std::u16string s; if (!read_hstring_u16(qn, s)) return E_INVALIDARG; return E_NOTIMPL; }
    HRESULT WINAPI CreateElementNS(tt::IInspectable *, HSTRING qn, tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; std::u16string s; if (!read_hstring_u16(qn, s)) return E_INVALIDARG; return E_NOTIMPL; }
    HRESULT WINAPI GetElementById(HSTRING eid, tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; std::u16string s; if (!read_hstring_u16(eid, s)) return E_INVALIDARG; return S_OK; }
    HRESULT WINAPI ImportNode(tt::IInspectable *node, uint8_t, tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; if (node && !tt_probe_com_iface(node, 3)) return E_INVALIDARG; return E_NOTIMPL; }
};

class ToastNotificationImpl final : public IToastNotification_ {
    LONG refs_ = 1;
    tt::IInspectable *content_ = nullptr;
    AgileComPtr<tt::IInspectable> expiration_;
    ~ToastNotificationImpl()
    {
        if (content_) content_->Release();
    }
public:
    explicit ToastNotificationImpl(tt::IInspectable *content) : content_(content)
    {
        if (content_) content_->AddRef();
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IToastNotification_) {
            AddRef(); *ppv = static_cast<IToastNotification_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IToastNotification_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.UI.Notifications.ToastNotification", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Content(tt::IInspectable **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        if (content_) { content_->AddRef(); *v = content_; }
        return S_OK;
    }
    HRESULT WINAPI put_ExpirationTime(tt::IInspectable *v) override
    {
        if (v && !tt_probe_com_iface(v, 3)) return E_INVALIDARG;
        expiration_.set(v);
        return S_OK;
    }
    HRESULT WINAPI get_ExpirationTime(tt::IInspectable **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        *v = expiration_.get();
        return S_OK;
    }
    HRESULT WINAPI add_Dismissed(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_Dismissed(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_Activated(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_Activated(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_Failed(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_Failed(EventRegistrationToken) override { return S_OK; }
};

class ToastNotificationFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct FactoryTearOff final : IToastNotificationFactory_ {
        ToastNotificationFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CreateToastNotification(tt::IInspectable *content, IToastNotification_ **value) override
        {
            if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
            if (!tt_probe_com_iface(content, 3)) return E_INVALIDARG;
            auto *obj = new (std::nothrow) ToastNotificationImpl(content);
            if (!obj) return E_OUTOFMEMORY;
            *value = obj;
            return S_OK;
        }
    };
    FactoryTearOff factory_;
    ~ToastNotificationFactory() = default;
public:
    ToastNotificationFactory() { factory_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IToastNotificationFactory_) { AddRef(); *ppv = static_cast<IToastNotificationFactory_ *>(&factory_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IToastNotificationFactory_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l, 1); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

class ToastNotifierImpl final : public IToastNotifier_ {
    LONG refs_ = 1;
    ~ToastNotifierImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IToastNotifier_) {
            AddRef(); *ppv = static_cast<IToastNotifier_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IToastNotifier_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.UI.Notifications.ToastNotifier", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI Show(IToastNotification_ *n) override { return n ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI Hide(IToastNotification_ *n) override { return n ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI get_Setting(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0 /* Enabled */; return S_OK; }
    HRESULT WINAPI AddToSchedule(tt::IInspectable *s) override { return s ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI RemoveFromSchedule(tt::IInspectable *s) override { return s ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetScheduledToastNotifications(IVectorView_<tt::IInspectable *> **res) override
    {
        if (!tt_probe_out_ptr((void **)res)) return E_POINTER;
        auto *v = new (std::nothrow) EmptyVectorView<tt::IInspectable *>(IID_IVectorView_SchedToast, IID_IIterable_SchedToast, IID_IIterator_SchedToast);
        if (!v) return E_OUTOFMEMORY;
        *res = v;
        return S_OK;
    }
};

class ToastNotificationManagerFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct StaticsTearOff final : IToastNotificationManagerStatics_ {
        ToastNotificationManagerFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CreateToastNotifier(IToastNotifier_ **res) override
        {
            if (!tt_probe_out_ptr((void **)res)) return E_POINTER;
            auto *n = new (std::nothrow) ToastNotifierImpl();
            if (!n) return E_OUTOFMEMORY;
            *res = n;
            return S_OK;
        }
        HRESULT WINAPI CreateToastNotifierWithId(HSTRING, IToastNotifier_ **res) override { return CreateToastNotifier(res); }
        HRESULT WINAPI GetTemplateContent(int32_t, tt::IInspectable **res) override
        {
            if (!tt_probe_out_ptr((void **)res)) return E_POINTER;
            auto *doc = new (std::nothrow) MinimalXmlDocImpl();
            if (!doc) return E_OUTOFMEMORY;
            *res = doc;
            return S_OK;
        }
    };
    StaticsTearOff statics_;
    ~ToastNotificationManagerFactory() = default;
public:
    ToastNotificationManagerFactory() { statics_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IToastNotificationManagerStatics_) { AddRef(); *ppv = static_cast<IToastNotificationManagerStatics_ *>(&statics_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IToastNotificationManagerStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l, 1); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ============================================================================
 * 8. windows.ui.xaml.dll WinRT class (1):
 *    - Windows.UI.ColorHelper
 * ============================================================================ */

TT_GUID(IID_IColorHelperStatics_, 0x8504dbea, 0xfb6a, 0x4144, 0xa6,0xc2, 0x33,0x49,0x9c,0x92,0x84,0xf5);
TT_GUID(IID_IColorHelperStatics2_,0x24d9af02, 0x6eb0, 0x4b94, 0x85,0x5c, 0xfc,0xf0,0x81,0x8d,0x9a,0x16);

struct IColorHelperStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI FromArgb(uint8_t a, uint8_t r, uint8_t g, uint8_t b, WinRtColor *value) = 0;
};
struct IColorHelperStatics2_ : tt::IInspectable {
    virtual HRESULT WINAPI ToDisplayName(WinRtColor color, HSTRING *value) = 0;
};

class ColorHelperFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IColorHelperStatics_ {
        ColorHelperFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI FromArgb(uint8_t a, uint8_t r, uint8_t g, uint8_t b, WinRtColor *v) override
        {
            if (!tt_probe_write_obj(v)) return E_POINTER;
            *v = { a, r, g, b };
            return S_OK;
        }
    };
    struct S2 final : IColorHelperStatics2_ {
        ColorHelperFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI ToDisplayName(WinRtColor c, HSTRING *v) override
        {
            if (c.R == 0 && c.G == 0 && c.B == 0) return make_hstring_out(u"Black", v);
            if (c.R == 255 && c.G == 255 && c.B == 255) return make_hstring_out(u"White", v);
            if (c.R == 255 && c.G == 0 && c.B == 0) return make_hstring_out(u"Red", v);
            if (c.R == 0 && c.G == 255 && c.B == 0) return make_hstring_out(u"Lime", v);
            if (c.R == 0 && c.G == 0 && c.B == 255) return make_hstring_out(u"Blue", v);
            char buf[32];
            snprintf(buf, sizeof(buf), "#%02X%02X%02X%02X", c.A, c.R, c.G, c.B);
            return make_hstring_ascii_out(buf, v);
        }
    };
    S1 s1_; S2 s2_;
public:
    ~ColorHelperFactory() = default;
    ColorHelperFactory() { s1_.outer = this; s2_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IColorHelperStatics_) { AddRef(); *ppv = static_cast<IColorHelperStatics_ *>(&s1_); return S_OK; }
        if (id == IID_IColorHelperStatics2_) { AddRef(); *ppv = static_cast<IColorHelperStatics2_ *>(&s2_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IColorHelperStatics_, &IID_IColorHelperStatics2_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ============================================================================
 * 9. windows.web.dll WinRT classes (3):
 *    - Windows.Data.Json.JsonValue
 *    - Windows.Data.Json.JsonObject
 *    - Windows.Data.Json.JsonArray
 * ============================================================================ */

TT_GUID(IID_IJsonValue_,        0xa3219ecb, 0xf0b3, 0x4dcd, 0xbe,0xee, 0x19,0xd4,0x8c,0xd3,0xed,0x1e);
TT_GUID(IID_IJsonValueStatics_, 0x5f6b544a, 0x2f53, 0x48e1, 0x91,0xa3, 0xf7,0x8b,0x50,0xa6,0x34,0x5c);
TT_GUID(IID_IJsonObject_,       0x064e24dd, 0x29c2, 0x4f83, 0x9a,0xc1, 0x9e,0xe1,0x15,0x78,0xbe,0xb3);
TT_GUID(IID_IJsonArray_,        0x08c1ddb6, 0x0cbd, 0x4a9a, 0xb5,0xd3, 0x2f,0x85,0x2d,0xc3,0x7e,0x81);

struct IJsonObject_;
struct IJsonArray_;

struct IJsonValue_ : tt::IInspectable {
    virtual HRESULT WINAPI get_ValueType(int32_t *value) = 0;
    virtual HRESULT WINAPI Stringify(HSTRING *value) = 0;
    virtual HRESULT WINAPI GetString(HSTRING *value) = 0;
    virtual HRESULT WINAPI GetNumber(double *value) = 0;
    virtual HRESULT WINAPI GetBoolean(uint8_t *value) = 0;
    virtual HRESULT WINAPI GetArray(IJsonArray_ **value) = 0;
    virtual HRESULT WINAPI GetObject(IJsonObject_ **value) = 0;
};

struct IJsonValueStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI Parse(HSTRING input, IJsonValue_ **value) = 0;
    virtual HRESULT WINAPI TryParse(HSTRING input, IJsonValue_ **result, uint8_t *succeeded) = 0;
    virtual HRESULT WINAPI CreateBooleanValue(uint8_t input, IJsonValue_ **value) = 0;
    virtual HRESULT WINAPI CreateNumberValue(double input, IJsonValue_ **value) = 0;
    virtual HRESULT WINAPI CreateStringValue(HSTRING input, IJsonValue_ **value) = 0;
};

struct IJsonObject_ : tt::IInspectable {
    virtual HRESULT WINAPI GetNamedValue(HSTRING name, IJsonValue_ **value) = 0;
    virtual HRESULT WINAPI SetNamedValue(HSTRING name, IJsonValue_ *value) = 0;
    virtual HRESULT WINAPI GetNamedObject(HSTRING name, IJsonObject_ **value) = 0;
    virtual HRESULT WINAPI GetNamedArray(HSTRING name, IJsonArray_ **value) = 0;
    virtual HRESULT WINAPI GetNamedString(HSTRING name, HSTRING *value) = 0;
    virtual HRESULT WINAPI GetNamedNumber(HSTRING name, double *value) = 0;
    virtual HRESULT WINAPI GetNamedBoolean(HSTRING name, uint8_t *value) = 0;
};

struct IJsonArray_ : tt::IInspectable {
    virtual HRESULT WINAPI GetObjectAt(uint32_t index, IJsonObject_ **value) = 0;
    virtual HRESULT WINAPI GetArrayAt(uint32_t index, IJsonArray_ **value) = 0;
    virtual HRESULT WINAPI GetStringAt(uint32_t index, HSTRING *value) = 0;
    virtual HRESULT WINAPI GetNumberAt(uint32_t index, double *value) = 0;
    virtual HRESULT WINAPI GetBooleanAt(uint32_t index, uint8_t *value) = 0;
};

static std::u16string json_escape_u16(const std::u16string &s)
{
    std::u16string out;
    out.push_back(u'"');
    for (char16_t c : s) {
        if (c == u'"') out += u"\\\"";
        else if (c == u'\\') out += u"\\\\";
        else if (c == u'\n') out += u"\\n";
        else if (c == u'\r') out += u"\\r";
        else if (c == u'\t') out += u"\\t";
        else out.push_back(c);
    }
    out.push_back(u'"');
    return out;
}

class JsonValueImpl final : public IJsonValue_ {
    LONG refs_ = 1;
    int32_t type_ = 0; /* 0=Null, 1=Boolean, 2=Number, 3=String */
    uint8_t b_ = 0;
    double num_ = 0.0;
    std::u16string str_;
    struct StringableTearOff final : IStringable_ {
        JsonValueImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI ToString(HSTRING *v) override { return outer->Stringify(v); }
    };
    StringableTearOff strable_;
    ~JsonValueImpl() = default;
public:
    JsonValueImpl() { strable_.outer = this; }
    static JsonValueImpl *make_bool(uint8_t v) { auto *o = new (std::nothrow) JsonValueImpl(); if (o) { o->type_ = 1; o->b_ = v ? 1 : 0; } return o; }
    static JsonValueImpl *make_num(double v) { auto *o = new (std::nothrow) JsonValueImpl(); if (o) { o->type_ = 2; o->num_ = v; } return o; }
    static JsonValueImpl *make_str(std::u16string s) { auto *o = new (std::nothrow) JsonValueImpl(); if (o) { o->type_ = 3; o->str_ = std::move(s); } return o; }
    static JsonValueImpl *make_null() { return new (std::nothrow) JsonValueImpl(); }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IJsonValue_) {
            AddRef(); *ppv = static_cast<IJsonValue_ *>(this); return S_OK;
        }
        if (id == IID_IStringable_) { AddRef(); *ppv = static_cast<IStringable_ *>(&strable_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IJsonValue_, &IID_IStringable_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Data.Json.JsonValue", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }

    HRESULT WINAPI get_ValueType(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = type_; return S_OK; }
    HRESULT WINAPI Stringify(HSTRING *v) override
    {
        if (type_ == 0) return make_hstring_out(u"null", v);
        if (type_ == 1) return make_hstring_out(b_ ? u"true" : u"false", v);
        if (type_ == 2) {
            char buf[64];
            snprintf(buf, sizeof(buf), "%.15g", num_);
            return make_hstring_ascii_out(buf, v);
        }
        return make_hstring_u16_out(json_escape_u16(str_), v);
    }
    HRESULT WINAPI GetString(HSTRING *v) override { if (type_ != 3) return E_ILLEGAL_METHOD_CALL_; if (!tt_probe_write_obj(v)) return E_POINTER; *v = nullptr; return make_hstring_u16_out(str_, v); }
    HRESULT WINAPI GetNumber(double *v) override { if (type_ != 2) return E_ILLEGAL_METHOD_CALL_; if (!tt_probe_write_obj(v)) return E_POINTER; *v = num_; return S_OK; }
    HRESULT WINAPI GetBoolean(uint8_t *v) override { if (type_ != 1) return E_ILLEGAL_METHOD_CALL_; if (!tt_probe_write_obj(v)) return E_POINTER; *v = b_; return S_OK; }
    HRESULT WINAPI GetArray(IJsonArray_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_ILLEGAL_METHOD_CALL_; }
    HRESULT WINAPI GetObject(IJsonObject_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_ILLEGAL_METHOD_CALL_; }
};

static thread_local int t_json_depth = 0;

struct JsonDepthGuard {
    bool ok;
    JsonDepthGuard() : ok(t_json_depth < kMaxJsonDepth) { if (ok) t_json_depth++; }
    ~JsonDepthGuard() { if (ok) t_json_depth--; }
};

class JsonObjectImpl final : public IJsonObject_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    uint32_t readers_ = 0;
    std::vector<std::pair<std::u16string, IJsonValue_ *>> entries_;
    std::unordered_map<std::u16string, size_t> index_;
    std::vector<IJsonValue_ *> retired_;
    struct ValueTearOff final : IJsonValue_ {
        JsonObjectImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_ValueType(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 5 /* Object */; return S_OK; }
        HRESULT WINAPI Stringify(HSTRING *v) override { return outer->stringify_impl(v); }
        HRESULT WINAPI GetString(HSTRING *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = nullptr; return E_ILLEGAL_METHOD_CALL_; }
        HRESULT WINAPI GetNumber(double *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; return E_ILLEGAL_METHOD_CALL_; }
        HRESULT WINAPI GetBoolean(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; return E_ILLEGAL_METHOD_CALL_; }
        HRESULT WINAPI GetArray(IJsonArray_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_ILLEGAL_METHOD_CALL_; }
        HRESULT WINAPI GetObject(IJsonObject_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; outer->AddRef(); *v = outer; return S_OK; }
    };
    struct StringableTearOff final : IStringable_ {
        JsonObjectImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI ToString(HSTRING *v) override { return outer->stringify_impl(v); }
    };
    ValueTearOff val_;
    StringableTearOff strable_;
    void end_read_and_drain()
    {
        std::vector<IJsonValue_ *> drain;
        {
            tt::ScopedLock l(mu_);
            readers_--;
            if (readers_ == 0 && !retired_.empty()) drain.swap(retired_);
        }
        for (auto *p : drain) if (p) p->Release();
    }
    /* Returns an AddRef'd value (caller must Release), never calling AddRef/Release under mu_ */
    HRESULT find_key_addref(HSTRING name, IJsonValue_ **out)
    {
        *out = nullptr;
        std::u16string k;
        if (!read_hstring_u16(name, k)) return E_INVALIDARG;
        IJsonValue_ *found = nullptr;
        {
            tt::ScopedLock l(mu_);
            auto it = index_.find(k);
            if (it != index_.end()) found = entries_[it->second].second;
            if (found) readers_++;
        }
        if (!found) return WEB_E_JSON_VALUE_NOT_FOUND_;
        found->AddRef();
        end_read_and_drain();
        *out = found;
        return S_OK;
    }
    ~JsonObjectImpl()
    {
        for (auto &e : entries_) if (e.second) e.second->Release();
        for (auto *p : retired_) if (p) p->Release();
        pthread_mutex_destroy(&mu_);
    }
public:
    JsonObjectImpl() { val_.outer = this; strable_.outer = this; }
    HRESULT stringify_impl(HSTRING *v)
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = nullptr;
        JsonDepthGuard dg;
        if (!dg.ok) return E_FAIL;
        std::vector<std::pair<std::u16string, IJsonValue_ *>> snap;
        {
            tt::ScopedLock l(mu_);
            snap = entries_;
            readers_++;
        }
        for (auto &e : snap) if (e.second) e.second->AddRef();
        end_read_and_drain();
        std::u16string out = u"{";
        HRESULT hr = S_OK;
        for (size_t i = 0; i < snap.size(); ++i) {
            if (i > 0) out.push_back(u',');
            std::u16string ek = json_escape_u16(snap[i].first);
            std::u16string ev = u"null";
            if (snap[i].second) {
                HSTRING sv = nullptr;
                hr = snap[i].second->Stringify(&sv);
                if (hr < 0) break;
                if (!read_hstring_u16(sv, ev)) { tt_hstring_delete(sv); hr = E_FAIL; break; }
                tt_hstring_delete(sv);
            }
            size_t total_chars = 0;
            if (!tt::checked_add(out.size(), ek.size() + 2, &total_chars) ||
                !tt::checked_add(total_chars, ev.size(), &total_chars) ||
                total_chars > kMaxWinRtBytes / sizeof(char16_t)) {
                hr = E_OUTOFMEMORY;
                break;
            }
            out += ek;
            out.push_back(u':');
            out += ev;
        }
        for (auto &e : snap) if (e.second) e.second->Release();
        if (hr < 0) return hr;
        out.push_back(u'}');
        return make_hstring_u16_out(out, v);
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IJsonObject_) {
            AddRef(); *ppv = static_cast<IJsonObject_ *>(this); return S_OK;
        }
        if (id == IID_IJsonValue_) { AddRef(); *ppv = static_cast<IJsonValue_ *>(&val_); return S_OK; }
        if (id == IID_IStringable_) { AddRef(); *ppv = static_cast<IStringable_ *>(&strable_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IJsonObject_, &IID_IJsonValue_, &IID_IStringable_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Data.Json.JsonObject", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }

    HRESULT WINAPI GetNamedValue(HSTRING name, IJsonValue_ **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        return find_key_addref(name, v);
    }
    HRESULT WINAPI SetNamedValue(HSTRING name, IJsonValue_ *v) override
    {
        if (v && !tt_probe_com_iface(v, 13)) return E_INVALIDARG;
        std::u16string k;
        if (!read_hstring_u16(name, k)) return E_INVALIDARG;
        if (v) v->AddRef();
        IJsonValue_ *to_rel = nullptr;
        bool full = false;
        {
            tt::ScopedLock l(mu_);
            auto it = index_.find(k);
            if (it != index_.end()) {
                IJsonValue_ *old = entries_[it->second].second;
                entries_[it->second].second = v;
                if (old) {
                    if (readers_ > 0) retired_.push_back(old);
                    else to_rel = old;
                }
            } else {
                if (entries_.size() >= kMaxCollectionItems) {
                    full = true;
                } else {
                    size_t idx = entries_.size();
                    entries_.push_back({ k, v });
                    index_.emplace(std::move(k), idx);
                }
            }
        }
        if (full) {
            if (v) v->Release();
            return E_OUTOFMEMORY;
        }
        if (to_rel) to_rel->Release();
        return S_OK;
    }
    /* Internal helper used by JSON parser; steals caller's ref on v */
    HRESULT set_u16_entry_steal(std::u16string k, IJsonValue_ *v)
    {
        if (!v) return E_INVALIDARG;
        IJsonValue_ *to_rel = nullptr;
        bool full = false;
        {
            tt::ScopedLock l(mu_);
            auto it = index_.find(k);
            if (it != index_.end()) {
                to_rel = entries_[it->second].second;
                entries_[it->second].second = v;
            } else {
                if (entries_.size() >= kMaxCollectionItems) {
                    full = true;
                } else {
                    size_t idx = entries_.size();
                    entries_.push_back({ k, v });
                    index_.emplace(std::move(k), idx);
                }
            }
        }
        if (full) { v->Release(); return E_OUTOFMEMORY; }
        if (to_rel) to_rel->Release();
        return S_OK;
    }
    HRESULT WINAPI GetNamedObject(HSTRING name, IJsonObject_ **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        IJsonValue_ *e = nullptr;
        HRESULT hr = find_key_addref(name, &e);
        if (hr < 0) return hr;
        hr = e->GetObject(v);
        e->Release();
        return hr;
    }
    HRESULT WINAPI GetNamedArray(HSTRING name, IJsonArray_ **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        IJsonValue_ *e = nullptr;
        HRESULT hr = find_key_addref(name, &e);
        if (hr < 0) return hr;
        hr = e->GetArray(v);
        e->Release();
        return hr;
    }
    HRESULT WINAPI GetNamedString(HSTRING name, HSTRING *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = nullptr;
        IJsonValue_ *e = nullptr;
        HRESULT hr = find_key_addref(name, &e);
        if (hr < 0) return hr;
        hr = e->GetString(v);
        e->Release();
        return hr;
    }
    HRESULT WINAPI GetNamedNumber(HSTRING name, double *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        IJsonValue_ *e = nullptr;
        HRESULT hr = find_key_addref(name, &e);
        if (hr < 0) return hr;
        hr = e->GetNumber(v);
        e->Release();
        return hr;
    }
    HRESULT WINAPI GetNamedBoolean(HSTRING name, uint8_t *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        IJsonValue_ *e = nullptr;
        HRESULT hr = find_key_addref(name, &e);
        if (hr < 0) return hr;
        hr = e->GetBoolean(v);
        e->Release();
        return hr;
    }
};

class JsonArrayImpl final : public IJsonArray_ {
    LONG refs_ = 1;
    std::vector<IJsonValue_ *> items_;
    struct ValueTearOff final : IJsonValue_ {
        JsonArrayImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_ValueType(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 4 /* Array */; return S_OK; }
        HRESULT WINAPI Stringify(HSTRING *v) override { return outer->stringify_impl(v); }
        HRESULT WINAPI GetString(HSTRING *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = nullptr; return E_ILLEGAL_METHOD_CALL_; }
        HRESULT WINAPI GetNumber(double *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; return E_ILLEGAL_METHOD_CALL_; }
        HRESULT WINAPI GetBoolean(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; return E_ILLEGAL_METHOD_CALL_; }
        HRESULT WINAPI GetArray(IJsonArray_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; outer->AddRef(); *v = outer; return S_OK; }
        HRESULT WINAPI GetObject(IJsonObject_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_ILLEGAL_METHOD_CALL_; }
    };
    struct StringableTearOff final : IStringable_ {
        JsonArrayImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI ToString(HSTRING *v) override { return outer->stringify_impl(v); }
    };
    ValueTearOff val_;
    StringableTearOff strable_;
    ~JsonArrayImpl() { for (auto *i : items_) if (i) i->Release(); }
public:
    JsonArrayImpl() { val_.outer = this; strable_.outer = this; }
    HRESULT stringify_impl(HSTRING *v)
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = nullptr;
        JsonDepthGuard dg;
        if (!dg.ok) return E_FAIL;
        std::u16string out = u"[";
        for (size_t i = 0; i < items_.size(); ++i) {
            if (i > 0) out.push_back(u',');
            std::u16string ev = u"null";
            if (items_[i]) {
                HSTRING sv = nullptr;
                HRESULT hr = items_[i]->Stringify(&sv);
                if (hr < 0) return hr;
                if (!read_hstring_u16(sv, ev)) { tt_hstring_delete(sv); return E_FAIL; }
                tt_hstring_delete(sv);
            }
            size_t total_chars = 0;
            if (!tt::checked_add(out.size(), ev.size() + 2, &total_chars) ||
                total_chars > kMaxWinRtBytes / sizeof(char16_t)) {
                return E_OUTOFMEMORY;
            }
            out += ev;
        }
        out.push_back(u']');
        return make_hstring_u16_out(out, v);
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IJsonArray_) {
            AddRef(); *ppv = static_cast<IJsonArray_ *>(this); return S_OK;
        }
        if (id == IID_IJsonValue_) { AddRef(); *ppv = static_cast<IJsonValue_ *>(&val_); return S_OK; }
        if (id == IID_IStringable_) { AddRef(); *ppv = static_cast<IStringable_ *>(&strable_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IJsonArray_, &IID_IJsonValue_, &IID_IStringable_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Data.Json.JsonArray", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }

    HRESULT WINAPI GetObjectAt(uint32_t idx, IJsonObject_ **v) override { if (!v) return E_INVALIDARG; if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = nullptr; if (idx >= items_.size() || !items_[idx]) return E_BOUNDS; return items_[idx]->GetObject(v); }
    HRESULT WINAPI GetArrayAt(uint32_t idx, IJsonArray_ **v) override { if (!v) return E_INVALIDARG; if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = nullptr; if (idx >= items_.size() || !items_[idx]) return E_BOUNDS; return items_[idx]->GetArray(v); }
    HRESULT WINAPI GetStringAt(uint32_t idx, HSTRING *v) override { if (!v) return E_INVALIDARG; if (!tt_probe_write_obj(v)) return E_POINTER; *v = nullptr; if (idx >= items_.size() || !items_[idx]) return E_BOUNDS; return items_[idx]->GetString(v); }
    HRESULT WINAPI GetNumberAt(uint32_t idx, double *v) override { if (!v) return E_INVALIDARG; if (!tt_probe_write_obj(v)) return E_POINTER; if (idx >= items_.size() || !items_[idx]) return E_BOUNDS; return items_[idx]->GetNumber(v); }
    HRESULT WINAPI GetBooleanAt(uint32_t idx, uint8_t *v) override { if (!v) return E_INVALIDARG; if (!tt_probe_write_obj(v)) return E_POINTER; if (idx >= items_.size() || !items_[idx]) return E_BOUNDS; return items_[idx]->GetBoolean(v); }
    HRESULT push_item_steal(IJsonValue_ *v)
    {
        if (!v) return E_INVALIDARG;
        if (items_.size() >= kMaxCollectionItems) { v->Release(); return E_OUTOFMEMORY; }
        items_.push_back(v);
        return S_OK;
    }
};

struct JsonU16Parser {
    const std::u16string &s;
    size_t pos = 0;
    int depth = 0;

    void skip_ws()
    {
        while (pos < s.size() && (s[pos] == u' ' || s[pos] == u'\t' || s[pos] == u'\r' || s[pos] == u'\n'))
            pos++;
    }
    HRESULT parse_string(std::u16string &out)
    {
        out.clear();
        if (pos >= s.size() || s[pos] != u'"') return WEB_E_INVALID_JSON_STRING_;
        pos++;
        while (pos < s.size()) {
            char16_t c = s[pos++];
            if (c == u'"') return S_OK;
            if (c < 0x20) return WEB_E_INVALID_JSON_STRING_;
            if (c == u'\\') {
                if (pos >= s.size()) return WEB_E_INVALID_JSON_STRING_;
                char16_t e = s[pos++];
                switch (e) {
                case u'"':  out.push_back(u'"'); break;
                case u'\\': out.push_back(u'\\'); break;
                case u'/':  out.push_back(u'/'); break;
                case u'b':  out.push_back(u'\b'); break;
                case u'f':  out.push_back(u'\f'); break;
                case u'n':  out.push_back(u'\n'); break;
                case u'r':  out.push_back(u'\r'); break;
                case u't':  out.push_back(u'\t'); break;
                case u'u': {
                    if (pos + 4 > s.size()) return WEB_E_INVALID_JSON_STRING_;
                    uint16_t code = 0;
                    for (int k = 0; k < 4; ++k) {
                        int hv = tt_hex_val(s[pos++]);
                        if (hv < 0) return WEB_E_INVALID_JSON_STRING_;
                        code = (uint16_t)((code << 4) | hv);
                    }
                    out.push_back((char16_t)code);
                    break;
                }
                default: return WEB_E_INVALID_JSON_STRING_;
                }
            } else {
                out.push_back(c);
            }
        }
        return WEB_E_INVALID_JSON_STRING_;
    }
    HRESULT parse_value(IJsonValue_ **out)
    {
        *out = nullptr;
        skip_ws();
        if (pos >= s.size()) return WEB_E_INVALID_JSON_STRING_;
        char16_t c = s[pos];
        if (c == u'"') {
            std::u16string str;
            HRESULT hr = parse_string(str);
            if (hr < 0) return hr;
            *out = JsonValueImpl::make_str(std::move(str));
            return *out ? S_OK : E_OUTOFMEMORY;
        }
        if (c == u'{') {
            if (depth >= kMaxJsonDepth) return WEB_E_INVALID_JSON_STRING_;
            depth++;
            pos++;
            auto *obj = new (std::nothrow) JsonObjectImpl();
            if (!obj) { depth--; return E_OUTOFMEMORY; }
            skip_ws();
            if (pos < s.size() && s[pos] == u'}') {
                pos++;
                depth--;
                HRESULT hr = obj->QueryInterface(IID_IJsonValue_, (void **)out);
                obj->Release();
                return hr;
            }
            for (;;) {
                skip_ws();
                std::u16string key;
                HRESULT hr = parse_string(key);
                if (hr < 0) { obj->Release(); depth--; return hr; }
                skip_ws();
                if (pos >= s.size() || s[pos] != u':') { obj->Release(); depth--; return WEB_E_INVALID_JSON_STRING_; }
                pos++;
                IJsonValue_ *val = nullptr;
                hr = parse_value(&val);
                if (hr < 0) { obj->Release(); depth--; return hr; }
                hr = obj->set_u16_entry_steal(std::move(key), val);
                if (hr < 0) { obj->Release(); depth--; return hr; }
                skip_ws();
                if (pos >= s.size()) { obj->Release(); depth--; return WEB_E_INVALID_JSON_STRING_; }
                if (s[pos] == u'}') { pos++; break; }
                if (s[pos] != u',') { obj->Release(); depth--; return WEB_E_INVALID_JSON_STRING_; }
                pos++;
            }
            depth--;
            HRESULT hr = obj->QueryInterface(IID_IJsonValue_, (void **)out);
            obj->Release();
            return hr;
        }
        if (c == u'[') {
            if (depth >= kMaxJsonDepth) return WEB_E_INVALID_JSON_STRING_;
            depth++;
            pos++;
            auto *arr = new (std::nothrow) JsonArrayImpl();
            if (!arr) { depth--; return E_OUTOFMEMORY; }
            skip_ws();
            if (pos < s.size() && s[pos] == u']') {
                pos++;
                depth--;
                HRESULT hr = arr->QueryInterface(IID_IJsonValue_, (void **)out);
                arr->Release();
                return hr;
            }
            for (;;) {
                IJsonValue_ *elem = nullptr;
                HRESULT hr = parse_value(&elem);
                if (hr < 0) { arr->Release(); depth--; return hr; }
                hr = arr->push_item_steal(elem);
                if (hr < 0) { arr->Release(); depth--; return hr; }
                skip_ws();
                if (pos >= s.size()) { arr->Release(); depth--; return WEB_E_INVALID_JSON_STRING_; }
                if (s[pos] == u']') { pos++; break; }
                if (s[pos] != u',') { arr->Release(); depth--; return WEB_E_INVALID_JSON_STRING_; }
                pos++;
            }
            depth--;
            HRESULT hr = arr->QueryInterface(IID_IJsonValue_, (void **)out);
            arr->Release();
            return hr;
        }
        if (pos + 4 <= s.size() && s.compare(pos, 4, u"true") == 0) {
            pos += 4;
            *out = JsonValueImpl::make_bool(1);
            return *out ? S_OK : E_OUTOFMEMORY;
        }
        if (pos + 5 <= s.size() && s.compare(pos, 5, u"false") == 0) {
            pos += 5;
            *out = JsonValueImpl::make_bool(0);
            return *out ? S_OK : E_OUTOFMEMORY;
        }
        if (pos + 4 <= s.size() && s.compare(pos, 4, u"null") == 0) {
            pos += 4;
            *out = JsonValueImpl::make_null();
            return *out ? S_OK : E_OUTOFMEMORY;
        }
        /* Number (RFC 8259) */
        size_t start = pos;
        if (s[pos] == u'-') pos++;
        if (pos >= s.size() || s[pos] < u'0' || s[pos] > u'9') return WEB_E_INVALID_JSON_STRING_;
        if (s[pos] == u'0') {
            pos++;
            if (pos < s.size() && s[pos] >= u'0' && s[pos] <= u'9') return WEB_E_INVALID_JSON_STRING_;
        } else {
            while (pos < s.size() && s[pos] >= u'0' && s[pos] <= u'9') pos++;
        }
        if (pos < s.size() && s[pos] == u'.') {
            pos++;
            if (pos >= s.size() || s[pos] < u'0' || s[pos] > u'9') return WEB_E_INVALID_JSON_STRING_;
            while (pos < s.size() && s[pos] >= u'0' && s[pos] <= u'9') pos++;
        }
        if (pos < s.size() && (s[pos] == u'e' || s[pos] == u'E')) {
            pos++;
            if (pos < s.size() && (s[pos] == u'+' || s[pos] == u'-')) pos++;
            if (pos >= s.size() || s[pos] < u'0' || s[pos] > u'9') return WEB_E_INVALID_JSON_STRING_;
            while (pos < s.size() && s[pos] >= u'0' && s[pos] <= u'9') pos++;
        }
        std::string num_str;
        num_str.reserve(pos - start);
        for (size_t k = start; k < pos; ++k) num_str.push_back((char)s[k]);
        char *endp = nullptr;
        static const locale_t c_num = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);   /* '.' whatever the host LC_NUMERIC */
        errno = 0;
        double d = c_num ? strtod_l(num_str.c_str(), &endp, c_num) : strtod(num_str.c_str(), &endp);
        if (!endp || *endp != '\0') return WEB_E_INVALID_JSON_STRING_;
        if (errno == ERANGE || !std::isfinite(d)) return WEB_E_INVALID_JSON_NUMBER_;
        *out = JsonValueImpl::make_num(d);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
};

static HRESULT parse_json_u16(const std::u16string &s, IJsonValue_ **out)
{
    if (s.size() > kMaxJsonParseBytes) return E_OUTOFMEMORY;
    JsonU16Parser p{ s, 0, 0 };
    HRESULT hr = p.parse_value(out);
    if (hr < 0) return hr;
    p.skip_ws();
    if (p.pos != s.size()) {
        if (*out) { (*out)->Release(); *out = nullptr; }
        return WEB_E_INVALID_JSON_STRING_;
    }
    return S_OK;
}

class JsonValueFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct StaticsTearOff final : IJsonValueStatics_ {
        JsonValueFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Parse(HSTRING input, IJsonValue_ **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            std::u16string s;
            if (!read_hstring_u16(input, s)) return E_INVALIDARG;
            return parse_json_u16(s, v);
        }
        HRESULT WINAPI TryParse(HSTRING input, IJsonValue_ **res, uint8_t *ok) override
        {
            if (!tt_probe_out_ptr((void **)res) || !tt_probe_write_obj(ok)) return E_POINTER;
            *ok = 0;
            std::u16string s;
            if (!read_hstring_u16(input, s)) return E_INVALIDARG;
            HRESULT hr = parse_json_u16(s, res);
            *ok = (hr == S_OK) ? 1 : 0;
            return S_OK;
        }
        HRESULT WINAPI CreateBooleanValue(uint8_t input, IJsonValue_ **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            *v = JsonValueImpl::make_bool(input);
            return *v ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI CreateNumberValue(double input, IJsonValue_ **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            if (!std::isfinite(input)) return E_INVALIDARG;
            *v = JsonValueImpl::make_num(input);
            return *v ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI CreateStringValue(HSTRING input, IJsonValue_ **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            std::u16string s;
            if (!read_hstring_u16(input, s)) return E_INVALIDARG;
            *v = JsonValueImpl::make_str(std::move(s));
            return *v ? S_OK : E_OUTOFMEMORY;
        }
    };
    StaticsTearOff statics_;
public:
    ~JsonValueFactory() = default;
    JsonValueFactory() { statics_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IJsonValueStatics_) { AddRef(); *ppv = static_cast<IJsonValueStatics_ *>(&statics_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IJsonValueStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (!tt_probe_out_ptr((void **)out)) return E_POINTER; *out = JsonValueImpl::make_null(); return *out ? S_OK : E_OUTOFMEMORY; }
};

class JsonObjectFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
public:
    ~JsonObjectFactory() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        *out = new (std::nothrow) JsonObjectImpl();
        return *out ? S_OK : E_OUTOFMEMORY;
    }
};

class JsonArrayFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
public:
    ~JsonArrayFactory() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        *out = new (std::nothrow) JsonArrayImpl();
        return *out ? S_OK : E_OUTOFMEMORY;
    }
};

/* ============================================================================
 * 10. windows.ui.dll WinRT classes (4):
 *     - Windows.UI.ViewManagement.AccessibilitySettings
 *     - Windows.UI.ViewManagement.InputPane
 *     - Windows.UI.ViewManagement.UISettings
 *     - Windows.UI.ViewManagement.UIViewSettings
 * ============================================================================ */

TT_GUID(IID_IAccessibilitySettings_,  0xfe0e8147, 0xc4c0, 0x4562, 0xb9,0x62, 0x13,0x27,0xb5,0x2a,0xd5,0xb9);
TT_GUID(IID_IInputPane_,              0x640ada70, 0x06f3, 0x4c87, 0xa6,0x78, 0x98,0x29,0xc9,0x12,0x7c,0x28);
TT_GUID(IID_IInputPaneStatics_,       0x95f4af3a, 0xef47, 0x424a, 0x97,0x41, 0xfd,0x28,0x15,0xeb,0xa2,0xbd);
TT_GUID(IID_IInputPaneStatics2_,      0x1b63529b, 0xd9ec, 0x4531, 0x84,0x45, 0x71,0xba,0xb9,0xfb,0x82,0x8e);
TT_GUID(IID_IUISettings_,             0x85361600, 0x1c63, 0x4627, 0xbc,0xb1, 0x3a,0x89,0xe0,0xbc,0x9c,0x55);
TT_GUID(IID_IUISettings2_,            0xbad82401, 0x2721, 0x44f9, 0xbb,0x91, 0x2b,0xb2,0x28,0xbe,0x44,0x2f);
TT_GUID(IID_IUISettings3_,            0x03021be4, 0x5254, 0x4781, 0x81,0x94, 0x51,0x68,0xf7,0xd0,0x6d,0x7b);
TT_GUID(IID_IUIViewSettings_,         0xc63657f6, 0x8850, 0x470d, 0x88,0xf8, 0x45,0x5e,0x16,0xea,0x2c,0x26);
TT_GUID(IID_IUIViewSettingsStatics_,  0x595c97a5, 0xf8f6, 0x41cf, 0xb0,0xfb, 0xaa,0xcd,0xb8,0x1f,0xd5,0xf6);

struct IAccessibilitySettings_ : tt::IInspectable {
    virtual HRESULT WINAPI get_HighContrast(uint8_t *v) = 0;
    virtual HRESULT WINAPI get_HighContrastScheme(HSTRING *v) = 0;
    virtual HRESULT WINAPI add_HighContrastChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_HighContrastChanged(EventRegistrationToken t) = 0;
};

class AccessibilitySettingsImpl final : public IAccessibilitySettings_ {
    LONG refs_ = 1;
    WeakRefSourceTearOff weak_;
    ~AccessibilitySettingsImpl() { weak_.destroy(); }
public:
    AccessibilitySettingsImpl() { weak_.init(this, &refs_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IAccessibilitySettings_) {
            AddRef(); *ppv = static_cast<IAccessibilitySettings_ *>(this); return S_OK;
        }
        if (id == IID_IWeakReferenceSource_) { AddRef(); *ppv = static_cast<IWeakReferenceSource_ *>(&weak_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IAccessibilitySettings_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.UI.ViewManagement.AccessibilitySettings", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_HighContrast(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI get_HighContrastScheme(HSTRING *v) override { return make_hstring_out(u"", v); }
    HRESULT WINAPI add_HighContrastChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_HighContrastChanged(EventRegistrationToken) override { return S_OK; }
};

class AccessibilitySettingsFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
public:
    ~AccessibilitySettingsFactory() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        *out = new (std::nothrow) AccessibilitySettingsImpl();
        return *out ? S_OK : E_OUTOFMEMORY;
    }
};

struct IInputPane_ : tt::IInspectable {
    virtual HRESULT WINAPI add_Showing(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_Showing(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_Hiding(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_Hiding(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI get_OccludedRect(WinRtRect *v) = 0;
};
struct IInputPaneStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI GetForCurrentView(IInputPane_ **v) = 0;
};
struct IInputPaneStatics2_ : tt::IInspectable {
    virtual HRESULT WINAPI GetForUIContext(tt::IInspectable *ctx, IInputPane_ **v) = 0;
};

class InputPaneImpl final : public IInputPane_ {
    LONG refs_ = 1;
    ~InputPaneImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IInputPane_) {
            AddRef(); *ppv = static_cast<IInputPane_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IInputPane_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.UI.ViewManagement.InputPane", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI add_Showing(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_Showing(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_Hiding(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_Hiding(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI get_OccludedRect(WinRtRect *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = { 0, 0, 0, 0 }; return S_OK; }
};

class InputPaneFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IInputPaneStatics_ {
        InputPaneFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetForCurrentView(IInputPane_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) InputPaneImpl(); return *v ? S_OK : E_OUTOFMEMORY; }
    };
    struct S2 final : IInputPaneStatics2_ {
        InputPaneFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetForUIContext(tt::IInspectable *, IInputPane_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) InputPaneImpl(); return *v ? S_OK : E_OUTOFMEMORY; }
    };
    S1 s1_; S2 s2_;
public:
    ~InputPaneFactory() = default;
    InputPaneFactory() { s1_.outer = this; s2_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IInputPaneStatics_) { AddRef(); *ppv = static_cast<IInputPaneStatics_ *>(&s1_); return S_OK; }
        if (id == IID_IInputPaneStatics2_) { AddRef(); *ppv = static_cast<IInputPaneStatics2_ *>(&s2_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IInputPaneStatics_, &IID_IInputPaneStatics2_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IUISettings_ : tt::IInspectable {
    virtual HRESULT WINAPI get_HandPreference(int32_t *v) = 0;
    virtual HRESULT WINAPI get_CursorSize(WinRtSize *v) = 0;
    virtual HRESULT WINAPI get_ScrollBarSize(WinRtSize *v) = 0;
    virtual HRESULT WINAPI get_ScrollBarArrowSize(WinRtSize *v) = 0;
    virtual HRESULT WINAPI get_ScrollBarThumbBoxSize(WinRtSize *v) = 0;
    virtual HRESULT WINAPI get_MessageDuration(uint32_t *v) = 0;
    virtual HRESULT WINAPI get_AnimationsEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI get_CaretBrowsingEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI get_CaretBlinkRate(uint32_t *v) = 0;
    virtual HRESULT WINAPI get_CaretWidth(uint32_t *v) = 0;
    virtual HRESULT WINAPI get_DoubleClickTime(uint32_t *v) = 0;
    virtual HRESULT WINAPI get_MouseHoverTime(uint32_t *v) = 0;
    virtual HRESULT WINAPI UIElementColor(int32_t elem, WinRtColor *v) = 0;
};
struct IUISettings2_ : tt::IInspectable {
    virtual HRESULT WINAPI get_TextScaleFactor(double *v) = 0;
    virtual HRESULT WINAPI add_TextScaleFactorChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_TextScaleFactorChanged(EventRegistrationToken t) = 0;
};
struct IUISettings3_ : tt::IInspectable {
    virtual HRESULT WINAPI GetColorValue(int32_t colorType, WinRtColor *v) = 0;
    virtual HRESULT WINAPI add_ColorValuesChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_ColorValuesChanged(EventRegistrationToken t) = 0;
};

static bool ui_is_light_theme()
{
    auto reg_open = lookup_api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExW");
    auto reg_qval = lookup_api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("advapi32", "RegQueryValueExW");
    auto reg_close = lookup_api<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey");
    if (!reg_open || !reg_qval || !reg_close) return true;
    HANDLE hk = nullptr;
    if (reg_open((HANDLE)(uintptr_t)0x80000001u, (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", 0, 0x0001 /* KEY_QUERY_VALUE */, &hk) != 0)
        return true;
    DWORD val = 1, type = 0, sz = sizeof(val);
    bool light = (reg_qval(hk, (const WCHAR *)u"AppsUseLightTheme", nullptr, &type, (BYTE *)&val, &sz) == 0 && type == 4 /* REG_DWORD */) ? (val != 0) : true;
    reg_close(hk);
    return light;
}

static void ui_get_accent_palette(uint32_t pal[8])
{
    static const uint32_t kDefaultPal[8] = {
        0x00ffda99u, 0x00ffc466u, 0x00ffad33u, 0x00d77800u,
        0x00b06100u, 0x008a4c00u, 0x00643700u, 0x00888888u,
    };
    memcpy(pal, kDefaultPal, sizeof(kDefaultPal));
    auto reg_open = lookup_api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExW");
    auto reg_create = lookup_api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *)>("advapi32", "RegCreateKeyExW");
    auto reg_qval = lookup_api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("advapi32", "RegQueryValueExW");
    auto reg_sval = lookup_api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)>("advapi32", "RegSetValueExW");
    auto reg_close = lookup_api<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey");
    if (!reg_open || !reg_qval || !reg_close) return;
    const WCHAR *sub = (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Accent";
    const WCHAR *val_name = (const WCHAR *)u"AccentPalette";
    HANDLE hk = nullptr;
    bool loaded = false;
    if (reg_open((HANDLE)(uintptr_t)0x80000001u, sub, 0, 0x0001 /* KEY_QUERY_VALUE */, &hk) == 0) {
        uint32_t tmp[8] = {};
        DWORD type = 0, sz = sizeof(tmp);
        if (reg_qval(hk, val_name, nullptr, &type, (BYTE *)tmp, &sz) == 0 && type == 3 /* REG_BINARY */ && sz == sizeof(tmp)) {
            memcpy(pal, tmp, sizeof(tmp));
            loaded = true;
        }
        reg_close(hk);
    }
    if (!loaded && reg_create && reg_sval) {
        HANDLE wkh = nullptr;
        if (reg_create((HANDLE)(uintptr_t)0x80000001u, sub, 0, nullptr, 0, 0x0002 /* KEY_SET_VALUE */, nullptr, &wkh, nullptr) == 0) {
            reg_sval(wkh, val_name, 0, 3 /* REG_BINARY */, (const BYTE *)pal, 8u * sizeof(uint32_t));
            reg_close(wkh);
        }
    }
}

class UISettingsImpl final : public IUISettings_ {
    LONG refs_ = 1;
    struct S2 final : IUISettings2_ {
        UISettingsImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_TextScaleFactor(double *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 1.0; return S_OK; }
        HRESULT WINAPI add_TextScaleFactorChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
        HRESULT WINAPI remove_TextScaleFactorChanged(EventRegistrationToken) override { return S_OK; }
    };
    struct S3 final : IUISettings3_ {
        UISettingsImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetColorValue(int32_t ct, WinRtColor *v) override
        {
            if (!tt_probe_write_obj(v)) return E_POINTER;
            if (ct == 0 /* Background */) {
                *v = ui_is_light_theme() ? WinRtColor{ 255, 255, 255, 255 } : WinRtColor{ 255, 0, 0, 0 };
                return S_OK;
            }
            if (ct == 1 /* Foreground */) {
                *v = ui_is_light_theme() ? WinRtColor{ 255, 0, 0, 0 } : WinRtColor{ 255, 255, 255, 255 };
                return S_OK;
            }
            if (ct >= 2 && ct <= 8) {
                uint32_t pal[8];
                ui_get_accent_palette(pal);
                uint32_t c = pal[8 - ct];
                *v = { 255, (uint8_t)(c & 0xFFu), (uint8_t)((c >> 8) & 0xFFu), (uint8_t)((c >> 16) & 0xFFu) };
                return S_OK;
            }
            *v = { 255, 0, 120, 215 };
            return S_OK;
        }
        HRESULT WINAPI add_ColorValuesChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
        HRESULT WINAPI remove_ColorValuesChanged(EventRegistrationToken) override { return S_OK; }
    };
    S2 s2_; S3 s3_;
    WeakRefSourceTearOff weak_;
    ~UISettingsImpl() { weak_.destroy(); }
public:
    UISettingsImpl() { s2_.outer = this; s3_.outer = this; weak_.init(this, &refs_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IUISettings_) {
            AddRef(); *ppv = static_cast<IUISettings_ *>(this); return S_OK;
        }
        if (id == IID_IUISettings2_) { AddRef(); *ppv = static_cast<IUISettings2_ *>(&s2_); return S_OK; }
        if (id == IID_IUISettings3_) { AddRef(); *ppv = static_cast<IUISettings3_ *>(&s3_); return S_OK; }
        if (id == IID_IWeakReferenceSource_) { AddRef(); *ppv = static_cast<IWeakReferenceSource_ *>(&weak_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IUISettings_, &IID_IUISettings2_, &IID_IUISettings3_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.UI.ViewManagement.UISettings", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }

    HRESULT WINAPI get_HandPreference(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 1 /* RightHanded */; return S_OK; }
    HRESULT WINAPI get_CursorSize(WinRtSize *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = { 32.0f, 32.0f }; return S_OK; }
    HRESULT WINAPI get_ScrollBarSize(WinRtSize *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = { 17.0f, 17.0f }; return S_OK; }
    HRESULT WINAPI get_ScrollBarArrowSize(WinRtSize *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = { 17.0f, 17.0f }; return S_OK; }
    HRESULT WINAPI get_ScrollBarThumbBoxSize(WinRtSize *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = { 17.0f, 17.0f }; return S_OK; }
    HRESULT WINAPI get_MessageDuration(uint32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 5; return S_OK; }
    HRESULT WINAPI get_AnimationsEnabled(uint8_t *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        BOOL enabled = 1;
        auto spi = lookup_api<BOOL (WINAPI *)(UINT, UINT, void *, UINT)>("user32", "SystemParametersInfoW");
        if (spi) spi(0x1042 /* SPI_GETCLIENTAREAANIMATION */, 0, &enabled, 0);
        *v = enabled ? 1 : 0;
        return S_OK;
    }
    HRESULT WINAPI get_CaretBrowsingEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI get_CaretBlinkRate(uint32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 530; return S_OK; }
    HRESULT WINAPI get_CaretWidth(uint32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 1; return S_OK; }
    HRESULT WINAPI get_DoubleClickTime(uint32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 500; return S_OK; }
    HRESULT WINAPI get_MouseHoverTime(uint32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 400; return S_OK; }
    HRESULT WINAPI UIElementColor(int32_t et, WinRtColor *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        static const int kSysColorMap[13] = { 2, 1, 15, 18, 9, 17, 13, 14, 26, 3, 19, 5, 8 };
        if (et >= 0 && et < 13) {
            auto gsc = lookup_api<DWORD (WINAPI *)(int)>("user32", "GetSysColor");
            DWORD cr = gsc ? gsc(kSysColorMap[et]) : 0u;
            *v = { 255, (uint8_t)(cr & 0xFFu), (uint8_t)((cr >> 8) & 0xFFu), (uint8_t)((cr >> 16) & 0xFFu) };
            return S_OK;
        }
        *v = { 0, 0, 0, 0 };
        return S_OK;
    }
};

class UISettingsFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
public:
    ~UISettingsFactory() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        *out = new (std::nothrow) UISettingsImpl();
        return *out ? S_OK : E_OUTOFMEMORY;
    }
};

struct IUIViewSettings_ : tt::IInspectable {
    virtual HRESULT WINAPI get_UserInteractionMode(int32_t *v) = 0;
};
struct IUIViewSettingsStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI GetForCurrentView(IUIViewSettings_ **v) = 0;
};

class UIViewSettingsImpl final : public IUIViewSettings_ {
    LONG refs_ = 1;
    ~UIViewSettingsImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IUIViewSettings_) {
            AddRef(); *ppv = static_cast<IUIViewSettings_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IUIViewSettings_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.UI.ViewManagement.UIViewSettings", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_UserInteractionMode(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0 /* Mouse */; return S_OK; }
};

class UIViewSettingsFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IUIViewSettingsStatics_ {
        UIViewSettingsFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetForCurrentView(IUIViewSettings_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) UIViewSettingsImpl(); return *v ? S_OK : E_OUTOFMEMORY; }
    };
    S1 s1_;
public:
    ~UIViewSettingsFactory() = default;
    UIViewSettingsFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IUIViewSettingsStatics_) { AddRef(); *ppv = static_cast<IUIViewSettingsStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IUIViewSettingsStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ============================================================================
 * 11. windows.ui.core.textinput.dll WinRT classes (2):
 *     - Windows.UI.ViewManagement.Core.CoreInputView
 *     - Windows.UI.Text.Core.CoreTextServicesManager
 * ============================================================================ */

TT_GUID(IID_ICoreInputView_,                0xc770cd7a, 0x7001, 0x4c32, 0xbf,0x94, 0x25,0xc1,0xf5,0x54,0xcb,0xf1);
TT_GUID(IID_ICoreInputViewStatics_,         0x7d9b97cd, 0xedbe, 0x49cf, 0xa5,0x4f, 0x33,0x7d,0xe0,0x52,0x90,0x7f);
TT_GUID(IID_ICoreInputViewStatics2_,        0x7ebc0862, 0xd049, 0x4e52, 0x87,0xb0, 0x1e,0x90,0xe9,0x8c,0x49,0xed);
TT_GUID(IID_ICoreTextServicesManager_,      0xc2507d83, 0x6e0a, 0x4a8a, 0xbd,0xf8, 0x19,0x48,0x87,0x48,0x54,0xba);
TT_GUID(IID_ICoreTextServicesManagerStatics_, 0x1520a388, 0xe2cf, 0x4d65, 0xae,0xb9, 0xb3,0x2d,0x86,0xfe,0x39,0xb9);

struct ICoreInputView_ : tt::IInspectable {
    virtual HRESULT WINAPI add_OcclusionsChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_OcclusionsChanged(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI GetCoreInputViewOcclusions(IVectorView_<tt::IInspectable *> **res) = 0;
    virtual HRESULT WINAPI TryShowPrimaryView(uint8_t *res) = 0;
    virtual HRESULT WINAPI TryHidePrimaryView(uint8_t *res) = 0;
};
struct ICoreInputViewStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI GetForCurrentView(ICoreInputView_ **res) = 0;
};
struct ICoreInputViewStatics2_ : tt::IInspectable {
    virtual HRESULT WINAPI GetForUIContext(tt::IInspectable *ctx, ICoreInputView_ **res) = 0;
};

TT_GUID(IID_ICoreInputView2_, 0x0ed726c1, 0xe09a, 0x4ae8, 0xae,0xdf, 0xdf,0xa4,0x85,0x7d,0x1a,0x01);
TT_GUID(IID_ICoreInputView3_, 0xbc941653, 0x3ab9, 0x4849, 0x8f,0x58, 0x46,0xe7,0xf0,0x35,0x3c,0xfc);
TT_GUID(IID_ICoreInputView4_, 0x002863d6, 0xd9ef, 0x57eb, 0x8c,0xef, 0x77,0xf6,0xce,0x1b,0x7e,0xe7);
struct ICoreInputView2_ : tt::IInspectable {
    virtual HRESULT WINAPI add_XYFocusTransferringFromPrimaryView(tt::IUnknown *, EventRegistrationToken *) = 0;
    virtual HRESULT WINAPI remove_XYFocusTransferringFromPrimaryView(EventRegistrationToken) = 0;
    virtual HRESULT WINAPI add_XYFocusTransferredToPrimaryView(tt::IUnknown *, EventRegistrationToken *) = 0;
    virtual HRESULT WINAPI remove_XYFocusTransferredToPrimaryView(EventRegistrationToken) = 0;
    virtual HRESULT WINAPI TryTransferXYFocusToPrimaryView(WinRtRect, int32_t, uint8_t *) = 0;
};
struct ICoreInputView3_ : tt::IInspectable {
    virtual HRESULT WINAPI TryShow(uint8_t *) = 0;
    virtual HRESULT WINAPI TryShowWithKind(int32_t, uint8_t *) = 0;
    virtual HRESULT WINAPI TryHide(uint8_t *) = 0;
};
struct ICoreInputView4_ : tt::IInspectable {
    virtual HRESULT WINAPI add_PrimaryViewShowing(tt::IUnknown *, EventRegistrationToken *) = 0;
    virtual HRESULT WINAPI remove_PrimaryViewShowing(EventRegistrationToken) = 0;
    virtual HRESULT WINAPI add_PrimaryViewHiding(tt::IUnknown *, EventRegistrationToken *) = 0;
    virtual HRESULT WINAPI remove_PrimaryViewHiding(EventRegistrationToken) = 0;
};

class CoreInputViewImpl final : public ICoreInputView_ {
    LONG refs_ = 1;
    WeakRefSourceTearOff weak_;
    struct V2 final : ICoreInputView2_ {
        CoreInputViewImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI add_XYFocusTransferringFromPrimaryView(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
        HRESULT WINAPI remove_XYFocusTransferringFromPrimaryView(EventRegistrationToken) override { return S_OK; }
        HRESULT WINAPI add_XYFocusTransferredToPrimaryView(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
        HRESULT WINAPI remove_XYFocusTransferredToPrimaryView(EventRegistrationToken) override { return S_OK; }
        HRESULT WINAPI TryTransferXYFocusToPrimaryView(WinRtRect, int32_t, uint8_t *r) override { if (!tt_probe_write_obj(r)) return E_POINTER; *r = 0; return S_OK; }
    };
    struct V3 final : ICoreInputView3_ {
        CoreInputViewImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI TryShow(uint8_t *r) override { if (!tt_probe_write_obj(r)) return E_POINTER; *r = 0; return S_OK; }
        HRESULT WINAPI TryShowWithKind(int32_t, uint8_t *r) override { if (!tt_probe_write_obj(r)) return E_POINTER; *r = 0; return S_OK; }
        HRESULT WINAPI TryHide(uint8_t *r) override { if (!tt_probe_write_obj(r)) return E_POINTER; *r = 0; return S_OK; }
    };
    struct V4 final : ICoreInputView4_ {
        CoreInputViewImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI add_PrimaryViewShowing(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
        HRESULT WINAPI remove_PrimaryViewShowing(EventRegistrationToken) override { return S_OK; }
        HRESULT WINAPI add_PrimaryViewHiding(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
        HRESULT WINAPI remove_PrimaryViewHiding(EventRegistrationToken) override { return S_OK; }
    };
    V2 v2_; V3 v3_; V4 v4_;
    ~CoreInputViewImpl() { weak_.destroy(); }
public:
    CoreInputViewImpl() { v2_.outer = this; v3_.outer = this; v4_.outer = this; weak_.init(this, &refs_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_ICoreInputView_) {
            AddRef(); *ppv = static_cast<ICoreInputView_ *>(this); return S_OK;
        }
        if (id == IID_IWeakReferenceSource_) { AddRef(); *ppv = static_cast<IWeakReferenceSource_ *>(&weak_); return S_OK; }
        if (id == IID_ICoreInputView2_) { AddRef(); *ppv = static_cast<ICoreInputView2_ *>(&v2_); return S_OK; }
        if (id == IID_ICoreInputView3_) { AddRef(); *ppv = static_cast<ICoreInputView3_ *>(&v3_); return S_OK; }
        if (id == IID_ICoreInputView4_) { AddRef(); *ppv = static_cast<ICoreInputView4_ *>(&v4_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ICoreInputView_, &IID_ICoreInputView2_, &IID_ICoreInputView3_, &IID_ICoreInputView4_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.UI.ViewManagement.Core.CoreInputView", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI add_OcclusionsChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_OcclusionsChanged(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI GetCoreInputViewOcclusions(IVectorView_<tt::IInspectable *> **res) override
    {
        if (!tt_probe_out_ptr((void **)res)) return E_POINTER;
        *res = new (std::nothrow) EmptyVectorView<tt::IInspectable *>(IID_IVectorView_CoreInputOccl, IID_IIterable_CoreInputOccl, IID_IIterator_CoreInputOccl);
        return *res ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI TryShowPrimaryView(uint8_t *r) override { if (!tt_probe_write_obj(r)) return E_POINTER; *r = 0; return S_OK; }
    HRESULT WINAPI TryHidePrimaryView(uint8_t *r) override { if (!tt_probe_write_obj(r)) return E_POINTER; *r = 0; return S_OK; }
};

class CoreInputViewFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : ICoreInputViewStatics_ {
        CoreInputViewFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetForCurrentView(ICoreInputView_ **r) override { if (!tt_probe_out_ptr((void **)r)) return E_POINTER; *r = new (std::nothrow) CoreInputViewImpl(); return *r ? S_OK : E_OUTOFMEMORY; }
    };
    struct S2 final : ICoreInputViewStatics2_ {
        CoreInputViewFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetForUIContext(tt::IInspectable *, ICoreInputView_ **r) override { if (!tt_probe_out_ptr((void **)r)) return E_POINTER; *r = new (std::nothrow) CoreInputViewImpl(); return *r ? S_OK : E_OUTOFMEMORY; }
    };
    S1 s1_; S2 s2_;
public:
    ~CoreInputViewFactory() = default;
    CoreInputViewFactory() { s1_.outer = this; s2_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ICoreInputViewStatics_) { AddRef(); *ppv = static_cast<ICoreInputViewStatics_ *>(&s1_); return S_OK; }
        if (id == IID_ICoreInputViewStatics2_) { AddRef(); *ppv = static_cast<ICoreInputViewStatics2_ *>(&s2_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ICoreInputViewStatics_, &IID_ICoreInputViewStatics2_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct ICoreTextServicesManager_ : tt::IInspectable {
    virtual HRESULT WINAPI get_InputLanguage(ILanguage_ **value) = 0;
    virtual HRESULT WINAPI add_InputLanguageChanged(tt::IUnknown *h, EventRegistrationToken *c) = 0;
    virtual HRESULT WINAPI remove_InputLanguageChanged(EventRegistrationToken c) = 0;
    virtual HRESULT WINAPI CreateEditContext(tt::IInspectable **out) = 0;
};
struct ICoreTextServicesManagerStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI GetForCurrentView(ICoreTextServicesManager_ **value) = 0;
};

class CoreTextServicesManagerImpl final : public ICoreTextServicesManager_ {
    LONG refs_ = 1;
    ~CoreTextServicesManagerImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_ICoreTextServicesManager_) {
            AddRef(); *ppv = static_cast<ICoreTextServicesManager_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ICoreTextServicesManager_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.UI.Text.Core.CoreTextServicesManager", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_InputLanguage(ILanguage_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) LanguageImpl(u"en-US"); return *v ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI add_InputLanguageChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_InputLanguageChanged(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI CreateEditContext(tt::IInspectable **out) override { if (!tt_probe_out_ptr((void **)out)) return E_POINTER; return E_NOTIMPL; }
};

class CoreTextServicesManagerFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : ICoreTextServicesManagerStatics_ {
        CoreTextServicesManagerFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetForCurrentView(ICoreTextServicesManager_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) CoreTextServicesManagerImpl(); return *v ? S_OK : E_OUTOFMEMORY; }
    };
    S1 s1_;
public:
    ~CoreTextServicesManagerFactory() = default;
    CoreTextServicesManagerFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ICoreTextServicesManagerStatics_) { AddRef(); *ppv = static_cast<ICoreTextServicesManagerStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ICoreTextServicesManagerStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ============================================================================
 * 12. dataexchange.dll & hvsimanagementapi.dll WinRT classes (2):
 *     - Windows.ApplicationModel.DataTransfer.DragDrop.Core.CoreDragDropManager
 *     - Windows.Security.Isolation.IsolatedWindowsEnvironmentHost
 * ============================================================================ */

TT_GUID(IID_ICoreDragDropManager_,        0x7d56d344, 0x8464, 0x4faf, 0xaa,0x49, 0x37,0xea,0x6e,0x2d,0x7b,0xd1);
TT_GUID(IID_ICoreDragDropManagerStatics_, 0x9542fdca, 0xda12, 0x4c1c, 0x8d,0x06, 0x04,0x1d,0xb2,0x97,0x33,0xc3);
TT_GUID(IID_IIsoWinEnvHostStatics_,       0x2c0e22c7, 0x05a0, 0x517a, 0xb8,0x1c, 0x6e,0xe8,0x79,0x0c,0x38,0x1f);

struct ICoreDragDropManager_ : tt::IInspectable {
    virtual HRESULT WINAPI add_TargetRequested(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_TargetRequested(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI get_AreConcurrentOperationsEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_AreConcurrentOperationsEnabled(uint8_t v) = 0;
};
TT_GUID(IID_IDragDropManagerInterop_, 0x5ad8cba7, 0x4c01, 0x4dac, 0x90,0x74, 0x82,0x78,0x94,0x29,0x2d,0x63);

struct ICoreDragDropManagerStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI GetForCurrentView(ICoreDragDropManager_ **v) = 0;
};
struct IDragDropManagerInterop_ : tt::IInspectable {
    virtual HRESULT WINAPI GetForWindow(HWND hwnd, const GUID &riid, void **ppv) = 0;
};

class CoreDragDropManagerImpl final : public ICoreDragDropManager_ {
    LONG refs_ = 1;
    uint8_t concurrent_ = 0;
    WeakRefSourceTearOff weak_;
    ~CoreDragDropManagerImpl() { weak_.destroy(); }
public:
    CoreDragDropManagerImpl() { weak_.init(this, &refs_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_ICoreDragDropManager_) {
            AddRef(); *ppv = static_cast<ICoreDragDropManager_ *>(this); return S_OK;
        }
        if (id == IID_IWeakReferenceSource_) { AddRef(); *ppv = static_cast<IWeakReferenceSource_ *>(&weak_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ICoreDragDropManager_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.ApplicationModel.DataTransfer.DragDrop.Core.CoreDragDropManager", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI add_TargetRequested(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_TargetRequested(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI get_AreConcurrentOperationsEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = concurrent_; return S_OK; }
    HRESULT WINAPI put_AreConcurrentOperationsEnabled(uint8_t v) override { concurrent_ = v ? 1 : 0; return S_OK; }
};

class CoreDragDropManagerFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : ICoreDragDropManagerStatics_ {
        CoreDragDropManagerFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetForCurrentView(ICoreDragDropManager_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) CoreDragDropManagerImpl(); return *v ? S_OK : E_OUTOFMEMORY; }
    };
    struct InteropTearOff final : IDragDropManagerInterop_ {
        CoreDragDropManagerFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetForWindow(HWND hwnd, const GUID &riid, void **ppv) override
        {
            if (!tt_probe_out_ptr(ppv)) return E_POINTER;
            GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            if (!hwnd) return (HRESULT)0x80070578u; /* HRESULT_FROM_WIN32(ERROR_INVALID_WINDOW_HANDLE) */
            auto get_desktop = lookup_api<HWND (WINAPI *)(void)>("user32", "GetDesktopWindow");
            if (get_desktop && hwnd == get_desktop()) return E_ACCESSDENIED_;
            auto is_win = lookup_api<BOOL (WINAPI *)(HWND)>("user32", "IsWindow");
            if (is_win && !is_win(hwnd)) return (HRESULT)0x80070578u;
            auto *mgr = new (std::nothrow) CoreDragDropManagerImpl();
            if (!mgr) return E_OUTOFMEMORY;
            HRESULT hr = mgr->QueryInterface(id, ppv);
            mgr->Release();
            return hr;
        }
    };
    S1 s1_;
    InteropTearOff interop_;
    ~CoreDragDropManagerFactory() = default;
public:
    CoreDragDropManagerFactory() { s1_.outer = this; interop_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ICoreDragDropManagerStatics_) { AddRef(); *ppv = static_cast<ICoreDragDropManagerStatics_ *>(&s1_); return S_OK; }
        if (id == IID_IDragDropManagerInterop_) { AddRef(); *ppv = static_cast<IDragDropManagerInterop_ *>(&interop_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ICoreDragDropManagerStatics_, &IID_IDragDropManagerInterop_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IIsolatedWindowsEnvironmentHostStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_IsReady(uint8_t *v) = 0;
    virtual HRESULT WINAPI get_HostErrors(IVectorView_<int32_t> **v) = 0;
};

class IsolatedWindowsEnvironmentHostFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IIsolatedWindowsEnvironmentHostStatics_ {
        IsolatedWindowsEnvironmentHostFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_IsReady(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
        HRESULT WINAPI get_HostErrors(IVectorView_<int32_t> **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            *v = new (std::nothrow) EmptyVectorView<int32_t>(IID_IVectorView_IsoHostError, IID_IIterable_IsoHostError, IID_IIterator_IsoHostError);
            return *v ? S_OK : E_OUTOFMEMORY;
        }
    };
    S1 s1_;
public:
    ~IsolatedWindowsEnvironmentHostFactory() = default;
    IsolatedWindowsEnvironmentHostFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IIsoWinEnvHostStatics_) { AddRef(); *ppv = static_cast<IIsolatedWindowsEnvironmentHostStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IIsoWinEnvHostStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ============================================================================
 * 13. windows.devices.enumeration.dll & windows.devices.radios.dll (3):
 *     - Windows.Devices.Enumeration.DeviceAccessInformation
 *     - Windows.Devices.Enumeration.DeviceInformation
 *     - Windows.Devices.Radios.Radio
 * ============================================================================ */

TT_GUID(IID_IDeviceAccessInformation_,        0x0baa9a73, 0x6de5, 0x4915, 0x8d,0xdd, 0x9a,0x05,0x54,0xa6,0xf5,0x45);
TT_GUID(IID_IDeviceAccessInformationStatics_, 0x574bd3d3, 0x5f30, 0x45cd, 0x8a,0x94, 0x72,0x4f,0xe5,0x97,0x30,0x84);
TT_GUID(IID_IDeviceInformation_,              0xaba0fb95, 0x4398, 0x489d, 0x8e,0x44, 0xe6,0x13,0x09,0x27,0x01,0x1f);
TT_GUID(IID_IDeviceWatcher_,                  0xc9eab97d, 0x8f6b, 0x4f96, 0xa9,0xf4, 0xab,0xc8,0x14,0xe2,0x22,0x71);
TT_GUID(IID_IDeviceInformationStatics_,       0xc17f100e, 0x3a46, 0x4a78, 0x80,0x13, 0x76,0x9d,0xc9,0xb9,0x73,0x90);
TT_GUID(IID_IDeviceInformationStatics2_,      0x493b4f34, 0xa84f, 0x45fd, 0x91,0x67, 0x15,0xd1,0xcb,0x1b,0xd1,0xf9);
TT_GUID(IID_DevMapView_HStr_Insp_,            0xbb78502a, 0xf79d, 0x54fa, 0x92,0xc9, 0x90,0xc5,0x03,0x9f,0xdf,0x7e);
TT_GUID(IID_DevIterable_KVP_HStr_Insp_,       0xfe2f3d47, 0x5d47, 0x5499, 0x83,0x74, 0x43,0x0c,0x7c,0xda,0x02,0x04);
TT_GUID(IID_DevIterator_KVP_HStr_Insp_,       0x5db5fa32, 0x707c, 0x5849, 0xa0,0x6b, 0x91,0xc8,0xeb,0x9d,0x10,0xe8);
TT_GUID(IID_DevKVP_HStr_Insp_,                0x09335560, 0x6c6b, 0x5a26, 0x93,0x48, 0x97,0xb7,0x81,0x13,0x2b,0x20);
TT_GUID(IID_IRadioStatics_,                   0x5fb6a12e, 0x67cb, 0x46ae, 0xaa,0xe9, 0x65,0x91,0x9f,0x86,0xef,0xf4);

struct IDeviceAccessInformation_ : tt::IInspectable {
    virtual HRESULT WINAPI add_AccessChanged(tt::IUnknown *h, EventRegistrationToken *c) = 0;
    virtual HRESULT WINAPI remove_AccessChanged(EventRegistrationToken c) = 0;
    virtual HRESULT WINAPI get_CurrentStatus(int32_t *status) = 0;
};
struct IDeviceAccessInformationStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateFromId(HSTRING id, IDeviceAccessInformation_ **value) = 0;
    virtual HRESULT WINAPI CreateFromDeviceClassId(GUID clsId, IDeviceAccessInformation_ **value) = 0;
    virtual HRESULT WINAPI CreateFromDeviceClass(int32_t cls, IDeviceAccessInformation_ **value) = 0;
};

class DeviceAccessInformationImpl final : public IDeviceAccessInformation_ {
    LONG refs_ = 1;
    ~DeviceAccessInformationImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IDeviceAccessInformation_) {
            AddRef(); *ppv = static_cast<IDeviceAccessInformation_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IDeviceAccessInformation_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Devices.Enumeration.DeviceAccessInformation", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI add_AccessChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_AccessChanged(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI get_CurrentStatus(int32_t *s) override { if (!tt_probe_write_obj(s)) return E_POINTER; *s = 1 /* Allowed */; return S_OK; }
};

class DeviceAccessInformationFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IDeviceAccessInformationStatics_ {
        DeviceAccessInformationFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CreateFromId(HSTRING, IDeviceAccessInformation_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) DeviceAccessInformationImpl(); return *v ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI CreateFromDeviceClassId(GUID, IDeviceAccessInformation_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) DeviceAccessInformationImpl(); return *v ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI CreateFromDeviceClass(int32_t, IDeviceAccessInformation_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) DeviceAccessInformationImpl(); return *v ? S_OK : E_OUTOFMEMORY; }
    };
    S1 s1_;
public:
    ~DeviceAccessInformationFactory() = default;
    DeviceAccessInformationFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IDeviceAccessInformationStatics_) { AddRef(); *ppv = static_cast<IDeviceAccessInformationStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IDeviceAccessInformationStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l, 1); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IDevKVP_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Key(HSTRING *key) = 0;
    virtual HRESULT WINAPI get_Value(tt::IInspectable **value) = 0;
};
struct IDevIterKVP_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Current(IDevKVP_ **current) = 0;
    virtual HRESULT WINAPI get_HasCurrent(uint8_t *hasCurrent) = 0;
    virtual HRESULT WINAPI MoveNext(uint8_t *hasCurrent) = 0;
    virtual HRESULT WINAPI GetMany(uint32_t cap, IDevKVP_ **items, uint32_t *actual) = 0;
};
struct IDevIterableKVP_ : tt::IInspectable {
    virtual HRESULT WINAPI First(IDevIterKVP_ **first) = 0;
};
struct IDevMapView_ : tt::IInspectable {
    virtual HRESULT WINAPI Lookup(HSTRING key, tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI get_Size(uint32_t *size) = 0;
    virtual HRESULT WINAPI HasKey(HSTRING key, uint8_t *found) = 0;
    virtual HRESULT WINAPI Split(IDevMapView_ **first, IDevMapView_ **second) = 0;
};
struct IDeviceInformation_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Id(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_Name(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_IsEnabled(uint8_t *value) = 0;
    virtual HRESULT WINAPI get_IsDefault(uint8_t *value) = 0;
    virtual HRESULT WINAPI get_EnclosureLocation(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI get_Properties(IDevMapView_ **value) = 0;
    virtual HRESULT WINAPI Update(tt::IInspectable *info) = 0;
    virtual HRESULT WINAPI GetThumbnailAsync(tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetGlyphThumbnailAsync(tt::IInspectable **op) = 0;
};
struct IDevWatcherHandler_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(tt::IInspectable *sender, tt::IInspectable *args) = 0;
};
struct IDeviceWatcher_ : tt::IInspectable {
    virtual HRESULT WINAPI add_Added(IDevWatcherHandler_ *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_Added(EventRegistrationToken token) = 0;
    virtual HRESULT WINAPI add_Updated(IDevWatcherHandler_ *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_Updated(EventRegistrationToken token) = 0;
    virtual HRESULT WINAPI add_Removed(IDevWatcherHandler_ *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_Removed(EventRegistrationToken token) = 0;
    virtual HRESULT WINAPI add_EnumerationCompleted(IDevWatcherHandler_ *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_EnumerationCompleted(EventRegistrationToken token) = 0;
    virtual HRESULT WINAPI add_Stopped(IDevWatcherHandler_ *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_Stopped(EventRegistrationToken token) = 0;
    virtual HRESULT WINAPI get_Status(int32_t *status) = 0;
    virtual HRESULT WINAPI Start() = 0;
    virtual HRESULT WINAPI Stop() = 0;
};
struct IDeviceInformationStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateFromIdAsync(HSTRING id, IAsyncOperation_<tt::IInspectable *> **op) = 0;
    virtual HRESULT WINAPI CreateFromIdAsyncAdditionalProperties(HSTRING id, tt::IInspectable *props, IAsyncOperation_<tt::IInspectable *> **op) = 0;
    virtual HRESULT WINAPI FindAllAsync(IAsyncOperation_<IVectorView_<tt::IInspectable *> *> **op) = 0;
    virtual HRESULT WINAPI FindAllAsyncDeviceClass(int32_t cls, IAsyncOperation_<IVectorView_<tt::IInspectable *> *> **op) = 0;
    virtual HRESULT WINAPI FindAllAsyncAqsFilter(HSTRING filter, IAsyncOperation_<IVectorView_<tt::IInspectable *> *> **op) = 0;
    virtual HRESULT WINAPI FindAllAsyncAqsFilterAndAdditionalProperties(HSTRING filter, tt::IInspectable *props, IAsyncOperation_<IVectorView_<tt::IInspectable *> *> **op) = 0;
    virtual HRESULT WINAPI CreateWatcher(IDeviceWatcher_ **watcher) = 0;
    virtual HRESULT WINAPI CreateWatcherDeviceClass(int32_t cls, IDeviceWatcher_ **watcher) = 0;
    virtual HRESULT WINAPI CreateWatcherAqsFilter(HSTRING filter, IDeviceWatcher_ **watcher) = 0;
    virtual HRESULT WINAPI CreateWatcherAqsFilterAndAdditionalProperties(HSTRING filter, tt::IInspectable *props, IDeviceWatcher_ **watcher) = 0;
};
struct IDeviceInformationStatics2_ : tt::IInspectable {
    virtual HRESULT WINAPI GetAqsFilterFromDeviceClass(int32_t device_class, HSTRING *filter) = 0;
    virtual HRESULT WINAPI CreateFromIdAsyncWithKindAndAdditionalProperties(HSTRING id, tt::IInspectable *props, int32_t kind, IAsyncOperation_<tt::IInspectable *> **op) = 0;
    virtual HRESULT WINAPI FindAllAsyncWithKindAqsFilterAndAdditionalProperties(HSTRING filter, tt::IInspectable *props, int32_t kind, IAsyncOperation_<IVectorView_<tt::IInspectable *> *> **op) = 0;
    virtual HRESULT WINAPI CreateWatcherWithKindAqsFilterAndAdditionalProperties(HSTRING filter, tt::IInspectable *props, int32_t kind, IDeviceWatcher_ **watcher) = 0;
};

struct DevPropKey_ { GUID fmtid; DWORD pid; };
struct DevPropCompKey_ { DevPropKey_ Key; DWORD Store; const WCHAR *LocaleName; };
struct DevProperty_ { DevPropCompKey_ CompKey; DWORD Type; ULONG BufferSize; void *Buffer; };
struct DevObject_ { DWORD ObjectType; const WCHAR *pszObjectId; ULONG cPropertyCount; const DevProperty_ *pProperties; };

struct DevPropItem {
    std::u16string name;
    tt::IInspectable *val = nullptr;
    DevPropItem() = default;
    DevPropItem(std::u16string n, tt::IInspectable *v) : name(std::move(n)), val(v) { if (val) val->AddRef(); }
    DevPropItem(const DevPropItem &o) : name(o.name), val(o.val) { if (val) val->AddRef(); }
    DevPropItem(DevPropItem &&o) noexcept : name(std::move(o.name)), val(o.val) { o.val = nullptr; }
    DevPropItem &operator=(const DevPropItem &o) {
        if (this == &o) return *this;
        if (o.val) o.val->AddRef();
        if (val) val->Release();
        name = o.name; val = o.val; return *this;
    }
    ~DevPropItem() { if (val) val->Release(); }
};

class DevKvpImpl final : public IDevKVP_ {
    LONG refs_ = 1;
    DevPropItem item_;
    ~DevKvpImpl() = default;
public:
    explicit DevKvpImpl(const DevPropItem &it) : item_(it) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_DevKVP_HStr_Insp_) {
            AddRef(); *ppv = static_cast<IDevKVP_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_DevKVP_HStr_Insp_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IKeyValuePair`2<String,Object>", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Key(HSTRING *k) override { return make_hstring_u16_out(item_.name, k); }
    HRESULT WINAPI get_Value(tt::IInspectable **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        *v = item_.val;
        if (*v) (*v)->AddRef();
        return S_OK;
    }
};

class DevIterKvpImpl final : public IDevIterKVP_ {
    LONG refs_ = 1;
    std::vector<DevPropItem> items_;
    size_t idx_ = 0;
    ~DevIterKvpImpl() = default;
public:
    explicit DevIterKvpImpl(std::vector<DevPropItem> items) : items_(std::move(items)) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_DevIterator_KVP_HStr_Insp_) {
            AddRef(); *ppv = static_cast<IDevIterKVP_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_DevIterator_KVP_HStr_Insp_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IIterator`1<IKeyValuePair`2<String,Object>>", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Current(IDevKVP_ **cur) override
    {
        if (!tt_probe_out_ptr((void **)cur)) return E_POINTER;
        if (idx_ >= items_.size()) return E_BOUNDS;
        *cur = new (std::nothrow) DevKvpImpl(items_[idx_]);
        return *cur ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_HasCurrent(uint8_t *has) override { if (!tt_probe_write_obj(has)) return E_POINTER; *has = idx_ < items_.size() ? 1 : 0; return S_OK; }
    HRESULT WINAPI MoveNext(uint8_t *has) override
    {
        if (!tt_probe_write_obj(has)) return E_POINTER;
        if (idx_ < items_.size()) ++idx_;
        *has = idx_ < items_.size() ? 1 : 0;
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t cap, IDevKVP_ **out, uint32_t *actual) override
    {
        if (!tt_probe_write_obj(actual)) return E_POINTER;
        *actual = 0;
        if (cap && !tt_probe_write_array(out, cap, sizeof(void *))) return E_POINTER;
        uint32_t n = 0;
        while (n < cap && idx_ < items_.size()) {
            out[n] = new (std::nothrow) DevKvpImpl(items_[idx_]);
            if (!out[n]) { for (uint32_t j = 0; j < n; j++) out[j]->Release(); return E_OUTOFMEMORY; }
            ++idx_; ++n;
        }
        *actual = n;
        return S_OK;
    }
};

class DevPropMapView final : public IDevMapView_ {
    LONG refs_ = 1;
    std::vector<DevPropItem> items_;
    struct IterTearOff final : IDevIterableKVP_ {
        DevPropMapView *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI First(IDevIterKVP_ **it) override
        {
            if (!tt_probe_out_ptr((void **)it)) return E_POINTER;
            *it = new (std::nothrow) DevIterKvpImpl(outer->items_);
            return *it ? S_OK : E_OUTOFMEMORY;
        }
    } iter_;
    ~DevPropMapView() = default;
public:
    explicit DevPropMapView(std::vector<DevPropItem> items) : items_(std::move(items)) { iter_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_DevMapView_HStr_Insp_) {
            AddRef(); *ppv = static_cast<IDevMapView_ *>(this); return S_OK;
        }
        if (id == IID_DevIterable_KVP_HStr_Insp_) {
            AddRef(); *ppv = static_cast<IDevIterableKVP_ *>(&iter_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_DevMapView_HStr_Insp_, &IID_DevIterable_KVP_HStr_Insp_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IMapView`2<String,Object>", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI Lookup(HSTRING key, tt::IInspectable **val) override
    {
        if (!tt_probe_out_ptr((void **)val)) return E_POINTER;
        std::u16string k;
        if (!read_hstring_u16(key, k)) return E_INVALIDARG;
        for (const auto &it : items_) {
            if (it.name == k) {
                *val = it.val;
                if (*val) (*val)->AddRef();
                return S_OK;
            }
        }
        return E_BOUNDS;
    }
    HRESULT WINAPI get_Size(uint32_t *sz) override { if (!tt_probe_write_obj(sz)) return E_POINTER; *sz = (uint32_t)items_.size(); return S_OK; }
    HRESULT WINAPI HasKey(HSTRING key, uint8_t *found) override
    {
        if (!tt_probe_write_obj(found)) return E_POINTER;
        *found = 0;
        std::u16string k;
        if (!read_hstring_u16(key, k)) return E_INVALIDARG;
        for (const auto &it : items_) if (it.name == k) { *found = 1; break; }
        return S_OK;
    }
    HRESULT WINAPI Split(IDevMapView_ **a, IDevMapView_ **b) override
    {
        if (!tt_probe_out_ptr((void **)a) || !tt_probe_out_ptr((void **)b)) return E_POINTER;
        return S_OK;
    }
};

class DeviceInformationImpl final : public IDeviceInformation_ {
    LONG refs_ = 1;
    std::u16string id_, name_;
    bool enabled_ = true;
    std::vector<DevPropItem> props_;
    ~DeviceInformationImpl() = default;
public:
    DeviceInformationImpl(std::u16string id, std::u16string name, bool enabled, std::vector<DevPropItem> props)
        : id_(std::move(id)), name_(std::move(name)), enabled_(enabled), props_(std::move(props)) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IDeviceInformation_) {
            AddRef(); *ppv = static_cast<IDeviceInformation_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IDeviceInformation_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Devices.Enumeration.DeviceInformation", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Id(HSTRING *v) override { return make_hstring_u16_out(id_, v); }
    HRESULT WINAPI get_Name(HSTRING *v) override { return make_hstring_u16_out(name_, v); }
    HRESULT WINAPI get_IsEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = enabled_ ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_IsDefault(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI get_EnclosureLocation(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI get_Properties(IDevMapView_ **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        *v = new (std::nothrow) DevPropMapView(props_);
        return *v ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI Update(tt::IInspectable *) override { return S_OK; }
    HRESULT WINAPI GetThumbnailAsync(tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI GetGlyphThumbnailAsync(tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
};

class DeviceVectorIterator final : public IIterator_<tt::IInspectable *> {
    LONG refs_ = 1;
    std::vector<DeviceInformationImpl *> items_;
    size_t idx_ = 0;
    ~DeviceVectorIterator() { for (auto *p : items_) if (p) p->Release(); }
public:
    explicit DeviceVectorIterator(const std::vector<DeviceInformationImpl *> &items) : items_(items) {
        for (auto *p : items_) if (p) p->AddRef();
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IIterator_DeviceInfo) {
            AddRef(); *ppv = static_cast<IIterator_<tt::IInspectable *> *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IIterator_DeviceInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IIterator`1<Windows.Devices.Enumeration.DeviceInformation>", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Current(tt::IInspectable **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        if (idx_ >= items_.size()) return E_BOUNDS;
        items_[idx_]->AddRef();
        *v = items_[idx_];
        return S_OK;
    }
    HRESULT WINAPI get_HasCurrent(uint8_t *h) override { if (!tt_probe_write_obj(h)) return E_POINTER; *h = idx_ < items_.size() ? 1 : 0; return S_OK; }
    HRESULT WINAPI MoveNext(uint8_t *h) override
    {
        if (!tt_probe_write_obj(h)) return E_POINTER;
        if (idx_ < items_.size()) ++idx_;
        *h = idx_ < items_.size() ? 1 : 0;
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t cap, tt::IInspectable **out, uint32_t *actual) override
    {
        if (!tt_probe_write_obj(actual)) return E_POINTER;
        *actual = 0;
        if (cap && !tt_probe_write_array(out, cap, sizeof(void *))) return E_POINTER;
        uint32_t n = 0;
        while (n < cap && idx_ < items_.size()) { items_[idx_]->AddRef(); out[n++] = items_[idx_++]; }
        *actual = n;
        return S_OK;
    }
};

class DeviceVectorView final : public IVectorView_<tt::IInspectable *> {
    LONG refs_ = 1;
    std::vector<DeviceInformationImpl *> items_;
    struct IterTearOff final : IIterable_<tt::IInspectable *> {
        DeviceVectorView *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI First(IIterator_<tt::IInspectable *> **it) override
        {
            if (!tt_probe_out_ptr((void **)it)) return E_POINTER;
            *it = new (std::nothrow) DeviceVectorIterator(outer->items_);
            return *it ? S_OK : E_OUTOFMEMORY;
        }
    } iter_;
    ~DeviceVectorView() { for (auto *p : items_) if (p) p->Release(); }
public:
    DeviceVectorView() { iter_.outer = this; }
    void adopt(std::vector<DeviceInformationImpl *> &&items) { items_ = std::move(items); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IVectorView_DeviceInfo) {
            AddRef(); *ppv = static_cast<IVectorView_<tt::IInspectable *> *>(this); return S_OK;
        }
        if (id == IID_IIterable_DeviceInfo) {
            AddRef(); *ppv = static_cast<IIterable_<tt::IInspectable *> *>(&iter_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IVectorView_DeviceInfo, &IID_IIterable_DeviceInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Devices.Enumeration.DeviceInformationCollection", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI GetAt(uint32_t index, tt::IInspectable **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        if (index >= items_.size()) return E_BOUNDS;
        items_[index]->AddRef();
        *v = items_[index];
        return S_OK;
    }
    HRESULT WINAPI get_Size(uint32_t *sz) override { if (!tt_probe_write_obj(sz)) return E_POINTER; *sz = (uint32_t)items_.size(); return S_OK; }
    HRESULT WINAPI IndexOf(tt::IInspectable *v, uint32_t *idx, uint8_t *found) override
    {
        if (!tt_probe_write_obj(idx) || !tt_probe_write_obj(found)) return E_POINTER;
        *idx = 0; *found = 0;
        for (size_t i = 0; i < items_.size(); i++) {
            if (static_cast<tt::IInspectable *>(items_[i]) == v) { *idx = (uint32_t)i; *found = 1; break; }
        }
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t start, uint32_t cap, tt::IInspectable **out, uint32_t *actual) override
    {
        if (!tt_probe_write_obj(actual)) return E_POINTER;
        *actual = 0;
        if (cap && !tt_probe_write_array(out, cap, sizeof(void *))) return E_POINTER;
        uint32_t n = 0;
        for (size_t i = start; i < items_.size() && n < cap; i++) { items_[i]->AddRef(); out[n++] = items_[i]; }
        *actual = n;
        return S_OK;
    }
};

struct DevReqProp {
    DevPropKey_ key{};
    std::u16string name;
};

static bool dev_key_eq(const DevPropKey_ &a, const DevPropKey_ &b)
{
    return a.pid == b.pid && memcmp(&a.fmtid, &b.fmtid, sizeof(GUID)) == 0;
}

enum class AqsPropType { Unknown, Bool, Guid, String };

static bool dev_resolve_aqs_prop(const std::u16string &raw, DevPropKey_ &key, AqsPropType &ptype)
{
    typedef HRESULT (WINAPI *pk_fn)(const WCHAR *, DevPropKey_ *);
    auto pFromName = (pk_fn)tt_builtin_lookup("propsys", "PSGetPropertyKeyFromName");
    if (!pFromName) return false;
    static const struct { const char *ascii; const char16_t *canon; AqsPropType pt; } kKnown[] = {
        { "System.Devices.InterfaceEnabled",   u"System.Devices.InterfaceEnabled",   AqsPropType::Bool },
        { "System.Devices.InterfaceClassGuid", u"System.Devices.InterfaceClassGuid", AqsPropType::Guid },
        { "System.Devices.DeviceInstanceId",   u"System.Devices.DeviceInstanceId",   AqsPropType::String },
        { "System.ItemNameDisplay",            u"System.ItemNameDisplay",            AqsPropType::String },
        { "System.Devices.ContainerId",        u"System.Devices.ContainerId",        AqsPropType::Guid },
        { "System.Devices.ClassGuid",          u"System.Devices.ClassGuid",          AqsPropType::Guid },
    };
    for (const auto &k : kKnown) {
        if (tt_u16_ascii_ieq(raw, k.ascii)) {
            if (pFromName((const WCHAR *)k.canon, &key) == S_OK) { ptype = k.pt; return true; }
        }
    }
    if (pFromName((const WCHAR *)raw.c_str(), &key) == S_OK) {
        ptype = AqsPropType::String;
        return true;
    }
    return false;
}

struct AqsExpr {
    enum Kind { All, Or, And, Not, Pred } kind = All;
    std::unique_ptr<AqsExpr> lhs, rhs;
    enum Op { Eq, Ne, Lt, Gt } op = Eq;
    enum RhsKind { Empty, Bool, Guid, String } rhs_kind = Empty;
    DevPropKey_ prop_key{};
    AqsPropType prop_type = AqsPropType::Unknown;
    bool bval = false;
    GUID gval{};
    std::u16string sval;

    bool eval(const DevObject_ &obj) const
    {
        switch (kind) {
        case All: return true;
        case Or:  return lhs->eval(obj) || rhs->eval(obj);
        case And: return lhs->eval(obj) && rhs->eval(obj);
        case Not: return !lhs->eval(obj);
        case Pred: {
            const DevProperty_ *found = nullptr;
            for (ULONG i = 0; i < obj.cPropertyCount; i++) {
                if (dev_key_eq(obj.pProperties[i].CompKey.Key, prop_key)) { found = &obj.pProperties[i]; break; }
            }
            bool present = found && found->Type != 0 && found->Buffer && found->BufferSize > 0;
            if (rhs_kind == Empty) return (op == Eq) ? !present : present;
            if (!present) return (op == Ne);
            if (rhs_kind == Bool) {
                bool v = (found->Type == 17 /* DEVPROP_TYPE_BOOLEAN */) && (*(const uint8_t *)found->Buffer != 0);
                return (op == Eq) ? (v == bval) : (op == Ne) ? (v != bval) : false;
            }
            if (rhs_kind == Guid) {
                if (op == Lt || op == Gt) return false;
                if (found->Type != 13 /* DEVPROP_TYPE_GUID */ || found->BufferSize < sizeof(GUID)) return (op == Ne);
                GUID g{}; memcpy(&g, found->Buffer, sizeof(GUID));
                bool eq = (memcmp(&g, &gval, sizeof(GUID)) == 0);
                return (op == Eq) ? eq : !eq;
            }
            if (rhs_kind == String) {
                if ((found->Type != 18 && found->Type != 19) || found->BufferSize < 2) return (op == Ne);
                size_t chars = found->BufferSize / 2;
                const char16_t *w = (const char16_t *)found->Buffer;
                while (chars > 0 && w[chars - 1] == 0) --chars;
                std::u16string sv(w, chars);
                bool eq = (tt_u16_icmp(sv, sval) == 0);
                return (op == Eq) ? eq : (op == Ne) ? !eq : false;
            }
            return false;
        }
        }
        return false;
    }
};

struct AqsParseResult {
    HRESULT hr = S_OK;
    bool ws_only = false;
    std::unique_ptr<AqsExpr> expr;
};

static AqsParseResult parse_aqs_filter(const std::u16string &s)
{
    AqsParseResult res;
    if (s.empty()) {
        res.expr.reset(new (std::nothrow) AqsExpr());
        if (!res.expr) res.hr = E_OUTOFMEMORY;
        return res;
    }
    size_t i = 0;
    auto is_ws = [](char16_t c) { return c == u' ' || c == u'\t' || c == u'\r' || c == u'\n'; };
    auto skip_ws = [&]() { while (i < s.size() && is_ws(s[i])) ++i; };
    skip_ws();
    if (i >= s.size()) {
        res.ws_only = true;
        res.expr.reset(new (std::nothrow) AqsExpr());
        if (!res.expr) res.hr = E_OUTOFMEMORY;
        return res;
    }

    auto peek_word = [&]() -> std::u16string {
        skip_ws();
        size_t p = i;
        while (p < s.size() && !is_ws(s[p]) && s[p] != u'(' && s[p] != u')' && s[p] != u':') ++p;
        return s.substr(i, p - i);
    };
    auto consume_kw = [&](const char16_t *kw) -> bool {
        skip_ws();
        size_t len = 0; while (kw[len]) ++len;
        if (i + len > s.size()) return false;
        for (size_t k = 0; k < len; k++) if (s[i + k] != kw[k]) return false;
        if (i + len < s.size() && !is_ws(s[i + len]) && s[i + len] != u'(' && s[i + len] != u')') return false;
        i += len;
        return true;
    };

    bool bad = false;
    size_t nodes = 0;
    auto make_node = [&]() -> std::unique_ptr<AqsExpr> {
        if (++nodes > 1024) { bad = true; return nullptr; }
        std::unique_ptr<AqsExpr> n(new (std::nothrow) AqsExpr());
        if (!n) { bad = true; return nullptr; }
        return n;
    };
    auto parse_pred = [&]() -> std::unique_ptr<AqsExpr> {
        skip_ws();
        if (i >= s.size() || s[i] == u':' || s[i] == u')') { bad = true; return nullptr; }
        size_t pstart = i;
        while (i < s.size() && !is_ws(s[i]) && s[i] != u':' && s[i] != u'(' && s[i] != u')') ++i;
        std::u16string pname = s.substr(pstart, i - pstart);
        DevPropKey_ pkey{};
        AqsPropType ptype = AqsPropType::Unknown;
        if (pname.empty() || !dev_resolve_aqs_prop(pname, pkey, ptype)) { bad = true; return nullptr; }

        skip_ws();
        if (i >= s.size() || s[i] != u':') { bad = true; return nullptr; }
        ++i;
        AqsExpr::Op op = AqsExpr::Eq;
        if (i < s.size() && s[i] == u'=') { op = AqsExpr::Eq; ++i; }
        else if (i + 1 < s.size() && s[i] == u'<' && s[i + 1] == u'>') { op = AqsExpr::Ne; i += 2; }
        else if (i < s.size() && s[i] == u'-') { op = AqsExpr::Ne; ++i; }
        else if (i < s.size() && s[i] == 0x2260) { op = AqsExpr::Ne; ++i; }
        else if (i < s.size() && s[i] == u'<') { op = AqsExpr::Lt; ++i; }
        else if (i < s.size() && s[i] == u'>') { op = AqsExpr::Gt; ++i; }
        else if (i + 3 <= s.size() && s[i] == u'N' && s[i + 1] == u'O' && s[i + 2] == u'T' &&
                 (i + 3 == s.size() || is_ws(s[i + 3]) || s[i + 3] == u'[' || s[i + 3] == u'"' || s[i + 3] == u'{')) {
            op = AqsExpr::Ne; i += 3;
        } else if (i < s.size() && !is_ws(s[i]) && s[i] != u'[' && s[i] != u'"' && s[i] != u'{') {
            bad = true; return nullptr;
        }

        skip_ws();
        if (i >= s.size() || s[i] == u')' || s[i] == u':') { bad = true; return nullptr; }
        auto node = make_node();
        if (!node) return nullptr;
        node->kind = AqsExpr::Pred;
        node->op = op;
        node->prop_key = pkey;
        node->prop_type = ptype;

        if (i + 1 < s.size() && s[i] == u'[' && s[i + 1] == u']') {
            i += 2;
            node->rhs_kind = AqsExpr::Empty;
        } else if (s[i] == u'"') {
            ++i;
            std::u16string v;
            bool closed = false;
            while (i < s.size()) {
                if (s[i] == u'"') { ++i; closed = true; break; }
                v.push_back(s[i++]);
            }
            if (!closed || ptype != AqsPropType::String) { bad = true; return nullptr; }
            node->rhs_kind = AqsExpr::String;
            node->sval = std::move(v);
        } else {
            size_t vs = i;
            while (i < s.size() && !is_ws(s[i]) && s[i] != u')' && s[i] != u'(' && s[i] != u':') ++i;
            std::u16string tok = s.substr(vs, i - vs);
            if (tok.empty()) { bad = true; return nullptr; }
            GUID g{};
            if (tt_u16_ascii_ieq(tok, "System.StructuredQueryType.Boolean#True")) {
                if (ptype != AqsPropType::Bool) { bad = true; return nullptr; }
                node->rhs_kind = AqsExpr::Bool; node->bval = true;
            } else if (tt_u16_ascii_ieq(tok, "System.StructuredQueryType.Boolean#False")) {
                if (ptype != AqsPropType::Bool) { bad = true; return nullptr; }
                node->rhs_kind = AqsExpr::Bool; node->bval = false;
            } else if (tt_guid_parse_w(tok.data(), tok.size(), &g, TT_GUID_BRACED_ONLY)) {
                if (ptype != AqsPropType::Guid) { bad = true; return nullptr; }
                node->rhs_kind = AqsExpr::Guid; node->gval = g;
            } else {
                if (ptype != AqsPropType::String) { bad = true; return nullptr; }
                node->rhs_kind = AqsExpr::String; node->sval = std::move(tok);
            }
        }
        return node;
    };

    auto parse_or = [&](auto &self_or, int depth) -> std::unique_ptr<AqsExpr> {
        if (depth > 64) { bad = true; return nullptr; }
        auto parse_not = [&](auto &self_not, int d) -> std::unique_ptr<AqsExpr> {
            if (d > 64) { bad = true; return nullptr; }
            skip_ws();
            if (consume_kw(u"NOT")) {
                auto sub = self_not(self_not, d + 1);
                if (!sub || bad) { bad = true; return nullptr; }
                auto n = make_node();
                if (!n) return nullptr;
                n->kind = AqsExpr::Not; n->lhs = std::move(sub);
                return n;
            }
            if (i < s.size() && s[i] == u'(') {
                ++i;
                auto sub = self_or(self_or, d + 1);
                skip_ws();
                if (!sub || bad || i >= s.size() || s[i] != u')') { bad = true; return nullptr; }
                ++i;
                return sub;
            }
            return parse_pred();
        };
        auto parse_and = [&](int d) -> std::unique_ptr<AqsExpr> {
            auto left = parse_not(parse_not, d + 1);
            if (!left || bad) return nullptr;
            for (;;) {
                skip_ws();
                if (i >= s.size() || s[i] == u')') break;
                if (peek_word() == u"OR") break;
                consume_kw(u"AND");
                auto right = parse_not(parse_not, d + 1);
                if (!right || bad) { bad = true; return nullptr; }
                auto n = make_node();
                if (!n) return nullptr;
                n->kind = AqsExpr::And; n->lhs = std::move(left); n->rhs = std::move(right);
                left = std::move(n);
            }
            return left;
        };
        auto left = parse_and(depth + 1);
        if (!left || bad) return nullptr;
        while (consume_kw(u"OR")) {
            auto right = parse_and(depth + 1);
            if (!right || bad) { bad = true; return nullptr; }
            auto n = make_node();
            if (!n) return nullptr;
            n->kind = AqsExpr::Or; n->lhs = std::move(left); n->rhs = std::move(right);
            left = std::move(n);
        }
        return left;
    };

    res.expr = parse_or(parse_or, 0);
    skip_ws();
    if (bad || !res.expr || i != s.size()) { res.hr = E_INVALIDARG; res.expr.reset(); }
    return res;
}

static HRESULT validate_additional_props(tt::IInspectable *props_unk, std::vector<DevReqProp> &out)
{
    if (!props_unk) return S_OK;
    if (!tt_probe_com_iface(props_unk, 3, true)) return E_INVALIDARG;
    IIterable_<HSTRING> *iterable = nullptr;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = props_unk->QueryInterface(IID_IIterable_HSTRING, (void **)&iterable); }
    if (hr < 0 || !iterable) return E_INVALIDARG;
    if (!tt_probe_com_iface(iterable, 7, true)) {
        if (tt_probe_com_iface(iterable, 3, true)) { tt::AppCall app; iterable->Release(); }
        return E_INVALIDARG;
    }
    IIterator_<HSTRING> *it = nullptr;
    { tt::AppCall app; hr = iterable->First(&it); }
    { tt::AppCall app; iterable->Release(); }
    if (hr < 0 || !it) return hr < 0 ? hr : E_INVALIDARG;
    if (!tt_probe_com_iface(it, 10, true)) {
        if (tt_probe_com_iface(it, 3, true)) { tt::AppCall app; it->Release(); }
        return E_INVALIDARG;
    }

    typedef HRESULT (WINAPI *pk_name_fn)(const WCHAR *, DevPropKey_ *);
    typedef HRESULT (WINAPI *pk_str_fn)(const WCHAR *, DevPropKey_ *);
    typedef HRESULT (WINAPI *name_pk_fn)(const DevPropKey_ *, WCHAR **);
    auto pFromName = (pk_name_fn)tt_builtin_lookup("propsys", "PSGetPropertyKeyFromName");
    auto pFromStr  = (pk_str_fn)tt_builtin_lookup("propsys", "PSPropertyKeyFromString");
    auto pToName   = (name_pk_fn)tt_builtin_lookup("propsys", "PSGetNameFromPropertyKey");

    uint8_t has = 0;
    { tt::AppCall app; hr = it->get_HasCurrent(&has); }
    while (hr >= 0 && has) {
        HSTRING hs = nullptr;
        { tt::AppCall app; hr = it->get_Current(&hs); }
        if (hr < 0) break;
        std::u16string s;
        bool ok = read_hstring_u16(hs, s);
        tt_hstring_delete(hs);
        if (!ok) { hr = E_INVALIDARG; break; }
        DevPropKey_ key{};
        if (!s.empty() && s[0] == u'{') {
            if (!pFromStr || pFromStr((const WCHAR *)s.c_str(), &key) != S_OK) { hr = E_INVALIDARG; break; }
        } else {
            if (!pFromName || pFromName((const WCHAR *)s.c_str(), &key) != S_OK) { hr = (HRESULT)0x8002802Bu /* TYPE_E_ELEMENTNOTFOUND */; break; }
        }
        std::u16string canon = s;
        if (pToName) {
            WCHAR *nm = nullptr;
            if (pToName(&key, &nm) == S_OK && nm) {
                size_t len = 0; while (nm[len]) ++len;
                canon.assign((const char16_t *)nm, len);
                tt_CoTaskMemFree(nm);
            }
        }
        bool dup = false;
        for (const auto &e : out) if (e.name == canon) { dup = true; break; }
        if (!dup) out.push_back({ key, std::move(canon) });
        has = 0;
        { tt::AppCall app; hr = it->MoveNext(&has); }
    }
    { tt::AppCall app; it->Release(); }
    return hr;
}

static tt::IInspectable *devprop_to_inspectable(const DevProperty_ &p)
{
    if (p.Type == 0 || !p.Buffer || p.BufferSize == 0) return nullptr;
    switch (p.Type) {
    case 17 /* DEVPROP_TYPE_BOOLEAN */: {
        auto *pv = new (std::nothrow) PropertyValueImpl(PT_Boolean);
        if (pv) pv->set_bool(*(const uint8_t *)p.Buffer != 0);
        return pv;
    }
    case 18 /* DEVPROP_TYPE_STRING */:
    case 19 /* DEVPROP_TYPE_STRING_INDIRECT */: {
        size_t n = p.BufferSize / 2;
        const char16_t *w = (const char16_t *)p.Buffer;
        while (n > 0 && w[n - 1] == 0) --n;
        std::u16string sv(w, n);
        HSTRING hs = nullptr;
        if (make_hstring_u16_out(sv, &hs) < 0) return nullptr;
        auto *pv = new (std::nothrow) PropertyValueImpl(PT_String);
        if (pv) { if (pv->set_hstr(hs) < 0) { pv->Release(); pv = nullptr; } }
        tt_hstring_delete(hs);
        return pv;
    }
    case 13 /* DEVPROP_TYPE_GUID */: {
        if (p.BufferSize < sizeof(GUID)) return nullptr;
        GUID g{}; memcpy(&g, p.Buffer, sizeof(GUID));
        auto *pv = new (std::nothrow) PropertyValueImpl(PT_Guid);
        if (pv) pv->set_guid(g);
        return pv;
    }
    case 7 /* DEVPROP_TYPE_UINT32 */: {
        if (p.BufferSize < 4) return nullptr;
        uint32_t v = 0; memcpy(&v, p.Buffer, 4);
        auto *pv = new (std::nothrow) PropertyValueImpl(PT_UInt32);
        if (pv) pv->set_u32(v);
        return pv;
    }
    case 0x1003 /* DEVPROP_TYPEMOD_ARRAY | DEVPROP_TYPE_BYTE */: {
        auto *pv = new (std::nothrow) PropertyValueImpl(PT_UInt8Array);
        if (pv && pv->set_pod_array<uint8_t>(p.BufferSize, (const uint8_t *)p.Buffer) < 0) { pv->Release(); pv = nullptr; }
        return pv;
    }
    default:
        return nullptr;
    }
}

static DWORD dev_kind_to_obj_type(int32_t kind)
{
    switch (kind) {
    case 0: case 1: return 8; /* DevObjectTypeDeviceInterfaceDisplay */
    case 2: return 2;
    case 3: return 3;
    case 4: return 4;
    case 5: return 5;
    case 6: return 6;
    case 7: return 7;
    default: return 8;
    }
}

static HRESULT enum_winrt_devices(int32_t kind, const AqsExpr *filter, const std::vector<DevReqProp> &extra_props,
                                  std::vector<DeviceInformationImpl *> &out)
{
    typedef HRESULT (WINAPI *dgo_fn)(DWORD, ULONG, ULONG, const DevPropCompKey_ *, ULONG, const void *, ULONG *, const DevObject_ **);
    typedef void (WINAPI *dfo_fn)(ULONG, const DevObject_ *);
    typedef HRESULT (WINAPI *pk_fn)(const WCHAR *, DevPropKey_ *);
    auto pGetObjs = (dgo_fn)tt_builtin_lookup("cfgmgr32", "DevGetObjects");
    auto pFreeObjs = (dfo_fn)tt_builtin_lookup("cfgmgr32", "DevFreeObjects");
    auto pFromName = (pk_fn)tt_builtin_lookup("propsys", "PSGetPropertyKeyFromName");
    if (!pGetObjs || !pFreeObjs || !pFromName) return S_OK;

    std::vector<DevReqProp> want;
    DevPropKey_ k_en{}, k_inst{}, k_name{};
    if (pFromName((const WCHAR *)u"System.Devices.InterfaceEnabled", &k_en) == S_OK)
        want.push_back({ k_en, u"System.Devices.InterfaceEnabled" });
    if (pFromName((const WCHAR *)u"System.Devices.DeviceInstanceId", &k_inst) == S_OK)
        want.push_back({ k_inst, u"System.Devices.DeviceInstanceId" });
    bool has_name_key = (pFromName((const WCHAR *)u"System.ItemNameDisplay", &k_name) == S_OK);
    for (const auto &ep : extra_props) {
        bool dup = false;
        for (const auto &w : want) if (w.name == ep.name) { dup = true; break; }
        if (!dup) want.push_back(ep);
    }

    ULONG cnt = 0;
    const DevObject_ *objs = nullptr;
    HRESULT hr = pGetObjs(dev_kind_to_obj_type(kind), 2 /* DQ_FLAG_ALL_PROPERTIES */, 0, nullptr, 0, nullptr, &cnt, &objs);
    if (hr < 0 || !objs) return S_OK;

    for (ULONG i = 0; i < cnt; i++) {
        const DevObject_ &o = objs[i];
        if (!o.pszObjectId) continue;
        if (filter && !filter->eval(o)) continue;
        size_t idlen = 0; while (o.pszObjectId[idlen]) ++idlen;
        std::u16string id((const char16_t *)o.pszObjectId, idlen);
        std::u16string dname = id;
        bool enabled = true;
        std::vector<DevPropItem> pitems;
        for (ULONG j = 0; j < o.cPropertyCount; j++) {
            const DevProperty_ &dp = o.pProperties[j];
            if (dev_key_eq(dp.CompKey.Key, k_en) && dp.Type == 17 && dp.Buffer && dp.BufferSize >= 1)
                enabled = (*(const uint8_t *)dp.Buffer != 0);
            if (has_name_key && dev_key_eq(dp.CompKey.Key, k_name) && (dp.Type == 18 || dp.Type == 19) && dp.Buffer && dp.BufferSize >= 2) {
                size_t n = dp.BufferSize / 2;
                const char16_t *w = (const char16_t *)dp.Buffer;
                while (n > 0 && w[n - 1] == 0) --n;
                if (n) dname.assign(w, n);
            }
        }
        for (const auto &rp : want) {
            tt::IInspectable *pv = nullptr;
            for (ULONG j = 0; j < o.cPropertyCount; j++) {
                if (dev_key_eq(o.pProperties[j].CompKey.Key, rp.key)) {
                    pv = devprop_to_inspectable(o.pProperties[j]);
                    break;
                }
            }
            pitems.emplace_back(rp.name, pv);
            if (pv) pv->Release();
        }
        auto *di = new (std::nothrow) DeviceInformationImpl(std::move(id), std::move(dname), enabled, std::move(pitems));
        if (di) out.push_back(di);
    }
    pFreeObjs(cnt, objs);
    return S_OK;
}

class DeviceWatcherImpl final : public IDeviceWatcher_ {
    struct HandlerBox {
        LONG refs = 1;
        IDevWatcherHandler_ *ptr = nullptr;
        explicit HandlerBox(IDevWatcherHandler_ *p) : ptr(p) {}
        void retain() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        void drop()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                if (ptr && tt_probe_com_iface(ptr, 3, true)) { tt::AppCall app; ptr->Release(); }
                delete this;
            }
        }
    };
    struct HandlerEntry {
        int64_t token = 0;
        HandlerBox *box = nullptr;
    };
    struct Core {
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
        HANDLE worker_thread = nullptr;
        DWORD worker_tid = 0;
        int32_t status = 0; /* Created */
        bool stop_req = false;
        bool destroyed = false;
        bool ws_only = false;
        int32_t kind = 1;
        std::u16string filter_str;
        std::vector<DevReqProp> extra_props;
        WeakRefControl *weak = nullptr;
        std::vector<HandlerEntry> added, updated, removed, enum_done, stopped;
        Core()
        {
            pthread_condattr_t attr;
            pthread_condattr_init(&attr);
            pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
            pthread_cond_init(&cv, &attr);
            pthread_condattr_destroy(&attr);
        }
        ~Core()
        {
            if (worker_thread) {
                typedef BOOL (WINAPI *ch_fn)(HANDLE);
                if (auto pCH = (ch_fn)tt_builtin_lookup("kernel32", "CloseHandle")) pCH(worker_thread);
                worker_thread = nullptr;
            }
            for (auto *v : { &added, &updated, &removed, &enum_done, &stopped })
                for (auto &e : *v) if (e.box) e.box->drop();
            if (weak) weak->Release();
            pthread_cond_destroy(&cv);
            pthread_mutex_destroy(&mu);
        }
    };
    LONG refs_ = 1;
    WeakRefSourceTearOff weak_;
    std::shared_ptr<Core> core_;

    static void join_worker_handle(HANDLE h, DWORD tid)
    {
        if (!h) return;
        typedef DWORD (WINAPI *gtid_fn)(void);
        typedef DWORD (WINAPI *wfso_fn)(HANDLE, DWORD);
        typedef BOOL  (WINAPI *ch_fn)(HANDLE);
        auto pGTID = (gtid_fn)tt_builtin_lookup("kernel32", "GetCurrentThreadId");
        auto pWFSO = (wfso_fn)tt_builtin_lookup("kernel32", "WaitForSingleObject");
        auto pCH   = (ch_fn)tt_builtin_lookup("kernel32", "CloseHandle");
        if (pWFSO && (!pGTID || pGTID() != tid)) pWFSO(h, 0xFFFFFFFFu /* INFINITE */);
        if (pCH) pCH(h);
    }

    static HRESULT add_handler(std::shared_ptr<Core> &c, std::vector<HandlerEntry> &list, IDevWatcherHandler_ *h, EventRegistrationToken *tok)
    {
        auto *box = new (std::nothrow) HandlerBox(h);
        if (!box) return E_OUTOFMEMORY;
        { tt::AppCall app; h->AddRef(); }
        int64_t t = next_event_token();
        { tt::ScopedLock l(c->mu); list.push_back({ t, box }); }
        tok->value = t;
        return S_OK;
    }
    static void remove_handler(std::shared_ptr<Core> &c, std::vector<HandlerEntry> &list, EventRegistrationToken tok)
    {
        HandlerBox *drop = nullptr;
        {
            tt::ScopedLock l(c->mu);
            for (auto it = list.begin(); it != list.end(); ++it) {
                if (it->token == tok.value) { drop = it->box; list.erase(it); break; }
            }
        }
        if (drop) drop->drop();
    }
    static void fire_handlers(std::shared_ptr<Core> &c, std::vector<HandlerEntry> Core::*member, tt::IInspectable *sender, tt::IInspectable *arg)
    {
        std::vector<HandlerBox *> snap;
        {
            tt::ScopedLock l(c->mu);
            for (const auto &e : c.get()->*member) {
                if (e.box) { e.box->retain(); snap.push_back(e.box); }
            }
        }
        for (auto *b : snap) {
            if (b->ptr && tt_probe_com_iface(b->ptr, 4, true)) { tt::AppCall app; b->ptr->Invoke(sender, arg); }
            b->drop();
        }
    }
    static DWORD WINAPI worker_proc(void *ctx)
    {
        std::shared_ptr<Core> core(*static_cast<std::shared_ptr<Core> *>(ctx));
        delete static_cast<std::shared_ptr<Core> *>(ctx);

        /* Brief window so an immediate Stop() sees Started -> Stopped directly without racing EnumerationCompleted */
        bool stopped_early = false;
        {
            tt::ScopedLock l(core->mu);
            struct timespec dl{};
            clock_gettime(CLOCK_MONOTONIC, &dl);
            dl.tv_nsec += 15000000L;
            if (dl.tv_nsec >= 1000000000L) { dl.tv_sec++; dl.tv_nsec -= 1000000000L; }
            while (!core->stop_req && !core->destroyed) {
                int rc = pthread_cond_clockwait(&core->cv, &core->mu, CLOCK_MONOTONIC, &dl);
                if (rc == ETIMEDOUT) break;
                if (rc == EINTR) continue;
            }
            stopped_early = core->stop_req || core->destroyed;
        }

        auto resolve_self = [&]() -> tt::IInspectable * {
            tt::IInspectable *self = nullptr;
            if (core->weak) (void)core->weak->Resolve(IID_IDeviceWatcher_, &self);
            return self;
        };

        if (!stopped_early) {
            AqsParseResult pr = parse_aqs_filter(core->filter_str);
            std::vector<DeviceInformationImpl *> devs;
            if (pr.hr == S_OK && !pr.ws_only)
                enum_winrt_devices(core->kind, pr.expr.get(), core->extra_props, devs);
            for (auto *d : devs) {
                bool abort = false;
                { tt::ScopedLock l(core->mu); abort = core->stop_req || core->destroyed; }
                if (!abort) {
                    if (tt::IInspectable *sender = resolve_self()) {
                        fire_handlers(core, &Core::added, sender, d);
                        sender->Release();
                    }
                }
                d->Release();
            }
            bool do_enum_done = false;
            {
                tt::ScopedLock l(core->mu);
                if (!core->stop_req && !core->destroyed) {
                    core->status = 2; /* EnumerationCompleted */
                    do_enum_done = true;
                }
            }
            if (do_enum_done) {
                if (tt::IInspectable *sender = resolve_self()) {
                    fire_handlers(core, &Core::enum_done, sender, nullptr);
                    sender->Release();
                }
            }
            {
                tt::ScopedLock l(core->mu);
                while (!core->stop_req && !core->destroyed)
                    pthread_cond_wait(&core->cv, &core->mu);
            }
        }

        bool fire_stop = false;
        {
            tt::ScopedLock l(core->mu);
            core->status = 4; /* Stopped */
            fire_stop = !core->destroyed;
        }
        if (fire_stop) {
            if (tt::IInspectable *sender = resolve_self()) {
                fire_handlers(core, &Core::stopped, sender, nullptr);
                sender->Release();
            }
        }
        return 0;
    }

    ~DeviceWatcherImpl()
    {
        if (core_) {
            HANDLE h = nullptr;
            DWORD tid = 0;
            {
                tt::ScopedLock l(core_->mu);
                core_->destroyed = true;
                core_->stop_req = true;
                h = core_->worker_thread;
                tid = core_->worker_tid;
                core_->worker_thread = nullptr;
                core_->worker_tid = 0;
                pthread_cond_broadcast(&core_->cv);
            }
            join_worker_handle(h, tid);
            std::vector<HandlerBox *> to_drop;
            {
                tt::ScopedLock l(core_->mu);
                for (auto *v : { &core_->added, &core_->updated, &core_->removed, &core_->enum_done, &core_->stopped }) {
                    for (auto &e : *v) if (e.box) to_drop.push_back(e.box);
                    v->clear();
                }
            }
            for (auto *b : to_drop) b->drop();
        }
        weak_.destroy();
    }
public:
    DeviceWatcherImpl(int32_t kind, std::u16string filter, bool ws_only, std::vector<DevReqProp> extra)
        : core_(std::make_shared<Core>())
    {
        weak_.init(static_cast<IDeviceWatcher_ *>(this), &refs_);
        core_->kind = kind;
        core_->filter_str = std::move(filter);
        core_->ws_only = ws_only;
        core_->extra_props = std::move(extra);
        IWeakReference_ *wr = nullptr;
        if (weak_.GetWeakReference(&wr) == S_OK && wr)
            core_->weak = static_cast<WeakRefControl *>(wr);
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IDeviceWatcher_) {
            AddRef(); *ppv = static_cast<IDeviceWatcher_ *>(this); return S_OK;
        }
        if (id == IID_IWeakReferenceSource_) {
            AddRef(); *ppv = static_cast<IWeakReferenceSource_ *>(&weak_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IDeviceWatcher_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Devices.Enumeration.DeviceWatcher", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI add_Added(IDevWatcherHandler_ *h, EventRegistrationToken *t) override
    {
        if (!h || !tt_probe_com_iface(h, 4, true) || !tt_probe_write_obj(t)) return E_POINTER;
        return add_handler(core_, core_->added, h, t);
    }
    HRESULT WINAPI remove_Added(EventRegistrationToken t) override { remove_handler(core_, core_->added, t); return S_OK; }
    HRESULT WINAPI add_Updated(IDevWatcherHandler_ *h, EventRegistrationToken *t) override
    {
        if (!h || !tt_probe_com_iface(h, 4, true) || !tt_probe_write_obj(t)) return E_POINTER;
        return add_handler(core_, core_->updated, h, t);
    }
    HRESULT WINAPI remove_Updated(EventRegistrationToken t) override { remove_handler(core_, core_->updated, t); return S_OK; }
    HRESULT WINAPI add_Removed(IDevWatcherHandler_ *h, EventRegistrationToken *t) override
    {
        if (!h || !tt_probe_com_iface(h, 4, true) || !tt_probe_write_obj(t)) return E_POINTER;
        return add_handler(core_, core_->removed, h, t);
    }
    HRESULT WINAPI remove_Removed(EventRegistrationToken t) override { remove_handler(core_, core_->removed, t); return S_OK; }
    HRESULT WINAPI add_EnumerationCompleted(IDevWatcherHandler_ *h, EventRegistrationToken *t) override
    {
        if (!h || !tt_probe_com_iface(h, 4, true) || !tt_probe_write_obj(t)) return E_POINTER;
        return add_handler(core_, core_->enum_done, h, t);
    }
    HRESULT WINAPI remove_EnumerationCompleted(EventRegistrationToken t) override { remove_handler(core_, core_->enum_done, t); return S_OK; }
    HRESULT WINAPI add_Stopped(IDevWatcherHandler_ *h, EventRegistrationToken *t) override
    {
        if (!h || !tt_probe_com_iface(h, 4, true) || !tt_probe_write_obj(t)) return E_POINTER;
        return add_handler(core_, core_->stopped, h, t);
    }
    HRESULT WINAPI remove_Stopped(EventRegistrationToken t) override { remove_handler(core_, core_->stopped, t); return S_OK; }
    HRESULT WINAPI get_Status(int32_t *st) override
    {
        if (!tt_probe_write_obj(st)) return E_POINTER;
        int32_t s = 0;
        { tt::ScopedLock l(core_->mu); s = core_->status; }
        *st = s;
        return S_OK;
    }
    HRESULT WINAPI Start() override
    {
        HANDLE prev_h = nullptr;
        DWORD prev_tid = 0;
        {
            tt::ScopedLock l(core_->mu);
            if (core_->status == 1 || core_->status == 2 || core_->status == 3)
                return E_ILLEGAL_METHOD_CALL_;
            if (core_->ws_only) return E_INVALIDARG;
            prev_h = core_->worker_thread;
            prev_tid = core_->worker_tid;
            core_->worker_thread = nullptr;
            core_->worker_tid = 0;
            core_->status = 1; /* Started */
            core_->stop_req = false;
        }
        join_worker_handle(prev_h, prev_tid);
        typedef HANDLE (WINAPI *ct_fn)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
        typedef DWORD  (WINAPI *rt_fn)(HANDLE);
        auto pCT = (ct_fn)tt_builtin_lookup("kernel32", "CreateThread");
        auto pRT = (rt_fn)tt_builtin_lookup("kernel32", "ResumeThread");
        auto *arg = new (std::nothrow) std::shared_ptr<Core>(core_);
        if (!arg || !pCT || !pRT) {
            delete arg;
            tt::ScopedLock l(core_->mu);
            core_->status = 4;
            return E_OUTOFMEMORY;
        }
        DWORD tid = 0;
        HANDLE th = pCT(nullptr, 0, &worker_proc, arg, 0x4u /* CREATE_SUSPENDED */, &tid);
        if (!th) {
            delete arg;
            tt::ScopedLock l(core_->mu);
            core_->status = 4;
            return E_FAIL;
        }
        {
            tt::ScopedLock l(core_->mu);
            core_->worker_thread = th;
            core_->worker_tid = tid;
        }
        pRT(th);
        return S_OK;
    }
    HRESULT WINAPI Stop() override
    {
        bool was_idle = false;
        {
            tt::ScopedLock l(core_->mu);
            if (core_->status == 0 || core_->status == 4 || core_->status == 5) {
                was_idle = true;
            } else {
                core_->status = 3; /* Stopping */
                core_->stop_req = true;
                pthread_cond_broadcast(&core_->cv);
            }
        }
        return was_idle ? E_ILLEGAL_METHOD_CALL_ : S_OK;
    }
};

class DeviceInformationFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    static HRESULT find_all_impl(HSTRING filter, tt::IInspectable *props, int32_t kind,
                                 IAsyncOperation_<IVectorView_<tt::IInspectable *> *> **op)
    {
        if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
        std::u16string fstr;
        if (filter && !read_hstring_u16(filter, fstr)) return E_INVALIDARG;
        AqsParseResult pr = parse_aqs_filter(fstr);
        if (pr.hr < 0 || pr.ws_only) return E_INVALIDARG;
        std::vector<DevReqProp> extra;
        HRESULT phr = validate_additional_props(props, extra);
        if (phr < 0) return phr;
        std::vector<DeviceInformationImpl *> devs;
        enum_winrt_devices(kind, pr.expr.get(), extra, devs);
        auto *coll = new (std::nothrow) DeviceVectorView();
        if (!coll) {
            for (auto *d : devs) if (d) d->Release();
            return E_OUTOFMEMORY;
        }
        coll->adopt(std::move(devs));
        auto *a = new (std::nothrow) CompletedAsyncOp<IVectorView_<tt::IInspectable *> *>(IID_IAsyncOp_DeviceInfoColl, coll, S_OK, true);
        coll->Release();
        if (!a) return E_OUTOFMEMORY;
        *op = a;
        return S_OK;
    }
    static HRESULT create_watcher_impl(HSTRING filter, tt::IInspectable *props, int32_t kind, IDeviceWatcher_ **w)
    {
        if (!tt_probe_out_ptr((void **)w)) return E_POINTER;
        std::u16string fstr;
        if (filter && !read_hstring_u16(filter, fstr)) return E_INVALIDARG;
        AqsParseResult pr = parse_aqs_filter(fstr);
        if (pr.hr < 0) return pr.hr;
        std::vector<DevReqProp> extra;
        HRESULT phr = validate_additional_props(props, extra);
        if (phr < 0) return phr;
        *w = new (std::nothrow) DeviceWatcherImpl(kind, std::move(fstr), pr.ws_only, std::move(extra));
        return *w ? S_OK : E_OUTOFMEMORY;
    }
    struct S1 final : IDeviceInformationStatics_ {
        DeviceInformationFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CreateFromIdAsync(HSTRING, IAsyncOperation_<tt::IInspectable *> **op) override
        {
            if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
            *op = new (std::nothrow) CompletedAsyncOp<tt::IInspectable *>(IID_IAsyncOp_DeviceInfo, nullptr, (HRESULT)0x80070490 /* ERROR_NOT_FOUND */, false);
            return *op ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI CreateFromIdAsyncAdditionalProperties(HSTRING id, tt::IInspectable *, IAsyncOperation_<tt::IInspectable *> **op) override { return CreateFromIdAsync(id, op); }
        HRESULT WINAPI FindAllAsync(IAsyncOperation_<IVectorView_<tt::IInspectable *> *> **op) override { return find_all_impl(nullptr, nullptr, 1, op); }
        HRESULT WINAPI FindAllAsyncDeviceClass(int32_t, IAsyncOperation_<IVectorView_<tt::IInspectable *> *> **op) override { return find_all_impl(nullptr, nullptr, 1, op); }
        HRESULT WINAPI FindAllAsyncAqsFilter(HSTRING filter, IAsyncOperation_<IVectorView_<tt::IInspectable *> *> **op) override { return find_all_impl(filter, nullptr, 1, op); }
        HRESULT WINAPI FindAllAsyncAqsFilterAndAdditionalProperties(HSTRING filter, tt::IInspectable *props, IAsyncOperation_<IVectorView_<tt::IInspectable *> *> **op) override { return find_all_impl(filter, props, 1, op); }
        HRESULT WINAPI CreateWatcher(IDeviceWatcher_ **w) override { return create_watcher_impl(nullptr, nullptr, 1, w); }
        HRESULT WINAPI CreateWatcherDeviceClass(int32_t, IDeviceWatcher_ **w) override { return create_watcher_impl(nullptr, nullptr, 1, w); }
        HRESULT WINAPI CreateWatcherAqsFilter(HSTRING filter, IDeviceWatcher_ **w) override { return create_watcher_impl(filter, nullptr, 1, w); }
        HRESULT WINAPI CreateWatcherAqsFilterAndAdditionalProperties(HSTRING filter, tt::IInspectable *props, IDeviceWatcher_ **w) override { return create_watcher_impl(filter, props, 1, w); }
    };
    struct S2 final : IDeviceInformationStatics2_ {
        DeviceInformationFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetAqsFilterFromDeviceClass(int32_t, HSTRING *f) override { return make_hstring_out(u"", f); }
        HRESULT WINAPI CreateFromIdAsyncWithKindAndAdditionalProperties(HSTRING id, tt::IInspectable *p, int32_t, IAsyncOperation_<tt::IInspectable *> **op) override { return outer->s1_.CreateFromIdAsyncAdditionalProperties(id, p, op); }
        HRESULT WINAPI FindAllAsyncWithKindAqsFilterAndAdditionalProperties(HSTRING f, tt::IInspectable *p, int32_t kind, IAsyncOperation_<IVectorView_<tt::IInspectable *> *> **op) override { return find_all_impl(f, p, kind, op); }
        HRESULT WINAPI CreateWatcherWithKindAqsFilterAndAdditionalProperties(HSTRING f, tt::IInspectable *p, int32_t kind, IDeviceWatcher_ **w) override { return create_watcher_impl(f, p, kind, w); }
    };
    S1 s1_;
    S2 s2_;
public:
    ~DeviceInformationFactory() = default;
    DeviceInformationFactory() { s1_.outer = this; s2_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IDeviceInformationStatics_) { AddRef(); *ppv = static_cast<IDeviceInformationStatics_ *>(&s1_); return S_OK; }
        if (id == IID_IDeviceInformationStatics2_) { AddRef(); *ppv = static_cast<IDeviceInformationStatics2_ *>(&s2_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IDeviceInformationStatics_, &IID_IDeviceInformationStatics2_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IRadioStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI GetRadiosAsync(IAsyncOperation_<IVectorView_<tt::IInspectable *> *> **value) = 0;
    virtual HRESULT WINAPI GetDeviceSelector(HSTRING *selector) = 0;
    virtual HRESULT WINAPI FromIdAsync(HSTRING id, IAsyncOperation_<tt::IInspectable *> **value) = 0;
    virtual HRESULT WINAPI RequestAccessAsync(IAsyncOperation_<int32_t> **value) = 0;
};

class RadioFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IRadioStatics_ {
        RadioFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetRadiosAsync(IAsyncOperation_<IVectorView_<tt::IInspectable *> *> **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            auto *vec = new (std::nothrow) EmptyVectorView<tt::IInspectable *>(IID_IVectorView_Radio, IID_IIterable_Radio, IID_IIterator_Radio);
            if (!vec) return E_OUTOFMEMORY;
            auto *op = new (std::nothrow) CompletedAsyncOp<IVectorView_<tt::IInspectable *> *>(
                IID_IAsyncOp_RadioList, vec, S_OK, true,
                u"Windows.Foundation.IAsyncOperation`1<Windows.Foundation.Collections.IVectorView`1<Windows.Devices.Radios.Radio>>");
            vec->Release();
            if (!op) return E_OUTOFMEMORY;
            *v = op;
            return S_OK;
        }
        HRESULT WINAPI GetDeviceSelector(HSTRING *sel) override
        {
            return make_hstring_out(u"System.Devices.InterfaceClassGuid:=\"{A8804298-2D5F-42E3-9531-17C8421B7303}\"", sel);
        }
        HRESULT WINAPI FromIdAsync(HSTRING, IAsyncOperation_<tt::IInspectable *> **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            *v = new (std::nothrow) CompletedAsyncOp<tt::IInspectable *>(IID_IAsyncOp_Radio, nullptr, (HRESULT)0x80070490, false);
            return *v ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI RequestAccessAsync(IAsyncOperation_<int32_t> **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            *v = new (std::nothrow) CompletedAsyncOp<int32_t>(
                IID_IAsyncOp_RadioAccess, 1 /* Allowed */, S_OK, false,
                u"Windows.Foundation.IAsyncOperation`1<Windows.Devices.Radios.RadioAccessStatus>");
            return *v ? S_OK : E_OUTOFMEMORY;
        }
    };
    S1 s1_;
    ~RadioFactory() = default;
public:
    RadioFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IRadioStatics_) { AddRef(); *ppv = static_cast<IRadioStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IRadioStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ============================================================================
 * 14. windows.devices.bluetooth.dll (4) & windows.devices.usb.dll (1):
 *     - BluetoothAdapter, BluetoothDevice, BluetoothLEDevice, BluetoothLEAdvertisementWatcher
 *     - UsbDevice
 * ============================================================================ */

TT_GUID(IID_IBluetoothAdapterStatics_,         0x8b02fb6a, 0xac4c, 0x4741, 0x86,0x61, 0x8e,0xab,0x7d,0x17,0xea,0x9f);
TT_GUID(IID_IBluetoothDeviceStatics_,          0x0991df51, 0x57db, 0x4725, 0xbb,0xd7, 0x84,0xf6,0x43,0x27,0xec,0x2c);
TT_GUID(IID_IBluetoothLEDeviceStatics_,        0xc8cf1a19, 0xf0b6, 0x4bf0, 0x86,0x89, 0x41,0x30,0x3d,0xe2,0xd9,0xf4);
TT_GUID(IID_IBluetoothLEAdvWatcher_,           0xa6ac336f, 0xf3d3, 0x4297, 0x8d,0x6c, 0xc8,0x1e,0xa6,0x62,0x3f,0x40);
TT_GUID(IID_IUsbDeviceStatics_,                0x066b85a2, 0x09b7, 0x4446, 0x85,0x02, 0x6f,0xe6,0xdc,0xaa,0x73,0x09);

struct IBluetoothAdapterStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI GetDeviceSelector(HSTRING *result) = 0;
    virtual HRESULT WINAPI FromIdAsync(HSTRING id, IAsyncOperation_<tt::IInspectable *> **op) = 0;
    virtual HRESULT WINAPI GetDefaultAsync(IAsyncOperation_<tt::IInspectable *> **op) = 0;
};

class BluetoothAdapterFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IBluetoothAdapterStatics_ {
        BluetoothAdapterFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetDeviceSelector(HSTRING *r) override
        {
            return make_hstring_out(
                u"System.Devices.InterfaceClassGuid:=\"{92383B0E-F90E-4AC9-8D44-8C2D0D0EBDA2}\" AND System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True",
                r);
        }
        HRESULT WINAPI FromIdAsync(HSTRING, IAsyncOperation_<tt::IInspectable *> **op) override
        {
            if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
            *op = new (std::nothrow) CompletedAsyncOp<tt::IInspectable *>(IID_IAsyncOp_BluetoothAdapter, nullptr, S_OK, false);
            return *op ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI GetDefaultAsync(IAsyncOperation_<tt::IInspectable *> **op) override { return FromIdAsync(nullptr, op); }
    };
    S1 s1_;
public:
    ~BluetoothAdapterFactory() = default;
    BluetoothAdapterFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IBluetoothAdapterStatics_) { AddRef(); *ppv = static_cast<IBluetoothAdapterStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IBluetoothAdapterStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IBluetoothDeviceStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI FromIdAsync(HSTRING id, IAsyncOperation_<tt::IInspectable *> **op) = 0;
    virtual HRESULT WINAPI FromHostNameAsync(tt::IInspectable *name, IAsyncOperation_<tt::IInspectable *> **op) = 0;
    virtual HRESULT WINAPI FromBluetoothAddressAsync(uint64_t addr, IAsyncOperation_<tt::IInspectable *> **op) = 0;
    virtual HRESULT WINAPI GetDeviceSelector(HSTRING *selector) = 0;
};

class BluetoothDeviceFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IBluetoothDeviceStatics_ {
        BluetoothDeviceFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI FromIdAsync(HSTRING, IAsyncOperation_<tt::IInspectable *> **op) override
        {
            if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
            *op = new (std::nothrow) CompletedAsyncOp<tt::IInspectable *>(IID_IAsyncOp_BluetoothDevice, nullptr, S_OK, false);
            return *op ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI FromHostNameAsync(tt::IInspectable *, IAsyncOperation_<tt::IInspectable *> **op) override { return FromIdAsync(nullptr, op); }
        HRESULT WINAPI FromBluetoothAddressAsync(uint64_t, IAsyncOperation_<tt::IInspectable *> **op) override { return FromIdAsync(nullptr, op); }
        HRESULT WINAPI GetDeviceSelector(HSTRING *r) override { return make_hstring_out(u"System.Devices.Aep.ProtocolId:=\"{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}\"", r); }
    };
    S1 s1_;
    ~BluetoothDeviceFactory() = default;
public:
    BluetoothDeviceFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IBluetoothDeviceStatics_) { AddRef(); *ppv = static_cast<IBluetoothDeviceStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IBluetoothDeviceStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IBluetoothLEDeviceStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI FromIdAsync(HSTRING id, IAsyncOperation_<tt::IInspectable *> **op) = 0;
    virtual HRESULT WINAPI FromBluetoothAddressAsync(uint64_t addr, IAsyncOperation_<tt::IInspectable *> **op) = 0;
    virtual HRESULT WINAPI GetDeviceSelector(HSTRING *result) = 0;
};

class BluetoothLEDeviceFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IBluetoothLEDeviceStatics_ {
        BluetoothLEDeviceFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI FromIdAsync(HSTRING, IAsyncOperation_<tt::IInspectable *> **op) override
        {
            if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
            *op = new (std::nothrow) CompletedAsyncOp<tt::IInspectable *>(IID_IAsyncOp_BluetoothLEDevice, nullptr, S_OK, false);
            return *op ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI FromBluetoothAddressAsync(uint64_t, IAsyncOperation_<tt::IInspectable *> **op) override { return FromIdAsync(nullptr, op); }
        HRESULT WINAPI GetDeviceSelector(HSTRING *r) override { return make_hstring_out(u"System.Devices.Aep.ProtocolId:=\"{bb7bb05e-5972-42b5-94fc-76eaa7084d49}\"", r); }
    };
    S1 s1_;
    ~BluetoothLEDeviceFactory() = default;
public:
    BluetoothLEDeviceFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IBluetoothLEDeviceStatics_) { AddRef(); *ppv = static_cast<IBluetoothLEDeviceStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IBluetoothLEDeviceStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IBluetoothLEAdvertisementWatcher_ : tt::IInspectable {
    virtual HRESULT WINAPI get_MinSamplingInterval(WinRtTimeSpan *v) = 0;
    virtual HRESULT WINAPI get_MaxSamplingInterval(WinRtTimeSpan *v) = 0;
    virtual HRESULT WINAPI get_MinOutOfRangeTimeout(WinRtTimeSpan *v) = 0;
    virtual HRESULT WINAPI get_MaxOutOfRangeTimeout(WinRtTimeSpan *v) = 0;
    virtual HRESULT WINAPI get_Status(int32_t *v) = 0;
    virtual HRESULT WINAPI get_ScanningMode(int32_t *v) = 0;
    virtual HRESULT WINAPI put_ScanningMode(int32_t v) = 0;
    virtual HRESULT WINAPI get_SignalStrengthFilter(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI put_SignalStrengthFilter(tt::IInspectable *v) = 0;
    virtual HRESULT WINAPI get_AdvertisementFilter(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI put_AdvertisementFilter(tt::IInspectable *v) = 0;
    virtual HRESULT WINAPI Start() = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI add_Received(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_Received(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_Stopped(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_Stopped(EventRegistrationToken t) = 0;
};

TT_GUID(IID_IBluetoothSignalStrengthFilter_, 0xdf7b7391, 0x6bb5, 0x4cfe, 0x90,0xb1, 0x5d,0x73,0x24,0xed,0xcf,0x7f);

struct IBluetoothSignalStrengthFilter_ : tt::IInspectable {
    virtual HRESULT WINAPI get_InRangeThresholdInDBm(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI put_InRangeThresholdInDBm(tt::IInspectable *v) = 0;
    virtual HRESULT WINAPI get_OutOfRangeThresholdInDBm(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI put_OutOfRangeThresholdInDBm(tt::IInspectable *v) = 0;
    virtual HRESULT WINAPI get_OutOfRangeTimeout(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI put_OutOfRangeTimeout(tt::IInspectable *v) = 0;
    virtual HRESULT WINAPI get_SamplingInterval(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI put_SamplingInterval(tt::IInspectable *v) = 0;
};

class BluetoothSignalStrengthFilterImpl final : public IBluetoothSignalStrengthFilter_ {
    LONG refs_ = 1;
    AgileComPtr<tt::IInspectable> in_range_;
    AgileComPtr<tt::IInspectable> out_of_range_;
    AgileComPtr<tt::IInspectable> timeout_;
    AgileComPtr<tt::IInspectable> interval_;
    WeakRefSourceTearOff weak_;
    ~BluetoothSignalStrengthFilterImpl() { weak_.destroy(); }
public:
    BluetoothSignalStrengthFilterImpl() { weak_.init(this, &refs_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IBluetoothSignalStrengthFilter_) {
            AddRef(); *ppv = static_cast<IBluetoothSignalStrengthFilter_ *>(this); return S_OK;
        }
        if (id == IID_IWeakReferenceSource_) { AddRef(); *ppv = static_cast<IWeakReferenceSource_ *>(&weak_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IBluetoothSignalStrengthFilter_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Devices.Bluetooth.BluetoothSignalStrengthFilter", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_InRangeThresholdInDBm(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = in_range_.get(); return S_OK; }
    HRESULT WINAPI put_InRangeThresholdInDBm(tt::IInspectable *v) override { if (v && !tt_probe_com_iface(v, 3)) return E_INVALIDARG; in_range_.set(v); return S_OK; }
    HRESULT WINAPI get_OutOfRangeThresholdInDBm(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = out_of_range_.get(); return S_OK; }
    HRESULT WINAPI put_OutOfRangeThresholdInDBm(tt::IInspectable *v) override { if (v && !tt_probe_com_iface(v, 3)) return E_INVALIDARG; out_of_range_.set(v); return S_OK; }
    HRESULT WINAPI get_OutOfRangeTimeout(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = timeout_.get(); return S_OK; }
    HRESULT WINAPI put_OutOfRangeTimeout(tt::IInspectable *v) override { if (v && !tt_probe_com_iface(v, 3)) return E_INVALIDARG; timeout_.set(v); return S_OK; }
    HRESULT WINAPI get_SamplingInterval(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = interval_.get(); return S_OK; }
    HRESULT WINAPI put_SamplingInterval(tt::IInspectable *v) override { if (v && !tt_probe_com_iface(v, 3)) return E_INVALIDARG; interval_.set(v); return S_OK; }
};

TT_GUID(IID_IBluetoothLEAdvWatcherStoppedArgs_, 0xdd40f84d, 0xe7b9, 0x43e3, 0x9c,0x04, 0x06,0x85,0xd0,0x85,0xfd,0x8c);

struct IBluetoothLEAdvWatcherStoppedArgs_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Error(int32_t *v) = 0;
};

struct IAdvWatcherStoppedHandler_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(tt::IInspectable *sender, tt::IInspectable *args) = 0;
};

class BluetoothLEAdvWatcherStoppedArgsImpl final : public IBluetoothLEAdvWatcherStoppedArgs_ {
    LONG refs_ = 1;
    int32_t error_;
    ~BluetoothLEAdvWatcherStoppedArgsImpl() = default;
public:
    explicit BluetoothLEAdvWatcherStoppedArgsImpl(int32_t err) : error_(err) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IBluetoothLEAdvWatcherStoppedArgs_) {
            AddRef(); *ppv = static_cast<IBluetoothLEAdvWatcherStoppedArgs_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IBluetoothLEAdvWatcherStoppedArgs_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcherStoppedEventArgs", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Error(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = error_; return S_OK; }
};

class BluetoothLEAdvWatcherImpl final : public IBluetoothLEAdvertisementWatcher_ {
    struct StoppedSlot {
        LONG refs = 1;
        int64_t tok;
        IAdvWatcherStoppedHandler_ *handler;
        void retain() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        void drop()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                if (handler) handler->Release();
                delete this;
            }
        }
    };
    LONG refs_ = 1;
    int32_t status_ = 0;
    int32_t mode_ = 0;
    AgileComPtr<tt::IInspectable> sig_filter_;
    AgileComPtr<tt::IInspectable> adv_filter_;
    WeakRefSourceTearOff weak_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<StoppedSlot *> stopped_handlers_;
    ~BluetoothLEAdvWatcherImpl()
    {
        weak_.destroy();
        for (auto *s : stopped_handlers_) s->drop();
        pthread_mutex_destroy(&mu_);
    }
public:
    BluetoothLEAdvWatcherImpl()
    {
        weak_.init(this, &refs_);
        auto *sf = new (std::nothrow) BluetoothSignalStrengthFilterImpl();
        if (sf) { sig_filter_.set(sf); sf->Release(); }
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IBluetoothLEAdvWatcher_) {
            AddRef(); *ppv = static_cast<IBluetoothLEAdvertisementWatcher_ *>(this); return S_OK;
        }
        if (id == IID_IWeakReferenceSource_) { AddRef(); *ppv = static_cast<IWeakReferenceSource_ *>(&weak_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IBluetoothLEAdvWatcher_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_MinSamplingInterval(WinRtTimeSpan *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; v->Duration = 1000000; return S_OK; }
    HRESULT WINAPI get_MaxSamplingInterval(WinRtTimeSpan *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; v->Duration = 255000000; return S_OK; }
    HRESULT WINAPI get_MinOutOfRangeTimeout(WinRtTimeSpan *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; v->Duration = 10000000; return S_OK; }
    HRESULT WINAPI get_MaxOutOfRangeTimeout(WinRtTimeSpan *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; v->Duration = 600000000; return S_OK; }
    HRESULT WINAPI get_Status(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = __atomic_load_n(&status_, __ATOMIC_ACQUIRE); return S_OK; }
    HRESULT WINAPI get_ScanningMode(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = __atomic_load_n(&mode_, __ATOMIC_ACQUIRE); return S_OK; }
    HRESULT WINAPI put_ScanningMode(int32_t v) override { __atomic_store_n(&mode_, v, __ATOMIC_RELEASE); return S_OK; }
    HRESULT WINAPI get_SignalStrengthFilter(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = sig_filter_.get(); return S_OK; }
    HRESULT WINAPI put_SignalStrengthFilter(tt::IInspectable *v) override { if (v && !tt_probe_com_iface(v, 3)) return E_INVALIDARG; sig_filter_.set(v); return S_OK; }
    HRESULT WINAPI get_AdvertisementFilter(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = adv_filter_.get(); return S_OK; }
    HRESULT WINAPI put_AdvertisementFilter(tt::IInspectable *v) override { if (v && !tt_probe_com_iface(v, 3)) return E_INVALIDARG; adv_filter_.set(v); return S_OK; }
    HRESULT WINAPI Start() override { __atomic_store_n(&status_, 1 /* Started */, __ATOMIC_RELEASE); return S_OK; }
    HRESULT WINAPI Stop() override
    {
        int32_t expected = 1 /* Started */;
        if (!__atomic_compare_exchange_n(&status_, &expected, 3 /* Stopped */, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return S_OK;
        std::vector<StoppedSlot *> snap;
        pthread_mutex_lock(&mu_);
        snap.reserve(stopped_handlers_.size());
        for (auto *s : stopped_handlers_) { s->retain(); snap.push_back(s); }
        pthread_mutex_unlock(&mu_);
        if (!snap.empty()) {
            AddRef();
            auto *args = new (std::nothrow) BluetoothLEAdvWatcherStoppedArgsImpl(0 /* BluetoothError_Success */);
            if (args) {
                for (auto *s : snap) s->handler->Invoke(static_cast<IBluetoothLEAdvertisementWatcher_ *>(this), args);
                args->Release();
            }
            for (auto *s : snap) s->drop();
            Release();
        }
        return S_OK;
    }
    HRESULT WINAPI add_Received(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_Received(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_Stopped(tt::IUnknown *h, EventRegistrationToken *t) override
    {
        if (!tt_probe_write_obj(t)) return E_POINTER;
        t->value = 0;
        if (!h || !tt_probe_com_iface(h, 4)) return E_INVALIDARG;
        int64_t tok = next_event_token();
        auto *sh = reinterpret_cast<IAdvWatcherStoppedHandler_ *>(h);
        auto *slot = new (std::nothrow) StoppedSlot{ 1, tok, sh };
        if (!slot) return E_OUTOFMEMORY;
        sh->AddRef();
        pthread_mutex_lock(&mu_);
        stopped_handlers_.push_back(slot);
        pthread_mutex_unlock(&mu_);
        t->value = tok;
        return S_OK;
    }
    HRESULT WINAPI remove_Stopped(EventRegistrationToken t) override
    {
        StoppedSlot *old = nullptr;
        pthread_mutex_lock(&mu_);
        for (auto it = stopped_handlers_.begin(); it != stopped_handlers_.end(); ++it) {
            if ((*it)->tok == t.value) { old = *it; stopped_handlers_.erase(it); break; }
        }
        pthread_mutex_unlock(&mu_);
        if (old) old->drop();
        return S_OK;
    }
};

class BluetoothLEAdvWatcherFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    ~BluetoothLEAdvWatcherFactory() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (!tt_probe_out_ptr((void **)out)) return E_POINTER; *out = new (std::nothrow) BluetoothLEAdvWatcherImpl(); return *out ? S_OK : E_OUTOFMEMORY; }
};

struct IUsbDeviceStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI GetDeviceSelector(uint32_t vendor, uint32_t product, GUID cls, HSTRING *value) = 0;
    virtual HRESULT WINAPI GetDeviceSelectorGuidOnly(GUID cls, HSTRING *value) = 0;
    virtual HRESULT WINAPI GetDeviceSelectorVidPidOnly(uint32_t vendor, uint32_t product, HSTRING *value) = 0;
    virtual HRESULT WINAPI GetDeviceClassSelector(tt::IInspectable *cls, HSTRING *value) = 0;
    virtual HRESULT WINAPI FromIdAsync(HSTRING id, IAsyncOperation_<tt::IInspectable *> **op) = 0;
};

class UsbDeviceFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IUsbDeviceStatics_ {
        UsbDeviceFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetDeviceSelector(uint32_t vid, uint32_t pid, GUID g, HSTRING *v) override
        {
            char buf[256];
            snprintf(buf, sizeof(buf),
                "System.Devices.InterfaceClassGuid:=\"{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}\" AND System.DeviceInterface.WinUsb.UsbVendorId:=%u AND System.DeviceInterface.WinUsb.UsbProductId:=%u",
                g.d1, g.d2, g.d3, g.d4[0], g.d4[1], g.d4[2], g.d4[3], g.d4[4], g.d4[5], g.d4[6], g.d4[7], vid, pid);
            return make_hstring_ascii_out(buf, v);
        }
        HRESULT WINAPI GetDeviceSelectorGuidOnly(GUID g, HSTRING *v) override
        {
            char buf[128];
            snprintf(buf, sizeof(buf),
                "System.Devices.InterfaceClassGuid:=\"{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}\"",
                g.d1, g.d2, g.d3, g.d4[0], g.d4[1], g.d4[2], g.d4[3], g.d4[4], g.d4[5], g.d4[6], g.d4[7]);
            return make_hstring_ascii_out(buf, v);
        }
        HRESULT WINAPI GetDeviceSelectorVidPidOnly(uint32_t vid, uint32_t pid, HSTRING *v) override
        {
            if (!v) return E_INVALIDARG;
            char buf[288];
            snprintf(buf, sizeof(buf),
                "System.Devices.InterfaceClassGuid:=\"{DEE824EF-729B-4A0E-9C14-B7117D33A817}\" AND System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True AND System.DeviceInterface.WinUsb.UsbVendorId:=%d AND System.DeviceInterface.WinUsb.UsbProductId:=%d",
                (int32_t)vid, (int32_t)pid);
            return make_hstring_ascii_out(buf, v);
        }
        HRESULT WINAPI GetDeviceClassSelector(tt::IInspectable *, HSTRING *v) override
        {
            return make_hstring_out(u"System.Devices.InterfaceClassGuid:=\"{DEE824EF-729B-4A0E-9C14-B7117D33A817}\"", v);
        }
        HRESULT WINAPI FromIdAsync(HSTRING, IAsyncOperation_<tt::IInspectable *> **op) override
        {
            if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
            *op = new (std::nothrow) CompletedAsyncOp<tt::IInspectable *>(IID_IAsyncOp_UsbDevice, nullptr, S_OK, false);
            return *op ? S_OK : E_OUTOFMEMORY;
        }
    };
    S1 s1_;
public:
    ~UsbDeviceFactory() = default;
    UsbDeviceFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IUsbDeviceStatics_) { AddRef(); *ppv = static_cast<IUsbDeviceStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IUsbDeviceStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_FAIL; return E_POINTER; }
};

/* ============================================================================
 * 15. geolocation, graphicscapture, appxdeploymentclient, capabilityaccessmanagerclient (4):
 *     - Geolocator, GraphicsCaptureSession, PackageManager, AppCapability
 * ============================================================================ */

TT_GUID(IID_IGeolocator_,                    0xa9c3bf62, 0x4524, 0x4989, 0x8a,0xa9, 0xde,0x01,0x9d,0x2e,0x55,0x1f);
TT_GUID(IID_IGraphicsCaptureSessionStatics_, 0x2224a540, 0x5974, 0x49aa, 0xb2,0x32, 0x08,0x82,0x53,0x6f,0x4c,0xb5);
TT_GUID(IID_IPackageManager_,                0x9a7d4b65, 0x5e8f, 0x4fc7, 0xa2,0xe5, 0x7f,0x69,0x25,0xcb,0x8b,0x53);
TT_GUID(IID_IAppCapability_,                 0x4c49d915, 0x8a2a, 0x4295, 0x94,0x37, 0x2d,0xf7,0xc3,0x96,0xaf,0xf4);
TT_GUID(IID_IAppCapabilityStatics_,          0x7c353e2a, 0x46ee, 0x44e5, 0xaf,0x3d, 0x6a,0xd3,0xfc,0x49,0xbd,0x22);

struct IGeolocator_ : tt::IInspectable {
    virtual HRESULT WINAPI get_DesiredAccuracy(int32_t *v) = 0;
    virtual HRESULT WINAPI put_DesiredAccuracy(int32_t v) = 0;
    virtual HRESULT WINAPI get_MovementThreshold(double *v) = 0;
    virtual HRESULT WINAPI put_MovementThreshold(double v) = 0;
    virtual HRESULT WINAPI get_ReportInterval(uint32_t *v) = 0;
    virtual HRESULT WINAPI put_ReportInterval(uint32_t v) = 0;
    virtual HRESULT WINAPI get_LocationStatus(int32_t *v) = 0;
    virtual HRESULT WINAPI GetGeopositionAsync(IAsyncOperation_<tt::IInspectable *> **v) = 0;
    virtual HRESULT WINAPI GetGeopositionAsyncWithAgeAndTimeout(WinRtTimeSpan maxAge, WinRtTimeSpan timeout, IAsyncOperation_<tt::IInspectable *> **v) = 0;
    virtual HRESULT WINAPI add_PositionChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_PositionChanged(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_StatusChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_StatusChanged(EventRegistrationToken t) = 0;
};

class GeolocatorImpl final : public IGeolocator_ {
    LONG refs_ = 1;
    int32_t accuracy_ = 0;
    double threshold_ = 0.0;
    uint32_t interval_ = 0;
    WeakRefSourceTearOff weak_;
    ~GeolocatorImpl() { weak_.destroy(); }
public:
    GeolocatorImpl() { weak_.init(this, &refs_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IGeolocator_) {
            AddRef(); *ppv = static_cast<IGeolocator_ *>(this); return S_OK;
        }
        if (id == IID_IWeakReferenceSource_) { AddRef(); *ppv = static_cast<IWeakReferenceSource_ *>(&weak_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IGeolocator_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Devices.Geolocation.Geolocator", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_DesiredAccuracy(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = accuracy_; return S_OK; }
    HRESULT WINAPI put_DesiredAccuracy(int32_t v) override { accuracy_ = v; return S_OK; }
    HRESULT WINAPI get_MovementThreshold(double *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = threshold_; return S_OK; }
    HRESULT WINAPI put_MovementThreshold(double v) override { threshold_ = v; return S_OK; }
    HRESULT WINAPI get_ReportInterval(uint32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = interval_; return S_OK; }
    HRESULT WINAPI put_ReportInterval(uint32_t v) override { interval_ = v; return S_OK; }
    HRESULT WINAPI get_LocationStatus(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 5 /* PositionStatus_NotAvailable */; return S_OK; }
    HRESULT WINAPI GetGeopositionAsync(IAsyncOperation_<tt::IInspectable *> **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        *v = new (std::nothrow) CompletedAsyncOp<tt::IInspectable *>(IID_IAsyncOp_Geoposition, nullptr, E_ACCESSDENIED_, false);
        return *v ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetGeopositionAsyncWithAgeAndTimeout(WinRtTimeSpan, WinRtTimeSpan, IAsyncOperation_<tt::IInspectable *> **v) override { return GetGeopositionAsync(v); }
    HRESULT WINAPI add_PositionChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_PositionChanged(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_StatusChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_StatusChanged(EventRegistrationToken) override { return S_OK; }
};

class GeolocatorFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    ~GeolocatorFactory() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (!tt_probe_out_ptr((void **)out)) return E_POINTER; *out = new (std::nothrow) GeolocatorImpl(); return *out ? S_OK : E_OUTOFMEMORY; }
};

struct IGraphicsCaptureSessionStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI IsSupported(uint8_t *result) = 0;
};

class GraphicsCaptureSessionFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IGraphicsCaptureSessionStatics_ {
        GraphicsCaptureSessionFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI IsSupported(uint8_t *r) override { if (!tt_probe_write_obj(r)) return E_POINTER; *r = 1; return S_OK; }
    };
    S1 s1_;
    ~GraphicsCaptureSessionFactory() = default;
public:
    GraphicsCaptureSessionFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IGraphicsCaptureSessionStatics_) { AddRef(); *ppv = static_cast<IGraphicsCaptureSessionStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IGraphicsCaptureSessionStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IPackageManager_ : tt::IInspectable {
    virtual HRESULT WINAPI AddPackageAsync(tt::IInspectable *, tt::IInspectable *, uint32_t, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI UpdatePackageAsync(tt::IInspectable *, tt::IInspectable *, uint32_t, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI RemovePackageAsync(HSTRING, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI StagePackageAsync(tt::IInspectable *, tt::IInspectable *, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI RegisterPackageAsync(tt::IInspectable *, tt::IInspectable *, uint32_t, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI FindPackages(IIterable_<tt::IInspectable *> **pkgs) = 0;
    virtual HRESULT WINAPI FindPackagesByUserSecurityId(HSTRING, IIterable_<tt::IInspectable *> **pkgs) = 0;
    virtual HRESULT WINAPI FindPackagesByNamePublisher(HSTRING, HSTRING, IIterable_<tt::IInspectable *> **pkgs) = 0;
    virtual HRESULT WINAPI FindPackagesByUserSecurityIdNamePublisher(HSTRING, HSTRING, HSTRING, IIterable_<tt::IInspectable *> **pkgs) = 0;
    virtual HRESULT WINAPI FindUsers(HSTRING, tt::IInspectable **users) = 0;
    virtual HRESULT WINAPI SetPackageState(HSTRING, int32_t) = 0;
    virtual HRESULT WINAPI FindPackageByPackageFullName(HSTRING, tt::IInspectable **pkg) = 0;
    virtual HRESULT WINAPI CleanupPackageForUserAsync(HSTRING, HSTRING, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI FindPackagesByPackageFamilyName(HSTRING, IIterable_<tt::IInspectable *> **pkgs) = 0;
    virtual HRESULT WINAPI FindPackagesByUserSecurityIdPackageFamilyName(HSTRING, HSTRING, IIterable_<tt::IInspectable *> **pkgs) = 0;
    virtual HRESULT WINAPI FindPackageByUserSecurityIdPackageFullName(HSTRING, HSTRING, tt::IInspectable **pkg) = 0;
};

TT_GUID(IID_IPackageManager2_, 0xf7aad08d, 0x0840, 0x46f2, 0xb5,0xd8, 0xca,0xd4,0x76,0x93,0xa0,0x95);

struct IPackageManager2_ : tt::IInspectable {
    virtual HRESULT WINAPI RemovePackageWithOptionsAsync(HSTRING name, uint32_t options, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI StagePackageWithOptionsAsync(tt::IInspectable *uri, tt::IInspectable *deps, uint32_t options, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI RegisterPackageByFullNameAsync(HSTRING name, tt::IInspectable *deps, uint32_t options, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI FindPackagesWithPackageTypes(uint32_t types, IIterable_<tt::IInspectable *> **pkgs) = 0;
    virtual HRESULT WINAPI FindPackagesByUserSecurityIdWithPackageTypes(HSTRING sid, uint32_t types, IIterable_<tt::IInspectable *> **pkgs) = 0;
    virtual HRESULT WINAPI FindPackagesByNamePublisherWithPackageTypes(HSTRING name, HSTRING pub, uint32_t types, IIterable_<tt::IInspectable *> **pkgs) = 0;
    virtual HRESULT WINAPI FindPackagesByUserSecurityIdNamePublisherWithPackageTypes(HSTRING sid, HSTRING name, HSTRING pub, uint32_t types, IIterable_<tt::IInspectable *> **pkgs) = 0;
    virtual HRESULT WINAPI FindPackagesByPackageFamilyNameWithPackageTypes(HSTRING family, uint32_t types, IIterable_<tt::IInspectable *> **pkgs) = 0;
    virtual HRESULT WINAPI FindPackagesByUserSecurityIdPackageFamilyNameWithPackageTypes(HSTRING sid, HSTRING family, uint32_t types, IIterable_<tt::IInspectable *> **pkgs) = 0;
    virtual HRESULT WINAPI StageUserDataAsync(HSTRING name, tt::IInspectable **op) = 0;
};

TT_GUID(IID_IPackage_pm_,                    0x163c792f, 0xbd75, 0x413c, 0xbf,0x23, 0xb1,0xfe,0x7b,0x95,0xd8,0x25);
TT_GUID(IID_IStorageFolder_pm_,              0x72d1cb78, 0xb3ef, 0x4f75, 0xa8,0x0b, 0x6f,0xd9,0xda,0xe2,0x94,0x4b);
TT_GUID(IID_IStorageItem_pm_,                0x4207a996, 0xca2f, 0x42f7, 0xbd,0xe8, 0x8b,0x10,0x45,0x7a,0x7f,0x30);

TT_GUID(IID_IDeploymentResult_pm_,                  0x2563b9ae, 0xb77d, 0x4c1f, 0x8a,0x7b, 0x20,0xe6,0xad,0x51,0x5e,0xf3);
TT_GUID(IID_IAsyncOpProg_DeployResult_pm_,          0x5a97aab7, 0xb6ea, 0x55ac, 0xa5,0xdc, 0xd5,0xb1,0x64,0xd9,0x4e,0x94);

struct IDeploymentResult_pm_ : tt::IInspectable {
    virtual HRESULT WINAPI get_ErrorText(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_ActivityId(GUID *v) = 0;
    virtual HRESULT WINAPI get_ExtendedErrorCode(HRESULT *v) = 0;
};

struct IAsyncOpProgCompleted_Deploy_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(tt::IInspectable *op, int32_t status) = 0;
};

struct IAsyncOpProg_Deploy_ : tt::IInspectable {
    virtual HRESULT WINAPI put_Progress(tt::IUnknown *handler) = 0;
    virtual HRESULT WINAPI get_Progress(tt::IUnknown **handler) = 0;
    virtual HRESULT WINAPI put_Completed(IAsyncOpProgCompleted_Deploy_ *handler) = 0;
    virtual HRESULT WINAPI get_Completed(IAsyncOpProgCompleted_Deploy_ **handler) = 0;
    virtual HRESULT WINAPI GetResults(IDeploymentResult_pm_ **res) = 0;
};

class DeploymentResultImpl final : public IDeploymentResult_pm_ {
    LONG refs_ = 1;
    HRESULT ext_hr_;
    ~DeploymentResultImpl() = default;
public:
    explicit DeploymentResultImpl(HRESULT hr) : ext_hr_(hr) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IDeploymentResult_pm_) {
            AddRef(); *ppv = static_cast<IDeploymentResult_pm_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IDeploymentResult_pm_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Management.Deployment.DeploymentResult", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_ErrorText(HSTRING *v) override { return make_hstring_out(u"AppX deployment not supported", v); }
    HRESULT WINAPI get_ActivityId(GUID *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; memset(v, 0, sizeof(*v)); return S_OK; }
    HRESULT WINAPI get_ExtendedErrorCode(HRESULT *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = ext_hr_; return S_OK; }
};

class DeploymentAsyncOpImpl final : public IAsyncOpProg_Deploy_ {
    template <class T> struct CbBox {
        T *p;
        LONG refs;
        static CbBox *make(T *obj)
        {
            if (!obj) return nullptr;
            CbBox *b = new (std::nothrow) CbBox{ obj, 1 };
            if (b) obj->AddRef();
            return b;
        }
        void retain() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        void release()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                if (p) p->Release();
                delete this;
            }
        }
    };
    LONG refs_ = 1;
    uint32_t id_;
    HRESULT ext_hr_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    CbBox<IAsyncOpProgCompleted_Deploy_> *completed_ = nullptr;
    CbBox<tt::IUnknown> *progress_ = nullptr;
    struct InfoTearOff final : IAsyncInfo_ {
        DeploymentAsyncOpImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_Id(uint32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = outer->id_; return S_OK; }
        HRESULT WINAPI get_Status(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 1 /* Completed */; return S_OK; }
        HRESULT WINAPI get_ErrorCode(HRESULT *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = S_OK; return S_OK; }
        HRESULT WINAPI Cancel() override { return S_OK; }
        HRESULT WINAPI Close() override { return S_OK; }
    } info_;
    ~DeploymentAsyncOpImpl()
    {
        if (completed_) completed_->release();
        if (progress_) progress_->release();
        pthread_mutex_destroy(&mu_);
    }
public:
    explicit DeploymentAsyncOpImpl(HRESULT ext_hr) : ext_hr_(ext_hr)
    {
        static uint32_t g_deploy_op_id = 0;
        id_ = __atomic_add_fetch(&g_deploy_op_id, 1, __ATOMIC_RELAXED);
        info_.outer = this;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IAsyncOpProg_DeployResult_pm_) {
            AddRef(); *ppv = static_cast<IAsyncOpProg_Deploy_ *>(this); return S_OK;
        }
        if (id == IID_IAsyncInfo_) {
            AddRef(); *ppv = static_cast<IAsyncInfo_ *>(&info_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IAsyncOpProg_DeployResult_pm_, &IID_IAsyncInfo_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.IAsyncOperationWithProgress", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI put_Progress(tt::IUnknown *h) override
    {
        CbBox<tt::IUnknown> *nb = h ? CbBox<tt::IUnknown>::make(h) : nullptr;
        if (h && !nb) return E_OUTOFMEMORY;
        CbBox<tt::IUnknown> *old = nullptr;
        {
            tt::ScopedLock l(mu_);
            old = progress_;
            progress_ = nb;
        }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI get_Progress(tt::IUnknown **h) override
    {
        if (!tt_probe_out_ptr((void **)h)) return E_POINTER;
        CbBox<tt::IUnknown> *b = nullptr;
        {
            tt::ScopedLock l(mu_);
            b = progress_;
            if (b) b->retain();
        }
        if (b) {
            b->p->AddRef();
            *h = b->p;
            b->release();
        }
        return S_OK;
    }
    HRESULT WINAPI put_Completed(IAsyncOpProgCompleted_Deploy_ *h) override
    {
        CbBox<IAsyncOpProgCompleted_Deploy_> *nb = h ? CbBox<IAsyncOpProgCompleted_Deploy_>::make(h) : nullptr;
        if (h && !nb) return E_OUTOFMEMORY;
        CbBox<IAsyncOpProgCompleted_Deploy_> *old = nullptr;
        if (nb) nb->retain(); /* extra ref for Invoke outside mu_ */
        {
            tt::ScopedLock l(mu_);
            old = completed_;
            completed_ = nb;
        }
        if (old) old->release();
        if (nb) {
            AddRef();
            nb->p->Invoke(this, 1 /* Completed */);
            nb->release();
            Release();
        }
        return S_OK;
    }
    HRESULT WINAPI get_Completed(IAsyncOpProgCompleted_Deploy_ **h) override
    {
        if (!tt_probe_out_ptr((void **)h)) return E_POINTER;
        CbBox<IAsyncOpProgCompleted_Deploy_> *b = nullptr;
        {
            tt::ScopedLock l(mu_);
            b = completed_;
            if (b) b->retain();
        }
        if (b) {
            b->p->AddRef();
            *h = b->p;
            b->release();
        }
        return S_OK;
    }
    HRESULT WINAPI GetResults(IDeploymentResult_pm_ **res) override
    {
        if (!tt_probe_out_ptr((void **)res)) return E_POINTER;
        DeploymentResultImpl *dr = new (std::nothrow) DeploymentResultImpl(ext_hr_);
        if (!dr) return E_OUTOFMEMORY;
        *res = dr;
        return S_OK;
    }
};

struct IStorageItem_pm_ : tt::IInspectable {
    virtual HRESULT WINAPI RenameAsyncOverloadDefaultOptions(HSTRING, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI RenameAsync(HSTRING, int32_t, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI DeleteAsyncOverloadDefaultOptions(tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI DeleteAsync(int32_t, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetBasicPropertiesAsync(tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI get_Name(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Path(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Attributes(uint32_t *v) = 0;
    virtual HRESULT WINAPI get_DateCreated(int64_t *v) = 0;
    virtual HRESULT WINAPI IsOfType(uint32_t type, uint8_t *v) = 0;
};

struct IStorageFolder_pm_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateFileAsyncOverloadDefaultOptions(HSTRING, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI CreateFileAsync(HSTRING, int32_t, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI CreateFolderAsyncOverloadDefaultOptions(HSTRING, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI CreateFolderAsync(HSTRING, int32_t, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetFileAsync(HSTRING, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetFolderAsync(HSTRING, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetItemAsync(HSTRING, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetFilesAsync(tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetFoldersAsync(tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI GetItemsAsync(tt::IInspectable **op) = 0;
};

struct IPackage_pm_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Id(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI get_InstalledLocation(IStorageFolder_pm_ **v) = 0;
    virtual HRESULT WINAPI get_IsFramework(uint8_t *v) = 0;
    virtual HRESULT WINAPI get_Dependencies(IVectorView_<tt::IInspectable *> **v) = 0;
};

class StorageFolderItemImpl final : public IStorageFolder_pm_ {
    LONG refs_ = 1;
    std::u16string path_;
    std::u16string name_;
    struct ItemTearOff final : IStorageItem_pm_ {
        StorageFolderItemImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI RenameAsyncOverloadDefaultOptions(HSTRING, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI RenameAsync(HSTRING, int32_t, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI DeleteAsyncOverloadDefaultOptions(tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI DeleteAsync(int32_t, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI GetBasicPropertiesAsync(tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI get_Name(HSTRING *v) override { return make_hstring_out(outer->name_.c_str(), v); }
        HRESULT WINAPI get_Path(HSTRING *v) override { return make_hstring_out(outer->path_.c_str(), v); }
        HRESULT WINAPI get_Attributes(uint32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0x10 /* Directory */; return S_OK; }
        HRESULT WINAPI get_DateCreated(int64_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
        HRESULT WINAPI IsOfType(uint32_t type, uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = (type == 2 /* Folder */) ? 1 : 0; return S_OK; }
    };
    ItemTearOff item_;
    ~StorageFolderItemImpl() = default;
public:
    StorageFolderItemImpl(std::u16string path, std::u16string name) : path_(std::move(path)), name_(std::move(name)) { item_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IStorageFolder_pm_) {
            AddRef(); *ppv = static_cast<IStorageFolder_pm_ *>(this); return S_OK;
        }
        if (id == IID_IStorageItem_pm_) { AddRef(); *ppv = static_cast<IStorageItem_pm_ *>(&item_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IStorageFolder_pm_, &IID_IStorageItem_pm_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Storage.StorageFolder", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI CreateFileAsyncOverloadDefaultOptions(HSTRING, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI CreateFileAsync(HSTRING, int32_t, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI CreateFolderAsyncOverloadDefaultOptions(HSTRING, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI CreateFolderAsync(HSTRING, int32_t, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI GetFileAsync(HSTRING, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI GetFolderAsync(HSTRING, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI GetItemAsync(HSTRING, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI GetFilesAsync(tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI GetFoldersAsync(tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI GetItemsAsync(tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
};

class PackageObjImpl final : public IPackage_pm_ {
    LONG refs_ = 1;
    ~PackageObjImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IPackage_pm_) {
            AddRef(); *ppv = static_cast<IPackage_pm_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IPackage_pm_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.ApplicationModel.Package", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Id(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI get_InstalledLocation(IStorageFolder_pm_ **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        *v = new (std::nothrow) StorageFolderItemImpl(u"C:\\Windows\\System32", u"System32");
        return *v ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_IsFramework(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI get_Dependencies(IVectorView_<tt::IInspectable *> **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        *v = new (std::nothrow) EmptyVectorView<tt::IInspectable *>(IID_IVectorView_Package, IID_IIterable_Package, IID_IIterator_Package);
        return *v ? S_OK : E_OUTOFMEMORY;
    }
};

class SinglePackageIterator final : public IIterator_<tt::IInspectable *> {
    LONG refs_ = 1;
    tt::IInspectable *item_;
    int32_t pos_ = 0;
    ~SinglePackageIterator() { if (item_) item_->Release(); }
public:
    explicit SinglePackageIterator(tt::IInspectable *item) : item_(item) { if (item_) item_->AddRef(); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IIterator_Package) {
            AddRef(); *ppv = static_cast<IIterator_<tt::IInspectable *> *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IIterator_Package }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IIterator", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Current(tt::IInspectable **current) override
    {
        if (!tt_probe_out_ptr((void **)current)) return E_POINTER;
        if (__atomic_load_n(&pos_, __ATOMIC_ACQUIRE) != 0 || !item_) return E_BOUNDS;
        item_->AddRef();
        *current = item_;
        return S_OK;
    }
    HRESULT WINAPI get_HasCurrent(uint8_t *has) override
    {
        if (!tt_probe_write_obj(has)) return E_POINTER;
        *has = (__atomic_load_n(&pos_, __ATOMIC_ACQUIRE) == 0 && item_) ? 1 : 0;
        return S_OK;
    }
    HRESULT WINAPI MoveNext(uint8_t *has) override
    {
        if (!tt_probe_write_obj(has)) return E_POINTER;
        __atomic_store_n(&pos_, 1, __ATOMIC_RELEASE);
        *has = 0;
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t cap, tt::IInspectable **items, uint32_t *actual) override
    {
        if (!tt_probe_write_obj(actual)) return E_POINTER;
        *actual = 0;
        if (cap == 0) return S_OK;
        size_t bytes = 0;
        if (!items || !tt::checked_mul((size_t)cap, sizeof(void *), &bytes) || !tt_mem_writable(items, bytes)) return E_POINTER;
        if (__atomic_exchange_n(&pos_, 1, __ATOMIC_ACQ_REL) == 0 && item_) {
            item_->AddRef();
            items[0] = item_;
            *actual = 1;
        }
        return S_OK;
    }
};

class SinglePackageIterable final : public IIterable_<tt::IInspectable *> {
    LONG refs_ = 1;
    tt::IInspectable *item_;
    ~SinglePackageIterable() { if (item_) item_->Release(); }
public:
    explicit SinglePackageIterable(tt::IInspectable *item) : item_(item) { if (item_) item_->AddRef(); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IIterable_Package) {
            AddRef(); *ppv = static_cast<IIterable_<tt::IInspectable *> *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IIterable_Package }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IIterable", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI First(IIterator_<tt::IInspectable *> **first) override
    {
        if (!tt_probe_out_ptr((void **)first)) return E_POINTER;
        auto *it = new (std::nothrow) SinglePackageIterator(item_);
        if (!it) return E_OUTOFMEMORY;
        *first = it;
        return S_OK;
    }
};

class PackageManagerImpl final : public IPackageManager_ {
    LONG refs_ = 1;
    WeakRefSourceTearOff weak_;
    static HRESULT make_empty_pkgs(IIterable_<tt::IInspectable *> **pkgs)
    {
        if (!tt_probe_out_ptr((void **)pkgs)) return E_POINTER;
        auto *it = new (std::nothrow) EmptyIterable<tt::IInspectable *>(IID_IIterable_Package, IID_IIterator_Package);
        if (!it) return E_OUTOFMEMORY;
        *pkgs = it;
        return S_OK;
    }
    static HRESULT make_default_pkgs(IIterable_<tt::IInspectable *> **pkgs)
    {
        if (!tt_probe_out_ptr((void **)pkgs)) return E_POINTER;
        auto *pkg = new (std::nothrow) PackageObjImpl();
        if (!pkg) return E_OUTOFMEMORY;
        auto *it = new (std::nothrow) SinglePackageIterable(pkg);
        pkg->Release();
        if (!it) return E_OUTOFMEMORY;
        *pkgs = it;
        return S_OK;
    }
    struct PM2TearOff final : IPackageManager2_ {
        PackageManagerImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI RemovePackageWithOptionsAsync(HSTRING, uint32_t, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI StagePackageWithOptionsAsync(tt::IInspectable *, tt::IInspectable *, uint32_t, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI RegisterPackageByFullNameAsync(HSTRING, tt::IInspectable *, uint32_t, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI FindPackagesWithPackageTypes(uint32_t, IIterable_<tt::IInspectable *> **pkgs) override { return make_default_pkgs(pkgs); }
        HRESULT WINAPI FindPackagesByUserSecurityIdWithPackageTypes(HSTRING, uint32_t, IIterable_<tt::IInspectable *> **pkgs) override { return make_empty_pkgs(pkgs); }
        HRESULT WINAPI FindPackagesByNamePublisherWithPackageTypes(HSTRING name, HSTRING pub, uint32_t, IIterable_<tt::IInspectable *> **pkgs) override
        {
            if (!tt_probe_out_ptr((void **)pkgs)) return E_POINTER;
            std::u16string n, p;
            if (!name || !pub || !read_hstring_u16(name, n) || !read_hstring_u16(pub, p) || n.empty() || p.empty()) return E_INVALIDARG;
            return make_empty_pkgs(pkgs);
        }
        HRESULT WINAPI FindPackagesByUserSecurityIdNamePublisherWithPackageTypes(HSTRING, HSTRING name, HSTRING pub, uint32_t, IIterable_<tt::IInspectable *> **pkgs) override
        {
            if (!tt_probe_out_ptr((void **)pkgs)) return E_POINTER;
            std::u16string n, p;
            if (!name || !pub || !read_hstring_u16(name, n) || !read_hstring_u16(pub, p) || n.empty() || p.empty()) return E_INVALIDARG;
            return make_empty_pkgs(pkgs);
        }
        HRESULT WINAPI FindPackagesByPackageFamilyNameWithPackageTypes(HSTRING, uint32_t, IIterable_<tt::IInspectable *> **pkgs) override { return make_empty_pkgs(pkgs); }
        HRESULT WINAPI FindPackagesByUserSecurityIdPackageFamilyNameWithPackageTypes(HSTRING, HSTRING, uint32_t, IIterable_<tt::IInspectable *> **pkgs) override { return make_empty_pkgs(pkgs); }
        HRESULT WINAPI StageUserDataAsync(HSTRING, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    };
    PM2TearOff pm2_;
    ~PackageManagerImpl() { weak_.destroy(); }
public:
    PackageManagerImpl() { pm2_.outer = this; weak_.init(this, &refs_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IPackageManager_) {
            AddRef(); *ppv = static_cast<IPackageManager_ *>(this); return S_OK;
        }
        if (id == IID_IPackageManager2_) { AddRef(); *ppv = static_cast<IPackageManager2_ *>(&pm2_); return S_OK; }
        if (id == IID_IWeakReferenceSource_) { AddRef(); *ppv = static_cast<IWeakReferenceSource_ *>(&weak_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IPackageManager_, &IID_IPackageManager2_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Management.Deployment.PackageManager", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l, 1); }
    HRESULT WINAPI AddPackageAsync(tt::IInspectable *uri, tt::IInspectable *, uint32_t options, tt::IInspectable **op) override
    {
        if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
        if (!uri || (options & 2u /* DeploymentOptions_DevelopmentMode */)) return E_INVALIDARG;
        DeploymentAsyncOpImpl *o = new (std::nothrow) DeploymentAsyncOpImpl(E_NOTIMPL);
        if (!o) return E_OUTOFMEMORY;
        *op = o;
        return S_OK;
    }
    HRESULT WINAPI UpdatePackageAsync(tt::IInspectable *, tt::IInspectable *, uint32_t, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI RemovePackageAsync(HSTRING, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI StagePackageAsync(tt::IInspectable *, tt::IInspectable *, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI RegisterPackageAsync(tt::IInspectable *uri, tt::IInspectable *, uint32_t, tt::IInspectable **op) override
    {
        if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
        if (!uri) return E_INVALIDARG;
        DeploymentAsyncOpImpl *o = new (std::nothrow) DeploymentAsyncOpImpl(E_NOTIMPL);
        if (!o) return E_OUTOFMEMORY;
        *op = o;
        return S_OK;
    }
    HRESULT WINAPI FindPackages(IIterable_<tt::IInspectable *> **pkgs) override { return make_default_pkgs(pkgs); }
    HRESULT WINAPI FindPackagesByUserSecurityId(HSTRING, IIterable_<tt::IInspectable *> **pkgs) override { return make_empty_pkgs(pkgs); }
    HRESULT WINAPI FindPackagesByNamePublisher(HSTRING name, HSTRING pub, IIterable_<tt::IInspectable *> **pkgs) override
    {
        if (!tt_probe_out_ptr((void **)pkgs)) return E_POINTER;
        std::u16string n, p;
        if (!name || !pub || !read_hstring_u16(name, n) || !read_hstring_u16(pub, p) || n.empty() || p.empty()) return E_INVALIDARG;
        return make_empty_pkgs(pkgs);
    }
    HRESULT WINAPI FindPackagesByUserSecurityIdNamePublisher(HSTRING, HSTRING, HSTRING, IIterable_<tt::IInspectable *> **pkgs) override { return make_empty_pkgs(pkgs); }
    HRESULT WINAPI FindUsers(HSTRING, tt::IInspectable **u) override { if (!tt_probe_out_ptr((void **)u)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI SetPackageState(HSTRING, int32_t) override { return E_NOTIMPL; }
    HRESULT WINAPI FindPackageByPackageFullName(HSTRING, tt::IInspectable **pkg) override { if (!tt_probe_out_ptr((void **)pkg)) return E_POINTER; return S_OK; }
    HRESULT WINAPI CleanupPackageForUserAsync(HSTRING, HSTRING, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI FindPackagesByPackageFamilyName(HSTRING, IIterable_<tt::IInspectable *> **pkgs) override { return make_empty_pkgs(pkgs); }
    HRESULT WINAPI FindPackagesByUserSecurityIdPackageFamilyName(HSTRING, HSTRING, IIterable_<tt::IInspectable *> **pkgs) override { return make_empty_pkgs(pkgs); }
    HRESULT WINAPI FindPackageByUserSecurityIdPackageFullName(HSTRING, HSTRING, tt::IInspectable **pkg) override { if (!tt_probe_out_ptr((void **)pkg)) return E_POINTER; return S_OK; }
};

class PackageManagerFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
public:
    ~PackageManagerFactory() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l, 1); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (!tt_probe_out_ptr((void **)out)) return E_POINTER; *out = new (std::nothrow) PackageManagerImpl(); return *out ? S_OK : E_OUTOFMEMORY; }
};

struct IAppCapability_ : tt::IInspectable {
    virtual HRESULT WINAPI get_CapabilityName(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_User(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI RequestAccessAsync(IAsyncOperation_<int32_t> **op) = 0;
    virtual HRESULT WINAPI CheckAccess(int32_t *res) = 0;
    virtual HRESULT WINAPI add_AccessChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_AccessChanged(EventRegistrationToken t) = 0;
};
struct IAppCapabilityStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI RequestAccessForCapabilitiesAsync(tt::IInspectable *caps, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI RequestAccessForCapabilitiesForUserAsync(tt::IInspectable *user, tt::IInspectable *caps, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI Create(HSTRING capName, IAppCapability_ **res) = 0;
    virtual HRESULT WINAPI CreateWithProcessIdForUser(tt::IInspectable *user, HSTRING capName, uint32_t pid, IAppCapability_ **res) = 0;
};

class AppCapabilityImpl final : public IAppCapability_ {
    LONG refs_ = 1;
    std::u16string name_;
    ~AppCapabilityImpl() = default;
public:
    explicit AppCapabilityImpl(std::u16string name) : name_(std::move(name)) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IAppCapability_) {
            AddRef(); *ppv = static_cast<IAppCapability_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IAppCapability_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Security.Authorization.AppCapabilityAccess.AppCapability", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_CapabilityName(HSTRING *v) override { return make_hstring_u16_out(name_, v); }
    HRESULT WINAPI get_User(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI RequestAccessAsync(IAsyncOperation_<int32_t> **op) override
    {
        if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
        *op = new (std::nothrow) CompletedAsyncOp<int32_t>(IID_IAsyncOp_AppCapAccess, 4 /* Allowed */, S_OK);
        return *op ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI CheckAccess(int32_t *res) override { if (!tt_probe_write_obj(res)) return E_POINTER; *res = 4 /* Allowed */; return S_OK; }
    HRESULT WINAPI add_AccessChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_AccessChanged(EventRegistrationToken) override { return S_OK; }
};

class AppCapabilityFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IAppCapabilityStatics_ {
        AppCapabilityFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI RequestAccessForCapabilitiesAsync(tt::IInspectable *, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI RequestAccessForCapabilitiesForUserAsync(tt::IInspectable *, tt::IInspectable *, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI Create(HSTRING capName, IAppCapability_ **res) override
        {
            if (!tt_probe_out_ptr((void **)res)) return E_POINTER;
            std::u16string s;
            if (!read_hstring_u16(capName, s)) return E_INVALIDARG;
            *res = new (std::nothrow) AppCapabilityImpl(std::move(s));
            return *res ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI CreateWithProcessIdForUser(tt::IInspectable *, HSTRING capName, uint32_t, IAppCapability_ **res) override { return Create(capName, res); }
    };
    S1 s1_;
    ~AppCapabilityFactory() = default;
public:
    AppCapabilityFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IAppCapabilityStatics_) { AddRef(); *ppv = static_cast<IAppCapabilityStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IAppCapabilityStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ============================================================================
 * 16. Media WinRT classes (5):
 *     - windows.media: ClosedCaptionProperties, MediaTranscoder
 *     - windows.media.mediacontrol: SystemMediaTransportControls
 *     - windows.media.playback.mediaplayer: MediaPlayer
 *     - windows.media.playback.backgroundmediaplayer: BackgroundMediaPlayer
 * ============================================================================ */

TT_GUID(IID_IClosedCaptionPropertiesStatics_, 0x10aa1f84, 0xcc30, 0x4141, 0xb5,0x03, 0x52,0x72,0x28,0x9e,0x0c,0x20);
TT_GUID(IID_IMediaTranscoder_,                0x190c99d2, 0xa0aa, 0x4d34, 0x86,0xbc, 0xee,0xd1,0xb1,0x2c,0x2f,0x5b);
TT_GUID(IID_ISysMediaTransportControls_,      0x99fa3ff4, 0x1742, 0x42a6, 0x90,0x2e, 0x08,0x7d,0x41,0xf9,0x65,0xec);
TT_GUID(IID_ISysMediaTransportControlsStatics_, 0x43ba380a, 0xeca4, 0x4832, 0x91,0xab, 0xd4,0x15,0xfa,0xe4,0x84,0xc6);
TT_GUID(IID_IBackgroundMediaPlayerStatics_,   0x856ddbc1, 0x55f7, 0x471f, 0xa0,0xf2, 0x68,0xac,0x4c,0x90,0x45,0x92);
TT_GUID(IID_IMediaPlayer_,                    0x381a83cb, 0x6fff, 0x499b, 0x8d,0x64, 0x28,0x85,0xdf,0xc1,0x24,0x9e);

struct IClosedCaptionPropertiesStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_FontColor(int32_t *v) = 0;
    virtual HRESULT WINAPI get_ComputedFontColor(WinRtColor *v) = 0;
    virtual HRESULT WINAPI get_FontOpacity(int32_t *v) = 0;
    virtual HRESULT WINAPI get_FontSize(int32_t *v) = 0;
    virtual HRESULT WINAPI get_FontStyle(int32_t *v) = 0;
    virtual HRESULT WINAPI get_FontEffect(int32_t *v) = 0;
    virtual HRESULT WINAPI get_BackgroundColor(int32_t *v) = 0;
    virtual HRESULT WINAPI get_ComputedBackgroundColor(WinRtColor *v) = 0;
    virtual HRESULT WINAPI get_BackgroundOpacity(int32_t *v) = 0;
    virtual HRESULT WINAPI get_RegionColor(int32_t *v) = 0;
    virtual HRESULT WINAPI get_ComputedRegionColor(WinRtColor *v) = 0;
    virtual HRESULT WINAPI get_RegionOpacity(int32_t *v) = 0;
};

class ClosedCaptionPropertiesFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IClosedCaptionPropertiesStatics_ {
        ClosedCaptionPropertiesFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_FontColor(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
        HRESULT WINAPI get_ComputedFontColor(WinRtColor *) override { return E_INVALIDARG; }
        HRESULT WINAPI get_FontOpacity(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
        HRESULT WINAPI get_FontSize(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
        HRESULT WINAPI get_FontStyle(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
        HRESULT WINAPI get_FontEffect(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
        HRESULT WINAPI get_BackgroundColor(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
        HRESULT WINAPI get_ComputedBackgroundColor(WinRtColor *) override { return E_INVALIDARG; }
        HRESULT WINAPI get_BackgroundOpacity(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
        HRESULT WINAPI get_RegionColor(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
        HRESULT WINAPI get_ComputedRegionColor(WinRtColor *) override { return E_INVALIDARG; }
        HRESULT WINAPI get_RegionOpacity(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
    };
    S1 s1_;
public:
    ~ClosedCaptionPropertiesFactory() = default;
    ClosedCaptionPropertiesFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IClosedCaptionPropertiesStatics_) { AddRef(); *ppv = static_cast<IClosedCaptionPropertiesStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IClosedCaptionPropertiesStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IMediaTranscoder_ : tt::IInspectable {
    virtual HRESULT WINAPI put_TrimStartTime(WinRtTimeSpan v) = 0;
    virtual HRESULT WINAPI get_TrimStartTime(WinRtTimeSpan *v) = 0;
    virtual HRESULT WINAPI put_TrimStopTime(WinRtTimeSpan v) = 0;
    virtual HRESULT WINAPI get_TrimStopTime(WinRtTimeSpan *v) = 0;
    virtual HRESULT WINAPI put_AlwaysReencode(uint8_t v) = 0;
    virtual HRESULT WINAPI get_AlwaysReencode(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_HardwareAccelerationEnabled(uint8_t v) = 0;
    virtual HRESULT WINAPI get_HardwareAccelerationEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI AddAudioEffect(HSTRING id) = 0;
    virtual HRESULT WINAPI AddAudioEffectWithSettings(HSTRING id, uint8_t req, tt::IInspectable *cfg) = 0;
    virtual HRESULT WINAPI AddVideoEffect(HSTRING id) = 0;
    virtual HRESULT WINAPI AddVideoEffectWithSettings(HSTRING id, uint8_t req, tt::IInspectable *cfg) = 0;
    virtual HRESULT WINAPI ClearEffects() = 0;
    virtual HRESULT WINAPI PrepareFileTranscodeAsync(tt::IInspectable *, tt::IInspectable *, tt::IInspectable *, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI PrepareStreamTranscodeAsync(tt::IInspectable *, tt::IInspectable *, tt::IInspectable *, tt::IInspectable **op) = 0;
};

class MediaTranscoderImpl final : public IMediaTranscoder_ {
    LONG refs_ = 1;
    WinRtTimeSpan start_ = { 0 }, stop_ = { 0 };
    uint8_t reencode_ = 0, hwaccel_ = 1;
    ~MediaTranscoderImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IMediaTranscoder_) {
            AddRef(); *ppv = static_cast<IMediaTranscoder_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IMediaTranscoder_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Media.Transcoding.MediaTranscoder", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI put_TrimStartTime(WinRtTimeSpan v) override { start_ = v; return S_OK; }
    HRESULT WINAPI get_TrimStartTime(WinRtTimeSpan *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = start_; return S_OK; }
    HRESULT WINAPI put_TrimStopTime(WinRtTimeSpan v) override { stop_ = v; return S_OK; }
    HRESULT WINAPI get_TrimStopTime(WinRtTimeSpan *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = stop_; return S_OK; }
    HRESULT WINAPI put_AlwaysReencode(uint8_t v) override { reencode_ = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_AlwaysReencode(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = reencode_; return S_OK; }
    HRESULT WINAPI put_HardwareAccelerationEnabled(uint8_t v) override { hwaccel_ = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_HardwareAccelerationEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = hwaccel_; return S_OK; }
    HRESULT WINAPI AddAudioEffect(HSTRING) override { return S_OK; }
    HRESULT WINAPI AddAudioEffectWithSettings(HSTRING, uint8_t, tt::IInspectable *) override { return S_OK; }
    HRESULT WINAPI AddVideoEffect(HSTRING) override { return S_OK; }
    HRESULT WINAPI AddVideoEffectWithSettings(HSTRING, uint8_t, tt::IInspectable *) override { return S_OK; }
    HRESULT WINAPI ClearEffects() override { return S_OK; }
    HRESULT WINAPI PrepareFileTranscodeAsync(tt::IInspectable *, tt::IInspectable *, tt::IInspectable *, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI PrepareStreamTranscodeAsync(tt::IInspectable *, tt::IInspectable *, tt::IInspectable *, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
};

class MediaTranscoderFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
public:
    ~MediaTranscoderFactory() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (!tt_probe_out_ptr((void **)out)) return E_POINTER; *out = new (std::nothrow) MediaTranscoderImpl(); return *out ? S_OK : E_OUTOFMEMORY; }
};

struct ISystemMediaTransportControls_ : tt::IInspectable {
    virtual HRESULT WINAPI get_PlaybackStatus(int32_t *v) = 0;
    virtual HRESULT WINAPI put_PlaybackStatus(int32_t v) = 0;
    virtual HRESULT WINAPI get_DisplayUpdater(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI get_SoundLevel(int32_t *v) = 0;
    virtual HRESULT WINAPI get_IsEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_IsEnabled(uint8_t v) = 0;
    virtual HRESULT WINAPI get_IsPlayEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_IsPlayEnabled(uint8_t v) = 0;
    virtual HRESULT WINAPI get_IsStopEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_IsStopEnabled(uint8_t v) = 0;
    virtual HRESULT WINAPI get_IsPauseEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_IsPauseEnabled(uint8_t v) = 0;
    virtual HRESULT WINAPI get_IsRecordEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_IsRecordEnabled(uint8_t v) = 0;
    virtual HRESULT WINAPI get_IsFastForwardEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_IsFastForwardEnabled(uint8_t v) = 0;
    virtual HRESULT WINAPI get_IsRewindEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_IsRewindEnabled(uint8_t v) = 0;
    virtual HRESULT WINAPI get_IsPreviousEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_IsPreviousEnabled(uint8_t v) = 0;
    virtual HRESULT WINAPI get_IsNextEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_IsNextEnabled(uint8_t v) = 0;
    virtual HRESULT WINAPI get_IsChannelUpEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_IsChannelUpEnabled(uint8_t v) = 0;
    virtual HRESULT WINAPI get_IsChannelDownEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_IsChannelDownEnabled(uint8_t v) = 0;
    virtual HRESULT WINAPI add_ButtonPressed(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_ButtonPressed(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_PropertyChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_PropertyChanged(EventRegistrationToken t) = 0;
};
struct ISystemMediaTransportControlsStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI GetForCurrentView(ISystemMediaTransportControls_ **c) = 0;
};

TT_GUID(IID_ISysMediaTransportControlsInterop_,        0xddb0472d, 0xc911, 0x4a1f, 0x86,0xd9, 0xdc,0x3d,0x71,0xa9,0x5f,0x5a);
TT_GUID(IID_ISysMediaTransportControlsDisplayUpdater_, 0x8abbc53e, 0xfa55, 0x4ecf, 0xad,0x8e, 0xc9,0x84,0xe5,0xdd,0x15,0x50);
TT_GUID(IID_IMusicDisplayProperties_,                  0x6bbf0c59, 0xd0a0, 0x4d26, 0x92,0xa0, 0xf9,0x78,0xe1,0xd1,0x8e,0x7b);
TT_GUID(IID_IMusicDisplayProperties2_,                 0x00368462, 0x97d3, 0x44b9, 0xb0,0x0f, 0x00,0x8a,0xfc,0xef,0xaf,0x18);
TT_GUID(IID_IMediaPlayer2_,                            0x3c841218, 0x2123, 0x4fc5, 0x90,0x82, 0x2f,0x88,0x3f,0x77,0xbd,0xf5);

struct ISystemMediaTransportControlsInterop_ : tt::IInspectable {
    virtual HRESULT WINAPI GetForWindow(HWND window, const GUID &riid, void **control) = 0;
};
struct IMusicDisplayProperties_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Title(HSTRING *v) = 0;
    virtual HRESULT WINAPI put_Title(HSTRING v) = 0;
    virtual HRESULT WINAPI get_AlbumArtist(HSTRING *v) = 0;
    virtual HRESULT WINAPI put_AlbumArtist(HSTRING v) = 0;
    virtual HRESULT WINAPI get_Artist(HSTRING *v) = 0;
    virtual HRESULT WINAPI put_Artist(HSTRING v) = 0;
};
struct IMusicDisplayProperties2_ : tt::IInspectable {
    virtual HRESULT WINAPI get_AlbumTitle(HSTRING *v) = 0;
    virtual HRESULT WINAPI put_AlbumTitle(HSTRING v) = 0;
    virtual HRESULT WINAPI get_TrackNumber(uint32_t *v) = 0;
    virtual HRESULT WINAPI put_TrackNumber(uint32_t v) = 0;
    virtual HRESULT WINAPI get_Genres(IVector_<HSTRING> **v) = 0;
};
struct ISystemMediaTransportControlsDisplayUpdater_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Type(int32_t *v) = 0;
    virtual HRESULT WINAPI put_Type(int32_t v) = 0;
    virtual HRESULT WINAPI get_AppMediaId(HSTRING *v) = 0;
    virtual HRESULT WINAPI put_AppMediaId(HSTRING v) = 0;
    virtual HRESULT WINAPI get_Thumbnail(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI put_Thumbnail(tt::IInspectable *v) = 0;
    virtual HRESULT WINAPI get_MusicProperties(IMusicDisplayProperties_ **v) = 0;
    virtual HRESULT WINAPI get_VideoProperties(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI get_ImageProperties(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI CopyFromFileAsync(int32_t type, tt::IInspectable *src, IAsyncOperation_<uint8_t> **op) = 0;
    virtual HRESULT WINAPI ClearAll() = 0;
    virtual HRESULT WINAPI Update() = 0;
};

class MusicDisplayPropertiesImpl final : public IMusicDisplayProperties_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string title_, album_artist_, artist_, album_title_;
    uint32_t track_ = 0;
    StringVectorImpl *genres_ = nullptr;
    struct P2TearOff final : IMusicDisplayProperties2_ {
        MusicDisplayPropertiesImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_AlbumTitle(HSTRING *v) override { std::u16string s; { tt::ScopedLock l(outer->mu_); s = outer->album_title_; } return make_hstring_u16_out(s, v); }
        HRESULT WINAPI put_AlbumTitle(HSTRING v) override { std::u16string s; if (!read_hstring_u16(v, s)) return E_INVALIDARG; tt::ScopedLock l(outer->mu_); outer->album_title_ = std::move(s); return S_OK; }
        HRESULT WINAPI get_TrackNumber(uint32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; tt::ScopedLock l(outer->mu_); *v = outer->track_; return S_OK; }
        HRESULT WINAPI put_TrackNumber(uint32_t v) override { tt::ScopedLock l(outer->mu_); outer->track_ = v; return S_OK; }
        HRESULT WINAPI get_Genres(IVector_<HSTRING> **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            if (!outer->genres_) return E_OUTOFMEMORY;
            outer->genres_->AddRef();
            *v = outer->genres_;
            return S_OK;
        }
    };
    P2TearOff p2_;
    ~MusicDisplayPropertiesImpl() { if (genres_) genres_->Release(); pthread_mutex_destroy(&mu_); }
public:
    MusicDisplayPropertiesImpl() { p2_.outer = this; genres_ = new (std::nothrow) StringVectorImpl(); }
    void clear() { { tt::ScopedLock l(mu_); title_.clear(); album_artist_.clear(); artist_.clear(); album_title_.clear(); track_ = 0; } if (genres_) genres_->Clear(); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IMusicDisplayProperties_) {
            AddRef(); *ppv = static_cast<IMusicDisplayProperties_ *>(this); return S_OK;
        }
        if (id == IID_IMusicDisplayProperties2_) { AddRef(); *ppv = static_cast<IMusicDisplayProperties2_ *>(&p2_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IMusicDisplayProperties_, &IID_IMusicDisplayProperties2_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Media.MusicDisplayProperties", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Title(HSTRING *v) override { std::u16string s; { tt::ScopedLock l(mu_); s = title_; } return make_hstring_u16_out(s, v); }
    HRESULT WINAPI put_Title(HSTRING v) override { std::u16string s; if (!read_hstring_u16(v, s)) return E_INVALIDARG; tt::ScopedLock l(mu_); title_ = std::move(s); return S_OK; }
    HRESULT WINAPI get_AlbumArtist(HSTRING *v) override { std::u16string s; { tt::ScopedLock l(mu_); s = album_artist_; } return make_hstring_u16_out(s, v); }
    HRESULT WINAPI put_AlbumArtist(HSTRING v) override { std::u16string s; if (!read_hstring_u16(v, s)) return E_INVALIDARG; tt::ScopedLock l(mu_); album_artist_ = std::move(s); return S_OK; }
    HRESULT WINAPI get_Artist(HSTRING *v) override { std::u16string s; { tt::ScopedLock l(mu_); s = artist_; } return make_hstring_u16_out(s, v); }
    HRESULT WINAPI put_Artist(HSTRING v) override { std::u16string s; if (!read_hstring_u16(v, s)) return E_INVALIDARG; tt::ScopedLock l(mu_); artist_ = std::move(s); return S_OK; }
};

class DisplayUpdaterImpl final : public ISystemMediaTransportControlsDisplayUpdater_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    int32_t type_ = 0;
    std::u16string app_id_;
    AgileComPtr<tt::IInspectable> thumb_;
    MusicDisplayPropertiesImpl *music_ = nullptr;
    ~DisplayUpdaterImpl() { if (music_) music_->Release(); pthread_mutex_destroy(&mu_); }
public:
    DisplayUpdaterImpl() { music_ = new (std::nothrow) MusicDisplayPropertiesImpl(); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_ISysMediaTransportControlsDisplayUpdater_) {
            AddRef(); *ppv = static_cast<ISystemMediaTransportControlsDisplayUpdater_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ISysMediaTransportControlsDisplayUpdater_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Media.SystemMediaTransportControlsDisplayUpdater", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Type(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = __atomic_load_n(&type_, __ATOMIC_ACQUIRE); return S_OK; }
    HRESULT WINAPI put_Type(int32_t v) override { if (v < 0 || v > 3) return E_INVALIDARG; __atomic_store_n(&type_, v, __ATOMIC_RELEASE); return S_OK; }
    HRESULT WINAPI get_AppMediaId(HSTRING *v) override { std::u16string s; { tt::ScopedLock l(mu_); s = app_id_; } return make_hstring_u16_out(s, v); }
    HRESULT WINAPI put_AppMediaId(HSTRING v) override { std::u16string s; if (!read_hstring_u16(v, s)) return E_INVALIDARG; tt::ScopedLock l(mu_); app_id_ = std::move(s); return S_OK; }
    HRESULT WINAPI get_Thumbnail(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = thumb_.get(); return S_OK; }
    HRESULT WINAPI put_Thumbnail(tt::IInspectable *v) override { if (v && !tt_probe_com_iface(v, 3)) return E_INVALIDARG; thumb_.set(v); return S_OK; }
    HRESULT WINAPI get_MusicProperties(IMusicDisplayProperties_ **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        if (!music_) return E_OUTOFMEMORY;
        music_->AddRef();
        *v = music_;
        return S_OK;
    }
    HRESULT WINAPI get_VideoProperties(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI get_ImageProperties(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI CopyFromFileAsync(int32_t, tt::IInspectable *, IAsyncOperation_<uint8_t> **op) override
    {
        if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
        *op = new (std::nothrow) CompletedAsyncOp<uint8_t>(IID_IAsyncOp_Boolean, 0, S_OK);
        return *op ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI ClearAll() override
    {
        __atomic_store_n(&type_, 0, __ATOMIC_RELEASE);
        { tt::ScopedLock l(mu_); app_id_.clear(); }
        thumb_.set(nullptr);
        if (music_) music_->clear();
        return S_OK;
    }
    HRESULT WINAPI Update() override { return S_OK; }
};

class SystemMediaTransportControlsImpl final : public ISystemMediaTransportControls_ {
    LONG refs_ = 1;
    int32_t status_ = 0;
    uint8_t flags_[11] = {};
    DisplayUpdaterImpl *updater_ = nullptr;
    WeakRefSourceTearOff weak_;
    ~SystemMediaTransportControlsImpl() { weak_.destroy(); if (updater_) updater_->Release(); }
public:
    SystemMediaTransportControlsImpl() { weak_.init(this, &refs_); updater_ = new (std::nothrow) DisplayUpdaterImpl(); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_ISysMediaTransportControls_) {
            AddRef(); *ppv = static_cast<ISystemMediaTransportControls_ *>(this); return S_OK;
        }
        if (id == IID_IWeakReferenceSource_) { AddRef(); *ppv = static_cast<IWeakReferenceSource_ *>(&weak_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ISysMediaTransportControls_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Media.SystemMediaTransportControls", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_PlaybackStatus(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = status_; return S_OK; }
    HRESULT WINAPI put_PlaybackStatus(int32_t v) override { if (v < 0 || v > 4) return E_INVALIDARG; status_ = v; return S_OK; }
    HRESULT WINAPI get_DisplayUpdater(tt::IInspectable **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        if (!updater_) return E_OUTOFMEMORY;
        updater_->AddRef();
        *v = updater_;
        return S_OK;
    }
    HRESULT WINAPI get_SoundLevel(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 2 /* Full */; return S_OK; }
    HRESULT WINAPI get_IsEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = flags_[0]; return S_OK; }
    HRESULT WINAPI put_IsEnabled(uint8_t v) override { flags_[0] = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_IsPlayEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = flags_[1]; return S_OK; }
    HRESULT WINAPI put_IsPlayEnabled(uint8_t v) override { flags_[1] = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_IsStopEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = flags_[2]; return S_OK; }
    HRESULT WINAPI put_IsStopEnabled(uint8_t v) override { flags_[2] = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_IsPauseEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = flags_[3]; return S_OK; }
    HRESULT WINAPI put_IsPauseEnabled(uint8_t v) override { flags_[3] = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_IsRecordEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = flags_[4]; return S_OK; }
    HRESULT WINAPI put_IsRecordEnabled(uint8_t v) override { flags_[4] = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_IsFastForwardEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = flags_[5]; return S_OK; }
    HRESULT WINAPI put_IsFastForwardEnabled(uint8_t v) override { flags_[5] = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_IsRewindEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = flags_[6]; return S_OK; }
    HRESULT WINAPI put_IsRewindEnabled(uint8_t v) override { flags_[6] = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_IsPreviousEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = flags_[7]; return S_OK; }
    HRESULT WINAPI put_IsPreviousEnabled(uint8_t v) override { flags_[7] = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_IsNextEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = flags_[8]; return S_OK; }
    HRESULT WINAPI put_IsNextEnabled(uint8_t v) override { flags_[8] = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_IsChannelUpEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = flags_[9]; return S_OK; }
    HRESULT WINAPI put_IsChannelUpEnabled(uint8_t v) override { flags_[9] = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_IsChannelDownEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = flags_[10]; return S_OK; }
    HRESULT WINAPI put_IsChannelDownEnabled(uint8_t v) override { flags_[10] = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI add_ButtonPressed(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_ButtonPressed(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_PropertyChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_PropertyChanged(EventRegistrationToken) override { return S_OK; }
};

class SystemMediaTransportControlsFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : ISystemMediaTransportControlsStatics_ {
        SystemMediaTransportControlsFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetForCurrentView(ISystemMediaTransportControls_ **c) override { if (!tt_probe_out_ptr((void **)c)) return E_POINTER; *c = new (std::nothrow) SystemMediaTransportControlsImpl(); return *c ? S_OK : E_OUTOFMEMORY; }
    };
    struct InteropTearOff final : ISystemMediaTransportControlsInterop_ {
        SystemMediaTransportControlsFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetForWindow(HWND window, const GUID &riid, void **control) override
        {
            if (!tt_probe_out_ptr(control)) return E_POINTER;
            GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            if (!window) return E_POINTER;
            auto *c = new (std::nothrow) SystemMediaTransportControlsImpl();
            if (!c) return E_OUTOFMEMORY;
            HRESULT hr = c->QueryInterface(id, control);
            c->Release();
            return hr;
        }
    };
    S1 s1_;
    InteropTearOff interop_;
public:
    ~SystemMediaTransportControlsFactory() = default;
    SystemMediaTransportControlsFactory() { s1_.outer = this; interop_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ISysMediaTransportControlsStatics_) { AddRef(); *ppv = static_cast<ISystemMediaTransportControlsStatics_ *>(&s1_); return S_OK; }
        if (id == IID_ISysMediaTransportControlsInterop_) { AddRef(); *ppv = static_cast<ISystemMediaTransportControlsInterop_ *>(&interop_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ISysMediaTransportControlsStatics_, &IID_ISysMediaTransportControlsInterop_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IMediaPlayer_ : tt::IInspectable {
    virtual HRESULT WINAPI get_AutoPlay(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_AutoPlay(uint8_t v) = 0;
    virtual HRESULT WINAPI get_NaturalDuration(WinRtTimeSpan *v) = 0;
    virtual HRESULT WINAPI get_Position(WinRtTimeSpan *v) = 0;
    virtual HRESULT WINAPI put_Position(WinRtTimeSpan v) = 0;
    virtual HRESULT WINAPI get_BufferingProgress(double *v) = 0;
    virtual HRESULT WINAPI get_CurrentState(int32_t *v) = 0;
    virtual HRESULT WINAPI get_CanSeek(uint8_t *v) = 0;
    virtual HRESULT WINAPI get_CanPause(uint8_t *v) = 0;
    virtual HRESULT WINAPI get_IsLoopingEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_IsLoopingEnabled(uint8_t v) = 0;
    virtual HRESULT WINAPI get_IsProtected(uint8_t *v) = 0;
    virtual HRESULT WINAPI get_IsMuted(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_IsMuted(uint8_t v) = 0;
    virtual HRESULT WINAPI get_PlaybackRate(double *v) = 0;
    virtual HRESULT WINAPI put_PlaybackRate(double v) = 0;
    virtual HRESULT WINAPI get_Volume(double *v) = 0;
    virtual HRESULT WINAPI put_Volume(double v) = 0;
    virtual HRESULT WINAPI get_PlaybackMediaMarkers(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI add_MediaOpened(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_MediaOpened(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_MediaEnded(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_MediaEnded(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_MediaFailed(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_MediaFailed(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_CurrentStateChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_CurrentStateChanged(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_PlaybackMediaMarkerReached(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_PlaybackMediaMarkerReached(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_MediaPlayerRateChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_MediaPlayerRateChanged(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_VolumeChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_VolumeChanged(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_SeekCompleted(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_SeekCompleted(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_BufferingStarted(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_BufferingStarted(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_BufferingEnded(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_BufferingEnded(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI Play() = 0;
    virtual HRESULT WINAPI Pause() = 0;
    virtual HRESULT WINAPI SetUriSource(tt::IInspectable *uri) = 0;
};

struct IMediaPlayer2_ : tt::IInspectable {
    virtual HRESULT WINAPI get_SystemMediaTransportControls(ISystemMediaTransportControls_ **v) = 0;
    virtual HRESULT WINAPI get_AudioCategory(int32_t *v) = 0;
    virtual HRESULT WINAPI put_AudioCategory(int32_t v) = 0;
    virtual HRESULT WINAPI get_AudioDeviceType(int32_t *v) = 0;
    virtual HRESULT WINAPI put_AudioDeviceType(int32_t v) = 0;
};

class MediaPlayerImpl final : public IMediaPlayer_ {
    LONG refs_ = 1;
    uint8_t auto_play_ = 1, looping_ = 0, muted_ = 0;
    WinRtTimeSpan pos_ = { 0 };
    int32_t state_ = 0 /* Closed */;
    int32_t audio_cat_ = 0, audio_dev_ = 0;
    double rate_ = 1.0, volume_ = 1.0;
    SystemMediaTransportControlsImpl *smtc_ = nullptr;
    WeakRefSourceTearOff weak_;
    struct MP2TearOff final : IMediaPlayer2_ {
        MediaPlayerImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_SystemMediaTransportControls(ISystemMediaTransportControls_ **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            if (!outer->smtc_) return E_OUTOFMEMORY;
            outer->smtc_->AddRef();
            *v = outer->smtc_;
            return S_OK;
        }
        HRESULT WINAPI get_AudioCategory(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = outer->audio_cat_; return S_OK; }
        HRESULT WINAPI put_AudioCategory(int32_t v) override { outer->audio_cat_ = v; return S_OK; }
        HRESULT WINAPI get_AudioDeviceType(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = outer->audio_dev_; return S_OK; }
        HRESULT WINAPI put_AudioDeviceType(int32_t v) override { outer->audio_dev_ = v; return S_OK; }
    };
    struct ClosableTearOff final : IClosable_ {
        MediaPlayerImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Close() override { outer->state_ = 0; return S_OK; }
    };
    MP2TearOff mp2_;
    ClosableTearOff closable_;
    ~MediaPlayerImpl()
    {
        weak_.destroy();
        if (smtc_) {
            smtc_->Release();
            smtc_->Release();
        }
    }
public:
    MediaPlayerImpl()
    {
        mp2_.outer = this; closable_.outer = this; weak_.init(this, &refs_);
        smtc_ = new (std::nothrow) SystemMediaTransportControlsImpl();
        if (smtc_) smtc_->AddRef();
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IMediaPlayer_) {
            AddRef(); *ppv = static_cast<IMediaPlayer_ *>(this); return S_OK;
        }
        if (id == IID_IMediaPlayer2_) { AddRef(); *ppv = static_cast<IMediaPlayer2_ *>(&mp2_); return S_OK; }
        if (id == IID_IClosable_) { AddRef(); *ppv = static_cast<IClosable_ *>(&closable_); return S_OK; }
        if (id == IID_IWeakReferenceSource_) { AddRef(); *ppv = static_cast<IWeakReferenceSource_ *>(&weak_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IMediaPlayer_, &IID_IMediaPlayer2_, &IID_IClosable_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Media.Playback.MediaPlayer", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_AutoPlay(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = auto_play_; return S_OK; }
    HRESULT WINAPI put_AutoPlay(uint8_t v) override { auto_play_ = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_NaturalDuration(WinRtTimeSpan *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; v->Duration = 0; return S_OK; }
    HRESULT WINAPI get_Position(WinRtTimeSpan *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = pos_; return S_OK; }
    HRESULT WINAPI put_Position(WinRtTimeSpan v) override { pos_ = v; return S_OK; }
    HRESULT WINAPI get_BufferingProgress(double *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0.0; return S_OK; }
    HRESULT WINAPI get_CurrentState(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = state_; return S_OK; }
    HRESULT WINAPI get_CanSeek(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI get_CanPause(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 1; return S_OK; }
    HRESULT WINAPI get_IsLoopingEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = looping_; return S_OK; }
    HRESULT WINAPI put_IsLoopingEnabled(uint8_t v) override { looping_ = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_IsProtected(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI get_IsMuted(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = muted_; return S_OK; }
    HRESULT WINAPI put_IsMuted(uint8_t v) override { muted_ = v ? 1 : 0; return S_OK; }
    HRESULT WINAPI get_PlaybackRate(double *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = rate_; return S_OK; }
    HRESULT WINAPI put_PlaybackRate(double v) override { rate_ = v; return S_OK; }
    HRESULT WINAPI get_Volume(double *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = volume_; return S_OK; }
    HRESULT WINAPI put_Volume(double v) override { if (std::isnan(v)) return E_INVALIDARG; if (v < 0.0) v = 0.0; if (v > 1.0) v = 1.0; volume_ = v; return S_OK; }
    HRESULT WINAPI get_PlaybackMediaMarkers(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI add_MediaOpened(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_MediaOpened(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_MediaEnded(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_MediaEnded(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_MediaFailed(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_MediaFailed(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_CurrentStateChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_CurrentStateChanged(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_PlaybackMediaMarkerReached(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_PlaybackMediaMarkerReached(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_MediaPlayerRateChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_MediaPlayerRateChanged(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_VolumeChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_VolumeChanged(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_SeekCompleted(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_SeekCompleted(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_BufferingStarted(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_BufferingStarted(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_BufferingEnded(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_BufferingEnded(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI Play() override { state_ = 3 /* Playing */; return S_OK; }
    HRESULT WINAPI Pause() override { state_ = 4 /* Paused */; return S_OK; }
    HRESULT WINAPI SetUriSource(tt::IInspectable *) override { return S_OK; }
};

class MediaPlayerFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
public:
    ~MediaPlayerFactory() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (!tt_probe_out_ptr((void **)out)) return E_POINTER; *out = new (std::nothrow) MediaPlayerImpl(); return *out ? S_OK : E_OUTOFMEMORY; }
};

struct IBackgroundMediaPlayerStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Current(IMediaPlayer_ **player) = 0;
    virtual HRESULT WINAPI add_MessageReceivedFromBackground(tt::IUnknown *v, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_MessageReceivedFromBackground(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_MessageReceivedFromForeground(tt::IUnknown *v, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_MessageReceivedFromForeground(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI SendMessageToBackground(tt::IInspectable *v) = 0;
    virtual HRESULT WINAPI SendMessageToForeground(tt::IInspectable *v) = 0;
    virtual HRESULT WINAPI IsMediaPlaying(uint8_t *v) = 0;
    virtual HRESULT WINAPI Shutdown() = 0;
};

class BackgroundMediaPlayerFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IBackgroundMediaPlayerStatics_ {
        BackgroundMediaPlayerFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_Current(IMediaPlayer_ **p) override
        {
            if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
            MediaPlayerImpl *mp = __atomic_load_n(&outer->current_, __ATOMIC_ACQUIRE);
            if (!mp) {
                auto *fresh = new (std::nothrow) MediaPlayerImpl();
                if (!fresh) return E_OUTOFMEMORY;
                MediaPlayerImpl *exp = nullptr;
                if (__atomic_compare_exchange_n(&outer->current_, &exp, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) mp = fresh;
                else { fresh->Release(); mp = exp; }
            }
            mp->AddRef();
            *p = mp;
            return S_OK;
        }
        HRESULT WINAPI add_MessageReceivedFromBackground(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
        HRESULT WINAPI remove_MessageReceivedFromBackground(EventRegistrationToken) override { return S_OK; }
        HRESULT WINAPI add_MessageReceivedFromForeground(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
        HRESULT WINAPI remove_MessageReceivedFromForeground(EventRegistrationToken) override { return S_OK; }
        HRESULT WINAPI SendMessageToBackground(tt::IInspectable *) override { return S_OK; }
        HRESULT WINAPI SendMessageToForeground(tt::IInspectable *) override { return S_OK; }
        HRESULT WINAPI IsMediaPlaying(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
        HRESULT WINAPI Shutdown() override { return S_OK; }
    };
    S1 s1_;
    MediaPlayerImpl *current_ = nullptr;
public:
    ~BackgroundMediaPlayerFactory() { if (current_) current_->Release(); }
    BackgroundMediaPlayerFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IBackgroundMediaPlayerStatics_) { AddRef(); *ppv = static_cast<IBackgroundMediaPlayerStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IBackgroundMediaPlayerStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ============================================================================
 * 17. windows.media.speech.dll WinRT classes (3):
 *     - Windows.Media.SpeechRecognition.SpeechRecognitionListConstraint
 *     - Windows.Media.SpeechRecognition.SpeechRecognizer
 *     - Windows.Media.SpeechSynthesis.SpeechSynthesizer
 * ============================================================================ */

TT_GUID(IID_ISpeechRecConstraint_,           0x79ac1628, 0x4d68, 0x43c4, 0x89,0x11, 0x40,0xdc,0x41,0x01,0xb5,0x5b);
TT_GUID(IID_ISpeechRecListConstraint_,       0x09c487e9, 0xe4ad, 0x4526, 0x81,0xf2, 0x49,0x46,0xfb,0x48,0x1d,0x98);
TT_GUID(IID_ISpeechRecListConstraintFactory_,0x40f3cdc7, 0x562a, 0x426a, 0x9f,0x3b, 0x3b,0x4e,0x28,0x2b,0xe1,0xd5);
TT_GUID(IID_ISpeechRecognizer_,              0x0bc3c9cb, 0xc26a, 0x40f2, 0xae,0xb5, 0x80,0x96,0xb2,0xe4,0x80,0x73);
TT_GUID(IID_ISpeechRecognizerFactory_,       0x60c488dd, 0x7fb8, 0x4033, 0xac,0x70, 0xd0,0x46,0xf6,0x48,0x18,0xe1);
TT_GUID(IID_ISpeechRecognizerStatics_,       0x87a35eac, 0xa7dc, 0x4b0b, 0xbc,0xc9, 0x24,0xf4,0x7c,0x0b,0x7e,0xbf);
TT_GUID(IID_ISpeechRecognizerStatics2_,      0x1d1b0d95, 0x7565, 0x4ef9, 0xa2,0xf3, 0xba,0x15,0x16,0x2a,0x96,0xcf);
TT_GUID(IID_ISpeechSynthesizer_,             0xce9f7c76, 0x97f4, 0x4ced, 0xad,0x68, 0xd5,0x1c,0x45,0x8e,0x45,0xc6);
TT_GUID(IID_IInstalledVoicesStatic_,         0x7d526ecc, 0x7533, 0x4c3f, 0x85,0xbe, 0x88,0x8c,0x2b,0xae,0xeb,0xdc);

struct ISpeechRecognitionConstraint_ : tt::IInspectable {
    virtual HRESULT WINAPI get_IsEnabled(uint8_t *v) = 0;
    virtual HRESULT WINAPI put_IsEnabled(uint8_t v) = 0;
    virtual HRESULT WINAPI get_Tag(HSTRING *v) = 0;
    virtual HRESULT WINAPI put_Tag(HSTRING v) = 0;
    virtual HRESULT WINAPI get_Type(int32_t *v) = 0;
    virtual HRESULT WINAPI get_Probability(int32_t *v) = 0;
    virtual HRESULT WINAPI put_Probability(int32_t v) = 0;
};
struct ISpeechRecognitionListConstraint_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Commands(IVector_<HSTRING> **v) = 0;
};
struct ISpeechRecognitionListConstraintFactory_ : tt::IInspectable {
    virtual HRESULT WINAPI Create(tt::IInspectable *cmds, ISpeechRecognitionListConstraint_ **out) = 0;
    virtual HRESULT WINAPI CreateWithTag(tt::IInspectable *cmds, HSTRING tag, ISpeechRecognitionListConstraint_ **out) = 0;
};

class SpeechRecListConstraintImpl final : public ISpeechRecognitionListConstraint_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    uint8_t enabled_ = 1;
    int32_t prob_ = 0;
    std::u16string tag_;
    StringVectorImpl *commands_ = nullptr;
    struct ConstraintTearOff final : ISpeechRecognitionConstraint_ {
        SpeechRecListConstraintImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_IsEnabled(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; tt::ScopedLock l(outer->mu_); *v = outer->enabled_; return S_OK; }
        HRESULT WINAPI put_IsEnabled(uint8_t v) override { tt::ScopedLock l(outer->mu_); outer->enabled_ = v ? 1 : 0; return S_OK; }
        HRESULT WINAPI get_Tag(HSTRING *v) override { std::u16string copy; { tt::ScopedLock l(outer->mu_); copy = outer->tag_; } return make_hstring_u16_out(copy, v); }
        HRESULT WINAPI put_Tag(HSTRING v) override
        {
            std::u16string s;
            if (!read_hstring_u16(v, s)) return E_INVALIDARG;
            tt::ScopedLock l(outer->mu_);
            outer->tag_ = std::move(s);
            return S_OK;
        }
        HRESULT WINAPI get_Type(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 1 /* List */; return S_OK; }
        HRESULT WINAPI get_Probability(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; tt::ScopedLock l(outer->mu_); *v = outer->prob_; return S_OK; }
        HRESULT WINAPI put_Probability(int32_t v) override { tt::ScopedLock l(outer->mu_); outer->prob_ = v; return S_OK; }
    };
    ConstraintTearOff base_;
    ~SpeechRecListConstraintImpl()
    {
        if (commands_) commands_->Release();
        pthread_mutex_destroy(&mu_);
    }
public:
    explicit SpeechRecListConstraintImpl(std::u16string tag = {}) : tag_(std::move(tag))
    {
        commands_ = new (std::nothrow) StringVectorImpl();
        base_.outer = this;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_ISpeechRecListConstraint_) {
            AddRef(); *ppv = static_cast<ISpeechRecognitionListConstraint_ *>(this); return S_OK;
        }
        if (id == IID_ISpeechRecConstraint_) { AddRef(); *ppv = static_cast<ISpeechRecognitionConstraint_ *>(&base_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ISpeechRecListConstraint_, &IID_ISpeechRecConstraint_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Media.SpeechRecognition.SpeechRecognitionListConstraint", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Commands(IVector_<HSTRING> **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        if (!commands_) return E_OUTOFMEMORY;
        commands_->AddRef();
        *v = commands_;
        return S_OK;
    }
};

class SpeechRecListConstraintFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct F1 final : ISpeechRecognitionListConstraintFactory_ {
        SpeechRecListConstraintFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Create(tt::IInspectable *, ISpeechRecognitionListConstraint_ **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
            *out = new (std::nothrow) SpeechRecListConstraintImpl();
            return *out ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI CreateWithTag(tt::IInspectable *, HSTRING tag, ISpeechRecognitionListConstraint_ **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
            std::u16string s;
            if (!read_hstring_u16(tag, s)) return E_INVALIDARG;
            *out = new (std::nothrow) SpeechRecListConstraintImpl(std::move(s));
            return *out ? S_OK : E_OUTOFMEMORY;
        }
    };
    F1 f1_;
    ~SpeechRecListConstraintFactory() = default;
public:
    SpeechRecListConstraintFactory() { f1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ISpeechRecListConstraintFactory_) { AddRef(); *ppv = static_cast<ISpeechRecognitionListConstraintFactory_ *>(&f1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ISpeechRecListConstraintFactory_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct ISpeechRecognizer_ : tt::IInspectable {
    virtual HRESULT WINAPI get_CurrentLanguage(ILanguage_ **v) = 0;
    virtual HRESULT WINAPI get_Constraints(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI get_Timeouts(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI get_UIOptions(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI CompileConstraintsAsync(tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI RecognizeAsync(tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI RecognizeWithUIAsync(tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI add_RecognitionQualityDegrading(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_RecognitionQualityDegrading(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_StateChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_StateChanged(EventRegistrationToken t) = 0;
};
struct ISpeechRecognizerFactory_ : tt::IInspectable {
    virtual HRESULT WINAPI Create(ILanguage_ *lang, ISpeechRecognizer_ **out) = 0;
};
struct ISpeechRecognizerStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_SystemSpeechLanguage(ILanguage_ **lang) = 0;
    virtual HRESULT WINAPI get_SupportedTopicLanguages(IVectorView_<ILanguage_ *> **langs) = 0;
    virtual HRESULT WINAPI get_SupportedGrammarLanguages(IVectorView_<ILanguage_ *> **langs) = 0;
};
struct ISpeechRecognizerStatics2_ : tt::IInspectable {
    virtual HRESULT WINAPI TrySetSystemSpeechLanguageAsync(ILanguage_ *lang, IAsyncOperation_<uint8_t> **op) = 0;
};

TT_GUID(IID_ISpeechRecognizer2_,                  0x63c9baf1, 0x91e3, 0x4ea4, 0x86,0xa1, 0x7c,0x38,0x67,0xd0,0x84,0xa6);
TT_GUID(IID_ISpeechContinuousRecognitionSession_, 0x6a213c04, 0x6614, 0x49f8, 0x99,0xa2, 0xb5,0xe9,0xb3,0xa0,0x85,0xc8);
TT_GUID(IID_ISpeechRecognitionCompilationResult_, 0x407e6c5d, 0x6ac7, 0x4da4, 0x9c,0xc1, 0x2f,0xce,0x32,0xcf,0x74,0x89);
TT_GUID(IID_IVector_SpeechRecConstraint_,         0x2691d763, 0x561e, 0x5060, 0xbb,0xc9, 0x7b,0x07,0x36,0x1a,0xcc,0x95);
TT_GUID(IID_IIterable_SpeechRecConstraint_,       0x88e6436c, 0x3253, 0x520b, 0x9e,0xd8, 0xa6,0x3b,0x17,0x8c,0x44,0xa2);
TT_GUID(IID_IIterator_SpeechRecConstraint_,       0x738f00b1, 0xe18c, 0x5140, 0xa5,0x3a, 0xf1,0x78,0x8d,0x10,0xc9,0x3d);
TT_GUID(IID_IAsyncOp_SpeechRecCompilationResult_, 0xa392249a, 0xe28a, 0x564a, 0x9e,0x73, 0x1d,0xda,0x63,0xca,0x64,0x3c);
TT_GUID(IID_IVoiceInformation_,                   0xb127d6a4, 0x1291, 0x4604, 0xaa,0x9c, 0x83,0x13,0x40,0x83,0x35,0x2c);

struct ISpeechRecognitionCompilationResult_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Status(int32_t *v) = 0;
};
struct ISpeechContinuousRecognitionSession_ : tt::IInspectable {
    virtual HRESULT WINAPI get_AutoStopSilenceTimeout(WinRtTimeSpan *v) = 0;
    virtual HRESULT WINAPI put_AutoStopSilenceTimeout(WinRtTimeSpan v) = 0;
    virtual HRESULT WINAPI StartAsync(IAsyncAction_ **action) = 0;
    virtual HRESULT WINAPI StartWithModeAsync(int32_t mode, IAsyncAction_ **action) = 0;
    virtual HRESULT WINAPI StopAsync(IAsyncAction_ **action) = 0;
    virtual HRESULT WINAPI CancelAsync(IAsyncAction_ **action) = 0;
    virtual HRESULT WINAPI PauseAsync(IAsyncAction_ **action) = 0;
    virtual HRESULT WINAPI Resume() = 0;
    virtual HRESULT WINAPI add_Completed(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_Completed(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_ResultGenerated(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_ResultGenerated(EventRegistrationToken t) = 0;
};
struct ISpeechRecognizer2_ : tt::IInspectable {
    virtual HRESULT WINAPI get_ContinuousRecognitionSession(ISpeechContinuousRecognitionSession_ **v) = 0;
    virtual HRESULT WINAPI get_State(int32_t *v) = 0;
    virtual HRESULT WINAPI StopRecognitionAsync(IAsyncAction_ **action) = 0;
    virtual HRESULT WINAPI add_HypothesisGenerated(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_HypothesisGenerated(EventRegistrationToken t) = 0;
};

class SpeechRecCompilationResultImpl final : public ISpeechRecognitionCompilationResult_ {
    LONG refs_ = 1;
    ~SpeechRecCompilationResultImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_ISpeechRecognitionCompilationResult_) {
            AddRef(); *ppv = static_cast<ISpeechRecognitionCompilationResult_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ISpeechRecognitionCompilationResult_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Media.SpeechRecognition.SpeechRecognitionCompilationResult", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Status(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0 /* Success */; return S_OK; }
};

class SpeechContinuousRecSessionImpl final : public ISpeechContinuousRecognitionSession_ {
    LONG refs_ = 1;
    int64_t timeout_ = 50000000;
    int32_t active_ = 0;
    ~SpeechContinuousRecSessionImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_ISpeechContinuousRecognitionSession_) {
            AddRef(); *ppv = static_cast<ISpeechContinuousRecognitionSession_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ISpeechContinuousRecognitionSession_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Media.SpeechRecognition.SpeechContinuousRecognitionSession", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_AutoStopSilenceTimeout(WinRtTimeSpan *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; v->Duration = timeout_; return S_OK; }
    HRESULT WINAPI put_AutoStopSilenceTimeout(WinRtTimeSpan v) override { timeout_ = v.Duration; return S_OK; }
    HRESULT WINAPI StartAsync(IAsyncAction_ **action) override
    {
        if (!tt_probe_out_ptr((void **)action)) return E_POINTER;
        if (__atomic_exchange_n(&active_, 1, __ATOMIC_ACQ_REL) != 0) return (HRESULT)0x80131509u; /* COR_E_INVALIDOPERATION */
        *action = new (std::nothrow) CompletedAsyncAction(S_OK);
        return *action ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI StartWithModeAsync(int32_t, IAsyncAction_ **action) override { return StartAsync(action); }
    HRESULT WINAPI StopAsync(IAsyncAction_ **action) override
    {
        if (!tt_probe_out_ptr((void **)action)) return E_POINTER;
        if (__atomic_exchange_n(&active_, 0, __ATOMIC_ACQ_REL) == 0) return (HRESULT)0x80131509u;
        *action = new (std::nothrow) CompletedAsyncAction(S_OK);
        return *action ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI CancelAsync(IAsyncAction_ **action) override
    {
        if (!tt_probe_out_ptr((void **)action)) return E_POINTER;
        __atomic_store_n(&active_, 0, __ATOMIC_RELEASE);
        *action = new (std::nothrow) CompletedAsyncAction(S_OK);
        return *action ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI PauseAsync(IAsyncAction_ **action) override
    {
        if (!tt_probe_out_ptr((void **)action)) return E_POINTER;
        *action = new (std::nothrow) CompletedAsyncAction(S_OK);
        return *action ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI Resume() override { return S_OK; }
    HRESULT WINAPI add_Completed(tt::IUnknown *h, EventRegistrationToken *t) override
    {
        if (!tt_probe_write_obj(t)) return E_POINTER;
        if (!h || !tt_probe_com_iface(h, 4)) return E_INVALIDARG;
        t->value = next_event_token();
        return S_OK;
    }
    HRESULT WINAPI remove_Completed(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_ResultGenerated(tt::IUnknown *h, EventRegistrationToken *t) override
    {
        if (!tt_probe_write_obj(t)) return E_POINTER;
        if (!h || !tt_probe_com_iface(h, 4)) return E_INVALIDARG;
        t->value = next_event_token();
        return S_OK;
    }
    HRESULT WINAPI remove_ResultGenerated(EventRegistrationToken) override { return S_OK; }
};

class ConstraintVectorImpl final : public IVector_<tt::IInspectable *> {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<tt::IInspectable *> items_;
    struct IterTearOff final : IIterable_<tt::IInspectable *> {
        ConstraintVectorImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI First(IIterator_<tt::IInspectable *> **first) override
        {
            if (!tt_probe_out_ptr((void **)first)) return E_POINTER;
            return inspectable_first_out(IID_IIterator_SpeechRecConstraint_, outer->snapshot(0, SIZE_MAX), first);
        }
    };
    IterTearOff iter_;
    /* H2: items removed while a reader is between its copy and its AddRef wait in retired_ for the last reader */
    uint32_t readers_ = 0;
    std::vector<tt::IInspectable *> retired_;
    ~ConstraintVectorImpl()
    {
        for (auto *p : items_) if (p) p->Release();
        for (auto *p : retired_) if (p) p->Release();
        pthread_mutex_destroy(&mu_);
    }
    /* under mu_: true if p was retired (the caller must not release it) */
    bool retire_locked(tt::IInspectable *p) { if (!p || !readers_) return false; retired_.push_back(p); return true; }
    /* AddRef'd copy of items_[start, start + cap) */
    std::vector<tt::IInspectable *> snapshot(size_t start, size_t cap)
    {
        std::vector<tt::IInspectable *> snap, drain;
        {
            tt::ScopedLock l(mu_);
            for (size_t i = start; i < items_.size() && i - start < cap; ++i) snap.push_back(items_[i]);
            readers_++;
        }
        for (auto *p : snap) if (p) p->AddRef();
        { tt::ScopedLock l(mu_); if (!--readers_) drain.swap(retired_); }
        for (auto *p : drain) if (p) p->Release();
        return snap;
    }
public:
    ConstraintVectorImpl() { iter_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IVector_SpeechRecConstraint_) {
            AddRef(); *ppv = static_cast<IVector_<tt::IInspectable *> *>(this); return S_OK;
        }
        if (id == IID_IIterable_SpeechRecConstraint_) { AddRef(); *ppv = static_cast<IIterable_<tt::IInspectable *> *>(&iter_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IVector_SpeechRecConstraint_, &IID_IIterable_SpeechRecConstraint_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IVector", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI GetAt(uint32_t idx, tt::IInspectable **item) override
    {
        if (!tt_probe_out_ptr((void **)item)) return E_POINTER;
        std::vector<tt::IInspectable *> snap = snapshot(idx, 1);
        if (snap.empty()) return E_BOUNDS;
        *item = snap[0];
        return S_OK;
    }
    HRESULT WINAPI get_Size(uint32_t *sz) override { if (!tt_probe_write_obj(sz)) return E_POINTER; tt::ScopedLock l(mu_); *sz = (uint32_t)items_.size(); return S_OK; }
    HRESULT WINAPI GetView(IVectorView_<tt::IInspectable *> **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI IndexOf(tt::IInspectable *val, uint32_t *idx, uint8_t *found) override
    {
        if (!tt_probe_write_obj(idx) || !tt_probe_write_obj(found)) return E_POINTER;
        *idx = 0; *found = 0;
        tt::ScopedLock l(mu_);
        for (size_t i = 0; i < items_.size(); ++i) {
            if (items_[i] == val) { *idx = (uint32_t)i; *found = 1; break; }
        }
        return S_OK;
    }
    HRESULT WINAPI SetAt(uint32_t idx, tt::IInspectable *item) override
    {
        if (item && !tt_probe_com_iface(item, 3)) return E_INVALIDARG;
        if (item) item->AddRef();
        tt::IInspectable *old = nullptr;
        bool oob = false;
        {
            tt::ScopedLock l(mu_);
            if (idx >= items_.size()) oob = true;
            else { old = items_[idx]; items_[idx] = item; if (retire_locked(old)) old = nullptr; }
        }
        if (oob) { if (item) item->Release(); return E_BOUNDS; }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI InsertAt(uint32_t idx, tt::IInspectable *item) override
    {
        if (item && !tt_probe_com_iface(item, 3)) return E_INVALIDARG;
        if (item) item->AddRef();
        bool oob = false, full = false;
        {
            tt::ScopedLock l(mu_);
            if (idx > items_.size()) oob = true;
            else if (items_.size() >= kMaxCollectionItems) full = true;
            else items_.insert(items_.begin() + idx, item);
        }
        if (oob) { if (item) item->Release(); return E_BOUNDS; }
        if (full) { if (item) item->Release(); return E_OUTOFMEMORY; }
        return S_OK;
    }
    HRESULT WINAPI RemoveAt(uint32_t idx) override
    {
        tt::IInspectable *old = nullptr;
        bool oob = false;
        {
            tt::ScopedLock l(mu_);
            if (idx >= items_.size()) oob = true;
            else { old = items_[idx]; items_.erase(items_.begin() + idx); if (retire_locked(old)) old = nullptr; }
        }
        if (oob) return E_BOUNDS;
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI Append(tt::IInspectable *item) override
    {
        if (item && !tt_probe_com_iface(item, 3)) return E_INVALIDARG;
        if (item) item->AddRef();
        bool full = false;
        {
            tt::ScopedLock l(mu_);
            if (items_.size() >= kMaxCollectionItems) full = true;
            else items_.push_back(item);
        }
        if (full) { if (item) item->Release(); return E_OUTOFMEMORY; }
        return S_OK;
    }
    HRESULT WINAPI RemoveAtEnd() override
    {
        tt::IInspectable *old = nullptr;
        {
            tt::ScopedLock l(mu_);
            if (items_.empty()) return E_BOUNDS;
            old = items_.back();
            items_.pop_back();
            if (retire_locked(old)) old = nullptr;
        }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI Clear() override
    {
        std::vector<tt::IInspectable *> old;
        { tt::ScopedLock l(mu_); old.swap(items_); for (auto *&p : old) if (retire_locked(p)) p = nullptr; }
        for (auto *p : old) if (p) p->Release();
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t start, uint32_t cap, tt::IInspectable **items, uint32_t *actual) override
    {
        if (!tt_probe_write_obj(actual)) return E_POINTER;
        *actual = 0;
        if (cap == 0) return S_OK;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cap, sizeof(void *), &bytes) || !items || !tt_mem_writable(items, bytes)) return E_POINTER;
        std::vector<tt::IInspectable *> snap = snapshot(start, cap);
        for (size_t i = 0; i < snap.size(); ++i) items[i] = snap[i];
        *actual = (uint32_t)snap.size();
        return S_OK;
    }
    HRESULT WINAPI ReplaceAll(uint32_t count, tt::IInspectable *const *items) override
    {
        if (count > kMaxCollectionItems) return E_OUTOFMEMORY;
        std::vector<tt::IInspectable *> fresh;
        if (count > 0) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)count, sizeof(void *), &bytes) || !items || !tt_mem_readable(items, bytes)) return E_POINTER;
            for (uint32_t i = 0; i < count; ++i)
                if (items[i] && !tt_probe_com_iface(items[i], 3)) return E_INVALIDARG;
            fresh.reserve(count);
            for (uint32_t i = 0; i < count; ++i) {
                if (items[i]) items[i]->AddRef();
                fresh.push_back(items[i]);
            }
        }
        std::vector<tt::IInspectable *> old;
        { tt::ScopedLock l(mu_); old.swap(items_); items_.swap(fresh); for (auto *&p : old) if (retire_locked(p)) p = nullptr; }
        for (auto *p : old) if (p) p->Release();
        return S_OK;
    }
};

class SpeechRecognizerImpl final : public ISpeechRecognizer_ {
    LONG refs_ = 1;
    ILanguage_ *lang_ = nullptr;
    SpeechContinuousRecSessionImpl *session_ = nullptr;
    ConstraintVectorImpl *constraints_ = nullptr;
    WeakRefSourceTearOff weak_;
    struct SR2TearOff final : ISpeechRecognizer2_ {
        SpeechRecognizerImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_ContinuousRecognitionSession(ISpeechContinuousRecognitionSession_ **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            if (!outer->session_) return E_OUTOFMEMORY;
            outer->session_->AddRef();
            *v = outer->session_;
            return S_OK;
        }
        HRESULT WINAPI get_State(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0 /* Idle */; return S_OK; }
        HRESULT WINAPI StopRecognitionAsync(IAsyncAction_ **action) override
        {
            if (!tt_probe_out_ptr((void **)action)) return E_POINTER;
            *action = new (std::nothrow) CompletedAsyncAction(S_OK);
            return *action ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI add_HypothesisGenerated(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
        HRESULT WINAPI remove_HypothesisGenerated(EventRegistrationToken) override { return S_OK; }
    };
    struct ClosableTearOff final : IClosable_ {
        SpeechRecognizerImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Close() override { return S_OK; }
    };
    SR2TearOff sr2_;
    ClosableTearOff closable_;
    ~SpeechRecognizerImpl()
    {
        weak_.destroy();
        if (lang_) lang_->Release();
        if (session_) session_->Release();
        if (constraints_) constraints_->Release();
    }
public:
    explicit SpeechRecognizerImpl(ILanguage_ *lang = nullptr)
    {
        if (lang) { lang->AddRef(); lang_ = lang; }
        else lang_ = new (std::nothrow) LanguageImpl(u"en-US");
        session_ = new (std::nothrow) SpeechContinuousRecSessionImpl();
        constraints_ = new (std::nothrow) ConstraintVectorImpl();
        sr2_.outer = this;
        closable_.outer = this;
        weak_.init(this, &refs_);
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_ISpeechRecognizer_) {
            AddRef(); *ppv = static_cast<ISpeechRecognizer_ *>(this); return S_OK;
        }
        if (id == IID_ISpeechRecognizer2_) { AddRef(); *ppv = static_cast<ISpeechRecognizer2_ *>(&sr2_); return S_OK; }
        if (id == IID_IClosable_) { AddRef(); *ppv = static_cast<IClosable_ *>(&closable_); return S_OK; }
        if (id == IID_IWeakReferenceSource_) { AddRef(); *ppv = static_cast<IWeakReferenceSource_ *>(&weak_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ISpeechRecognizer_, &IID_ISpeechRecognizer2_, &IID_IClosable_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Media.SpeechRecognition.SpeechRecognizer", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_CurrentLanguage(ILanguage_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; if (lang_) { lang_->AddRef(); *v = lang_; } return S_OK; }
    HRESULT WINAPI get_Constraints(tt::IInspectable **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        if (!constraints_) return E_OUTOFMEMORY;
        constraints_->AddRef();
        *v = constraints_;
        return S_OK;
    }
    HRESULT WINAPI get_Timeouts(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI get_UIOptions(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI CompileConstraintsAsync(tt::IInspectable **op) override
    {
        if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
        auto *res = new (std::nothrow) SpeechRecCompilationResultImpl();
        if (!res) return E_OUTOFMEMORY;
        auto *a = new (std::nothrow) CompletedAsyncOp<tt::IInspectable *>(
            IID_IAsyncOp_SpeechRecCompilationResult_, res, S_OK, true);
        res->Release();
        if (!a) return E_OUTOFMEMORY;
        *op = a;
        return S_OK;
    }
    HRESULT WINAPI RecognizeAsync(tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI RecognizeWithUIAsync(tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI add_RecognitionQualityDegrading(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_RecognitionQualityDegrading(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_StateChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_StateChanged(EventRegistrationToken) override { return S_OK; }
};

class SpeechRecognizerFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct F1 final : ISpeechRecognizerFactory_ {
        SpeechRecognizerFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Create(ILanguage_ *lang, ISpeechRecognizer_ **out) override { if (!tt_probe_out_ptr((void **)out)) return E_POINTER; if (lang && !tt_probe_com_iface(lang, 3)) return E_INVALIDARG; *out = new (std::nothrow) SpeechRecognizerImpl(lang); return *out ? S_OK : E_OUTOFMEMORY; }
    };
    struct S1 final : ISpeechRecognizerStatics_ {
        SpeechRecognizerFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_SystemSpeechLanguage(ILanguage_ **lang) override { if (!tt_probe_out_ptr((void **)lang)) return E_POINTER; *lang = new (std::nothrow) LanguageImpl(u"en-US"); return *lang ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI get_SupportedTopicLanguages(IVectorView_<ILanguage_ *> **l) override { if (!tt_probe_out_ptr((void **)l)) return E_POINTER; *l = new (std::nothrow) EmptyVectorView<ILanguage_ *>(IID_IVectorView_Language, IID_IIterable_Language, IID_IIterator_Language); return *l ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI get_SupportedGrammarLanguages(IVectorView_<ILanguage_ *> **l) override { if (!tt_probe_out_ptr((void **)l)) return E_POINTER; *l = new (std::nothrow) EmptyVectorView<ILanguage_ *>(IID_IVectorView_Language, IID_IIterable_Language, IID_IIterator_Language); return *l ? S_OK : E_OUTOFMEMORY; }
    };
    struct S2 final : ISpeechRecognizerStatics2_ {
        SpeechRecognizerFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI TrySetSystemSpeechLanguageAsync(ILanguage_ *, IAsyncOperation_<uint8_t> **op) override
        {
            if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
            *op = new (std::nothrow) CompletedAsyncOp<uint8_t>(IID_IAsyncOp_Boolean, 0, S_OK);
            return *op ? S_OK : E_OUTOFMEMORY;
        }
    };
    F1 f1_; S1 s1_; S2 s2_;
public:
    SpeechRecognizerFactory() { f1_.outer = this; s1_.outer = this; s2_.outer = this; }
    ~SpeechRecognizerFactory() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ISpeechRecognizerFactory_) { AddRef(); *ppv = static_cast<ISpeechRecognizerFactory_ *>(&f1_); return S_OK; }
        if (id == IID_ISpeechRecognizerStatics_) { AddRef(); *ppv = static_cast<ISpeechRecognizerStatics_ *>(&s1_); return S_OK; }
        if (id == IID_ISpeechRecognizerStatics2_) { AddRef(); *ppv = static_cast<ISpeechRecognizerStatics2_ *>(&s2_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ISpeechRecognizerFactory_, &IID_ISpeechRecognizerStatics_, &IID_ISpeechRecognizerStatics2_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (!tt_probe_out_ptr((void **)out)) return E_POINTER; *out = new (std::nothrow) SpeechRecognizerImpl(); return *out ? S_OK : E_OUTOFMEMORY; }
};

struct ISpeechSynthesizer_ : tt::IInspectable {
    virtual HRESULT WINAPI SynthesizeTextToStreamAsync(HSTRING text, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI SynthesizeSsmlToStreamAsync(HSTRING ssml, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI put_Voice(tt::IInspectable *v) = 0;
    virtual HRESULT WINAPI get_Voice(tt::IInspectable **v) = 0;
};
struct IInstalledVoicesStatic_ : tt::IInspectable {
    virtual HRESULT WINAPI get_AllVoices(IVectorView_<tt::IInspectable *> **v) = 0;
    virtual HRESULT WINAPI get_DefaultVoice(tt::IInspectable **v) = 0;
};

struct IVoiceInformation_ : tt::IInspectable {
    virtual HRESULT WINAPI get_DisplayName(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Id(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Language(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Description(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Gender(int32_t *v) = 0;
};

class VoiceInformationImpl final : public IVoiceInformation_ {
    LONG refs_ = 1;
    ~VoiceInformationImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IVoiceInformation_) {
            AddRef(); *ppv = static_cast<IVoiceInformation_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IVoiceInformation_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Media.SpeechSynthesis.VoiceInformation", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_DisplayName(HSTRING *v) override { return make_hstring_out(u"Microsoft David", v); }
    HRESULT WINAPI get_Id(HSTRING *v) override { return make_hstring_out(u"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Speech_OneCore\\Voices\\Tokens\\MSTTS_V110_enUS_DavidM", v); }
    HRESULT WINAPI get_Language(HSTRING *v) override { return make_hstring_out(u"en-US", v); }
    HRESULT WINAPI get_Description(HSTRING *v) override { return make_hstring_out(u"Microsoft David - English (United States)", v); }
    HRESULT WINAPI get_Gender(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0 /* Male */; return S_OK; }
};

class VoiceVectorViewImpl final : public IVectorView_<tt::IInspectable *> {
    LONG refs_ = 1;
    VoiceInformationImpl *voice_ = nullptr;
    struct IterTearOff final : IIterable_<tt::IInspectable *> {
        VoiceVectorViewImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI First(IIterator_<tt::IInspectable *> **first) override
        {
            if (!tt_probe_out_ptr((void **)first)) return E_POINTER;
            std::vector<tt::IInspectable *> snap;
            if (outer->voice_) { outer->voice_->AddRef(); snap.push_back(outer->voice_); }
            return inspectable_first_out(IID_IIterator_VoiceInfo, std::move(snap), first);
        }
    };
    IterTearOff iter_;
    ~VoiceVectorViewImpl() { if (voice_) voice_->Release(); }
public:
    VoiceVectorViewImpl() { iter_.outer = this; voice_ = new (std::nothrow) VoiceInformationImpl(); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IVectorView_VoiceInfo) {
            AddRef(); *ppv = static_cast<IVectorView_<tt::IInspectable *> *>(this); return S_OK;
        }
        if (id == IID_IIterable_VoiceInfo) { AddRef(); *ppv = static_cast<IIterable_<tt::IInspectable *> *>(&iter_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IVectorView_VoiceInfo, &IID_IIterable_VoiceInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IVectorView", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI GetAt(uint32_t idx, tt::IInspectable **item) override
    {
        if (!tt_probe_out_ptr((void **)item)) return E_POINTER;
        if (idx != 0 || !voice_) return E_BOUNDS;
        voice_->AddRef();
        *item = voice_;
        return S_OK;
    }
    HRESULT WINAPI get_Size(uint32_t *sz) override { if (!tt_probe_write_obj(sz)) return E_POINTER; *sz = voice_ ? 1 : 0; return S_OK; }
    HRESULT WINAPI IndexOf(tt::IInspectable *val, uint32_t *idx, uint8_t *found) override
    {
        if (!tt_probe_write_obj(idx) || !tt_probe_write_obj(found)) return E_POINTER;
        *idx = 0; *found = (voice_ && val == static_cast<tt::IInspectable *>(voice_)) ? 1 : 0;
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t start, uint32_t cap, tt::IInspectable **items, uint32_t *actual) override
    {
        if (!tt_probe_write_obj(actual)) return E_POINTER;
        *actual = 0;
        if (cap == 0 || start > 0 || !voice_) return S_OK;
        if (!items || !tt_mem_writable(items, sizeof(void *))) return E_POINTER;
        voice_->AddRef();
        items[0] = voice_;
        *actual = 1;
        return S_OK;
    }
};

TT_GUID(IID_ISpeechSynthesisStream_,         0x83e46e93, 0x244c, 0x4622, 0xba,0x0b, 0x62,0x29,0xc4,0xd0,0xd6,0x5d);
TT_GUID(IID_IAsyncOp_SpeechSynthesisStream_, 0xdf9d48ad, 0x9cea, 0x560c, 0x9e,0xdc, 0xcb,0x88,0x52,0xcb,0x55,0xe3);
TT_GUID(IID_IVectorView_IMediaMarker_,       0xb543562c, 0x02b1, 0x5824, 0x80,0xa8, 0x98,0x54,0x13,0x0c,0xda,0xdd);
TT_GUID(IID_IIterable_IMediaMarker_,         0xa1c0a397, 0x0364, 0x5e4c, 0x9d,0xca, 0x7c,0xd7,0x01,0x1b,0xd1,0x14);
TT_GUID(IID_IIterator_IMediaMarker_,         0xf464661e, 0x88bc, 0x5cea, 0x93,0xcd, 0x0c,0x12,0x3f,0x17,0xd2,0x58);
TT_GUID(IID_IRandomAccessStream_wr_,         0x905a0fe1, 0xbc53, 0x11df, 0x8c,0x49, 0x00,0x1e,0x4f,0xc6,0x86,0xda);
TT_GUID(IID_IRandomAccessStreamWithCT_wr_,   0xcc254827, 0x4b3d, 0x438f, 0x92,0x32, 0x10,0xc7,0x6b,0xc7,0xe0,0x38);
TT_GUID(IID_IContentTypeProvider_wr_,        0x97d098a5, 0x3b99, 0x4de9, 0x88,0xa5, 0xe1,0x1d,0x2f,0x50,0xc7,0x95);
TT_GUID(IID_IInputStream_wr_,                0x905a0fe2, 0xbc53, 0x11df, 0x8c,0x49, 0x00,0x1e,0x4f,0xc6,0x86,0xda);

struct IContentTypeProvider_wr_ : tt::IInspectable {
    virtual HRESULT WINAPI get_ContentType(HSTRING *v) = 0;
};
struct IInputStream_wr_ : tt::IInspectable {
    virtual HRESULT WINAPI ReadAsync(IBuffer_ *buf, uint32_t count, uint32_t opts, tt::IInspectable **op) = 0;
};
struct IRandomAccessStream_wr_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Size(uint64_t *v) = 0;
    virtual HRESULT WINAPI put_Size(uint64_t v) = 0;
    virtual HRESULT WINAPI GetInputStreamAt(uint64_t pos, tt::IInspectable **s) = 0;
    virtual HRESULT WINAPI GetOutputStreamAt(uint64_t pos, tt::IInspectable **s) = 0;
    virtual HRESULT WINAPI get_Position(uint64_t *v) = 0;
    virtual HRESULT WINAPI Seek(uint64_t pos) = 0;
    virtual HRESULT WINAPI CloneStream(IRandomAccessStream_wr_ **s) = 0;
    virtual HRESULT WINAPI get_CanRead(uint8_t *v) = 0;
    virtual HRESULT WINAPI get_CanWrite(uint8_t *v) = 0;
};
struct ISpeechSynthesisStream_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Markers(IVectorView_<tt::IInspectable *> **v) = 0;
};

class SpeechSynthesisStreamImpl final : public ISpeechSynthesisStream_ {
    LONG refs_ = 1;
    IRandomAccessStream_wr_ *inner_ = nullptr;
    IInputStream_wr_ *inner_in_ = nullptr;
    IOutputStream_wr_ *inner_out_ = nullptr;
    IClosable_ *inner_close_ = nullptr;

    struct RasTearOff final : IRandomAccessStream_wr_ {
        SpeechSynthesisStreamImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_Size(uint64_t *v) override { return outer->inner_ ? outer->inner_->get_Size(v) : E_FAIL; }
        HRESULT WINAPI put_Size(uint64_t v) override { return outer->inner_ ? outer->inner_->put_Size(v) : E_FAIL; }
        HRESULT WINAPI GetInputStreamAt(uint64_t pos, tt::IInspectable **s) override { return outer->inner_ ? outer->inner_->GetInputStreamAt(pos, s) : E_FAIL; }
        HRESULT WINAPI GetOutputStreamAt(uint64_t pos, tt::IInspectable **s) override { return outer->inner_ ? outer->inner_->GetOutputStreamAt(pos, s) : E_FAIL; }
        HRESULT WINAPI get_Position(uint64_t *v) override { return outer->inner_ ? outer->inner_->get_Position(v) : E_FAIL; }
        HRESULT WINAPI Seek(uint64_t pos) override { return outer->inner_ ? outer->inner_->Seek(pos) : E_FAIL; }
        HRESULT WINAPI CloneStream(IRandomAccessStream_wr_ **s) override { return outer->inner_ ? outer->inner_->CloneStream(s) : E_FAIL; }
        HRESULT WINAPI get_CanRead(uint8_t *v) override { return outer->inner_ ? outer->inner_->get_CanRead(v) : E_FAIL; }
        HRESULT WINAPI get_CanWrite(uint8_t *v) override { return outer->inner_ ? outer->inner_->get_CanWrite(v) : E_FAIL; }
    };
    struct CtTearOff final : IContentTypeProvider_wr_ {
        SpeechSynthesisStreamImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_ContentType(HSTRING *v) override { return make_hstring_out(u"audio/wav", v); }
    };
    struct InTearOff final : IInputStream_wr_ {
        SpeechSynthesisStreamImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI ReadAsync(IBuffer_ *buf, uint32_t count, uint32_t opts, tt::IInspectable **op) override
        {
            return outer->inner_in_ ? outer->inner_in_->ReadAsync(buf, count, opts, op) : E_FAIL;
        }
    };
    struct OutTearOff final : IOutputStream_wr_ {
        SpeechSynthesisStreamImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI WriteAsync(IBuffer_ *buf, tt::IInspectable **op) override { return outer->inner_out_ ? outer->inner_out_->WriteAsync(buf, op) : E_FAIL; }
        HRESULT WINAPI FlushAsync(tt::IInspectable **op) override { return outer->inner_out_ ? outer->inner_out_->FlushAsync(op) : E_FAIL; }
    };
    struct ClTearOff final : IClosable_ {
        SpeechSynthesisStreamImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Close() override { return outer->inner_close_ ? outer->inner_close_->Close() : S_OK; }
    };
    RasTearOff ras_;
    CtTearOff ct_;
    InTearOff in_;
    OutTearOff out_;
    ClTearOff cl_;
    ~SpeechSynthesisStreamImpl()
    {
        if (inner_in_) inner_in_->Release();
        if (inner_out_) inner_out_->Release();
        if (inner_close_) inner_close_->Release();
        if (inner_) inner_->Release();
    }
    explicit SpeechSynthesisStreamImpl(IRandomAccessStream_wr_ *inner) : inner_(inner)
    {
        ras_.outer = this; ct_.outer = this; in_.outer = this; out_.outer = this; cl_.outer = this;
        if (inner_) {
            void *p = nullptr;
            if (inner_->QueryInterface(IID_IInputStream_wr_, &p) >= 0) inner_in_ = static_cast<IInputStream_wr_ *>(p);
            p = nullptr;
            if (inner_->QueryInterface(IID_IOutputStream_wr_, &p) >= 0) inner_out_ = static_cast<IOutputStream_wr_ *>(p);
            p = nullptr;
            if (inner_->QueryInterface(IID_IClosable_, &p) >= 0) inner_close_ = static_cast<IClosable_ *>(p);
        }
    }
public:
    static SpeechSynthesisStreamImpl *create_wav()
    {
        /* Minimal valid 16kHz 16-bit mono PCM WAV (44-byte header + 32 bytes silence = 76 bytes) */
        static const uint8_t kWav[76] = {
            'R','I','F','F', 68,0,0,0, 'W','A','V','E',
            'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x80,0x3E,0,0, 0x00,0x7D,0,0, 2,0, 16,0,
            'd','a','t','a', 32,0,0,0
        };
        auto mkstm  = (HRESULT (WINAPI *)(void *, BOOL, tt::IUnknown **))tt_builtin_lookup("ole32", "CreateStreamOnHGlobal");
        auto mkras  = (HRESULT (WINAPI *)(tt::IUnknown *, DWORD, const GUID *, void **))tt_builtin_lookup("shcore", "CreateRandomAccessStreamOverStream");
        if (!mkstm || !mkras) return nullptr;
        void *hg = tt_GlobalAlloc(2 /* GMEM_MOVEABLE */, sizeof(kWav));
        if (!hg) return nullptr;
        void *gp = tt_GlobalLock(hg);
        if (!gp) { tt_GlobalFree(hg); return nullptr; }
        memcpy(gp, kWav, sizeof(kWav));
        tt_GlobalUnlock(hg);
        tt::IUnknown *istm = nullptr;
        if (mkstm(hg, TRUE, &istm) < 0 || !istm) { tt_GlobalFree(hg); return nullptr; }
        IRandomAccessStream_wr_ *ras = nullptr;
        HRESULT hr = mkras(istm, 0, &IID_IRandomAccessStream_wr_, (void **)&ras);
        istm->Release();
        if (hr < 0 || !ras) return nullptr;
        auto *obj = new (std::nothrow) SpeechSynthesisStreamImpl(ras);
        if (!obj) { ras->Release(); return nullptr; }
        return obj;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject ||
            id == IID_ISpeechSynthesisStream_ || id == IID_IRandomAccessStreamWithCT_wr_) {
            AddRef(); *ppv = static_cast<ISpeechSynthesisStream_ *>(this); return S_OK;
        }
        if (id == IID_IRandomAccessStream_wr_) { AddRef(); *ppv = static_cast<IRandomAccessStream_wr_ *>(&ras_); return S_OK; }
        if (id == IID_IContentTypeProvider_wr_) { AddRef(); *ppv = static_cast<IContentTypeProvider_wr_ *>(&ct_); return S_OK; }
        if (id == IID_IInputStream_wr_) { AddRef(); *ppv = static_cast<IInputStream_wr_ *>(&in_); return S_OK; }
        if (id == IID_IOutputStream_wr_) { AddRef(); *ppv = static_cast<IOutputStream_wr_ *>(&out_); return S_OK; }
        if (id == IID_IClosable_) { AddRef(); *ppv = static_cast<IClosable_ *>(&cl_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override
    {
        return winrt_iids_out(c, g, { &IID_ISpeechSynthesisStream_, &IID_IRandomAccessStreamWithCT_wr_,
                                      &IID_IRandomAccessStream_wr_, &IID_IContentTypeProvider_wr_,
                                      &IID_IInputStream_wr_, &IID_IOutputStream_wr_, &IID_IClosable_ });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Media.SpeechSynthesis.SpeechSynthesisStream", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Markers(IVectorView_<tt::IInspectable *> **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        *v = new (std::nothrow) EmptyVectorView<tt::IInspectable *>(IID_IVectorView_IMediaMarker_, IID_IIterable_IMediaMarker_, IID_IIterator_IMediaMarker_);
        return *v ? S_OK : E_OUTOFMEMORY;
    }
};

class SpeechSynthesizerImpl final : public ISpeechSynthesizer_ {
    LONG refs_ = 1;
    AgileComPtr<tt::IInspectable> voice_;
    WeakRefSourceTearOff weak_;
    struct ClosableTearOff final : IClosable_ {
        SpeechSynthesizerImpl *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Close() override { return S_OK; }
    };
    ClosableTearOff closable_;
    ~SpeechSynthesizerImpl() { weak_.destroy(); }
public:
    SpeechSynthesizerImpl()
    {
        closable_.outer = this;
        weak_.init(this, &refs_);
        auto *v = new (std::nothrow) VoiceInformationImpl();
        if (v) { voice_.set(v); v->Release(); }
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_ISpeechSynthesizer_) {
            AddRef(); *ppv = static_cast<ISpeechSynthesizer_ *>(this); return S_OK;
        }
        if (id == IID_IClosable_) { AddRef(); *ppv = static_cast<IClosable_ *>(&closable_); return S_OK; }
        if (id == IID_IWeakReferenceSource_) { AddRef(); *ppv = static_cast<IWeakReferenceSource_ *>(&weak_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ISpeechSynthesizer_, &IID_IClosable_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Media.SpeechSynthesis.SpeechSynthesizer", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI SynthesizeTextToStreamAsync(HSTRING, tt::IInspectable **op) override
    {
        if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
        auto *stm = SpeechSynthesisStreamImpl::create_wav();
        if (!stm) return E_OUTOFMEMORY;
        auto *a = new (std::nothrow) CompletedAsyncOp<tt::IInspectable *>(
            IID_IAsyncOp_SpeechSynthesisStream_, stm, S_OK, true,
            u"Windows.Foundation.IAsyncOperation`1<Windows.Media.SpeechSynthesis.SpeechSynthesisStream>",
            true /* take_once */);
        stm->Release();
        if (!a) return E_OUTOFMEMORY;
        *op = a;
        return S_OK;
    }
    HRESULT WINAPI SynthesizeSsmlToStreamAsync(HSTRING, tt::IInspectable **op) override
    {
        return SynthesizeTextToStreamAsync(nullptr, op);
    }
    HRESULT WINAPI put_Voice(tt::IInspectable *v) override { if (v && !tt_probe_com_iface(v, 3)) return E_INVALIDARG; voice_.set(v); return S_OK; }
    HRESULT WINAPI get_Voice(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = voice_.get(); return S_OK; }
};

class SpeechSynthesizerFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IInstalledVoicesStatic_ {
        SpeechSynthesizerFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_AllVoices(IVectorView_<tt::IInspectable *> **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) VoiceVectorViewImpl(); return *v ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI get_DefaultVoice(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) VoiceInformationImpl(); return *v ? S_OK : E_OUTOFMEMORY; }
    };
    S1 s1_;
public:
    SpeechSynthesizerFactory() { s1_.outer = this; }
    ~SpeechSynthesizerFactory() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IInstalledVoicesStatic_) { AddRef(); *ppv = static_cast<IInstalledVoicesStatic_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IInstalledVoicesStatic_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (!tt_probe_out_ptr((void **)out)) return E_POINTER; *out = new (std::nothrow) SpeechSynthesizerImpl(); return *out ? S_OK : E_OUTOFMEMORY; }
};

/* ============================================================================
 * 18. windows.perception.stub.dll WinRT classes (3):
 *     - Windows.Graphics.Holographic.HolographicSpace
 *     - Windows.Perception.Spatial.SpatialAnchorExporter
 *     - Windows.Perception.Spatial.Surfaces.SpatialSurfaceObserver
 * ============================================================================ */

TT_GUID(IID_IHolographicSpaceStatics2_,     0x0e777088, 0x75fc, 0x48af, 0x87,0x58, 0x06,0x52,0xf6,0xf0,0x7c,0x59);
TT_GUID(IID_IHolographicSpaceStatics3_,     0x3b00de3d, 0xb1a3, 0x4dfe, 0x8e,0x79, 0xfe,0xc5,0x90,0x9e,0x6d,0xf8);
TT_GUID(IID_ISpatialAnchorExporterStatics_, 0xed2507b8, 0x2475, 0x439c, 0x85,0xff, 0x7f,0xed,0x34,0x1f,0xdc,0x88);
TT_GUID(IID_ISpatialSurfaceObserverStatics_,0x165951ed, 0x2108, 0x4168, 0x91,0x75, 0x87,0xe0,0x27,0xbc,0x92,0x85);
TT_GUID(IID_ISpatialSurfaceObserverStatics2_,0x0f534261, 0xc55d, 0x4e6b, 0xa8,0x95, 0xa1,0x9d,0xe6,0x9a,0x42,0xe3);

struct IHolographicSpaceStatics2_ : tt::IInspectable {
    virtual HRESULT WINAPI get_IsSupported(uint8_t *v) = 0;
    virtual HRESULT WINAPI get_IsAvailable(uint8_t *v) = 0;
    virtual HRESULT WINAPI add_IsAvailableChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_IsAvailableChanged(EventRegistrationToken t) = 0;
};
struct IHolographicSpaceStatics3_ : tt::IInspectable {
    virtual HRESULT WINAPI get_IsConfigured(uint8_t *v) = 0;
};

TT_GUID(IID_IHolographicSpace_,        0x4380dba6, 0x5e78, 0x434f, 0x80,0x7c, 0x34,0x33,0xd1,0xef,0xe8,0xb7);
TT_GUID(IID_IHolographicSpaceInterop_, 0x5c4ee536, 0x6a98, 0x4b86, 0xa1,0x70, 0x58,0x70,0x13,0xd6,0xfd,0x4b);

struct HolographicAdapterId_ { uint32_t LowPart; int32_t HighPart; };
static_assert(sizeof(HolographicAdapterId_) == 8);

struct IHolographicSpace_ : tt::IInspectable {
    virtual HRESULT WINAPI get_PrimaryAdapterId(HolographicAdapterId_ *value) = 0;
    virtual HRESULT WINAPI SetDirect3D11Device(tt::IInspectable *value) = 0;
    virtual HRESULT WINAPI add_CameraAdded(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_CameraAdded(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_CameraRemoved(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_CameraRemoved(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI CreateNextFrame(tt::IInspectable **value) = 0;
};

class HolographicSpaceImpl final : public IHolographicSpace_ {
    LONG refs_ = 1;
    ~HolographicSpaceImpl() = default;
public:
    static bool has(const GUID &id) { return id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IHolographicSpace_; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (has(id)) {
            AddRef(); *ppv = static_cast<IHolographicSpace_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IHolographicSpace_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Graphics.Holographic.HolographicSpace", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_PrimaryAdapterId(HolographicAdapterId_ *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = { 0, 0 }; return S_OK; }
    HRESULT WINAPI SetDirect3D11Device(tt::IInspectable *dev) override { return dev ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI add_CameraAdded(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_CameraAdded(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI add_CameraRemoved(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
    HRESULT WINAPI remove_CameraRemoved(EventRegistrationToken) override { return S_OK; }
    HRESULT WINAPI CreateNextFrame(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
};

struct IHolographicSpaceInterop_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateForWindow(HWND window, const GUID &iid, void **out) = 0;
};

class HolographicSpaceFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    pthread_mutex_t used_mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<HWND> used_windows_;
    struct Interop final : IHolographicSpaceInterop_ {
        HolographicSpaceFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CreateForWindow(HWND window, const GUID &iid, void **out) override
        {
            if (!window) return E_INVALIDARG; /* Windows leaves *out untouched on NULL window (perception.c:238) */
            if (!tt_probe_out_ptr(out)) return E_POINTER;
            GUID id;
            if (!tt_probe_guid_ref(iid, &id)) return E_INVALIDARG;
            /* the interface before the window (Win11 26100; Wine's perception.c 241 expects E_INVALIDARG) */
            if (!HolographicSpaceImpl::has(id)) return E_NOINTERFACE;
            auto is_win = lookup_api<BOOL (WINAPI *)(HWND)>("user32", "IsWindow");
            auto is_vis = lookup_api<BOOL (WINAPI *)(HWND)>("user32", "IsWindowVisible");
            if (!is_win || !is_win(window) || (is_vis && is_vis(window))) return E_INVALIDARG;
            bool dup = false;
            pthread_mutex_lock(&outer->used_mu_);
            for (auto it = outer->used_windows_.begin(); it != outer->used_windows_.end(); ) {
                if (!is_win(*it)) it = outer->used_windows_.erase(it);
                else { if (*it == window) dup = true; ++it; }
            }
            if (!dup) outer->used_windows_.push_back(window);
            pthread_mutex_unlock(&outer->used_mu_);
            if (dup) return E_INVALIDARG;
            auto *sp = new (std::nothrow) HolographicSpaceImpl();
            HRESULT hr = sp ? sp->QueryInterface(id, out) : E_OUTOFMEMORY;
            if (sp) sp->Release();
            if (hr < 0) {
                pthread_mutex_lock(&outer->used_mu_);
                for (auto it = outer->used_windows_.begin(); it != outer->used_windows_.end(); ++it) {
                    if (*it == window) { outer->used_windows_.erase(it); break; }
                }
                pthread_mutex_unlock(&outer->used_mu_);
            }
            return hr;
        }
    };
    struct S2 final : IHolographicSpaceStatics2_ {
        HolographicSpaceFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_IsSupported(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 1; return S_OK; }
        HRESULT WINAPI get_IsAvailable(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
        HRESULT WINAPI add_IsAvailableChanged(tt::IUnknown *, EventRegistrationToken *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; t->value = next_event_token(); return S_OK; }
        HRESULT WINAPI remove_IsAvailableChanged(EventRegistrationToken) override { return S_OK; }
    };
    struct S3 final : IHolographicSpaceStatics3_ {
        HolographicSpaceFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_IsConfigured(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
    };
    Interop interop_; S2 s2_; S3 s3_;
public:
    ~HolographicSpaceFactory() { pthread_mutex_destroy(&used_mu_); }
    HolographicSpaceFactory() { interop_.outer = this; s2_.outer = this; s3_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IHolographicSpaceInterop_) { AddRef(); *ppv = static_cast<IHolographicSpaceInterop_ *>(&interop_); return S_OK; }
        if (id == IID_IHolographicSpaceStatics2_) { AddRef(); *ppv = static_cast<IHolographicSpaceStatics2_ *>(&s2_); return S_OK; }
        if (id == IID_IHolographicSpaceStatics3_) { AddRef(); *ppv = static_cast<IHolographicSpaceStatics3_ *>(&s3_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IHolographicSpaceStatics2_, &IID_IHolographicSpaceStatics3_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct ISpatialAnchorExporterStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI GetDefault(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI RequestAccessAsync(IAsyncOperation_<int32_t> **result) = 0;
};

class SpatialAnchorExporterFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : ISpatialAnchorExporterStatics_ {
        SpatialAnchorExporterFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetDefault(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
        HRESULT WINAPI RequestAccessAsync(IAsyncOperation_<int32_t> **r) override
        {
            if (!tt_probe_out_ptr((void **)r)) return E_POINTER;
            *r = new (std::nothrow) CompletedAsyncOp<int32_t>(IID_IAsyncOp_SpatialAccess, 3 /* DeniedBySystem */, S_OK);
            return *r ? S_OK : E_OUTOFMEMORY;
        }
    };
    S1 s1_;
public:
    ~SpatialAnchorExporterFactory() = default;
    SpatialAnchorExporterFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ISpatialAnchorExporterStatics_) { AddRef(); *ppv = static_cast<ISpatialAnchorExporterStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ISpatialAnchorExporterStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct ISpatialSurfaceObserverStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI RequestAccessAsync(IAsyncOperation_<int32_t> **r) = 0;
};
struct ISpatialSurfaceObserverStatics2_ : tt::IInspectable {
    virtual HRESULT WINAPI IsSupported(uint8_t *v) = 0;
};

class SpatialSurfaceObserverFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : ISpatialSurfaceObserverStatics_ {
        SpatialSurfaceObserverFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI RequestAccessAsync(IAsyncOperation_<int32_t> **r) override
        {
            if (!tt_probe_out_ptr((void **)r)) return E_POINTER;
            *r = new (std::nothrow) CompletedAsyncOp<int32_t>(IID_IAsyncOp_SpatialAccess, 3 /* DeniedBySystem */, S_OK);
            return *r ? S_OK : E_OUTOFMEMORY;
        }
    };
    struct S2 final : ISpatialSurfaceObserverStatics2_ {
        SpatialSurfaceObserverFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI IsSupported(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
    };
    S1 s1_; S2 s2_;
public:
    ~SpatialSurfaceObserverFactory() = default;
    SpatialSurfaceObserverFactory() { s1_.outer = this; s2_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ISpatialSurfaceObserverStatics_) { AddRef(); *ppv = static_cast<ISpatialSurfaceObserverStatics_ *>(&s1_); return S_OK; }
        if (id == IID_ISpatialSurfaceObserverStatics2_) { AddRef(); *ppv = static_cast<ISpatialSurfaceObserverStatics2_ *>(&s2_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ISpatialSurfaceObserverStatics_, &IID_ISpatialSurfaceObserverStatics2_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return (HRESULT)0x80070005 /* E_ACCESSDENIED */; return E_POINTER; }
};

/* ============================================================================
 * 19. OnlineId (2) & UserConsentVerifier (1):
 *     - OnlineIdServiceTicketRequest, OnlineIdSystemAuthenticator, UserConsentVerifier
 * ============================================================================ */

TT_GUID(IID_IOnlineIdTicketReq_,        0x297445d3, 0xfb63, 0x4135, 0x89,0x09, 0x4e,0x35,0x4c,0x06,0x14,0x66);
TT_GUID(IID_IOnlineIdTicketReqFactory_, 0xbebb0a08, 0x9e73, 0x4077, 0x96,0x14, 0x08,0x61,0x4c,0x0b,0xc2,0x45);
TT_GUID(IID_IOnlineIdSysAuthStatics_,   0x85047792, 0xf634, 0x41e3, 0x96,0xa4, 0x51,0x64,0xe9,0x02,0xc7,0x40);
TT_GUID(IID_IUserConsentVerifierStatics_, 0xaf4f3f91, 0x564c, 0x4ddc, 0xb8,0xb5, 0x97,0x34,0x47,0x62,0x7c,0x65);

struct IOnlineIdServiceTicketRequest_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Service(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Policy(HSTRING *v) = 0;
};
struct IOnlineIdServiceTicketRequestFactory_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateOnlineIdServiceTicketRequest(HSTRING service, HSTRING policy, IOnlineIdServiceTicketRequest_ **req) = 0;
    virtual HRESULT WINAPI CreateOnlineIdServiceTicketRequestAdvanced(HSTRING service, IOnlineIdServiceTicketRequest_ **req) = 0;
};

class OnlineIdTicketReqImpl final : public IOnlineIdServiceTicketRequest_ {
    LONG refs_ = 1;
    std::u16string svc_, pol_;
    ~OnlineIdTicketReqImpl() = default;
public:
    OnlineIdTicketReqImpl(std::u16string svc, std::u16string pol) : svc_(std::move(svc)), pol_(std::move(pol)) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IOnlineIdTicketReq_) {
            AddRef(); *ppv = static_cast<IOnlineIdServiceTicketRequest_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IOnlineIdTicketReq_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Security.Authentication.OnlineId.OnlineIdServiceTicketRequest", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Service(HSTRING *v) override { return make_hstring_u16_out(svc_, v); }
    HRESULT WINAPI get_Policy(HSTRING *v) override { return make_hstring_u16_out(pol_, v); }
};

class OnlineIdTicketReqFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct F1 final : IOnlineIdServiceTicketRequestFactory_ {
        OnlineIdTicketReqFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CreateOnlineIdServiceTicketRequest(HSTRING svc, HSTRING pol, IOnlineIdServiceTicketRequest_ **req) override
        {
            if (!tt_probe_out_ptr((void **)req)) return E_POINTER;
            std::u16string s1, s2;
            if (!read_hstring_u16(svc, s1) || !read_hstring_u16(pol, s2)) return E_INVALIDARG;
            *req = new (std::nothrow) OnlineIdTicketReqImpl(std::move(s1), std::move(s2));
            return *req ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI CreateOnlineIdServiceTicketRequestAdvanced(HSTRING svc, IOnlineIdServiceTicketRequest_ **req) override
        {
            return CreateOnlineIdServiceTicketRequest(svc, nullptr, req);
        }
    };
    F1 f1_;
public:
    ~OnlineIdTicketReqFactory() = default;
    OnlineIdTicketReqFactory() { f1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IOnlineIdTicketReqFactory_) { AddRef(); *ppv = static_cast<IOnlineIdServiceTicketRequestFactory_ *>(&f1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IOnlineIdTicketReqFactory_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

TT_GUID(IID_IOnlineIdSystemAuthForUser_, 0x5798befb, 0x1de4, 0x4186, 0xa2,0xe6, 0xb5,0x63,0xf8,0x6a,0xaf,0x44);

struct IOnlineIdSystemAuthenticatorForUser_ : tt::IInspectable {
    virtual HRESULT WINAPI GetTicketAsync(tt::IInspectable *request, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI put_ApplicationId(GUID value) = 0;
    virtual HRESULT WINAPI get_ApplicationId(GUID *value) = 0;
    virtual HRESULT WINAPI get_User(tt::IInspectable **user) = 0;
};

class OnlineIdSystemAuthenticatorForUserImpl final : public IOnlineIdSystemAuthenticatorForUser_ {
    LONG refs_ = 1;
    GUID app_id_ = {};
    ~OnlineIdSystemAuthenticatorForUserImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IOnlineIdSystemAuthForUser_) {
            AddRef(); *ppv = static_cast<IOnlineIdSystemAuthenticatorForUser_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IOnlineIdSystemAuthForUser_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Security.Authentication.OnlineId.OnlineIdSystemAuthenticatorForUser", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI GetTicketAsync(tt::IInspectable *, tt::IInspectable **op) override { if (!tt_probe_out_ptr((void **)op)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI put_ApplicationId(GUID value) override { app_id_ = value; return S_OK; }
    HRESULT WINAPI get_ApplicationId(GUID *value) override { if (!tt_probe_write_obj(value)) return E_POINTER; *value = app_id_; return S_OK; }
    HRESULT WINAPI get_User(tt::IInspectable **user) override { if (!tt_probe_out_ptr((void **)user)) return E_POINTER; return S_OK; }
};

struct IOnlineIdSystemAuthenticatorStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Default(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI GetForUser(tt::IInspectable *user, tt::IInspectable **v) = 0;
};

class OnlineIdSystemAuthenticatorFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IOnlineIdSystemAuthenticatorStatics_ {
        OnlineIdSystemAuthenticatorFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_Default(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) OnlineIdSystemAuthenticatorForUserImpl(); return *v ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI GetForUser(tt::IInspectable *, tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; *v = new (std::nothrow) OnlineIdSystemAuthenticatorForUserImpl(); return *v ? S_OK : E_OUTOFMEMORY; }
    };
    S1 s1_;
public:
    ~OnlineIdSystemAuthenticatorFactory() = default;
    OnlineIdSystemAuthenticatorFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IOnlineIdSysAuthStatics_) { AddRef(); *ppv = static_cast<IOnlineIdSystemAuthenticatorStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IOnlineIdSysAuthStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IUserConsentVerifierStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI CheckAvailabilityAsync(IAsyncOperation_<int32_t> **res) = 0;
    virtual HRESULT WINAPI RequestVerificationAsync(HSTRING msg, IAsyncOperation_<int32_t> **res) = 0;
};

class UserConsentVerifierFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IUserConsentVerifierStatics_ {
        UserConsentVerifierFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CheckAvailabilityAsync(IAsyncOperation_<int32_t> **r) override
        {
            if (!tt_probe_out_ptr((void **)r)) return E_POINTER;
            *r = new (std::nothrow) CompletedAsyncOp<int32_t>(
                IID_IAsyncOp_UserConsentAvail, 1 /* DeviceNotPresent */, S_OK, false,
                u"Windows.Foundation.IAsyncOperation`1<Windows.Security.Credentials.UI.UserConsentVerifierAvailability>");
            return *r ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI RequestVerificationAsync(HSTRING msg, IAsyncOperation_<int32_t> **r) override
        {
            if (!tt_probe_out_ptr((void **)r)) return E_POINTER;
            std::u16string s;
            if (!read_hstring_u16(msg, s)) return E_INVALIDARG;
            *r = new (std::nothrow) CompletedAsyncOp<int32_t>(IID_IAsyncOp_UserConsentResult, 1 /* UserConsentVerificationResult_DeviceNotPresent */, S_OK);
            return *r ? S_OK : E_OUTOFMEMORY;
        }
    };
    S1 s1_;
public:
    ~UserConsentVerifierFactory() = default;
    UserConsentVerifierFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IUserConsentVerifierStatics_) { AddRef(); *ppv = static_cast<IUserConsentVerifierStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IUserConsentVerifierStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l, 1); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ============================================================================
 * 20. ApplicationData (1), SystemIdentification (1), SmbiosInformation (1)
 * ============================================================================ */

TT_GUID(IID_IApplicationDataStatics_,   0x5612147b, 0xe843, 0x45e3, 0x94,0xd8, 0x06,0x16,0x9e,0x3c,0x8e,0x17);
TT_GUID(IID_IApplicationDataStatics2_,  0xcd606211, 0xcf49, 0x40a4, 0xa4,0x7c, 0xc7,0xf0,0xdb,0xba,0x81,0x07);
TT_GUID(IID_ISystemIdentificationInfo_, 0x0c659e7d, 0xc3c2, 0x4d33, 0xa2,0xdf, 0x21,0xbc,0x41,0x91,0x6e,0xb3);
TT_GUID(IID_ISystemIdStatics_,          0x5581f42a, 0xd3df, 0x4d93, 0xa3,0x7d, 0xc4,0x1a,0x61,0x6c,0x6d,0x01);
TT_GUID(IID_ISmbiosInfoStatics_,        0x080cca7c, 0x637c, 0x48c4, 0xb7,0x28, 0xf9,0x27,0x38,0x12,0xdb,0x8e);

struct IApplicationDataStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Current(tt::IInspectable **v) = 0;
};
struct IApplicationDataStatics2_ : tt::IInspectable {
    virtual HRESULT WINAPI GetForUserAsync(tt::IInspectable *user, IAsyncOperation_<tt::IInspectable *> **op) = 0;
};

class ApplicationDataFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IApplicationDataStatics_ {
        ApplicationDataFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_Current(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_INVALIDARG; return APPMODEL_E_NO_PACKAGE_; }
    };
    struct S2 final : IApplicationDataStatics2_ {
        ApplicationDataFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetForUserAsync(tt::IInspectable *, IAsyncOperation_<tt::IInspectable *> **op) override
        {
            if (!tt_probe_out_ptr((void **)op)) return E_POINTER;
            *op = new (std::nothrow) CompletedAsyncOp<tt::IInspectable *>(IID_IAsyncOp_ApplicationData, nullptr, APPMODEL_E_NO_PACKAGE_, false);
            return *op ? S_OK : E_OUTOFMEMORY;
        }
    };
    S1 s1_; S2 s2_;
public:
    ~ApplicationDataFactory() = default;
    ApplicationDataFactory() { s1_.outer = this; s2_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IApplicationDataStatics_) { AddRef(); *ppv = static_cast<IApplicationDataStatics_ *>(&s1_); return S_OK; }
        if (id == IID_IApplicationDataStatics2_) { AddRef(); *ppv = static_cast<IApplicationDataStatics2_ *>(&s2_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IApplicationDataStatics_, &IID_IApplicationDataStatics2_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct ISystemIdentificationInfo_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Id(IBuffer_ **v) = 0;
    virtual HRESULT WINAPI get_Source(int32_t *v) = 0;
};
struct ISystemIdentificationStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI GetSystemIdForPublisher(ISystemIdentificationInfo_ **res) = 0;
    virtual HRESULT WINAPI GetSystemIdForUser(tt::IInspectable *user, ISystemIdentificationInfo_ **res) = 0;
};

class SystemIdInfoImpl final : public ISystemIdentificationInfo_ {
    LONG refs_ = 1;
    IBuffer_ *id_buf_ = nullptr;
    ~SystemIdInfoImpl()
    {
        if (id_buf_) {
            id_buf_->Release();
            id_buf_->Release();
        }
    }
public:
    SystemIdInfoImpl()
    {
        static const uint8_t kId[16] = { 0x9A,0x3F,0x21,0x7E,0x4B,0x82,0x4D,0x19,0xA4,0xC8,0x55,0x61,0x73,0x90,0xE2,0x14 };
        id_buf_ = BufferImpl::make(sizeof(kId), kId, sizeof(kId));
        if (id_buf_) id_buf_->AddRef();
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_ISystemIdentificationInfo_) {
            AddRef(); *ppv = static_cast<ISystemIdentificationInfo_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ISystemIdentificationInfo_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.System.Profile.SystemIdentificationInfo", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Id(IBuffer_ **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_INVALIDARG;
        if (!id_buf_) return E_OUTOFMEMORY;
        id_buf_->AddRef();
        *v = id_buf_;
        return S_OK;
    }
    HRESULT WINAPI get_Source(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_INVALIDARG; *v = 2 /* Uefi */; return S_OK; }
};

class SystemIdentificationFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : ISystemIdentificationStatics_ {
        SystemIdentificationFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetSystemIdForPublisher(ISystemIdentificationInfo_ **res) override { if (!tt_probe_out_ptr((void **)res)) return E_INVALIDARG; *res = new (std::nothrow) SystemIdInfoImpl(); return *res ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI GetSystemIdForUser(tt::IInspectable *, ISystemIdentificationInfo_ **res) override { return GetSystemIdForPublisher(res); }
    };
    S1 s1_;
public:
    ~SystemIdentificationFactory() = default;
    SystemIdentificationFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ISystemIdStatics_) { AddRef(); *ppv = static_cast<ISystemIdentificationStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ISystemIdStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct ISmbiosInformationStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_SerialNumber(HSTRING *v) = 0;
};

class SmbiosInformationFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : ISmbiosInformationStatics_ {
        SmbiosInformationFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_SerialNumber(HSTRING *v) override { return make_hstring_out(u"System Serial Number", v); }
    };
    S1 s1_;
public:
    ~SmbiosInformationFactory() = default;
    SmbiosInformationFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ISmbiosInfoStatics_) { AddRef(); *ppv = static_cast<ISmbiosInformationStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ISmbiosInfoStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l, 1); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ============================================================================
 * Per-DLL filtered DllGetActivationFactory dispatch helper
 * ============================================================================ */

struct DllClassEntry {
    const char16_t *name;
    tt_winrt_factory factory;
};

static HRESULT dll_get_activation_factory_filtered(HSTRING classId, tt::IActivationFactory **out,
                                                   const DllClassEntry *entries, size_t count)
{
    if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
    if (!classId) return E_INVALIDARG;
    std::u16string req;
    if (!read_hstring_u16(classId, req)) return E_INVALIDARG;
    for (size_t i = 0; i < count; ++i) {
        if (req == entries[i].name) {
            return entries[i].factory(IID_IActivationFactory, (void **)out);
        }
    }
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static HRESULT dll_get_class_object_none(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID c, i;
    if (!tt_probe_read_guid(rclsid, &c) || !tt_probe_read_guid(riid, &i)) return E_INVALIDARG;
    return CLASS_E_CLASSNOTAVAILABLE_;
}

} // namespace tt_winrt_ext

using namespace tt_winrt_ext;

/* ============================================================================
 * 20a. Weak Reference Support (IWeakReferenceSource / IWeakReference)
 *      & Windows.Foundation.WwwFormUrlDecoder
 * ============================================================================ */

struct WeakControl {
    LONG strong = 1;
    LONG weak = 1;
    tt::IInspectable *obj = nullptr;
    explicit WeakControl(tt::IInspectable *o) : obj(o) {}
    ULONG add_strong() { return (ULONG)__atomic_add_fetch(&strong, 1, __ATOMIC_ACQ_REL); }
    LONG release_strong() { return __atomic_sub_fetch(&strong, 1, __ATOMIC_ACQ_REL); }
    void add_weak() { __atomic_add_fetch(&weak, 1, __ATOMIC_ACQ_REL); }
    void release_weak()
    {
        if (__atomic_sub_fetch(&weak, 1, __ATOMIC_ACQ_REL) == 0) delete this;
    }
    bool try_lock_strong()
    {
        LONG cur = __atomic_load_n(&strong, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&strong, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
};

class WeakRefImpl final : public IWeakReference_ {
    LONG refs_ = 1;
    WeakControl *ctrl_;
    ~WeakRefImpl() { if (ctrl_) ctrl_->release_weak(); }
public:
    explicit WeakRefImpl(WeakControl *c) : ctrl_(c) { if (ctrl_) ctrl_->add_weak(); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IAgileObject || id == IID_IWeakReference_) {
            AddRef(); *ppv = static_cast<IWeakReference_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI Resolve(const GUID &riid, tt::IInspectable **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (!ctrl_ || !ctrl_->try_lock_strong()) return S_OK;
        tt::IInspectable *o = ctrl_->obj;
        HRESULT hr = o ? o->QueryInterface(id, (void **)out) : S_OK;
        if (o) o->Release();
        return hr;
    }
};

TT_GUID(IID_IWwwFormUrlDecoderEntry_,        0x125e7431, 0xf678, 0x4e8e, 0xb6,0x70, 0x20,0xa9,0xb0,0x6c,0x51,0x2d);
TT_GUID(IID_IWwwFormUrlDecoderRuntimeClass_, 0xd45a0451, 0xf225, 0x4542, 0x92,0x96, 0x0e,0x1d,0xf5,0xd2,0x54,0xdf);
TT_GUID(IID_IWwwFormUrlDecoderFactory_,      0x5b8c6b3d, 0x24ae, 0x41b5, 0xa1,0xbf, 0xf0,0xc3,0xd5,0x44,0x84,0x5b);
TT_GUID(IID_IVectorView_WwwEntry_,           0xb1f00d3b, 0x1f06, 0x5117, 0x93,0xea, 0x2a,0x0d,0x79,0x11,0x67,0x01);
TT_GUID(IID_IIterable_WwwEntry_,             0x876be83b, 0x7218, 0x5bfb, 0xa1,0x69, 0x83,0x15,0x2e,0xf7,0xe1,0x46);
TT_GUID(IID_IIterator_WwwEntry_,             0x32e54295, 0x373c, 0x50cb, 0x80,0xa1, 0x46,0x8a,0x99,0x0c,0xa7,0x80);

struct IWwwFormUrlDecoderEntry_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Name(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Value(HSTRING *v) = 0;
};
struct IIterator_WwwEntry_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Current(IWwwFormUrlDecoderEntry_ **v) = 0;
    virtual HRESULT WINAPI get_HasCurrent(uint8_t *v) = 0;
    virtual HRESULT WINAPI MoveNext(uint8_t *v) = 0;
    virtual HRESULT WINAPI GetMany(uint32_t cap, IWwwFormUrlDecoderEntry_ **items, uint32_t *actual) = 0;
};
struct IIterable_WwwEntry_ : tt::IInspectable {
    virtual HRESULT WINAPI First(IIterator_WwwEntry_ **first) = 0;
};
struct IVectorView_WwwEntry_ : tt::IInspectable {
    virtual HRESULT WINAPI GetAt(uint32_t index, IWwwFormUrlDecoderEntry_ **item) = 0;
    virtual HRESULT WINAPI get_Size(uint32_t *size) = 0;
    virtual HRESULT WINAPI IndexOf(IWwwFormUrlDecoderEntry_ *value, uint32_t *index, uint8_t *found) = 0;
    virtual HRESULT WINAPI GetMany(uint32_t startIndex, uint32_t cap, IWwwFormUrlDecoderEntry_ **items, uint32_t *actual) = 0;
};
struct IWwwFormUrlDecoderRuntimeClass_ : tt::IInspectable {
    virtual HRESULT WINAPI GetFirstValueByName(HSTRING name, HSTRING *value) = 0;
};
struct IWwwFormUrlDecoderFactory_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateWwwFormUrlDecoder(HSTRING query, IWwwFormUrlDecoderRuntimeClass_ **out) = 0;
};

class WwwFormUrlDecoderEntryImpl final : public IWwwFormUrlDecoderEntry_ {
    LONG refs_ = 1;
    std::u16string name_, value_;
    ~WwwFormUrlDecoderEntryImpl() = default;
public:
    WwwFormUrlDecoderEntryImpl(std::u16string n, std::u16string v) : name_(std::move(n)), value_(std::move(v)) {}
    const std::u16string &name() const { return name_; }
    const std::u16string &value() const { return value_; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IWwwFormUrlDecoderEntry_) {
            AddRef(); *ppv = static_cast<IWwwFormUrlDecoderEntry_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IWwwFormUrlDecoderEntry_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.WwwFormUrlDecoderEntry", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Name(HSTRING *v) override { return make_hstring_u16_out(name_, v); }
    HRESULT WINAPI get_Value(HSTRING *v) override { return make_hstring_u16_out(value_, v); }
};

class WwwEntryIteratorImpl final : public IIterator_WwwEntry_ {
    LONG refs_ = 1;
    std::vector<WwwFormUrlDecoderEntryImpl *> items_;
    size_t idx_ = 0;
    ~WwwEntryIteratorImpl() { for (auto *e : items_) e->Release(); }
public:
    explicit WwwEntryIteratorImpl(const std::vector<WwwFormUrlDecoderEntryImpl *> &src) : items_(src)
    {
        for (auto *e : items_) e->AddRef();
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IIterator_WwwEntry_) {
            AddRef(); *ppv = static_cast<IIterator_WwwEntry_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IIterator_WwwEntry_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IIterator`1<Windows.Foundation.IWwwFormUrlDecoderEntry>", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Current(IWwwFormUrlDecoderEntry_ **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        if (idx_ >= items_.size()) return E_BOUNDS;
        items_[idx_]->AddRef();
        *v = items_[idx_];
        return S_OK;
    }
    HRESULT WINAPI get_HasCurrent(uint8_t *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = idx_ < items_.size() ? 1 : 0;
        return S_OK;
    }
    HRESULT WINAPI MoveNext(uint8_t *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        if (idx_ < items_.size()) idx_++;
        *v = idx_ < items_.size() ? 1 : 0;
        return S_OK;
    }
    HRESULT WINAPI GetMany(uint32_t cap, IWwwFormUrlDecoderEntry_ **items, uint32_t *actual) override
    {
        if (!tt_probe_write_obj(actual)) return E_POINTER;
        *actual = 0;
        if (cap > 0) {
            size_t bytes = 0;
            if (!items || !tt::checked_mul((size_t)cap, sizeof(void *), &bytes) || !tt_mem_writable(items, bytes))
                return E_POINTER;
        }
        uint32_t n = 0;
        while (n < cap && idx_ < items_.size()) {
            items_[idx_]->AddRef();
            items[n++] = items_[idx_++];
        }
        *actual = n;
        return S_OK;
    }
};

class WwwFormUrlDecoderImpl final : public IWwwFormUrlDecoderRuntimeClass_ {
    LONG refs_ = 1;
    std::vector<WwwFormUrlDecoderEntryImpl *> entries_;
    struct VectorViewTearOff final : IVectorView_WwwEntry_ {
        WwwFormUrlDecoderImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetAt(uint32_t index, IWwwFormUrlDecoderEntry_ **item) override
        {
            if (!tt_probe_out_ptr((void **)item)) return E_POINTER;
            if (index >= outer->entries_.size()) return E_BOUNDS;
            outer->entries_[index]->AddRef();
            *item = outer->entries_[index];
            return S_OK;
        }
        HRESULT WINAPI get_Size(uint32_t *size) override
        {
            if (!tt_probe_write_obj(size)) return E_POINTER;
            *size = (uint32_t)outer->entries_.size();
            return S_OK;
        }
        HRESULT WINAPI IndexOf(IWwwFormUrlDecoderEntry_ *value, uint32_t *index, uint8_t *found) override
        {
            if (!tt_probe_write_obj(index) || !tt_probe_write_obj(found)) return E_POINTER;
            *index = 0; *found = 0;
            for (size_t i = 0; i < outer->entries_.size(); i++) {
                if (static_cast<IWwwFormUrlDecoderEntry_ *>(outer->entries_[i]) == value) {
                    *index = (uint32_t)i; *found = 1; return S_OK;
                }
            }
            return S_OK;
        }
        HRESULT WINAPI GetMany(uint32_t startIndex, uint32_t cap, IWwwFormUrlDecoderEntry_ **items, uint32_t *actual) override
        {
            if (!tt_probe_write_obj(actual)) return E_POINTER;
            *actual = 0;
            if (cap > 0) {
                size_t bytes = 0;
                if (!items || !tt::checked_mul((size_t)cap, sizeof(void *), &bytes) || !tt_mem_writable(items, bytes))
                    return E_POINTER;
            }
            if (startIndex >= outer->entries_.size()) return S_OK;
            uint32_t n = 0;
            for (size_t i = startIndex; i < outer->entries_.size() && n < cap; i++) {
                outer->entries_[i]->AddRef();
                items[n++] = outer->entries_[i];
            }
            *actual = n;
            return S_OK;
        }
    } vv_;
    struct IterableTearOff final : IIterable_WwwEntry_ {
        WwwFormUrlDecoderImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI First(IIterator_WwwEntry_ **first) override
        {
            if (!tt_probe_out_ptr((void **)first)) return E_POINTER;
            auto *it = new (std::nothrow) WwwEntryIteratorImpl(outer->entries_);
            if (!it) return E_OUTOFMEMORY;
            *first = it;
            return S_OK;
        }
    } it_;
    static std::u16string form_decode(const std::u16string &s)
    {
        return tt_pct_decode_utf8_u16(s.data(), s.size(), false, true /* plus_as_space */);
    }
    ~WwwFormUrlDecoderImpl() { for (auto *e : entries_) e->Release(); }
public:
    explicit WwwFormUrlDecoderImpl(const std::u16string &query)
    {
        vv_.outer = this;
        it_.outer = this;
        size_t pos = (!query.empty() && query[0] == u'?') ? 1 : 0;
        while (pos < query.size()) {
            size_t amp = query.find(u'&', pos);
            size_t end = (amp == std::u16string::npos) ? query.size() : amp;
            std::u16string part = query.substr(pos, end - pos);
            if (!part.empty()) {
                size_t eq = part.find(u'=');
                std::u16string k = (eq == std::u16string::npos) ? form_decode(part) : form_decode(part.substr(0, eq));
                std::u16string v = (eq == std::u16string::npos) ? std::u16string() : form_decode(part.substr(eq + 1));
                auto *e = new (std::nothrow) WwwFormUrlDecoderEntryImpl(std::move(k), std::move(v));
                if (e) entries_.push_back(e);
            }
            if (amp == std::u16string::npos) break;
            pos = amp + 1;
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IWwwFormUrlDecoderRuntimeClass_) {
            AddRef(); *ppv = static_cast<IWwwFormUrlDecoderRuntimeClass_ *>(this); return S_OK;
        }
        if (id == IID_IVectorView_WwwEntry_) { AddRef(); *ppv = static_cast<IVectorView_WwwEntry_ *>(&vv_); return S_OK; }
        if (id == IID_IIterable_WwwEntry_) { AddRef(); *ppv = static_cast<IIterable_WwwEntry_ *>(&it_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IWwwFormUrlDecoderRuntimeClass_, &IID_IVectorView_WwwEntry_, &IID_IIterable_WwwEntry_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.WwwFormUrlDecoder", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI GetFirstValueByName(HSTRING name, HSTRING *value) override
    {
        if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
        std::u16string nm;
        if (name && !read_hstring_u16(name, nm)) return E_INVALIDARG;
        for (auto *e : entries_) {
            if (e->name() == nm) return make_hstring_u16_out(e->value(), value);
        }
        return E_INVALIDARG;
    }
};

class WwwFormUrlDecoderFactoryImpl final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct FactoryTearOff final : IWwwFormUrlDecoderFactory_ {
        WwwFormUrlDecoderFactoryImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CreateWwwFormUrlDecoder(HSTRING query, IWwwFormUrlDecoderRuntimeClass_ **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
            std::u16string q;
            if (query && !read_hstring_u16(query, q)) return E_INVALIDARG;
            auto *d = new (std::nothrow) WwwFormUrlDecoderImpl(q);
            if (!d) return E_OUTOFMEMORY;
            *out = d;
            return S_OK;
        }
    } factory_;
    ~WwwFormUrlDecoderFactoryImpl() = default;
public:
    WwwFormUrlDecoderFactoryImpl() { factory_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IWwwFormUrlDecoderFactory_) { AddRef(); *ppv = static_cast<IWwwFormUrlDecoderFactory_ *>(&factory_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IWwwFormUrlDecoderFactory_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **o) override { if (tt_probe_out_ptr((void **)o)) *o = nullptr; return E_NOTIMPL; }
};

/* ============================================================================
 * 20b. Windows.Foundation.Uri
 * ============================================================================ */

TT_GUID(IID_IUriRuntimeClass_,                       0x9e365e57, 0x48b2, 0x4160, 0x95,0x6f, 0xc7,0x38,0x51,0x20,0xbb,0xfc);
TT_GUID(IID_IUriRuntimeClassFactory_,                0x44a9796f, 0x723e, 0x4fdf, 0xa2,0x18, 0x03,0x3e,0x75,0xb0,0xc0,0x84);
TT_GUID(IID_IUriRuntimeClassWithAbsoluteCanonical_,  0x758d9661, 0x221c, 0x480f, 0xa3,0x39, 0x50,0x65,0x66,0x73,0xf4,0x6f);
TT_GUID(IID_IStringable_uri_,                        0x96369f54, 0x8eb6, 0x48f0, 0xab,0xce, 0xc1,0xb2,0x11,0xe6,0x27,0xc3);

struct IUriRuntimeClass_ : tt::IInspectable {
    virtual HRESULT WINAPI get_AbsoluteUri(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_DisplayUri(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Domain(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Extension(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Fragment(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Host(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Password(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Path(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Query(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_QueryParsed(tt::IInspectable **decoder) = 0;
    virtual HRESULT WINAPI get_RawUri(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_SchemeName(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_UserName(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Port(int32_t *v) = 0;
    virtual HRESULT WINAPI get_Suspicious(uint8_t *v) = 0;
    virtual HRESULT WINAPI Equals(IUriRuntimeClass_ *other, uint8_t *v) = 0;
    virtual HRESULT WINAPI CombineUri(HSTRING rel, IUriRuntimeClass_ **out) = 0;
};

struct IUriRuntimeClassFactory_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateUri(HSTRING uri, IUriRuntimeClass_ **out) = 0;
    virtual HRESULT WINAPI CreateWithRelativeUri(HSTRING base, HSTRING rel, IUriRuntimeClass_ **out) = 0;
};

struct IUriRuntimeClassWithAbsoluteCanonical_ : tt::IInspectable {
    virtual HRESULT WINAPI get_AbsoluteCanonicalUri(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_DisplayIri(HSTRING *v) = 0;
};

struct IStringable_uri_ : tt::IInspectable {
    virtual HRESULT WINAPI ToString(HSTRING *v) = 0;
};

class UriRuntimeClassImpl final : public IUriRuntimeClass_ {
    WeakControl *weak_ctrl_ = nullptr;
    std::u16string raw_, abs_, disp_, scheme_, user_, pass_, host_, domain_, path_, ext_, query_, frag_;
    int32_t port_ = -1;
    int32_t def_port_val_ = -1;
    bool is_ipv6_ = false;
    bool is_ipv4_ = false;
    bool has_auth_ = false;
    bool has_user_colon_ = false;
    bool has_explicit_port_ = false;

    struct WeakSrcTearOff final : IWeakReferenceSource_ {
        UriRuntimeClassImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetWeakReference(IWeakReference_ **wr) override
        {
            if (!tt_probe_out_ptr((void **)wr)) return E_POINTER;
            auto *w = new (std::nothrow) WeakRefImpl(outer->weak_ctrl_);
            if (!w) return E_OUTOFMEMORY;
            *wr = w;
            return S_OK;
        }
    } weak_src_;

    struct CanonTearOff final : IUriRuntimeClassWithAbsoluteCanonical_ {
        UriRuntimeClassImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_AbsoluteCanonicalUri(HSTRING *v) override { return outer->get_AbsoluteCanonicalUri(v); }
        HRESULT WINAPI get_DisplayIri(HSTRING *v) override { return outer->get_DisplayUri(v); }
    } canon_;

    struct StringableTearOff final : IStringable_uri_ {
        UriRuntimeClassImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI ToString(HSTRING *v) override { return outer->get_AbsoluteUri(v); }
    } str_;

    static bool is_alpha(char16_t c) { return (c >= u'a' && c <= u'z') || (c >= u'A' && c <= u'Z'); }
    static bool is_digit(char16_t c) { return c >= u'0' && c <= u'9'; }
    static bool is_hex(char16_t c) { return tt_hex_val(c) >= 0; }
    static char16_t to_lower(char16_t c) { return (c >= u'A' && c <= u'Z') ? (char16_t)(c + 32) : c; }

    static std::u16string encode_spaces(const std::u16string &s)
    {
        if (s.find(u' ') == std::u16string::npos) return s;
        return tt_pct_encode_pred(s, [](char16_t c) { return c == u' '; });
    }

    static bool is_unc(const std::u16string &s)
    {
        return s.size() >= 3 && s[0] == u'\\' && s[1] == u'\\' && s[2] != u'\\' && s[2] != u'/';
    }

    static bool has_valid_scheme(const std::u16string &s)
    {
        size_t pos = s.find_first_of(u":/\\?#");
        if (pos == std::u16string::npos || s[pos] != u':' || pos == 0) return false;
        if (!is_alpha(s[0]) && !(pos > 1 && is_digit(s[0]))) return false;
        for (size_t i = 1; i < pos; i++) {
            char16_t c = s[i];
            if (!is_alpha(c) && !is_digit(c) && c != u'+' && c != u'-' && c != u'.') return false;
        }
        return true;
    }

    static bool try_parse_ipv4(const std::u16string &h, uint32_t *out)
    {
        if (h.empty()) return false;
        uint64_t parts[4];
        size_t count = 0;
        size_t i = 0;
        while (i <= h.size()) {
            if (count == 4) return false;
            size_t dot = h.find(u'.', i);
            size_t end = (dot == std::u16string::npos) ? h.size() : dot;
            if (end == i) return false;
            uint64_t val = 0;
            for (size_t k = i; k < end; k++) {
                if (!is_digit(h[k])) return false;
                val = val * 10 + (uint64_t)(h[k] - u'0');
                if (val > 0xFFFFFFFFULL) return false;
            }
            parts[count++] = val;
            if (dot == std::u16string::npos) break;
            i = dot + 1;
        }
        for (size_t k = 0; k + 1 < count; k++) if (parts[k] > 255) return false;
        uint64_t max_last = (count == 1) ? 0xFFFFFFFFULL : (count == 2) ? 0xFFFFFFULL : (count == 3) ? 0xFFFFULL : 0xFFULL;
        if (parts[count - 1] > max_last) return false;
        uint32_t addr = 0;
        if (count == 1) addr = (uint32_t)parts[0];
        else if (count == 2) addr = (uint32_t)((parts[0] << 24) | parts[1]);
        else if (count == 3) addr = (uint32_t)((parts[0] << 24) | (parts[1] << 16) | parts[2]);
        else addr = (uint32_t)((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]);
        *out = addr;
        return true;
    }

    static std::u16string strip_frag(const std::u16string &s)
    {
        size_t h = s.find(u'#');
        return (h == std::u16string::npos) ? s : s.substr(0, h);
    }

    static std::u16string remove_dot_segments(const std::u16string &p, bool clamp_drive = false)
    {
        if (p.empty() || p[0] != u'/') return p;
        std::vector<std::u16string> segs;
        bool trailing_slash = (p.size() > 1 && p.back() == u'/');
        size_t i = 1;
        while (i <= p.size()) {
            size_t sl = p.find(u'/', i);
            std::u16string seg = (sl == std::u16string::npos) ? p.substr(i) : p.substr(i, sl - i);
            if (seg == u".") {
                if (sl == std::u16string::npos) trailing_slash = true;
            } else if (seg == u"..") {
                size_t min_segs = (clamp_drive && !segs.empty() && segs[0].size() == 2 && is_alpha(segs[0][0]) && segs[0][1] == u':') ? 1 : 0;
                if (segs.size() > min_segs) segs.pop_back();
                if (sl == std::u16string::npos) trailing_slash = true;
            } else if (!seg.empty() || sl != std::u16string::npos) {
                segs.push_back(std::move(seg));
            }
            if (sl == std::u16string::npos) break;
            i = sl + 1;
        }
        std::u16string out = u"/";
        for (size_t k = 0; k < segs.size(); k++) {
            if (k) out.push_back(u'/');
            out += segs[k];
        }
        if (trailing_slash && !segs.empty()) out.push_back(u'/');
        return out;
    }

    bool parse(const std::u16string &raw_in)
    {
        if (raw_in.empty()) return false;
        std::u16string in;
        in.reserve(raw_in.size());
        for (char16_t c : raw_in) {
            if (c != u'\t' && c != u'\r' && c != u'\n') in.push_back(c);
        }
        if (in.empty()) return false;
        raw_ = in;
        port_ = -1;
        is_ipv6_ = false;
        is_ipv4_ = false;

        std::u16string work = is_unc(in) ? (u"file:" + in) : in;

        size_t colon = work.find(u':');
        if (colon == std::u16string::npos || colon == 0) return false;
        if (!is_alpha(work[0]) && !is_digit(work[0])) return false;

        /* Implicit file scheme for single drive letter (e.g. "a:", "a:/", "a:b/c", "C:\a\b") */
        if (colon == 1 && is_alpha(work[0])) {
            for (auto &c : work) if (c == u'\\') c = u'/';
            scheme_ = u"file";
            has_auth_ = true;
            path_ = encode_spaces(remove_dot_segments(u"/" + work, true));
            abs_ = u"file://" + path_;
            disp_ = abs_;
            size_t last_slash = path_.rfind(u'/');
            size_t dot = path_.rfind(u'.');
            if (dot != std::u16string::npos && (last_slash == std::u16string::npos || dot > last_slash))
                ext_ = path_.substr(dot);
            return true;
        }

        scheme_.clear();
        for (size_t i = 0; i < colon; i++) {
            char16_t c = work[i];
            if (!is_alpha(c) && !is_digit(c) && c != u'+' && c != u'-' && c != u'.') return false;
            scheme_.push_back(to_lower(c));
        }
        const bool is_known = (scheme_ == u"http" || scheme_ == u"https" || scheme_ == u"ftp" || scheme_ == u"telnet");
        const bool is_web_or_file = (scheme_ == u"http" || scheme_ == u"https" || scheme_ == u"ftp" || scheme_ == u"file");
        size_t p = colon + 1;
        size_t hash = work.find(u'#', p);
        size_t end_no_frag = (hash == std::u16string::npos) ? work.size() : hash;
        if (hash != std::u16string::npos) frag_ = work.substr(hash);
        size_t qmark = work.find(u'?', p);
        size_t end_path = (qmark != std::u16string::npos && qmark < end_no_frag) ? qmark : end_no_frag;
        if (qmark != std::u16string::npos && qmark < end_no_frag) query_ = work.substr(qmark, end_no_frag - qmark);
        if (is_web_or_file) {
            for (size_t i = p; i < end_path; i++) if (work[i] == u'\\') work[i] = u'/';
        }

        /* Reject malformed percent-encoding (e.g. %z, %2z) on known schemes */
        if (is_known) {
            for (size_t i = p; i < end_path; i++) {
                if (work[i] == u'%') {
                    if (!tt_pct_decode_byte(work.data(), end_path, i, nullptr)) return false;
                    i += 2;
                }
            }
        }

        bool has_auth = (p + 1 < end_path && work[p] == u'/' && work[p + 1] == u'/');
        bool has_user_colon = false;
        bool has_explicit_port = false;
        if (has_auth) {
            p += 2;
            size_t slash = work.find(u'/', p);
            size_t auth_end = (slash != std::u16string::npos && slash < end_path) ? slash : end_path;
            std::u16string auth = work.substr(p, auth_end - p);
            if (scheme_ == u"file" && auth.size() == 2 && is_alpha(auth[0]) && auth[1] == u':') {
                host_.clear();
                path_ = remove_dot_segments(u"/" + work.substr(p, end_path - p), true);
            } else {
                /* Reject query/at ambiguity like http://u:p?a@ */
                if (is_known && auth_end == end_path && qmark != std::u16string::npos && query_.find(u'@') != std::u16string::npos &&
                    auth.find(u':') != std::u16string::npos && auth.find(u'@') == std::u16string::npos)
                    return false;
                size_t at = auth.rfind(u'@');
                std::u16string hostport = auth;
                if (at != std::u16string::npos) {
                    std::u16string ui = auth.substr(0, at);
                    hostport = auth.substr(at + 1);
                    size_t uc = ui.find(u':');
                    if (uc != std::u16string::npos) {
                        has_user_colon = true;
                        user_ = ui.substr(0, uc);
                        pass_ = ui.substr(uc + 1);
                    } else {
                        user_ = ui;
                    }
                }
                if (!hostport.empty() && hostport[0] == u'[') {
                    size_t rb = hostport.find(u']');
                    if (rb == std::u16string::npos) return false;
                    std::u16string v6 = hostport.substr(1, rb - 1);
                    if (v6.find(u':') == std::u16string::npos || v6.find(u'%') != std::u16string::npos) return false;
                    host_ = v6;
                    is_ipv6_ = true;
                    if (rb + 1 < hostport.size()) {
                        if (hostport[rb + 1] != u':') return false;
                        std::u16string ps = hostport.substr(rb + 2);
                        if (!ps.empty()) {
                            int32_t pv = 0;
                            for (char16_t c : ps) {
                                if (!is_digit(c)) return false;
                                pv = pv * 10 + (int32_t)(c - u'0');
                                if (pv > 65535) return false;
                            }
                            port_ = pv;
                            has_explicit_port = true;
                        }
                    }
                } else {
                    size_t pc = hostport.rfind(u':');
                    if (pc != std::u16string::npos) {
                        std::u16string ps = hostport.substr(pc + 1);
                        if (ps.empty()) {
                            if (is_known) {
                                host_ = hostport.substr(0, pc);
                            } else {
                                host_ = hostport;
                            }
                        } else {
                            bool all_dig = true;
                            int32_t pv = 0;
                            for (char16_t c : ps) {
                                if (!is_digit(c)) { all_dig = false; break; }
                                pv = pv * 10 + (int32_t)(c - u'0');
                                if (pv > 65535) { all_dig = false; break; }
                            }
                            if (!all_dig) {
                                if (is_known) return false;
                                host_ = hostport;
                            } else {
                                host_ = hostport.substr(0, pc);
                                port_ = pv;
                                has_explicit_port = true;
                            }
                        }
                    } else {
                        host_ = hostport;
                    }
                }
                for (auto &c : host_) c = to_lower(c);
                uint32_t v4 = 0;
                if (!is_ipv6_ && try_parse_ipv4(host_, &v4)) {
                    is_ipv4_ = true;
                    if (is_known) {
                        char ip[20];
                        snprintf(ip, sizeof ip, "%u.%u.%u.%u", (v4 >> 24) & 0xFFu, (v4 >> 16) & 0xFFu, (v4 >> 8) & 0xFFu, v4 & 0xFFu);
                        host_.clear();
                        for (const char *q = ip; *q; q++) host_.push_back((char16_t)*q);
                    }
                }
                path_ = (auth_end < end_path) ? work.substr(auth_end, end_path - auth_end) : std::u16string(u"/");
                path_ = remove_dot_segments(path_, scheme_ == u"file");
            }
        } else {
            path_ = work.substr(p, end_path - p);
        }
        if (is_web_or_file) {
            user_ = encode_spaces(user_);
            pass_ = encode_spaces(pass_);
            host_ = encode_spaces(host_);
            path_ = encode_spaces(path_);
        }
        int32_t def_port_val = (scheme_ == u"http") ? 80 : (scheme_ == u"https") ? 443 : (scheme_ == u"ftp") ? 21 : (scheme_ == u"telnet") ? 23 : -1;
        if (!has_explicit_port) port_ = def_port_val;
        has_auth_ = has_auth;
        has_user_colon_ = has_user_colon;
        has_explicit_port_ = has_explicit_port;
        def_port_val_ = def_port_val;
        if (!is_ipv6_ && !is_ipv4_ && !host_.empty()) {
            size_t last_dot = host_.rfind(u'.');
            if (last_dot != std::u16string::npos && last_dot > 0 && last_dot + 1 < host_.size()) {
                size_t prev_dot = host_.rfind(u'.', last_dot - 1);
                size_t start = (prev_dot == std::u16string::npos) ? 0 : prev_dot + 1;
                if (start < last_dot) domain_ = host_.substr(start);
            }
        }
        size_t last_slash = path_.rfind(u'/');
        size_t dot = path_.rfind(u'.');
        if (dot != std::u16string::npos && (last_slash == std::u16string::npos || dot > last_slash))
            ext_ = path_.substr(dot);

        auto build_uri = [&](bool include_userinfo) -> std::u16string {
            std::u16string out = scheme_ + u":";
            if (has_auth) {
                out += u"//";
                if (include_userinfo && (!user_.empty() || !pass_.empty())) {
                    out += user_;
                    if (has_user_colon) { out += u":"; out += pass_; }
                    out += u"@";
                }
                if (is_ipv6_) {
                    out += u"[" + host_ + u"]";
                } else {
                    out += host_;
                }
                bool omit_port = !has_explicit_port || (def_port_val >= 0 && port_ == def_port_val);
                if (!omit_port && port_ >= 0) {
                    char pbuf[16]; snprintf(pbuf, sizeof(pbuf), ":%d", port_);
                    for (const char *q = pbuf; *q; q++) out.push_back((char16_t)*q);
                }
            }
            out += path_ + query_ + frag_;
            return out;
        };

        if (!has_auth && (scheme_ == u"http" || scheme_ == u"https" || scheme_ == u"ftp")) {
            abs_.clear();
            disp_ = build_uri(false);
        } else {
            abs_ = build_uri(true);
            disp_ = build_uri(!(scheme_ == u"http" || scheme_ == u"https" || scheme_ == u"ftp"));
        }
        return true;
    }

    ~UriRuntimeClassImpl()
    {
        if (weak_ctrl_) {
            weak_ctrl_->obj = nullptr;
            weak_ctrl_->release_weak();
        }
    }
public:
    UriRuntimeClassImpl()
    {
        weak_ctrl_ = new (std::nothrow) WeakControl(this);
        weak_src_.outer = this;
        canon_.outer = this;
        str_.outer = this;
    }
    static HRESULT create(const std::u16string &s, IUriRuntimeClass_ **out)
    {
        *out = nullptr;
        UriRuntimeClassImpl *u = new (std::nothrow) UriRuntimeClassImpl();
        if (!u || !u->weak_ctrl_) { delete u; return E_OUTOFMEMORY; }
        if (!u->parse(s)) {
            u->Release();
            if (auto orig = lookup_api<BOOL (WINAPI *)(HRESULT, uint32_t, const WCHAR *)>("combase", "RoOriginateErrorW")) {
                std::u16string msg = s + u" is not a valid absolute URI.";
                orig(E_INVALIDARG, (uint32_t)msg.size(), (const WCHAR *)msg.c_str());
            }
            return E_INVALIDARG;
        }
        *out = u;
        return S_OK;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IUriRuntimeClass_) {
            AddRef(); *ppv = static_cast<IUriRuntimeClass_ *>(this); return S_OK;
        }
        if (id == IID_IUriRuntimeClassWithAbsoluteCanonical_) {
            AddRef(); *ppv = static_cast<IUriRuntimeClassWithAbsoluteCanonical_ *>(&canon_); return S_OK;
        }
        if (id == IID_IStringable_uri_) {
            AddRef(); *ppv = static_cast<IStringable_uri_ *>(&str_); return S_OK;
        }
        if (id == IID_IWeakReferenceSource_) {
            AddRef(); *ppv = static_cast<IWeakReferenceSource_ *>(&weak_src_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return weak_ctrl_->add_strong(); }
    ULONG WINAPI Release() override { LONG r = weak_ctrl_->release_strong(); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IUriRuntimeClass_, &IID_IUriRuntimeClassWithAbsoluteCanonical_, &IID_IStringable_uri_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Uri", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_AbsoluteUri(HSTRING *v) override { return make_hstring_u16_out(abs_, v); }
    HRESULT WINAPI get_DisplayUri(HSTRING *v) override { return make_hstring_u16_out(disp_, v); }
    HRESULT WINAPI get_Domain(HSTRING *v) override { return make_hstring_u16_out(domain_, v); }
    HRESULT WINAPI get_Extension(HSTRING *v) override { return make_hstring_u16_out(ext_, v); }
    HRESULT WINAPI get_Fragment(HSTRING *v) override { return make_hstring_u16_out(frag_, v); }
    HRESULT WINAPI get_Host(HSTRING *v) override { return make_hstring_u16_out(host_, v); }
    HRESULT WINAPI get_Password(HSTRING *v) override { return make_hstring_u16_out(pass_, v); }
    HRESULT WINAPI get_Path(HSTRING *v) override { return make_hstring_u16_out(path_, v); }
    HRESULT WINAPI get_Query(HSTRING *v) override { return make_hstring_u16_out(query_, v); }
    HRESULT WINAPI get_QueryParsed(tt::IInspectable **decoder) override
    {
        if (!tt_probe_out_ptr((void **)decoder)) return E_POINTER;
        auto *d = new (std::nothrow) WwwFormUrlDecoderImpl(query_);
        if (!d) return E_OUTOFMEMORY;
        *decoder = d;
        return S_OK;
    }
    HRESULT WINAPI get_RawUri(HSTRING *v) override { return make_hstring_u16_out(raw_, v); }
    HRESULT WINAPI get_SchemeName(HSTRING *v) override { return make_hstring_u16_out(scheme_, v); }
    HRESULT WINAPI get_UserName(HSTRING *v) override { return make_hstring_u16_out(user_, v); }
    HRESULT WINAPI get_Port(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; if (port_ < 0) { *v = 0; return S_FALSE; } *v = port_; return S_OK; }
    HRESULT WINAPI get_Suspicious(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
    HRESULT get_AbsoluteCanonicalUri(HSTRING *v)
    {
        std::u16string out;
        out.reserve(abs_.size() + 16);
        for (size_t i = 0; i < abs_.size(); i++) {
            char16_t c = abs_[i];
            uint8_t dec = 0;
            if (tt_pct_decode_byte(abs_.data(), abs_.size(), i, &dec)) {
                tt_pct_append_byte(out, dec);
                i += 2;
            } else if (c >= 0x80) {
                uint32_t cp = c;
                if (c >= 0xD800 && c <= 0xDBFF && i + 1 < abs_.size() && abs_[i + 1] >= 0xDC00 && abs_[i + 1] <= 0xDFFF) {
                    cp = 0x10000u + (((uint32_t)(c - 0xD800) << 10) | (uint32_t)(abs_[i + 1] - 0xDC00));
                    i++;
                }
                tt_pct_append_utf8_cp(out, cp);
            } else {
                out.push_back(c);
            }
        }
        return make_hstring_u16_out(out, v);
    }
    HRESULT WINAPI Equals(IUriRuntimeClass_ *other, uint8_t *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = 0;
        if (!other) return S_OK;
        HSTRING hs = nullptr;
        std::u16string os;
        if (other->get_SchemeName(&hs) >= 0) {
            if (hs) { read_hstring_u16(hs, os); tt_hstring_delete(hs); }
        }
        if (os != scheme_) return S_OK;
        HSTRING ha = nullptr;
        std::u16string oa;
        if (other->get_AbsoluteUri(&ha) >= 0) {
            if (ha) { read_hstring_u16(ha, oa); tt_hstring_delete(ha); }
            if (!abs_.empty() || !oa.empty()) {
                *v = (strip_frag(oa) == strip_frag(abs_)) ? 1 : 0;
            } else {
                HSTRING hd = nullptr;
                std::u16string od;
                if (other->get_DisplayUri(&hd) >= 0) {
                    if (hd) { read_hstring_u16(hd, od); tt_hstring_delete(hd); }
                    *v = (strip_frag(od) == strip_frag(disp_)) ? 1 : 0;
                }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI CombineUri(HSTRING rel, IUriRuntimeClass_ **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        std::u16string r;
        if (rel && !read_hstring_u16(rel, r)) return E_INVALIDARG;
        if (has_valid_scheme(r) || is_unc(r)) return create(r, out);
        if (scheme_ == u"http" || scheme_ == u"https" || scheme_ == u"ftp" || scheme_ == u"file") {
            size_t end = r.find_first_of(u"?#");
            if (end == std::u16string::npos) end = r.size();
            for (size_t i = 0; i < end; i++) if (r[i] == u'\\') r[i] = u'/';
        }
        std::u16string base = scheme_ + u":";
        if (has_auth_) {
            base += u"//";
            if (!user_.empty() || !pass_.empty()) {
                base += user_;
                if (has_user_colon_) { base += u":"; base += pass_; }
                base += u"@";
            }
            base += is_ipv6_ ? (u"[" + host_ + u"]") : host_;
            bool omit_port = !has_explicit_port_ || (def_port_val_ >= 0 && port_ == def_port_val_);
            if (!omit_port && port_ >= 0) {
                char pbuf[16]; snprintf(pbuf, sizeof(pbuf), ":%d", port_);
                for (const char *q = pbuf; *q; q++) base.push_back((char16_t)*q);
            }
        }
        if (r.empty()) return create(base + path_ + query_, out);
        if (r[0] == u'#') return create(base + path_ + query_ + r, out);
        if (r[0] == u'?') return create(base + path_ + r, out);
        if (r.size() >= 2 && r[0] == u'/' && r[1] == u'/') return create(scheme_ + u":" + r, out);
        if (r[0] == u'/') {
            if (scheme_ == u"file" && path_.size() >= 3 && path_[0] == u'/' && is_alpha(path_[1]) && path_[2] == u':')
                return create(base + path_.substr(0, 3) + r, out);
            return create(base + r, out);
        }
        size_t ls = path_.rfind(u'/');
        std::u16string dir = (ls == std::u16string::npos) ? u"/" : path_.substr(0, ls + 1);
        return create(base + dir + r, out);
    }
};

class UriFactoryImpl final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct FactoryTearOff final : IUriRuntimeClassFactory_ {
        UriFactoryImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CreateUri(HSTRING uri, IUriRuntimeClass_ **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
            if (!uri) return E_POINTER;
            std::u16string u;
            if (!read_hstring_u16(uri, u)) return E_INVALIDARG;
            return UriRuntimeClassImpl::create(u, out);
        }
        HRESULT WINAPI CreateWithRelativeUri(HSTRING base, HSTRING rel, IUriRuntimeClass_ **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
            if (!base) return E_POINTER;
            std::u16string bs;
            if (!read_hstring_u16(base, bs)) return E_INVALIDARG;
            IUriRuntimeClass_ *b = nullptr;
            HRESULT hr = UriRuntimeClassImpl::create(bs, &b);
            if (hr < 0 || !b) return hr < 0 ? hr : E_INVALIDARG;
            hr = b->CombineUri(rel, out);
            b->Release();
            return hr;
        }
    } factory_;
    ~UriFactoryImpl() = default;
public:
    UriFactoryImpl() { factory_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IUriRuntimeClassFactory_) {
            AddRef(); *ppv = static_cast<IUriRuntimeClassFactory_ *>(&factory_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IUriRuntimeClassFactory_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **o) override { if (tt_probe_out_ptr((void **)o)) *o = nullptr; return E_NOTIMPL; }
};

/* ============================================================================
 * 20c. Windows.Foundation.MemoryBuffer
 * ============================================================================ */

TT_GUID(IID_IMemoryBuffer_,           0xfbc4dd2a, 0x245b, 0x11e4, 0xaf,0x98, 0x68,0x94,0x23,0x26,0x0c,0xf8);
TT_GUID(IID_IMemoryBufferFactory_,    0xfbc4dd2b, 0x245b, 0x11e4, 0xaf,0x98, 0x68,0x94,0x23,0x26,0x0c,0xf8);
TT_GUID(IID_IMemoryBufferReference_,  0xfbc4dd29, 0x245b, 0x11e4, 0xaf,0x98, 0x68,0x94,0x23,0x26,0x0c,0xf8);
TT_GUID(IID_IMemoryBufferByteAccess_, 0x5b0d3235, 0x4dba, 0x4d44, 0x86,0x5e, 0x8f,0x1d,0x0e,0x4f,0xd0,0x4d);

struct IMemoryBufferByteAccess_ : tt::IUnknown {
    virtual HRESULT WINAPI GetBuffer(uint8_t **value, uint32_t *capacity) = 0;
};
struct IMemoryBufferReference_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Capacity(uint32_t *value) = 0;
    virtual HRESULT WINAPI add_Closed(tt::IUnknown *handler, EventRegistrationToken *cookie) = 0;
    virtual HRESULT WINAPI remove_Closed(EventRegistrationToken cookie) = 0;
};
struct IMemoryBuffer_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateReference(IMemoryBufferReference_ **reference) = 0;
};
struct IMemoryBufferFactory_ : tt::IInspectable {
    virtual HRESULT WINAPI Create(uint32_t capacity, IMemoryBuffer_ **value) = 0;
};
struct ITypedEventHandler_MemRef_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(IMemoryBufferReference_ *sender, tt::IInspectable *args) = 0;
};

struct MemoryBufferShared {
    LONG refs = 1;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<uint8_t> data;
    bool closed = false;
    explicit MemoryBufferShared(uint32_t cap) : data(cap, 0) {}
    ~MemoryBufferShared() { pthread_mutex_destroy(&mu); }
    void add_ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release() { if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) delete this; }
};

class MemoryBufferReferenceImpl final : public IMemoryBufferReference_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    MemoryBufferShared *shared_ = nullptr;
    bool closed_ = false;
    int64_t next_tok_ = 1;
    std::vector<std::pair<int64_t, tt::IUnknown *>> handlers_;
    struct ByteAccessTearOff final : IMemoryBufferByteAccess_ {
        MemoryBufferReferenceImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetBuffer(uint8_t **value, uint32_t *capacity) override
        {
            if (!tt_probe_out_ptr((void **)value) || !tt_probe_write_obj(capacity)) return E_POINTER;
            *capacity = 0;
            tt::ScopedLock l(outer->mu_);
            if (outer->closed_ || !outer->shared_) return S_OK;
            tt::ScopedLock sl(outer->shared_->mu);
            if (outer->shared_->closed || outer->shared_->data.empty()) return S_OK;
            *value = outer->shared_->data.data();
            *capacity = (uint32_t)outer->shared_->data.size();
            return S_OK;
        }
    } ba_;
    struct ClosableTearOff final : IClosable_ {
        MemoryBufferReferenceImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Close() override
        {
            std::vector<std::pair<int64_t, tt::IUnknown *>> fire;
            MemoryBufferShared *drop = nullptr;
            {
                tt::ScopedLock l(outer->mu_);
                if (!outer->closed_) {
                    outer->closed_ = true;
                    drop = outer->shared_;
                    outer->shared_ = nullptr;
                    fire.swap(outer->handlers_);
                }
            }
            if (drop) drop->release();
            for (auto &kv : fire) {
                if (kv.second) {
                    reinterpret_cast<ITypedEventHandler_MemRef_ *>(kv.second)->Invoke(outer, nullptr);
                    kv.second->Release();
                }
            }
            return S_OK;
        }
    } closable_;
    ~MemoryBufferReferenceImpl()
    {
        for (auto &kv : handlers_) if (kv.second) kv.second->Release();
        if (shared_) shared_->release();
        pthread_mutex_destroy(&mu_);
    }
public:
    explicit MemoryBufferReferenceImpl(MemoryBufferShared *s, bool start_closed = false)
        : shared_(start_closed ? nullptr : s), closed_(start_closed)
    {
        if (shared_) shared_->add_ref();
        ba_.outer = this;
        closable_.outer = this;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IMemoryBufferReference_) {
            AddRef(); *ppv = static_cast<IMemoryBufferReference_ *>(this); return S_OK;
        }
        if (id == IID_IMemoryBufferByteAccess_) { AddRef(); *ppv = static_cast<IMemoryBufferByteAccess_ *>(&ba_); return S_OK; }
        if (id == IID_IClosable_) { AddRef(); *ppv = static_cast<IClosable_ *>(&closable_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IMemoryBufferReference_, &IID_IClosable_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.MemoryBufferReference", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Capacity(uint32_t *value) override
    {
        if (!tt_probe_write_obj(value)) return E_POINTER;
        *value = 0;
        tt::ScopedLock l(mu_);
        if (closed_ || !shared_) return S_OK;
        tt::ScopedLock sl(shared_->mu);
        *value = shared_->closed ? 0u : (uint32_t)shared_->data.size();
        return S_OK;
    }
    HRESULT WINAPI add_Closed(tt::IUnknown *handler, EventRegistrationToken *cookie) override
    {
        if (!tt_probe_write_obj(cookie)) return E_POINTER;
        cookie->value = 0;
        if (!handler || !tt_probe_com_iface(handler, 4)) return E_INVALIDARG;
        handler->AddRef();
        bool already_closed = false;
        {
            tt::ScopedLock l(mu_);
            if (closed_) {
                already_closed = true;
            } else {
                int64_t tok = next_tok_++;
                handlers_.push_back({ tok, handler });
                cookie->value = tok;
            }
        }
        if (already_closed) {
            handler->Release();
            return S_OK;
        }
        return S_OK;
    }
    HRESULT WINAPI remove_Closed(EventRegistrationToken cookie) override
    {
        tt::IUnknown *drop = nullptr;
        {
            tt::ScopedLock l(mu_);
            for (auto it = handlers_.begin(); it != handlers_.end(); ++it) {
                if (it->first == cookie.value) { drop = it->second; handlers_.erase(it); break; }
            }
        }
        if (drop) drop->Release();
        return S_OK;
    }
};

class MemoryBufferImpl final : public IMemoryBuffer_ {
    LONG refs_ = 1;
    MemoryBufferShared *shared_ = nullptr;
    struct ClosableTearOff final : IClosable_ {
        MemoryBufferImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Close() override
        {
            if (outer->shared_) {
                tt::ScopedLock l(outer->shared_->mu);
                outer->shared_->closed = true;
            }
            return S_OK;
        }
    } closable_;
    ~MemoryBufferImpl() { if (shared_) shared_->release(); }
public:
    explicit MemoryBufferImpl(MemoryBufferShared *s) : shared_(s) { closable_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IMemoryBuffer_) {
            AddRef(); *ppv = static_cast<IMemoryBuffer_ *>(this); return S_OK;
        }
        if (id == IID_IClosable_) { AddRef(); *ppv = static_cast<IClosable_ *>(&closable_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IMemoryBuffer_, &IID_IClosable_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.MemoryBuffer", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI CreateReference(IMemoryBufferReference_ **reference) override
    {
        if (!tt_probe_out_ptr((void **)reference)) return E_POINTER;
        bool closed = false;
        if (shared_) {
            tt::ScopedLock l(shared_->mu);
            closed = shared_->closed;
        }
        auto *r = new (std::nothrow) MemoryBufferReferenceImpl(shared_, closed);
        if (!r) return E_OUTOFMEMORY;
        *reference = r;
        return S_OK;
    }
};

class MemoryBufferFactoryImpl final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct FactoryTearOff final : IMemoryBufferFactory_ {
        MemoryBufferFactoryImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Create(uint32_t capacity, IMemoryBuffer_ **value) override
        {
            if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
            if (capacity > 0x7FFFFFFFu) return E_INVALIDARG;
            if (capacity > kMaxWinRtBytes) return E_OUTOFMEMORY;
            auto *sh = new (std::nothrow) MemoryBufferShared(capacity);
            if (!sh) return E_OUTOFMEMORY;
            auto *mb = new (std::nothrow) MemoryBufferImpl(sh);
            if (!mb) { sh->release(); return E_OUTOFMEMORY; }
            *value = mb;
            return S_OK;
        }
    } factory_;
    ~MemoryBufferFactoryImpl() = default;
public:
    MemoryBufferFactoryImpl() { factory_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IMemoryBufferFactory_) { AddRef(); *ppv = static_cast<IMemoryBufferFactory_ *>(&factory_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IMemoryBufferFactory_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **o) override { if (tt_probe_out_ptr((void **)o)) *o = nullptr; return E_NOTIMPL; }
};

/* ============================================================================
 * 20d. Windows.Foundation.Collections.PropertySet & StringMap
 * ============================================================================ */

TT_GUID(IID_IPropertySet_,                        0x8a43ed9f, 0xf4e6, 0x4421, 0xac,0xf9, 0x1d,0xab,0x29,0x86,0x82,0x0c);
TT_GUID(IID_IMapChangedEventArgs_HSTRING_,        0x60141efb, 0xf2f9, 0x5377, 0x96,0xfd, 0xf8,0xc6,0x0d,0x95,0x58,0xb5);
TT_GUID(IID_IMap_HSTRING_IInspectable_,           0x1b0d3570, 0x0877, 0x5ec2, 0x8a,0x2c, 0x3b,0x95,0x39,0x50,0x6a,0xca);
TT_GUID(IID_IMapView_HSTRING_IInspectable_,       0xbb78502a, 0xf79d, 0x54fa, 0x92,0xc9, 0x90,0xc5,0x03,0x9f,0xdf,0x7e);
TT_GUID(IID_IObservableMap_HSTRING_IInspectable_, 0x236aac9d, 0xfb12, 0x5c4d, 0xa4,0x1c, 0x9e,0x44,0x5f,0xb4,0xd7,0xec);
TT_GUID(IID_IIterable_KVP_HSTRING_IInspectable_,  0xfe2f3d47, 0x5d47, 0x5499, 0x83,0x74, 0x43,0x0c,0x7c,0xda,0x02,0x04);
TT_GUID(IID_IIterator_KVP_HSTRING_IInspectable_,  0x5db5fa32, 0x707c, 0x5849, 0xa0,0x6b, 0x91,0xc8,0xeb,0x9d,0x10,0xe8);
TT_GUID(IID_IKVP_HSTRING_IInspectable_,           0x09335560, 0x6c6b, 0x5a26, 0x93,0x48, 0x97,0xb7,0x81,0x13,0x2b,0x20);
TT_GUID(IID_IMap_HSTRING_HSTRING_,                0xf6d1f700, 0x49c2, 0x52ae, 0x81,0x54, 0x82,0x6f,0x99,0x08,0x77,0x3c);
TT_GUID(IID_IMapView_HSTRING_HSTRING_,            0xac7f26f2, 0xfeb7, 0x5b2a, 0x8a,0xc4, 0x34,0x5b,0xc6,0x2c,0xae,0xde);
TT_GUID(IID_IObservableMap_HSTRING_HSTRING_,      0x1e036276, 0x2f60, 0x55f6, 0xb7,0xf3, 0xf8,0x60,0x79,0xe6,0x90,0x0b);
TT_GUID(IID_IIterable_KVP_HSTRING_HSTRING_,       0xe9bdaaf0, 0xcbf6, 0x5c72, 0xbe,0x90, 0x29,0xcb,0xf3,0xa1,0x31,0x9b);
TT_GUID(IID_IIterator_KVP_HSTRING_HSTRING_,       0x05eb86f1, 0x7140, 0x5517, 0xb8,0x8d, 0xcb,0xae,0xbe,0x57,0xe6,0xb1);
TT_GUID(IID_IKVP_HSTRING_HSTRING_,                0x60310303, 0x49c5, 0x52e6, 0xab,0xc6, 0xa9,0xb3,0x6e,0xcc,0xc7,0x16);

struct IPropertySet_ : tt::IInspectable {};

struct IMapChangedEventArgs_HSTRING_ : tt::IInspectable {
    virtual HRESULT WINAPI get_CollectionChange(int32_t *value) = 0;
    virtual HRESULT WINAPI get_Key(HSTRING *value) = 0;
};
struct IMapChangedEventHandler_Raw_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(tt::IInspectable *sender, IMapChangedEventArgs_HSTRING_ *args) = 0;
};
template <class V>
struct IKeyValuePair_S_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Key(HSTRING *key) = 0;
    virtual HRESULT WINAPI get_Value(V *value) = 0;
};
template <class V>
struct IIterator_KVP_S_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Current(IKeyValuePair_S_<V> **current) = 0;
    virtual HRESULT WINAPI get_HasCurrent(uint8_t *hasCurrent) = 0;
    virtual HRESULT WINAPI MoveNext(uint8_t *hasCurrent) = 0;
    virtual HRESULT WINAPI GetMany(uint32_t cap, IKeyValuePair_S_<V> **items, uint32_t *actual) = 0;
};
template <class V>
struct IIterable_KVP_S_ : tt::IInspectable {
    virtual HRESULT WINAPI First(IIterator_KVP_S_<V> **first) = 0;
};
template <class V>
struct IMapView_S_ : tt::IInspectable {
    virtual HRESULT WINAPI Lookup(HSTRING key, V *value) = 0;
    virtual HRESULT WINAPI get_Size(uint32_t *size) = 0;
    virtual HRESULT WINAPI HasKey(HSTRING key, uint8_t *found) = 0;
    virtual HRESULT WINAPI Split(IMapView_S_<V> **first, IMapView_S_<V> **second) = 0;
};
template <class V>
struct IMap_S_ : tt::IInspectable {
    virtual HRESULT WINAPI Lookup(HSTRING key, V *value) = 0;
    virtual HRESULT WINAPI get_Size(uint32_t *size) = 0;
    virtual HRESULT WINAPI HasKey(HSTRING key, uint8_t *found) = 0;
    virtual HRESULT WINAPI GetView(IMapView_S_<V> **view) = 0;
    virtual HRESULT WINAPI Insert(HSTRING key, V value, uint8_t *replaced) = 0;
    virtual HRESULT WINAPI Remove(HSTRING key) = 0;
    virtual HRESULT WINAPI Clear() = 0;
};
template <class V>
struct IObservableMap_S_ : tt::IInspectable {
    virtual HRESULT WINAPI add_MapChanged(IMapChangedEventHandler_Raw_ *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_MapChanged(EventRegistrationToken token) = 0;
};

class MapChangedEventArgsImpl final : public IMapChangedEventArgs_HSTRING_ {
    LONG refs_ = 1;
    int32_t change_;
    std::u16string key_;
    ~MapChangedEventArgsImpl() = default;
public:
    MapChangedEventArgsImpl(int32_t c, std::u16string k) : change_(c), key_(std::move(k)) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IMapChangedEventArgs_HSTRING_) {
            AddRef(); *ppv = static_cast<IMapChangedEventArgs_HSTRING_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IMapChangedEventArgs_HSTRING_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IMapChangedEventArgs`1<String>", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_CollectionChange(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = change_; return S_OK; }
    HRESULT WINAPI get_Key(HSTRING *v) override { return make_hstring_u16_out(key_, v); }
};

template <class T>
struct ComRefBox {
    LONG refs = 1;
    T *ptr = nullptr;
    explicit ComRefBox(T *p) : ptr(p) {}
    void retain() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void drop()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            if (ptr) ptr->Release();
            delete this;
        }
    }
};

struct PropertySetTraits {
    using Val = tt::IInspectable *;
    using Stored = ComRefBox<tt::IInspectable> *;
    static constexpr bool is_property_set = true;
    static const GUID &iid_map() { return IID_IMap_HSTRING_IInspectable_; }
    static const GUID &iid_view() { return IID_IMapView_HSTRING_IInspectable_; }
    static const GUID &iid_obs() { return IID_IObservableMap_HSTRING_IInspectable_; }
    static const GUID &iid_iter_able() { return IID_IIterable_KVP_HSTRING_IInspectable_; }
    static const GUID &iid_iter() { return IID_IIterator_KVP_HSTRING_IInspectable_; }
    static const GUID &iid_kvp() { return IID_IKVP_HSTRING_IInspectable_; }
    static const char16_t *class_name() { return u"Windows.Foundation.Collections.PropertySet"; }
    static bool store_from_in(Val v, Stored &out)
    {
        out = nullptr;
        if (!v) return true;
        if (!tt_probe_com_iface(v, 3)) return false;
        auto *box = new (std::nothrow) ComRefBox<tt::IInspectable>(v);
        if (!box) return false;
        v->AddRef();
        out = box;
        return true;
    }
    static void drop_stored(Stored &s) { if (s) { s->drop(); s = nullptr; } }
    static Stored clone_stored(const Stored &s) { if (s) s->retain(); return s; }
    static HRESULT copy_to_out(const Stored &s, Val *out)
    {
        Val p = s ? s->ptr : nullptr;
        if (p) p->AddRef();
        *out = p;
        return S_OK;
    }
};

struct StringMapTraits {
    using Val = HSTRING;
    using Stored = std::u16string;
    static constexpr bool is_property_set = false;
    static const GUID &iid_map() { return IID_IMap_HSTRING_HSTRING_; }
    static const GUID &iid_view() { return IID_IMapView_HSTRING_HSTRING_; }
    static const GUID &iid_obs() { return IID_IObservableMap_HSTRING_HSTRING_; }
    static const GUID &iid_iter_able() { return IID_IIterable_KVP_HSTRING_HSTRING_; }
    static const GUID &iid_iter() { return IID_IIterator_KVP_HSTRING_HSTRING_; }
    static const GUID &iid_kvp() { return IID_IKVP_HSTRING_HSTRING_; }
    static const char16_t *class_name() { return u"Windows.Foundation.Collections.StringMap"; }
    static bool store_from_in(Val v, Stored &out) { return read_hstring_u16(v, out); }
    static void drop_stored(Stored &s) { s.clear(); }
    static Stored clone_stored(const Stored &s) { return s; }
    static HRESULT copy_to_out(const Stored &s, Val *out) { return make_hstring_u16_out(s, out); }
};

template <class Traits>
class KeyValuePairSImpl final : public IKeyValuePair_S_<typename Traits::Val> {
    using Val = typename Traits::Val;
    using Stored = typename Traits::Stored;
    LONG refs_ = 1;
    std::u16string key_;
    Stored val_;
    ~KeyValuePairSImpl() { Traits::drop_stored(val_); }
public:
    KeyValuePairSImpl(std::u16string k, Stored v) : key_(std::move(k)), val_(std::move(v)) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == Traits::iid_kvp()) {
            AddRef(); *ppv = static_cast<IKeyValuePair_S_<Val> *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &Traits::iid_kvp() }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IKeyValuePair", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Key(HSTRING *k) override { return make_hstring_u16_out(key_, k); }
    HRESULT WINAPI get_Value(Val *v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return Traits::copy_to_out(val_, v); }
};

template <class Traits>
class ObservableStringMapImpl final : public IMap_S_<typename Traits::Val> {
    using Val = typename Traits::Val;
    using Stored = typename Traits::Stored;
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<std::u16string, Stored> items_;
    uint64_t version_ = 0;
    int64_t next_tok_ = 1;
    std::vector<std::pair<int64_t, ComRefBox<IMapChangedEventHandler_Raw_> *>> handlers_;

    class MapIterator final : public IIterator_KVP_S_<Val> {
        LONG refs_ = 1;
        ObservableStringMapImpl *parent_;
        uint64_t snap_ver_;
        std::vector<std::pair<std::u16string, Stored>> snap_;
        size_t idx_ = 0;
        ~MapIterator()
        {
            for (auto &kv : snap_) Traits::drop_stored(kv.second);
            parent_->Release();
        }
        bool changed() const { return __atomic_load_n(&parent_->version_, __ATOMIC_ACQUIRE) != snap_ver_; }
    public:
        MapIterator(ObservableStringMapImpl *p, uint64_t ver, std::vector<std::pair<std::u16string, Stored>> &&s)
            : parent_(p), snap_ver_(ver), snap_(std::move(s)) { parent_->AddRef(); }
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
        {
            if (!tt_probe_out_ptr(ppv)) return E_POINTER;
            GUID id;
            if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == Traits::iid_iter()) {
                AddRef(); *ppv = static_cast<IIterator_KVP_S_<Val> *>(this); return S_OK;
            }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &Traits::iid_iter() }); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IIterator", n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
        HRESULT WINAPI get_Current(IKeyValuePair_S_<Val> **cur) override
        {
            if (!tt_probe_out_ptr((void **)cur)) return E_POINTER;
            if (changed()) return E_CHANGED_STATE_;
            if (idx_ >= snap_.size()) return E_BOUNDS;
            Stored tmp = Traits::clone_stored(snap_[idx_].second);
            auto *kv = new (std::nothrow) KeyValuePairSImpl<Traits>(snap_[idx_].first, std::move(tmp));
            if (!kv) { Traits::drop_stored(tmp); return E_OUTOFMEMORY; }
            *cur = kv;
            return S_OK;
        }
        HRESULT WINAPI get_HasCurrent(uint8_t *has) override
        {
            if (!tt_probe_write_obj(has)) return E_POINTER;
            *has = idx_ < snap_.size() ? 1 : 0;
            return S_OK;
        }
        HRESULT WINAPI MoveNext(uint8_t *has) override
        {
            if (!tt_probe_write_obj(has)) return E_POINTER;
            *has = 0;
            if (changed()) return E_CHANGED_STATE_;
            if (idx_ < snap_.size()) idx_++;
            *has = idx_ < snap_.size() ? 1 : 0;
            return S_OK;
        }
        HRESULT WINAPI GetMany(uint32_t cap, IKeyValuePair_S_<Val> **items, uint32_t *actual) override
        {
            if (!tt_probe_write_obj(actual)) return E_POINTER;
            *actual = 0;
            if (cap > 0) {
                size_t bytes = 0;
                if (!items || !tt::checked_mul((size_t)cap, sizeof(void *), &bytes) || !tt_mem_writable(items, bytes))
                    return E_POINTER;
                memset(items, 0, bytes);
            }
            if (changed()) return E_CHANGED_STATE_;
            uint32_t n = 0;
            while (n < cap && idx_ < snap_.size()) {
                Stored tmp = Traits::clone_stored(snap_[idx_].second);
                auto *kv = new (std::nothrow) KeyValuePairSImpl<Traits>(snap_[idx_].first, std::move(tmp));
                if (!kv) {
                    Traits::drop_stored(tmp);
                    for (uint32_t j = 0; j < n; j++) { items[j]->Release(); items[j] = nullptr; }
                    return E_OUTOFMEMORY;
                }
                items[n++] = kv;
                idx_++;
            }
            *actual = n;
            return S_OK;
        }
    };

    class MapView final : public IMapView_S_<Val> {
        LONG refs_ = 1;
        ObservableStringMapImpl *parent_;
        uint64_t snap_ver_;
        struct IterableTearOff final : IIterable_KVP_S_<Val> {
            MapView *outer = nullptr;
            HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
            ULONG WINAPI AddRef() override { return outer->AddRef(); }
            ULONG WINAPI Release() override { return outer->Release(); }
            HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
            HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
            HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
            HRESULT WINAPI First(IIterator_KVP_S_<Val> **first) override
            {
                if (!tt_probe_out_ptr((void **)first)) return E_POINTER;
                if (outer->changed()) return E_CHANGED_STATE_;
                return outer->parent_->make_iterator(first);
            }
        } iter_;
        ~MapView() { parent_->Release(); }
        bool changed() const { return __atomic_load_n(&parent_->version_, __ATOMIC_ACQUIRE) != snap_ver_; }
    public:
        MapView(ObservableStringMapImpl *p, uint64_t ver) : parent_(p), snap_ver_(ver) { parent_->AddRef(); iter_.outer = this; }
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
        {
            if (!tt_probe_out_ptr(ppv)) return E_POINTER;
            GUID id;
            if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == Traits::iid_view()) {
                AddRef(); *ppv = static_cast<IMapView_S_<Val> *>(this); return S_OK;
            }
            if (id == Traits::iid_iter_able()) { AddRef(); *ppv = static_cast<IIterable_KVP_S_<Val> *>(&iter_); return S_OK; }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &Traits::iid_view(), &Traits::iid_iter_able() }); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Foundation.Collections.IMapView", n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
        HRESULT WINAPI Lookup(HSTRING key, Val *v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            if (changed()) return E_CHANGED_STATE_;
            return parent_->Lookup(key, v);
        }
        HRESULT WINAPI get_Size(uint32_t *sz) override
        {
            if (!tt_probe_write_obj(sz)) return E_POINTER;
            if (changed()) return E_CHANGED_STATE_;
            return parent_->get_Size(sz);
        }
        HRESULT WINAPI HasKey(HSTRING key, uint8_t *found) override
        {
            if (!tt_probe_write_obj(found)) return E_POINTER;
            if (changed()) return E_CHANGED_STATE_;
            return parent_->HasKey(key, found);
        }
        HRESULT WINAPI Split(IMapView_S_<Val> **first, IMapView_S_<Val> **second) override
        {
            if (!tt_probe_out_ptr((void **)first) || !tt_probe_out_ptr((void **)second)) return E_POINTER;
            if (changed()) return E_CHANGED_STATE_;
            return S_OK;
        }
    };

    struct PropSetTearOff final : IPropertySet_ {
        ObservableStringMapImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
    } ps_;

    struct ObsTearOff final : IObservableMap_S_<Val> {
        ObservableStringMapImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI add_MapChanged(IMapChangedEventHandler_Raw_ *handler, EventRegistrationToken *token) override
        {
            if (!tt_probe_write_obj(token)) return E_POINTER;
            token->value = 0;
            if (!handler || !tt_probe_com_iface(handler, 4)) return E_INVALIDARG;
            auto *box = new (std::nothrow) ComRefBox<IMapChangedEventHandler_Raw_>(handler);
            if (!box) return E_OUTOFMEMORY;
            handler->AddRef();
            {
                tt::ScopedLock l(outer->mu_);
                int64_t tok = outer->next_tok_++;
                outer->handlers_.push_back({ tok, box });
                token->value = tok;
            }
            return S_OK;
        }
        HRESULT WINAPI remove_MapChanged(EventRegistrationToken token) override
        {
            ComRefBox<IMapChangedEventHandler_Raw_> *drop = nullptr;
            {
                tt::ScopedLock l(outer->mu_);
                for (auto it = outer->handlers_.begin(); it != outer->handlers_.end(); ++it) {
                    if (it->first == token.value) { drop = it->second; outer->handlers_.erase(it); break; }
                }
            }
            if (drop) drop->drop();
            return S_OK;
        }
    } obs_;

    struct IterableTearOff final : IIterable_KVP_S_<Val> {
        ObservableStringMapImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI First(IIterator_KVP_S_<Val> **first) override { return outer->make_iterator(first); }
    } iter_;

    void fire_changed(int32_t change, const std::u16string &key)
    {
        std::vector<ComRefBox<IMapChangedEventHandler_Raw_> *> snap;
        {
            tt::ScopedLock l(mu_);
            if (handlers_.empty()) return;
            snap.reserve(handlers_.size());
            for (auto &kv : handlers_) {
                if (kv.second) { kv.second->retain(); snap.push_back(kv.second); }
            }
        }
        auto *args = new (std::nothrow) MapChangedEventArgsImpl(change, key);
        if (args) {
            for (auto *b : snap) {
                if (b->ptr) b->ptr->Invoke(static_cast<IObservableMap_S_<Val> *>(&obs_), args);
            }
            args->Release();
        }
        for (auto *b : snap) b->drop();
    }

    HRESULT make_iterator(IIterator_KVP_S_<Val> **first)
    {
        if (!tt_probe_out_ptr((void **)first)) return E_POINTER;
        std::vector<std::pair<std::u16string, Stored>> snap;
        uint64_t ver = 0;
        {
            tt::ScopedLock l(mu_);
            ver = __atomic_load_n(&version_, __ATOMIC_ACQUIRE);
            snap.reserve(items_.size());
            for (const auto &kv : items_) snap.push_back({ kv.first, Traits::clone_stored(kv.second) });
        }
        auto *it = new (std::nothrow) MapIterator(this, ver, std::move(snap));
        if (!it) {
            for (auto &kv : snap) Traits::drop_stored(kv.second);
            return E_OUTOFMEMORY;
        }
        *first = it;
        return S_OK;
    }

    ~ObservableStringMapImpl()
    {
        for (auto &kv : items_) Traits::drop_stored(kv.second);
        for (auto &kv : handlers_) if (kv.second) kv.second->drop();
        pthread_mutex_destroy(&mu_);
    }
public:
    ObservableStringMapImpl() { ps_.outer = this; obs_.outer = this; iter_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == Traits::iid_map()) {
            AddRef(); *ppv = static_cast<IMap_S_<Val> *>(this); return S_OK;
        }
        if (Traits::is_property_set && id == IID_IPropertySet_) {
            AddRef(); *ppv = static_cast<IPropertySet_ *>(&ps_); return S_OK;
        }
        if (id == Traits::iid_obs()) { AddRef(); *ppv = static_cast<IObservableMap_S_<Val> *>(&obs_); return S_OK; }
        if (id == Traits::iid_iter_able()) { AddRef(); *ppv = static_cast<IIterable_KVP_S_<Val> *>(&iter_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override
    {
        if (Traits::is_property_set)
            return winrt_iids_out(c, g, { &IID_IPropertySet_, &Traits::iid_obs(), &Traits::iid_map(), &Traits::iid_iter_able() });
        return winrt_iids_out(c, g, { &Traits::iid_map(), &Traits::iid_iter_able(), &Traits::iid_obs() });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(Traits::class_name(), n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }

    HRESULT WINAPI Lookup(HSTRING key, Val *value) override
    {
        if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
        std::u16string k;
        if (!read_hstring_u16(key, k)) return E_INVALIDARG;
        Stored found{};
        bool hit = false;
        {
            tt::ScopedLock l(mu_);
            auto it = items_.find(k);
            if (it != items_.end()) {
                found = Traits::clone_stored(it->second);
                hit = true;
            }
        }
        if (!hit) return E_BOUNDS;
        HRESULT hr = Traits::copy_to_out(found, value);
        Traits::drop_stored(found);
        return hr;
    }
    HRESULT WINAPI get_Size(uint32_t *size) override
    {
        if (!tt_probe_write_obj(size)) return E_POINTER;
        tt::ScopedLock l(mu_);
        *size = (uint32_t)items_.size();
        return S_OK;
    }
    HRESULT WINAPI HasKey(HSTRING key, uint8_t *found) override
    {
        if (!tt_probe_write_obj(found)) return E_POINTER;
        *found = 0;
        std::u16string k;
        if (!read_hstring_u16(key, k)) return E_INVALIDARG;
        tt::ScopedLock l(mu_);
        *found = items_.find(k) != items_.end() ? 1 : 0;
        return S_OK;
    }
    HRESULT WINAPI GetView(IMapView_S_<Val> **view) override
    {
        if (!tt_probe_out_ptr((void **)view)) return E_POINTER;
        uint64_t ver = 0;
        {
            tt::ScopedLock l(mu_);
            ver = __atomic_load_n(&version_, __ATOMIC_ACQUIRE);
        }
        auto *v = new (std::nothrow) MapView(this, ver);
        if (!v) return E_OUTOFMEMORY;
        *view = v;
        return S_OK;
    }
    HRESULT WINAPI Insert(HSTRING key, Val value, uint8_t *replaced) override
    {
        if (!tt_probe_write_obj(replaced)) return E_POINTER;
        *replaced = 0;
        std::u16string k;
        if (!read_hstring_u16(key, k)) return E_INVALIDARG;
        Stored st{};
        if (!Traits::store_from_in(value, st)) return E_INVALIDARG;
        bool was_rep = false;
        bool oom = false;
        Stored old{};
        bool had_old = false;
        {
            tt::ScopedLock l(mu_);
            auto it = items_.find(k);
            if (it != items_.end()) {
                was_rep = true;
                old = std::move(it->second);
                had_old = true;
                it->second = std::move(st);
            } else if (items_.size() >= kMaxCollectionItems) {
                oom = true;
            } else {
                items_.emplace(k, std::move(st));
            }
            if (!oom) __atomic_add_fetch(&version_, 1, __ATOMIC_ACQ_REL);
        }
        if (oom) {
            Traits::drop_stored(st);
            return E_OUTOFMEMORY;
        }
        if (had_old) Traits::drop_stored(old);
        *replaced = was_rep ? 1 : 0;
        fire_changed(was_rep ? 3 /* ItemChanged */ : 1 /* ItemInserted */, k);
        return S_OK;
    }
    HRESULT WINAPI Remove(HSTRING key) override
    {
        std::u16string k;
        if (!read_hstring_u16(key, k)) return E_INVALIDARG;
        Stored old{};
        {
            tt::ScopedLock l(mu_);
            auto it = items_.find(k);
            if (it == items_.end()) return E_BOUNDS;
            old = std::move(it->second);
            items_.erase(it);
            __atomic_add_fetch(&version_, 1, __ATOMIC_ACQ_REL);
        }
        Traits::drop_stored(old);
        fire_changed(2 /* ItemRemoved */, k);
        return S_OK;
    }
    HRESULT WINAPI Clear() override
    {
        std::vector<Stored> drops;
        {
            tt::ScopedLock l(mu_);
            if (items_.empty()) return S_OK;
            drops.reserve(items_.size());
            for (auto &kv : items_) drops.push_back(std::move(kv.second));
            items_.clear();
            __atomic_add_fetch(&version_, 1, __ATOMIC_ACQ_REL);
        }
        for (auto &d : drops) Traits::drop_stored(d);
        fire_changed(0 /* Reset */, std::u16string());
        return S_OK;
    }
};

template <class Traits>
class ObservableStringMapFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    ~ObservableStringMapFactory() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IActivationFactory) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        auto *m = new (std::nothrow) ObservableStringMapImpl<Traits>();
        if (!m) return E_OUTOFMEMORY;
        *out = m;
        return S_OK;
    }
};

using PropertySetFactoryImpl = ObservableStringMapFactory<PropertySetTraits>;
using StringMapFactoryImpl   = ObservableStringMapFactory<StringMapTraits>;

/* ============================================================================
 * 20e. Windows.Storage.Streams.DataReader
 * ============================================================================ */

TT_GUID(IID_IInputStream_mem_,             0x905a0fe2, 0xbc53, 0x11df, 0x8c,0x49, 0x00,0x1e,0x4f,0xc6,0x86,0xda);
TT_GUID(IID_IDataReader_,                  0xe2b50029, 0xb4c1, 0x4314, 0xa4,0xb8, 0xfb,0x81,0x3a,0x2f,0x27,0x5e);
TT_GUID(IID_IDataReaderFactory_,           0xd7527847, 0x57da, 0x4e15, 0x91,0x4c, 0x06,0x80,0x66,0x99,0xa0,0x98);
TT_GUID(IID_IDataReaderStatics_,           0x11fcbfc8, 0xf93a, 0x471b, 0xb1,0x21, 0xf3,0x79,0xe3,0x49,0x31,0x3c);

template <class T, class P>
struct IAsyncOpWithProgCompletedHandler_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(tt::IInspectable *op, int32_t status) = 0;
};

template <class T, class P>
struct IAsyncOperationWithProgress_ : tt::IInspectable {
    virtual HRESULT WINAPI put_Progress(tt::IUnknown *handler) = 0;
    virtual HRESULT WINAPI get_Progress(tt::IUnknown **handler) = 0;
    virtual HRESULT WINAPI put_Completed(IAsyncOpWithProgCompletedHandler_<T, P> *handler) = 0;
    virtual HRESULT WINAPI get_Completed(IAsyncOpWithProgCompletedHandler_<T, P> **handler) = 0;
    virtual HRESULT WINAPI GetResults(T *results) = 0;
};

struct IInputStream_mem_ : tt::IInspectable {
    virtual HRESULT WINAPI ReadAsync(IBuffer_ *buffer, uint32_t count, int32_t options,
                                     IAsyncOperationWithProgress_<IBuffer_ *, uint32_t> **operation) = 0;
};

struct IDataReader_ : tt::IInspectable {
    virtual HRESULT WINAPI get_UnconsumedBufferLength(uint32_t *value) = 0;
    virtual HRESULT WINAPI get_UnicodeEncoding(int32_t *value) = 0;
    virtual HRESULT WINAPI put_UnicodeEncoding(int32_t value) = 0;
    virtual HRESULT WINAPI get_ByteOrder(int32_t *value) = 0;
    virtual HRESULT WINAPI put_ByteOrder(int32_t value) = 0;
    virtual HRESULT WINAPI get_InputStreamOptions(int32_t *value) = 0;
    virtual HRESULT WINAPI put_InputStreamOptions(int32_t value) = 0;
    virtual HRESULT WINAPI ReadByte(uint8_t *value) = 0;
    virtual HRESULT WINAPI ReadBytes(uint32_t valueSize, uint8_t *value) = 0;
    virtual HRESULT WINAPI ReadBuffer(uint32_t length, IBuffer_ **buffer) = 0;
    virtual HRESULT WINAPI ReadBoolean(uint8_t *value) = 0;
    virtual HRESULT WINAPI ReadGuid(GUID *value) = 0;
    virtual HRESULT WINAPI ReadInt16(int16_t *value) = 0;
    virtual HRESULT WINAPI ReadInt32(int32_t *value) = 0;
    virtual HRESULT WINAPI ReadInt64(int64_t *value) = 0;
    virtual HRESULT WINAPI ReadUInt16(uint16_t *value) = 0;
    virtual HRESULT WINAPI ReadUInt32(uint32_t *value) = 0;
    virtual HRESULT WINAPI ReadUInt64(uint64_t *value) = 0;
    virtual HRESULT WINAPI ReadSingle(float *value) = 0;
    virtual HRESULT WINAPI ReadDouble(double *value) = 0;
    virtual HRESULT WINAPI ReadString(uint32_t codeUnitCount, HSTRING *value) = 0;
    virtual HRESULT WINAPI ReadDateTime(WinRtDateTime *value) = 0;
    virtual HRESULT WINAPI ReadTimeSpan(WinRtTimeSpan *value) = 0;
    virtual HRESULT WINAPI LoadAsync(uint32_t count, IAsyncOperation_<uint32_t> **operation) = 0;
    virtual HRESULT WINAPI DetachBuffer(IBuffer_ **buffer) = 0;
    virtual HRESULT WINAPI DetachStream(tt::IInspectable **inputStream) = 0;
};
struct IDataReaderFactory_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateDataReader(tt::IInspectable *inputStream, IDataReader_ **dataReader) = 0;
};
struct IDataReaderStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI FromBuffer(IBuffer_ *buffer, IDataReader_ **dataReader) = 0;
};

class DataReaderImpl final : public IDataReader_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<uint8_t> buf_;
    size_t pos_ = 0;
    int32_t unicode_encoding_ = 0;
    int32_t byte_order_ = 1; /* BigEndian default */
    int32_t input_options_ = 0;
    AgileComPtr<tt::IInspectable> stream_;
    bool closed_ = false;
    struct ClosableTearOff final : IClosable_ {
        DataReaderImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Close() override
        {
            {
                tt::ScopedLock l(outer->mu_);
                outer->closed_ = true;
                outer->buf_.clear();
                outer->pos_ = 0;
            }
            close_and_release_stream(outer->stream_.detach());
            return S_OK;
        }
    } closable_;
    bool take_bytes_locked(size_t n, uint8_t *out)
    {
        if (buf_.size() - pos_ < n) return false;
        if (n > 0) memcpy(out, buf_.data() + pos_, n);
        pos_ += n;
        if (pos_ == buf_.size()) { buf_.clear(); pos_ = 0; }
        return true;
    }
    uint16_t decode_u16_locked(const uint8_t *b) const
    {
        return byte_order_ == 1 ? (uint16_t)(((uint16_t)b[0] << 8) | b[1]) : (uint16_t)(((uint16_t)b[1] << 8) | b[0]);
    }
    uint32_t decode_u32_locked(const uint8_t *b) const
    {
        return byte_order_ == 1
            ? (((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3])
            : (((uint32_t)b[3] << 24) | ((uint32_t)b[2] << 16) | ((uint32_t)b[1] << 8) | b[0]);
    }
    uint64_t decode_u64_locked(const uint8_t *b) const
    {
        uint64_t v = 0;
        if (byte_order_ == 1) { for (int i = 0; i < 8; i++) v = (v << 8) | b[i]; }
        else { for (int i = 7; i >= 0; i--) v = (v << 8) | b[i]; }
        return v;
    }
    ~DataReaderImpl()
    {
        close_and_release_stream(stream_.detach());
        pthread_mutex_destroy(&mu_);
    }
public:
    explicit DataReaderImpl(tt::IInspectable *stream = nullptr)
    {
        if (stream) stream_.set(stream);
        closable_.outer = this;
    }
    explicit DataReaderImpl(std::vector<uint8_t> init_bytes) : buf_(std::move(init_bytes)) { closable_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IDataReader_) {
            AddRef(); *ppv = static_cast<IDataReader_ *>(this); return S_OK;
        }
        if (id == IID_IClosable_) { AddRef(); *ppv = static_cast<IClosable_ *>(&closable_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IDataReader_, &IID_IClosable_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Storage.Streams.DataReader", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }

    HRESULT WINAPI get_UnconsumedBufferLength(uint32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; *v = (uint32_t)(buf_.size() - pos_); return S_OK; }
    HRESULT WINAPI get_UnicodeEncoding(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; *v = unicode_encoding_; return S_OK; }
    HRESULT WINAPI put_UnicodeEncoding(int32_t v) override { tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; unicode_encoding_ = v; return S_OK; }
    HRESULT WINAPI get_ByteOrder(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; *v = byte_order_; return S_OK; }
    HRESULT WINAPI put_ByteOrder(int32_t v) override { tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; byte_order_ = v; return S_OK; }
    HRESULT WINAPI get_InputStreamOptions(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; *v = input_options_; return S_OK; }
    HRESULT WINAPI put_InputStreamOptions(int32_t v) override { tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; input_options_ = v; return S_OK; }

    HRESULT WINAPI ReadByte(uint8_t *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        return take_bytes_locked(1, v) ? S_OK : E_BOUNDS;
    }
    HRESULT WINAPI ReadBytes(uint32_t sz, uint8_t *v) override
    {
        if (sz > 0 && (!v || !tt_mem_writable(v, sz))) return E_POINTER;
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        return take_bytes_locked(sz, v) ? S_OK : E_BOUNDS;
    }
    HRESULT WINAPI ReadBuffer(uint32_t len, IBuffer_ **buffer) override
    {
        if (!tt_probe_out_ptr((void **)buffer)) return E_POINTER;
        std::vector<uint8_t> tmp;
        {
            tt::ScopedLock l(mu_);
            if (closed_) return RO_E_CLOSED_;
            if (buf_.size() - pos_ < len) return E_BOUNDS;
            tmp.assign(buf_.begin() + pos_, buf_.begin() + pos_ + len);
            pos_ += len;
            if (pos_ == buf_.size()) { buf_.clear(); pos_ = 0; }
        }
        auto *b = BufferImpl::make(tmp);
        if (!b) return E_OUTOFMEMORY;
        *buffer = b;
        return S_OK;
    }
    HRESULT WINAPI ReadBoolean(uint8_t *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        uint8_t b = 0;
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        if (!take_bytes_locked(1, &b)) return E_BOUNDS;
        *v = b ? 1 : 0;
        return S_OK;
    }
    HRESULT WINAPI ReadGuid(GUID *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        uint8_t b[16];
        tt::ScopedLock l(mu_);
        if (closed_) return RO_E_CLOSED_;
        if (!take_bytes_locked(16, b)) return E_BOUNDS;
        v->d1 = decode_u32_locked(b);
        v->d2 = decode_u16_locked(b + 4);
        v->d3 = decode_u16_locked(b + 6);
        memcpy(v->d4, b + 8, 8);
        return S_OK;
    }
    HRESULT WINAPI ReadInt16(int16_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; uint8_t b[2]; tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; if (!take_bytes_locked(2, b)) return E_BOUNDS; *v = (int16_t)decode_u16_locked(b); return S_OK; }
    HRESULT WINAPI ReadInt32(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; uint8_t b[4]; tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; if (!take_bytes_locked(4, b)) return E_BOUNDS; *v = (int32_t)decode_u32_locked(b); return S_OK; }
    HRESULT WINAPI ReadInt64(int64_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; uint8_t b[8]; tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; if (!take_bytes_locked(8, b)) return E_BOUNDS; *v = (int64_t)decode_u64_locked(b); return S_OK; }
    HRESULT WINAPI ReadUInt16(uint16_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; uint8_t b[2]; tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; if (!take_bytes_locked(2, b)) return E_BOUNDS; *v = decode_u16_locked(b); return S_OK; }
    HRESULT WINAPI ReadUInt32(uint32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; uint8_t b[4]; tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; if (!take_bytes_locked(4, b)) return E_BOUNDS; *v = decode_u32_locked(b); return S_OK; }
    HRESULT WINAPI ReadUInt64(uint64_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; uint8_t b[8]; tt::ScopedLock l(mu_); if (closed_) return RO_E_CLOSED_; if (!take_bytes_locked(8, b)) return E_BOUNDS; *v = decode_u64_locked(b); return S_OK; }
    HRESULT WINAPI ReadSingle(float *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        uint32_t bits = 0;
        HRESULT hr = ReadUInt32(&bits);
        if (hr < 0) return hr;
        memcpy(v, &bits, sizeof(bits));
        return S_OK;
    }
    HRESULT WINAPI ReadDouble(double *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        uint64_t bits = 0;
        HRESULT hr = ReadUInt64(&bits);
        if (hr < 0) return hr;
        memcpy(v, &bits, sizeof(bits));
        return S_OK;
    }
    HRESULT WINAPI ReadString(uint32_t cu, HSTRING *v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        std::u16string out;
        {
            tt::ScopedLock l(mu_);
            if (closed_) return RO_E_CLOSED_;
            if (unicode_encoding_ == 1 || unicode_encoding_ == 2) {
                size_t nb = 0;
                if (!tt::checked_mul((size_t)cu, (size_t)2, &nb) || buf_.size() - pos_ < nb) return E_BOUNDS;
                out.reserve(cu);
                for (uint32_t i = 0; i < cu; i++) {
                    uint8_t b0 = buf_[pos_ + i * 2], b1 = buf_[pos_ + i * 2 + 1];
                    out.push_back(unicode_encoding_ == 2 ? (char16_t)(((uint16_t)b0 << 8) | b1)
                                                         : (char16_t)(((uint16_t)b1 << 8) | b0));
                }
                pos_ += nb;
            } else {
                if (buf_.size() - pos_ < cu) return E_BOUNDS;
                std::string s((const char *)buf_.data() + pos_, cu);
                pos_ += cu;
                out = tt_utf8_to_u16((const uint8_t *)s.data(), s.size());
            }
            if (pos_ == buf_.size()) { buf_.clear(); pos_ = 0; }
        }
        return make_hstring_u16_out(out, v);
    }
    HRESULT WINAPI ReadDateTime(WinRtDateTime *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; return ReadInt64(&v->UniversalTime); }
    HRESULT WINAPI ReadTimeSpan(WinRtTimeSpan *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; return ReadInt64(&v->Duration); }
    HRESULT WINAPI LoadAsync(uint32_t count, IAsyncOperation_<uint32_t> **operation) override
    {
        if (!tt_probe_out_ptr((void **)operation)) return E_POINTER;
        tt::IInspectable *stm = stream_.get();
        if (!stm) {
            tt::ScopedLock l(mu_);
            return closed_ ? RO_E_CLOSED_ : (HRESULT)0x800710DD;
        }
        int32_t opts = 0;
        bool is_closed = false;
        {
            tt::ScopedLock l(mu_);
            is_closed = closed_;
            opts = input_options_;
        }
        if (is_closed) { stm->Release(); return RO_E_CLOSED_; }
        if (count > kMaxWinRtBytes) { stm->Release(); return E_OUTOFMEMORY; }
        IInputStream_mem_ *is = nullptr;
        HRESULT hr = stm->QueryInterface(IID_IInputStream_mem_, (void **)&is);
        stm->Release();
        if (hr < 0 || !is) return hr < 0 ? hr : E_NOINTERFACE;
        auto *tmp_buf = BufferImpl::make(count, nullptr, 0);
        if (!tmp_buf) { is->Release(); return E_OUTOFMEMORY; }
        IAsyncOperationWithProgress_<IBuffer_ *, uint32_t> *rop = nullptr;
        hr = is->ReadAsync(tmp_buf, count, opts, &rop);
        is->Release();
        uint32_t nread = 0;
        if (hr >= 0 && rop) {
            IBuffer_ *res_buf = nullptr;
            HRESULT ghr = rop->GetResults(&res_buf);
            rop->Release();
            if (ghr < 0) { hr = ghr; }
            else if (res_buf) {
                std::vector<uint8_t> got;
                if (read_ibuffer_bytes(res_buf, got) >= 0) {
                    nread = (uint32_t)got.size();
                    tt::ScopedLock l(mu_);
                    if (closed_) {
                        hr = RO_E_CLOSED_;
                    } else if (!got.empty()) {
                        size_t rem = buf_.size() - pos_;
                        size_t total = 0;
                        if (!tt::checked_add(rem, got.size(), &total) || total > kMaxWinRtBytes) {
                            hr = E_OUTOFMEMORY;
                        } else {
                            if (pos_ > 0) {
                                buf_.erase(buf_.begin(), buf_.begin() + pos_);
                                pos_ = 0;
                            }
                            buf_.insert(buf_.end(), got.begin(), got.end());
                        }
                    }
                }
                res_buf->Release();
            }
        }
        tmp_buf->Release();
        auto *op = new (std::nothrow) CompletedAsyncOp<uint32_t>(IID_IAsyncOp_UINT32, hr >= 0 ? nread : 0u, hr);
        if (!op) return E_OUTOFMEMORY;
        *operation = op;
        return S_OK;
    }
    HRESULT WINAPI DetachBuffer(IBuffer_ **buffer) override
    {
        if (!tt_probe_out_ptr((void **)buffer)) return E_POINTER;
        std::vector<uint8_t> rem;
        {
            tt::ScopedLock l(mu_);
            if (closed_) return RO_E_CLOSED_;
            if (pos_ < buf_.size()) rem.assign(buf_.begin() + pos_, buf_.end());
            buf_.clear();
            pos_ = 0;
        }
        auto *b = BufferImpl::make(rem);
        if (!b) return E_OUTOFMEMORY;
        *buffer = b;
        return S_OK;
    }
    HRESULT WINAPI DetachStream(tt::IInspectable **inputStream) override
    {
        if (!tt_probe_out_ptr((void **)inputStream)) return E_POINTER;
        {
            tt::ScopedLock l(mu_);
            if (closed_) return RO_E_CLOSED_;
        }
        *inputStream = stream_.detach();
        return S_OK;
    }
};

class DataReaderFactoryImpl final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct FactoryTearOff final : IDataReaderFactory_ {
        DataReaderFactoryImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CreateDataReader(tt::IInspectable *stream, IDataReader_ **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
            if (!stream || !tt_probe_com_iface(stream, 3)) return E_INVALIDARG;
            auto *r = new (std::nothrow) DataReaderImpl(stream);
            if (!r) return E_OUTOFMEMORY;
            *out = r;
            return S_OK;
        }
    } factory_;
    struct StaticsTearOff final : IDataReaderStatics_ {
        DataReaderFactoryImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI FromBuffer(IBuffer_ *buffer, IDataReader_ **out) override
        {
            if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
            std::vector<uint8_t> tmp;
            HRESULT hr = read_ibuffer_bytes(buffer, tmp);
            if (hr < 0) return hr;
            auto *r = new (std::nothrow) DataReaderImpl(std::move(tmp));
            if (!r) return E_OUTOFMEMORY;
            *out = r;
            return S_OK;
        }
    } statics_;
public:
    DataReaderFactoryImpl() { factory_.outer = this; statics_.outer = this; }
    ~DataReaderFactoryImpl() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IDataReaderFactory_) { AddRef(); *ppv = static_cast<IDataReaderFactory_ *>(&factory_); return S_OK; }
        if (id == IID_IDataReaderStatics_) { AddRef(); *ppv = static_cast<IDataReaderStatics_ *>(&statics_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IDataReaderFactory_, &IID_IDataReaderStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **o) override { if (tt_probe_out_ptr((void **)o)) *o = nullptr; return E_NOTIMPL; }
};

/* ============================================================================
 * 20f. Windows.Globalization.Calendar, CalendarIdentifiers & ClockIdentifiers
 * ============================================================================ */

TT_GUID(IID_ICalendar_,                  0xca30221d, 0x86d9, 0x40fb, 0xa2,0x6b, 0xd4,0x4e,0xb7,0xcf,0x08,0xea);
TT_GUID(IID_ICalendarFactory_,           0x83f58412, 0xe56b, 0x4c75, 0xa6,0x6e, 0x0f,0x63,0xd5,0x77,0x58,0xa6);
TT_GUID(IID_ICalendarIdentifiersStatics_,0x80653f68, 0x2cb2, 0x4c1f, 0xb5,0x90, 0xf0,0xf5,0x2b,0xf4,0xfd,0x1a);
TT_GUID(IID_IClockIdentifiersStatics_,   0x523805bb, 0x12ec, 0x4f83, 0xbc,0x31, 0xb1,0xb4,0x37,0x6b,0x08,0x08);

struct ICalendarIdentifiersStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Gregorian(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Hebrew(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Hijri(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Japanese(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Julian(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Korean(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Taiwan(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_Thai(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_UmAlQura(HSTRING *v) = 0;
};
struct IClockIdentifiersStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_TwelveHour(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_TwentyFourHour(HSTRING *v) = 0;
};

struct ICalendar_ : tt::IInspectable {
    virtual HRESULT WINAPI Clone(ICalendar_ **value) = 0;
    virtual HRESULT WINAPI SetToMin() = 0;
    virtual HRESULT WINAPI SetToMax() = 0;
    virtual HRESULT WINAPI get_Languages(IVectorView_<HSTRING> **value) = 0;
    virtual HRESULT WINAPI get_NumeralSystem(HSTRING *value) = 0;
    virtual HRESULT WINAPI put_NumeralSystem(HSTRING value) = 0;
    virtual HRESULT WINAPI GetCalendarSystem(HSTRING *value) = 0;
    virtual HRESULT WINAPI ChangeCalendarSystem(HSTRING value) = 0;
    virtual HRESULT WINAPI GetClock(HSTRING *value) = 0;
    virtual HRESULT WINAPI ChangeClock(HSTRING value) = 0;
    virtual HRESULT WINAPI GetDateTime(WinRtDateTime *result) = 0;
    virtual HRESULT WINAPI SetDateTime(WinRtDateTime value) = 0;
    virtual HRESULT WINAPI SetToNow() = 0;
};

struct ICalendarFactory_ : tt::IInspectable {
    virtual HRESULT WINAPI CreateCalendarDefaultCalendarAndClock(IIterable_<HSTRING> *languages, ICalendar_ **result) = 0;
    virtual HRESULT WINAPI CreateCalendar(IIterable_<HSTRING> *languages, HSTRING calendar, HSTRING clock, ICalendar_ **result) = 0;
};

class CalendarImpl final : public ICalendar_ {
    LONG refs_ = 1;
    std::vector<std::u16string> langs_;
    std::u16string cal_sys_, clock_, numeral_ = u"Latn";
    WinRtDateTime dt_ = { 0 };
    ~CalendarImpl() = default;
public:
    CalendarImpl(std::vector<std::u16string> langs, std::u16string cal, std::u16string clk)
        : langs_(std::move(langs)), cal_sys_(std::move(cal)), clock_(std::move(clk))
    {
        if (langs_.empty()) langs_.push_back(u"en-US");
        if (cal_sys_.empty()) cal_sys_ = u"GregorianCalendar";
        if (clock_.empty()) clock_ = u"12HourClock";
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_ICalendar_) {
            AddRef(); *ppv = static_cast<ICalendar_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ICalendar_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Globalization.Calendar", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI Clone(ICalendar_ **value) override
    {
        if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
        auto *c = new (std::nothrow) CalendarImpl(langs_, cal_sys_, clock_);
        if (!c) return E_OUTOFMEMORY;
        c->numeral_ = numeral_;
        c->dt_ = dt_;
        *value = c;
        return S_OK;
    }
    HRESULT WINAPI SetToMin() override { dt_.UniversalTime = 0; return S_OK; }
    HRESULT WINAPI SetToMax() override { dt_.UniversalTime = INT64_MAX; return S_OK; }
    HRESULT WINAPI get_Languages(IVectorView_<HSTRING> **value) override
    {
        if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
        auto *v = new (std::nothrow) StringVectorView(langs_);
        if (!v) return E_OUTOFMEMORY;
        *value = v;
        return S_OK;
    }
    HRESULT WINAPI get_NumeralSystem(HSTRING *v) override { return make_hstring_u16_out(numeral_, v); }
    HRESULT WINAPI put_NumeralSystem(HSTRING v) override
    {
        std::u16string s;
        if (!read_hstring_u16(v, s)) return E_INVALIDARG;
        numeral_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI GetCalendarSystem(HSTRING *v) override { return make_hstring_u16_out(cal_sys_, v); }
    HRESULT WINAPI ChangeCalendarSystem(HSTRING v) override
    {
        std::u16string s;
        if (!read_hstring_u16(v, s)) return E_INVALIDARG;
        cal_sys_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI GetClock(HSTRING *v) override { return make_hstring_u16_out(clock_, v); }
    HRESULT WINAPI ChangeClock(HSTRING v) override
    {
        std::u16string s;
        if (!read_hstring_u16(v, s)) return E_INVALIDARG;
        clock_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI GetDateTime(WinRtDateTime *r) override { if (!tt_probe_write_obj(r)) return E_POINTER; *r = dt_; return S_OK; }
    HRESULT WINAPI SetDateTime(WinRtDateTime v) override { dt_ = v; return S_OK; }
    HRESULT WINAPI SetToNow() override { return S_OK; }
};

class CalendarFactoryImpl final : public tt::IActivationFactory {
    LONG refs_ = 1;
    static HRESULT collect_langs(IIterable_<HSTRING> *languages, std::vector<std::u16string> &out)
    {
        if (!languages) return E_INVALIDARG;
        if (!tt_probe_com_iface(languages, 7)) return E_INVALIDARG;
        IIterator_<HSTRING> *it = nullptr;
        HRESULT hr = languages->First(&it);
        if (hr < 0 || !it) return hr < 0 ? hr : E_INVALIDARG;
        uint8_t has = 0;
        hr = it->get_HasCurrent(&has);
        while (hr >= 0 && has && out.size() < 64) {
            HSTRING cur = nullptr;
            hr = it->get_Current(&cur);
            if (hr < 0) break;
            std::u16string s;
            if (cur) { read_hstring_u16(cur, s); tt_hstring_delete(cur); }
            if (!s.empty()) out.push_back(std::move(s));
            has = 0;
            hr = it->MoveNext(&has);
        }
        it->Release();
        return hr < 0 ? hr : S_OK;
    }
    struct FactoryTearOff final : ICalendarFactory_ {
        CalendarFactoryImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI CreateCalendarDefaultCalendarAndClock(IIterable_<HSTRING> *languages, ICalendar_ **result) override
        {
            if (!tt_probe_out_ptr((void **)result)) return E_POINTER;
            std::vector<std::u16string> langs;
            HRESULT hr = collect_langs(languages, langs);
            if (hr < 0) return hr;
            auto *c = new (std::nothrow) CalendarImpl(std::move(langs), u"GregorianCalendar", u"12HourClock");
            if (!c) return E_OUTOFMEMORY;
            *result = c;
            return S_OK;
        }
        HRESULT WINAPI CreateCalendar(IIterable_<HSTRING> *languages, HSTRING calendar, HSTRING clock, ICalendar_ **result) override
        {
            if (!tt_probe_out_ptr((void **)result)) return E_POINTER;
            std::vector<std::u16string> langs;
            HRESULT hr = collect_langs(languages, langs);
            if (hr < 0) return hr;
            std::u16string cal, clk;
            if (!read_hstring_u16(calendar, cal) || !read_hstring_u16(clock, clk)) return E_INVALIDARG;
            auto *c = new (std::nothrow) CalendarImpl(std::move(langs), std::move(cal), std::move(clk));
            if (!c) return E_OUTOFMEMORY;
            *result = c;
            return S_OK;
        }
    } factory_;
public:
    CalendarFactoryImpl() { factory_.outer = this; }
    ~CalendarFactoryImpl() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ICalendarFactory_) { AddRef(); *ppv = static_cast<ICalendarFactory_ *>(&factory_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ICalendarFactory_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        auto *c = new (std::nothrow) CalendarImpl({ u"en-US" }, u"GregorianCalendar", u"12HourClock");
        if (!c) return E_OUTOFMEMORY;
        *out = c;
        return S_OK;
    }
};

class CalendarIdentifiersFactoryImpl final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct StaticsTearOff final : ICalendarIdentifiersStatics_ {
        CalendarIdentifiersFactoryImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_Gregorian(HSTRING *v) override { return make_hstring_out(u"GregorianCalendar", v); }
        HRESULT WINAPI get_Hebrew(HSTRING *v) override { return make_hstring_out(u"HebrewCalendar", v); }
        HRESULT WINAPI get_Hijri(HSTRING *v) override { return make_hstring_out(u"HijriCalendar", v); }
        HRESULT WINAPI get_Japanese(HSTRING *v) override { return make_hstring_out(u"JapaneseCalendar", v); }
        HRESULT WINAPI get_Julian(HSTRING *v) override { return make_hstring_out(u"JulianCalendar", v); }
        HRESULT WINAPI get_Korean(HSTRING *v) override { return make_hstring_out(u"KoreanCalendar", v); }
        HRESULT WINAPI get_Taiwan(HSTRING *v) override { return make_hstring_out(u"TaiwanCalendar", v); }
        HRESULT WINAPI get_Thai(HSTRING *v) override { return make_hstring_out(u"ThaiCalendar", v); }
        HRESULT WINAPI get_UmAlQura(HSTRING *v) override { return make_hstring_out(u"UmAlQuraCalendar", v); }
    } statics_;
public:
    CalendarIdentifiersFactoryImpl() { statics_.outer = this; }
    ~CalendarIdentifiersFactoryImpl() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_ICalendarIdentifiersStatics_) { AddRef(); *ppv = static_cast<ICalendarIdentifiersStatics_ *>(&statics_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ICalendarIdentifiersStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **o) override { if (tt_probe_out_ptr((void **)o)) *o = nullptr; return E_NOTIMPL; }
};

class ClockIdentifiersFactoryImpl final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct StaticsTearOff final : IClockIdentifiersStatics_ {
        ClockIdentifiersFactoryImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_TwelveHour(HSTRING *v) override { return make_hstring_out(u"12HourClock", v); }
        HRESULT WINAPI get_TwentyFourHour(HSTRING *v) override { return make_hstring_out(u"24HourClock", v); }
    } statics_;
public:
    ClockIdentifiersFactoryImpl() { statics_.outer = this; }
    ~ClockIdentifiersFactoryImpl() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IClockIdentifiersStatics_) { AddRef(); *ppv = static_cast<IClockIdentifiersStatics_ *>(&statics_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IClockIdentifiersStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **o) override { if (tt_probe_out_ptr((void **)o)) *o = nullptr; return E_NOTIMPL; }
};

/* ============================================================================
 * 20g. Windows.Data.Xml.Dom.XmlDocument
 * ============================================================================ */

TT_GUID(IID_IXmlDocument_dom_,       0xf7f3a506, 0x1e87, 0x42d6, 0xbc,0xfb, 0xb8,0xc8,0x09,0xfa,0x54,0x94);
TT_GUID(IID_IXmlDocumentIO_dom_,     0x6cd0e74e, 0xee65, 0x4489, 0x9e,0xbf, 0xca,0x43,0xe8,0x7b,0xa6,0x37);
TT_GUID(IID_IXmlNode_dom_,           0x1c741d59, 0x2122, 0x47d5, 0xa8,0x56, 0x83,0xf3,0xd4,0x21,0x48,0x75);
TT_GUID(IID_IXmlNodeSerializer_dom_, 0x5cc5b382, 0xe6dd, 0x4991, 0xab,0xef, 0x06,0xd8,0xd2,0xe7,0xbd,0x0c);
TT_GUID(IID_IXmlElement_dom_,        0x2dfb8a1f, 0x6b10, 0x4ef8, 0x9f,0x83, 0xef,0xcc,0xe8,0xfa,0xec,0x37);

struct IXmlNodeSerializer_dom_ : tt::IInspectable {
    virtual HRESULT WINAPI GetXml(HSTRING *outer_xml) = 0;
    virtual HRESULT WINAPI get_InnerText(HSTRING *value) = 0;
    virtual HRESULT WINAPI put_InnerText(HSTRING value) = 0;
};
struct IXmlNode_dom_ : tt::IInspectable {
    virtual HRESULT WINAPI get_NodeValue(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI put_NodeValue(tt::IInspectable *value) = 0;
    virtual HRESULT WINAPI get_NodeType(int32_t *value) = 0;
    virtual HRESULT WINAPI get_NodeName(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_ParentNode(IXmlNode_dom_ **value) = 0;
    virtual HRESULT WINAPI get_ChildNodes(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI get_FirstChild(IXmlNode_dom_ **value) = 0;
    virtual HRESULT WINAPI get_LastChild(IXmlNode_dom_ **value) = 0;
    virtual HRESULT WINAPI get_PreviousSibling(IXmlNode_dom_ **value) = 0;
    virtual HRESULT WINAPI get_NextSibling(IXmlNode_dom_ **value) = 0;
    virtual HRESULT WINAPI get_Attributes(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI HasChildNodes(uint8_t *value) = 0;
    virtual HRESULT WINAPI get_OwnerDocument(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI InsertBefore(IXmlNode_dom_ *n, IXmlNode_dom_ *ref, IXmlNode_dom_ **out) = 0;
    virtual HRESULT WINAPI ReplaceChild(IXmlNode_dom_ *n, IXmlNode_dom_ *old, IXmlNode_dom_ **out) = 0;
    virtual HRESULT WINAPI RemoveChild(IXmlNode_dom_ *c, IXmlNode_dom_ **out) = 0;
    virtual HRESULT WINAPI AppendChild(IXmlNode_dom_ *n, IXmlNode_dom_ **out) = 0;
    virtual HRESULT WINAPI CloneNode(uint8_t deep, IXmlNode_dom_ **out) = 0;
    virtual HRESULT WINAPI get_NamespaceUri(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI get_LocalName(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI get_Prefix(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI Normalize() = 0;
    virtual HRESULT WINAPI put_Prefix(tt::IInspectable *value) = 0;
};
struct IXmlElement_dom_ : tt::IInspectable {
    virtual HRESULT WINAPI get_TagName(HSTRING *value) = 0;
    virtual HRESULT WINAPI GetAttribute(HSTRING name, HSTRING *value) = 0;
    virtual HRESULT WINAPI SetAttribute(HSTRING name, HSTRING value) = 0;
    virtual HRESULT WINAPI RemoveAttribute(HSTRING name) = 0;
    virtual HRESULT WINAPI GetAttributeNode(HSTRING name, tt::IInspectable **node) = 0;
    virtual HRESULT WINAPI SetAttributeNode(tt::IInspectable *node, tt::IInspectable **prev) = 0;
    virtual HRESULT WINAPI RemoveAttributeNode(tt::IInspectable *node, tt::IInspectable **prev) = 0;
    virtual HRESULT WINAPI GetElementsByTagName(HSTRING tag, tt::IInspectable **list) = 0;
    virtual HRESULT WINAPI SetAttributeNS(tt::IInspectable *ns, HSTRING qname, HSTRING val) = 0;
    virtual HRESULT WINAPI GetAttributeNS(tt::IInspectable *ns, HSTRING loc, HSTRING *val) = 0;
    virtual HRESULT WINAPI RemoveAttributeNS(tt::IInspectable *ns, HSTRING loc) = 0;
    virtual HRESULT WINAPI SetAttributeNodeNS(tt::IInspectable *node, tt::IInspectable **prev) = 0;
    virtual HRESULT WINAPI GetAttributeNodeNS(tt::IInspectable *ns, HSTRING loc, tt::IInspectable **node) = 0;
};
struct IXmlDocumentIO_dom_ : tt::IInspectable {
    virtual HRESULT WINAPI LoadXml(HSTRING xml) = 0;
    virtual HRESULT WINAPI LoadXmlWithSettings(HSTRING xml, tt::IInspectable *settings) = 0;
    virtual HRESULT WINAPI SaveToFileAsync(tt::IInspectable *file, tt::IInspectable **action) = 0;
};
struct IXmlDocument_dom_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Doctype(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI get_Implementation(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI get_DocumentElement(IXmlElement_dom_ **v) = 0;
    virtual HRESULT WINAPI CreateElement(HSTRING tag, IXmlElement_dom_ **v) = 0;
    virtual HRESULT WINAPI CreateDocumentFragment(tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI CreateTextNode(HSTRING data, IXmlNode_dom_ **v) = 0;
    virtual HRESULT WINAPI CreateComment(HSTRING data, IXmlNode_dom_ **v) = 0;
    virtual HRESULT WINAPI CreateProcessingInstruction(HSTRING target, HSTRING data, IXmlNode_dom_ **v) = 0;
    virtual HRESULT WINAPI CreateAttribute(HSTRING name, tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI CreateEntityReference(HSTRING name, tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI GetElementsByTagName(HSTRING tag, tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI CreateCDataSection(HSTRING data, IXmlNode_dom_ **v) = 0;
    virtual HRESULT WINAPI get_DocumentUri(HSTRING *v) = 0;
    virtual HRESULT WINAPI CreateAttributeNS(tt::IInspectable *ns, HSTRING qn, tt::IInspectable **v) = 0;
    virtual HRESULT WINAPI CreateElementNS(tt::IInspectable *ns, HSTRING qn, IXmlElement_dom_ **v) = 0;
    virtual HRESULT WINAPI GetElementById(HSTRING id, IXmlElement_dom_ **v) = 0;
    virtual HRESULT WINAPI ImportNode(IXmlNode_dom_ *n, uint8_t deep, IXmlNode_dom_ **v) = 0;
};

class XmlDomElementImpl final : public IXmlElement_dom_ {
    LONG refs_ = 1;
    std::u16string tag_;
    std::u16string inner_text_;
    std::u16string raw_xml_;
    std::map<std::u16string, std::u16string> attrs_;
    std::vector<XmlDomElementImpl *> children_;
    XmlDomElementImpl *parent_ = nullptr;
    struct NodeTearOff final : IXmlNode_dom_ {
        XmlDomElementImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_NodeValue(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
        HRESULT WINAPI put_NodeValue(tt::IInspectable *) override { return E_FAIL; }
        HRESULT WINAPI get_NodeType(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 1 /* ElementNode */; return S_OK; }
        HRESULT WINAPI get_NodeName(HSTRING *v) override { return make_hstring_u16_out(outer->tag_, v); }
        HRESULT WINAPI get_ParentNode(IXmlNode_dom_ **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            if (outer->parent_) { outer->parent_->AddRef(); *v = static_cast<IXmlNode_dom_ *>(&outer->parent_->node_); }
            return S_OK;
        }
        HRESULT WINAPI get_ChildNodes(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI get_FirstChild(IXmlNode_dom_ **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            if (!outer->children_.empty()) { outer->children_.front()->AddRef(); *v = &outer->children_.front()->node_; }
            return S_OK;
        }
        HRESULT WINAPI get_LastChild(IXmlNode_dom_ **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            if (!outer->children_.empty()) { outer->children_.back()->AddRef(); *v = &outer->children_.back()->node_; }
            return S_OK;
        }
        HRESULT WINAPI get_PreviousSibling(IXmlNode_dom_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
        HRESULT WINAPI get_NextSibling(IXmlNode_dom_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
        HRESULT WINAPI get_Attributes(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI HasChildNodes(uint8_t *v) override
        {
            if (!tt_probe_write_obj(v)) return E_POINTER;
            *v = (!outer->children_.empty() || !outer->inner_text_.empty()) ? 1 : 0;
            return S_OK;
        }
        HRESULT WINAPI get_OwnerDocument(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
        HRESULT WINAPI InsertBefore(IXmlNode_dom_ *, IXmlNode_dom_ *, IXmlNode_dom_ **o) override { if (tt_probe_out_ptr((void **)o)) return E_NOTIMPL; return E_POINTER; }
        HRESULT WINAPI ReplaceChild(IXmlNode_dom_ *, IXmlNode_dom_ *, IXmlNode_dom_ **o) override { if (tt_probe_out_ptr((void **)o)) return E_NOTIMPL; return E_POINTER; }
        HRESULT WINAPI RemoveChild(IXmlNode_dom_ *, IXmlNode_dom_ **o) override { if (tt_probe_out_ptr((void **)o)) return E_NOTIMPL; return E_POINTER; }
        HRESULT WINAPI AppendChild(IXmlNode_dom_ *, IXmlNode_dom_ **o) override { if (tt_probe_out_ptr((void **)o)) return E_NOTIMPL; return E_POINTER; }
        HRESULT WINAPI CloneNode(uint8_t, IXmlNode_dom_ **o) override { if (tt_probe_out_ptr((void **)o)) return E_NOTIMPL; return E_POINTER; }
        HRESULT WINAPI get_NamespaceUri(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
        HRESULT WINAPI get_LocalName(tt::IInspectable **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            auto *pv = new (std::nothrow) PropertyValueImpl(PT_String);
            if (!pv) return E_OUTOFMEMORY;
            HSTRING h = nullptr;
            if (make_hstring_u16_out(outer->tag_, &h) < 0) { pv->Release(); return E_OUTOFMEMORY; }
            pv->set_hstr(h);
            tt_hstring_delete(h);
            *v = pv;
            return S_OK;
        }
        HRESULT WINAPI get_Prefix(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
        HRESULT WINAPI Normalize() override { return S_OK; }
        HRESULT WINAPI put_Prefix(tt::IInspectable *) override { return E_NOTIMPL; }
    } node_;
    struct SerTearOff final : IXmlNodeSerializer_dom_ {
        XmlDomElementImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetXml(HSTRING *outer_xml) override { return make_hstring_u16_out(outer->serialize_xml(), outer_xml); }
        HRESULT WINAPI get_InnerText(HSTRING *value) override { return make_hstring_u16_out(outer->collect_inner_text(), value); }
        HRESULT WINAPI put_InnerText(HSTRING value) override
        {
            std::u16string s;
            if (!read_hstring_u16(value, s)) return E_INVALIDARG;
            for (auto *c : outer->children_) { c->parent_ = nullptr; c->Release(); }
            outer->children_.clear();
            outer->inner_text_ = std::move(s);
            return S_OK;
        }
    } ser_;
    ~XmlDomElementImpl()
    {
        for (auto *c : children_) { c->parent_ = nullptr; c->Release(); }
    }
public:
    explicit XmlDomElementImpl(std::u16string tag) : tag_(std::move(tag)) { node_.outer = this; ser_.outer = this; }
    void retain() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    void append_text(const std::u16string &t) { inner_text_ += t; }
    void set_attr(std::u16string k, std::u16string v) { attrs_[std::move(k)] = std::move(v); }
    void add_child(XmlDomElementImpl *c) { c->parent_ = this; children_.push_back(c); }
    std::u16string collect_inner_text() const
    {
        if (children_.empty()) return inner_text_;
        std::u16string r = inner_text_;
        for (auto *c : children_) r += c->collect_inner_text();
        return r;
    }
    std::u16string serialize_xml() const
    {
        std::u16string s = u"<" + tag_;
        for (const auto &kv : attrs_) s += u" " + kv.first + u"=\"" + kv.second + u"\"";
        if (children_.empty() && inner_text_.empty()) { s += u" />"; return s; }
        s += u">";
        s += inner_text_;
        for (auto *c : children_) s += c->serialize_xml();
        s += u"</" + tag_ + u">";
        return s;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IXmlElement_dom_) {
            AddRef(); *ppv = static_cast<IXmlElement_dom_ *>(this); return S_OK;
        }
        if (id == IID_IXmlNode_dom_) { AddRef(); *ppv = static_cast<IXmlNode_dom_ *>(&node_); return S_OK; }
        if (id == IID_IXmlNodeSerializer_dom_) { AddRef(); *ppv = static_cast<IXmlNodeSerializer_dom_ *>(&ser_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IXmlElement_dom_, &IID_IXmlNode_dom_, &IID_IXmlNodeSerializer_dom_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Data.Xml.Dom.XmlElement", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_TagName(HSTRING *v) override { return make_hstring_u16_out(tag_, v); }
    HRESULT WINAPI GetAttribute(HSTRING name, HSTRING *v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        std::u16string k;
        if (!read_hstring_u16(name, k)) return E_INVALIDARG;
        auto it = attrs_.find(k);
        return make_hstring_u16_out(it != attrs_.end() ? it->second : std::u16string(), v);
    }
    HRESULT WINAPI SetAttribute(HSTRING name, HSTRING val) override
    {
        std::u16string k, v;
        if (!read_hstring_u16(name, k) || !read_hstring_u16(val, v)) return E_INVALIDARG;
        attrs_[std::move(k)] = std::move(v);
        return S_OK;
    }
    HRESULT WINAPI RemoveAttribute(HSTRING name) override
    {
        std::u16string k;
        if (!read_hstring_u16(name, k)) return E_INVALIDARG;
        attrs_.erase(k);
        return S_OK;
    }
    HRESULT WINAPI GetAttributeNode(HSTRING, tt::IInspectable **o) override { if (tt_probe_out_ptr((void **)o)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI SetAttributeNode(tt::IInspectable *, tt::IInspectable **o) override { if (tt_probe_out_ptr((void **)o)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI RemoveAttributeNode(tt::IInspectable *, tt::IInspectable **o) override { if (tt_probe_out_ptr((void **)o)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI GetElementsByTagName(HSTRING, tt::IInspectable **o) override { if (tt_probe_out_ptr((void **)o)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI SetAttributeNS(tt::IInspectable *, HSTRING, HSTRING) override { return E_NOTIMPL; }
    HRESULT WINAPI GetAttributeNS(tt::IInspectable *, HSTRING, HSTRING *o) override { if (tt_probe_out_ptr((void **)o)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI RemoveAttributeNS(tt::IInspectable *, HSTRING) override { return E_NOTIMPL; }
    HRESULT WINAPI SetAttributeNodeNS(tt::IInspectable *, tt::IInspectable **o) override { if (tt_probe_out_ptr((void **)o)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI GetAttributeNodeNS(tt::IInspectable *, HSTRING, tt::IInspectable **o) override { if (tt_probe_out_ptr((void **)o)) return E_NOTIMPL; return E_POINTER; }
};

class XmlDocumentImpl final : public IXmlDocument_dom_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    XmlDomElementImpl *root_ = nullptr;

    static std::u16string unescape_xml(const std::u16string &s)
    {
        std::u16string out;
        out.reserve(s.size());
        for (size_t i = 0; i < s.size(); i++) {
            if (s[i] == u'&') {
                size_t semi = s.find(u';', i + 1);
                if (semi != std::u16string::npos && semi - i <= 10) {
                    std::u16string ent = s.substr(i + 1, semi - i - 1);
                    if (ent == u"amp") { out.push_back(u'&'); i = semi; continue; }
                    if (ent == u"lt") { out.push_back(u'<'); i = semi; continue; }
                    if (ent == u"gt") { out.push_back(u'>'); i = semi; continue; }
                    if (ent == u"quot") { out.push_back(u'"'); i = semi; continue; }
                    if (ent == u"apos") { out.push_back(u'\''); i = semi; continue; }
                }
            }
            out.push_back(s[i]);
        }
        return out;
    }
    static bool is_ws(char16_t c) { return c == u' ' || c == u'\t' || c == u'\r' || c == u'\n'; }
    static void skip_ws(const std::u16string &s, size_t &p) { while (p < s.size() && is_ws(s[p])) p++; }
    static XmlDomElementImpl *parse_element(const std::u16string &s, size_t &p, int depth)
    {
        if (depth > kMaxJsonDepth || p >= s.size() || s[p] != u'<') return nullptr;
        p++;
        size_t ns = p;
        while (p < s.size() && !is_ws(s[p]) && s[p] != u'>' && s[p] != u'/') p++;
        if (p == ns) return nullptr;
        std::u16string tag = s.substr(ns, p - ns);
        auto *el = new (std::nothrow) XmlDomElementImpl(tag);
        if (!el) return nullptr;
        for (;;) {
            skip_ws(s, p);
            if (p >= s.size()) { el->Release(); return nullptr; }
            if (s[p] == u'/' && p + 1 < s.size() && s[p + 1] == u'>') { p += 2; return el; }
            if (s[p] == u'>') { p++; break; }
            size_t an = p;
            while (p < s.size() && !is_ws(s[p]) && s[p] != u'=' && s[p] != u'>' && s[p] != u'/') p++;
            if (p == an) { el->Release(); return nullptr; }
            std::u16string ak = s.substr(an, p - an);
            skip_ws(s, p);
            if (p >= s.size() || s[p] != u'=') { el->Release(); return nullptr; }
            p++;
            skip_ws(s, p);
            if (p >= s.size() || (s[p] != u'"' && s[p] != u'\'')) { el->Release(); return nullptr; }
            char16_t q = s[p++];
            size_t vs = p;
            while (p < s.size() && s[p] != q) p++;
            if (p >= s.size()) { el->Release(); return nullptr; }
            el->set_attr(std::move(ak), unescape_xml(s.substr(vs, p - vs)));
            p++;
        }
        while (p < s.size()) {
            if (s[p] == u'<') {
                if (p + 1 < s.size() && s[p + 1] == u'/') {
                    p += 2;
                    size_t cs = p;
                    while (p < s.size() && !is_ws(s[p]) && s[p] != u'>') p++;
                    std::u16string close_tag = s.substr(cs, p - cs);
                    skip_ws(s, p);
                    if (p >= s.size() || s[p] != u'>' || close_tag != tag) { el->Release(); return nullptr; }
                    p++;
                    return el;
                }
                if (p + 3 < s.size() && s[p + 1] == u'!' && s[p + 2] == u'-' && s[p + 3] == u'-') {
                    size_t ce = s.find(u"-->", p + 4);
                    if (ce == std::u16string::npos) { el->Release(); return nullptr; }
                    p = ce + 3;
                    continue;
                }
                XmlDomElementImpl *ch = parse_element(s, p, depth + 1);
                if (!ch) { el->Release(); return nullptr; }
                el->add_child(ch);
            } else {
                size_t ts = p;
                while (p < s.size() && s[p] != u'<') p++;
                el->append_text(unescape_xml(s.substr(ts, p - ts)));
            }
        }
        el->Release();
        return nullptr;
    }

    struct IoTearOff final : IXmlDocumentIO_dom_ {
        XmlDocumentImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI LoadXml(HSTRING xml) override
        {
            std::u16string s;
            if (!xml || !read_hstring_u16(xml, s) || s.empty()) return E_INVALIDARG;
            size_t p = 0;
            for (;;) {
                skip_ws(s, p);
                if (p + 1 < s.size() && s[p] == u'<' && s[p + 1] == u'?') {
                    size_t pe = s.find(u"?>", p + 2);
                    if (pe == std::u16string::npos) return E_FAIL;
                    p = pe + 2;
                    continue;
                }
                if (p + 3 < s.size() && s[p] == u'<' && s[p + 1] == u'!' && s[p + 2] == u'-' && s[p + 3] == u'-') {
                    size_t ce = s.find(u"-->", p + 4);
                    if (ce == std::u16string::npos) return E_FAIL;
                    p = ce + 3;
                    continue;
                }
                break;
            }
            XmlDomElementImpl *root = parse_element(s, p, 0);
            if (!root) return E_FAIL;
            XmlDomElementImpl *old = nullptr;
            {
                tt::ScopedLock l(outer->mu_);
                old = outer->root_;
                outer->root_ = root;
            }
            if (old) old->Release();
            return S_OK;
        }
        HRESULT WINAPI LoadXmlWithSettings(HSTRING xml, tt::IInspectable *) override { return LoadXml(xml); }
        HRESULT WINAPI SaveToFileAsync(tt::IInspectable *, tt::IInspectable **o) override { if (tt_probe_out_ptr((void **)o)) return E_NOTIMPL; return E_POINTER; }
    } io_;
    struct SerTearOff final : IXmlNodeSerializer_dom_ {
        XmlDocumentImpl *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return outer->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetXml(HSTRING *outer_xml) override
        {
            std::u16string xml;
            {
                tt::ScopedLock l(outer->mu_);
                if (outer->root_) xml = outer->root_->serialize_xml();
            }
            return make_hstring_u16_out(xml, outer_xml);
        }
        HRESULT WINAPI get_InnerText(HSTRING *v) override
        {
            std::u16string txt;
            {
                tt::ScopedLock l(outer->mu_);
                if (outer->root_) txt = outer->root_->collect_inner_text();
            }
            return make_hstring_u16_out(txt, v);
        }
        HRESULT WINAPI put_InnerText(HSTRING) override { return E_FAIL; }
    } ser_;
    ~XmlDocumentImpl()
    {
        if (root_) root_->Release();
        pthread_mutex_destroy(&mu_);
    }
public:
    XmlDocumentImpl() { io_.outer = this; ser_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IXmlDocument_dom_) {
            AddRef(); *ppv = static_cast<IXmlDocument_dom_ *>(this); return S_OK;
        }
        if (id == IID_IXmlDocumentIO_dom_) { AddRef(); *ppv = static_cast<IXmlDocumentIO_dom_ *>(&io_); return S_OK; }
        if (id == IID_IXmlNodeSerializer_dom_) { AddRef(); *ppv = static_cast<IXmlNodeSerializer_dom_ *>(&ser_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IXmlDocument_dom_, &IID_IXmlDocumentIO_dom_, &IID_IXmlNodeSerializer_dom_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Data.Xml.Dom.XmlDocument", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Doctype(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI get_Implementation(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI get_DocumentElement(IXmlElement_dom_ **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        XmlDomElementImpl *el = nullptr;
        {
            tt::ScopedLock l(mu_);
            if (root_) { root_->retain(); el = root_; }
        }
        *v = el;
        return S_OK;
    }
    HRESULT WINAPI CreateElement(HSTRING tag, IXmlElement_dom_ **v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        std::u16string s;
        if (!tag || !read_hstring_u16(tag, s) || s.empty()) return E_INVALIDARG;
        auto *el = new (std::nothrow) XmlDomElementImpl(std::move(s));
        if (!el) return E_OUTOFMEMORY;
        *v = el;
        return S_OK;
    }
    HRESULT WINAPI CreateDocumentFragment(tt::IInspectable **v) override { if (tt_probe_out_ptr((void **)v)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI CreateTextNode(HSTRING, IXmlNode_dom_ **v) override { if (tt_probe_out_ptr((void **)v)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI CreateComment(HSTRING, IXmlNode_dom_ **v) override { if (tt_probe_out_ptr((void **)v)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI CreateProcessingInstruction(HSTRING, HSTRING, IXmlNode_dom_ **v) override { if (tt_probe_out_ptr((void **)v)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI CreateAttribute(HSTRING, tt::IInspectable **v) override { if (tt_probe_out_ptr((void **)v)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI CreateEntityReference(HSTRING, tt::IInspectable **v) override { if (tt_probe_out_ptr((void **)v)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI GetElementsByTagName(HSTRING, tt::IInspectable **v) override { if (tt_probe_out_ptr((void **)v)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI CreateCDataSection(HSTRING, IXmlNode_dom_ **v) override { if (tt_probe_out_ptr((void **)v)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI get_DocumentUri(HSTRING *v) override { return make_hstring_out(u"", v); }
    HRESULT WINAPI CreateAttributeNS(tt::IInspectable *, HSTRING, tt::IInspectable **v) override { if (tt_probe_out_ptr((void **)v)) return E_NOTIMPL; return E_POINTER; }
    HRESULT WINAPI CreateElementNS(tt::IInspectable *, HSTRING qn, IXmlElement_dom_ **v) override { return CreateElement(qn, v); }
    HRESULT WINAPI GetElementById(HSTRING, IXmlElement_dom_ **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI ImportNode(IXmlNode_dom_ *, uint8_t, IXmlNode_dom_ **v) override { if (tt_probe_out_ptr((void **)v)) return E_NOTIMPL; return E_POINTER; }
};

class XmlDocumentFactoryImpl final : public tt::IActivationFactory {
    LONG refs_ = 1;
public:
    ~XmlDocumentFactoryImpl() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        auto *doc = new (std::nothrow) XmlDocumentImpl();
        if (!doc) return E_OUTOFMEMORY;
        *out = doc;
        return S_OK;
    }
};

/* ============================================================================
 * 20b. Wave #21 WinRT Runtime Classes:
 *      Windows.System.Launcher, Windows.Storage.{KnownFolders,PathIO},
 *      Windows.Web.WebError, Windows.Web.Http.*, Windows.Media.MediaControl
 * ============================================================================ */

namespace tt_winrt_ext {

TT_GUID(IID_IWebErrorStatics_,        0xfe616766, 0xbf27, 0x4064, 0x87,0xb7, 0x65,0x63,0xbb,0x11,0xce,0x2e);
TT_GUID(IID_IHttpMethod_,             0x728d4022, 0x700d, 0x4fe0, 0xaf,0xa5, 0x40,0x29,0x9c,0x58,0xdb,0xbd);
TT_GUID(IID_IHttpMethodStatics_,      0x64d171f0, 0xd99a, 0x4153, 0x8d,0xc6, 0xd6,0x8c,0xc4,0xcc,0xe3,0x17);
TT_GUID(IID_IHttpMethodFactory_,      0x3c51d10d, 0x36d7, 0x40f8, 0xa8,0x6d, 0xe7,0x59,0xca,0xf2,0xf8,0x3f);

struct IWebErrorStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI GetStatus(int32_t hresult, int32_t *status) = 0;
};

class WebErrorFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct S1 final : IWebErrorStatics_ {
        WebErrorFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI GetStatus(int32_t hr, int32_t *status) override
        {
            if (!tt_probe_write_obj(status)) return E_POINTER;
            switch ((uint32_t)hr) {
            case 0x80072EE7u: *status = 15; break; /* HostNameNotResolved */
            case 0x80072EFDu: *status = 14; break; /* CannotConnect */
            case 0x80072EFEu: *status = 10; break; /* ConnectionReset */
            case 0x80072F78u: *status = 8;  break; /* ErrorHttpInvalidServerResponse */
            case 0x80072EE2u: *status = 7;  break; /* Timeout */
            case 0x80072F05u: *status = 2;  break; /* CertificateExpired */
            case 0x80072F06u: *status = 1;  break; /* CertificateCommonNameIsIncorrect */
            case 0x80072F0Du: *status = 5;  break; /* CertificateIsInvalid */
            default:          *status = 0;  break; /* Unknown */
            }
            return S_OK;
        }
    } s1_;
public:
    WebErrorFactory() { s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IWebErrorStatics_) { AddRef(); *ppv = static_cast<IWebErrorStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IWebErrorStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

struct IHttpMethod_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Method(HSTRING *value) = 0;
};
struct IHttpMethodFactory_ : tt::IInspectable {
    virtual HRESULT WINAPI Create(HSTRING method, IHttpMethod_ **value) = 0;
};
struct IHttpMethodStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Delete(IHttpMethod_ **value) = 0;
    virtual HRESULT WINAPI get_Get(IHttpMethod_ **value) = 0;
    virtual HRESULT WINAPI get_Head(IHttpMethod_ **value) = 0;
    virtual HRESULT WINAPI get_Options(IHttpMethod_ **value) = 0;
    virtual HRESULT WINAPI get_Patch(IHttpMethod_ **value) = 0;
    virtual HRESULT WINAPI get_Post(IHttpMethod_ **value) = 0;
    virtual HRESULT WINAPI get_Put(IHttpMethod_ **value) = 0;
};

class HttpMethodImpl final : public IHttpMethod_ {
    LONG refs_ = 1;
    std::u16string method_;
    ~HttpMethodImpl() = default;
public:
    explicit HttpMethodImpl(std::u16string m) : method_(std::move(m)) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IHttpMethod_) {
            AddRef(); *ppv = static_cast<IHttpMethod_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IHttpMethod_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.Web.Http.HttpMethod", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Method(HSTRING *v) override { return make_hstring_out(method_.c_str(), v); }
};

class HttpMethodFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    static HRESULT make_method(const char16_t *m, IHttpMethod_ **v)
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        *v = new (std::nothrow) HttpMethodImpl(m);
        return *v ? S_OK : E_OUTOFMEMORY;
    }
    struct F1 final : IHttpMethodFactory_ {
        HttpMethodFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Create(HSTRING m, IHttpMethod_ **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            std::u16string s;
            if (!m || !read_hstring_u16(m, s) || s.empty()) return E_INVALIDARG;
            for (char16_t ch : s) if (ch <= 0x20 || ch >= 0x7f) return E_INVALIDARG;
            *v = new (std::nothrow) HttpMethodImpl(std::move(s));
            return *v ? S_OK : E_OUTOFMEMORY;
        }
    } f1_;
    struct S1 final : IHttpMethodStatics_ {
        HttpMethodFactory *outer;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return outer->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return outer->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI get_Delete(IHttpMethod_ **v) override  { return make_method(u"DELETE", v); }
        HRESULT WINAPI get_Get(IHttpMethod_ **v) override     { return make_method(u"GET", v); }
        HRESULT WINAPI get_Head(IHttpMethod_ **v) override    { return make_method(u"HEAD", v); }
        HRESULT WINAPI get_Options(IHttpMethod_ **v) override { return make_method(u"OPTIONS", v); }
        HRESULT WINAPI get_Patch(IHttpMethod_ **v) override   { return make_method(u"PATCH", v); }
        HRESULT WINAPI get_Post(IHttpMethod_ **v) override    { return make_method(u"POST", v); }
        HRESULT WINAPI get_Put(IHttpMethod_ **v) override     { return make_method(u"PUT", v); }
    } s1_;
public:
    HttpMethodFactory() { f1_.outer = this; s1_.outer = this; }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        if (id == IID_IHttpMethodFactory_) { AddRef(); *ppv = static_cast<IHttpMethodFactory_ *>(&f1_); return S_OK; }
        if (id == IID_IHttpMethodStatics_) { AddRef(); *ppv = static_cast<IHttpMethodStatics_ *>(&s1_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override
    {
        return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IHttpMethodFactory_, &IID_IHttpMethodStatics_ });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

class SimpleClosableObj final : public IClosable_ {
    LONG refs_ = 1;
    std::atomic<bool> closed_{ false };
    const char16_t *class_name_;
    ~SimpleClosableObj() = default;
public:
    explicit SimpleClosableObj(const char16_t *cls) : class_name_(cls) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IClosable_) {
            AddRef(); *ppv = static_cast<IClosable_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IClosable_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(class_name_, n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI Close() override { closed_.store(true, std::memory_order_release); return S_OK; }
};

template <const char16_t *(*ClassNameFn)()>
class SimpleClosableFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        *out = new (std::nothrow) SimpleClosableObj(ClassNameFn());
        return *out ? S_OK : E_OUTOFMEMORY;
    }
};

static const char16_t *http_client_name()   { return u"Windows.Web.Http.HttpClient"; }
static const char16_t *http_req_msg_name()  { return u"Windows.Web.Http.HttpRequestMessage"; }
static const char16_t *http_resp_msg_name() { return u"Windows.Web.Http.HttpResponseMessage"; }

using HttpClientFactory          = SimpleClosableFactory<http_client_name>;
using HttpRequestMessageFactory  = SimpleClosableFactory<http_req_msg_name>;
using HttpResponseMessageFactory = SimpleClosableFactory<http_resp_msg_name>;

template <int Tag>
class StaticOnlyFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef(); *ppv = static_cast<tt::IActivationFactory *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

using LauncherFactory                 = StaticOnlyFactory<0>;
using KnownFoldersFactory             = StaticOnlyFactory<1>;
using PathIOFactory                   = StaticOnlyFactory<2>;
using HttpStringContentFactory        = StaticOnlyFactory<3>;
using HttpMediaTypeHeaderValueFactory = StaticOnlyFactory<4>;
using MediaControlFactory             = StaticOnlyFactory<5>;

/* Delegating factory wrapper for per-DLL DllGetActivationFactory forwarding to registered TT_WINRT_CLASS */
template <const char16_t *(*NameFn)()>
static HRESULT forward_registered_factory(const GUID &iid, void **out)
{
    return tt_winrt_get_class_factory(NameFn(), iid, out);
}

static const char16_t *wgi_gamepad_name()     { return u"Windows.Gaming.Input.Gamepad"; }
static const char16_t *wgi_raw_name()         { return u"Windows.Gaming.Input.RawGameController"; }
static const char16_t *wgi_wheel_name()       { return u"Windows.Gaming.Input.RacingWheel"; }
static const char16_t *wgi_stick_name()       { return u"Windows.Gaming.Input.FlightStick"; }
static const char16_t *wgi_arcade_name()      { return u"Windows.Gaming.Input.ArcadeStick"; }
static const char16_t *wgi_facmgr_name()      { return u"Windows.Gaming.Input.Custom.GameControllerFactoryManager"; }
static const char16_t *wgi_ff_const_name()    { return u"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect"; }
static const char16_t *wgi_ff_ramp_name()     { return u"Windows.Gaming.Input.ForceFeedback.RampForceEffect"; }
static const char16_t *wgi_ff_periodic_name() { return u"Windows.Gaming.Input.ForceFeedback.PeriodicForceEffect"; }
static const char16_t *wgi_ff_cond_name()     { return u"Windows.Gaming.Input.ForceFeedback.ConditionForceEffect"; }
static const char16_t *media_device_name()    { return u"Windows.Media.Devices.MediaDevice"; }

} // namespace tt_winrt_ext

/* ============================================================================
 * 21. All 58 WinRT Runtime Class Registrations (TT_WINRT_CLASS)
 * ============================================================================ */

/* p3-3-com.md: wintypes (5) */
TT_WINRT_CLASS(ApiInformation,                  u"Windows.Foundation.Metadata.ApiInformation",                                       create_obj<ApiInformationFactory>)
TT_WINRT_CLASS(Buffer,                          u"Windows.Storage.Streams.Buffer",                                                   create_obj<BufferFactory>)
TT_WINRT_CLASS(DataWriter,                      u"Windows.Storage.Streams.DataWriter",                                               get_singleton_obj<DataWriterFactory>)
TT_WINRT_CLASS(DataReader,                      u"Windows.Storage.Streams.DataReader",                                               get_singleton_obj<DataReaderFactoryImpl>)
TT_WINRT_CLASS(PropertyValue,                   u"Windows.Foundation.PropertyValue",                                                 create_obj<PropertyValueFactory>)
TT_WINRT_CLASS(FoundationUri,                   u"Windows.Foundation.Uri",                                                           create_obj<UriFactoryImpl>)
TT_WINRT_CLASS(WwwFormUrlDecoder,               u"Windows.Foundation.WwwFormUrlDecoder",                                             create_obj<WwwFormUrlDecoderFactoryImpl>)
TT_WINRT_CLASS(MemoryBuffer,                    u"Windows.Foundation.MemoryBuffer",                                                  create_obj<MemoryBufferFactoryImpl>)
TT_WINRT_CLASS(PropertySet,                     u"Windows.Foundation.Collections.PropertySet",                                       create_obj<PropertySetFactoryImpl>)
TT_WINRT_CLASS(StringMap,                       u"Windows.Foundation.Collections.StringMap",                                         create_obj<StringMapFactoryImpl>)
TT_WINRT_CLASS(GlobalizationCalendar,           u"Windows.Globalization.Calendar",                                                   get_singleton_obj<CalendarFactoryImpl>)
TT_WINRT_CLASS(GlobalizationCalendarIds,        u"Windows.Globalization.CalendarIdentifiers",                                        get_singleton_obj<CalendarIdentifiersFactoryImpl>)
TT_WINRT_CLASS(GlobalizationClockIds,           u"Windows.Globalization.ClockIdentifiers",                                           get_singleton_obj<ClockIdentifiersFactoryImpl>)
TT_WINRT_CLASS(XmlDocument,                     u"Windows.Data.Xml.Dom.XmlDocument",                                                 get_singleton_obj<XmlDocumentFactoryImpl>)

/* p4-other.md: wpnapps (2), dataexchange (1), hvsimanagementapi (1) */
TT_WINRT_CLASS(ToastNotification,               u"Windows.UI.Notifications.ToastNotification",                                       create_obj<ToastNotificationFactory>)
TT_WINRT_CLASS(ToastNotificationManager,        u"Windows.UI.Notifications.ToastNotificationManager",                                create_obj<ToastNotificationManagerFactory>)
TT_WINRT_CLASS(CoreDragDropManager,             u"Windows.ApplicationModel.DataTransfer.DragDrop.Core.CoreDragDropManager",          create_obj<CoreDragDropManagerFactory>)
/* IsolatedWindowsEnvironmentHost (WDAG) is not registered for WinRT activation in Windows 10.0.26100 (REGDB_E_CLASSNOTREG). */

/* p2-2-launcher-web.md (50) */
TT_WINRT_CLASS(PackageManager,                  u"Windows.Management.Deployment.PackageManager",                                     get_singleton_obj<PackageManagerFactory>)
TT_WINRT_CLASS(AppCapability,                   u"Windows.Security.Authorization.AppCapabilityAccess.AppCapability",                 create_obj<AppCapabilityFactory>)
TT_WINRT_CLASS(CryptographicBuffer,             u"Windows.Security.Cryptography.CryptographicBuffer",                                get_singleton_obj<CryptographicBufferFactory>)
TT_WINRT_CLASS(KeyCredentialManager,            u"Windows.Security.Credentials.KeyCredentialManager",                                create_obj<KeyCredentialManagerFactory>)
TT_WINRT_CLASS(Geolocator,                      u"Windows.Devices.Geolocation.Geolocator",                                           create_obj<GeolocatorFactory>)
TT_WINRT_CLASS(GraphicsCaptureSession,          u"Windows.Graphics.Capture.GraphicsCaptureSession",                                  create_obj<GraphicsCaptureSessionFactory>)
TT_WINRT_CLASS(ThreadPool,                      u"Windows.System.Threading.ThreadPool",                                              create_obj<ThreadPoolFactory>)
TT_WINRT_CLASS(DesignMode,                      u"Windows.ApplicationModel.DesignMode",                                              get_singleton_obj<DesignModeFactory>)
TT_WINRT_CLASS(Package,                         u"Windows.ApplicationModel.Package",                                                 get_singleton_obj<PackageFactory>)
TT_WINRT_CLASS(BluetoothAdapter,                u"Windows.Devices.Bluetooth.BluetoothAdapter",                                       get_singleton_obj<BluetoothAdapterFactory>)
TT_WINRT_CLASS(BluetoothDevice,                 u"Windows.Devices.Bluetooth.BluetoothDevice",                                        create_obj<BluetoothDeviceFactory>)
TT_WINRT_CLASS(BluetoothLEAdvWatcher,           u"Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher",          create_obj<BluetoothLEAdvWatcherFactory>)
TT_WINRT_CLASS(BluetoothLEDevice,               u"Windows.Devices.Bluetooth.BluetoothLEDevice",                                      create_obj<BluetoothLEDeviceFactory>)
TT_WINRT_CLASS(DeviceAccessInformation,         u"Windows.Devices.Enumeration.DeviceAccessInformation",                              get_singleton_obj<DeviceAccessInformationFactory>)
TT_WINRT_CLASS(DeviceInformation,               u"Windows.Devices.Enumeration.DeviceInformation",                                    get_singleton_obj<DeviceInformationFactory>)
TT_WINRT_CLASS(Radio,                           u"Windows.Devices.Radios.Radio",                                                     create_obj<RadioFactory>)
TT_WINRT_CLASS(UsbDevice,                       u"Windows.Devices.Usb.UsbDevice",                                                    get_singleton_obj<UsbDeviceFactory>)
TT_WINRT_CLASS(ApplicationLanguages,            u"Windows.Globalization.ApplicationLanguages",                                       get_singleton_obj<ApplicationLanguagesFactory>)
TT_WINRT_CLASS(GeographicRegion,                u"Windows.Globalization.GeographicRegion",                                           get_singleton_obj<GeographicRegionFactory>)
TT_WINRT_CLASS(GlobalizationPreferences,        u"Windows.System.UserProfile.GlobalizationPreferences",                              get_singleton_obj<GlobalizationPreferencesFactory>)
TT_WINRT_CLASS(Language,                        u"Windows.Globalization.Language",                                                   get_singleton_obj<LanguageFactory>)
/* AdvancedColorInfo is not directly activatable in Windows 10.0.26100 (obtained via DisplayInformation5::GetAdvancedColorInfo). */
TT_WINRT_CLASS(DisplayInformation,              u"Windows.Graphics.Display.DisplayInformation",                                      get_singleton_obj<DisplayInformationFactory>)
TT_WINRT_CLASS(CoreWindow,                      u"Windows.UI.Core.CoreWindow",                                                       get_singleton_obj<CoreWindowFactory>)
TT_WINRT_CLASS(ClosedCaptionProperties,         u"Windows.Media.ClosedCaptioning.ClosedCaptionProperties",                           get_singleton_obj<ClosedCaptionPropertiesFactory>)
TT_WINRT_CLASS(MediaTranscoder,                 u"Windows.Media.Transcoding.MediaTranscoder",                                      get_singleton_obj<MediaTranscoderFactory>)
TT_WINRT_CLASS(SystemMediaTransportControls,    u"Windows.Media.SystemMediaTransportControls",                                       get_singleton_obj<SystemMediaTransportControlsFactory>)
TT_WINRT_CLASS(BackgroundMediaPlayer,           u"Windows.Media.Playback.BackgroundMediaPlayer",                                     get_singleton_obj<BackgroundMediaPlayerFactory>)
TT_WINRT_CLASS(MediaPlayer,                     u"Windows.Media.Playback.MediaPlayer",                                               get_singleton_obj<MediaPlayerFactory>)
TT_WINRT_CLASS(SpeechRecListConstraint,         u"Windows.Media.SpeechRecognition.SpeechRecognitionListConstraint",                  create_obj<SpeechRecListConstraintFactory>)
TT_WINRT_CLASS(SpeechRecognizer,                u"Windows.Media.SpeechRecognition.SpeechRecognizer",                                 get_singleton_obj<SpeechRecognizerFactory>)
TT_WINRT_CLASS(SpeechSynthesizer,               u"Windows.Media.SpeechSynthesis.SpeechSynthesizer",                                  get_singleton_obj<SpeechSynthesizerFactory>)
TT_WINRT_CLASS(HolographicSpace,                u"Windows.Graphics.Holographic.HolographicSpace",                                    get_singleton_obj<HolographicSpaceFactory>)
TT_WINRT_CLASS(SpatialAnchorExporter,           u"Windows.Perception.Spatial.SpatialAnchorExporter",                                 get_singleton_obj<SpatialAnchorExporterFactory>)
TT_WINRT_CLASS(SpatialSurfaceObserver,          u"Windows.Perception.Spatial.Surfaces.SpatialSurfaceObserver",                       get_singleton_obj<SpatialSurfaceObserverFactory>)
TT_WINRT_CLASS(OnlineIdServiceTicketRequest,    u"Windows.Security.Authentication.OnlineId.OnlineIdServiceTicketRequest",            get_singleton_obj<OnlineIdTicketReqFactory>)
TT_WINRT_CLASS(OnlineIdSystemAuthenticator,     u"Windows.Security.Authentication.OnlineId.OnlineIdSystemAuthenticator",             get_singleton_obj<OnlineIdSystemAuthenticatorFactory>)
TT_WINRT_CLASS(UserConsentVerifier,             u"Windows.Security.Credentials.UI.UserConsentVerifier",                              get_singleton_obj<UserConsentVerifierFactory>)
TT_WINRT_CLASS(ApplicationData,                 u"Windows.Storage.ApplicationData",                                                  get_singleton_obj<ApplicationDataFactory>)
TT_WINRT_CLASS(SystemIdentification,            u"Windows.System.Profile.SystemIdentification",                                      get_singleton_obj<SystemIdentificationFactory>)
TT_WINRT_CLASS(SmbiosInformation,               u"Windows.System.Profile.SystemManufacturers.SmbiosInformation",                     get_singleton_obj<SmbiosInformationFactory>)
TT_WINRT_CLASS(AccessibilitySettings,           u"Windows.UI.ViewManagement.AccessibilitySettings",                                  get_singleton_obj<AccessibilitySettingsFactory>)
static HRESULT get_input_pane_factory(const GUID &iid, void **out)
{
    if (tt_com_apartment() == 0) {
        if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
        return (HRESULT)0x8000001D /* RO_E_UNSUPPORTED_FROM_MTA */;
    }
    return get_singleton_obj<InputPaneFactory>(iid, out);
}
TT_WINRT_CLASS(InputPane,                       u"Windows.UI.ViewManagement.InputPane",                                              get_input_pane_factory)
TT_WINRT_CLASS(UISettings,                      u"Windows.UI.ViewManagement.UISettings",                                             get_singleton_obj<UISettingsFactory>)
TT_WINRT_CLASS(UIViewSettings,                  u"Windows.UI.ViewManagement.UIViewSettings",                                         get_singleton_obj<UIViewSettingsFactory>)
TT_WINRT_CLASS(CoreInputView,                   u"Windows.UI.ViewManagement.Core.CoreInputView",                                     get_singleton_obj<CoreInputViewFactory>)
TT_WINRT_CLASS(CoreTextServicesManager,         u"Windows.UI.Text.Core.CoreTextServicesManager",                                     get_singleton_obj<CoreTextServicesManagerFactory>)
TT_WINRT_CLASS(ColorHelper,                     u"Windows.UI.ColorHelper",                                                           get_singleton_obj<ColorHelperFactory>)
TT_WINRT_CLASS(JsonArray,                       u"Windows.Data.Json.JsonArray",                                                      get_singleton_obj<JsonArrayFactory>)
TT_WINRT_CLASS(JsonObject,                      u"Windows.Data.Json.JsonObject",                                                     get_singleton_obj<JsonObjectFactory>)
TT_WINRT_CLASS(JsonValue,                       u"Windows.Data.Json.JsonValue",                                                      get_singleton_obj<JsonValueFactory>)
TT_WINRT_CLASS(SystemLauncher,                  u"Windows.System.Launcher",                                                          get_singleton_obj<LauncherFactory>)
TT_WINRT_CLASS(StorageKnownFolders,             u"Windows.Storage.KnownFolders",                                                     get_singleton_obj<KnownFoldersFactory>)
TT_WINRT_CLASS(StoragePathIO,                   u"Windows.Storage.PathIO",                                                           get_singleton_obj<PathIOFactory>)
TT_WINRT_CLASS(WebError,                        u"Windows.Web.WebError",                                                             get_singleton_obj<WebErrorFactory>)
TT_WINRT_CLASS(HttpClient,                      u"Windows.Web.Http.HttpClient",                                                      get_singleton_obj<HttpClientFactory>)
TT_WINRT_CLASS(HttpMethod,                      u"Windows.Web.Http.HttpMethod",                                                      get_singleton_obj<HttpMethodFactory>)
TT_WINRT_CLASS(HttpRequestMessage,              u"Windows.Web.Http.HttpRequestMessage",                                              get_singleton_obj<HttpRequestMessageFactory>)
TT_WINRT_CLASS(HttpResponseMessage,             u"Windows.Web.Http.HttpResponseMessage",                                             get_singleton_obj<HttpResponseMessageFactory>)
TT_WINRT_CLASS(HttpStringContent,               u"Windows.Web.Http.HttpStringContent",                                               get_singleton_obj<HttpStringContentFactory>)
TT_WINRT_CLASS(HttpMediaTypeHeaderValue,        u"Windows.Web.Http.Headers.HttpMediaTypeHeaderValue",                                get_singleton_obj<HttpMediaTypeHeaderValueFactory>)
TT_WINRT_CLASS(MediaControl,                    u"Windows.Media.MediaControl",                                                       get_singleton_obj<MediaControlFactory>)

/* ============================================================================
 * 22. Per-DLL Filtered Exports for All 32 WinRT DLLs (matching Wine .spec)
 * ============================================================================ */

static WINAPI HRESULT tt_winrt_ext_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_winrt_ext_DllGetClassObject(const GUID *c, const GUID *i, void **p) { return dll_get_class_object_none(c, i, p); }
static WINAPI HRESULT tt_winrt_ext_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_winrt_ext_DllUnregisterServer(void) { return S_OK; }

#define DEFINE_WINRT_DLL_AF(sym, ...) \
static WINAPI HRESULT tt_##sym##_DllGetActivationFactory(HSTRING cls, tt::IActivationFactory **out) { \
    static const DllClassEntry kEntries[] = { __VA_ARGS__ }; \
    return dll_get_activation_factory_filtered(cls, out, kEntries, sizeof(kEntries) / sizeof(kEntries[0])); \
}

DEFINE_WINRT_DLL_AF(wintypes,
    { u"Windows.Foundation.Metadata.ApiInformation", create_obj<ApiInformationFactory> },
    { u"Windows.Storage.Streams.Buffer", create_obj<BufferFactory> },
    { u"Windows.Storage.Streams.DataWriter", get_singleton_obj<DataWriterFactory> },
    { u"Windows.Storage.Streams.DataReader", get_singleton_obj<DataReaderFactoryImpl> },
    { u"Windows.Foundation.PropertyValue", create_obj<PropertyValueFactory> },
    { u"Windows.Foundation.Uri", create_obj<UriFactoryImpl> },
    { u"Windows.Foundation.WwwFormUrlDecoder", create_obj<WwwFormUrlDecoderFactoryImpl> },
    { u"Windows.Foundation.MemoryBuffer", create_obj<MemoryBufferFactoryImpl> },
    { u"Windows.Foundation.Collections.PropertySet", create_obj<PropertySetFactoryImpl> },
    { u"Windows.Foundation.Collections.StringMap", create_obj<StringMapFactoryImpl> })

DEFINE_WINRT_DLL_AF(wpnapps,
    { u"Windows.UI.Notifications.ToastNotification", create_obj<ToastNotificationFactory> },
    { u"Windows.UI.Notifications.ToastNotificationManager", create_obj<ToastNotificationManagerFactory> })

DEFINE_WINRT_DLL_AF(dataexchange,
    { u"Windows.ApplicationModel.DataTransfer.DragDrop.Core.CoreDragDropManager", create_obj<CoreDragDropManagerFactory> })

DEFINE_WINRT_DLL_AF(hvsimanagementapi,
    { u"Windows.Security.Isolation.IsolatedWindowsEnvironmentHost", get_singleton_obj<IsolatedWindowsEnvironmentHostFactory> })

DEFINE_WINRT_DLL_AF(appxdeploymentclient,
    { u"Windows.Management.Deployment.PackageManager", get_singleton_obj<PackageManagerFactory> })

DEFINE_WINRT_DLL_AF(capabilityaccessmanagerclient,
    { u"Windows.Security.Authorization.AppCapabilityAccess.AppCapability", create_obj<AppCapabilityFactory> })

DEFINE_WINRT_DLL_AF(cryptowinrt,
    { u"Windows.Security.Cryptography.CryptographicBuffer", get_singleton_obj<CryptographicBufferFactory> },
    { u"Windows.Security.Credentials.KeyCredentialManager", create_obj<KeyCredentialManagerFactory> })

DEFINE_WINRT_DLL_AF(geolocation,
    { u"Windows.Devices.Geolocation.Geolocator", create_obj<GeolocatorFactory> })

DEFINE_WINRT_DLL_AF(graphicscapture,
    { u"Windows.Graphics.Capture.GraphicsCaptureSession", create_obj<GraphicsCaptureSessionFactory> })

DEFINE_WINRT_DLL_AF(threadpoolwinrt,
    { u"Windows.System.Threading.ThreadPool", create_obj<ThreadPoolFactory> })

DEFINE_WINRT_DLL_AF(win_appmodel,
    { u"Windows.ApplicationModel.DesignMode", get_singleton_obj<DesignModeFactory> },
    { u"Windows.ApplicationModel.Package", get_singleton_obj<PackageFactory> })

DEFINE_WINRT_DLL_AF(win_dev_bt,
    { u"Windows.Devices.Bluetooth.BluetoothAdapter", get_singleton_obj<BluetoothAdapterFactory> },
    { u"Windows.Devices.Bluetooth.BluetoothDevice", create_obj<BluetoothDeviceFactory> },
    { u"Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher", create_obj<BluetoothLEAdvWatcherFactory> },
    { u"Windows.Devices.Bluetooth.BluetoothLEDevice", create_obj<BluetoothLEDeviceFactory> })

DEFINE_WINRT_DLL_AF(win_dev_enum,
    { u"Windows.Devices.Enumeration.DeviceAccessInformation", get_singleton_obj<DeviceAccessInformationFactory> },
    { u"Windows.Devices.Enumeration.DeviceInformation", get_singleton_obj<DeviceInformationFactory> })

DEFINE_WINRT_DLL_AF(win_dev_radios,
    { u"Windows.Devices.Radios.Radio", create_obj<RadioFactory> })

DEFINE_WINRT_DLL_AF(win_dev_usb,
    { u"Windows.Devices.Usb.UsbDevice", get_singleton_obj<UsbDeviceFactory> })

DEFINE_WINRT_DLL_AF(win_glob,
    { u"Windows.Globalization.ApplicationLanguages", get_singleton_obj<ApplicationLanguagesFactory> },
    { u"Windows.Globalization.Calendar", get_singleton_obj<CalendarFactoryImpl> },
    { u"Windows.Globalization.CalendarIdentifiers", get_singleton_obj<CalendarIdentifiersFactoryImpl> },
    { u"Windows.Globalization.ClockIdentifiers", get_singleton_obj<ClockIdentifiersFactoryImpl> },
    { u"Windows.Globalization.GeographicRegion", get_singleton_obj<GeographicRegionFactory> },
    { u"Windows.System.UserProfile.GlobalizationPreferences", get_singleton_obj<GlobalizationPreferencesFactory> },
    { u"Windows.Globalization.Language", get_singleton_obj<LanguageFactory> })

DEFINE_WINRT_DLL_AF(win_gfx,
    { u"Windows.Graphics.Display.AdvancedColorInfo", create_obj<AdvancedColorInfoFactory> },
    { u"Windows.Graphics.Display.DisplayInformation", get_singleton_obj<DisplayInformationFactory> })

DEFINE_WINRT_DLL_AF(win_media,
    { u"Windows.Media.ClosedCaptioning.ClosedCaptionProperties", get_singleton_obj<ClosedCaptionPropertiesFactory> },
    { u"Windows.Media.Transcoding.MediaTranscoder", get_singleton_obj<MediaTranscoderFactory> })

DEFINE_WINRT_DLL_AF(win_media_ctrl,
    { u"Windows.Media.SystemMediaTransportControls", get_singleton_obj<SystemMediaTransportControlsFactory> },
    { u"Windows.Media.MediaControl", get_singleton_obj<MediaControlFactory> })

DEFINE_WINRT_DLL_AF(win_media_bg,
    { u"Windows.Media.Playback.BackgroundMediaPlayer", get_singleton_obj<BackgroundMediaPlayerFactory> })

DEFINE_WINRT_DLL_AF(win_media_mp,
    { u"Windows.Media.Playback.MediaPlayer", get_singleton_obj<MediaPlayerFactory> })

DEFINE_WINRT_DLL_AF(win_media_speech,
    { u"Windows.Media.SpeechRecognition.SpeechRecognitionListConstraint", create_obj<SpeechRecListConstraintFactory> },
    { u"Windows.Media.SpeechRecognition.SpeechRecognizer", get_singleton_obj<SpeechRecognizerFactory> },
    { u"Windows.Media.SpeechSynthesis.SpeechSynthesizer", get_singleton_obj<SpeechSynthesizerFactory> })

DEFINE_WINRT_DLL_AF(win_perception,
    { u"Windows.Graphics.Holographic.HolographicSpace", get_singleton_obj<HolographicSpaceFactory> },
    { u"Windows.Perception.Spatial.SpatialAnchorExporter", get_singleton_obj<SpatialAnchorExporterFactory> },
    { u"Windows.Perception.Spatial.Surfaces.SpatialSurfaceObserver", get_singleton_obj<SpatialSurfaceObserverFactory> })

DEFINE_WINRT_DLL_AF(win_onlineid,
    { u"Windows.Security.Authentication.OnlineId.OnlineIdServiceTicketRequest", get_singleton_obj<OnlineIdTicketReqFactory> },
    { u"Windows.Security.Authentication.OnlineId.OnlineIdSystemAuthenticator", get_singleton_obj<OnlineIdSystemAuthenticatorFactory> })

DEFINE_WINRT_DLL_AF(win_ucv,
    { u"Windows.Security.Credentials.UI.UserConsentVerifier", get_singleton_obj<UserConsentVerifierFactory> })

DEFINE_WINRT_DLL_AF(win_appdata,
    { u"Windows.Storage.ApplicationData", get_singleton_obj<ApplicationDataFactory> })

DEFINE_WINRT_DLL_AF(win_sysid,
    { u"Windows.System.Profile.SystemIdentification", get_singleton_obj<SystemIdentificationFactory> })

DEFINE_WINRT_DLL_AF(win_sysmfg,
    { u"Windows.System.Profile.SystemManufacturers.SmbiosInformation", get_singleton_obj<SmbiosInformationFactory> })

DEFINE_WINRT_DLL_AF(win_ui,
    { u"Windows.UI.Core.CoreWindow", get_singleton_obj<CoreWindowFactory> },
    { u"Windows.UI.ViewManagement.AccessibilitySettings", get_singleton_obj<AccessibilitySettingsFactory> },
    { u"Windows.UI.ViewManagement.InputPane", get_singleton_obj<InputPaneFactory> },
    { u"Windows.UI.ViewManagement.UISettings", get_singleton_obj<UISettingsFactory> },
    { u"Windows.UI.ViewManagement.UIViewSettings", get_singleton_obj<UIViewSettingsFactory> })

DEFINE_WINRT_DLL_AF(win_ui_textinput,
    { u"Windows.UI.ViewManagement.Core.CoreInputView", get_singleton_obj<CoreInputViewFactory> },
    { u"Windows.UI.Text.Core.CoreTextServicesManager", get_singleton_obj<CoreTextServicesManagerFactory> })

DEFINE_WINRT_DLL_AF(win_ui_xaml,
    { u"Windows.UI.ColorHelper", get_singleton_obj<ColorHelperFactory> })

DEFINE_WINRT_DLL_AF(win_web,
    { u"Windows.Data.Json.JsonArray", get_singleton_obj<JsonArrayFactory> },
    { u"Windows.Data.Json.JsonObject", get_singleton_obj<JsonObjectFactory> },
    { u"Windows.Data.Json.JsonValue", get_singleton_obj<JsonValueFactory> },
    { u"Windows.Web.WebError", get_singleton_obj<WebErrorFactory> })

DEFINE_WINRT_DLL_AF(win_gaming_input,
    { u"Windows.Gaming.Input.Gamepad", forward_registered_factory<wgi_gamepad_name> },
    { u"Windows.Gaming.Input.RawGameController", forward_registered_factory<wgi_raw_name> },
    { u"Windows.Gaming.Input.RacingWheel", forward_registered_factory<wgi_wheel_name> },
    { u"Windows.Gaming.Input.FlightStick", forward_registered_factory<wgi_stick_name> },
    { u"Windows.Gaming.Input.ArcadeStick", forward_registered_factory<wgi_arcade_name> },
    { u"Windows.Gaming.Input.Custom.GameControllerFactoryManager", forward_registered_factory<wgi_facmgr_name> },
    { u"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect", forward_registered_factory<wgi_ff_const_name> },
    { u"Windows.Gaming.Input.ForceFeedback.RampForceEffect", forward_registered_factory<wgi_ff_ramp_name> },
    { u"Windows.Gaming.Input.ForceFeedback.PeriodicForceEffect", forward_registered_factory<wgi_ff_periodic_name> },
    { u"Windows.Gaming.Input.ForceFeedback.ConditionForceEffect", forward_registered_factory<wgi_ff_cond_name> })

DEFINE_WINRT_DLL_AF(win_media_devices,
    { u"Windows.Media.Devices.MediaDevice", forward_registered_factory<media_device_name> })

/* wintypes.dll supplemental COM/WinRT plumbing exports (do not touch src/p3_com_sat.cpp) */
TT_EXPORTS("wintypes", wintypes_winrt_ext,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_wintypes_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("wpnapps", wpnapps,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_wpnapps_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("dataexchange", dataexchange,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_dataexchange_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("hvsimanagementapi", hvsimanagementapi,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_hvsimanagementapi_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

/* ============================================================================
 * 23. Native DLL Exports for P2 WinRT DLLs (Wave 1433):
 *     - windows.ui.xaml (12)
 *     - windows.devices.radios (6)
 *     - windows.perception.stub (2)
 *     - windows.storage.applicationdata (1)
 *     - appxdeploymentclient (77)
 * ============================================================================ */

namespace tt_winrt_ext {

static constexpr HRESULT E_HANDLE_                 = (HRESULT)0x80070006;
static constexpr HRESULT HRESULT_ERROR_NOT_FOUND_  = (HRESULT)0x80070490;
static constexpr HRESULT HRESULT_FILE_NOT_FOUND_   = (HRESULT)0x80070002;
static constexpr HRESULT HRESULT_PATH_NOT_FOUND_   = (HRESULT)0x80070003;

static inline HRESULT hr_from_win32_ext(uint32_t err)
{
    return err == 0 ? S_OK : (HRESULT)((err & 0xFFFFu) | 0x80070000u);
}

static inline bool is_safe_pkg_token(const std::u16string &s)
{
    if (s.empty() || s.size() > 256) return false;
    if (s.front() == u' ' || s.back() == u'.' || s.back() == u' ') return false;
    for (char16_t c : s) {
        if (c < 0x20u || c == u'\\' || c == u'/' || c == u':' || c == u'*' || c == u'?' || c == u'"' || c == u'<' || c == u'>' || c == u'|')
            return false;
    }
    if (s == u"." || s == u".." || s.find(u"..") != std::u16string::npos) return false;
    return true;
}

static inline bool has_dotdot_component(const std::u16string &p)
{
    size_t i = 0, n = p.size();
    while (i < n) {
        while (i < n && (p[i] == u'\\' || p[i] == u'/')) i++;
        size_t start = i;
        while (i < n && p[i] != u'\\' && p[i] != u'/') {
            if (p[i] < 0x20u) return true;
            i++;
        }
        size_t len = i - start;
        if (len == 2 && p[start] == u'.' && p[start + 1] == u'.') return true;
    }
    return false;
}

static inline bool is_safe_child_name(const char16_t *nm)
{
    if (!nm || !nm[0]) return false;
    if ((nm[0] == u'.' && nm[1] == 0) || (nm[0] == u'.' && nm[1] == u'.' && nm[2] == 0)) return false;
    for (size_t i = 0; nm[i]; i++) {
        if (nm[i] < 0x20u || nm[i] == u'\\' || nm[i] == u'/') return false;
    }
    return true;
}

/* Allocate a tagged handle `(tag << 24) | low24` (low24 in 1..0x00FFFFFF): never 0, never -1, disjoint across tables. */
template <class Map>
static uintptr_t alloc_tagged_handle(uint32_t &seq, uint32_t tag_byte, const Map &table)
{
    const uintptr_t tag = (uintptr_t)(tag_byte & 0x7Fu) << 24;
    for (uint32_t tries = 0; tries < 0x00FFFFFFu; tries++) {
        uint32_t low = (++seq) & 0x00FFFFFFu;
        if (low == 0) low = (++seq) & 0x00FFFFFFu;
        uintptr_t h = tag | (uintptr_t)low;
        if (h != 0 && h != (uintptr_t)-1 && table.find(h) == table.end()) return h;
    }
    return 0;
}

/* Convert a package full name (Name_Ver_Arch_Res_PubId) to family name (Name_PubId), or keep family name. */
static std::u16string extract_family_name(const std::u16string &name)
{
    size_t first_us = name.find(u'_');
    size_t last_us = name.rfind(u'_');
    if (first_us != std::u16string::npos && last_us != first_us) {
        std::u16string fam = name.substr(0, first_us);
        fam += u'_';
        fam += name.substr(last_us + 1);
        return fam;
    }
    return name;
}

/* ---- windows.ui.xaml IXamlUIPresenter ---- */

TT_GUID(IID_IXamlUIPresenter_, 0xa714944a, 0x1619, 0x4fc6, 0xb3,0x1b, 0x89,0x51,0x2e,0xf0,0x22,0xa2);

struct IXamlUIPresenter_ : tt::IInspectable {
    virtual HRESULT WINAPI get_RootElement(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI put_RootElement(tt::IInspectable *value) = 0;
    virtual HRESULT WINAPI get_ThemeKey(HSTRING *value) = 0;
    virtual HRESULT WINAPI put_ThemeKey(HSTRING value) = 0;
    virtual HRESULT WINAPI get_ThemeResourcesXaml(HSTRING *value) = 0;
    virtual HRESULT WINAPI put_ThemeResourcesXaml(HSTRING value) = 0;
    virtual HRESULT WINAPI SetSize(int32_t width, int32_t height) = 0;
    virtual HRESULT WINAPI Render() = 0;
    virtual HRESULT WINAPI Present() = 0;
};

class XamlUIPresenterImpl final : public IXamlUIPresenter_ {
    LONG refs_ = 1;
    AgileComPtr<tt::IUnknown> site_;
    AgileComPtr<tt::IInspectable> root_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string theme_key_;
    std::u16string theme_xaml_;
    int32_t width_ = 0;
    int32_t height_ = 0;
    ~XamlUIPresenterImpl() { pthread_mutex_destroy(&mu_); }
public:
    explicit XamlUIPresenterImpl(tt::IUnknown *site) { site_.set(site); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IXamlUIPresenter_) {
            AddRef();
            *ppv = static_cast<IXamlUIPresenter_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IXamlUIPresenter_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return make_hstring_out(u"Windows.UI.Xaml.Hosting.XamlUIPresenter", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_RootElement(tt::IInspectable **value) override
    {
        if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
        *value = root_.get();
        return S_OK;
    }
    HRESULT WINAPI put_RootElement(tt::IInspectable *value) override
    {
        if (value && !tt_probe_com_iface(value, 3)) return E_INVALIDARG;
        root_.set(value);
        return S_OK;
    }
    HRESULT WINAPI get_ThemeKey(HSTRING *value) override
    {
        std::u16string copy;
        { tt::ScopedLock l(mu_); copy = theme_key_; }
        return make_hstring_u16_out(copy, value);
    }
    HRESULT WINAPI put_ThemeKey(HSTRING value) override
    {
        std::u16string s;
        if (!read_hstring_u16(value, s)) return E_INVALIDARG;
        tt::ScopedLock l(mu_);
        theme_key_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI get_ThemeResourcesXaml(HSTRING *value) override
    {
        std::u16string copy;
        { tt::ScopedLock l(mu_); copy = theme_xaml_; }
        return make_hstring_u16_out(copy, value);
    }
    HRESULT WINAPI put_ThemeResourcesXaml(HSTRING value) override
    {
        std::u16string s;
        if (!read_hstring_u16(value, s)) return E_INVALIDARG;
        tt::ScopedLock l(mu_);
        theme_xaml_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI SetSize(int32_t width, int32_t height) override
    {
        if (width < 0 || height < 0) return E_INVALIDARG;
        tt::ScopedLock l(mu_);
        width_ = width;
        height_ = height;
        return S_OK;
    }
    HRESULT WINAPI Render() override { return S_OK; }
    HRESULT WINAPI Present() override { return S_OK; }
};

struct XamlGlobalModuleParams {
    uint32_t cbSize;
    uint32_t flags;
    uint32_t errorContextTlsIndex;
    uint32_t deferredInvokeDisabled;
};

static pthread_mutex_t g_xaml_override_mu = PTHREAD_MUTEX_INITIALIZER;
static tt::IUnknown *g_xaml_metadata_provider = nullptr;
static tt::IUnknown *g_xaml_resource_property_bag = nullptr;
static uint32_t g_xaml_deferred_invoke_disabled = 0;
static uint32_t g_xaml_error_context_tls = 0xFFFFFFFFu;
static XamlGlobalModuleParams g_xaml_module_params = { sizeof(XamlGlobalModuleParams), 0u, 0xFFFFFFFFu, 0u };

/* ---- windows.devices.radios state ---- */

struct RadioDeviceEntry {
    uint32_t state = 0; /* 0 = stopped, 1 = started */
    std::u16string device_id;
    void *callback = nullptr;
    void *context = nullptr;
};

struct RadioMonitorEntry {
    bool running = true;
    void *callback = nullptr;
    void *context = nullptr;
};

struct RadioState {
    std::unordered_map<uintptr_t, RadioDeviceEntry> devices;
    std::unordered_map<uintptr_t, RadioMonitorEntry> monitors;
};

static pthread_mutex_t g_radio_mu = PTHREAD_MUTEX_INITIALIZER;
static RadioState *g_radio_state = nullptr;
static uint32_t g_radio_dev_seq = 0;
static uint32_t g_radio_mon_seq = 0;

static RadioState *ensure_radio_state_locked()
{
    if (!g_radio_state) g_radio_state = new (std::nothrow) RadioState();
    return g_radio_state;
}

/* ---- windows.storage.applicationdata TempState cleanup helpers ---- */

struct Win32FindDataW_ {
    uint32_t dwFileAttributes;
    uint32_t ftCreationTimeLo;
    uint32_t ftCreationTimeHi;
    uint32_t ftLastAccessTimeLo;
    uint32_t ftLastAccessTimeHi;
    uint32_t ftLastWriteTimeLo;
    uint32_t ftLastWriteTimeHi;
    uint32_t nFileSizeHigh;
    uint32_t nFileSizeLow;
    uint32_t dwReserved0;
    uint32_t dwReserved1;
    uint16_t cFileName[260];
    uint16_t cAlternateFileName[14];
};
static_assert(sizeof(Win32FindDataW_) == 592, "WIN32_FIND_DATAW ABI size");

static bool get_local_appdata_u16(std::u16string &out)
{
    out.clear();
    auto fn = lookup_api<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD)>("kernel32", "GetEnvironmentVariableW");
    if (!fn) return false;
    WCHAR buf[1024];
    DWORD n = fn((const WCHAR *)u"LOCALAPPDATA", buf, 1024);
    if (n == 0 || n >= 1024) return false;
    out.assign((const char16_t *)buf, n);
    while (!out.empty() && (out.back() == u'\\' || out.back() == u'/')) out.pop_back();
    return !out.empty();
}

static void cleanup_dir_contents(const std::u16string &dir, int depth)
{
    if (depth > 16) return;
    auto attrs      = lookup_api<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
    auto find_first = lookup_api<HANDLE (WINAPI *)(const WCHAR *, Win32FindDataW_ *)>("kernel32", "FindFirstFileW");
    auto find_next  = lookup_api<BOOL (WINAPI *)(HANDLE, Win32FindDataW_ *)>("kernel32", "FindNextFileW");
    auto find_close = lookup_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "FindClose");
    auto set_attrs  = lookup_api<BOOL (WINAPI *)(const WCHAR *, DWORD)>("kernel32", "SetFileAttributesW");
    auto del_file   = lookup_api<BOOL (WINAPI *)(const WCHAR *)>("kernel32", "DeleteFileW");
    auto rm_dir     = lookup_api<BOOL (WINAPI *)(const WCHAR *)>("kernel32", "RemoveDirectoryW");
    if (!attrs || !find_first || !find_next || !find_close || !del_file || !rm_dir) return;

    DWORD da = attrs((const WCHAR *)dir.c_str());
    if (da == 0xFFFFFFFFu || !(da & 0x10u) || (da & 0x400u)) return;

    std::u16string pat = dir + u"\\*";
    Win32FindDataW_ fd{};
    HANDLE h = find_first((const WCHAR *)pat.c_str(), &fd);
    if (h == (HANDLE)(intptr_t)-1) return;
    do {
        const char16_t *nm = (const char16_t *)fd.cFileName;
        if (!is_safe_child_name(nm)) continue;
        if (fd.dwFileAttributes & 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */) continue;
        std::u16string child = dir + u"\\" + nm;
        DWORD ca = attrs((const WCHAR *)child.c_str());
        if (ca == 0xFFFFFFFFu || (ca & 0x400u)) continue;
        if ((fd.dwFileAttributes & 0x10u) || (ca & 0x10u)) {
            cleanup_dir_contents(child, depth + 1);
            rm_dir((const WCHAR *)child.c_str());
        } else {
            if ((ca & 0x1u /* FILE_ATTRIBUTE_READONLY */) && set_attrs)
                set_attrs((const WCHAR *)child.c_str(), 0x80u /* FILE_ATTRIBUTE_NORMAL */);
            del_file((const WCHAR *)child.c_str());
        }
    } while (find_next(h, &fd));
    find_close(h);
}

/* ---- appxdeploymentclient state ---- */

struct AppxPackageRecord {
    std::u16string full_name;
    std::u16string family_name;
    std::u16string install_location;
    std::u16string metadata_root;
    bool staged = false;
    bool registered = false;
    bool store_signed = false;
    bool all_users_pbr = false;
    bool fta_populated = false;
    bool acls_repaired = false;
    bool pri_generated = false;
    uint32_t status_flags = 0;
    std::vector<std::u16string> users;
    std::vector<std::u16string> containers;
    std::vector<std::u16string> content_groups;
};

struct AppxNotificationEntry {
    uint64_t cookie = 0;
    std::u16string user_sid;
    std::u16string type_key;
    void *callback = nullptr;
    void *context = nullptr;
};

struct AppxRange {
    uint64_t offset;
    uint64_t length;
};

struct AppxApplicabilityInfo {
    WCHAR *packageUri;
    uint32_t applicability;
    uint32_t flags;
};

struct AppxDownloadEntry {
    std::u16string package_full_name;
    std::u16string source_uri;
    bool active = true;
    std::vector<AppxRange> ranges;
};

struct AppxDataSourceEntry {
    std::u16string source_name;
    void *callback = nullptr;
    void *context = nullptr;
    bool running = false;
    std::vector<AppxRange> ranges;
};

struct AppxDeployState {
    std::unordered_map<std::u16string, AppxPackageRecord> packages; /* key: lower full_name */
    std::unordered_map<std::u16string, bool> registered_families;   /* key: lower user|family */
    std::unordered_map<std::u16string, bool> shared_local_folders;  /* key: lower family */
    std::unordered_map<uint64_t, AppxNotificationEntry> notifications;
    std::unordered_map<std::u16string, std::u16string> notif_payloads; /* key: lower user|type */
    std::unordered_map<uintptr_t, AppxDownloadEntry> downloads;
    std::unordered_map<uintptr_t, AppxDataSourceEntry> datasources;
    uint64_t next_notif_cookie = 0;
    uint32_t next_dl_seq = 0;
    uint32_t next_ds_seq = 0;
    uint32_t maintenance_runs = 0;
    uint32_t recovery_runs = 0;
    bool prestage_cleanup_armed = false;
};

static pthread_mutex_t g_appx_mu = PTHREAD_MUTEX_INITIALIZER;
static AppxDeployState *g_appx_state = nullptr;

static AppxDeployState *ensure_appx_state_locked()
{
    if (!g_appx_state) g_appx_state = new (std::nothrow) AppxDeployState();
    return g_appx_state;
}

static HRESULT bump_appx_counter(bool recovery)
{
    tt::ScopedLock l(g_appx_mu);
    auto *st = ensure_appx_state_locked();
    if (!st) return E_OUTOFMEMORY;
    if (recovery) st->recovery_runs++;
    else st->maintenance_runs++;
    return S_OK;
}

static bool lookup_kbase_pkg_path(const std::u16string &full, std::u16string &path_out)
{
    auto fn = lookup_api<LONG (WINAPI *)(const WCHAR *, uint32_t *, WCHAR *)>("kernelbase", "GetPackagePathByFullName");
    if (!fn) return false;
    uint32_t len = 0;
    LONG r = fn((const WCHAR *)full.c_str(), &len, nullptr);
    if (r != ERROR_INSUFFICIENT_BUFFER || len == 0 || len > 32768) return false;
    std::u16string buf(len, u'\0');
    r = fn((const WCHAR *)full.c_str(), &len, (WCHAR *)&buf[0]);
    if (r != ERROR_SUCCESS) return false;
    while (!buf.empty() && buf.back() == u'\0') buf.pop_back();
    path_out = std::move(buf);
    return true;
}

static bool lookup_kbase_family_first(const std::u16string &family, std::u16string &full_out)
{
    auto fn = lookup_api<LONG (WINAPI *)(const WCHAR *, uint32_t *, WCHAR **, uint32_t *, WCHAR *)>("kernelbase", "GetPackagesByPackageFamily");
    if (!fn) return false;
    uint32_t count = 0, buflen = 0;
    LONG r = fn((const WCHAR *)family.c_str(), &count, nullptr, &buflen, nullptr);
    if (r != ERROR_INSUFFICIENT_BUFFER || count == 0 || buflen == 0 || count > 4096 || buflen > 65536) return false;
    std::vector<WCHAR *> ptrs(count);
    std::vector<WCHAR> buf(buflen);
    r = fn((const WCHAR *)family.c_str(), &count, ptrs.data(), &buflen, buf.data());
    if (r != ERROR_SUCCESS || count == 0 || !ptrs[0]) return false;
    full_out.assign((const char16_t *)ptrs[0]);
    return true;
}

static uint32_t eval_pkg_applicability(const std::u16string &uri_or_name)
{
    std::u16string low = tt_u16_ascii_lower(uri_or_name);
    if (low.find(u"_arm64_") != std::u16string::npos || low.find(u"_arm_") != std::u16string::npos)
        return 0u; /* not applicable on x86/x64 */
#if !TT_64
    if (low.find(u"_x64_") != std::u16string::npos)
        return 0u; /* 64-bit package not applicable on 32-bit process */
#endif
    return 1u; /* applicable */
}

static bool read_wstr_array(const WCHAR *const *arr, uint32_t count, std::vector<std::u16string> &out)
{
    out.clear();
    if (count == 0) return true;
    if (count > 1024 || !tt_probe_read_array(arr, count, sizeof(WCHAR *))) return false;
    out.reserve(count);
    for (uint32_t i = 0; i < count; i++) {
        std::u16string s;
        if (!tt_read_guest_wstr(arr[i], s, 4096, false) || s.empty()) return false;
        out.push_back(std::move(s));
    }
    return true;
}

static void add_unique_ci(std::vector<std::u16string> &vec, const std::u16string &val)
{
    for (const auto &e : vec) {
        if (tt_u16_ieq(e, val)) return;
    }
    vec.push_back(val);
}

static bool is_non_reparse_dir(DWORD (WINAPI *attrs)(const WCHAR *), const std::u16string &p)
{
    DWORD a = attrs((const WCHAR *)p.c_str());
    return a != 0xFFFFFFFFu && (a & 0x10u) && !(a & 0x400u);
}

static bool ensure_non_reparse_dir(BOOL (WINAPI *mk)(const WCHAR *, void *), DWORD (WINAPI *attrs)(const WCHAR *),
                                   const std::u16string &p, DWORD *err_out)
{
    DWORD a = attrs((const WCHAR *)p.c_str());
    if (a != 0xFFFFFFFFu) {
        if ((a & 0x10u) && !(a & 0x400u)) return true;
        if (err_out) *err_out = 5u /* ERROR_ACCESS_DENIED */;
        return false;
    }
    if (!mk((const WCHAR *)p.c_str(), nullptr)) {
        DWORD e = tt_get_last_error();
        if (e != 183u /* ERROR_ALREADY_EXISTS */) {
            if (err_out) *err_out = e ? e : 5u;
            return false;
        }
    }
    if (!is_non_reparse_dir(attrs, p)) {
        if (err_out) *err_out = 5u;
        return false;
    }
    return true;
}

static bool create_shared_local_dir(const std::u16string &family, bool *has_local_out, DWORD *err_out)
{
    if (has_local_out) *has_local_out = false;
    if (err_out) *err_out = 0;
    if (!is_safe_pkg_token(family)) { if (err_out) *err_out = 87u; return false; }
    std::u16string local_app;
    if (!get_local_appdata_u16(local_app)) return true;
    if (has_local_out) *has_local_out = true;
    if (has_dotdot_component(local_app)) { if (err_out) *err_out = 87u; return false; }
    auto mk = lookup_api<BOOL (WINAPI *)(const WCHAR *, void *)>("kernel32", "CreateDirectoryW");
    auto attrs = lookup_api<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
    if (!mk || !attrs) { if (err_out) *err_out = 5u; return false; }
    if (!is_non_reparse_dir(attrs, local_app)) { if (err_out) *err_out = 3u /* ERROR_PATH_NOT_FOUND */; return false; }
    std::u16string p1 = local_app + u"\\Packages";
    std::u16string p2 = p1 + u"\\" + family;
    std::u16string p3 = p2 + u"\\SharedLocal";
    return ensure_non_reparse_dir(mk, attrs, p1, err_out) &&
           ensure_non_reparse_dir(mk, attrs, p2, err_out) &&
           ensure_non_reparse_dir(mk, attrs, p3, err_out);
}

static uint32_t query_pkg_reg_status(const std::u16string &sid, const std::u16string &full)
{
    bool registered = false;
    {
        tt::ScopedLock l(g_appx_mu);
        if (g_appx_state) {
            auto it = g_appx_state->packages.find(tt_u16_ascii_lower(full));
            if (it != g_appx_state->packages.end() && it->second.registered) {
                if (sid.empty() || it->second.users.empty()) {
                    registered = true;
                } else {
                    for (const auto &u : it->second.users) {
                        if (tt_u16_ieq(u, sid)) { registered = true; break; }
                    }
                }
            }
        }
    }
    if (registered) return 1u;
    std::u16string path;
    return lookup_kbase_pkg_path(full, path) ? 1u : 0u;
}

static bool query_family_registered(const std::u16string &sid, const std::u16string &fam)
{
    std::u16string lf = tt_u16_ascii_lower(fam);
    std::u16string ls = tt_u16_ascii_lower(sid);
    bool found = false;
    {
        tt::ScopedLock l(g_appx_mu);
        if (g_appx_state) {
            if (g_appx_state->registered_families.count(ls + u"|" + lf) ||
                g_appx_state->registered_families.count(u"|" + lf))
                found = true;
        }
    }
    if (found) return true;
    std::u16string full;
    return lookup_kbase_family_first(fam, full);
}

} // namespace tt_winrt_ext

/* ---- windows.ui.xaml native exports (12) ---- */

static WINAPI HRESULT tt_xaml_CreateString(const WCHAR *sourceString, uint32_t length, HSTRING *string)
{
    if (!string || !tt_mem_writable(string, sizeof(HSTRING))) return E_INVALIDARG;
    *string = nullptr;
    if (length > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)length, sizeof(WCHAR), &bytes)) return E_OUTOFMEMORY;
        if (!sourceString || !tt_mem_readable(sourceString, bytes)) return E_POINTER;
    }
    auto fn = tt_winrt_ext::lookup_api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString");
    return fn ? fn(sourceString, length, string) : tt_winrt_ext::E_UNEXPECTED_;
}

static WINAPI HRESULT tt_xaml_DeleteString(HSTRING string)
{
    if (string && !tt_mem_readable(string, 16 + sizeof(void *))) return E_INVALIDARG;
    auto fn = tt_winrt_ext::lookup_api<HRESULT (WINAPI *)(HSTRING)>("combase", "WindowsDeleteString");
    return fn ? fn(string) : tt_winrt_ext::E_UNEXPECTED_;
}

static WINAPI uint32_t tt_xaml_GetStringLen(HSTRING string)
{
    if (!string || !tt_mem_readable(string, 16 + sizeof(void *))) return 0;
    auto fn = tt_winrt_ext::lookup_api<uint32_t (WINAPI *)(HSTRING)>("combase", "WindowsGetStringLen");
    return fn ? fn(string) : 0;
}

static WINAPI const WCHAR *tt_xaml_GetStringRawBuffer(HSTRING string, uint32_t *length)
{
    static const char16_t kEmptyW[] = u"";
    if (length) {
        if (!tt_mem_writable(length, sizeof(uint32_t))) return (const WCHAR *)kEmptyW;
        *length = 0;
    }
    if (string && !tt_mem_readable(string, 16 + sizeof(void *))) return (const WCHAR *)kEmptyW;
    auto fn = tt_winrt_ext::lookup_api<const WCHAR *(WINAPI *)(HSTRING, uint32_t *)>("combase", "WindowsGetStringRawBuffer");
    return fn ? fn(string, length) : (const WCHAR *)kEmptyW;
}

static WINAPI HRESULT tt_xaml_InitializeXamlDiagnosticsEx(
    const WCHAR *endPointName, DWORD pid, const WCHAR *wszDllXamlDiagnostics,
    const WCHAR *wszTAPDllName, GUID tapClsid, const WCHAR *wszInitializationData)
{
    std::u16string ep, diag_dll, tap_dll, init_data;
    if (!tt_read_guest_wstr(endPointName, ep, 4096, false) || ep.empty()) return E_INVALIDARG;
    if (pid == 0) return E_INVALIDARG;
    if (!tt_read_guest_wstr(wszDllXamlDiagnostics, diag_dll, 4096, true)) return E_INVALIDARG;
    if (!tt_read_guest_wstr(wszTAPDllName, tap_dll, 4096, false) || tap_dll.empty()) return E_INVALIDARG;
    if (!tt_read_guest_wstr(wszInitializationData, init_data, 32768, true)) return E_INVALIDARG;
    static constexpr GUID kZeroGuid{};
    if (memcmp(&tapClsid, &kZeroGuid, sizeof(GUID)) == 0) return E_INVALIDARG;
    auto get_pid = tt_winrt_ext::lookup_api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentProcessId");
    if (!get_pid || pid != get_pid()) {
        auto open_proc = tt_winrt_ext::lookup_api<HANDLE (WINAPI *)(DWORD, BOOL, DWORD)>("kernel32", "OpenProcess");
        auto close_h   = tt_winrt_ext::lookup_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
        HANDLE hp = open_proc ? open_proc(0x1000u /* PROCESS_QUERY_LIMITED_INFORMATION */, FALSE, pid) : nullptr;
        if (!hp) return E_INVALIDARG;
        if (close_h) close_h(hp);
    }
    /* Desktop Win32 process has no hosted UWP XAML visual tree diagnostics endpoint active. */
    return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
}

static WINAPI HRESULT tt_xaml_CreateXamlUIPresenter(tt::IUnknown *presentSite, tt::IInspectable **presenter)
{
    if (!tt_probe_out_ptr((void **)presenter)) return E_POINTER;
    if (!presentSite || !tt_probe_com_iface(presentSite, 3)) return E_INVALIDARG;
    auto *obj = new (std::nothrow) tt_winrt_ext::XamlUIPresenterImpl(presentSite);
    if (!obj) return E_OUTOFMEMORY;
    *presenter = obj;
    return S_OK;
}

static WINAPI HRESULT tt_xaml_DisableDeferredInvoke(void)
{
    __atomic_store_n(&tt_winrt_ext::g_xaml_deferred_invoke_disabled, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&tt_winrt_ext::g_xaml_module_params.deferredInvokeDisabled, 1u, __ATOMIC_RELEASE);
    return S_OK;
}

static WINAPI HRESULT tt_xaml_GetDependencyObjectAddress(tt::IUnknown *obj, uint64_t *address)
{
    if (!tt_probe_write_obj(address)) return E_POINTER;
    *address = 0;
    if (!obj || !tt_probe_com_iface(obj, 3)) return E_INVALIDARG;
    void *canon = nullptr;
    if (obj->QueryInterface(IID_IUnknown, &canon) == S_OK && canon) {
        *address = (uint64_t)(uintptr_t)canon;
        static_cast<tt::IUnknown *>(canon)->Release();
        return S_OK;
    }
    *address = (uint64_t)(uintptr_t)obj;
    return S_OK;
}

static WINAPI uint32_t tt_xaml_GetErrorContextIndex(void)
{
    uint32_t idx = __atomic_load_n(&tt_winrt_ext::g_xaml_error_context_tls, __ATOMIC_ACQUIRE);
    if (idx != 0xFFFFFFFFu) return idx;
    auto tls_alloc = tt_winrt_ext::lookup_api<DWORD (WINAPI *)(void)>("kernel32", "TlsAlloc");
    auto tls_free  = tt_winrt_ext::lookup_api<BOOL (WINAPI *)(DWORD)>("kernel32", "TlsFree");
    if (!tls_alloc) return 0xFFFFFFFFu;
    DWORD fresh = tls_alloc();
    if (fresh == 0xFFFFFFFFu) return 0xFFFFFFFFu;
    uint32_t expected = 0xFFFFFFFFu;
    if (__atomic_compare_exchange_n(&tt_winrt_ext::g_xaml_error_context_tls, &expected, (uint32_t)fresh,
                                    false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&tt_winrt_ext::g_xaml_module_params.errorContextTlsIndex, (uint32_t)fresh, __ATOMIC_RELEASE);
        return (uint32_t)fresh;
    }
    if (tls_free) tls_free(fresh);
    return expected;
}

static WINAPI HRESULT tt_xaml_GetGlobalModuleParams(void **params)
{
    if (!tt_probe_out_ptr(params)) return E_POINTER;
    uint32_t tls_idx = tt_xaml_GetErrorContextIndex();
    uint32_t def_dis = __atomic_load_n(&tt_winrt_ext::g_xaml_deferred_invoke_disabled, __ATOMIC_ACQUIRE);
    __atomic_store_n(&tt_winrt_ext::g_xaml_module_params.errorContextTlsIndex, tls_idx, __ATOMIC_RELEASE);
    __atomic_store_n(&tt_winrt_ext::g_xaml_module_params.deferredInvokeDisabled, def_dis, __ATOMIC_RELEASE);
    *params = &tt_winrt_ext::g_xaml_module_params;
    return S_OK;
}

static WINAPI HRESULT tt_xaml_OverrideXamlMetadataProvider(tt::IUnknown *provider)
{
    if (provider && !tt_probe_com_iface(provider, 3)) return E_INVALIDARG;
    if (provider) provider->AddRef();
    tt::IUnknown *old = nullptr;
    {
        tt::ScopedLock l(tt_winrt_ext::g_xaml_override_mu);
        old = tt_winrt_ext::g_xaml_metadata_provider;
        tt_winrt_ext::g_xaml_metadata_provider = provider;
    }
    if (old) old->Release();
    return S_OK;
}

static WINAPI HRESULT tt_xaml_OverrideXamlResourcePropertyBag(tt::IUnknown *bag)
{
    if (bag && !tt_probe_com_iface(bag, 3)) return E_INVALIDARG;
    if (bag) bag->AddRef();
    tt::IUnknown *old = nullptr;
    {
        tt::ScopedLock l(tt_winrt_ext::g_xaml_override_mu);
        old = tt_winrt_ext::g_xaml_resource_property_bag;
        tt_winrt_ext::g_xaml_resource_property_bag = bag;
    }
    if (old) old->Release();
    return S_OK;
}

/* ---- windows.devices.radios native exports (6) ---- */

static WINAPI HRESULT tt_RadioDeviceCreate(const WCHAR *deviceId, void *callback, void *context, HANDLE *radioHandle)
{
    if (!tt_probe_out_ptr((void **)radioHandle)) return E_POINTER;
    std::u16string id;
    if (!tt_read_guest_wstr(deviceId, id, 1024, true)) return E_INVALIDARG;
    uintptr_t h = 0;
    {
        tt::ScopedLock l(tt_winrt_ext::g_radio_mu);
        auto *st = tt_winrt_ext::ensure_radio_state_locked();
        if (!st) return E_OUTOFMEMORY;
        h = tt_winrt_ext::alloc_tagged_handle(tt_winrt_ext::g_radio_dev_seq, 0x52u, st->devices);
        if (!h) return E_OUTOFMEMORY;
        st->devices.emplace(h, tt_winrt_ext::RadioDeviceEntry{ 0u, std::move(id), callback, context });
    }
    *radioHandle = (HANDLE)h;
    return S_OK;
}

static WINAPI HRESULT tt_RadioDeviceStart(HANDLE radioHandle)
{
    if (!radioHandle) return tt_winrt_ext::E_HANDLE_;
    tt::ScopedLock l(tt_winrt_ext::g_radio_mu);
    if (!tt_winrt_ext::g_radio_state) return tt_winrt_ext::E_HANDLE_;
    auto it = tt_winrt_ext::g_radio_state->devices.find((uintptr_t)radioHandle);
    if (it == tt_winrt_ext::g_radio_state->devices.end()) return tt_winrt_ext::E_HANDLE_;
    it->second.state = 1u;
    return S_OK;
}

static WINAPI HRESULT tt_RadioDeviceStop(HANDLE radioHandle)
{
    if (!radioHandle) return tt_winrt_ext::E_HANDLE_;
    tt::ScopedLock l(tt_winrt_ext::g_radio_mu);
    if (!tt_winrt_ext::g_radio_state) return tt_winrt_ext::E_HANDLE_;
    auto it = tt_winrt_ext::g_radio_state->devices.find((uintptr_t)radioHandle);
    if (it == tt_winrt_ext::g_radio_state->devices.end()) return tt_winrt_ext::E_HANDLE_;
    it->second.state = 0u;
    return S_OK;
}

static WINAPI HRESULT tt_RadioDeviceDelete(HANDLE radioHandle)
{
    if (!radioHandle) return tt_winrt_ext::E_HANDLE_;
    tt::ScopedLock l(tt_winrt_ext::g_radio_mu);
    if (!tt_winrt_ext::g_radio_state) return tt_winrt_ext::E_HANDLE_;
    if (tt_winrt_ext::g_radio_state->devices.erase((uintptr_t)radioHandle) == 0)
        return tt_winrt_ext::E_HANDLE_;
    return S_OK;
}

static WINAPI HRESULT tt_StartRadioMonitor(void *callback, void *context, HANDLE *monitorHandle)
{
    if (!tt_probe_out_ptr((void **)monitorHandle)) return E_POINTER;
    uintptr_t h = 0;
    {
        tt::ScopedLock l(tt_winrt_ext::g_radio_mu);
        auto *st = tt_winrt_ext::ensure_radio_state_locked();
        if (!st) return E_OUTOFMEMORY;
        h = tt_winrt_ext::alloc_tagged_handle(tt_winrt_ext::g_radio_mon_seq, 0x53u, st->monitors);
        if (!h) return E_OUTOFMEMORY;
        st->monitors.emplace(h, tt_winrt_ext::RadioMonitorEntry{ true, callback, context });
    }
    *monitorHandle = (HANDLE)h;
    return S_OK;
}

static WINAPI HRESULT tt_StopRadioMonitor(HANDLE monitorHandle)
{
    if (!monitorHandle) return tt_winrt_ext::E_HANDLE_;
    tt::ScopedLock l(tt_winrt_ext::g_radio_mu);
    if (!tt_winrt_ext::g_radio_state) return tt_winrt_ext::E_HANDLE_;
    if (tt_winrt_ext::g_radio_state->monitors.erase((uintptr_t)monitorHandle) == 0)
        return tt_winrt_ext::E_HANDLE_;
    return S_OK;
}

/* ---- windows.perception.stub native exports (2) ---- */

TT_GUID(CLSID_PerceptionPSFactory_, 0x9190e275, 0x7051, 0x454e, 0x9b,0x8e, 0x8f,0xe4,0x8c,0xb2,0x81,0x49);
static const void *const g_perception_pfi_list[] = { nullptr };

static WINAPI HRESULT tt_perception_GetActivationFactory(HSTRING cls, tt::IActivationFactory **out)
{
    return tt_win_perception_DllGetActivationFactory(cls, out);
}

static WINAPI void tt_perception_GetProxyDllInfo(const void ***ppProxyFileInfo, const GUID **ppClsid)
{
    if (ppProxyFileInfo && tt_mem_writable(ppProxyFileInfo, sizeof(*ppProxyFileInfo)))
        *ppProxyFileInfo = (const void **)g_perception_pfi_list;
    if (ppClsid && tt_mem_writable(ppClsid, sizeof(*ppClsid)))
        *ppClsid = &CLSID_PerceptionPSFactory_;
}

/* ---- windows.storage.applicationdata native export (1) ---- */

static WINAPI HRESULT tt_appdata_CleanupTemporaryState(void)
{
    std::u16string local_app;
    if (!tt_winrt_ext::get_local_appdata_u16(local_app)) return S_OK;
    if (tt_winrt_ext::has_dotdot_component(local_app)) return E_INVALIDARG;
    auto find_first = tt_winrt_ext::lookup_api<HANDLE (WINAPI *)(const WCHAR *, tt_winrt_ext::Win32FindDataW_ *)>("kernel32", "FindFirstFileW");
    auto find_next  = tt_winrt_ext::lookup_api<BOOL (WINAPI *)(HANDLE, tt_winrt_ext::Win32FindDataW_ *)>("kernel32", "FindNextFileW");
    auto find_close = tt_winrt_ext::lookup_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "FindClose");
    auto attrs      = tt_winrt_ext::lookup_api<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
    if (!find_first || !find_next || !find_close || !attrs) return S_OK;

    if (!tt_winrt_ext::is_non_reparse_dir(attrs, local_app)) return S_OK;
    std::u16string pkgs = local_app + u"\\Packages";
    if (!tt_winrt_ext::is_non_reparse_dir(attrs, pkgs)) return S_OK;

    std::u16string pat = pkgs + u"\\*";
    tt_winrt_ext::Win32FindDataW_ fd{};
    HANDLE h = find_first((const WCHAR *)pat.c_str(), &fd);
    if (h == (HANDLE)(intptr_t)-1) return S_OK;
    do {
        const char16_t *nm = (const char16_t *)fd.cFileName;
        if (!tt_winrt_ext::is_safe_child_name(nm)) continue;
        std::u16string pkg_dir(nm);
        if (!tt_winrt_ext::is_safe_pkg_token(pkg_dir)) continue;
        if (!(fd.dwFileAttributes & 0x10u) || (fd.dwFileAttributes & 0x400u)) continue;
        std::u16string p_pkg = pkgs + u"\\" + pkg_dir;
        if (!tt_winrt_ext::is_non_reparse_dir(attrs, p_pkg)) continue;
        std::u16string ts = p_pkg + u"\\TempState";
        if (tt_winrt_ext::is_non_reparse_dir(attrs, ts))
            tt_winrt_ext::cleanup_dir_contents(ts, 0);
    } while (find_next(h, &fd));
    find_close(h);
    return S_OK;
}

/* ---- appxdeploymentclient native exports (77) ---- */

static WINAPI HRESULT tt_appx_IsPackageInstalled(const WCHAR *packageFullName, BOOL *isInstalled)
{
    if (!tt_probe_write_obj(isInstalled)) return E_POINTER;
    *isInstalled = FALSE;
    std::u16string full;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    std::u16string key = tt_u16_ascii_lower(full);
    bool installed = false;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state) {
            auto it = tt_winrt_ext::g_appx_state->packages.find(key);
            if (it != tt_winrt_ext::g_appx_state->packages.end() && (it->second.registered || it->second.staged))
                installed = true;
        }
    }
    if (!installed) {
        std::u16string path;
        installed = tt_winrt_ext::lookup_kbase_pkg_path(full, path);
    }
    *isInstalled = installed ? TRUE : FALSE;
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxGetPackageInstalledLocation(const WCHAR *packageFullName, WCHAR **installedLocation)
{
    if (!tt_probe_out_ptr((void **)installedLocation)) return E_POINTER;
    std::u16string full;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    std::u16string path;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state) {
            auto it = tt_winrt_ext::g_appx_state->packages.find(tt_u16_ascii_lower(full));
            if (it != tt_winrt_ext::g_appx_state->packages.end() &&
                (it->second.staged || it->second.registered) &&
                !it->second.install_location.empty())
                path = it->second.install_location;
        }
    }
    if (path.empty() && !tt_winrt_ext::lookup_kbase_pkg_path(full, path))
        return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    WCHAR *dup = tt_co_wcsdup_alloc((const WCHAR *)path.c_str());
    if (!dup) return E_OUTOFMEMORY;
    *installedLocation = dup;
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxGetStagedPackageFullNameFromFamilyName(const WCHAR *packageFamilyName, WCHAR **packageFullName)
{
    if (!tt_probe_out_ptr((void **)packageFullName)) return E_POINTER;
    std::u16string fam;
    if (!tt_read_guest_wstr(packageFamilyName, fam, 256, false) || fam.empty()) return E_INVALIDARG;
    std::u16string found;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state) {
            for (const auto &kv : tt_winrt_ext::g_appx_state->packages) {
                if ((kv.second.staged || kv.second.registered) && tt_u16_ieq(kv.second.family_name, fam)) {
                    found = kv.second.full_name;
                    break;
                }
            }
        }
    }
    if (found.empty() && !tt_winrt_ext::lookup_kbase_family_first(fam, found))
        return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    WCHAR *dup = tt_co_wcsdup_alloc((const WCHAR *)found.c_str());
    if (!dup) return E_OUTOFMEMORY;
    *packageFullName = dup;
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxIsStagedPackageStoreSigned(const WCHAR *packageFullName, BOOL *isStoreSigned)
{
    if (!tt_probe_write_obj(isStoreSigned)) return E_POINTER;
    *isStoreSigned = FALSE;
    std::u16string full;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    bool found = false;
    bool store_signed = false;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state) {
            auto it = tt_winrt_ext::g_appx_state->packages.find(tt_u16_ascii_lower(full));
            if (it != tt_winrt_ext::g_appx_state->packages.end() && (it->second.staged || it->second.registered)) {
                found = true;
                store_signed = it->second.store_signed;
            }
        }
    }
    if (found) {
        *isStoreSigned = store_signed ? TRUE : FALSE;
        return S_OK;
    }
    std::u16string path;
    if (tt_winrt_ext::lookup_kbase_pkg_path(full, path)) return S_OK;
    return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
}

static WINAPI HRESULT tt_appx_GetPackageRegistrationStatusForUser(const WCHAR *userSid, const WCHAR *packageFullName, uint32_t *status)
{
    if (!tt_probe_write_obj(status)) return E_POINTER;
    *status = 0u;
    std::u16string sid, full;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    *status = tt_winrt_ext::query_pkg_reg_status(sid, full);
    return S_OK;
}

static WINAPI HRESULT tt_appx_GetPackageRegistrationStatusForUserAndDefaultAccount(
    const WCHAR *userSid, const WCHAR *packageFullName, uint32_t *userStatus, uint32_t *defaultAccountStatus)
{
    if (!tt_probe_write_obj(userStatus) || !tt_probe_write_obj(defaultAccountStatus)) return E_POINTER;
    *userStatus = 0u;
    *defaultAccountStatus = 0u;
    std::u16string sid, full;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    uint32_t u_st = tt_winrt_ext::query_pkg_reg_status(sid, full);
    uint32_t def_st = 0u;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state) {
            auto it = tt_winrt_ext::g_appx_state->packages.find(tt_u16_ascii_lower(full));
            if (it != tt_winrt_ext::g_appx_state->packages.end() &&
                (it->second.staged || it->second.registered) && it->second.all_users_pbr)
                def_st = 1u;
        }
    }
    *userStatus = u_st;
    *defaultAccountStatus = def_st;
    return S_OK;
}

static WINAPI HRESULT tt_appx_HasPackageFamilyBeenRegisteredForUser(const WCHAR *userSid, const WCHAR *packageFamilyName, BOOL *hasBeenRegistered)
{
    if (!tt_probe_write_obj(hasBeenRegistered)) return E_POINTER;
    *hasBeenRegistered = FALSE;
    std::u16string sid, fam;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    if (!tt_read_guest_wstr(packageFamilyName, fam, 256, false) || fam.empty()) return E_INVALIDARG;
    *hasBeenRegistered = tt_winrt_ext::query_family_registered(sid, fam) ? TRUE : FALSE;
    return S_OK;
}

static WINAPI HRESULT tt_appx_GetMetadataRootForPackage(const WCHAR *packageFullName, WCHAR **metadataRoot)
{
    if (!tt_probe_out_ptr((void **)metadataRoot)) return E_POINTER;
    std::u16string full;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    std::u16string root;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state) {
            auto it = tt_winrt_ext::g_appx_state->packages.find(tt_u16_ascii_lower(full));
            if (it != tt_winrt_ext::g_appx_state->packages.end() && (it->second.staged || it->second.registered)) {
                if (!it->second.metadata_root.empty()) root = it->second.metadata_root;
                else if (!it->second.install_location.empty()) root = it->second.install_location + u"\\AppxMetadata";
            }
        }
    }
    if (root.empty()) {
        std::u16string path;
        if (!tt_winrt_ext::lookup_kbase_pkg_path(full, path))
            return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
        root = path + u"\\AppxMetadata";
    }
    WCHAR *dup = tt_co_wcsdup_alloc((const WCHAR *)root.c_str());
    if (!dup) return E_OUTOFMEMORY;
    *metadataRoot = dup;
    return S_OK;
}

static WINAPI HRESULT tt_appx_IsPackageMetadataUnderSystemMetadata(const WCHAR *packageFullName, BOOL *isUnderSystemMetadata)
{
    if (!tt_probe_write_obj(isUnderSystemMetadata)) return E_POINTER;
    *isUnderSystemMetadata = FALSE;
    WCHAR *root = nullptr;
    HRESULT hr = tt_appx_GetMetadataRootForPackage(packageFullName, &root);
    if (hr < 0) return hr;
    std::u16string low = tt_u16_ascii_lower((const char16_t *)root);
    tt_CoTaskMemFree(root);
    if (low.find(u"\\windows\\systemapps") != std::u16string::npos ||
        low.find(u"\\programdata\\microsoft\\windows\\apprepository") != std::u16string::npos)
        *isUnderSystemMetadata = TRUE;
    return S_OK;
}

static WINAPI HRESULT tt_appx_IsSharedAppsEnabled(BOOL *isEnabled)
{
    if (!tt_probe_write_obj(isEnabled)) return E_POINTER;
    *isEnabled = FALSE;
    auto reg_get = tt_winrt_ext::lookup_api<LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *)>("advapi32", "RegGetValueW");
    if (reg_get) {
        DWORD val = 0, cb = sizeof(val);
        HANDLE hklm = (HANDLE)(ULONG_PTR)(LONG_PTR)(LONG)0x80000002;
        if (reg_get(hklm, (const WCHAR *)u"Software\\Policies\\Microsoft\\Windows\\Appx",
                    (const WCHAR *)u"SharedAppsEnabled", 0x10u /* RRF_RT_REG_DWORD */, nullptr, &val, &cb) == ERROR_SUCCESS)
            *isEnabled = val ? TRUE : FALSE;
    }
    return S_OK;
}

static WINAPI HRESULT tt_appx_CheckComCallerHasCapabilities(const WCHAR *const *capabilities, uint32_t capabilityCount, BOOL *hasCapabilities)
{
    if (!tt_probe_write_obj(hasCapabilities)) return E_POINTER;
    *hasCapabilities = FALSE;
    std::vector<std::u16string> caps;
    if (!tt_winrt_ext::read_wstr_array(capabilities, capabilityCount, caps)) return E_INVALIDARG;
    /* Unpackaged desktop Win32 caller holds full trust rather than a restricted AppContainer token. */
    *hasCapabilities = TRUE;
    return S_OK;
}

static WINAPI HRESULT tt_appx_ClientGetAllPackagesToBeInstalledForUser(const WCHAR *userSid, uint32_t *packageCount, void **packages)
{
    if (!tt_probe_write_obj(packageCount) || !tt_probe_out_ptr(packages)) return E_POINTER;
    *packageCount = 0u;
    std::u16string sid;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    std::vector<std::u16string> pending;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state) {
            for (const auto &kv : tt_winrt_ext::g_appx_state->packages) {
                if (kv.second.staged && !kv.second.registered)
                    pending.push_back(kv.second.full_name);
            }
        }
    }
    if (pending.empty()) return S_OK;
    if (pending.size() > 65536u) return E_OUTOFMEMORY;
    size_t bytes = 0;
    if (!tt::checked_mul(pending.size(), sizeof(WCHAR *), &bytes)) return E_OUTOFMEMORY;
    WCHAR **arr = (WCHAR **)tt_CoTaskMemAlloc(bytes);
    if (!arr) return E_OUTOFMEMORY;
    for (size_t i = 0; i < pending.size(); i++) {
        arr[i] = tt_co_wcsdup_alloc((const WCHAR *)pending[i].c_str());
        if (!arr[i]) {
            for (size_t j = 0; j < i; j++) tt_CoTaskMemFree(arr[j]);
            tt_CoTaskMemFree(arr);
            return E_OUTOFMEMORY;
        }
    }
    *packageCount = (uint32_t)pending.size();
    *packages = arr;
    return S_OK;
}

static WINAPI HRESULT tt_appx_ClientDeleteAllPackagesFromMainPackageArray(uint32_t packageCount, void *packages)
{
    if (packageCount == 0 || !packages) return S_OK;
    if (packageCount > 65536u || !tt_probe_read_array(packages, packageCount, sizeof(WCHAR *))) return E_INVALIDARG;
    WCHAR **arr = (WCHAR **)packages;
    for (uint32_t i = 0; i < packageCount; i++) {
        if (arr[i]) tt_CoTaskMemFree(arr[i]);
    }
    tt_CoTaskMemFree(packages);
    return S_OK;
}

static WINAPI HRESULT tt_appx_VerifyPackage(const WCHAR *packagePath, uint32_t flags)
{
    if (flags & 0xFFFF0000u) return E_INVALIDARG;
    std::u16string path;
    if (!tt_read_guest_wstr(packagePath, path, 4096, false) || path.empty()) return E_INVALIDARG;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state) {
            auto it = tt_winrt_ext::g_appx_state->packages.find(tt_u16_ascii_lower(path));
            if (it != tt_winrt_ext::g_appx_state->packages.end() && (it->second.staged || it->second.registered))
                return S_OK;
        }
    }
    auto attrs = tt_winrt_ext::lookup_api<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
    if (attrs && attrs((const WCHAR *)path.c_str()) != 0xFFFFFFFFu) return S_OK;
    return tt_winrt_ext::HRESULT_FILE_NOT_FOUND_;
}

static WINAPI HRESULT tt_appx_AppxStagePackage(
    const WCHAR *packageUri, const WCHAR *const *depUris, uint32_t depCount, uint32_t deploymentOptions, const WCHAR *volumeKey)
{
    (void)deploymentOptions;
    std::u16string uri, vol;
    std::vector<std::u16string> deps;
    if (!tt_read_guest_wstr(packageUri, uri, 4096, false) || uri.empty()) return E_INVALIDARG;
    if (!tt_winrt_ext::read_wstr_array(depUris, depCount, deps)) return E_INVALIDARG;
    if (!tt_read_guest_wstr(volumeKey, vol, 256, true)) return E_INVALIDARG;
    std::u16string key = tt_u16_ascii_lower(uri);
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    auto *st = tt_winrt_ext::ensure_appx_state_locked();
    if (!st) return E_OUTOFMEMORY;
    auto &rec = st->packages[key];
    rec.full_name = uri;
    rec.family_name = tt_winrt_ext::extract_family_name(uri);
    if (rec.install_location.empty()) rec.install_location = u"C:\\Program Files\\WindowsApps\\" + uri;
    rec.staged = true;
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxRegisterPackage(
    const WCHAR *manifestPath, const WCHAR *const *depPaths, uint32_t depCount, uint32_t deploymentOptions)
{
    (void)deploymentOptions;
    std::u16string path;
    std::vector<std::u16string> deps;
    if (!tt_read_guest_wstr(manifestPath, path, 4096, false) || path.empty()) return E_INVALIDARG;
    if (!tt_winrt_ext::read_wstr_array(depPaths, depCount, deps)) return E_INVALIDARG;
    std::u16string key = tt_u16_ascii_lower(path);
    std::u16string fam = tt_winrt_ext::extract_family_name(path);
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    auto *st = tt_winrt_ext::ensure_appx_state_locked();
    if (!st) return E_OUTOFMEMORY;
    auto &rec = st->packages[key];
    rec.full_name = path;
    rec.family_name = fam;
    if (rec.install_location.empty()) rec.install_location = u"C:\\Program Files\\WindowsApps\\" + path;
    rec.staged = true;
    rec.registered = true;
    st->registered_families[u"|" + tt_u16_ascii_lower(fam)] = true;
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxPreRegisterPackage(const WCHAR *packageFullName, const WCHAR *userSid)
{
    std::u16string full, sid;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    std::u16string key = tt_u16_ascii_lower(full);
    std::u16string fam = tt_winrt_ext::extract_family_name(full);
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    auto *st = tt_winrt_ext::ensure_appx_state_locked();
    if (!st) return E_OUTOFMEMORY;
    auto &rec = st->packages[key];
    rec.full_name = full;
    rec.family_name = fam;
    if (rec.install_location.empty()) rec.install_location = u"C:\\Program Files\\WindowsApps\\" + full;
    rec.staged = true;
    rec.registered = true;
    if (!sid.empty()) tt_winrt_ext::add_unique_ci(rec.users, sid);
    st->registered_families[tt_u16_ascii_lower(sid) + u"|" + tt_u16_ascii_lower(fam)] = true;
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxPreRegisterAllInboxPackages(const WCHAR *userSid)
{
    std::u16string sid;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    return tt_winrt_ext::bump_appx_counter(false);
}

static WINAPI HRESULT tt_appx_AppxDestagePackage(const WCHAR *packageFullName)
{
    std::u16string full;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    if (!tt_winrt_ext::g_appx_state) return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    if (tt_winrt_ext::g_appx_state->packages.erase(tt_u16_ascii_lower(full)) == 0)
        return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxRemovePackageForUserSid(const WCHAR *packageFullName, const WCHAR *userSid)
{
    std::u16string full, sid;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    if (!tt_winrt_ext::g_appx_state) return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    auto it = tt_winrt_ext::g_appx_state->packages.find(tt_u16_ascii_lower(full));
    if (it == tt_winrt_ext::g_appx_state->packages.end()) return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    if (sid.empty()) {
        it->second.users.clear();
        it->second.registered = false;
    } else {
        auto &u = it->second.users;
        bool had_users = !u.empty();
        u.erase(std::remove_if(u.begin(), u.end(), [&](const std::u16string &x) { return tt_u16_ieq(x, sid); }), u.end());
        if (had_users && u.empty()) it->second.registered = false;
    }
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxRemovePackageForAllUsers(const WCHAR *packageFullName)
{
    std::u16string full;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    if (!tt_winrt_ext::g_appx_state) return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    if (tt_winrt_ext::g_appx_state->packages.erase(tt_u16_ascii_lower(full)) == 0)
        return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxRequestRemovePackageForUser(const WCHAR *packageFullName, const WCHAR *userSid)
{
    return tt_appx_AppxRemovePackageForUserSid(packageFullName, userSid);
}

static WINAPI HRESULT tt_appx_AppxRemoveAllPackagesForUserSid(const WCHAR *userSid)
{
    std::u16string sid;
    if (!tt_read_guest_wstr(userSid, sid, 256, false) || sid.empty()) return E_INVALIDARG;
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    if (tt_winrt_ext::g_appx_state) {
        for (auto &kv : tt_winrt_ext::g_appx_state->packages) {
            auto &u = kv.second.users;
            bool had_users = !u.empty();
            u.erase(std::remove_if(u.begin(), u.end(), [&](const std::u16string &x) { return tt_u16_ieq(x, sid); }), u.end());
            if (had_users && u.empty()) kv.second.registered = false;
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxAddPackageToAllUserStoreForPbr(const WCHAR *packageFullName)
{
    std::u16string full;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    std::u16string key = tt_u16_ascii_lower(full);
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    auto *st = tt_winrt_ext::ensure_appx_state_locked();
    if (!st) return E_OUTOFMEMORY;
    auto &rec = st->packages[key];
    rec.full_name = full;
    rec.family_name = tt_winrt_ext::extract_family_name(full);
    if (rec.install_location.empty()) rec.install_location = u"C:\\Program Files\\WindowsApps\\" + full;
    rec.staged = true;
    rec.all_users_pbr = true;
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxDeletePackageFiles(const WCHAR *packageFullName, const WCHAR *packagePath)
{
    std::u16string full, path;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    if (!tt_read_guest_wstr(packagePath, path, 4096, true)) return E_INVALIDARG;
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    if (tt_winrt_ext::g_appx_state) tt_winrt_ext::g_appx_state->packages.erase(tt_u16_ascii_lower(full));
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxValidatePackagesWithOptions(const WCHAR *const *packageFullNames, uint32_t count, uint32_t options)
{
    if (options & 0xFFFF0000u) return E_INVALIDARG;
    std::vector<std::u16string> names;
    if (!tt_winrt_ext::read_wstr_array(packageFullNames, count, names)) return E_INVALIDARG;
    for (const auto &full : names) {
        BOOL inst = FALSE;
        HRESULT hr = tt_appx_IsPackageInstalled((const WCHAR *)full.c_str(), &inst);
        if (hr < 0) return hr;
        if (!inst) return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    }
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxValidatePackages(const WCHAR *const *packageFullNames, uint32_t count)
{
    return tt_appx_AppxValidatePackagesWithOptions(packageFullNames, count, 0u);
}

static WINAPI HRESULT tt_appx_EnsurePackageFamilyIsRegisteredBeforeActivation(const WCHAR *packageFamilyName, const WCHAR *userSid)
{
    std::u16string fam, sid;
    if (!tt_read_guest_wstr(packageFamilyName, fam, 256, false) || fam.empty()) return E_INVALIDARG;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state) {
            for (auto &kv : tt_winrt_ext::g_appx_state->packages) {
                if ((kv.second.staged || kv.second.registered) && tt_u16_ieq(kv.second.family_name, fam)) {
                    kv.second.registered = true;
                    if (!sid.empty()) tt_winrt_ext::add_unique_ci(kv.second.users, sid);
                    tt_winrt_ext::g_appx_state->registered_families[tt_u16_ascii_lower(sid) + u"|" + tt_u16_ascii_lower(fam)] = true;
                    return S_OK;
                }
            }
        }
    }
    std::u16string full;
    if (tt_winrt_ext::lookup_kbase_family_first(fam, full)) return S_OK;
    return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
}

static WINAPI HRESULT tt_appx_PreRegisterPackagesInContainer(const WCHAR *containerId, const WCHAR *const *packageFullNames, uint32_t count)
{
    std::u16string cid;
    std::vector<std::u16string> names;
    if (!tt_read_guest_wstr(containerId, cid, 256, false) || cid.empty()) return E_INVALIDARG;
    if (!tt_winrt_ext::read_wstr_array(packageFullNames, count, names)) return E_INVALIDARG;
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    auto *st = tt_winrt_ext::ensure_appx_state_locked();
    if (!st) return E_OUTOFMEMORY;
    for (const auto &full : names) {
        std::u16string fam = tt_winrt_ext::extract_family_name(full);
        auto &rec = st->packages[tt_u16_ascii_lower(full)];
        rec.full_name = full;
        rec.family_name = fam;
        if (rec.install_location.empty()) rec.install_location = u"C:\\Program Files\\WindowsApps\\" + full;
        rec.staged = true;
        rec.registered = true;
        tt_winrt_ext::add_unique_ci(rec.containers, cid);
        st->registered_families[u"|" + tt_u16_ascii_lower(fam)] = true;
    }
    return S_OK;
}

static WINAPI HRESULT tt_appx_EnsurePackageFamiliesAreRegisteredInContainer(const WCHAR *containerId, const WCHAR *const *familyNames, uint32_t count)
{
    std::u16string cid;
    std::vector<std::u16string> fams;
    if (!tt_read_guest_wstr(containerId, cid, 256, false) || cid.empty()) return E_INVALIDARG;
    if (!tt_winrt_ext::read_wstr_array(familyNames, count, fams)) return E_INVALIDARG;
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    auto *st = tt_winrt_ext::ensure_appx_state_locked();
    if (!st) return E_OUTOFMEMORY;
    for (const auto &fam : fams) {
        for (auto &kv : st->packages) {
            if (tt_u16_ieq(kv.second.family_name, fam)) {
                kv.second.registered = true;
                tt_winrt_ext::add_unique_ci(kv.second.containers, cid);
            }
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_appx_RemovePackageFromContainer(const WCHAR *containerId, const WCHAR *packageFullName)
{
    std::u16string cid, full;
    if (!tt_read_guest_wstr(containerId, cid, 256, false) || cid.empty()) return E_INVALIDARG;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    if (!tt_winrt_ext::g_appx_state) return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    auto it = tt_winrt_ext::g_appx_state->packages.find(tt_u16_ascii_lower(full));
    if (it == tt_winrt_ext::g_appx_state->packages.end()) return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    auto &c = it->second.containers;
    c.erase(std::remove_if(c.begin(), c.end(), [&](const std::u16string &x) { return tt_u16_ieq(x, cid); }), c.end());
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxCreateSharedLocalFolderForFamilyName(const WCHAR *packageFamilyName)
{
    std::u16string fam;
    if (!tt_read_guest_wstr(packageFamilyName, fam, 256, false) || !tt_winrt_ext::is_safe_pkg_token(fam))
        return E_INVALIDARG;
    bool has_local = false;
    DWORD err = 0;
    if (!tt_winrt_ext::create_shared_local_dir(fam, &has_local, &err))
        return tt_winrt_ext::hr_from_win32_ext(err ? err : 5u);
    if (!has_local) {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        auto *st = tt_winrt_ext::ensure_appx_state_locked();
        if (!st) return E_OUTOFMEMORY;
        st->shared_local_folders[tt_u16_ascii_lower(fam)] = true;
    }
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxCreateSharedLocalFolder(const WCHAR *packageFullName)
{
    std::u16string full;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || !tt_winrt_ext::is_safe_pkg_token(full))
        return E_INVALIDARG;
    std::u16string fam = tt_winrt_ext::extract_family_name(full);
    return tt_appx_AppxCreateSharedLocalFolderForFamilyName((const WCHAR *)fam.c_str());
}

static WINAPI HRESULT tt_appx_AppxDoesSharedLocalFolderExistForFamilyName(const WCHAR *packageFamilyName, BOOL *exists)
{
    if (!tt_probe_write_obj(exists)) return E_POINTER;
    *exists = FALSE;
    std::u16string fam;
    if (!tt_read_guest_wstr(packageFamilyName, fam, 256, false) || !tt_winrt_ext::is_safe_pkg_token(fam))
        return E_INVALIDARG;
    std::u16string local_app;
    if (tt_winrt_ext::get_local_appdata_u16(local_app)) {
        if (tt_winrt_ext::has_dotdot_component(local_app)) return E_INVALIDARG;
        auto attrs = tt_winrt_ext::lookup_api<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
        if (attrs && tt_winrt_ext::is_non_reparse_dir(attrs, local_app)) {
            std::u16string p1 = local_app + u"\\Packages";
            std::u16string p2 = p1 + u"\\" + fam;
            std::u16string p3 = p2 + u"\\SharedLocal";
            if (tt_winrt_ext::is_non_reparse_dir(attrs, p1) &&
                tt_winrt_ext::is_non_reparse_dir(attrs, p2) &&
                tt_winrt_ext::is_non_reparse_dir(attrs, p3))
                *exists = TRUE;
        }
        return S_OK;
    }
    bool found = false;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state && tt_winrt_ext::g_appx_state->shared_local_folders.count(tt_u16_ascii_lower(fam)))
            found = true;
    }
    *exists = found ? TRUE : FALSE;
    return S_OK;
}

static WINAPI HRESULT tt_appx_GetApplicability(const WCHAR *packageUri, uint32_t *applicability)
{
    if (!tt_probe_write_obj(applicability)) return E_POINTER;
    *applicability = 0u;
    std::u16string uri;
    if (!tt_read_guest_wstr(packageUri, uri, 4096, false) || uri.empty()) return E_INVALIDARG;
    *applicability = tt_winrt_ext::eval_pkg_applicability(uri);
    return S_OK;
}

static WINAPI HRESULT tt_appx_GetApplicability2(const WCHAR *packageUri, const WCHAR *targetPlatform, uint32_t *applicability)
{
    if (!tt_probe_write_obj(applicability)) return E_POINTER;
    *applicability = 0u;
    std::u16string uri, plat;
    if (!tt_read_guest_wstr(packageUri, uri, 4096, false) || uri.empty()) return E_INVALIDARG;
    if (!tt_read_guest_wstr(targetPlatform, plat, 256, true)) return E_INVALIDARG;
    *applicability = tt_winrt_ext::eval_pkg_applicability(uri);
    return S_OK;
}

static WINAPI HRESULT tt_appx_GetApplicability4(const WCHAR *packageUri, uint32_t flags, const WCHAR *targetPlatform, uint32_t *applicability)
{
    if (flags & 0xFFFF0000u) return E_INVALIDARG;
    return tt_appx_GetApplicability2(packageUri, targetPlatform, applicability);
}

static WINAPI HRESULT tt_appx_GetApplicability5(
    const WCHAR *packageUri, uint32_t flags, const WCHAR *targetPlatform, void **applicabilityInfo, uint32_t *infoCount)
{
    if (!tt_probe_out_ptr(applicabilityInfo) || !tt_probe_write_obj(infoCount)) return E_POINTER;
    *infoCount = 0u;
    if (flags & 0xFFFF0000u) return E_INVALIDARG;
    std::u16string uri, plat;
    if (!tt_read_guest_wstr(packageUri, uri, 4096, false) || uri.empty()) return E_INVALIDARG;
    if (!tt_read_guest_wstr(targetPlatform, plat, 256, true)) return E_INVALIDARG;
    auto *info = (tt_winrt_ext::AppxApplicabilityInfo *)tt_CoTaskMemAlloc(sizeof(tt_winrt_ext::AppxApplicabilityInfo));
    if (!info) return E_OUTOFMEMORY;
    info->packageUri = tt_co_wcsdup_alloc((const WCHAR *)uri.c_str());
    if (!info->packageUri) { tt_CoTaskMemFree(info); return E_OUTOFMEMORY; }
    info->applicability = tt_winrt_ext::eval_pkg_applicability(uri);
    info->flags = flags;
    *applicabilityInfo = info;
    *infoCount = 1u;
    return S_OK;
}

static WINAPI HRESULT tt_appx_DeleteApplicabilityInfoArray(uint32_t count, void *applicabilityInfo)
{
    if (count == 0 || !applicabilityInfo) return S_OK;
    if (count > 65536u || !tt_probe_read_array(applicabilityInfo, count, sizeof(tt_winrt_ext::AppxApplicabilityInfo)))
        return E_INVALIDARG;
    auto *arr = (tt_winrt_ext::AppxApplicabilityInfo *)applicabilityInfo;
    for (uint32_t i = 0; i < count; i++) {
        if (arr[i].packageUri) tt_CoTaskMemFree(arr[i].packageUri);
    }
    tt_CoTaskMemFree(applicabilityInfo);
    return S_OK;
}

static WINAPI HRESULT tt_appx_GetBundleApplicablePackages(const WCHAR *bundlePath, uint32_t *count, WCHAR ***packageNames)
{
    if (!tt_probe_write_obj(count) || !tt_probe_out_ptr((void **)packageNames)) return E_POINTER;
    *count = 0u;
    std::u16string path;
    if (!tt_read_guest_wstr(bundlePath, path, 4096, false) || path.empty()) return E_INVALIDARG;
    auto attrs = tt_winrt_ext::lookup_api<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
    bool exists = (attrs && attrs((const WCHAR *)path.c_str()) != 0xFFFFFFFFu);
    if (!exists) {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state) {
            auto it = tt_winrt_ext::g_appx_state->packages.find(tt_u16_ascii_lower(path));
            if (it != tt_winrt_ext::g_appx_state->packages.end() && (it->second.staged || it->second.registered))
                exists = true;
        }
    }
    if (!exists) return tt_winrt_ext::HRESULT_FILE_NOT_FOUND_;
    WCHAR **arr = (WCHAR **)tt_CoTaskMemAlloc(sizeof(WCHAR *));
    if (!arr) return E_OUTOFMEMORY;
    arr[0] = tt_co_wcsdup_alloc((const WCHAR *)path.c_str());
    if (!arr[0]) { tt_CoTaskMemFree(arr); return E_OUTOFMEMORY; }
    *count = 1u;
    *packageNames = arr;
    return S_OK;
}

static WINAPI HRESULT tt_appx_GetPackageApplicabilityForUserLogon(const WCHAR *userSid, const WCHAR *packageFullName, uint32_t *applicability)
{
    if (!tt_probe_write_obj(applicability)) return E_POINTER;
    *applicability = 0u;
    std::u16string sid, full;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    *applicability = tt_winrt_ext::eval_pkg_applicability(full);
    return S_OK;
}

static WINAPI HRESULT tt_appx_RegisterNotificationForUser(
    const WCHAR *userSid, const WCHAR *notificationType, void *callback, void *context, uint64_t *cookie)
{
    if (!tt_probe_write_obj(cookie)) return E_POINTER;
    *cookie = 0u;
    std::u16string sid, type;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    if (!tt_read_guest_wstr(notificationType, type, 256, false) || type.empty()) return E_INVALIDARG;
    uint64_t c = 0;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        auto *st = tt_winrt_ext::ensure_appx_state_locked();
        if (!st) return E_OUTOFMEMORY;
        c = ++st->next_notif_cookie;
        st->notifications.emplace(c, tt_winrt_ext::AppxNotificationEntry{ c, tt_u16_ascii_lower(sid), tt_u16_ascii_lower(type), callback, context });
    }
    *cookie = c;
    return S_OK;
}

static WINAPI HRESULT tt_appx_RegisterNotification(const WCHAR *notificationType, void *callback, void *context, uint64_t *cookie)
{
    return tt_appx_RegisterNotificationForUser(nullptr, notificationType, callback, context, cookie);
}

static WINAPI HRESULT tt_appx_UnregisterNotificationForUser(const WCHAR *userSid, uint64_t cookie)
{
    std::u16string sid;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    if (cookie == 0) return E_INVALIDARG;
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    if (!tt_winrt_ext::g_appx_state) return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    auto it = tt_winrt_ext::g_appx_state->notifications.find(cookie);
    if (it == tt_winrt_ext::g_appx_state->notifications.end()) return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    if (!sid.empty() && !tt_u16_ieq(it->second.user_sid, sid)) return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    tt_winrt_ext::g_appx_state->notifications.erase(it);
    return S_OK;
}

static WINAPI HRESULT tt_appx_UnregisterNotification(uint64_t cookie)
{
    return tt_appx_UnregisterNotificationForUser(nullptr, cookie);
}

static WINAPI HRESULT tt_appx_GetNotificationPayloadForUser(const WCHAR *userSid, const WCHAR *notificationType, WCHAR **payload)
{
    if (!tt_probe_out_ptr((void **)payload)) return E_POINTER;
    std::u16string sid, type;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    if (!tt_read_guest_wstr(notificationType, type, 256, false) || type.empty()) return E_INVALIDARG;
    std::u16string found;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state) {
            std::u16string k1 = tt_u16_ascii_lower(sid) + u"|" + tt_u16_ascii_lower(type);
            std::u16string k2 = u"|" + tt_u16_ascii_lower(type);
            auto it = tt_winrt_ext::g_appx_state->notif_payloads.find(k1);
            if (it == tt_winrt_ext::g_appx_state->notif_payloads.end())
                it = tt_winrt_ext::g_appx_state->notif_payloads.find(k2);
            if (it != tt_winrt_ext::g_appx_state->notif_payloads.end()) found = it->second;
        }
    }
    if (found.empty()) return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    WCHAR *dup = tt_co_wcsdup_alloc((const WCHAR *)found.c_str());
    if (!dup) return E_OUTOFMEMORY;
    *payload = dup;
    return S_OK;
}

static WINAPI HRESULT tt_appx_GetNotificationPayload(const WCHAR *notificationType, WCHAR **payload)
{
    return tt_appx_GetNotificationPayloadForUser(nullptr, notificationType, payload);
}

static WINAPI HRESULT tt_appx_NotifyPackageStatusChanged(const WCHAR *packageFullName, uint32_t statusChange)
{
    std::u16string full;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    char num[32];
    snprintf(num, sizeof(num), ":status=%u", statusChange);
    std::u16string payload = full;
    for (const char *p = num; *p; p++) payload.push_back((char16_t)*p);
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    auto *st = tt_winrt_ext::ensure_appx_state_locked();
    if (!st) return E_OUTOFMEMORY;
    auto it = st->packages.find(tt_u16_ascii_lower(full));
    if (it != st->packages.end()) it->second.status_flags = statusChange;
    st->notif_payloads[u"|packagestatuschanged"] = payload;
    return S_OK;
}

static WINAPI HRESULT tt_appx_UpdateAgentCreateDownload(const WCHAR *packageFullName, const WCHAR *sourceUri, HANDLE *downloadHandle)
{
    if (!tt_probe_out_ptr((void **)downloadHandle)) return E_POINTER;
    std::u16string full, uri;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    if (!tt_read_guest_wstr(sourceUri, uri, 4096, true)) return E_INVALIDARG;
    uintptr_t h = 0;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        auto *st = tt_winrt_ext::ensure_appx_state_locked();
        if (!st) return E_OUTOFMEMORY;
        h = tt_winrt_ext::alloc_tagged_handle(st->next_dl_seq, 0x41u, st->downloads);
        if (!h) return E_OUTOFMEMORY;
        st->downloads.emplace(h, tt_winrt_ext::AppxDownloadEntry{ std::move(full), std::move(uri), true, {} });
    }
    *downloadHandle = (HANDLE)h;
    return S_OK;
}

static WINAPI HRESULT tt_appx_UpdateAgentGetDownloadingPackageCount(uint32_t *count)
{
    if (!tt_probe_write_obj(count)) return E_POINTER;
    uint32_t active = 0;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state) {
            for (const auto &kv : tt_winrt_ext::g_appx_state->downloads) {
                if (kv.second.active) active++;
            }
        }
    }
    *count = active;
    return S_OK;
}

static WINAPI HRESULT tt_appx_UpdateAgentGetDownloadRanges(HANDLE downloadHandle, uint32_t *rangeCount, void **ranges)
{
    if (!tt_probe_write_obj(rangeCount) || !tt_probe_out_ptr(ranges)) return E_POINTER;
    *rangeCount = 0u;
    if (!downloadHandle) return tt_winrt_ext::E_HANDLE_;
    std::vector<tt_winrt_ext::AppxRange> copy;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (!tt_winrt_ext::g_appx_state) return tt_winrt_ext::E_HANDLE_;
        auto it = tt_winrt_ext::g_appx_state->downloads.find((uintptr_t)downloadHandle);
        if (it == tt_winrt_ext::g_appx_state->downloads.end()) return tt_winrt_ext::E_HANDLE_;
        copy = it->second.ranges;
    }
    if (copy.empty()) return S_OK;
    size_t bytes = 0;
    if (!tt::checked_mul(copy.size(), sizeof(tt_winrt_ext::AppxRange), &bytes)) return E_OUTOFMEMORY;
    void *mem = tt_CoTaskMemAlloc(bytes);
    if (!mem) return E_OUTOFMEMORY;
    memcpy(mem, copy.data(), bytes);
    *rangeCount = (uint32_t)copy.size();
    *ranges = mem;
    return S_OK;
}

static WINAPI HRESULT tt_appx_UpdateAgentFreeDownloadRanges(void *ranges)
{
    if (ranges) tt_CoTaskMemFree(ranges);
    return S_OK;
}

static WINAPI HRESULT tt_appx_UpdateAgentCancelAllDownloads(void)
{
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    if (tt_winrt_ext::g_appx_state) tt_winrt_ext::g_appx_state->downloads.clear();
    return S_OK;
}

static WINAPI HRESULT tt_appx_UpdateDataSourceRegister(const WCHAR *sourceName, void *callback, void *context, HANDLE *dataSourceHandle)
{
    if (!tt_probe_out_ptr((void **)dataSourceHandle)) return E_POINTER;
    std::u16string name;
    if (!tt_read_guest_wstr(sourceName, name, 512, false) || name.empty()) return E_INVALIDARG;
    uintptr_t h = 0;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        auto *st = tt_winrt_ext::ensure_appx_state_locked();
        if (!st) return E_OUTOFMEMORY;
        h = tt_winrt_ext::alloc_tagged_handle(st->next_ds_seq, 0x44u, st->datasources);
        if (!h) return E_OUTOFMEMORY;
        st->datasources.emplace(h, tt_winrt_ext::AppxDataSourceEntry{ std::move(name), callback, context, false, {} });
    }
    *dataSourceHandle = (HANDLE)h;
    return S_OK;
}

static WINAPI HRESULT tt_appx_UpdateDataSourceAddRange(HANDLE handle, uint64_t offset, uint64_t length)
{
    uint64_t end = 0;
    if (!handle) return tt_winrt_ext::E_HANDLE_;
    if (length == 0 || !tt::checked_add(offset, length, &end)) return E_INVALIDARG;
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    if (!tt_winrt_ext::g_appx_state) return tt_winrt_ext::E_HANDLE_;
    auto it_ds = tt_winrt_ext::g_appx_state->datasources.find((uintptr_t)handle);
    if (it_ds != tt_winrt_ext::g_appx_state->datasources.end()) {
        if (it_ds->second.ranges.size() >= 4096u) return E_OUTOFMEMORY;
        it_ds->second.ranges.push_back({ offset, length });
        return S_OK;
    }
    auto it_dl = tt_winrt_ext::g_appx_state->downloads.find((uintptr_t)handle);
    if (it_dl != tt_winrt_ext::g_appx_state->downloads.end()) {
        if (it_dl->second.ranges.size() >= 4096u) return E_OUTOFMEMORY;
        it_dl->second.ranges.push_back({ offset, length });
        return S_OK;
    }
    return tt_winrt_ext::E_HANDLE_;
}

static WINAPI HRESULT tt_appx_UpdateDataSourceRun(HANDLE dataSourceHandle)
{
    if (!dataSourceHandle) return tt_winrt_ext::E_HANDLE_;
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    if (!tt_winrt_ext::g_appx_state) return tt_winrt_ext::E_HANDLE_;
    auto it = tt_winrt_ext::g_appx_state->datasources.find((uintptr_t)dataSourceHandle);
    if (it == tt_winrt_ext::g_appx_state->datasources.end()) return tt_winrt_ext::E_HANDLE_;
    it->second.running = true;
    return S_OK;
}

static WINAPI HRESULT tt_appx_UpdateDataSourceCancelRun(HANDLE dataSourceHandle)
{
    if (!dataSourceHandle) return tt_winrt_ext::E_HANDLE_;
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    if (!tt_winrt_ext::g_appx_state) return tt_winrt_ext::E_HANDLE_;
    auto it = tt_winrt_ext::g_appx_state->datasources.find((uintptr_t)dataSourceHandle);
    if (it == tt_winrt_ext::g_appx_state->datasources.end()) return tt_winrt_ext::E_HANDLE_;
    it->second.running = false;
    return S_OK;
}

static WINAPI HRESULT tt_appx_RequestContentGroups(const WCHAR *packageFullName, const WCHAR *const *groupNames, uint32_t groupCount)
{
    std::u16string full;
    std::vector<std::u16string> groups;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    if (groupCount == 0 || !tt_winrt_ext::read_wstr_array(groupNames, groupCount, groups)) return E_INVALIDARG;
    std::u16string key = tt_u16_ascii_lower(full);
    bool updated = false;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state) {
            auto it = tt_winrt_ext::g_appx_state->packages.find(key);
            if (it != tt_winrt_ext::g_appx_state->packages.end() && (it->second.staged || it->second.registered)) {
                for (const auto &g : groups) tt_winrt_ext::add_unique_ci(it->second.content_groups, g);
                updated = true;
            }
        }
    }
    if (updated) return S_OK;
    std::u16string path;
    if (!tt_winrt_ext::lookup_kbase_pkg_path(full, path))
        return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
    return S_OK;
}

static WINAPI HRESULT tt_appx_RequestContentGroupsForFullTrust(const WCHAR *packageFullName, const WCHAR *const *groupNames, uint32_t groupCount)
{
    return tt_appx_RequestContentGroups(packageFullName, groupNames, groupCount);
}

static WINAPI HRESULT tt_appx_CreateCanonicalPriFile(const WCHAR *packageRoot, const WCHAR *outputPriPath)
{
    std::u16string root, out_path;
    if (!tt_read_guest_wstr(packageRoot, root, 4096, false) || root.empty()) return E_INVALIDARG;
    if (!tt_read_guest_wstr(outputPriPath, out_path, 4096, false) || out_path.empty()) return E_INVALIDARG;
    auto attrs   = tt_winrt_ext::lookup_api<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
    auto createf = tt_winrt_ext::lookup_api<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>("kernel32", "CreateFileW");
    auto writef  = tt_winrt_ext::lookup_api<BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *)>("kernel32", "WriteFile");
    auto closeh  = tt_winrt_ext::lookup_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    if (!attrs || !createf || !writef || !closeh) return tt_winrt_ext::E_UNEXPECTED_;
    DWORD ra = attrs((const WCHAR *)root.c_str());
    if (ra == 0xFFFFFFFFu || !(ra & 0x10u)) return tt_winrt_ext::HRESULT_PATH_NOT_FOUND_;
    HANDLE hf = createf((const WCHAR *)out_path.c_str(), 0x40000000u /* GENERIC_WRITE */, 0, nullptr,
                        2u /* CREATE_ALWAYS */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (hf == (HANDLE)(intptr_t)-1) return tt_winrt_ext::hr_from_win32_ext(tt_get_last_error());
    /* Minimal canonical MRM PRI2 header (32 bytes). */
    static const uint8_t kPriHdr[32] = {
        'm','r','m','_','p','r','i','2', 0,0, 1,0, 32,0,0,0,
        0,0,0,0, 0,0,0,0, 'm','r','m','_','p','r','i','2'
    };
    DWORD written = 0;
    BOOL ok = writef(hf, kPriHdr, (DWORD)sizeof(kPriHdr), &written, nullptr);
    DWORD err = ok ? 0u : tt_get_last_error();
    closeh(hf);
    if (!ok) return tt_winrt_ext::hr_from_win32_ext(err ? err : 29u /* ERROR_WRITE_FAULT */);
    if (written != (DWORD)sizeof(kPriHdr)) return tt_winrt_ext::hr_from_win32_ext(29u);
    return S_OK;
}

static WINAPI HRESULT tt_appx_GeneratePreInstalledPriFiles(const WCHAR *packageFullName)
{
    std::u16string full;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    auto *st = tt_winrt_ext::ensure_appx_state_locked();
    if (!st) return E_OUTOFMEMORY;
    auto it = st->packages.find(tt_u16_ascii_lower(full));
    if (it != st->packages.end() && (it->second.staged || it->second.registered)) it->second.pri_generated = true;
    st->maintenance_runs++;
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppInstallerUpdateAllTask(void)
{
    return tt_winrt_ext::bump_appx_counter(false);
}

static WINAPI HRESULT tt_appx_CheckAppInstallerUpdateAvailability(const WCHAR *packageFamilyName, uint32_t *availability)
{
    if (!tt_probe_write_obj(availability)) return E_POINTER;
    *availability = 0u; /* PackageUpdateAvailability_Unknown */
    std::u16string fam;
    if (!tt_read_guest_wstr(packageFamilyName, fam, 256, false) || fam.empty()) return E_INVALIDARG;
    if (tt_winrt_ext::query_family_registered(u"", fam))
        *availability = 1u; /* PackageUpdateAvailability_NoUpdates */
    return S_OK;
}

static WINAPI HRESULT tt_appx_CheckForUpdatesAndWaitForInstallerIfNeeded(const WCHAR *packageFullName, uint32_t timeoutMs)
{
    (void)timeoutMs;
    std::u16string full;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    return tt_winrt_ext::bump_appx_counter(false);
}

static WINAPI HRESULT tt_appx_AppxCleanupOrphanPackages(void)
{
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    auto *st = tt_winrt_ext::ensure_appx_state_locked();
    if (!st) return E_OUTOFMEMORY;
    for (auto it = st->packages.begin(); it != st->packages.end(); ) {
        if (!it->second.staged && !it->second.registered) it = st->packages.erase(it);
        else ++it;
    }
    st->maintenance_runs++;
    return S_OK;
}

static WINAPI HRESULT tt_appx_AppxCleanupSystemAppsMigratedToFOD(void)
{
    return tt_winrt_ext::bump_appx_counter(false);
}

static WINAPI HRESULT tt_appx_AppxCleanupWCIReparsePoints(const WCHAR *rootPath)
{
    std::u16string root;
    if (!tt_read_guest_wstr(rootPath, root, 4096, true)) return E_INVALIDARG;
    return tt_winrt_ext::bump_appx_counter(false);
}

static WINAPI HRESULT tt_appx_AppxPackageRepositoryRecoverStagedPackages(void)
{
    return tt_winrt_ext::bump_appx_counter(true);
}

static WINAPI HRESULT tt_appx_AppxPackageRepositoryRecoverUserInstalls(const WCHAR *userSid)
{
    std::u16string sid;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    return tt_winrt_ext::bump_appx_counter(true);
}

static WINAPI HRESULT tt_appx_AppxRecoverUserInstallsForUpgrade(const WCHAR *userSid)
{
    std::u16string sid;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    return tt_winrt_ext::bump_appx_counter(true);
}

static WINAPI HRESULT tt_appx_AppxPreStageCleanupRunTask(void)
{
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    auto *st = tt_winrt_ext::ensure_appx_state_locked();
    if (!st) return E_OUTOFMEMORY;
    st->prestage_cleanup_armed = false;
    st->maintenance_runs++;
    return S_OK;
}

static WINAPI HRESULT tt_appx_ReArmAppxPreStageCleanupTask(void)
{
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    auto *st = tt_winrt_ext::ensure_appx_state_locked();
    if (!st) return E_OUTOFMEMORY;
    st->prestage_cleanup_armed = true;
    return S_OK;
}

static WINAPI HRESULT tt_appx_CleanupProfileForUser(const WCHAR *userSid)
{
    std::u16string sid;
    if (!tt_read_guest_wstr(userSid, sid, 256, false) || sid.empty()) return E_INVALIDARG;
    std::u16string ls = tt_u16_ascii_lower(sid);
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    if (tt_winrt_ext::g_appx_state) {
        for (auto &kv : tt_winrt_ext::g_appx_state->packages) {
            auto &u = kv.second.users;
            bool had_users = !u.empty();
            u.erase(std::remove_if(u.begin(), u.end(), [&](const std::u16string &x) { return tt_u16_ieq(x, sid); }), u.end());
            if (had_users && u.empty()) kv.second.registered = false;
        }
        for (auto it = tt_winrt_ext::g_appx_state->notifications.begin(); it != tt_winrt_ext::g_appx_state->notifications.end(); ) {
            if (it->second.user_sid == ls) it = tt_winrt_ext::g_appx_state->notifications.erase(it);
            else ++it;
        }
        tt_winrt_ext::g_appx_state->maintenance_runs++;
    }
    return S_OK;
}

static WINAPI HRESULT tt_appx_FixJunctionsForAppsIfNecessary(const WCHAR *userSid)
{
    std::u16string sid;
    if (!tt_read_guest_wstr(userSid, sid, 256, true)) return E_INVALIDARG;
    return tt_winrt_ext::bump_appx_counter(false);
}

static WINAPI HRESULT tt_appx_PopulateProtocolAndFTA(const WCHAR *packageFullName)
{
    std::u16string full;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
    auto *st = tt_winrt_ext::ensure_appx_state_locked();
    if (!st) return E_OUTOFMEMORY;
    auto it = st->packages.find(tt_u16_ascii_lower(full));
    if (it != st->packages.end() && (it->second.staged || it->second.registered)) it->second.fta_populated = true;
    st->maintenance_runs++;
    return S_OK;
}

static WINAPI HRESULT tt_appx_RDSRecoverRequests(void)
{
    return tt_winrt_ext::bump_appx_counter(true);
}

static WINAPI HRESULT tt_appx_RepairPackageFileAcls(const WCHAR *packageFullName)
{
    std::u16string full;
    if (!tt_read_guest_wstr(packageFullName, full, 512, false) || full.empty()) return E_INVALIDARG;
    {
        tt::ScopedLock l(tt_winrt_ext::g_appx_mu);
        if (tt_winrt_ext::g_appx_state) {
            auto it = tt_winrt_ext::g_appx_state->packages.find(tt_u16_ascii_lower(full));
            if (it != tt_winrt_ext::g_appx_state->packages.end() && (it->second.staged || it->second.registered)) {
                it->second.acls_repaired = true;
                return S_OK;
            }
        }
    }
    std::u16string path;
    if (tt_winrt_ext::lookup_kbase_pkg_path(full, path)) return S_OK;
    return tt_winrt_ext::HRESULT_ERROR_NOT_FOUND_;
}

TT_EXPORTS("appxdeploymentclient", appxdeploymentclient,
    { "AppInstallerUpdateAllTask",                            (void *)tt_appx_AppInstallerUpdateAllTask },
    { "AppxAddPackageToAllUserStoreForPbr",                   (void *)tt_appx_AppxAddPackageToAllUserStoreForPbr },
    { "AppxCleanupOrphanPackages",                            (void *)tt_appx_AppxCleanupOrphanPackages },
    { "AppxCleanupSystemAppsMigratedToFOD",                   (void *)tt_appx_AppxCleanupSystemAppsMigratedToFOD },
    { "AppxCleanupWCIReparsePoints",                          (void *)tt_appx_AppxCleanupWCIReparsePoints },
    { "AppxCreateSharedLocalFolder",                          (void *)tt_appx_AppxCreateSharedLocalFolder },
    { "AppxCreateSharedLocalFolderForFamilyName",             (void *)tt_appx_AppxCreateSharedLocalFolderForFamilyName },
    { "AppxDeletePackageFiles",                               (void *)tt_appx_AppxDeletePackageFiles },
    { "AppxDestagePackage",                                   (void *)tt_appx_AppxDestagePackage },
    { "AppxDoesSharedLocalFolderExistForFamilyName",          (void *)tt_appx_AppxDoesSharedLocalFolderExistForFamilyName },
    { "AppxGetPackageInstalledLocation",                      (void *)tt_appx_AppxGetPackageInstalledLocation },
    { "AppxGetStagedPackageFullNameFromFamilyName",           (void *)tt_appx_AppxGetStagedPackageFullNameFromFamilyName },
    { "AppxIsStagedPackageStoreSigned",                       (void *)tt_appx_AppxIsStagedPackageStoreSigned },
    { "AppxPackageRepositoryRecoverStagedPackages",           (void *)tt_appx_AppxPackageRepositoryRecoverStagedPackages },
    { "AppxPackageRepositoryRecoverUserInstalls",             (void *)tt_appx_AppxPackageRepositoryRecoverUserInstalls },
    { "AppxPreRegisterAllInboxPackages",                      (void *)tt_appx_AppxPreRegisterAllInboxPackages },
    { "AppxPreRegisterPackage",                               (void *)tt_appx_AppxPreRegisterPackage },
    { "AppxPreStageCleanupRunTask",                           (void *)tt_appx_AppxPreStageCleanupRunTask },
    { "AppxRecoverUserInstallsForUpgrade",                    (void *)tt_appx_AppxRecoverUserInstallsForUpgrade },
    { "AppxRegisterPackage",                                  (void *)tt_appx_AppxRegisterPackage },
    { "AppxRemoveAllPackagesForUserSid",                      (void *)tt_appx_AppxRemoveAllPackagesForUserSid },
    { "AppxRemovePackageForAllUsers",                         (void *)tt_appx_AppxRemovePackageForAllUsers },
    { "AppxRemovePackageForUserSid",                          (void *)tt_appx_AppxRemovePackageForUserSid },
    { "AppxRequestRemovePackageForUser",                      (void *)tt_appx_AppxRequestRemovePackageForUser },
    { "AppxStagePackage",                                     (void *)tt_appx_AppxStagePackage },
    { "AppxValidatePackages",                                 (void *)tt_appx_AppxValidatePackages },
    { "AppxValidatePackagesWithOptions",                      (void *)tt_appx_AppxValidatePackagesWithOptions },
    { "CheckAppInstallerUpdateAvailability",                  (void *)tt_appx_CheckAppInstallerUpdateAvailability },
    { "CheckComCallerHasCapabilities",                        (void *)tt_appx_CheckComCallerHasCapabilities },
    { "CheckForUpdatesAndWaitForInstallerIfNeeded",           (void *)tt_appx_CheckForUpdatesAndWaitForInstallerIfNeeded },
    { "CleanupProfileForUser",                                (void *)tt_appx_CleanupProfileForUser },
    { "ClientDeleteAllPackagesFromMainPackageArray",          (void *)tt_appx_ClientDeleteAllPackagesFromMainPackageArray },
    { "ClientGetAllPackagesToBeInstalledForUser",             (void *)tt_appx_ClientGetAllPackagesToBeInstalledForUser },
    { "CreateCanonicalPriFile",                               (void *)tt_appx_CreateCanonicalPriFile },
    { "DeleteApplicabilityInfoArray",                         (void *)tt_appx_DeleteApplicabilityInfoArray },
    { "DllCanUnloadNow",                                      (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory",                              (void *)tt_appxdeploymentclient_DllGetActivationFactory },
    { "DllGetClassObject",                                    (void *)tt_winrt_ext_DllGetClassObject },
    { "EnsurePackageFamiliesAreRegisteredInContainer",        (void *)tt_appx_EnsurePackageFamiliesAreRegisteredInContainer },
    { "EnsurePackageFamilyIsRegisteredBeforeActivation",      (void *)tt_appx_EnsurePackageFamilyIsRegisteredBeforeActivation },
    { "FixJunctionsForAppsIfNecessary",                       (void *)tt_appx_FixJunctionsForAppsIfNecessary },
    { "GeneratePreInstalledPriFiles",                         (void *)tt_appx_GeneratePreInstalledPriFiles },
    { "GetApplicability",                                     (void *)tt_appx_GetApplicability },
    { "GetApplicability2",                                    (void *)tt_appx_GetApplicability2 },
    { "GetApplicability4",                                    (void *)tt_appx_GetApplicability4 },
    { "GetApplicability5",                                    (void *)tt_appx_GetApplicability5 },
    { "GetBundleApplicablePackages",                          (void *)tt_appx_GetBundleApplicablePackages },
    { "GetMetadataRootForPackage",                            (void *)tt_appx_GetMetadataRootForPackage },
    { "GetNotificationPayload",                               (void *)tt_appx_GetNotificationPayload },
    { "GetNotificationPayloadForUser",                        (void *)tt_appx_GetNotificationPayloadForUser },
    { "GetPackageApplicabilityForUserLogon",                  (void *)tt_appx_GetPackageApplicabilityForUserLogon },
    { "GetPackageRegistrationStatusForUser",                  (void *)tt_appx_GetPackageRegistrationStatusForUser },
    { "GetPackageRegistrationStatusForUserAndDefaultAccount", (void *)tt_appx_GetPackageRegistrationStatusForUserAndDefaultAccount },
    { "HasPackageFamilyBeenRegisteredForUser",                (void *)tt_appx_HasPackageFamilyBeenRegisteredForUser },
    { "IsPackageInstalled",                                   (void *)tt_appx_IsPackageInstalled },
    { "IsPackageMetadataUnderSystemMetadata",                 (void *)tt_appx_IsPackageMetadataUnderSystemMetadata },
    { "IsSharedAppsEnabled",                                  (void *)tt_appx_IsSharedAppsEnabled },
    { "NotifyPackageStatusChanged",                           (void *)tt_appx_NotifyPackageStatusChanged },
    { "PopulateProtocolAndFTA",                               (void *)tt_appx_PopulateProtocolAndFTA },
    { "PreRegisterPackagesInContainer",                       (void *)tt_appx_PreRegisterPackagesInContainer },
    { "RDSRecoverRequests",                                   (void *)tt_appx_RDSRecoverRequests },
    { "ReArmAppxPreStageCleanupTask",                         (void *)tt_appx_ReArmAppxPreStageCleanupTask },
    { "RegisterNotification",                                 (void *)tt_appx_RegisterNotification },
    { "RegisterNotificationForUser",                          (void *)tt_appx_RegisterNotificationForUser },
    { "RemovePackageFromContainer",                           (void *)tt_appx_RemovePackageFromContainer },
    { "RepairPackageFileAcls",                                (void *)tt_appx_RepairPackageFileAcls },
    { "RequestContentGroups",                                 (void *)tt_appx_RequestContentGroups },
    { "RequestContentGroupsForFullTrust",                     (void *)tt_appx_RequestContentGroupsForFullTrust },
    { "UnregisterNotification",                               (void *)tt_appx_UnregisterNotification },
    { "UnregisterNotificationForUser",                        (void *)tt_appx_UnregisterNotificationForUser },
    { "UpdateAgentCancelAllDownloads",                        (void *)tt_appx_UpdateAgentCancelAllDownloads },
    { "UpdateAgentCreateDownload",                            (void *)tt_appx_UpdateAgentCreateDownload },
    { "UpdateAgentFreeDownloadRanges",                        (void *)tt_appx_UpdateAgentFreeDownloadRanges },
    { "UpdateAgentGetDownloadRanges",                         (void *)tt_appx_UpdateAgentGetDownloadRanges },
    { "UpdateAgentGetDownloadingPackageCount",                (void *)tt_appx_UpdateAgentGetDownloadingPackageCount },
    { "UpdateDataSourceAddRange",                             (void *)tt_appx_UpdateDataSourceAddRange },
    { "UpdateDataSourceCancelRun",                            (void *)tt_appx_UpdateDataSourceCancelRun },
    { "UpdateDataSourceRegister",                             (void *)tt_appx_UpdateDataSourceRegister },
    { "UpdateDataSourceRun",                                  (void *)tt_appx_UpdateDataSourceRun },
    { "VerifyPackage",                                        (void *)tt_appx_VerifyPackage })

TT_EXPORTS("capabilityaccessmanagerclient", capabilityaccessmanagerclient,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_capabilityaccessmanagerclient_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("cryptowinrt", cryptowinrt,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_cryptowinrt_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("geolocation", geolocation,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_geolocation_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("graphicscapture", graphicscapture,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_graphicscapture_DllGetActivationFactory })

TT_EXPORTS("threadpoolwinrt", threadpoolwinrt,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_threadpoolwinrt_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.applicationmodel", windows_applicationmodel,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_appmodel_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.devices.bluetooth", windows_devices_bluetooth,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_dev_bt_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.devices.enumeration", windows_devices_enumeration,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_dev_enum_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.devices.radios", windows_devices_radios,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_dev_radios_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject },
    { "DllRegisterServer",       (void *)tt_winrt_ext_DllRegisterServer },
    { "DllUnregisterServer",     (void *)tt_winrt_ext_DllUnregisterServer },
    { "RadioDeviceCreate",       (void *)tt_RadioDeviceCreate },
    { "RadioDeviceDelete",       (void *)tt_RadioDeviceDelete },
    { "RadioDeviceStart",        (void *)tt_RadioDeviceStart },
    { "RadioDeviceStop",         (void *)tt_RadioDeviceStop },
    { "StartRadioMonitor",       (void *)tt_StartRadioMonitor },
    { "StopRadioMonitor",        (void *)tt_StopRadioMonitor })

TT_EXPORTS("windows.devices.usb", windows_devices_usb,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_dev_usb_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.globalization", windows_globalization,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_glob_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.graphics", windows_graphics,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_gfx_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.media", windows_media,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_media_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.media.mediacontrol", windows_media_mediacontrol,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_media_ctrl_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.media.playback.backgroundmediaplayer", windows_media_playback_bg,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_media_bg_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.media.playback.mediaplayer", windows_media_playback_mp,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_media_mp_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.media.speech", windows_media_speech,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_media_speech_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.perception.stub", windows_perception_stub,
    { "DllCanUnloadNow",                       (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory",               (void *)tt_win_perception_DllGetActivationFactory },
    { "DllGetActivationFactoryPerceptionStub", (void *)tt_perception_GetActivationFactory },
    { "DllGetClassObject",                     (void *)tt_winrt_ext_DllGetClassObject },
    { "GetProxyDllInfo",                       (void *)tt_perception_GetProxyDllInfo })

TT_EXPORTS("windows.security.authentication.onlineid", windows_security_onlineid,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_onlineid_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.security.credentials.ui.userconsentverifier", windows_security_ucv,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_ucv_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.storage.applicationdata", windows_storage_applicationdata,
    { "CleanupTemporaryState",   (void *)tt_appdata_CleanupTemporaryState },
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_appdata_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.system.profile.systemid", windows_system_profile_systemid,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_sysid_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.system.profile.systemmanufacturers", windows_system_profile_sysmfg,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_sysmfg_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

static WINAPI HRESULT tt_CreateControlInput(const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    /* Win11 26100: desktop threads have no UWP CoreWindow attached -> E_UNEXPECTED before riid check. */
    (void)riid;
    return tt_winrt_ext::E_UNEXPECTED_;
}

static WINAPI HRESULT tt_CreateControlInputEx(tt::IUnknown *pCoreWindow, const GUID *riid, void **ppv)
{
    /* Win11 26100: NULL/unreadable pCoreWindow returns E_POINTER without touching *ppv. */
    if (!pCoreWindow || !tt_mem_readable(pCoreWindow, sizeof(void *))) return E_POINTER;
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    auto *obj = new (std::nothrow) tt_winrt_ext::CoreComponentInputSourceImpl(pCoreWindow);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(*riid, ppv);
    obj->Release();
    return hr;
}

TT_EXPORTS("windows.ui", windows_ui,
    { "CreateControlInput",      (void *)tt_CreateControlInput },
    { "CreateControlInputEx",    (void *)tt_CreateControlInputEx },
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_ui_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject },
    { "DllRegisterServer",       (void *)tt_winrt_ext_DllRegisterServer },
    { "DllUnregisterServer",     (void *)tt_winrt_ext_DllUnregisterServer })

TT_EXPORTS("windows.ui.core.textinput", windows_ui_core_textinput,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_ui_textinput_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.ui.xaml", windows_ui_xaml,
    { "CreateString",                    (void *)tt_xaml_CreateString },
    { "CreateXamlUIPresenter",           (void *)tt_xaml_CreateXamlUIPresenter },
    { "DeleteString",                    (void *)tt_xaml_DeleteString },
    { "DisableDeferredInvoke",           (void *)tt_xaml_DisableDeferredInvoke },
    { "DllCanUnloadNow",                 (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory",         (void *)tt_win_ui_xaml_DllGetActivationFactory },
    { "GetDependencyObjectAddress",      (void *)tt_xaml_GetDependencyObjectAddress },
    { "GetErrorContextIndex",            (void *)tt_xaml_GetErrorContextIndex },
    { "GetGlobalModuleParams",           (void *)tt_xaml_GetGlobalModuleParams },
    { "GetStringLen",                    (void *)tt_xaml_GetStringLen },
    { "GetStringRawBuffer",              (void *)tt_xaml_GetStringRawBuffer },
    { "InitializeXamlDiagnosticsEx",     (void *)tt_xaml_InitializeXamlDiagnosticsEx },
    { "OverrideXamlMetadataProvider",    (void *)tt_xaml_OverrideXamlMetadataProvider },
    { "OverrideXamlResourcePropertyBag", (void *)tt_xaml_OverrideXamlResourcePropertyBag })

TT_EXPORTS("windows.web", windows_web,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_web_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject },
    { "DllRegisterServer",       (void *)tt_winrt_ext_DllRegisterServer },
    { "DllUnregisterServer",     (void *)tt_winrt_ext_DllUnregisterServer })

TT_EXPORTS("windows.gaming.input", windows_gaming_input,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_gaming_input_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })

TT_EXPORTS("windows.media.devices", windows_media_devices,
    { "DllCanUnloadNow",         (void *)tt_winrt_ext_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_win_media_devices_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_winrt_ext_DllGetClassObject })
