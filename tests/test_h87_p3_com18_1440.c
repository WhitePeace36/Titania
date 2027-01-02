/* Regression test for Bug Hunt 87 P3 COM18 (H84-AV-12 Part 18):
 * Fault-safe COM/BSTR/PROPVARIANT/pointer/scalar/struct out-parameter clears &
 * publishes + safe SysvScopedLock sweep across src/mf_ext_asf.cpp,
 * src/mfengine.cpp, and src/mfplay.cpp.
 *
 * Verifies:
 *   1. mf_ext_asf.cpp: all 13 MFCreateASF* exports, IMFASFProfile,
 *      IMFASFStreamConfig, IMFASFMutualExclusion, IMFASFStreamPrioritization,
 *      IMFASFContentInfo, IMFASFMultiplexer, IMFASFSplitter, IMFASFIndexer,
 *      IndexerByteStream, IMFASFStreamSelector, AsfSink/AsfStreamSink/AsfTypeHandler.
 *   2. mfengine.cpp: mfmediaengine!DllGetClassObject, IMFMediaEngineClassFactoryEx,
 *      IMFMediaTimeRange, IMFMediaError, IMFMediaEngineEx, IMFGetService.
 *   3. mfplay.cpp: MFPCreateMediaPlayer, IMFPMediaPlayer, IPropertyStore tear-off,
 *      IMFPMediaItem (backed by in-memory RIFF/WAVE IMFByteStream).
 *   4. NULL, PAGE_READONLY, PAGE_NOACCESS out-params, multi-out-param non-clobber,
 *      RO buffer untouched verification, zero COM refcount leaks on publish fault,
 *      and x64 XMM6-15 preservation.
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_CHECK(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_CHECK(tag) ((void)(tag))
#endif

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static unsigned char *g_ro_page;
static unsigned char *g_na_page;

static void check_ro_untouched(const char *tag)
{
    for (size_t i = 0; i < 4096; i++) {
        if (g_ro_page[i] != 0xA5) {
            CHECK(0, "RO page modified at offset %u after %s (got 0x%02x)", (unsigned)i, tag, g_ro_page[i]);
            return;
        }
    }
}

/* ---- Local GUIDs ---- */
static const GUID T_GUID_NULL = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
static const GUID T_IID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID T_IID_IPropertyStore = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
static const GUID T_IID_IMFGetService = { 0xfa993888, 0x4383, 0x415a, { 0xa9, 0x30, 0xdd, 0x47, 0x2a, 0x8c, 0xf6, 0xf7 } };
static const GUID T_IID_IMFByteStream = { 0xad4c1b00, 0x4bf7, 0x422f, { 0x91, 0x75, 0x75, 0x66, 0x93, 0xd9, 0x13, 0x0d } };
static const GUID T_IID_IMFMediaSink = { 0x6ef2a660, 0x47c0, 0x4666, { 0xb1, 0x3d, 0xcb, 0xb7, 0x17, 0xf2, 0xfa, 0x2c } };
static const GUID T_IID_IMFClockStateSink = { 0xf6696e82, 0x74f7, 0x4f3d, { 0xa1, 0x78, 0x8a, 0x5e, 0x09, 0xc3, 0x65, 0x9f } };
static const GUID T_IID_IMFASFContentInfo = { 0xb1dca5cd, 0xd5da, 0x4451, { 0x8e, 0x9e, 0xdb, 0x5c, 0x59, 0x91, 0x4e, 0xad } };
static const GUID T_IID_IMFASFProfile = { 0xd267bf6a, 0x028b, 0x4e0d, { 0x90, 0x3d, 0x43, 0xf0, 0xef, 0x82, 0xd0, 0xd4 } };

static const GUID T_MF_MT_MAJOR_TYPE = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID T_MF_MT_SUBTYPE = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID T_MF_MT_AUDIO_NUM_CHANNELS = { 0x37e48bf5, 0x645e, 0x4c5b, { 0x89, 0xde, 0xad, 0xa9, 0xe2, 0x9b, 0x69, 0x6a } };
static const GUID T_MF_MT_AUDIO_SAMPLES_PER_SECOND = { 0x5faeeae7, 0x0290, 0x4c31, { 0x9e, 0x8a, 0xc5, 0x34, 0xf6, 0x8d, 0x9d, 0xba } };
static const GUID T_MF_MT_AUDIO_BITS_PER_SAMPLE = { 0xf2deb57f, 0x40fa, 0x4764, { 0xaa, 0x33, 0xed, 0x4f, 0x2d, 0x1f, 0xf6, 0x69 } };
static const GUID T_MF_MT_AUDIO_BLOCK_ALIGNMENT = { 0x322de230, 0x9eeb, 0x43bd, { 0xab, 0x7a, 0xff, 0x41, 0x22, 0x51, 0x54, 0x1d } };
static const GUID T_MF_MT_AUDIO_AVG_BYTES_PER_SECOND = { 0x1aab75c8, 0xcfef, 0x451c, { 0xab, 0x95, 0xac, 0x03, 0x4b, 0x8e, 0x17, 0x31 } };
static const GUID T_MFMediaType_Audio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID T_MFAudioFormat_PCM = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID T_ExtId = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

static const GUID T_CLSID_MFMediaEngineClassFactory = { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } };
static const GUID T_IID_IMFMediaEngine = { 0x98a1b0bb, 0x03eb, 0x4935, { 0xae, 0x7c, 0x93, 0xc1, 0xfa, 0x0e, 0x1c, 0x93 } };
static const GUID T_IID_IMFMediaEngineEx = { 0x83015ead, 0xb1e6, 0x40d0, { 0xa9, 0x8a, 0x37, 0x14, 0x5f, 0xfe, 0x1a, 0xd1 } };
static const GUID T_IID_IMFMediaEngineClassFactory = { 0x4d645ace, 0x26aa, 0x4688, { 0x9b, 0xe1, 0xdf, 0x35, 0x16, 0x99, 0x0b, 0x93 } };
static const GUID T_IID_IMFMediaEngineClassFactoryEx = { 0xc56156c6, 0xea5b, 0x48a5, { 0x9d, 0xf8, 0xfb, 0xe0, 0x35, 0xd0, 0x92, 0x9e } };
static const GUID T_IID_IMFMediaEngineClassFactory2 = { 0x090813af, 0x5b69, 0x4e9f, { 0x87, 0x18, 0x62, 0x82, 0x57, 0x40, 0x8d, 0x63 } };
static const GUID T_IID_IMFMediaEngineNotify = { 0xfee7c112, 0xe776, 0x42b5, { 0x9b, 0xbf, 0x00, 0x48, 0x52, 0x4e, 0x2b, 0xd5 } };
static const GUID T_MF_MEDIA_ENGINE_CALLBACK = { 0xc60381b8, 0x83a4, 0x41f8, { 0xa3, 0xd0, 0xde, 0x05, 0x07, 0x68, 0x49, 0xa9 } };

static const GUID T_IID_IMFPMediaPlayer = { 0xa714590a, 0x58af, 0x430a, { 0x85, 0xbf, 0x44, 0xf5, 0xec, 0x83, 0x8d, 0x85 } };

/* ---- Minimal COM vtable structs (exact ABI parity on x64 and i386) ---- */
typedef struct T_IMFAttributes T_IMFAttributes;
typedef struct T_IMFAttributesVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFAttributes *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFAttributes *);
    ULONG (WINAPI *Release)(T_IMFAttributes *);
    HRESULT (WINAPI *GetItem)(T_IMFAttributes *, REFGUID, PROPVARIANT *);
    HRESULT (WINAPI *GetItemType)(T_IMFAttributes *, REFGUID, UINT32 *);
    HRESULT (WINAPI *CompareItem)(T_IMFAttributes *, REFGUID, const PROPVARIANT *, BOOL *);
    HRESULT (WINAPI *Compare)(T_IMFAttributes *, T_IMFAttributes *, UINT32, BOOL *);
    HRESULT (WINAPI *GetUINT32)(T_IMFAttributes *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetUINT64)(T_IMFAttributes *, REFGUID, UINT64 *);
    HRESULT (WINAPI *GetDouble)(T_IMFAttributes *, REFGUID, double *);
    HRESULT (WINAPI *GetGUID)(T_IMFAttributes *, REFGUID, GUID *);
    HRESULT (WINAPI *GetStringLength)(T_IMFAttributes *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetString)(T_IMFAttributes *, REFGUID, LPWSTR, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedString)(T_IMFAttributes *, REFGUID, LPWSTR *, UINT32 *);
    HRESULT (WINAPI *GetBlobSize)(T_IMFAttributes *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetBlob)(T_IMFAttributes *, REFGUID, UINT8 *, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedBlob)(T_IMFAttributes *, REFGUID, UINT8 **, UINT32 *);
    HRESULT (WINAPI *GetUnknown)(T_IMFAttributes *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *SetItem)(T_IMFAttributes *, REFGUID, const PROPVARIANT *);
    HRESULT (WINAPI *DeleteItem)(T_IMFAttributes *, REFGUID);
    HRESULT (WINAPI *DeleteAllItems)(T_IMFAttributes *);
    HRESULT (WINAPI *SetUINT32)(T_IMFAttributes *, REFGUID, UINT32);
    HRESULT (WINAPI *SetUINT64)(T_IMFAttributes *, REFGUID, UINT64);
    HRESULT (WINAPI *SetDouble)(T_IMFAttributes *, REFGUID, double);
    HRESULT (WINAPI *SetGUID)(T_IMFAttributes *, REFGUID, REFGUID);
    HRESULT (WINAPI *SetString)(T_IMFAttributes *, REFGUID, LPCWSTR);
    HRESULT (WINAPI *SetBlob)(T_IMFAttributes *, REFGUID, const UINT8 *, UINT32);
    HRESULT (WINAPI *SetUnknown)(T_IMFAttributes *, REFGUID, IUnknown *);
    HRESULT (WINAPI *LockStore)(T_IMFAttributes *);
    HRESULT (WINAPI *UnlockStore)(T_IMFAttributes *);
    HRESULT (WINAPI *GetCount)(T_IMFAttributes *, UINT32 *);
    HRESULT (WINAPI *GetItemByIndex)(T_IMFAttributes *, UINT32, GUID *, PROPVARIANT *);
    HRESULT (WINAPI *CopyAllItems)(T_IMFAttributes *, T_IMFAttributes *);
} T_IMFAttributesVtbl;
struct T_IMFAttributes { const T_IMFAttributesVtbl *lpVtbl; };

typedef struct T_IMFMediaBuffer T_IMFMediaBuffer;
typedef struct T_IMFMediaBufferVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFMediaBuffer *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFMediaBuffer *);
    ULONG (WINAPI *Release)(T_IMFMediaBuffer *);
    HRESULT (WINAPI *Lock)(T_IMFMediaBuffer *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(T_IMFMediaBuffer *);
    HRESULT (WINAPI *GetCurrentLength)(T_IMFMediaBuffer *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(T_IMFMediaBuffer *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(T_IMFMediaBuffer *, DWORD *);
} T_IMFMediaBufferVtbl;
struct T_IMFMediaBuffer { const T_IMFMediaBufferVtbl *lpVtbl; };

typedef struct T_IMFSample T_IMFSample;
typedef struct T_IMFSampleVtbl {
    T_IMFAttributesVtbl base;
    HRESULT (WINAPI *GetSampleFlags)(T_IMFSample *, DWORD *);
    HRESULT (WINAPI *SetSampleFlags)(T_IMFSample *, DWORD);
    HRESULT (WINAPI *GetSampleTime)(T_IMFSample *, LONGLONG *);
    HRESULT (WINAPI *SetSampleTime)(T_IMFSample *, LONGLONG);
    HRESULT (WINAPI *GetSampleDuration)(T_IMFSample *, LONGLONG *);
    HRESULT (WINAPI *SetSampleDuration)(T_IMFSample *, LONGLONG);
    HRESULT (WINAPI *GetBufferCount)(T_IMFSample *, DWORD *);
    HRESULT (WINAPI *GetBufferByIndex)(T_IMFSample *, DWORD, T_IMFMediaBuffer **);
    HRESULT (WINAPI *ConvertToContiguousBuffer)(T_IMFSample *, T_IMFMediaBuffer **);
    HRESULT (WINAPI *AddBuffer)(T_IMFSample *, T_IMFMediaBuffer *);
} T_IMFSampleVtbl;
struct T_IMFSample { const T_IMFSampleVtbl *lpVtbl; };

typedef struct T_IMFByteStream T_IMFByteStream;
typedef struct T_IMFByteStreamVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFByteStream *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFByteStream *);
    ULONG (WINAPI *Release)(T_IMFByteStream *);
    HRESULT (WINAPI *GetCapabilities)(T_IMFByteStream *, DWORD *);
    HRESULT (WINAPI *GetLength)(T_IMFByteStream *, UINT64 *);
    HRESULT (WINAPI *SetLength)(T_IMFByteStream *, UINT64);
    HRESULT (WINAPI *GetCurrentPosition)(T_IMFByteStream *, UINT64 *);
    HRESULT (WINAPI *SetCurrentPosition)(T_IMFByteStream *, UINT64);
    HRESULT (WINAPI *IsEndOfStream)(T_IMFByteStream *, BOOL *);
    HRESULT (WINAPI *Read)(T_IMFByteStream *, BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginRead)(T_IMFByteStream *, BYTE *, ULONG, IUnknown *, IUnknown *);
    HRESULT (WINAPI *EndRead)(T_IMFByteStream *, IUnknown *, ULONG *);
    HRESULT (WINAPI *Write)(T_IMFByteStream *, const BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginWrite)(T_IMFByteStream *, const BYTE *, ULONG, IUnknown *, IUnknown *);
    HRESULT (WINAPI *EndWrite)(T_IMFByteStream *, IUnknown *, ULONG *);
    HRESULT (WINAPI *Seek)(T_IMFByteStream *, int, LONGLONG, DWORD, UINT64 *);
    HRESULT (WINAPI *Flush)(T_IMFByteStream *);
    HRESULT (WINAPI *Close)(T_IMFByteStream *);
} T_IMFByteStreamVtbl;
struct T_IMFByteStream { const T_IMFByteStreamVtbl *lpVtbl; };

typedef struct T_IMFGetService T_IMFGetService;
typedef struct T_IMFGetServiceVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFGetService *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFGetService *);
    ULONG (WINAPI *Release)(T_IMFGetService *);
    HRESULT (WINAPI *GetService)(T_IMFGetService *, REFGUID, REFIID, void **);
} T_IMFGetServiceVtbl;
struct T_IMFGetService { const T_IMFGetServiceVtbl *lpVtbl; };

/* ---- ASF interfaces ---- */
typedef struct T_IMFASFStreamConfig T_IMFASFStreamConfig;
typedef struct T_IMFASFStreamConfigVtbl {
    T_IMFAttributesVtbl base;
    HRESULT (WINAPI *GetStreamType)(T_IMFASFStreamConfig *, GUID *);
    WORD (WINAPI *GetStreamNumber)(T_IMFASFStreamConfig *);
    HRESULT (WINAPI *SetStreamNumber)(T_IMFASFStreamConfig *, WORD);
    HRESULT (WINAPI *GetMediaType)(T_IMFASFStreamConfig *, T_IMFAttributes **);
    HRESULT (WINAPI *SetMediaType)(T_IMFASFStreamConfig *, T_IMFAttributes *);
    HRESULT (WINAPI *GetPayloadExtensionCount)(T_IMFASFStreamConfig *, WORD *);
    HRESULT (WINAPI *GetPayloadExtension)(T_IMFASFStreamConfig *, WORD, GUID *, WORD *, BYTE *, DWORD *);
    HRESULT (WINAPI *AddPayloadExtension)(T_IMFASFStreamConfig *, GUID, WORD, BYTE *, DWORD);
    HRESULT (WINAPI *RemoveAllPayloadExtensions)(T_IMFASFStreamConfig *);
    HRESULT (WINAPI *Clone)(T_IMFASFStreamConfig *, T_IMFASFStreamConfig **);
} T_IMFASFStreamConfigVtbl;
struct T_IMFASFStreamConfig { const T_IMFASFStreamConfigVtbl *lpVtbl; };

typedef struct T_IMFASFMutualExclusion T_IMFASFMutualExclusion;
typedef struct T_IMFASFMutualExclusionVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFASFMutualExclusion *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFASFMutualExclusion *);
    ULONG (WINAPI *Release)(T_IMFASFMutualExclusion *);
    HRESULT (WINAPI *GetType)(T_IMFASFMutualExclusion *, GUID *);
    HRESULT (WINAPI *SetType)(T_IMFASFMutualExclusion *, REFGUID);
    HRESULT (WINAPI *GetRecordCount)(T_IMFASFMutualExclusion *, DWORD *);
    HRESULT (WINAPI *GetStreamsForRecord)(T_IMFASFMutualExclusion *, DWORD, WORD *, DWORD *);
    HRESULT (WINAPI *AddStreamForRecord)(T_IMFASFMutualExclusion *, DWORD, WORD);
    HRESULT (WINAPI *RemoveStreamFromRecord)(T_IMFASFMutualExclusion *, DWORD, WORD);
    HRESULT (WINAPI *RemoveRecord)(T_IMFASFMutualExclusion *, DWORD);
    HRESULT (WINAPI *AddRecord)(T_IMFASFMutualExclusion *, DWORD *);
    HRESULT (WINAPI *Clone)(T_IMFASFMutualExclusion *, T_IMFASFMutualExclusion **);
} T_IMFASFMutualExclusionVtbl;
struct T_IMFASFMutualExclusion { const T_IMFASFMutualExclusionVtbl *lpVtbl; };

typedef struct T_IMFASFStreamPrioritization T_IMFASFStreamPrioritization;
typedef struct T_IMFASFStreamPrioritizationVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFASFStreamPrioritization *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFASFStreamPrioritization *);
    ULONG (WINAPI *Release)(T_IMFASFStreamPrioritization *);
    HRESULT (WINAPI *GetStreamCount)(T_IMFASFStreamPrioritization *, DWORD *);
    HRESULT (WINAPI *GetStream)(T_IMFASFStreamPrioritization *, DWORD, WORD *, WORD *);
    HRESULT (WINAPI *AddStream)(T_IMFASFStreamPrioritization *, WORD, WORD);
    HRESULT (WINAPI *RemoveStream)(T_IMFASFStreamPrioritization *, DWORD);
    HRESULT (WINAPI *Clone)(T_IMFASFStreamPrioritization *, T_IMFASFStreamPrioritization **);
} T_IMFASFStreamPrioritizationVtbl;
struct T_IMFASFStreamPrioritization { const T_IMFASFStreamPrioritizationVtbl *lpVtbl; };

typedef struct T_IMFASFProfile T_IMFASFProfile;
typedef struct T_IMFASFProfileVtbl {
    T_IMFAttributesVtbl base;
    HRESULT (WINAPI *GetStreamCount)(T_IMFASFProfile *, DWORD *);
    HRESULT (WINAPI *GetStream)(T_IMFASFProfile *, DWORD, WORD *, T_IMFASFStreamConfig **);
    HRESULT (WINAPI *GetStreamByNumber)(T_IMFASFProfile *, WORD, T_IMFASFStreamConfig **);
    HRESULT (WINAPI *SetStream)(T_IMFASFProfile *, T_IMFASFStreamConfig *);
    HRESULT (WINAPI *RemoveStream)(T_IMFASFProfile *, WORD);
    HRESULT (WINAPI *CreateStream)(T_IMFASFProfile *, T_IMFAttributes *, T_IMFASFStreamConfig **);
    HRESULT (WINAPI *GetMutualExclusionCount)(T_IMFASFProfile *, DWORD *);
    HRESULT (WINAPI *GetMutualExclusion)(T_IMFASFProfile *, DWORD, T_IMFASFMutualExclusion **);
    HRESULT (WINAPI *AddMutualExclusion)(T_IMFASFProfile *, T_IMFASFMutualExclusion *);
    HRESULT (WINAPI *RemoveMutualExclusion)(T_IMFASFProfile *, DWORD);
    HRESULT (WINAPI *CreateMutualExclusion)(T_IMFASFProfile *, T_IMFASFMutualExclusion **);
    HRESULT (WINAPI *GetStreamPrioritization)(T_IMFASFProfile *, T_IMFASFStreamPrioritization **);
    HRESULT (WINAPI *AddStreamPrioritization)(T_IMFASFProfile *, T_IMFASFStreamPrioritization *);
    HRESULT (WINAPI *RemoveStreamPrioritization)(T_IMFASFProfile *);
    HRESULT (WINAPI *CreateStreamPrioritization)(T_IMFASFProfile *, T_IMFASFStreamPrioritization **);
    HRESULT (WINAPI *Clone)(T_IMFASFProfile *, T_IMFASFProfile **);
} T_IMFASFProfileVtbl;
struct T_IMFASFProfile { const T_IMFASFProfileVtbl *lpVtbl; };

typedef struct T_IMFASFContentInfo T_IMFASFContentInfo;
typedef struct T_IMFASFContentInfoVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFASFContentInfo *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFASFContentInfo *);
    ULONG (WINAPI *Release)(T_IMFASFContentInfo *);
    HRESULT (WINAPI *GetHeaderSize)(T_IMFASFContentInfo *, T_IMFMediaBuffer *, UINT64 *);
    HRESULT (WINAPI *ParseHeader)(T_IMFASFContentInfo *, T_IMFMediaBuffer *, UINT64);
    HRESULT (WINAPI *GenerateHeader)(T_IMFASFContentInfo *, T_IMFMediaBuffer *, DWORD *);
    HRESULT (WINAPI *GetProfile)(T_IMFASFContentInfo *, T_IMFASFProfile **);
    HRESULT (WINAPI *SetProfile)(T_IMFASFContentInfo *, T_IMFASFProfile *);
    HRESULT (WINAPI *GeneratePresentationDescriptor)(T_IMFASFContentInfo *, IUnknown **);
    HRESULT (WINAPI *GetEncodingConfigurationPropertyStore)(T_IMFASFContentInfo *, WORD, IUnknown **);
} T_IMFASFContentInfoVtbl;
struct T_IMFASFContentInfo { const T_IMFASFContentInfoVtbl *lpVtbl; };

typedef struct T_ASF_MUX_STATISTICS { DWORD cFramesWritten, cFramesDropped; } T_ASF_MUX_STATISTICS;
typedef struct T_ASF_INDEX_IDENTIFIER { GUID guidIndexType; WORD wStreamNumber; } T_ASF_INDEX_IDENTIFIER;
typedef struct T_ASF_INDEX_DESCRIPTOR { T_ASF_INDEX_IDENTIFIER Identifier; WORD cPerEntryBytes; WCHAR szDescription[32]; DWORD dwInterval; } T_ASF_INDEX_DESCRIPTOR;

typedef struct T_IMFASFSplitter T_IMFASFSplitter;
typedef struct T_IMFASFSplitterVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFASFSplitter *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFASFSplitter *);
    ULONG (WINAPI *Release)(T_IMFASFSplitter *);
    HRESULT (WINAPI *Initialize)(T_IMFASFSplitter *, T_IMFASFContentInfo *);
    HRESULT (WINAPI *SetFlags)(T_IMFASFSplitter *, DWORD);
    HRESULT (WINAPI *GetFlags)(T_IMFASFSplitter *, DWORD *);
    HRESULT (WINAPI *SelectStreams)(T_IMFASFSplitter *, WORD *, WORD);
    HRESULT (WINAPI *GetSelectedStreams)(T_IMFASFSplitter *, WORD *, WORD *);
    HRESULT (WINAPI *ParseData)(T_IMFASFSplitter *, T_IMFMediaBuffer *, DWORD, DWORD);
    HRESULT (WINAPI *GetNextSample)(T_IMFASFSplitter *, DWORD *, WORD *, T_IMFSample **);
    HRESULT (WINAPI *Flush)(T_IMFASFSplitter *);
    HRESULT (WINAPI *GetLastSendTime)(T_IMFASFSplitter *, DWORD *);
} T_IMFASFSplitterVtbl;
struct T_IMFASFSplitter { const T_IMFASFSplitterVtbl *lpVtbl; };

typedef struct T_IMFASFMultiplexer T_IMFASFMultiplexer;
typedef struct T_IMFASFMultiplexerVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFASFMultiplexer *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFASFMultiplexer *);
    ULONG (WINAPI *Release)(T_IMFASFMultiplexer *);
    HRESULT (WINAPI *Initialize)(T_IMFASFMultiplexer *, T_IMFASFContentInfo *);
    HRESULT (WINAPI *SetFlags)(T_IMFASFMultiplexer *, DWORD);
    HRESULT (WINAPI *GetFlags)(T_IMFASFMultiplexer *, DWORD *);
    HRESULT (WINAPI *ProcessSample)(T_IMFASFMultiplexer *, WORD, T_IMFSample *, LONGLONG);
    HRESULT (WINAPI *GetNextPacket)(T_IMFASFMultiplexer *, DWORD *, T_IMFSample **);
    HRESULT (WINAPI *Flush)(T_IMFASFMultiplexer *);
    HRESULT (WINAPI *End)(T_IMFASFMultiplexer *, T_IMFASFContentInfo *);
    HRESULT (WINAPI *GetStatistics)(T_IMFASFMultiplexer *, WORD, T_ASF_MUX_STATISTICS *);
    HRESULT (WINAPI *SetSyncTolerance)(T_IMFASFMultiplexer *, DWORD);
} T_IMFASFMultiplexerVtbl;
struct T_IMFASFMultiplexer { const T_IMFASFMultiplexerVtbl *lpVtbl; };

typedef struct T_IMFASFIndexer T_IMFASFIndexer;
typedef struct T_IMFASFIndexerVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFASFIndexer *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFASFIndexer *);
    ULONG (WINAPI *Release)(T_IMFASFIndexer *);
    HRESULT (WINAPI *SetFlags)(T_IMFASFIndexer *, DWORD);
    HRESULT (WINAPI *GetFlags)(T_IMFASFIndexer *, DWORD *);
    HRESULT (WINAPI *Initialize)(T_IMFASFIndexer *, T_IMFASFContentInfo *);
    HRESULT (WINAPI *GetIndexPosition)(T_IMFASFIndexer *, T_IMFASFContentInfo *, UINT64 *);
    HRESULT (WINAPI *SetIndexByteStreams)(T_IMFASFIndexer *, T_IMFByteStream **, DWORD);
    HRESULT (WINAPI *GetIndexByteStreamCount)(T_IMFASFIndexer *, DWORD *);
    HRESULT (WINAPI *GetIndexStatus)(T_IMFASFIndexer *, T_ASF_INDEX_IDENTIFIER *, BOOL *, BYTE *, DWORD *);
    HRESULT (WINAPI *SetIndexStatus)(T_IMFASFIndexer *, BYTE *, DWORD, BOOL);
    HRESULT (WINAPI *GetSeekPositionForValue)(T_IMFASFIndexer *, const PROPVARIANT *, T_ASF_INDEX_IDENTIFIER *, UINT64 *, LONGLONG *, DWORD *);
    HRESULT (WINAPI *GenerateIndexEntries)(T_IMFASFIndexer *, T_IMFSample *);
    HRESULT (WINAPI *CommitIndex)(T_IMFASFIndexer *, T_IMFASFContentInfo *);
    HRESULT (WINAPI *GetIndexWriteSpace)(T_IMFASFIndexer *, UINT64 *);
    HRESULT (WINAPI *GetCompletedIndex)(T_IMFASFIndexer *, T_IMFMediaBuffer *, UINT64);
} T_IMFASFIndexerVtbl;
struct T_IMFASFIndexer { const T_IMFASFIndexerVtbl *lpVtbl; };

typedef struct T_IMFASFStreamSelector T_IMFASFStreamSelector;
typedef struct T_IMFASFStreamSelectorVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFASFStreamSelector *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFASFStreamSelector *);
    ULONG (WINAPI *Release)(T_IMFASFStreamSelector *);
    HRESULT (WINAPI *GetStreamCount)(T_IMFASFStreamSelector *, DWORD *);
    HRESULT (WINAPI *GetOutputCount)(T_IMFASFStreamSelector *, DWORD *);
    HRESULT (WINAPI *GetOutputStreamCount)(T_IMFASFStreamSelector *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamNumbers)(T_IMFASFStreamSelector *, DWORD, WORD *);
    HRESULT (WINAPI *GetOutputFromStream)(T_IMFASFStreamSelector *, WORD, DWORD *);
    HRESULT (WINAPI *GetOutputOverride)(T_IMFASFStreamSelector *, DWORD, int *);
    HRESULT (WINAPI *SetOutputOverride)(T_IMFASFStreamSelector *, DWORD, int);
    HRESULT (WINAPI *GetOutputMutexCount)(T_IMFASFStreamSelector *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputMutex)(T_IMFASFStreamSelector *, DWORD, DWORD, IUnknown **);
    HRESULT (WINAPI *SetOutputMutexSelection)(T_IMFASFStreamSelector *, DWORD, DWORD, WORD);
    HRESULT (WINAPI *GetBandwidthStepCount)(T_IMFASFStreamSelector *, DWORD *);
    HRESULT (WINAPI *GetBandwidthStep)(T_IMFASFStreamSelector *, DWORD, DWORD *, WORD *, int *);
    HRESULT (WINAPI *BitrateToStepNumber)(T_IMFASFStreamSelector *, DWORD, DWORD *);
    HRESULT (WINAPI *SetStreamSelectorFlags)(T_IMFASFStreamSelector *, DWORD);
} T_IMFASFStreamSelectorVtbl;
struct T_IMFASFStreamSelector { const T_IMFASFStreamSelectorVtbl *lpVtbl; };

typedef struct T_IMFMediaTypeHandler T_IMFMediaTypeHandler;
typedef struct T_IMFMediaTypeHandlerVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFMediaTypeHandler *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFMediaTypeHandler *);
    ULONG (WINAPI *Release)(T_IMFMediaTypeHandler *);
    HRESULT (WINAPI *IsMediaTypeSupported)(T_IMFMediaTypeHandler *, T_IMFAttributes *, T_IMFAttributes **);
    HRESULT (WINAPI *GetMediaTypeCount)(T_IMFMediaTypeHandler *, DWORD *);
    HRESULT (WINAPI *GetMediaTypeByIndex)(T_IMFMediaTypeHandler *, DWORD, T_IMFAttributes **);
    HRESULT (WINAPI *SetCurrentMediaType)(T_IMFMediaTypeHandler *, T_IMFAttributes *);
    HRESULT (WINAPI *GetCurrentMediaType)(T_IMFMediaTypeHandler *, T_IMFAttributes **);
    HRESULT (WINAPI *GetMajorType)(T_IMFMediaTypeHandler *, GUID *);
} T_IMFMediaTypeHandlerVtbl;
struct T_IMFMediaTypeHandler { const T_IMFMediaTypeHandlerVtbl *lpVtbl; };

typedef struct T_IMFStreamSink T_IMFStreamSink;
typedef struct T_IMFMediaSink T_IMFMediaSink;
typedef struct T_IMFStreamSinkVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFStreamSink *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFStreamSink *);
    ULONG (WINAPI *Release)(T_IMFStreamSink *);
    HRESULT (WINAPI *GetEvent)(T_IMFStreamSink *, DWORD, IUnknown **);
    HRESULT (WINAPI *BeginGetEvent)(T_IMFStreamSink *, IUnknown *, IUnknown *);
    HRESULT (WINAPI *EndGetEvent)(T_IMFStreamSink *, IUnknown *, IUnknown **);
    HRESULT (WINAPI *QueueEvent)(T_IMFStreamSink *, DWORD, REFGUID, HRESULT, const PROPVARIANT *);
    HRESULT (WINAPI *GetMediaSink)(T_IMFStreamSink *, T_IMFMediaSink **);
    HRESULT (WINAPI *GetIdentifier)(T_IMFStreamSink *, DWORD *);
    HRESULT (WINAPI *GetMediaTypeHandler)(T_IMFStreamSink *, T_IMFMediaTypeHandler **);
    HRESULT (WINAPI *ProcessSample)(T_IMFStreamSink *, T_IMFSample *);
    HRESULT (WINAPI *PlaceMarker)(T_IMFStreamSink *, DWORD, const PROPVARIANT *, const PROPVARIANT *);
    HRESULT (WINAPI *Flush)(T_IMFStreamSink *);
} T_IMFStreamSinkVtbl;
struct T_IMFStreamSink { const T_IMFStreamSinkVtbl *lpVtbl; };

typedef struct T_IMFMediaSinkVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFMediaSink *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFMediaSink *);
    ULONG (WINAPI *Release)(T_IMFMediaSink *);
    HRESULT (WINAPI *GetCharacteristics)(T_IMFMediaSink *, DWORD *);
    HRESULT (WINAPI *AddStreamSink)(T_IMFMediaSink *, DWORD, T_IMFAttributes *, T_IMFStreamSink **);
    HRESULT (WINAPI *RemoveStreamSink)(T_IMFMediaSink *, DWORD);
    HRESULT (WINAPI *GetStreamSinkCount)(T_IMFMediaSink *, DWORD *);
    HRESULT (WINAPI *GetStreamSinkByIndex)(T_IMFMediaSink *, DWORD, T_IMFStreamSink **);
    HRESULT (WINAPI *GetStreamSinkById)(T_IMFMediaSink *, DWORD, T_IMFStreamSink **);
    HRESULT (WINAPI *SetPresentationClock)(T_IMFMediaSink *, IUnknown *);
    HRESULT (WINAPI *GetPresentationClock)(T_IMFMediaSink *, IUnknown **);
    HRESULT (WINAPI *Shutdown)(T_IMFMediaSink *);
} T_IMFMediaSinkVtbl;
struct T_IMFMediaSink { const T_IMFMediaSinkVtbl *lpVtbl; };

/* ---- MFMediaEngine interfaces ---- */
typedef struct T_IMFMediaError T_IMFMediaError;
typedef struct T_IMFMediaErrorVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFMediaError *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFMediaError *);
    ULONG (WINAPI *Release)(T_IMFMediaError *);
    USHORT (WINAPI *GetErrorCode)(T_IMFMediaError *);
    HRESULT (WINAPI *GetExtendedErrorCode)(T_IMFMediaError *);
    HRESULT (WINAPI *SetErrorCode)(T_IMFMediaError *, DWORD);
    HRESULT (WINAPI *SetExtendedErrorCode)(T_IMFMediaError *, HRESULT);
} T_IMFMediaErrorVtbl;
struct T_IMFMediaError { const T_IMFMediaErrorVtbl *lpVtbl; };

typedef struct T_IMFMediaTimeRange T_IMFMediaTimeRange;
typedef struct T_IMFMediaTimeRangeVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFMediaTimeRange *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFMediaTimeRange *);
    ULONG (WINAPI *Release)(T_IMFMediaTimeRange *);
    DWORD (WINAPI *GetLength)(T_IMFMediaTimeRange *);
    HRESULT (WINAPI *GetStart)(T_IMFMediaTimeRange *, DWORD, double *);
    HRESULT (WINAPI *GetEnd)(T_IMFMediaTimeRange *, DWORD, double *);
    BOOL (WINAPI *ContainsTime)(T_IMFMediaTimeRange *, double);
    HRESULT (WINAPI *AddRange)(T_IMFMediaTimeRange *, double, double);
    HRESULT (WINAPI *Clear)(T_IMFMediaTimeRange *);
} T_IMFMediaTimeRangeVtbl;
struct T_IMFMediaTimeRange { const T_IMFMediaTimeRangeVtbl *lpVtbl; };

typedef struct T_IMFMediaEngineEx T_IMFMediaEngineEx;
typedef struct T_IMFMediaEngineExVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFMediaEngineEx *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFMediaEngineEx *);
    ULONG (WINAPI *Release)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *GetError)(T_IMFMediaEngineEx *, T_IMFMediaError **);
    HRESULT (WINAPI *SetErrorCode)(T_IMFMediaEngineEx *, DWORD);
    HRESULT (WINAPI *SetSourceElements)(T_IMFMediaEngineEx *, IUnknown *);
    HRESULT (WINAPI *SetSource)(T_IMFMediaEngineEx *, BSTR);
    HRESULT (WINAPI *GetCurrentSource)(T_IMFMediaEngineEx *, BSTR *);
    USHORT (WINAPI *GetNetworkState)(T_IMFMediaEngineEx *);
    DWORD (WINAPI *GetPreload)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *SetPreload)(T_IMFMediaEngineEx *, DWORD);
    HRESULT (WINAPI *GetBuffered)(T_IMFMediaEngineEx *, T_IMFMediaTimeRange **);
    HRESULT (WINAPI *Load)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *CanPlayType)(T_IMFMediaEngineEx *, BSTR, DWORD *);
    USHORT (WINAPI *GetReadyState)(T_IMFMediaEngineEx *);
    BOOL (WINAPI *IsSeeking)(T_IMFMediaEngineEx *);
    double (WINAPI *GetCurrentTime)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *SetCurrentTime)(T_IMFMediaEngineEx *, double);
    double (WINAPI *GetStartTime)(T_IMFMediaEngineEx *);
    double (WINAPI *GetDuration)(T_IMFMediaEngineEx *);
    BOOL (WINAPI *IsPaused)(T_IMFMediaEngineEx *);
    double (WINAPI *GetDefaultPlaybackRate)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *SetDefaultPlaybackRate)(T_IMFMediaEngineEx *, double);
    double (WINAPI *GetPlaybackRate)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *SetPlaybackRate)(T_IMFMediaEngineEx *, double);
    HRESULT (WINAPI *GetPlayed)(T_IMFMediaEngineEx *, T_IMFMediaTimeRange **);
    HRESULT (WINAPI *GetSeekable)(T_IMFMediaEngineEx *, T_IMFMediaTimeRange **);
    BOOL (WINAPI *IsEnded)(T_IMFMediaEngineEx *);
    BOOL (WINAPI *GetAutoPlay)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *SetAutoPlay)(T_IMFMediaEngineEx *, BOOL);
    BOOL (WINAPI *GetLoop)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *SetLoop)(T_IMFMediaEngineEx *, BOOL);
    HRESULT (WINAPI *Play)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *Pause)(T_IMFMediaEngineEx *);
    BOOL (WINAPI *GetMuted)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *SetMuted)(T_IMFMediaEngineEx *, BOOL);
    double (WINAPI *GetVolume)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *SetVolume)(T_IMFMediaEngineEx *, double);
    BOOL (WINAPI *HasVideo)(T_IMFMediaEngineEx *);
    BOOL (WINAPI *HasAudio)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *GetNativeVideoSize)(T_IMFMediaEngineEx *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetVideoAspectRatio)(T_IMFMediaEngineEx *, DWORD *, DWORD *);
    HRESULT (WINAPI *Shutdown)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *TransferVideoFrame)(T_IMFMediaEngineEx *, IUnknown *, const void *, const RECT *, const void *);
    HRESULT (WINAPI *OnVideoStreamTick)(T_IMFMediaEngineEx *, LONGLONG *);
    /* IMFMediaEngineEx */
    HRESULT (WINAPI *SetSourceFromByteStream)(T_IMFMediaEngineEx *, T_IMFByteStream *, BSTR);
    HRESULT (WINAPI *GetStatistics)(T_IMFMediaEngineEx *, DWORD, PROPVARIANT *);
    HRESULT (WINAPI *UpdateVideoStream)(T_IMFMediaEngineEx *, const void *, const RECT *, const void *);
    double (WINAPI *GetBalance)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *SetBalance)(T_IMFMediaEngineEx *, double);
    BOOL (WINAPI *IsPlaybackRateSupported)(T_IMFMediaEngineEx *, double);
    HRESULT (WINAPI *FrameStep)(T_IMFMediaEngineEx *, BOOL);
    HRESULT (WINAPI *GetResourceCharacteristics)(T_IMFMediaEngineEx *, DWORD *);
    HRESULT (WINAPI *GetPresentationAttribute)(T_IMFMediaEngineEx *, REFGUID, PROPVARIANT *);
    HRESULT (WINAPI *GetNumberOfStreams)(T_IMFMediaEngineEx *, DWORD *);
    HRESULT (WINAPI *GetStreamAttribute)(T_IMFMediaEngineEx *, DWORD, REFGUID, PROPVARIANT *);
    HRESULT (WINAPI *GetStreamSelection)(T_IMFMediaEngineEx *, DWORD, BOOL *);
    HRESULT (WINAPI *SetStreamSelection)(T_IMFMediaEngineEx *, DWORD, BOOL);
    HRESULT (WINAPI *ApplyStreamSelections)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *IsProtected)(T_IMFMediaEngineEx *, BOOL *);
    HRESULT (WINAPI *InsertVideoEffect)(T_IMFMediaEngineEx *, IUnknown *, BOOL);
    HRESULT (WINAPI *InsertAudioEffect)(T_IMFMediaEngineEx *, IUnknown *, BOOL);
    HRESULT (WINAPI *RemoveAllEffects)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *SetTimelineMarkerTimer)(T_IMFMediaEngineEx *, double);
    HRESULT (WINAPI *GetTimelineMarkerTimer)(T_IMFMediaEngineEx *, double *);
    HRESULT (WINAPI *CancelTimelineMarkerTimer)(T_IMFMediaEngineEx *);
    BOOL (WINAPI *IsStereo3D)(T_IMFMediaEngineEx *);
    HRESULT (WINAPI *GetStereo3DFramePackingMode)(T_IMFMediaEngineEx *, DWORD *);
    HRESULT (WINAPI *SetStereo3DFramePackingMode)(T_IMFMediaEngineEx *, DWORD);
    HRESULT (WINAPI *GetStereo3DRenderMode)(T_IMFMediaEngineEx *, DWORD *);
    HRESULT (WINAPI *SetStereo3DRenderMode)(T_IMFMediaEngineEx *, DWORD);
    HRESULT (WINAPI *EnableWindowlessSwapchainMode)(T_IMFMediaEngineEx *, BOOL);
    HRESULT (WINAPI *GetVideoSwapchainHandle)(T_IMFMediaEngineEx *, HANDLE *);
    HRESULT (WINAPI *EnableHorizontalMirrorMode)(T_IMFMediaEngineEx *, BOOL);
    HRESULT (WINAPI *GetAudioStreamCategory)(T_IMFMediaEngineEx *, UINT *);
    HRESULT (WINAPI *SetAudioStreamCategory)(T_IMFMediaEngineEx *, UINT);
    HRESULT (WINAPI *GetAudioEndpointRole)(T_IMFMediaEngineEx *, UINT *);
    HRESULT (WINAPI *SetAudioEndpointRole)(T_IMFMediaEngineEx *, UINT);
    HRESULT (WINAPI *GetRealTimeMode)(T_IMFMediaEngineEx *, BOOL *);
    HRESULT (WINAPI *SetRealTimeMode)(T_IMFMediaEngineEx *, BOOL);
    HRESULT (WINAPI *SetCurrentTimeEx)(T_IMFMediaEngineEx *, double, DWORD);
    HRESULT (WINAPI *EnableTimeUpdateTimer)(T_IMFMediaEngineEx *, BOOL);
} T_IMFMediaEngineExVtbl;
struct T_IMFMediaEngineEx { const T_IMFMediaEngineExVtbl *lpVtbl; };

typedef struct T_IMFMediaEngineClassFactoryEx T_IMFMediaEngineClassFactoryEx;
typedef struct T_IMFMediaEngineClassFactoryExVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFMediaEngineClassFactoryEx *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFMediaEngineClassFactoryEx *);
    ULONG (WINAPI *Release)(T_IMFMediaEngineClassFactoryEx *);
    HRESULT (WINAPI *CreateInstance)(T_IMFMediaEngineClassFactoryEx *, DWORD, T_IMFAttributes *, T_IMFMediaEngineEx **);
    HRESULT (WINAPI *CreateTimeRange)(T_IMFMediaEngineClassFactoryEx *, T_IMFMediaTimeRange **);
    HRESULT (WINAPI *CreateError)(T_IMFMediaEngineClassFactoryEx *, T_IMFMediaError **);
    HRESULT (WINAPI *CreateMediaSourceExtension)(T_IMFMediaEngineClassFactoryEx *, DWORD, T_IMFAttributes *, IUnknown **);
    HRESULT (WINAPI *CreateMediaKeys)(T_IMFMediaEngineClassFactoryEx *, BSTR, BSTR, IUnknown **);
    HRESULT (WINAPI *IsTypeSupported)(T_IMFMediaEngineClassFactoryEx *, BSTR, BSTR, BOOL *);
} T_IMFMediaEngineClassFactoryExVtbl;
struct T_IMFMediaEngineClassFactoryEx { const T_IMFMediaEngineClassFactoryExVtbl *lpVtbl; };

/* ---- MFPlay interfaces ---- */
typedef struct T_MFVideoNormalizedRect { float left, top, right, bottom; } T_MFVideoNormalizedRect;
typedef struct T_IMFPMediaPlayer T_IMFPMediaPlayer;
typedef struct T_IMFPMediaItem T_IMFPMediaItem;

typedef struct T_IMFPMediaItemVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFPMediaItem *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFPMediaItem *);
    ULONG (WINAPI *Release)(T_IMFPMediaItem *);
    HRESULT (WINAPI *GetMediaPlayer)(T_IMFPMediaItem *, T_IMFPMediaPlayer **);
    HRESULT (WINAPI *GetURL)(T_IMFPMediaItem *, WCHAR **);
    HRESULT (WINAPI *GetObject)(T_IMFPMediaItem *, IUnknown **);
    HRESULT (WINAPI *GetUserData)(T_IMFPMediaItem *, DWORD_PTR *);
    HRESULT (WINAPI *SetUserData)(T_IMFPMediaItem *, DWORD_PTR);
    HRESULT (WINAPI *GetStartStopPosition)(T_IMFPMediaItem *, GUID *, PROPVARIANT *, GUID *, PROPVARIANT *);
    HRESULT (WINAPI *SetStartStopPosition)(T_IMFPMediaItem *, const GUID *, const PROPVARIANT *, const GUID *, const PROPVARIANT *);
    HRESULT (WINAPI *HasVideo)(T_IMFPMediaItem *, BOOL *, BOOL *);
    HRESULT (WINAPI *HasAudio)(T_IMFPMediaItem *, BOOL *, BOOL *);
    HRESULT (WINAPI *IsProtected)(T_IMFPMediaItem *, BOOL *);
    HRESULT (WINAPI *GetDuration)(T_IMFPMediaItem *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *GetNumberOfStreams)(T_IMFPMediaItem *, DWORD *);
    HRESULT (WINAPI *GetStreamSelection)(T_IMFPMediaItem *, DWORD, BOOL *);
    HRESULT (WINAPI *SetStreamSelection)(T_IMFPMediaItem *, DWORD, BOOL);
    HRESULT (WINAPI *GetStreamAttribute)(T_IMFPMediaItem *, DWORD, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *GetPresentationAttribute)(T_IMFPMediaItem *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *GetCharacteristics)(T_IMFPMediaItem *, DWORD *);
    HRESULT (WINAPI *SetStreamSink)(T_IMFPMediaItem *, DWORD, IUnknown *);
    HRESULT (WINAPI *GetMetadata)(T_IMFPMediaItem *, IUnknown **);
} T_IMFPMediaItemVtbl;
struct T_IMFPMediaItem { const T_IMFPMediaItemVtbl *lpVtbl; };

typedef struct T_IMFPMediaPlayerVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFPMediaPlayer *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFPMediaPlayer *);
    ULONG (WINAPI *Release)(T_IMFPMediaPlayer *);
    HRESULT (WINAPI *Play)(T_IMFPMediaPlayer *);
    HRESULT (WINAPI *Pause)(T_IMFPMediaPlayer *);
    HRESULT (WINAPI *Stop)(T_IMFPMediaPlayer *);
    HRESULT (WINAPI *FrameStep)(T_IMFPMediaPlayer *);
    HRESULT (WINAPI *SetPosition)(T_IMFPMediaPlayer *, const GUID *, const PROPVARIANT *);
    HRESULT (WINAPI *GetPosition)(T_IMFPMediaPlayer *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *GetDuration)(T_IMFPMediaPlayer *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *SetRate)(T_IMFPMediaPlayer *, float);
    HRESULT (WINAPI *GetRate)(T_IMFPMediaPlayer *, float *);
    HRESULT (WINAPI *GetSupportedRates)(T_IMFPMediaPlayer *, BOOL, float *, float *);
    HRESULT (WINAPI *GetState)(T_IMFPMediaPlayer *, DWORD *);
    HRESULT (WINAPI *CreateMediaItemFromURL)(T_IMFPMediaPlayer *, const WCHAR *, BOOL, DWORD_PTR, T_IMFPMediaItem **);
    HRESULT (WINAPI *CreateMediaItemFromObject)(T_IMFPMediaPlayer *, IUnknown *, BOOL, DWORD_PTR, T_IMFPMediaItem **);
    HRESULT (WINAPI *SetMediaItem)(T_IMFPMediaPlayer *, T_IMFPMediaItem *);
    HRESULT (WINAPI *ClearMediaItem)(T_IMFPMediaPlayer *);
    HRESULT (WINAPI *GetMediaItem)(T_IMFPMediaPlayer *, T_IMFPMediaItem **);
    HRESULT (WINAPI *GetVolume)(T_IMFPMediaPlayer *, float *);
    HRESULT (WINAPI *SetVolume)(T_IMFPMediaPlayer *, float);
    HRESULT (WINAPI *GetBalance)(T_IMFPMediaPlayer *, float *);
    HRESULT (WINAPI *SetBalance)(T_IMFPMediaPlayer *, float);
    HRESULT (WINAPI *GetMute)(T_IMFPMediaPlayer *, BOOL *);
    HRESULT (WINAPI *SetMute)(T_IMFPMediaPlayer *, BOOL);
    HRESULT (WINAPI *GetNativeVideoSize)(T_IMFPMediaPlayer *, SIZE *, SIZE *);
    HRESULT (WINAPI *GetIdealVideoSize)(T_IMFPMediaPlayer *, SIZE *, SIZE *);
    HRESULT (WINAPI *SetVideoSourceRect)(T_IMFPMediaPlayer *, const T_MFVideoNormalizedRect *);
    HRESULT (WINAPI *GetVideoSourceRect)(T_IMFPMediaPlayer *, T_MFVideoNormalizedRect *);
    HRESULT (WINAPI *SetAspectRatioMode)(T_IMFPMediaPlayer *, DWORD);
    HRESULT (WINAPI *GetAspectRatioMode)(T_IMFPMediaPlayer *, DWORD *);
    HRESULT (WINAPI *GetVideoWindow)(T_IMFPMediaPlayer *, HWND *);
    HRESULT (WINAPI *UpdateVideo)(T_IMFPMediaPlayer *);
    HRESULT (WINAPI *SetBorderColor)(T_IMFPMediaPlayer *, DWORD);
    HRESULT (WINAPI *GetBorderColor)(T_IMFPMediaPlayer *, DWORD *);
    HRESULT (WINAPI *InsertEffect)(T_IMFPMediaPlayer *, IUnknown *, BOOL);
    HRESULT (WINAPI *RemoveEffect)(T_IMFPMediaPlayer *, IUnknown *);
    HRESULT (WINAPI *RemoveAllEffects)(T_IMFPMediaPlayer *);
    HRESULT (WINAPI *Shutdown)(T_IMFPMediaPlayer *);
} T_IMFPMediaPlayerVtbl;
struct T_IMFPMediaPlayer { const T_IMFPMediaPlayerVtbl *lpVtbl; };

/* ---- Dummy IMFMediaEngineNotify ---- */
typedef struct DummyNotify {
    const void *lpVtbl;
    LONG refs;
} DummyNotify;
static HRESULT WINAPI dn_qi(DummyNotify *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &T_IID_IUnknown) || IsEqualGUID(iid, &T_IID_IMFMediaEngineNotify)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dn_addref(DummyNotify *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI dn_release(DummyNotify *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI dn_event(DummyNotify *self, DWORD ev, DWORD_PTR p1, DWORD p2) { (void)self; (void)ev; (void)p1; (void)p2; return S_OK; }
static const void *const g_dn_vtbl[4] = { (void *)dn_qi, (void *)dn_addref, (void *)dn_release, (void *)dn_event };

/* ---- In-memory RIFF/WAVE + writable IMFByteStream ---- */
typedef struct MemStream {
    const T_IMFByteStreamVtbl *lpVtbl;
    LONG refs;
    BYTE *data;
    size_t len, cap, pos;
} MemStream;

static HRESULT WINAPI ms_qi(T_IMFByteStream *iface, REFIID iid, void **out)
{
    MemStream *s = (MemStream *)iface;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &T_IID_IUnknown) || IsEqualGUID(iid, &T_IID_IMFByteStream)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(T_IMFByteStream *iface) { return (ULONG)InterlockedIncrement(&((MemStream *)iface)->refs); }
static ULONG WINAPI ms_release(T_IMFByteStream *iface) { return (ULONG)InterlockedDecrement(&((MemStream *)iface)->refs); }
static HRESULT WINAPI ms_caps(T_IMFByteStream *iface, DWORD *c) { (void)iface; *c = 1 | 2 | 4; return S_OK; }
static HRESULT WINAPI ms_getlen(T_IMFByteStream *iface, UINT64 *l) { *l = ((MemStream *)iface)->len; return S_OK; }
static HRESULT WINAPI ms_setlen(T_IMFByteStream *iface, UINT64 l)
{
    MemStream *s = (MemStream *)iface;
    if (l > s->cap) return E_OUTOFMEMORY;
    s->len = (size_t)l;
    return S_OK;
}
static HRESULT WINAPI ms_getpos(T_IMFByteStream *iface, UINT64 *p) { *p = ((MemStream *)iface)->pos; return S_OK; }
static HRESULT WINAPI ms_setpos(T_IMFByteStream *iface, UINT64 p)
{
    MemStream *s = (MemStream *)iface;
    s->pos = (size_t)(p > s->cap ? s->cap : p);
    return S_OK;
}
static HRESULT WINAPI ms_eos(T_IMFByteStream *iface, BOOL *e)
{
    MemStream *s = (MemStream *)iface;
    *e = s->pos >= s->len ? TRUE : FALSE;
    return S_OK;
}
static HRESULT WINAPI ms_read(T_IMFByteStream *iface, BYTE *b, ULONG n, ULONG *got)
{
    MemStream *s = (MemStream *)iface;
    size_t rem = s->pos < s->len ? s->len - s->pos : 0;
    size_t take = n < rem ? n : rem;
    if (take) memcpy(b, s->data + s->pos, take);
    s->pos += take;
    if (got) *got = (ULONG)take;
    return S_OK;
}
static HRESULT WINAPI ms_bread(T_IMFByteStream *i, BYTE *b, ULONG n, IUnknown *c, IUnknown *st) { (void)i; (void)b; (void)n; (void)c; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI ms_eread(T_IMFByteStream *i, IUnknown *r, ULONG *g) { (void)i; (void)r; (void)g; return E_NOTIMPL; }
static HRESULT WINAPI ms_write(T_IMFByteStream *iface, const BYTE *b, ULONG n, ULONG *w)
{
    MemStream *s = (MemStream *)iface;
    if (s->pos + n > s->cap) return E_OUTOFMEMORY;
    memcpy(s->data + s->pos, b, n);
    s->pos += n;
    if (s->pos > s->len) s->len = s->pos;
    if (w) *w = n;
    return S_OK;
}
static HRESULT WINAPI ms_bwrite(T_IMFByteStream *i, const BYTE *b, ULONG n, IUnknown *c, IUnknown *st) { (void)i; (void)b; (void)n; (void)c; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI ms_ewrite(T_IMFByteStream *i, IUnknown *r, ULONG *w) { (void)i; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ms_seek(T_IMFByteStream *iface, int orig, LONGLONG off, DWORD f, UINT64 *p)
{
    MemStream *s = (MemStream *)iface;
    (void)f;
    LONGLONG base = orig == 0 ? 0 : (LONGLONG)s->pos;
    LONGLONG np = base + off;
    if (np < 0 || (size_t)np > s->cap) return E_INVALIDARG;
    s->pos = (size_t)np;
    if (p) *p = s->pos;
    return S_OK;
}
static HRESULT WINAPI ms_flush(T_IMFByteStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI ms_close(T_IMFByteStream *i) { (void)i; return S_OK; }

static const T_IMFByteStreamVtbl g_ms_vtbl = {
    ms_qi, ms_addref, ms_release, ms_caps, ms_getlen, ms_setlen, ms_getpos, ms_setpos,
    ms_eos, ms_read, ms_bread, ms_eread, ms_write, ms_bwrite, ms_ewrite, ms_seek, ms_flush, ms_close
};

static void init_wav_stream(MemStream *s, BYTE *buf, size_t cap)
{
    memset(buf, 0, cap);
    const uint32_t data_bytes = 4410 * 2; /* 0.1s 44100Hz 16-bit mono PCM */
    const uint32_t riff_size = 36 + data_bytes;
    memcpy(buf + 0, "RIFF", 4);
    memcpy(buf + 4, &riff_size, 4);
    memcpy(buf + 8, "WAVE", 4);
    memcpy(buf + 12, "fmt ", 4);
    uint32_t fmt_sz = 16; memcpy(buf + 16, &fmt_sz, 4);
    uint16_t tag = 1, ch = 1, ba = 2, bps = 16;
    uint32_t sr = 44100, abps = 88200;
    memcpy(buf + 20, &tag, 2); memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &sr, 4); memcpy(buf + 28, &abps, 4);
    memcpy(buf + 32, &ba, 2); memcpy(buf + 34, &bps, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_bytes, 4);
    s->lpVtbl = &g_ms_vtbl;
    s->refs = 1;
    s->data = buf;
    s->len = 44 + data_bytes;
    s->cap = cap;
    s->pos = 0;
}

/* ---- Function pointers resolved dynamically ---- */
static HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
static HRESULT (WINAPI *pMFShutdown)(void);
static HRESULT (WINAPI *pMFCreateAttributes)(T_IMFAttributes **, UINT32);
static HRESULT (WINAPI *pMFCreateMediaType)(T_IMFAttributes **);
static HRESULT (WINAPI *pMFCreateSample)(T_IMFSample **);
static HRESULT (WINAPI *pMFCreateMemoryBuffer)(DWORD, T_IMFMediaBuffer **);

static HRESULT (WINAPI *pMFCreateASFContentInfo)(T_IMFASFContentInfo **);
static HRESULT (WINAPI *pMFCreateASFProfile)(T_IMFASFProfile **);
static HRESULT (WINAPI *pMFCreateASFProfileFromPD)(IUnknown *, T_IMFASFProfile **);
static HRESULT (WINAPI *pMFCreatePDFromASFProfile)(T_IMFASFProfile *, IUnknown **);
static HRESULT (WINAPI *pMFCreateASFSplitter)(T_IMFASFSplitter **);
static HRESULT (WINAPI *pMFCreateASFMultiplexer)(T_IMFASFMultiplexer **);
static HRESULT (WINAPI *pMFCreateASFIndexer)(T_IMFASFIndexer **);
static HRESULT (WINAPI *pMFCreateASFIndexerByteStream)(T_IMFByteStream *, UINT64, T_IMFByteStream **);
static HRESULT (WINAPI *pMFCreateASFStreamSelector)(T_IMFASFProfile *, T_IMFASFStreamSelector **);
static HRESULT (WINAPI *pMFCreateASFMediaSink)(T_IMFByteStream *, T_IMFMediaSink **);
static HRESULT (WINAPI *pMFCreateASFStreamingMediaSink)(T_IMFByteStream *, T_IMFMediaSink **);
static HRESULT (WINAPI *pMFCreateASFMediaSinkActivate)(const WCHAR *, T_IMFASFContentInfo *, IUnknown **);
static HRESULT (WINAPI *pMFCreateASFStreamingMediaSinkActivate)(IUnknown *, T_IMFASFContentInfo *, IUnknown **);

static HRESULT (WINAPI *pMFPCreateMediaPlayer)(const WCHAR *, BOOL, DWORD, IUnknown *, HWND, T_IMFPMediaPlayer **);
static HRESULT (WINAPI *pMfmeDllGetClassObject)(REFCLSID, REFIID, void **);

/* ---- Section 1: mf_ext_asf.cpp ---- */
static void test_asf(void)
{
    void *ro = g_ro_page;
    void *na = g_na_page;
    HRESULT hr;

    /* 1a. All 13 MFCreateASF* exports on NULL / RO / NOACCESS */
    CHECK(pMFCreateASFContentInfo(NULL) == E_INVALIDARG, "MFCreateASFContentInfo(NULL)");
    CHECK(pMFCreateASFContentInfo((T_IMFASFContentInfo **)ro) == E_POINTER, "MFCreateASFContentInfo(RO)");
    CHECK(pMFCreateASFContentInfo((T_IMFASFContentInfo **)na) == E_POINTER, "MFCreateASFContentInfo(NA)");

    CHECK(pMFCreateASFProfile(NULL) == E_INVALIDARG, "MFCreateASFProfile(NULL)");
    CHECK(pMFCreateASFProfile((T_IMFASFProfile **)ro) == E_POINTER, "MFCreateASFProfile(RO)");
    CHECK(pMFCreateASFProfile((T_IMFASFProfile **)na) == E_POINTER, "MFCreateASFProfile(NA)");

    CHECK(pMFCreateASFSplitter(NULL) == E_INVALIDARG, "MFCreateASFSplitter(NULL)");
    CHECK(pMFCreateASFSplitter((T_IMFASFSplitter **)ro) == E_POINTER, "MFCreateASFSplitter(RO)");
    CHECK(pMFCreateASFSplitter((T_IMFASFSplitter **)na) == E_POINTER, "MFCreateASFSplitter(NA)");

    CHECK(pMFCreateASFMultiplexer(NULL) == E_INVALIDARG, "MFCreateASFMultiplexer(NULL)");
    CHECK(pMFCreateASFMultiplexer((T_IMFASFMultiplexer **)ro) == E_POINTER, "MFCreateASFMultiplexer(RO)");
    CHECK(pMFCreateASFMultiplexer((T_IMFASFMultiplexer **)na) == E_POINTER, "MFCreateASFMultiplexer(NA)");

    CHECK(pMFCreateASFIndexer(NULL) == E_INVALIDARG, "MFCreateASFIndexer(NULL)");
    CHECK(pMFCreateASFIndexer((T_IMFASFIndexer **)ro) == E_POINTER, "MFCreateASFIndexer(RO)");
    CHECK(pMFCreateASFIndexer((T_IMFASFIndexer **)na) == E_POINTER, "MFCreateASFIndexer(NA)");

    /* Build a PCM audio media type + ASF profile */
    T_IMFAttributes *mt = NULL;
    CHECK(pMFCreateMediaType(&mt) == S_OK && mt, "MFCreateMediaType");
    mt->lpVtbl->SetGUID(mt, &T_MF_MT_MAJOR_TYPE, &T_MFMediaType_Audio);
    mt->lpVtbl->SetGUID(mt, &T_MF_MT_SUBTYPE, &T_MFAudioFormat_PCM);
    mt->lpVtbl->SetUINT32(mt, &T_MF_MT_AUDIO_NUM_CHANNELS, 1);
    mt->lpVtbl->SetUINT32(mt, &T_MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    mt->lpVtbl->SetUINT32(mt, &T_MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    mt->lpVtbl->SetUINT32(mt, &T_MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
    mt->lpVtbl->SetUINT32(mt, &T_MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 88200);

    T_IMFASFProfile *prof = NULL;
    CHECK(pMFCreateASFProfile(&prof) == S_OK && prof, "MFCreateASFProfile");

    /* StreamConfig creation & methods */
    CHECK(prof->lpVtbl->CreateStream(prof, mt, NULL) == E_POINTER, "CreateStream(NULL)");
    CHECK(prof->lpVtbl->CreateStream(prof, mt, (T_IMFASFStreamConfig **)ro) == E_POINTER, "CreateStream(RO)");
    CHECK(prof->lpVtbl->CreateStream(prof, mt, (T_IMFASFStreamConfig **)na) == E_POINTER, "CreateStream(NA)");

    T_IMFASFStreamConfig *sc = NULL;
    CHECK(prof->lpVtbl->CreateStream(prof, mt, &sc) == S_OK && sc, "CreateStream ok");
    CHECK(sc->lpVtbl->SetStreamNumber(sc, 1) == S_OK, "SetStreamNumber(1)");

    BYTE ext_info[3] = { 1, 2, 3 };
    CHECK(sc->lpVtbl->AddPayloadExtension(sc, T_ExtId, 4, ext_info, 3) == S_OK, "AddPayloadExtension");

    /* StreamConfig out-param tests + multi-out-param non-clobber */
    ULONG sc_refs = com_refcount((IUnknown *)sc);
    CHECK(sc->lpVtbl->GetMediaType(sc, NULL) == E_POINTER, "SC::GetMediaType(NULL)");
    CHECK(sc->lpVtbl->GetMediaType(sc, (T_IMFAttributes **)ro) == E_POINTER, "SC::GetMediaType(RO)");
    CHECK(sc->lpVtbl->GetMediaType(sc, (T_IMFAttributes **)na) == E_POINTER, "SC::GetMediaType(NA)");
    CHECK(sc->lpVtbl->GetPayloadExtensionCount(sc, NULL) == E_POINTER, "SC::GetPayloadExtensionCount(NULL)");
    CHECK(sc->lpVtbl->GetPayloadExtensionCount(sc, (WORD *)ro) == E_POINTER, "SC::GetPayloadExtensionCount(RO)");
    CHECK(sc->lpVtbl->GetPayloadExtensionCount(sc, (WORD *)na) == E_POINTER, "SC::GetPayloadExtensionCount(NA)");
    WORD ext_cnt = 0;
    CHECK(sc->lpVtbl->GetPayloadExtensionCount(sc, &ext_cnt) == S_OK && ext_cnt == 1, "SC::GetPayloadExtensionCount ok");

    GUID id_sentinel; memset(&id_sentinel, 0xCC, sizeof(id_sentinel));
    GUID id_out = id_sentinel;
    WORD ds_out = 0xBEEF;
    DWORD cb_out = 16;
    CHECK(sc->lpVtbl->GetPayloadExtension(sc, 0, &id_out, (WORD *)ro, NULL, &cb_out) == E_POINTER, "SC::GetPayloadExtension(valid,RO)");
    CHECK(memcmp(&id_out, &id_sentinel, sizeof(id_out)) == 0, "SC::GetPayloadExtension did not clobber id on RO data_size");
    CHECK(sc->lpVtbl->GetPayloadExtension(sc, 0, &id_out, &ds_out, NULL, (DWORD *)ro) == E_INVALIDARG, "SC::GetPayloadExtension(valid,valid,RO info_size)");
    CHECK(memcmp(&id_out, &id_sentinel, sizeof(id_out)) == 0 && ds_out == 0xBEEF, "SC::GetPayloadExtension did not clobber id/ds on RO info_size");
    CHECK(sc->lpVtbl->GetPayloadExtension(sc, 0, &id_out, &ds_out, (BYTE *)ro, &cb_out) == E_INVALIDARG, "SC::GetPayloadExtension(valid,valid,RO info)");
    CHECK(memcmp(&id_out, &id_sentinel, sizeof(id_out)) == 0 && ds_out == 0xBEEF && cb_out == 16, "SC::GetPayloadExtension did not clobber on RO info");
    CHECK(sc->lpVtbl->Clone(sc, NULL) == E_POINTER, "SC::Clone(NULL)");
    CHECK(sc->lpVtbl->Clone(sc, (T_IMFASFStreamConfig **)ro) == E_POINTER, "SC::Clone(RO)");
    CHECK(com_refcount((IUnknown *)sc) == sc_refs, "SC refcount unchanged after faults");

    CHECK(prof->lpVtbl->SetStream(prof, sc) == S_OK, "Profile::SetStream");
    sc->lpVtbl->base.Release((T_IMFAttributes *)sc);

    /* Profile::GetStreamCount, GetStream (multi-out non-clobber), GetStreamByNumber */
    CHECK(prof->lpVtbl->GetStreamCount(prof, NULL) == E_POINTER, "Profile::GetStreamCount(NULL)");
    CHECK(prof->lpVtbl->GetStreamCount(prof, (DWORD *)ro) == E_POINTER, "Profile::GetStreamCount(RO)");
    CHECK(prof->lpVtbl->GetStreamCount(prof, (DWORD *)na) == E_POINTER, "Profile::GetStreamCount(NA)");
    DWORD scnt = 0;
    CHECK(prof->lpVtbl->GetStreamCount(prof, &scnt) == S_OK && scnt == 1, "Profile::GetStreamCount ok");

    WORD snum = 0x5A5A;
    T_IMFASFStreamConfig *sc_sentinel = (T_IMFASFStreamConfig *)(uintptr_t)0xDEADBEEFu;
    T_IMFASFStreamConfig *sc_out = sc_sentinel;
    CHECK(prof->lpVtbl->GetStream(prof, 0, &snum, (T_IMFASFStreamConfig **)ro) == E_POINTER, "Profile::GetStream(valid,RO)");
    CHECK(snum == 0x5A5A, "Profile::GetStream did not clobber num on RO out");
    CHECK(prof->lpVtbl->GetStream(prof, 0, (WORD *)ro, &sc_out) == E_POINTER, "Profile::GetStream(RO,valid)");
    CHECK(sc_out == sc_sentinel, "Profile::GetStream did not clobber out on RO num");
    CHECK(prof->lpVtbl->GetStream(prof, 0, &snum, &sc_out) == S_OK && snum == 1 && sc_out, "Profile::GetStream ok");
    sc_out->lpVtbl->base.Release((T_IMFAttributes *)sc_out);

    CHECK(prof->lpVtbl->GetStreamByNumber(prof, 1, NULL) == E_POINTER, "Profile::GetStreamByNumber(NULL)");
    CHECK(prof->lpVtbl->GetStreamByNumber(prof, 1, (T_IMFASFStreamConfig **)ro) == E_POINTER, "Profile::GetStreamByNumber(RO)");
    CHECK(prof->lpVtbl->GetStreamByNumber(prof, 1, (T_IMFASFStreamConfig **)na) == E_POINTER, "Profile::GetStreamByNumber(NA)");

    /* MutualExclusion & StreamPrioritization */
    CHECK(prof->lpVtbl->CreateMutualExclusion(prof, (T_IMFASFMutualExclusion **)ro) == E_POINTER, "CreateME(RO)");
    T_IMFASFMutualExclusion *me = NULL;
    CHECK(prof->lpVtbl->CreateMutualExclusion(prof, &me) == S_OK && me, "CreateME ok");
    CHECK(me->lpVtbl->SetType(me, NULL) == E_POINTER, "ME::SetType(NULL)");
    CHECK(me->lpVtbl->SetType(me, (const GUID *)na) == E_POINTER, "ME::SetType(NA)");
    CHECK(me->lpVtbl->SetType(me, &T_ExtId) == S_OK, "ME::SetType(valid)");
    CHECK(me->lpVtbl->GetType(me, (GUID *)ro) == E_POINTER, "ME::GetType(RO)");
    GUID me_t; memset(&me_t, 0, sizeof(me_t));
    CHECK(me->lpVtbl->GetType(me, &me_t) == S_OK && memcmp(&me_t, &T_ExtId, sizeof(me_t)) == 0, "ME::GetType matches");
    DWORD rec = 0;
    CHECK(me->lpVtbl->AddRecord(me, (DWORD *)ro) == E_POINTER, "ME::AddRecord(RO)");
    CHECK(me->lpVtbl->AddRecord(me, &rec) == S_OK && rec == 0, "ME::AddRecord ok");
    CHECK(me->lpVtbl->AddStreamForRecord(me, 0, 1) == S_OK, "ME::AddStreamForRecord");
    CHECK(me->lpVtbl->GetRecordCount(me, (DWORD *)ro) == E_POINTER, "ME::GetRecordCount(RO)");
    CHECK(me->lpVtbl->GetStreamsForRecord(me, 0, NULL, (DWORD *)ro) == E_POINTER, "ME::GetStreamsForRecord(RO n)");
    CHECK(me->lpVtbl->Clone(me, (T_IMFASFMutualExclusion **)ro) == E_POINTER, "ME::Clone(RO)");
    CHECK(prof->lpVtbl->AddMutualExclusion(prof, me) == S_OK, "AddME");
    me->lpVtbl->Release(me);
    CHECK(prof->lpVtbl->GetMutualExclusionCount(prof, (DWORD *)ro) == E_POINTER, "GetMECount(RO)");
    CHECK(prof->lpVtbl->GetMutualExclusion(prof, 0, (T_IMFASFMutualExclusion **)ro) == E_POINTER, "GetME(RO)");

    CHECK(prof->lpVtbl->CreateStreamPrioritization(prof, (T_IMFASFStreamPrioritization **)ro) == E_POINTER, "CreateSP(RO)");
    T_IMFASFStreamPrioritization *sp = NULL;
    CHECK(prof->lpVtbl->CreateStreamPrioritization(prof, &sp) == S_OK && sp, "CreateSP ok");
    CHECK(sp->lpVtbl->AddStream(sp, 1, 7) == S_OK, "SP::AddStream");
    CHECK(sp->lpVtbl->GetStreamCount(sp, (DWORD *)ro) == E_POINTER, "SP::GetStreamCount(RO)");
    WORD sp_num = 0x4242;
    CHECK(sp->lpVtbl->GetStream(sp, 0, &sp_num, (WORD *)ro) == E_POINTER, "SP::GetStream(valid,RO)");
    CHECK(sp_num == 0x4242, "SP::GetStream did not clobber num on RO flags");
    CHECK(sp->lpVtbl->Clone(sp, (T_IMFASFStreamPrioritization **)ro) == E_POINTER, "SP::Clone(RO)");
    CHECK(prof->lpVtbl->AddStreamPrioritization(prof, sp) == S_OK, "AddSP");
    sp->lpVtbl->Release(sp);
    CHECK(prof->lpVtbl->GetStreamPrioritization(prof, (T_IMFASFStreamPrioritization **)ro) == E_POINTER, "GetSP(RO)");
    CHECK(prof->lpVtbl->Clone(prof, (T_IMFASFProfile **)ro) == E_POINTER, "Profile::Clone(RO)");

    /* ContentInfo + PD conversions + StreamSelector */
    T_IMFASFContentInfo *ci = NULL;
    CHECK(pMFCreateASFContentInfo(&ci) == S_OK && ci, "MFCreateASFContentInfo ok");
    CHECK(ci->lpVtbl->SetProfile(ci, prof) == S_OK, "CI::SetProfile");
    XMM_BEGIN();
    CHECK(ci->lpVtbl->GetProfile(ci, NULL) == E_POINTER, "CI::GetProfile(NULL)");
    CHECK(ci->lpVtbl->GetProfile(ci, (T_IMFASFProfile **)ro) == E_POINTER, "CI::GetProfile(RO)");
    CHECK(ci->lpVtbl->GetProfile(ci, (T_IMFASFProfile **)na) == E_POINTER, "CI::GetProfile(NA)");
    XMM_CHECK("CI::GetProfile");
    CHECK(ci->lpVtbl->GenerateHeader(ci, NULL, (DWORD *)ro) == E_POINTER, "CI::GenerateHeader(RO)");
    DWORD hdr_sz = 0;
    CHECK(ci->lpVtbl->GenerateHeader(ci, NULL, &hdr_sz) == S_OK && hdr_sz > 0, "CI::GenerateHeader size");
    CHECK(ci->lpVtbl->GeneratePresentationDescriptor(ci, (IUnknown **)ro) == E_POINTER, "CI::GeneratePD(RO)");
    CHECK(ci->lpVtbl->GetEncodingConfigurationPropertyStore(ci, 1, (IUnknown **)ro) == E_POINTER, "CI::GetEncStore(RO)");
    IUnknown *pd = NULL;
    CHECK(ci->lpVtbl->GeneratePresentationDescriptor(ci, &pd) == S_OK && pd, "CI::GeneratePD ok");
    CHECK(pMFCreateASFProfileFromPD(pd, (T_IMFASFProfile **)ro) == E_POINTER, "MFCreateASFProfileFromPD(RO)");
    CHECK(pMFCreatePDFromASFProfile(prof, (IUnknown **)ro) == E_POINTER, "MFCreatePDFromASFProfile(RO)");
    IUnknown_Release(pd);

    /* Multiplexer & Splitter (with a real sample to test multi-out non-clobber) */
    T_IMFASFMultiplexer *mux = NULL;
    CHECK(pMFCreateASFMultiplexer(&mux) == S_OK && mux, "MFCreateASFMultiplexer ok");
    CHECK(mux->lpVtbl->Initialize(mux, ci) == S_OK, "Mux::Initialize");
    CHECK(mux->lpVtbl->GetFlags(mux, (DWORD *)ro) == E_POINTER, "Mux::GetFlags(RO)");
    CHECK(mux->lpVtbl->GetFlags(mux, (DWORD *)na) == E_POINTER, "Mux::GetFlags(NA)");
    CHECK(mux->lpVtbl->GetStatistics(mux, 1, (T_ASF_MUX_STATISTICS *)ro) == E_POINTER, "Mux::GetStatistics(RO)");
    CHECK(mux->lpVtbl->GetStatistics(mux, 1, (T_ASF_MUX_STATISTICS *)na) == E_POINTER, "Mux::GetStatistics(NA)");

    T_IMFSample *in_smp = NULL;
    T_IMFMediaBuffer *in_buf = NULL;
    CHECK(pMFCreateSample(&in_smp) == S_OK && pMFCreateMemoryBuffer(256, &in_buf) == S_OK, "sample+buf");
    BYTE *bptr = NULL;
    CHECK(in_buf->lpVtbl->Lock(in_buf, &bptr, NULL, NULL) == S_OK, "buf lock");
    memset(bptr, 0x33, 256);
    in_buf->lpVtbl->Unlock(in_buf);
    in_buf->lpVtbl->SetCurrentLength(in_buf, 256);
    in_smp->lpVtbl->AddBuffer(in_smp, in_buf);
    in_smp->lpVtbl->SetSampleTime(in_smp, 0);
    in_smp->lpVtbl->SetSampleDuration(in_smp, 100000);
    CHECK(mux->lpVtbl->ProcessSample(mux, 1, in_smp, 0) == S_OK, "Mux::ProcessSample");
    CHECK(mux->lpVtbl->Flush(mux) == S_OK, "Mux::Flush");
    in_buf->lpVtbl->Release(in_buf);
    in_smp->lpVtbl->base.Release((T_IMFAttributes *)in_smp);

    DWORD mux_st = 0x7777;
    T_IMFSample *pkt_sentinel = (T_IMFSample *)(uintptr_t)0xCAFEBABEu;
    T_IMFSample *pkt_out = pkt_sentinel;
    CHECK(mux->lpVtbl->GetNextPacket(mux, &mux_st, (T_IMFSample **)ro) == E_POINTER, "Mux::GetNextPacket(valid,RO)");
    CHECK(mux_st == 0x7777, "Mux::GetNextPacket did not clobber status on RO out");
    CHECK(mux->lpVtbl->GetNextPacket(mux, (DWORD *)ro, &pkt_out) == E_POINTER, "Mux::GetNextPacket(RO,valid)");
    CHECK(pkt_out == pkt_sentinel, "Mux::GetNextPacket did not clobber out on RO status");
    CHECK(mux->lpVtbl->GetNextPacket(mux, &mux_st, &pkt_out) == S_OK && pkt_out, "Mux::GetNextPacket ok");

    T_IMFASFSplitter *spl = NULL;
    CHECK(pMFCreateASFSplitter(&spl) == S_OK && spl, "MFCreateASFSplitter ok");
    CHECK(spl->lpVtbl->Initialize(spl, ci) == S_OK, "Splitter::Initialize");
    CHECK(spl->lpVtbl->GetFlags(spl, (DWORD *)ro) == E_POINTER, "Splitter::GetFlags(RO)");
    CHECK(spl->lpVtbl->GetLastSendTime(spl, (DWORD *)ro) == E_POINTER, "Splitter::GetLastSendTime(RO)");
    T_IMFMediaBuffer *pbuf = NULL;
    CHECK(pkt_out->lpVtbl->ConvertToContiguousBuffer(pkt_out, &pbuf) == S_OK && pbuf, "pkt ConvertToContiguousBuffer");
    CHECK(spl->lpVtbl->ParseData(spl, pbuf, 0, 0) == S_OK, "Splitter::ParseData");
    pbuf->lpVtbl->Release(pbuf);
    pkt_out->lpVtbl->base.Release((T_IMFAttributes *)pkt_out);

    DWORD spl_st = 0x8888;
    T_IMFSample *spl_sentinel = (T_IMFSample *)(uintptr_t)0x12345678u;
    T_IMFSample *spl_out = spl_sentinel;
    CHECK(spl->lpVtbl->GetNextSample(spl, &spl_st, (WORD *)ro, &spl_out) == E_POINTER, "Splitter::GetNextSample(valid,RO,valid)");
    CHECK(spl_st == 0x8888 && spl_out == spl_sentinel, "Splitter::GetNextSample did not clobber status/out on RO num");
    WORD got_sn = 0;
    CHECK(spl->lpVtbl->GetNextSample(spl, &spl_st, &got_sn, &spl_out) == S_OK && got_sn == 1 && spl_out, "Splitter::GetNextSample ok");
    spl_out->lpVtbl->base.Release((T_IMFAttributes *)spl_out);
    spl->lpVtbl->Release(spl);
    mux->lpVtbl->Release(mux);

    /* Indexer & IndexerByteStream */
    T_IMFASFIndexer *idx = NULL;
    CHECK(pMFCreateASFIndexer(&idx) == S_OK && idx, "MFCreateASFIndexer ok");
    CHECK(idx->lpVtbl->Initialize(idx, ci) == S_OK, "Indexer::Initialize");
    CHECK(idx->lpVtbl->GetFlags(idx, (DWORD *)ro) == E_POINTER, "Indexer::GetFlags(RO)");
    CHECK(idx->lpVtbl->GetIndexByteStreamCount(idx, (DWORD *)ro) == E_POINTER, "Indexer::GetBSCount(RO)");
    CHECK(idx->lpVtbl->GetIndexWriteSpace(idx, (UINT64 *)ro) == E_POINTER, "Indexer::GetIndexWriteSpace(RO)");
    T_ASF_INDEX_IDENTIFIER idx_id;
    memset(&idx_id, 0, sizeof(idx_id));
    idx_id.wStreamNumber = 1;
    BOOL indexed_val = 0x55;
    CHECK(idx->lpVtbl->GetIndexStatus(idx, &idx_id, &indexed_val, NULL, (DWORD *)ro) == E_INVALIDARG, "Indexer::GetIndexStatus(valid,RO cb)");
    CHECK(indexed_val == 0x55, "Indexer::GetIndexStatus did not clobber indexed on RO cb");
    PROPVARIANT seek_pv; memset(&seek_pv, 0, sizeof(seek_pv)); seek_pv.vt = VT_I8; seek_pv.hVal.QuadPart = 0;
    UINT64 seek_off = 0x1122334455667788ULL;
    CHECK(idx->lpVtbl->GetSeekPositionForValue(idx, &seek_pv, &idx_id, &seek_off, (LONGLONG *)ro, NULL) == E_POINTER, "Indexer::GetSeekPos(valid,RO approx)");
    CHECK(seek_off == 0x1122334455667788ULL, "Indexer::GetSeekPos did not clobber offset on RO approx");
    CHECK(idx->lpVtbl->GetSeekPositionForValue(idx, &seek_pv, &idx_id, &seek_off, NULL, (DWORD *)ro) == E_POINTER, "Indexer::GetSeekPos(valid,RO payload)");
    CHECK(seek_off == 0x1122334455667788ULL, "Indexer::GetSeekPos did not clobber offset on RO payload");
    idx->lpVtbl->Release(idx);

    /* StreamSelector */
    CHECK(pMFCreateASFStreamSelector(prof, (T_IMFASFStreamSelector **)ro) == E_POINTER, "MFCreateASFStreamSelector(RO)");
    T_IMFASFStreamSelector *sel = NULL;
    CHECK(pMFCreateASFStreamSelector(prof, &sel) == S_OK && sel, "MFCreateASFStreamSelector ok");
    CHECK(sel->lpVtbl->GetStreamCount(sel, (DWORD *)ro) == E_POINTER, "Sel::GetStreamCount(RO)");
    CHECK(sel->lpVtbl->GetOutputCount(sel, (DWORD *)ro) == E_POINTER, "Sel::GetOutputCount(RO)");
    CHECK(sel->lpVtbl->GetOutputStreamCount(sel, 0, (DWORD *)ro) == E_POINTER, "Sel::GetOutputStreamCount(RO)");
    CHECK(sel->lpVtbl->GetOutputStreamNumbers(sel, 0, (WORD *)ro) == E_INVALIDARG, "Sel::GetOutputStreamNumbers(RO)");
    CHECK(sel->lpVtbl->GetOutputFromStream(sel, 1, (DWORD *)ro) == E_POINTER, "Sel::GetOutputFromStream(RO)");
    CHECK(sel->lpVtbl->GetOutputOverride(sel, 0, (int *)ro) == E_POINTER, "Sel::GetOutputOverride(RO)");
    CHECK(sel->lpVtbl->GetOutputMutexCount(sel, 0, (DWORD *)ro) == E_POINTER, "Sel::GetOutputMutexCount(RO)");
    CHECK(sel->lpVtbl->GetOutputMutex(sel, 0, 0, (IUnknown **)ro) == E_POINTER, "Sel::GetOutputMutex(RO)");
    CHECK(sel->lpVtbl->GetBandwidthStepCount(sel, (DWORD *)ro) == E_POINTER, "Sel::GetBandwidthStepCount(RO)");
    DWORD br_val = 0x9999;
    CHECK(sel->lpVtbl->GetBandwidthStep(sel, 0, &br_val, (WORD *)ro, NULL) == E_INVALIDARG, "Sel::GetBandwidthStep(valid,RO nums)");
    CHECK(br_val == 0x9999, "Sel::GetBandwidthStep did not clobber bitrate on RO nums");
    CHECK(sel->lpVtbl->BitrateToStepNumber(sel, 1000, (DWORD *)ro) == E_POINTER, "Sel::BitrateToStepNumber(RO)");
    sel->lpVtbl->Release(sel);

    /* IndexerByteStream + AsfSink + AsfStreamSink + AsfTypeHandler + Activates */
    static BYTE sink_buf[65536];
    MemStream ms;
    init_wav_stream(&ms, sink_buf, sizeof(sink_buf));
    CHECK(pMFCreateASFIndexerByteStream((T_IMFByteStream *)&ms, 0, (T_IMFByteStream **)ro) == E_POINTER, "MFCreateASFIndexerByteStream(RO)");
    T_IMFByteStream *ibs = NULL;
    CHECK(pMFCreateASFIndexerByteStream((T_IMFByteStream *)&ms, 0, &ibs) == S_OK && ibs, "MFCreateASFIndexerByteStream ok");
    XMM_BEGIN();
    CHECK(ibs->lpVtbl->GetCapabilities(ibs, (DWORD *)ro) == E_POINTER, "IBS::GetCapabilities(RO)");
    CHECK(ibs->lpVtbl->GetLength(ibs, (UINT64 *)ro) == E_POINTER, "IBS::GetLength(RO)");
    CHECK(ibs->lpVtbl->GetCurrentPosition(ibs, (UINT64 *)ro) == E_POINTER, "IBS::GetCurrentPosition(RO)");
    CHECK(ibs->lpVtbl->IsEndOfStream(ibs, (BOOL *)ro) == E_POINTER, "IBS::IsEndOfStream(RO)");
    BYTE tmpb[16];
    CHECK(ibs->lpVtbl->Read(ibs, tmpb, 16, NULL) == E_POINTER, "IBS::Read(NULL)");
    CHECK(ibs->lpVtbl->Read(ibs, tmpb, 16, (ULONG *)ro) == E_POINTER, "IBS::Read(RO)");
    CHECK(ibs->lpVtbl->Read(ibs, tmpb, 16, (ULONG *)na) == E_POINTER, "IBS::Read(NA)");
    ULONG got_r = 0;
    CHECK(ibs->lpVtbl->Read(ibs, tmpb, 16, &got_r) == S_OK && got_r == 16, "IBS::Read ok");
    CHECK(ibs->lpVtbl->Seek(ibs, 0, 0, 0, (UINT64 *)ro) == E_POINTER, "IBS::Seek(RO)");
    XMM_CHECK("IndexerByteStream");
    ibs->lpVtbl->Release(ibs);

    CHECK(pMFCreateASFMediaSink((T_IMFByteStream *)&ms, (T_IMFMediaSink **)ro) == E_POINTER, "MFCreateASFMediaSink(RO)");
    CHECK(pMFCreateASFStreamingMediaSink((T_IMFByteStream *)&ms, (T_IMFMediaSink **)ro) == E_POINTER, "MFCreateASFStreamingMediaSink(RO)");
    CHECK(pMFCreateASFMediaSinkActivate(L"C:\\test.asf", ci, (IUnknown **)ro) == E_POINTER, "MFCreateASFMediaSinkActivate(RO)");
    CHECK(pMFCreateASFStreamingMediaSinkActivate((IUnknown *)ci, ci, (IUnknown **)ro) == E_POINTER, "MFCreateASFStreamingMediaSinkActivate(RO)");

    T_IMFMediaSink *sink = NULL;
    CHECK(pMFCreateASFMediaSink((T_IMFByteStream *)&ms, &sink) == S_OK && sink, "MFCreateASFMediaSink ok");
    T_IMFASFContentInfo *sink_ci = NULL;
    CHECK(sink->lpVtbl->QueryInterface(sink, &T_IID_IMFASFContentInfo, (void **)ro) == E_POINTER, "AsfSink::QI(RO)");
    CHECK(sink->lpVtbl->QueryInterface(sink, &T_IID_IMFASFContentInfo, (void **)&sink_ci) == S_OK && sink_ci, "AsfSink::QI(CI)");
    CHECK(sink_ci->lpVtbl->SetProfile(sink_ci, prof) == S_OK, "AsfSink::CI::SetProfile");
    sink_ci->lpVtbl->Release(sink_ci);

    ULONG sink_refs = com_refcount((IUnknown *)sink);
    size_t ms_pos_before = ms.pos;
    CHECK(sink->lpVtbl->GetCharacteristics(sink, (DWORD *)ro) == E_POINTER, "AsfSink::GetCharacteristics(RO)");
    CHECK(sink->lpVtbl->AddStreamSink(sink, 2, mt, (T_IMFStreamSink **)ro) == E_POINTER, "AsfSink::AddStreamSink(RO)");
    CHECK(sink->lpVtbl->GetStreamSinkCount(sink, NULL) == E_POINTER, "AsfSink::GetStreamSinkCount(NULL)");
    CHECK(sink->lpVtbl->GetStreamSinkCount(sink, (DWORD *)ro) == E_POINTER, "AsfSink::GetStreamSinkCount(RO)");
    CHECK(sink->lpVtbl->GetStreamSinkCount(sink, (DWORD *)na) == E_POINTER, "AsfSink::GetStreamSinkCount(NA)");
    CHECK(ms.pos == ms_pos_before, "AsfSink::GetStreamSinkCount(RO/NA) did not mutate/start sink");
    CHECK(sink->lpVtbl->GetStreamSinkByIndex(sink, 0, (T_IMFStreamSink **)ro) == E_POINTER, "AsfSink::GetStreamSinkByIndex(RO)");
    CHECK(sink->lpVtbl->GetStreamSinkById(sink, 1, (T_IMFStreamSink **)ro) == E_POINTER, "AsfSink::GetStreamSinkById(RO)");
    CHECK(sink->lpVtbl->GetPresentationClock(sink, (IUnknown **)ro) == E_POINTER, "AsfSink::GetPresentationClock(RO)");
    CHECK(com_refcount((IUnknown *)sink) == sink_refs, "AsfSink refcount unchanged after faults");

    T_IMFStreamSink *ssink = NULL;
    CHECK(sink->lpVtbl->GetStreamSinkByIndex(sink, 0, &ssink) == S_OK && ssink, "AsfSink::GetStreamSinkByIndex ok");
    ULONG ss_refs = com_refcount((IUnknown *)ssink);
    XMM_BEGIN();
    CHECK(ssink->lpVtbl->GetIdentifier(ssink, (DWORD *)ro) == E_POINTER, "AsfSS::GetIdentifier(RO)");
    CHECK(ssink->lpVtbl->GetMediaSink(ssink, (T_IMFMediaSink **)ro) == E_POINTER, "AsfSS::GetMediaSink(RO)");
    CHECK(ssink->lpVtbl->GetMediaTypeHandler(ssink, (T_IMFMediaTypeHandler **)ro) == E_POINTER, "AsfSS::GetMediaTypeHandler(RO)");
    XMM_CHECK("AsfStreamSink");
    CHECK(com_refcount((IUnknown *)ssink) == ss_refs, "AsfStreamSink refcount unchanged after faults");

    T_IMFMediaTypeHandler *th = NULL;
    CHECK(ssink->lpVtbl->GetMediaTypeHandler(ssink, &th) == S_OK && th, "AsfSS::GetMediaTypeHandler ok");
    ULONG th_refs = com_refcount((IUnknown *)th);
    CHECK(th->lpVtbl->IsMediaTypeSupported(th, mt, (T_IMFAttributes **)ro) == E_POINTER, "AsfTH::IsSupported(RO)");
    CHECK(th->lpVtbl->GetMediaTypeCount(th, (DWORD *)ro) == E_POINTER, "AsfTH::GetCount(RO)");
    CHECK(th->lpVtbl->GetMediaTypeByIndex(th, 0, (T_IMFAttributes **)ro) == E_POINTER, "AsfTH::GetByIndex(RO)");
    CHECK(th->lpVtbl->GetCurrentMediaType(th, (T_IMFAttributes **)ro) == E_POINTER, "AsfTH::GetCurrent(RO)");
    CHECK(th->lpVtbl->GetMajorType(th, (GUID *)ro) == E_POINTER, "AsfTH::GetMajorType(RO)");
    CHECK(com_refcount((IUnknown *)th) == th_refs, "AsfTypeHandler refcount unchanged after faults");
    th->lpVtbl->Release(th);
    ssink->lpVtbl->Release(ssink);
    sink->lpVtbl->Shutdown(sink);
    sink->lpVtbl->Release(sink);

    ci->lpVtbl->Release(ci);
    prof->lpVtbl->base.Release((T_IMFAttributes *)prof);
    mt->lpVtbl->Release(mt);
    (void)hr;
    check_ro_untouched("test_asf");
}

/* ---- Section 2: mfengine.cpp ---- */
static void test_mfengine(void)
{
    void *ro = g_ro_page;
    void *na = g_na_page;

    CHECK(pMfmeDllGetClassObject(&T_CLSID_MFMediaEngineClassFactory, &T_IID_IMFMediaEngineClassFactoryEx, NULL) == E_POINTER, "mfme DllGetClassObject(NULL)");
    CHECK(pMfmeDllGetClassObject(&T_CLSID_MFMediaEngineClassFactory, &T_IID_IMFMediaEngineClassFactoryEx, (void **)ro) == E_POINTER, "mfme DllGetClassObject(RO)");
    CHECK(pMfmeDllGetClassObject(&T_CLSID_MFMediaEngineClassFactory, &T_IID_IMFMediaEngineClassFactoryEx, (void **)na) == E_POINTER, "mfme DllGetClassObject(NA)");

    T_IMFMediaEngineClassFactoryEx *cf = NULL;
    CHECK(CoCreateInstance(&T_CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMFMediaEngineClassFactoryEx, (void **)&cf) == S_OK && cf, "CoCreateInstance CF");

    ULONG cf_refs = com_refcount((IUnknown *)cf);
    XMM_BEGIN();
    CHECK(cf->lpVtbl->QueryInterface(cf, &T_IID_IMFMediaEngineClassFactory, (void **)ro) == E_POINTER, "CF::QI(RO)");
    CHECK(cf->lpVtbl->QueryInterface(cf, &T_IID_IMFMediaEngineClassFactory2, (void **)na) == E_POINTER, "CF::QI(NA)");
    CHECK(cf->lpVtbl->CreateTimeRange(cf, NULL) == E_POINTER, "CF::CreateTimeRange(NULL)");
    CHECK(cf->lpVtbl->CreateTimeRange(cf, (T_IMFMediaTimeRange **)ro) == E_POINTER, "CF::CreateTimeRange(RO)");
    CHECK(cf->lpVtbl->CreateTimeRange(cf, (T_IMFMediaTimeRange **)na) == E_POINTER, "CF::CreateTimeRange(NA)");
    CHECK(cf->lpVtbl->CreateError(cf, NULL) == E_POINTER, "CF::CreateError(NULL)");
    CHECK(cf->lpVtbl->CreateError(cf, (T_IMFMediaError **)ro) == E_POINTER, "CF::CreateError(RO)");
    CHECK(cf->lpVtbl->CreateError(cf, (T_IMFMediaError **)na) == E_POINTER, "CF::CreateError(NA)");
    BSTR mime = SysAllocString(L"audio/wav");
    CHECK(cf->lpVtbl->IsTypeSupported(cf, mime, NULL, NULL) == E_POINTER, "CF::IsTypeSupported(NULL)");
    CHECK(cf->lpVtbl->IsTypeSupported(cf, mime, NULL, (BOOL *)ro) == E_POINTER, "CF::IsTypeSupported(RO)");
    CHECK(cf->lpVtbl->IsTypeSupported(cf, mime, NULL, (BOOL *)na) == E_POINTER, "CF::IsTypeSupported(NA)");
    BOOL sup = FALSE;
    CHECK(cf->lpVtbl->IsTypeSupported(cf, mime, NULL, &sup) == S_OK && sup, "CF::IsTypeSupported ok");
    XMM_CHECK("ClassFactory");
    CHECK(com_refcount((IUnknown *)cf) == cf_refs, "CF refcount unchanged after faults");

    /* TimeRange GetStart / GetEnd on RO / NA */
    T_IMFMediaTimeRange *tr = NULL;
    CHECK(cf->lpVtbl->CreateTimeRange(cf, &tr) == S_OK && tr, "CreateTimeRange ok");
    CHECK(tr->lpVtbl->AddRange(tr, 1.5, 4.5) == S_OK, "TimeRange::AddRange");
    XMM_BEGIN();
    CHECK(tr->lpVtbl->GetStart(tr, 0, NULL) == E_POINTER, "TR::GetStart(NULL)");
    CHECK(tr->lpVtbl->GetStart(tr, 0, (double *)ro) == E_POINTER, "TR::GetStart(RO)");
    CHECK(tr->lpVtbl->GetStart(tr, 0, (double *)na) == E_POINTER, "TR::GetStart(NA)");
    CHECK(tr->lpVtbl->GetEnd(tr, 0, NULL) == E_POINTER, "TR::GetEnd(NULL)");
    CHECK(tr->lpVtbl->GetEnd(tr, 0, (double *)ro) == E_POINTER, "TR::GetEnd(RO)");
    CHECK(tr->lpVtbl->GetEnd(tr, 0, (double *)na) == E_POINTER, "TR::GetEnd(NA)");
    double ts = 0.0, te = 0.0;
    CHECK(tr->lpVtbl->GetStart(tr, 0, &ts) == S_OK && ts == 1.5, "TR::GetStart ok");
    CHECK(tr->lpVtbl->GetEnd(tr, 0, &te) == S_OK && te == 4.5, "TR::GetEnd ok");
    XMM_CHECK("TimeRange");
    tr->lpVtbl->Release(tr);

    /* Create MediaEngineEx */
    DummyNotify dn = { g_dn_vtbl, 1 };
    T_IMFAttributes *attrs = NULL;
    CHECK(pMFCreateAttributes(&attrs, 2) == S_OK && attrs, "MFCreateAttributes");
    attrs->lpVtbl->SetUnknown(attrs, &T_MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&dn);
    CHECK(cf->lpVtbl->CreateInstance(cf, 1 /* AUDIOONLY */, attrs, (T_IMFMediaEngineEx **)ro) == E_POINTER, "CreateInstance(RO)");
    CHECK(cf->lpVtbl->CreateInstance(cf, 1, attrs, (T_IMFMediaEngineEx **)na) == E_POINTER, "CreateInstance(NA)");

    T_IMFMediaEngineEx *eng = NULL;
    CHECK(cf->lpVtbl->CreateInstance(cf, 1, attrs, &eng) == S_OK && eng, "CreateInstance ok");
    attrs->lpVtbl->Release(attrs);

    ULONG eng_refs = com_refcount((IUnknown *)eng);
    XMM_BEGIN();
    CHECK(eng->lpVtbl->QueryInterface(eng, &T_IID_IMFMediaEngine, (void **)ro) == E_POINTER, "Eng::QI(RO)");
    CHECK(eng->lpVtbl->QueryInterface(eng, &T_IID_IMFGetService, (void **)na) == E_POINTER, "Eng::QI(NA)");
    T_IMFGetService *gs = NULL;
    CHECK(eng->lpVtbl->QueryInterface(eng, &T_IID_IMFGetService, (void **)&gs) == S_OK && gs, "Eng::QI(GetService)");
    CHECK(gs->lpVtbl->QueryInterface(gs, &T_IID_IMFMediaEngineEx, (void **)ro) == E_POINTER, "GS::QI(RO)");
    CHECK(gs->lpVtbl->GetService(gs, &T_GUID_NULL, &T_IID_IUnknown, (void **)ro) == E_POINTER, "GS::GetService(RO)");
    CHECK(gs->lpVtbl->GetService(gs, &T_GUID_NULL, &T_IID_IUnknown, (void **)na) == E_POINTER, "GS::GetService(NA)");
    gs->lpVtbl->Release(gs);

    CHECK(eng->lpVtbl->SetErrorCode(eng, 2) == S_OK, "Eng::SetErrorCode");
    CHECK(eng->lpVtbl->GetError(eng, NULL) == E_POINTER, "Eng::GetError(NULL)");
    CHECK(eng->lpVtbl->GetError(eng, (T_IMFMediaError **)ro) == E_POINTER, "Eng::GetError(RO)");
    CHECK(eng->lpVtbl->GetError(eng, (T_IMFMediaError **)na) == E_POINTER, "Eng::GetError(NA)");
    T_IMFMediaError *merr = NULL;
    CHECK(eng->lpVtbl->GetError(eng, &merr) == S_OK && merr && merr->lpVtbl->GetErrorCode(merr) == 2, "Eng::GetError ok");
    if (merr) merr->lpVtbl->Release(merr);

    BSTR fake_url = SysAllocString(L"C:\\nonexistent_h87_com18.wav");
    CHECK(eng->lpVtbl->SetSource(eng, fake_url) == S_OK, "Eng::SetSource");
    CHECK(eng->lpVtbl->GetCurrentSource(eng, NULL) == E_POINTER, "Eng::GetCurrentSource(NULL)");
    CHECK(eng->lpVtbl->GetCurrentSource(eng, (BSTR *)ro) == E_POINTER, "Eng::GetCurrentSource(RO)");
    CHECK(eng->lpVtbl->GetCurrentSource(eng, (BSTR *)na) == E_POINTER, "Eng::GetCurrentSource(NA)");
    BSTR got_url = NULL;
    CHECK(eng->lpVtbl->GetCurrentSource(eng, &got_url) == S_OK && got_url && wcscmp(got_url, fake_url) == 0, "Eng::GetCurrentSource ok");
    if (got_url) SysFreeString(got_url);
    SysFreeString(fake_url);

    CHECK(eng->lpVtbl->GetBuffered(eng, (T_IMFMediaTimeRange **)ro) == E_POINTER, "Eng::GetBuffered(RO)");
    CHECK(eng->lpVtbl->GetPlayed(eng, (T_IMFMediaTimeRange **)ro) == E_POINTER, "Eng::GetPlayed(RO)");
    CHECK(eng->lpVtbl->GetSeekable(eng, (T_IMFMediaTimeRange **)na) == E_POINTER, "Eng::GetSeekable(NA)");
    CHECK(eng->lpVtbl->CanPlayType(eng, mime, (DWORD *)ro) == E_POINTER, "Eng::CanPlayType(RO)");
    CHECK(eng->lpVtbl->OnVideoStreamTick(eng, NULL) == E_POINTER, "Eng::OnVideoStreamTick(NULL)");
    CHECK(eng->lpVtbl->OnVideoStreamTick(eng, (LONGLONG *)ro) == E_POINTER, "Eng::OnVideoStreamTick(RO)");
    CHECK(eng->lpVtbl->OnVideoStreamTick(eng, (LONGLONG *)na) == E_POINTER, "Eng::OnVideoStreamTick(NA)");
    CHECK(eng->lpVtbl->GetStatistics(eng, 0, (PROPVARIANT *)ro) == E_POINTER, "Eng::GetStatistics(RO)");
    CHECK(eng->lpVtbl->GetPresentationAttribute(eng, &T_GUID_NULL, (PROPVARIANT *)ro) == E_POINTER, "Eng::GetPresAttr(RO)");
    CHECK(eng->lpVtbl->GetNumberOfStreams(eng, (DWORD *)ro) == E_POINTER, "Eng::GetNumStreams(RO)");
    CHECK(eng->lpVtbl->GetStreamAttribute(eng, 0, &T_GUID_NULL, (PROPVARIANT *)ro) == E_POINTER, "Eng::GetStreamAttr(RO)");
    CHECK(eng->lpVtbl->GetStreamSelection(eng, 0, (BOOL *)ro) == E_POINTER, "Eng::GetStreamSel(RO)");
    CHECK(eng->lpVtbl->IsProtected(eng, NULL) == E_POINTER, "Eng::IsProtected(NULL)");
    CHECK(eng->lpVtbl->IsProtected(eng, (BOOL *)ro) == E_POINTER, "Eng::IsProtected(RO)");
    CHECK(eng->lpVtbl->IsProtected(eng, (BOOL *)na) == E_POINTER, "Eng::IsProtected(NA)");
    CHECK(eng->lpVtbl->GetTimelineMarkerTimer(eng, (double *)ro) == E_POINTER, "Eng::GetMarker(RO)");
    CHECK(eng->lpVtbl->GetStereo3DFramePackingMode(eng, (DWORD *)ro) == E_POINTER, "Eng::GetPacking(RO)");
    CHECK(eng->lpVtbl->GetStereo3DRenderMode(eng, (DWORD *)ro) == E_POINTER, "Eng::GetRender3D(RO)");
    CHECK(eng->lpVtbl->GetVideoSwapchainHandle(eng, (HANDLE *)ro) == E_POINTER, "Eng::GetSwapchain(RO)");
    CHECK(eng->lpVtbl->GetAudioStreamCategory(eng, (UINT *)ro) == E_POINTER, "Eng::GetCat(RO)");
    CHECK(eng->lpVtbl->GetAudioEndpointRole(eng, (UINT *)ro) == E_POINTER, "Eng::GetRole(RO)");
    CHECK(eng->lpVtbl->GetRealTimeMode(eng, (BOOL *)ro) == E_POINTER, "Eng::GetRT(RO)");
    XMM_CHECK("MediaEngineEx");
    CHECK(com_refcount((IUnknown *)eng) == eng_refs, "Engine refcount unchanged after faults");

    SysFreeString(mime);
    eng->lpVtbl->Shutdown(eng);
    eng->lpVtbl->Release(eng);
    cf->lpVtbl->Release(cf);
    check_ro_untouched("test_mfengine");
}

/* ---- Section 3: mfplay.cpp ---- */
static void test_mfplay(void)
{
    void *ro = g_ro_page;
    void *na = g_na_page;

    CHECK(pMFPCreateMediaPlayer(NULL, FALSE, 1 /* FREE_THREADED */, NULL, NULL, NULL) == E_POINTER, "MFPCreateMediaPlayer(NULL)");
    CHECK(pMFPCreateMediaPlayer(NULL, FALSE, 1, NULL, NULL, (T_IMFPMediaPlayer **)ro) == E_POINTER, "MFPCreateMediaPlayer(RO)");
    CHECK(pMFPCreateMediaPlayer(NULL, FALSE, 1, NULL, NULL, (T_IMFPMediaPlayer **)na) == E_POINTER, "MFPCreateMediaPlayer(NA)");

    T_IMFPMediaPlayer *mp = NULL;
    CHECK(pMFPCreateMediaPlayer(NULL, FALSE, 1, NULL, NULL, &mp) == S_OK && mp, "MFPCreateMediaPlayer ok");

    ULONG mp_refs = com_refcount((IUnknown *)mp);
    XMM_BEGIN();
    CHECK(mp->lpVtbl->QueryInterface(mp, &T_IID_IMFPMediaPlayer, (void **)ro) == E_POINTER, "MP::QI(RO)");
    CHECK(mp->lpVtbl->QueryInterface(mp, &T_IID_IPropertyStore, (void **)na) == E_POINTER, "MP::QI(NA)");
    IUnknown *ps = NULL;
    CHECK(mp->lpVtbl->QueryInterface(mp, &T_IID_IPropertyStore, (void **)&ps) == S_OK && ps, "MP::QI(IPropertyStore)");
    CHECK(IUnknown_QueryInterface(ps, &T_IID_IMFPMediaPlayer, (void **)ro) == E_POINTER, "PlayerPS::QI(RO)");
    IUnknown_Release(ps);

    CHECK(mp->lpVtbl->GetRate(mp, (float *)ro) == E_POINTER, "MP::GetRate(RO)");
    float slow_v = 99.0f, fast_v = 99.0f;
    CHECK(mp->lpVtbl->GetSupportedRates(mp, TRUE, &slow_v, (float *)ro) == E_POINTER, "MP::GetSupportedRates(valid,RO)");
    CHECK(slow_v == 99.0f, "MP::GetSupportedRates did not clobber slow on RO fast");
    CHECK(mp->lpVtbl->GetSupportedRates(mp, TRUE, (float *)ro, &fast_v) == E_POINTER, "MP::GetSupportedRates(RO,valid)");
    CHECK(fast_v == 99.0f, "MP::GetSupportedRates did not clobber fast on RO slow");
    CHECK(mp->lpVtbl->GetSupportedRates(mp, TRUE, &slow_v, &fast_v) == S_OK && slow_v == 0.0f && fast_v == 8.0f, "MP::GetSupportedRates ok");

    CHECK(mp->lpVtbl->GetState(mp, (DWORD *)ro) == E_POINTER, "MP::GetState(RO)");
    CHECK(mp->lpVtbl->GetMediaItem(mp, (T_IMFPMediaItem **)ro) == E_POINTER, "MP::GetMediaItem(RO)");
    CHECK(mp->lpVtbl->GetVolume(mp, (float *)ro) == E_POINTER, "MP::GetVolume(RO)");
    CHECK(mp->lpVtbl->GetBalance(mp, (float *)ro) == E_POINTER, "MP::GetBalance(RO)");
    CHECK(mp->lpVtbl->GetMute(mp, (BOOL *)ro) == E_POINTER, "MP::GetMute(RO)");
    SIZE sz_s = { 111, 222 };
    CHECK(mp->lpVtbl->GetNativeVideoSize(mp, &sz_s, (SIZE *)ro) == E_POINTER, "MP::GetNativeVideoSize(valid,RO)");
    CHECK(sz_s.cx == 111 && sz_s.cy == 222, "MP::GetNativeVideoSize did not clobber first out on RO second");
    CHECK(mp->lpVtbl->GetIdealVideoSize(mp, &sz_s, (SIZE *)ro) == E_POINTER, "MP::GetIdealVideoSize(valid,RO)");
    CHECK(sz_s.cx == 111 && sz_s.cy == 222, "MP::GetIdealVideoSize did not clobber first out on RO second");
    CHECK(mp->lpVtbl->GetVideoWindow(mp, (HWND *)ro) == E_POINTER, "MP::GetVideoWindow(RO)");
    XMM_CHECK("MediaPlayer");
    CHECK(com_refcount((IUnknown *)mp) == mp_refs, "MP refcount unchanged after faults");

    /* Create sync MediaItem from in-memory RIFF/WAVE IMFByteStream (exercises WaveMediaSource too!) */
    static BYTE wav_buf[16384];
    MemStream ws;
    init_wav_stream(&ws, wav_buf, sizeof(wav_buf));
    CHECK(mp->lpVtbl->CreateMediaItemFromObject(mp, (IUnknown *)&ws, TRUE, 0x1234, (T_IMFPMediaItem **)ro) == E_POINTER, "CreateItemFromObj(RO)");
    CHECK(mp->lpVtbl->CreateMediaItemFromObject(mp, (IUnknown *)&ws, TRUE, 0x1234, (T_IMFPMediaItem **)na) == E_POINTER, "CreateItemFromObj(NA)");
    CHECK(mp->lpVtbl->CreateMediaItemFromURL(mp, L"C:\\nope.wav", TRUE, 0, (T_IMFPMediaItem **)ro) == E_POINTER, "CreateItemFromURL(RO)");

    T_IMFPMediaItem *item = NULL;
    CHECK(mp->lpVtbl->CreateMediaItemFromObject(mp, (IUnknown *)&ws, TRUE, 0x1234, &item) == S_OK && item, "CreateItemFromObj ok");

    /* SetMediaItem and wait briefly for worker to install current_item_ so item-dependent getters reach poke paths */
    CHECK(mp->lpVtbl->SetMediaItem(mp, item) == S_OK, "MP::SetMediaItem");
    for (int tries = 0; tries < 100; tries++) {
        T_IMFPMediaItem *cur = NULL;
        if (mp->lpVtbl->GetMediaItem(mp, &cur) == S_OK && cur) {
            cur->lpVtbl->Release(cur);
            break;
        }
        Sleep(10);
    }
    CHECK(mp->lpVtbl->GetMediaItem(mp, (T_IMFPMediaItem **)ro) == E_POINTER, "MP::GetMediaItem(RO with item)");
    CHECK(mp->lpVtbl->GetVideoSourceRect(mp, (T_MFVideoNormalizedRect *)ro) == E_POINTER, "MP::GetVideoSourceRect(RO)");
    CHECK(mp->lpVtbl->GetAspectRatioMode(mp, (DWORD *)ro) == E_POINTER, "MP::GetAspectRatioMode(RO)");
    CHECK(mp->lpVtbl->GetBorderColor(mp, (DWORD *)ro) == E_POINTER, "MP::GetBorderColor(RO)");
    CHECK(mp->lpVtbl->GetPosition(mp, &T_GUID_NULL, (PROPVARIANT *)ro) == E_POINTER, "MP::GetPosition(RO)");
    CHECK(mp->lpVtbl->GetDuration(mp, &T_GUID_NULL, (PROPVARIANT *)ro) == E_POINTER, "MP::GetDuration(RO)");

    ULONG mi_refs = com_refcount((IUnknown *)item);
    ULONG mp_refs2 = com_refcount((IUnknown *)mp);
    LONG ws_refs = ws.refs;
    XMM_BEGIN();
    CHECK(item->lpVtbl->GetMediaPlayer(item, (T_IMFPMediaPlayer **)ro) == E_POINTER, "MI::GetMediaPlayer(RO)");
    CHECK(item->lpVtbl->GetMediaPlayer(item, (T_IMFPMediaPlayer **)na) == E_POINTER, "MI::GetMediaPlayer(NA)");
    CHECK(com_refcount((IUnknown *)mp) == mp_refs2, "MP refcount unchanged after MI::GetMediaPlayer fault");

    CHECK(item->lpVtbl->GetURL(item, (WCHAR **)ro) == E_POINTER, "MI::GetURL(RO)");
    CHECK(item->lpVtbl->GetObject(item, (IUnknown **)ro) == E_POINTER, "MI::GetObject(RO)");
    CHECK(item->lpVtbl->GetObject(item, (IUnknown **)na) == E_POINTER, "MI::GetObject(NA)");
    CHECK(ws.refs == ws_refs, "Orig object refcount unchanged after MI::GetObject fault");

    CHECK(item->lpVtbl->GetUserData(item, (DWORD_PTR *)ro) == E_POINTER, "MI::GetUserData(RO)");
    DWORD_PTR ud = 0;
    CHECK(item->lpVtbl->GetUserData(item, &ud) == S_OK && ud == 0x1234, "MI::GetUserData ok");

    /* GetStartStopPosition multi-out-param non-clobber */
    GUID g_sent; memset(&g_sent, 0x77, sizeof(g_sent));
    GUID g_start = g_sent, g_stop = g_sent;
    PROPVARIANT pv_start; memset(&pv_start, 0x66, sizeof(pv_start));
    CHECK(item->lpVtbl->GetStartStopPosition(item, &g_start, &pv_start, &g_stop, (PROPVARIANT *)ro) == E_POINTER, "MI::GetStartStop(valid,valid,valid,RO)");
    CHECK(memcmp(&g_start, &g_sent, sizeof(g_start)) == 0 && memcmp(&g_stop, &g_sent, sizeof(g_stop)) == 0 && pv_start.vt == 0x6666,
          "MI::GetStartStop did not clobber earlier out-params on RO pvStopValue");

    BOOL has_v = 0x77;
    CHECK(item->lpVtbl->HasAudio(item, &has_v, (BOOL *)ro) == E_POINTER, "MI::HasAudio(valid,RO)");
    CHECK(has_v == 0x77, "MI::HasAudio did not clobber pfHas on RO pfSelected");
    BOOL sel_v = FALSE;
    CHECK(item->lpVtbl->HasAudio(item, &has_v, &sel_v) == S_OK && has_v == TRUE, "MI::HasAudio ok");
    CHECK(item->lpVtbl->HasVideo(item, &has_v, (BOOL *)ro) == E_POINTER, "MI::HasVideo(valid,RO)");
    CHECK(item->lpVtbl->IsProtected(item, (BOOL *)ro) == E_POINTER, "MI::IsProtected(RO)");
    CHECK(item->lpVtbl->GetDuration(item, &T_GUID_NULL, (PROPVARIANT *)ro) == E_POINTER, "MI::GetDuration(RO)");
    CHECK(item->lpVtbl->GetNumberOfStreams(item, (DWORD *)ro) == E_POINTER, "MI::GetNumberOfStreams(RO)");
    CHECK(item->lpVtbl->GetStreamSelection(item, 0, (BOOL *)ro) == E_POINTER, "MI::GetStreamSelection(RO)");
    CHECK(item->lpVtbl->GetStreamAttribute(item, 0, &T_GUID_NULL, (PROPVARIANT *)ro) == E_POINTER, "MI::GetStreamAttribute(RO)");
    CHECK(item->lpVtbl->GetPresentationAttribute(item, &T_GUID_NULL, (PROPVARIANT *)ro) == E_POINTER, "MI::GetPresentationAttribute(RO)");
    CHECK(item->lpVtbl->GetCharacteristics(item, (DWORD *)ro) == E_POINTER, "MI::GetCharacteristics(RO)");
    CHECK(item->lpVtbl->GetMetadata(item, (IUnknown **)ro) == E_POINTER, "MI::GetMetadata(RO)");
    CHECK(item->lpVtbl->GetMetadata(item, (IUnknown **)na) == E_POINTER, "MI::GetMetadata(NA)");
    XMM_CHECK("MediaItem");
    CHECK(com_refcount((IUnknown *)item) == mi_refs, "MI refcount unchanged after faults");

    item->lpVtbl->Release(item);
    mp->lpVtbl->Shutdown(mp);
    mp->lpVtbl->Release(mp);
    check_ro_untouched("test_mfplay");
}

int main(void)
{
    g_ro_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0xA5, 4096);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) >= 0, "CoInitializeEx");

    HMODULE h_mfplat = LoadLibraryA("mfplat.dll");
    HMODULE h_mf = LoadLibraryA("mf.dll");
    HMODULE h_mfme = LoadLibraryA("mfmediaengine.dll");
    HMODULE h_mfplay = LoadLibraryA("mfplay.dll");
    CHECK(h_mfplat && h_mf && h_mfme && h_mfplay, "LoadLibrary mf dlls");
    if (!h_mfplat || !h_mf || !h_mfme || !h_mfplay) return 1;

    pMFStartup = (void *)GetProcAddress(h_mfplat, "MFStartup");
    pMFShutdown = (void *)GetProcAddress(h_mfplat, "MFShutdown");
    pMFCreateAttributes = (void *)GetProcAddress(h_mfplat, "MFCreateAttributes");
    pMFCreateMediaType = (void *)GetProcAddress(h_mfplat, "MFCreateMediaType");
    pMFCreateSample = (void *)GetProcAddress(h_mfplat, "MFCreateSample");
    pMFCreateMemoryBuffer = (void *)GetProcAddress(h_mfplat, "MFCreateMemoryBuffer");

    pMFCreateASFContentInfo = (void *)GetProcAddress(h_mf, "MFCreateASFContentInfo");
    pMFCreateASFProfile = (void *)GetProcAddress(h_mf, "MFCreateASFProfile");
    pMFCreateASFProfileFromPD = (void *)GetProcAddress(h_mf, "MFCreateASFProfileFromPresentationDescriptor");
    pMFCreatePDFromASFProfile = (void *)GetProcAddress(h_mf, "MFCreatePresentationDescriptorFromASFProfile");
    pMFCreateASFSplitter = (void *)GetProcAddress(h_mf, "MFCreateASFSplitter");
    pMFCreateASFMultiplexer = (void *)GetProcAddress(h_mf, "MFCreateASFMultiplexer");
    pMFCreateASFIndexer = (void *)GetProcAddress(h_mf, "MFCreateASFIndexer");
    pMFCreateASFIndexerByteStream = (void *)GetProcAddress(h_mf, "MFCreateASFIndexerByteStream");
    pMFCreateASFStreamSelector = (void *)GetProcAddress(h_mf, "MFCreateASFStreamSelector");
    pMFCreateASFMediaSink = (void *)GetProcAddress(h_mf, "MFCreateASFMediaSink");
    pMFCreateASFStreamingMediaSink = (void *)GetProcAddress(h_mf, "MFCreateASFStreamingMediaSink");
    pMFCreateASFMediaSinkActivate = (void *)GetProcAddress(h_mf, "MFCreateASFMediaSinkActivate");
    pMFCreateASFStreamingMediaSinkActivate = (void *)GetProcAddress(h_mf, "MFCreateASFStreamingMediaSinkActivate");

    pMfmeDllGetClassObject = (void *)GetProcAddress(h_mfme, "DllGetClassObject");
    pMFPCreateMediaPlayer = (void *)GetProcAddress(h_mfplay, "MFPCreateMediaPlayer");

    CHECK(pMFStartup && pMFShutdown && pMFCreateAttributes && pMFCreateMediaType && pMFCreateSample && pMFCreateMemoryBuffer, "mfplat procs");
    CHECK(pMFCreateASFContentInfo && pMFCreateASFProfile && pMFCreateASFProfileFromPD && pMFCreatePDFromASFProfile &&
          pMFCreateASFSplitter && pMFCreateASFMultiplexer && pMFCreateASFIndexer && pMFCreateASFIndexerByteStream &&
          pMFCreateASFStreamSelector && pMFCreateASFMediaSink && pMFCreateASFStreamingMediaSink &&
          pMFCreateASFMediaSinkActivate && pMFCreateASFStreamingMediaSinkActivate, "mf asf procs");
    CHECK(pMfmeDllGetClassObject && pMFPCreateMediaPlayer, "mfme/mfplay procs");

    CHECK(pMFStartup(0x00020070u, 0) == S_OK, "MFStartup");

    test_asf();
    test_mfengine();
    test_mfplay();

    pMFShutdown();
    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "FAILED: %d check(s)\n", g_fail);
        return 1;
    }
    printf("TEST_H87_P3_COM18_1440 OK\n");
    return 0;
}
