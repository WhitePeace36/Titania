/*
 * Hunt-16 Regression Test: Media Foundation / ASF / MMIO host-pointer staging + H16N-1
 *
 * Covers:
 * - SIB-H16CB2-19:
 *   1. src/mf_ext.cpp:3426       TwoDOnOneDBuffer::Copy2DTo -> guest IMF2DBuffer2::ContiguousCopyFrom
 *   2. src/mf_ext_asf.cpp:518    copy_stream -> guest IMFASFStreamConfig::GetPayloadExtension
 *   3. src/mf_ext_asf.cpp:1881   sample_to_mux -> guest IMFSample::GetBlob
 *   4. src/mf_ext_asf.cpp:3237,3527 AsfSink::drain & BeginFinalize -> guest IMFByteStream::Write
 *   5. src/mfav.cpp:396,425      io_read (seekable & non-seekable) -> guest IMFByteStream::Read
 *   6. src/mfformat.cpp:1036,1063,749,750 MFInitMediaTypeFromVideoInfoHeader{,2} / MFVideoFormat -> guest IMFMediaType::SetBlob
 *   7. src/mfplat.cpp:147,1591,1604,1990  MediaType::IsEqual -> guest GetBlob; MFSerialize/DeserializeAttributesFromStream
 *   8. src/mmio.cpp:1131,586,357,384,423  mmioRename{A,W}, mmioOpenA->wide proc, MMIO_ALLOCBUF/flush/fill -> guest MMIOPROC
 * - H16N-1 (src/mf_ext_asf.cpp):
 *   - Missing SelfPin UAFs: ContentInfo::SetProfile, AsfTypeHandler::{IsMediaTypeSupported,SetCurrentMediaType}, AsfSink::SetPresentationClock
 *   - Post-AppCall raw guest writes -> E_POINTER (GetPresentationClock, MFCreateASFProfileFromPresentationDescriptor,
 *     MFCreatePresentationDescriptorFromASFProfile, MFCreateASFStreamSelector, MFCreateASFMediaSink, MFCreateASFStreamingMediaSinkActivate)
 *   - Ctor SEH unwind safety (AsfSinkActivate) and unprobed AsfTypeHandler::GetMajorType
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <ole2.h>
#include <oaidl.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void check_guest_vm(const void *p, const char *what)
{
    CHECK(p != NULL, "%s: pointer is NULL", what);
    if (!p) return;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T r = VirtualQuery(p, &mbi, sizeof(mbi));
    CHECK(r == sizeof(mbi) && mbi.State == MEM_COMMIT,
          "%s: ptr=%p not in committed guest VM (vq=%lu state=0x%lx)",
          what, p, (unsigned long)r, (unsigned long)mbi.State);
#if !defined(_WIN64)
    CHECK((uintptr_t)p < 0x7FFF0000u, "%s: i386 ptr=%p exceeds 2GiB user limit", what, p);
#endif
}

static void check_guest_heap(const void *p, const char *what)
{
    check_guest_vm(p, what);
    if (!p) return;
    BOOL hv = HeapValidate(GetProcessHeap(), 0, p);
    CHECK(hv != 0, "%s: ptr=%p failed HeapValidate(GetProcessHeap())", what, p);
}

/* ---- SEH guard via VEH + setjmp/longjmp ---- */
#define TEST_SEH_CODE 0xE0161441u
static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_seh_code = 0;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == TEST_SEH_CODE || code == EXCEPTION_ACCESS_VIOLATION) {
        g_seh_code = code;
        InterlockedExchange(&g_seh_armed, 0);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define RUN_GUARDED(out_code, stmt) do { \
    g_seh_code = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    InterlockedExchange(&g_seh_armed, 1); \
    if (setjmp(g_seh_jmp) == 0) { \
        stmt; \
        InterlockedExchange(&g_seh_armed, 0); \
    } \
    (out_code) = g_seh_code; \
} while (0)

/* ---- Local GUIDs ---- */
static const GUID T_IID_IMF2DBuffer2 = { 0x33ae5ea6, 0x4316, 0x436f, { 0x8d,0xdd,0xd7,0x3d,0x22,0xf8,0x29,0xec } };
static const GUID T_IID_IMFASFContentInfo = { 0xb1dca5cd, 0xd5da, 0x4451, { 0x8e,0x9e,0xdb,0x5c,0x59,0x91,0x4e,0xad } };
static const GUID T_IID_IMFASFProfile = { 0xd267bf6a, 0x028b, 0x4e0d, { 0x90,0x3d,0x43,0xf0,0xef,0x82,0xd0,0xd4 } };
static const GUID T_IID_IMFASFStreamConfig = { 0x9e8ae8d2, 0xdbbd, 0x4200, { 0x9a,0xca,0x06,0xe6,0xdf,0x48,0x49,0x13 } };
static const GUID T_IID_IMFFinalizableMediaSink = { 0xeaecb74a, 0x9a50, 0x42ce, { 0x95,0x41,0x6a,0x7f,0x57,0xaa,0x4a,0xd7 } };
static const GUID T_IID_IMFMediaType = { 0x44ae0fa8, 0xea31, 0x4109, { 0x8d,0x2e,0x4c,0xae,0x49,0x97,0xc5,0x55 } };
static const GUID T_IID_IMFAttributes = { 0x2cd2d921, 0xc447, 0x44a7, { 0xa1,0x3c,0x4a,0xda,0xbf,0xc2,0x47,0xe3 } };
static const GUID T_IID_IMFByteStream = { 0xad4c1b00, 0x4bf7, 0x422f, { 0x91,0x75,0x75,0x66,0x93,0xd9,0x13,0x0d } };
static const GUID T_IID_IMFSample = { 0xc40a00f2, 0xb93a, 0x4d80, { 0xae,0x8c,0x5a,0x1c,0x63,0x4f,0x58,0xe4 } };
static const GUID T_IID_IMFPresentationClock = { 0x868ce85c, 0x8ea9, 0x4f55, { 0xab,0x82,0xb0,0x09,0xa9,0x10,0xa8,0x05 } };
static const GUID T_IID_IMFPresentationDescriptor = { 0x03cb2711, 0x24d7, 0x4db6, { 0xa1,0x7f,0xf3,0xa7,0xa4,0x79,0xa5,0x36 } };
static const GUID T_IID_IMFActivate = { 0x7fee9e9a, 0x4a89, 0x47a6, { 0x89,0x9c,0xb6,0xa5,0x3a,0x70,0xfb,0x67 } };

static const GUID T_MFMediaType_Audio = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID T_MFMediaType_Video = { 0x73646976, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID T_MFAudioFormat_PCM = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID T_MFVideoFormat_RGB32 = { 0x00000016, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID T_MF_MT_MAJOR_TYPE = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f } };
static const GUID T_MF_MT_SUBTYPE = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5 } };
static const GUID T_MF_MT_USER_DATA = { 0xb6bc765f, 0x4c3b, 0x40a4, { 0xbd,0x51,0x25,0x35,0xb6,0x6f,0xe0,0x9d } };
static const GUID T_MF_MT_AUDIO_NUM_CHANNELS = { 0x37e48bf5, 0x645e, 0x4c5b, { 0x89,0xde,0xad,0xa9,0xe2,0x9b,0x69,0x6a } };
static const GUID T_MF_MT_AUDIO_SAMPLES_PER_SECOND = { 0x5faeeae7, 0x0290, 0x4c31, { 0x9e,0x8a,0xc5,0x34,0xf6,0x8d,0x9d,0xba } };
static const GUID T_MF_MT_AUDIO_BITS_PER_SAMPLE = { 0xf2deb57f, 0x40fa, 0x4764, { 0xaa,0x33,0xed,0x4f,0x2d,0x1f,0xf6,0x69 } };
static const GUID T_MF_MT_AUDIO_BLOCK_ALIGNMENT = { 0x322de230, 0x9eeb, 0x43bd, { 0xab,0x7a,0xff,0x41,0x22,0x51,0x54,0x1d } };
static const GUID T_MF_MT_AUDIO_AVG_BYTES_PER_SECOND = { 0x1aab75c8, 0xcfef, 0x451c, { 0xab,0x95,0xac,0x03,0x4b,0x8e,0x17,0x31 } };
static const GUID T_EXT_GUID = { 0x11223344, 0x5566, 0x7788, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01 } };
static const GUID T_ATTR_STR_KEY = { 0x22334455, 0x6677, 0x8899, { 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x02 } };
static const GUID T_ATTR_BLOB_KEY = { 0x33445566, 0x7788, 0x99aa, { 0xbb,0xcc,0xdd,0xee,0xff,0x00,0x11,0x03 } };
static const GUID T_ATTR_EMPTY_KEY = { 0x44556677, 0x8899, 0xaabb, { 0xcc,0xdd,0xee,0xff,0x00,0x11,0x22,0x04 } };

/* ---- Dynamic MF exports ---- */
typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *fn_MFShutdown)(void);
typedef HRESULT (WINAPI *fn_MFCreateMemoryBuffer)(DWORD, IMFMediaBuffer **);
typedef HRESULT (WINAPI *fn_MFCreate2DMediaBufferOn1DMediaBuffer)(void *, DWORD, DWORD, DWORD, DWORD, BOOL, void **);
typedef HRESULT (WINAPI *fn_MFCreateMediaType)(IMFMediaType **);
typedef HRESULT (WINAPI *fn_MFCreateAttributes)(IMFAttributes **, UINT32);
typedef HRESULT (WINAPI *fn_MFCreateSample)(IMFSample **);
typedef HRESULT (WINAPI *fn_MFInitMediaTypeFromVideoInfoHeader)(IMFMediaType *, const void *, UINT32, const GUID *);
typedef HRESULT (WINAPI *fn_MFInitMediaTypeFromVideoInfoHeader2)(IMFMediaType *, const void *, UINT32, const GUID *);
typedef HRESULT (WINAPI *fn_MFInitMediaTypeFromMFVideoFormat)(IMFMediaType *, const void *, UINT32);
typedef HRESULT (WINAPI *fn_MFSerializeAttributesToStream)(IMFAttributes *, DWORD, IStream *);
typedef HRESULT (WINAPI *fn_MFDeserializeAttributesFromStream)(IMFAttributes *, DWORD, IStream *);
typedef HRESULT (WINAPI *fn_MFCreateASFContentInfo)(void **);
typedef HRESULT (WINAPI *fn_MFCreateASFProfile)(void **);
typedef HRESULT (WINAPI *fn_MFCreateASFMultiplexer)(void **);
typedef HRESULT (WINAPI *fn_MFCreateASFMediaSink)(IMFByteStream *, IMFMediaSink **);
typedef HRESULT (WINAPI *fn_MFCreateASFStreamSelector)(void *, void **);
typedef HRESULT (WINAPI *fn_MFCreateASFProfileFromPresentationDescriptor)(IMFPresentationDescriptor *, void **);
typedef HRESULT (WINAPI *fn_MFCreatePresentationDescriptorFromASFProfile)(void *, IMFPresentationDescriptor **);
typedef HRESULT (WINAPI *fn_MFCreateASFStreamingMediaSinkActivate)(IMFActivate *, void *, IMFActivate **);
typedef HRESULT (WINAPI *fn_MFCreateASFIndexerByteStream)(IMFByteStream *, QWORD, IMFByteStream **);
typedef HRESULT (WINAPI *fn_MFCreateSourceReaderFromByteStream)(IMFByteStream *, IMFAttributes *, void **);

static HMODULE g_mfplat, g_mf, g_mfrw;
static fn_MFStartup pMFStartup;
static fn_MFShutdown pMFShutdown;
static fn_MFCreateMemoryBuffer pMFCreateMemoryBuffer;
static fn_MFCreate2DMediaBufferOn1DMediaBuffer pMFCreate2DOn1D;
static fn_MFCreateMediaType pMFCreateMediaType;
static fn_MFCreateAttributes pMFCreateAttributes;
static fn_MFCreateSample pMFCreateSample;
static fn_MFInitMediaTypeFromVideoInfoHeader pMFInitFromVIH;
static fn_MFInitMediaTypeFromVideoInfoHeader2 pMFInitFromVIH2;
static fn_MFInitMediaTypeFromMFVideoFormat pMFInitFromMFVF;
static fn_MFSerializeAttributesToStream pMFSerializeAttrs;
static fn_MFDeserializeAttributesFromStream pMFDeserializeAttrs;
static fn_MFCreateASFContentInfo pMFCreateASFContentInfo;
static fn_MFCreateASFProfile pMFCreateASFProfile;
static fn_MFCreateASFMultiplexer pMFCreateASFMultiplexer;
static fn_MFCreateASFMediaSink pMFCreateASFMediaSink;
static fn_MFCreateASFStreamSelector pMFCreateASFStreamSelector;
static fn_MFCreateASFProfileFromPresentationDescriptor pMFCreateASFProfFromPD;
static fn_MFCreatePresentationDescriptorFromASFProfile pMFCreatePDFromASFProf;
static fn_MFCreateASFStreamingMediaSinkActivate pMFCreateASFStreamSinkAct;
static fn_MFCreateASFIndexerByteStream pMFCreateASFIndexerBS;
static fn_MFCreateSourceReaderFromByteStream pMFCreateSourceReaderFromBS;

/* ---- Local COM interface definitions matching wmcontainer.h / mfobjects.h ---- */
typedef struct T_IMF2DBuffer2 T_IMF2DBuffer2;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IMF2DBuffer2 *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_IMF2DBuffer2 *);
    ULONG (STDMETHODCALLTYPE *Release)(T_IMF2DBuffer2 *);
    HRESULT (STDMETHODCALLTYPE *Lock2D)(T_IMF2DBuffer2 *, BYTE **, LONG *);
    HRESULT (STDMETHODCALLTYPE *Unlock2D)(T_IMF2DBuffer2 *);
    HRESULT (STDMETHODCALLTYPE *GetScanline0AndPitch)(T_IMF2DBuffer2 *, BYTE **, LONG *);
    HRESULT (STDMETHODCALLTYPE *IsContiguousFormat)(T_IMF2DBuffer2 *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetContiguousLength)(T_IMF2DBuffer2 *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *ContiguousCopyTo)(T_IMF2DBuffer2 *, BYTE *, DWORD);
    HRESULT (STDMETHODCALLTYPE *ContiguousCopyFrom)(T_IMF2DBuffer2 *, const BYTE *, DWORD);
    HRESULT (STDMETHODCALLTYPE *Lock2DSize)(T_IMF2DBuffer2 *, DWORD, BYTE **, LONG *, BYTE **, DWORD *);
    HRESULT (STDMETHODCALLTYPE *Copy2DTo)(T_IMF2DBuffer2 *, T_IMF2DBuffer2 *);
} T_IMF2DBuffer2Vtbl;
struct T_IMF2DBuffer2 { const T_IMF2DBuffer2Vtbl *lpVtbl; };

typedef struct T_IMFASFContentInfo T_IMFASFContentInfo;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IMFASFContentInfo *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_IMFASFContentInfo *);
    ULONG (STDMETHODCALLTYPE *Release)(T_IMFASFContentInfo *);
    HRESULT (STDMETHODCALLTYPE *GetHeaderSize)(T_IMFASFContentInfo *, IMFMediaBuffer *, UINT64 *);
    HRESULT (STDMETHODCALLTYPE *ParseHeader)(T_IMFASFContentInfo *, IMFMediaBuffer *, UINT64);
    HRESULT (STDMETHODCALLTYPE *GenerateHeader)(T_IMFASFContentInfo *, IMFMediaBuffer *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetProfile)(T_IMFASFContentInfo *, void **);
    HRESULT (STDMETHODCALLTYPE *SetProfile)(T_IMFASFContentInfo *, void *);
    HRESULT (STDMETHODCALLTYPE *GeneratePresentationDescriptor)(T_IMFASFContentInfo *, IMFPresentationDescriptor **);
    HRESULT (STDMETHODCALLTYPE *GetEncodingConfigurationPropertyStore)(T_IMFASFContentInfo *, WORD, void **);
} T_IMFASFContentInfoVtbl;
struct T_IMFASFContentInfo { const T_IMFASFContentInfoVtbl *lpVtbl; };

typedef struct T_IMFASFStreamConfig T_IMFASFStreamConfig;
typedef struct {
    IMFAttributesVtbl base;
    HRESULT (STDMETHODCALLTYPE *GetStreamType)(T_IMFASFStreamConfig *, GUID *);
    WORD (STDMETHODCALLTYPE *GetStreamNumber)(T_IMFASFStreamConfig *);
    HRESULT (STDMETHODCALLTYPE *SetStreamNumber)(T_IMFASFStreamConfig *, WORD);
    HRESULT (STDMETHODCALLTYPE *GetMediaType)(T_IMFASFStreamConfig *, IMFMediaType **);
    HRESULT (STDMETHODCALLTYPE *SetMediaType)(T_IMFASFStreamConfig *, IMFMediaType *);
    HRESULT (STDMETHODCALLTYPE *GetPayloadExtensionCount)(T_IMFASFStreamConfig *, WORD *);
    HRESULT (STDMETHODCALLTYPE *GetPayloadExtension)(T_IMFASFStreamConfig *, WORD, GUID *, WORD *, BYTE *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *AddPayloadExtension)(T_IMFASFStreamConfig *, GUID, WORD, BYTE *, DWORD);
    HRESULT (STDMETHODCALLTYPE *RemoveAllPayloadExtensions)(T_IMFASFStreamConfig *);
    HRESULT (STDMETHODCALLTYPE *Clone)(T_IMFASFStreamConfig *, T_IMFASFStreamConfig **);
} T_IMFASFStreamConfigVtbl;
struct T_IMFASFStreamConfig { const T_IMFASFStreamConfigVtbl *lpVtbl; };

typedef struct T_IMFASFProfile T_IMFASFProfile;
typedef struct {
    IMFAttributesVtbl base;
    HRESULT (STDMETHODCALLTYPE *GetStreamCount)(T_IMFASFProfile *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetStream)(T_IMFASFProfile *, DWORD, WORD *, T_IMFASFStreamConfig **);
    HRESULT (STDMETHODCALLTYPE *GetStreamByNumber)(T_IMFASFProfile *, WORD, T_IMFASFStreamConfig **);
    HRESULT (STDMETHODCALLTYPE *SetStream)(T_IMFASFProfile *, T_IMFASFStreamConfig *);
    HRESULT (STDMETHODCALLTYPE *RemoveStream)(T_IMFASFProfile *, WORD);
    HRESULT (STDMETHODCALLTYPE *CreateStream)(T_IMFASFProfile *, IMFMediaType *, T_IMFASFStreamConfig **);
    HRESULT (STDMETHODCALLTYPE *GetMutualExclusionCount)(T_IMFASFProfile *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetMutualExclusion)(T_IMFASFProfile *, DWORD, void **);
    HRESULT (STDMETHODCALLTYPE *AddMutualExclusion)(T_IMFASFProfile *, void *);
    HRESULT (STDMETHODCALLTYPE *RemoveMutualExclusion)(T_IMFASFProfile *, DWORD);
    HRESULT (STDMETHODCALLTYPE *CreateMutualExclusion)(T_IMFASFProfile *, void **);
    HRESULT (STDMETHODCALLTYPE *GetStreamPrioritization)(T_IMFASFProfile *, void **);
    HRESULT (STDMETHODCALLTYPE *AddStreamPrioritization)(T_IMFASFProfile *, void *);
    HRESULT (STDMETHODCALLTYPE *RemoveStreamPrioritization)(T_IMFASFProfile *);
    HRESULT (STDMETHODCALLTYPE *CreateStreamPrioritization)(T_IMFASFProfile *, void **);
    HRESULT (STDMETHODCALLTYPE *Clone)(T_IMFASFProfile *, T_IMFASFProfile **);
} T_IMFASFProfileVtbl;
struct T_IMFASFProfile { const T_IMFASFProfileVtbl *lpVtbl; };

typedef struct T_IMFASFMultiplexer T_IMFASFMultiplexer;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IMFASFMultiplexer *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_IMFASFMultiplexer *);
    ULONG (STDMETHODCALLTYPE *Release)(T_IMFASFMultiplexer *);
    HRESULT (STDMETHODCALLTYPE *Initialize)(T_IMFASFMultiplexer *, T_IMFASFContentInfo *);
    HRESULT (STDMETHODCALLTYPE *SetFlags)(T_IMFASFMultiplexer *, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetFlags)(T_IMFASFMultiplexer *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *ProcessSample)(T_IMFASFMultiplexer *, WORD, IMFSample *, LONGLONG);
    HRESULT (STDMETHODCALLTYPE *GetNextPacket)(T_IMFASFMultiplexer *, DWORD *, IMFSample **);
    HRESULT (STDMETHODCALLTYPE *Flush)(T_IMFASFMultiplexer *);
    HRESULT (STDMETHODCALLTYPE *End)(T_IMFASFMultiplexer *, T_IMFASFContentInfo *);
    HRESULT (STDMETHODCALLTYPE *GetStatistics)(T_IMFASFMultiplexer *, WORD, void *);
    HRESULT (STDMETHODCALLTYPE *SetSyncTolerance)(T_IMFASFMultiplexer *, DWORD);
} T_IMFASFMultiplexerVtbl;
struct T_IMFASFMultiplexer { const T_IMFASFMultiplexerVtbl *lpVtbl; };

typedef struct T_IMFFinalizableMediaSink T_IMFFinalizableMediaSink;
typedef struct {
    IMFMediaSinkVtbl base;
    HRESULT (STDMETHODCALLTYPE *BeginFinalize)(T_IMFFinalizableMediaSink *, IMFAsyncCallback *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *EndFinalize)(T_IMFFinalizableMediaSink *, IMFAsyncResult *);
} T_IMFFinalizableMediaSinkVtbl;
struct T_IMFFinalizableMediaSink { const T_IMFFinalizableMediaSinkVtbl *lpVtbl; };

/* Helper to build a valid PCM audio IMFMediaType */
static IMFMediaType *make_pcm_mt(void)
{
    IMFMediaType *mt = NULL;
    if (FAILED(pMFCreateMediaType(&mt)) || !mt) return NULL;
    IMFAttributes_SetGUID((IMFAttributes *)mt, &T_MF_MT_MAJOR_TYPE, &T_MFMediaType_Audio);
    IMFAttributes_SetGUID((IMFAttributes *)mt, &T_MF_MT_SUBTYPE, &T_MFAudioFormat_PCM);
    IMFAttributes_SetUINT32((IMFAttributes *)mt, &T_MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFAttributes_SetUINT32((IMFAttributes *)mt, &T_MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFAttributes_SetUINT32((IMFAttributes *)mt, &T_MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFAttributes_SetUINT32((IMFAttributes *)mt, &T_MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    IMFAttributes_SetUINT32((IMFAttributes *)mt, &T_MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);
    return mt;
}

/* =========================================================================
 * TEST 1: src/mf_ext.cpp:3426 TwoDOnOneDBuffer::Copy2DTo
 * ========================================================================= */
typedef struct {
    T_IMF2DBuffer2 iface;
    LONG refs;
    int copy_from_calls;
    BYTE captured[64];
    DWORD captured_len;
} Mock2DDst;

static HRESULT STDMETHODCALLTYPE m2d_qi(T_IMF2DBuffer2 *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IMF2DBuffer2)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE m2d_addref(T_IMF2DBuffer2 *s) { return (ULONG)InterlockedIncrement(&((Mock2DDst *)s)->refs); }
static ULONG STDMETHODCALLTYPE m2d_release(T_IMF2DBuffer2 *s) { return (ULONG)InterlockedDecrement(&((Mock2DDst *)s)->refs); }
static HRESULT STDMETHODCALLTYPE m2d_lock2d(T_IMF2DBuffer2 *s, BYTE **a, LONG *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE m2d_unlock2d(T_IMF2DBuffer2 *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE m2d_getscan(T_IMF2DBuffer2 *s, BYTE **a, LONG *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE m2d_iscontig(T_IMF2DBuffer2 *s, BOOL *a) { (void)s; *a = TRUE; return S_OK; }
static HRESULT STDMETHODCALLTYPE m2d_getlen(T_IMF2DBuffer2 *s, DWORD *a) { (void)s; *a = 64; return S_OK; }
static HRESULT STDMETHODCALLTYPE m2d_copyto(T_IMF2DBuffer2 *s, BYTE *a, DWORD b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE m2d_copyfrom(T_IMF2DBuffer2 *s, const BYTE *src, DWORD len)
{
    Mock2DDst *m = (Mock2DDst *)s;
    m->copy_from_calls++;
    check_guest_heap(src, "mf_ext:Copy2DTo.ContiguousCopyFrom");
    m->captured_len = len;
    if (src && len > 0) memcpy(m->captured, src, len < sizeof(m->captured) ? len : sizeof(m->captured));
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE m2d_lock2dsize(T_IMF2DBuffer2 *s, DWORD f, BYTE **a, LONG *b, BYTE **c, DWORD *d)
{ (void)s;(void)f;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE m2d_copy2dto(T_IMF2DBuffer2 *s, T_IMF2DBuffer2 *d) { (void)s;(void)d; return E_NOTIMPL; }

static const T_IMF2DBuffer2Vtbl g_m2d_vtbl = {
    m2d_qi, m2d_addref, m2d_release, m2d_lock2d, m2d_unlock2d, m2d_getscan,
    m2d_iscontig, m2d_getlen, m2d_copyto, m2d_copyfrom, m2d_lock2dsize, m2d_copy2dto
};

static void test_mf_ext_copy2dto(void)
{
    IMFMediaBuffer *b1d = NULL;
    CHECK(SUCCEEDED(pMFCreateMemoryBuffer(256, &b1d)) && b1d, "MFCreateMemoryBuffer");
    if (!b1d) return;
    BYTE *p = NULL;
    if (SUCCEEDED(IMFMediaBuffer_Lock(b1d, &p, NULL, NULL))) {
        for (int i = 0; i < 64; i++) p[i] = (BYTE)(0xA0 + i);
        IMFMediaBuffer_Unlock(b1d);
        IMFMediaBuffer_SetCurrentLength(b1d, 64);
    }
    void *b2d_raw = NULL;
    /* 4x4 ARGB32 (D3DFMT_A8R8G8B8 = 21) => 64 bytes */
    HRESULT hr = pMFCreate2DOn1D(b1d, 0, 4, 4, 21, FALSE, &b2d_raw);
    CHECK(SUCCEEDED(hr) && b2d_raw, "MFCreate2DMediaBufferOn1DMediaBuffer hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && b2d_raw) {
        T_IMF2DBuffer2 *b2d2 = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)b2d_raw, &T_IID_IMF2DBuffer2, (void **)&b2d2);
        CHECK(SUCCEEDED(hr) && b2d2, "QI IMF2DBuffer2 hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && b2d2) {
            Mock2DDst dst;
            memset(&dst, 0, sizeof(dst));
            dst.iface.lpVtbl = &g_m2d_vtbl;
            dst.refs = 1;
            hr = b2d2->lpVtbl->Copy2DTo(b2d2, &dst.iface);
            CHECK(SUCCEEDED(hr), "Copy2DTo hr=0x%lx", (unsigned long)hr);
            CHECK(dst.copy_from_calls == 1, "Copy2DTo called ContiguousCopyFrom (%d)", dst.copy_from_calls);
            CHECK(dst.captured_len == 64 && dst.captured[0] == 0xA0 && dst.captured[63] == (BYTE)(0xA0 + 63),
                  "Copy2DTo data integrity");
            b2d2->lpVtbl->Release(b2d2);
        }
        IUnknown_Release((IUnknown *)b2d_raw);
    }
    IMFMediaBuffer_Release(b1d);
}

/* =========================================================================
 * Generic dummy IMFAttributes stub methods for custom guest COM objects
 * ========================================================================= */
static HRESULT STDMETHODCALLTYPE attr_stub_e_notimpl_1(IMFAttributes *s, REFGUID k, PROPVARIANT *v) { (void)s;(void)k;(void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT STDMETHODCALLTYPE attr_stub_type(IMFAttributes *s, REFGUID k, MF_ATTRIBUTE_TYPE *t) { (void)s;(void)k;(void)t; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT STDMETHODCALLTYPE attr_stub_cmpitem(IMFAttributes *s, REFGUID k, REFPROPVARIANT v, BOOL *r) { (void)s;(void)k;(void)v; if (r) *r = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_cmp(IMFAttributes *s, IMFAttributes *o, MF_ATTRIBUTES_MATCH_TYPE t, BOOL *r) { (void)s;(void)o;(void)t; if (r) *r = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_getu32(IMFAttributes *s, REFGUID k, UINT32 *v) { (void)s;(void)k;(void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT STDMETHODCALLTYPE attr_stub_getu64(IMFAttributes *s, REFGUID k, UINT64 *v) { (void)s;(void)k;(void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT STDMETHODCALLTYPE attr_stub_getdbl(IMFAttributes *s, REFGUID k, double *v) { (void)s;(void)k;(void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT STDMETHODCALLTYPE attr_stub_getguid(IMFAttributes *s, REFGUID k, GUID *v) { (void)s;(void)k;(void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT STDMETHODCALLTYPE attr_stub_getstrlen(IMFAttributes *s, REFGUID k, UINT32 *v) { (void)s;(void)k;(void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT STDMETHODCALLTYPE attr_stub_getstr(IMFAttributes *s, REFGUID k, LPWSTR p, UINT32 c, UINT32 *l) { (void)s;(void)k;(void)p;(void)c;(void)l; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT STDMETHODCALLTYPE attr_stub_getallocstr(IMFAttributes *s, REFGUID k, LPWSTR *p, UINT32 *l) { (void)s;(void)k;(void)p;(void)l; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT STDMETHODCALLTYPE attr_stub_getbloblen(IMFAttributes *s, REFGUID k, UINT32 *v) { (void)s;(void)k;(void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT STDMETHODCALLTYPE attr_stub_getblob(IMFAttributes *s, REFGUID k, UINT8 *p, UINT32 c, UINT32 *l) { (void)s;(void)k;(void)p;(void)c;(void)l; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT STDMETHODCALLTYPE attr_stub_getallocblob(IMFAttributes *s, REFGUID k, UINT8 **p, UINT32 *l) { (void)s;(void)k;(void)p;(void)l; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT STDMETHODCALLTYPE attr_stub_getunk(IMFAttributes *s, REFGUID k, REFIID r, LPVOID *p) { (void)s;(void)k;(void)r;(void)p; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT STDMETHODCALLTYPE attr_stub_setitem(IMFAttributes *s, REFGUID k, REFPROPVARIANT v) { (void)s;(void)k;(void)v; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_delitem(IMFAttributes *s, REFGUID k) { (void)s;(void)k; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_delall(IMFAttributes *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_setu32(IMFAttributes *s, REFGUID k, UINT32 v) { (void)s;(void)k;(void)v; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_setu64(IMFAttributes *s, REFGUID k, UINT64 v) { (void)s;(void)k;(void)v; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_setdbl(IMFAttributes *s, REFGUID k, double v) { (void)s;(void)k;(void)v; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_setguid(IMFAttributes *s, REFGUID k, REFGUID v) { (void)s;(void)k;(void)v; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_setstr(IMFAttributes *s, REFGUID k, LPCWSTR v) { (void)s;(void)k;(void)v; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_setblob(IMFAttributes *s, REFGUID k, const UINT8 *p, UINT32 c) { (void)s;(void)k;(void)p;(void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_setunk(IMFAttributes *s, REFGUID k, IUnknown *u) { (void)s;(void)k;(void)u; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_lock(IMFAttributes *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_unlock(IMFAttributes *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_getcount(IMFAttributes *s, UINT32 *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE attr_stub_getbyidx(IMFAttributes *s, UINT32 i, GUID *k, PROPVARIANT *v) { (void)s;(void)i;(void)k;(void)v; return E_INVALIDARG; }
static HRESULT STDMETHODCALLTYPE attr_stub_copyall(IMFAttributes *s, IMFAttributes *d) { (void)s;(void)d; return S_OK; }

/* =========================================================================
 * TEST 2 & 3: src/mf_ext_asf.cpp (SIB-H16CB2-19 + H16N-1)
 * ========================================================================= */
typedef struct {
    T_IMFASFStreamConfig iface;
    LONG refs;
    IMFMediaType *mt;
    int get_ext_calls;
} MockAsfStream;

static HRESULT STDMETHODCALLTYPE mas_qi(IMFAttributes *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IMFAttributes) || IsEqualIID(r, &T_IID_IMFASFStreamConfig))
    { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mas_addref(IMFAttributes *s) { return (ULONG)InterlockedIncrement(&((MockAsfStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE mas_release(IMFAttributes *s) { return (ULONG)InterlockedDecrement(&((MockAsfStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mas_gettype(T_IMFASFStreamConfig *s, GUID *g) { (void)s; *g = T_MFMediaType_Audio; return S_OK; }
static WORD STDMETHODCALLTYPE mas_getnum(T_IMFASFStreamConfig *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE mas_setnum(T_IMFASFStreamConfig *s, WORD n) { (void)s;(void)n; return S_OK; }
static HRESULT STDMETHODCALLTYPE mas_getmt(T_IMFASFStreamConfig *s, IMFMediaType **o)
{
    MockAsfStream *m = (MockAsfStream *)s;
    *o = m->mt;
    if (m->mt) IMFMediaType_AddRef(m->mt);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mas_setmt(T_IMFASFStreamConfig *s, IMFMediaType *t) { (void)s;(void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE mas_getextcnt(T_IMFASFStreamConfig *s, WORD *n) { (void)s; *n = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE mas_getext(T_IMFASFStreamConfig *s, WORD idx, GUID *id, WORD *ds, BYTE *info, DWORD *cb)
{
    MockAsfStream *m = (MockAsfStream *)s;
    if (idx != 0) return E_INVALIDARG;
    *id = T_EXT_GUID;
    *ds = 8;
    if (!info) { *cb = 16; return S_OK; }
    m->get_ext_calls++;
    check_guest_heap(info, "mf_ext_asf:copy_stream.GetPayloadExtension");
    if (*cb >= 16) { memset(info, 0x5A, 16); *cb = 16; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mas_addext(T_IMFASFStreamConfig *s, GUID id, WORD ds, BYTE *info, DWORD cb)
{ (void)s;(void)id;(void)ds;(void)info;(void)cb; return S_OK; }
static HRESULT STDMETHODCALLTYPE mas_remext(T_IMFASFStreamConfig *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mas_clone(T_IMFASFStreamConfig *s, T_IMFASFStreamConfig **o) { (void)s;(void)o; return E_NOTIMPL; }

static const T_IMFASFStreamConfigVtbl g_mas_vtbl = {
    { mas_qi, mas_addref, mas_release, attr_stub_e_notimpl_1, attr_stub_type, attr_stub_cmpitem, attr_stub_cmp,
      attr_stub_getu32, attr_stub_getu64, attr_stub_getdbl, attr_stub_getguid, attr_stub_getstrlen, attr_stub_getstr,
      attr_stub_getallocstr, attr_stub_getbloblen, attr_stub_getblob, attr_stub_getallocblob, attr_stub_getunk,
      attr_stub_setitem, attr_stub_delitem, attr_stub_delall, attr_stub_setu32, attr_stub_setu64, attr_stub_setdbl,
      attr_stub_setguid, attr_stub_setstr, attr_stub_setblob, attr_stub_setunk, attr_stub_lock, attr_stub_unlock,
      attr_stub_getcount, attr_stub_getbyidx, attr_stub_copyall },
    mas_gettype, mas_getnum, mas_setnum, mas_getmt, mas_setmt, mas_getextcnt, mas_getext, mas_addext, mas_remext, mas_clone
};

typedef struct {
    T_IMFASFProfile iface;
    LONG refs;
    MockAsfStream *stream;
    IUnknown *release_on_copy;
    void *protect_ro_on_copy;
} MockAsfProfile;

static HRESULT STDMETHODCALLTYPE map_qi(IMFAttributes *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IMFAttributes) || IsEqualIID(r, &T_IID_IMFASFProfile))
    { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE map_addref(IMFAttributes *s) { return (ULONG)InterlockedIncrement(&((MockAsfProfile *)s)->refs); }
static ULONG STDMETHODCALLTYPE map_release(IMFAttributes *s) { return (ULONG)InterlockedDecrement(&((MockAsfProfile *)s)->refs); }
static HRESULT STDMETHODCALLTYPE map_copyall(IMFAttributes *s, IMFAttributes *d)
{
    MockAsfProfile *m = (MockAsfProfile *)s;
    (void)d;
    if (m->release_on_copy) {
        IUnknown *u = m->release_on_copy;
        m->release_on_copy = NULL;
        IUnknown_Release(u);
    }
    if (m->protect_ro_on_copy) {
        DWORD oldp = 0;
        VirtualProtect(m->protect_ro_on_copy, 4096, PAGE_READONLY, &oldp);
        m->protect_ro_on_copy = NULL;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE map_getcnt(T_IMFASFProfile *s, DWORD *n)
{
    MockAsfProfile *m = (MockAsfProfile *)s;
    *n = m->stream ? 1 : 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE map_getst(T_IMFASFProfile *s, DWORD idx, WORD *num, T_IMFASFStreamConfig **o)
{
    MockAsfProfile *m = (MockAsfProfile *)s;
    if (!m->stream || idx != 0) return E_INVALIDARG;
    if (num) *num = 1;
    if (o) { *o = &m->stream->iface; mas_addref((IMFAttributes *)&m->stream->iface); }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE map_getbynum(T_IMFASFProfile *s, WORD num, T_IMFASFStreamConfig **o)
{ (void)s;(void)num;(void)o; return MF_E_INVALIDSTREAMNUMBER; }
static HRESULT STDMETHODCALLTYPE map_setst(T_IMFASFProfile *s, T_IMFASFStreamConfig *c) { (void)s;(void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE map_remst(T_IMFASFProfile *s, WORD n) { (void)s;(void)n; return S_OK; }
static HRESULT STDMETHODCALLTYPE map_crst(T_IMFASFProfile *s, IMFMediaType *t, T_IMFASFStreamConfig **o) { (void)s;(void)t;(void)o; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE map_getmucnt(T_IMFASFProfile *s, DWORD *n) { (void)s; *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE map_getmu(T_IMFASFProfile *s, DWORD i, void **o) { (void)s;(void)i;(void)o; return E_INVALIDARG; }
static HRESULT STDMETHODCALLTYPE map_addmu(T_IMFASFProfile *s, void *m) { (void)s;(void)m; return S_OK; }
static HRESULT STDMETHODCALLTYPE map_remmu(T_IMFASFProfile *s, DWORD i) { (void)s;(void)i; return S_OK; }
static HRESULT STDMETHODCALLTYPE map_crmu(T_IMFASFProfile *s, void **o) { (void)s;(void)o; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE map_getprio(T_IMFASFProfile *s, void **o) { (void)s; *o = NULL; return MF_E_NOT_FOUND; }
static HRESULT STDMETHODCALLTYPE map_addprio(T_IMFASFProfile *s, void *p) { (void)s;(void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE map_remprio(T_IMFASFProfile *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE map_crprio(T_IMFASFProfile *s, void **o) { (void)s;(void)o; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE map_clone(T_IMFASFProfile *s, T_IMFASFProfile **o) { (void)s;(void)o; return E_NOTIMPL; }

static const T_IMFASFProfileVtbl g_map_vtbl = {
    { map_qi, map_addref, map_release, attr_stub_e_notimpl_1, attr_stub_type, attr_stub_cmpitem, attr_stub_cmp,
      attr_stub_getu32, attr_stub_getu64, attr_stub_getdbl, attr_stub_getguid, attr_stub_getstrlen, attr_stub_getstr,
      attr_stub_getallocstr, attr_stub_getbloblen, attr_stub_getblob, attr_stub_getallocblob, attr_stub_getunk,
      attr_stub_setitem, attr_stub_delitem, attr_stub_delall, attr_stub_setu32, attr_stub_setu64, attr_stub_setdbl,
      attr_stub_setguid, attr_stub_setstr, attr_stub_setblob, attr_stub_setunk, attr_stub_lock, attr_stub_unlock,
      attr_stub_getcount, attr_stub_getbyidx, map_copyall },
    map_getcnt, map_getst, map_getbynum, map_setst, map_remst, map_crst,
    map_getmucnt, map_getmu, map_addmu, map_remmu, map_crmu,
    map_getprio, map_addprio, map_remprio, map_crprio, map_clone
};

/* Mock IMFSample for mf_ext_asf.cpp:1881 sample_to_mux -> GetBlob */
typedef struct {
    IMFSample iface;
    LONG refs;
    IMFMediaBuffer *buf;
    int get_blob_calls;
} MockSample;

static HRESULT STDMETHODCALLTYPE ms_qi(IMFSample *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IMFAttributes) || IsEqualIID(r, &T_IID_IMFSample))
    { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ms_addref(IMFSample *s) { return (ULONG)InterlockedIncrement(&((MockSample *)s)->refs); }
static ULONG STDMETHODCALLTYPE ms_release(IMFSample *s) { return (ULONG)InterlockedDecrement(&((MockSample *)s)->refs); }
static HRESULT STDMETHODCALLTYPE ms_getbloblen(IMFSample *s, REFGUID k, UINT32 *v)
{
    (void)s;
    if (IsEqualGUID(k, &T_EXT_GUID)) { *v = 8; return S_OK; }
    return MF_E_ATTRIBUTENOTFOUND;
}
static HRESULT STDMETHODCALLTYPE ms_getblob(IMFSample *s, REFGUID k, UINT8 *p, UINT32 c, UINT32 *l)
{
    MockSample *m = (MockSample *)s;
    if (!IsEqualGUID(k, &T_EXT_GUID)) return MF_E_ATTRIBUTENOTFOUND;
    m->get_blob_calls++;
    check_guest_heap(p, "mf_ext_asf:sample_to_mux.GetBlob");
    if (p && c >= 8) memset(p, 0x33, 8);
    if (l) *l = 8;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_getflags(IMFSample *s, DWORD *f) { (void)s; *f = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_setflags(IMFSample *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_gettime(IMFSample *s, LONGLONG *t) { (void)s; *t = 100000; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_settime(IMFSample *s, LONGLONG t) { (void)s;(void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_getdur(IMFSample *s, LONGLONG *d) { (void)s; *d = 100000; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_setdur(IMFSample *s, LONGLONG d) { (void)s;(void)d; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_getbufcnt(IMFSample *s, DWORD *n) { (void)s; *n = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_getbufidx(IMFSample *s, DWORD i, IMFMediaBuffer **b)
{
    MockSample *m = (MockSample *)s;
    if (i != 0) return E_INVALIDARG;
    *b = m->buf;
    IMFMediaBuffer_AddRef(m->buf);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_conv(IMFSample *s, IMFMediaBuffer **b)
{
    MockSample *m = (MockSample *)s;
    *b = m->buf;
    IMFMediaBuffer_AddRef(m->buf);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_addbuf(IMFSample *s, IMFMediaBuffer *b) { (void)s;(void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_rembuf(IMFSample *s, DWORD i) { (void)s;(void)i; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_remall(IMFSample *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_totlen(IMFSample *s, DWORD *l) { (void)s; *l = 64; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_copybuf(IMFSample *s, IMFMediaBuffer *b) { (void)s;(void)b; return E_NOTIMPL; }

static IMFSampleVtbl g_ms_vtbl = {
    ms_qi, ms_addref, ms_release,
    (void *)attr_stub_e_notimpl_1, (void *)attr_stub_type, (void *)attr_stub_cmpitem, (void *)attr_stub_cmp,
    (void *)attr_stub_getu32, (void *)attr_stub_getu64, (void *)attr_stub_getdbl, (void *)attr_stub_getguid,
    (void *)attr_stub_getstrlen, (void *)attr_stub_getstr, (void *)attr_stub_getallocstr,
    ms_getbloblen, ms_getblob, (void *)attr_stub_getallocblob, (void *)attr_stub_getunk,
    (void *)attr_stub_setitem, (void *)attr_stub_delitem, (void *)attr_stub_delall,
    (void *)attr_stub_setu32, (void *)attr_stub_setu64, (void *)attr_stub_setdbl, (void *)attr_stub_setguid,
    (void *)attr_stub_setstr, (void *)attr_stub_setblob, (void *)attr_stub_setunk,
    (void *)attr_stub_lock, (void *)attr_stub_unlock, (void *)attr_stub_getcount, (void *)attr_stub_getbyidx, (void *)attr_stub_copyall,
    ms_getflags, ms_setflags, ms_gettime, ms_settime, ms_getdur, ms_setdur,
    ms_getbufcnt, ms_getbufidx, ms_conv, ms_addbuf, ms_rembuf, ms_remall, ms_totlen, ms_copybuf
};

/* Mock IMFByteStream for mf_ext_asf (Write + post-AppCall) and mfav (Read seekable & non-seekable) */
typedef struct {
    IMFByteStream iface;
    LONG refs;
    BOOL seekable;
    QWORD pos;
    QWORD len;
    int read_calls;
    int write_calls;
    const char *tag;
    void *protect_ro_on_pos;
} MockByteStream;

static HRESULT STDMETHODCALLTYPE mbs_qi(IMFByteStream *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IMFByteStream)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mbs_addref(IMFByteStream *s) { return (ULONG)InterlockedIncrement(&((MockByteStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE mbs_release(IMFByteStream *s) { return (ULONG)InterlockedDecrement(&((MockByteStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mbs_getcaps(IMFByteStream *s, DWORD *c)
{
    MockByteStream *m = (MockByteStream *)s;
    *c = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_WRITABLE | (m->seekable ? MFBYTESTREAM_IS_SEEKABLE : 0);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_getlen(IMFByteStream *s, QWORD *l)
{
    MockByteStream *m = (MockByteStream *)s;
    if (!m->seekable) return E_NOTIMPL;
    *l = m->len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_setlen(IMFByteStream *s, QWORD l) { ((MockByteStream *)s)->len = l; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbs_getpos(IMFByteStream *s, QWORD *p)
{
    MockByteStream *m = (MockByteStream *)s;
    if (m->protect_ro_on_pos) {
        DWORD oldp = 0;
        VirtualProtect(m->protect_ro_on_pos, 4096, PAGE_READONLY, &oldp);
        m->protect_ro_on_pos = NULL;
    }
    *p = m->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_setpos(IMFByteStream *s, QWORD p)
{
    MockByteStream *m = (MockByteStream *)s;
    if (!m->seekable) return E_NOTIMPL;
    m->pos = p;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_iseos(IMFByteStream *s, BOOL *e) { MockByteStream *m = (MockByteStream *)s; *e = (m->pos >= m->len); return S_OK; }
static HRESULT STDMETHODCALLTYPE mbs_read(IMFByteStream *s, BYTE *pb, ULONG cb, ULONG *pcbRead)
{
    MockByteStream *m = (MockByteStream *)s;
    m->read_calls++;
    if (m->read_calls == 1) check_guest_heap(pb, m->tag ? m->tag : "mfav:io_read");
    else check_guest_vm(pb, m->tag ? m->tag : "mfav:io_read");
    if (m->pos >= m->len) { *pcbRead = 0; return S_OK; }
    ULONG take = (ULONG)((m->len - m->pos) < cb ? (m->len - m->pos) : cb);
    if (take > 64) take = 64;
    memset(pb, 0, take);
    m->pos += take;
    *pcbRead = take;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_beginread(IMFByteStream *s, BYTE *pb, ULONG cb, IMFAsyncCallback *c, IUnknown *u) { (void)s;(void)pb;(void)cb;(void)c;(void)u; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_endread(IMFByteStream *s, IMFAsyncResult *r, ULONG *g) { (void)s;(void)r;(void)g; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_write(IMFByteStream *s, const BYTE *pb, ULONG cb, ULONG *pcbWritten)
{
    MockByteStream *m = (MockByteStream *)s;
    m->write_calls++;
    check_guest_heap(pb, m->tag ? m->tag : "mf_ext_asf:write_all");
    m->pos += cb;
    if (m->pos > m->len) m->len = m->pos;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_beginwrite(IMFByteStream *s, const BYTE *pb, ULONG cb, IMFAsyncCallback *c, IUnknown *u) { (void)s;(void)pb;(void)cb;(void)c;(void)u; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_endwrite(IMFByteStream *s, IMFAsyncResult *r, ULONG *g) { (void)s;(void)r;(void)g; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_seek(IMFByteStream *s, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *np)
{ (void)s;(void)o;(void)off;(void)f;(void)np; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_flush(IMFByteStream *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbs_close(IMFByteStream *s) { (void)s; return S_OK; }

static IMFByteStreamVtbl g_mbs_vtbl = {
    mbs_qi, mbs_addref, mbs_release, mbs_getcaps, mbs_getlen, mbs_setlen, mbs_getpos, mbs_setpos,
    mbs_iseos, mbs_read, mbs_beginread, mbs_endread, mbs_write, mbs_beginwrite, mbs_endwrite, mbs_seek, mbs_flush, mbs_close
};

/* Mock IMFPresentationClock for H16N-1 SelfPin + post-AppCall GetPresentationClock */
typedef struct {
    IMFPresentationClock iface;
    LONG refs;
    IUnknown *release_on_addref;
    void *protect_ro_on_addref;
    int rem_sink_calls;
} MockClock;

static HRESULT STDMETHODCALLTYPE mclk_qi(IMFPresentationClock *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IMFPresentationClock)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mclk_addref(IMFPresentationClock *s)
{
    MockClock *m = (MockClock *)s;
    if (m->release_on_addref) {
        IUnknown *u = m->release_on_addref;
        m->release_on_addref = NULL;
        IUnknown_Release(u);
    }
    if (m->protect_ro_on_addref) {
        DWORD oldp = 0;
        VirtualProtect(m->protect_ro_on_addref, 4096, PAGE_READONLY, &oldp);
        m->protect_ro_on_addref = NULL;
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG STDMETHODCALLTYPE mclk_release(IMFPresentationClock *s) { return (ULONG)InterlockedDecrement(&((MockClock *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mclk_getchar(IMFPresentationClock *s, DWORD *c) { (void)s; *c = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_getcorr(IMFPresentationClock *s, DWORD r, LONGLONG *c, MFTIME *t) { (void)s;(void)r; *c = 0; *t = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_getcont(IMFPresentationClock *s, DWORD *c) { (void)s; *c = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_getstate(IMFPresentationClock *s, DWORD r, MFCLOCK_STATE *st) { (void)s;(void)r; *st = MFCLOCK_STATE_RUNNING; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_getprops(IMFPresentationClock *s, MFCLOCK_PROPERTIES *p) { (void)s; memset(p, 0, sizeof(*p)); return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_setts(IMFPresentationClock *s, IMFPresentationTimeSource *t) { (void)s;(void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_getts(IMFPresentationClock *s, IMFPresentationTimeSource **t) { (void)s; *t = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mclk_gettime(IMFPresentationClock *s, MFTIME *t) { (void)s; *t = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_addsink(IMFPresentationClock *s, IMFClockStateSink *k) { (void)s;(void)k; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_remsink(IMFPresentationClock *s, IMFClockStateSink *k)
{ (void)k; ((MockClock *)s)->rem_sink_calls++; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_start(IMFPresentationClock *s, LONGLONG t) { (void)s;(void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_stop(IMFPresentationClock *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_pause(IMFPresentationClock *s) { (void)s; return S_OK; }

static IMFPresentationClockVtbl g_mclk_vtbl = {
    mclk_qi, mclk_addref, mclk_release,
    mclk_getchar, mclk_getcorr, mclk_getcont, mclk_getstate, mclk_getprops,
    mclk_setts, mclk_getts, mclk_gettime, mclk_addsink, mclk_remsink, mclk_start, mclk_stop, mclk_pause
};

/* Mock IMFPresentationDescriptor for H16N-1 post-AppCall MFCreateASFProfileFromPresentationDescriptor */
typedef struct {
    IMFPresentationDescriptor iface;
    LONG refs;
    void *protect_ro_on_copy;
} MockPD;

static HRESULT STDMETHODCALLTYPE mpd_qi(IMFPresentationDescriptor *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IMFAttributes) || IsEqualIID(r, &T_IID_IMFPresentationDescriptor))
    { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mpd_addref(IMFPresentationDescriptor *s) { return (ULONG)InterlockedIncrement(&((MockPD *)s)->refs); }
static ULONG STDMETHODCALLTYPE mpd_release(IMFPresentationDescriptor *s) { return (ULONG)InterlockedDecrement(&((MockPD *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mpd_copyall(IMFPresentationDescriptor *s, IMFAttributes *d)
{
    MockPD *m = (MockPD *)s;
    (void)d;
    if (m->protect_ro_on_copy) {
        DWORD oldp = 0;
        VirtualProtect(m->protect_ro_on_copy, 4096, PAGE_READONLY, &oldp);
        m->protect_ro_on_copy = NULL;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mpd_getcnt(IMFPresentationDescriptor *s, DWORD *n) { (void)s; *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mpd_getidx(IMFPresentationDescriptor *s, DWORD i, BOOL *sel, IMFStreamDescriptor **o) { (void)s;(void)i;(void)sel;(void)o; return E_INVALIDARG; }
static HRESULT STDMETHODCALLTYPE mpd_sel(IMFPresentationDescriptor *s, DWORD i) { (void)s;(void)i; return S_OK; }
static HRESULT STDMETHODCALLTYPE mpd_desel(IMFPresentationDescriptor *s, DWORD i) { (void)s;(void)i; return S_OK; }
static HRESULT STDMETHODCALLTYPE mpd_clone(IMFPresentationDescriptor *s, IMFPresentationDescriptor **o) { (void)s;(void)o; return E_NOTIMPL; }

static IMFPresentationDescriptorVtbl g_mpd_vtbl = {
    mpd_qi, mpd_addref, mpd_release,
    (void *)attr_stub_e_notimpl_1, (void *)attr_stub_type, (void *)attr_stub_cmpitem, (void *)attr_stub_cmp,
    (void *)attr_stub_getu32, (void *)attr_stub_getu64, (void *)attr_stub_getdbl, (void *)attr_stub_getguid,
    (void *)attr_stub_getstrlen, (void *)attr_stub_getstr, (void *)attr_stub_getallocstr,
    (void *)attr_stub_getbloblen, (void *)attr_stub_getblob, (void *)attr_stub_getallocblob, (void *)attr_stub_getunk,
    (void *)attr_stub_setitem, (void *)attr_stub_delitem, (void *)attr_stub_delall,
    (void *)attr_stub_setu32, (void *)attr_stub_setu64, (void *)attr_stub_setdbl, (void *)attr_stub_setguid,
    (void *)attr_stub_setstr, (void *)attr_stub_setblob, (void *)attr_stub_setunk,
    (void *)attr_stub_lock, (void *)attr_stub_unlock, (void *)attr_stub_getcount, (void *)attr_stub_getbyidx, mpd_copyall,
    mpd_getcnt, mpd_getidx, mpd_sel, mpd_desel, mpd_clone
};

/* Mock IMFActivate for H16N-1 ctor SEH unwind + post-AppCall */
typedef struct {
    IMFActivate iface;
    LONG refs;
    BOOL raise_on_addref;
    void *protect_ro_on_addref;
} MockActivate;

static HRESULT STDMETHODCALLTYPE mact_qi(IMFActivate *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IMFAttributes) || IsEqualIID(r, &T_IID_IMFActivate))
    { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mact_addref(IMFActivate *s)
{
    MockActivate *m = (MockActivate *)s;
    if (m->raise_on_addref) {
        m->raise_on_addref = FALSE;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (m->protect_ro_on_addref) {
        DWORD oldp = 0;
        VirtualProtect(m->protect_ro_on_addref, 4096, PAGE_READONLY, &oldp);
        m->protect_ro_on_addref = NULL;
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG STDMETHODCALLTYPE mact_release(IMFActivate *s) { return (ULONG)InterlockedDecrement(&((MockActivate *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mact_act(IMFActivate *s, REFIID r, void **o) { (void)s;(void)r;(void)o; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mact_shut(IMFActivate *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mact_det(IMFActivate *s) { (void)s; return S_OK; }

static IMFActivateVtbl g_mact_vtbl = {
    mact_qi, mact_addref, mact_release,
    (void *)attr_stub_e_notimpl_1, (void *)attr_stub_type, (void *)attr_stub_cmpitem, (void *)attr_stub_cmp,
    (void *)attr_stub_getu32, (void *)attr_stub_getu64, (void *)attr_stub_getdbl, (void *)attr_stub_getguid,
    (void *)attr_stub_getstrlen, (void *)attr_stub_getstr, (void *)attr_stub_getallocstr,
    (void *)attr_stub_getbloblen, (void *)attr_stub_getblob, (void *)attr_stub_getallocblob, (void *)attr_stub_getunk,
    (void *)attr_stub_setitem, (void *)attr_stub_delitem, (void *)attr_stub_delall,
    (void *)attr_stub_setu32, (void *)attr_stub_setu64, (void *)attr_stub_setdbl, (void *)attr_stub_setguid,
    (void *)attr_stub_setstr, (void *)attr_stub_setblob, (void *)attr_stub_setunk,
    (void *)attr_stub_lock, (void *)attr_stub_unlock, (void *)attr_stub_getcount, (void *)attr_stub_getbyidx, (void *)attr_stub_copyall,
    mact_act, mact_shut, mact_det
};

/* Mock IMFMediaType for mfformat (SetBlob), mfplat (IsEqual::GetBlob), mf_ext_asf (SelfPin) */
typedef struct {
    IMFMediaType iface;
    LONG refs;
    GUID major;
    GUID sub;
    int set_blob_calls;
    int get_blob_calls;
    int set_str_calls;
    const char *tag;
    IUnknown *release_on_getguid;
    IUnknown *release_on_copyall;
    BYTE user_data[16];
    UINT32 user_data_len;
} MockMediaType;

static HRESULT STDMETHODCALLTYPE mmt_qi(IMFMediaType *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IMFAttributes) || IsEqualIID(r, &T_IID_IMFMediaType))
    { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mmt_addref(IMFMediaType *s) { return (ULONG)InterlockedIncrement(&((MockMediaType *)s)->refs); }
static ULONG STDMETHODCALLTYPE mmt_release(IMFMediaType *s) { return (ULONG)InterlockedDecrement(&((MockMediaType *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mmt_getguid(IMFMediaType *s, REFGUID k, GUID *v)
{
    MockMediaType *m = (MockMediaType *)s;
    if (m->release_on_getguid) {
        IUnknown *u = m->release_on_getguid;
        m->release_on_getguid = NULL;
        IUnknown_Release(u);
    }
    if (IsEqualGUID(k, &T_MF_MT_MAJOR_TYPE)) { *v = m->major; return S_OK; }
    if (IsEqualGUID(k, &T_MF_MT_SUBTYPE)) { *v = m->sub; return S_OK; }
    return MF_E_ATTRIBUTENOTFOUND;
}
static HRESULT STDMETHODCALLTYPE mmt_getbloblen(IMFMediaType *s, REFGUID k, UINT32 *v)
{
    MockMediaType *m = (MockMediaType *)s;
    if (m->user_data_len && IsEqualGUID(k, &T_MF_MT_USER_DATA)) { *v = m->user_data_len; return S_OK; }
    return MF_E_ATTRIBUTENOTFOUND;
}
static HRESULT STDMETHODCALLTYPE mmt_getblob(IMFMediaType *s, REFGUID k, UINT8 *p, UINT32 c, UINT32 *l)
{
    MockMediaType *m = (MockMediaType *)s;
    if (!m->user_data_len || !IsEqualGUID(k, &T_MF_MT_USER_DATA)) return MF_E_ATTRIBUTENOTFOUND;
    m->get_blob_calls++;
    check_guest_heap(p, m->tag ? m->tag : "mfplat:IsEqual.GetBlob");
    UINT32 n = m->user_data_len < c ? m->user_data_len : c;
    if (p && n) memcpy(p, m->user_data, n);
    if (l) *l = m->user_data_len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmt_setstr(IMFMediaType *s, REFGUID k, LPCWSTR v)
{
    MockMediaType *m = (MockMediaType *)s;
    (void)k;
    m->set_str_calls++;
    check_guest_heap(v, m->tag ? m->tag : "mfplat:Deserialize.SetString");
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmt_setblob(IMFMediaType *s, REFGUID k, const UINT8 *p, UINT32 c)
{
    MockMediaType *m = (MockMediaType *)s;
    (void)k;
    m->set_blob_calls++;
    if (c > 0) check_guest_heap(p, m->tag ? m->tag : "mfformat:SetBlob");
    else check_guest_vm(p, m->tag ? m->tag : "mfformat:SetBlob.empty");
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmt_copyall(IMFMediaType *s, IMFAttributes *d)
{
    MockMediaType *m = (MockMediaType *)s;
    (void)d;
    if (m->release_on_copyall) {
        IUnknown *u = m->release_on_copyall;
        m->release_on_copyall = NULL;
        IUnknown_Release(u);
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmt_getmajor(IMFMediaType *s, GUID *g) { *g = ((MockMediaType *)s)->major; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmt_iscomp(IMFMediaType *s, BOOL *b) { (void)s; *b = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmt_iseq(IMFMediaType *s, IMFMediaType *o, DWORD *f) { (void)s;(void)o; *f = 0; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE mmt_getrep(IMFMediaType *s, GUID g, LPVOID *o) { (void)s;(void)g;(void)o; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mmt_freerep(IMFMediaType *s, GUID g, LPVOID o) { (void)s;(void)g;(void)o; return E_NOTIMPL; }

static IMFMediaTypeVtbl g_mmt_vtbl = {
    mmt_qi, mmt_addref, mmt_release,
    (void *)attr_stub_e_notimpl_1, (void *)attr_stub_type, (void *)attr_stub_cmpitem, (void *)attr_stub_cmp,
    (void *)attr_stub_getu32, (void *)attr_stub_getu64, (void *)attr_stub_getdbl, mmt_getguid,
    (void *)attr_stub_getstrlen, (void *)attr_stub_getstr, (void *)attr_stub_getallocstr,
    mmt_getbloblen, mmt_getblob, (void *)attr_stub_getallocblob, (void *)attr_stub_getunk,
    (void *)attr_stub_setitem, (void *)attr_stub_delitem, (void *)attr_stub_delall,
    (void *)attr_stub_setu32, (void *)attr_stub_setu64, (void *)attr_stub_setdbl, (void *)attr_stub_setguid,
    mmt_setstr, mmt_setblob, (void *)attr_stub_setunk,
    (void *)attr_stub_lock, (void *)attr_stub_unlock, (void *)attr_stub_getcount, (void *)attr_stub_getbyidx, mmt_copyall,
    mmt_getmajor, mmt_iscomp, mmt_iseq, mmt_getrep, mmt_freerep
};

/* Mock IMFAsyncCallback + IUnknown state for AsfSink::Shutdown R1 regression tests */
typedef struct {
    IMFAsyncCallback iface;
    LONG refs;
} MockAsyncCb;
static HRESULT STDMETHODCALLTYPE macb_qi(IMFAsyncCallback *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE macb_addref(IMFAsyncCallback *s) { return (ULONG)InterlockedIncrement(&((MockAsyncCb *)s)->refs); }
static ULONG STDMETHODCALLTYPE macb_release(IMFAsyncCallback *s) { return (ULONG)InterlockedDecrement(&((MockAsyncCb *)s)->refs); }
static HRESULT STDMETHODCALLTYPE macb_getp(IMFAsyncCallback *s, DWORD *f, DWORD *q) { (void)s; *f = 0; *q = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE macb_inv(IMFAsyncCallback *s, IMFAsyncResult *r) { (void)s;(void)r; return S_OK; }
static IMFAsyncCallbackVtbl g_macb_vtbl = { macb_qi, macb_addref, macb_release, macb_getp, macb_inv };

typedef struct {
    IUnknown iface;
    LONG refs;
    IUnknown *release_on_rel;
    BOOL raise_on_rel;
} MockShutdownState;
static HRESULT STDMETHODCALLTYPE mss_qi(IUnknown *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mss_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockShutdownState *)s)->refs); }
static ULONG STDMETHODCALLTYPE mss_release(IUnknown *s)
{
    MockShutdownState *m = (MockShutdownState *)s;
    ULONG n = (ULONG)InterlockedDecrement(&m->refs);
    if (m->release_on_rel) {
        IUnknown *u = m->release_on_rel;
        m->release_on_rel = NULL;
        IUnknown_Release(u);
    }
    if (m->raise_on_rel) {
        m->raise_on_rel = FALSE;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return n;
}
static IUnknownVtbl g_mss_vtbl = { mss_qi, mss_addref, mss_release };

static void test_mf_ext_asf(void)
{
    /* 2a: SIB-H16CB2-19 :518 copy_stream -> GetPayloadExtension */
    IMFMediaType *pcm = make_pcm_mt();
    CHECK(pcm != NULL, "make_pcm_mt");
    if (!pcm) return;

    MockAsfStream ms_cfg;
    memset(&ms_cfg, 0, sizeof(ms_cfg));
    ms_cfg.iface.lpVtbl = &g_mas_vtbl;
    ms_cfg.refs = 1;
    ms_cfg.mt = pcm;

    MockAsfProfile mprof;
    memset(&mprof, 0, sizeof(mprof));
    mprof.iface.lpVtbl = &g_map_vtbl;
    mprof.refs = 1;
    mprof.stream = &ms_cfg;

    IMFPresentationDescriptor *pd = NULL;
    HRESULT hr = pMFCreatePDFromASFProf(&mprof.iface, &pd);
    CHECK(SUCCEEDED(hr) && pd, "MFCreatePDFromASFProf hr=0x%lx", (unsigned long)hr);
    CHECK(ms_cfg.get_ext_calls == 1, "GetPayloadExtension called (%d)", ms_cfg.get_ext_calls);
    if (pd) IMFPresentationDescriptor_Release(pd);

    /* 2b: SIB-H16CB2-19 :1881 sample_to_mux -> IMFSample::GetBlob */
    T_IMFASFProfile *prof = NULL;
    T_IMFASFContentInfo *ci = NULL;
    T_IMFASFMultiplexer *mux = NULL;
    CHECK(SUCCEEDED(pMFCreateASFProfile((void **)&prof)) && prof, "MFCreateASFProfile");
    CHECK(SUCCEEDED(pMFCreateASFContentInfo((void **)&ci)) && ci, "MFCreateASFContentInfo");
    CHECK(SUCCEEDED(pMFCreateASFMultiplexer((void **)&mux)) && mux, "MFCreateASFMultiplexer");
    if (prof && ci && mux) {
        T_IMFASFStreamConfig *sc = NULL;
        hr = prof->lpVtbl->CreateStream(prof, pcm, &sc);
        CHECK(SUCCEEDED(hr) && sc, "CreateStream hr=0x%lx", (unsigned long)hr);
        if (sc) {
            BYTE ext_info[4] = { 1, 2, 3, 4 };
            sc->lpVtbl->SetStreamNumber(sc, 1);
            sc->lpVtbl->AddPayloadExtension(sc, T_EXT_GUID, 8, ext_info, 4);
            prof->lpVtbl->SetStream(prof, sc);
            sc->lpVtbl->base.Release((IMFAttributes *)sc);
        }
        hr = ci->lpVtbl->SetProfile(ci, prof);
        CHECK(SUCCEEDED(hr), "ci->SetProfile hr=0x%lx", (unsigned long)hr);
        hr = mux->lpVtbl->Initialize(mux, ci);
        CHECK(SUCCEEDED(hr), "mux->Initialize hr=0x%lx", (unsigned long)hr);

        IMFMediaBuffer *sbuf = NULL;
        pMFCreateMemoryBuffer(64, &sbuf);
        if (sbuf) {
            IMFMediaBuffer_SetCurrentLength(sbuf, 64);
            MockSample msamp;
            memset(&msamp, 0, sizeof(msamp));
            msamp.iface.lpVtbl = &g_ms_vtbl;
            msamp.refs = 1;
            msamp.buf = sbuf;
            hr = mux->lpVtbl->ProcessSample(mux, 1, &msamp.iface, 0);
            CHECK(SUCCEEDED(hr), "mux->ProcessSample hr=0x%lx", (unsigned long)hr);
            CHECK(msamp.get_blob_calls == 1, "sample_to_mux GetBlob called (%d)", msamp.get_blob_calls);
            IMFMediaBuffer_Release(sbuf);
        }
    }

    /* 2c: SIB-H16CB2-19 :3237 (drain) & :3527 (BeginFinalize) -> write_all -> IMFByteStream::Write */
    MockByteStream mbs;
    memset(&mbs, 0, sizeof(mbs));
    mbs.iface.lpVtbl = &g_mbs_vtbl;
    mbs.refs = 1;
    mbs.seekable = TRUE;
    mbs.tag = "mf_ext_asf:write_all";

    IMFMediaSink *sink = NULL;
    hr = pMFCreateASFMediaSink(&mbs.iface, &sink);
    CHECK(SUCCEEDED(hr) && sink, "MFCreateASFMediaSink hr=0x%lx", (unsigned long)hr);
    if (sink && prof) {
        T_IMFASFContentInfo *sci = NULL;
        hr = IMFMediaSink_QueryInterface(sink, &T_IID_IMFASFContentInfo, (void **)&sci);
        CHECK(SUCCEEDED(hr) && sci, "QI sink IMFASFContentInfo hr=0x%lx", (unsigned long)hr);
        if (sci) {
            hr = sci->lpVtbl->SetProfile(sci, prof);
            CHECK(SUCCEEDED(hr), "sink ci->SetProfile hr=0x%lx", (unsigned long)hr);
            sci->lpVtbl->Release(sci);
        }
        IMFStreamSink *ssink = NULL;
        hr = IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ssink);
        CHECK(SUCCEEDED(hr) && ssink, "GetStreamSinkByIndex hr=0x%lx", (unsigned long)hr);
        if (ssink) {
            /* 3a: H16N-1 unprobed AsfTypeHandler::GetMajorType */
            IMFMediaTypeHandler *th = NULL;
            hr = IMFStreamSink_GetMediaTypeHandler(ssink, &th);
            CHECK(SUCCEEDED(hr) && th, "GetMediaTypeHandler hr=0x%lx", (unsigned long)hr);
            if (th) {
                DWORD code = 0;
                HRESULT mhr = S_OK;
                RUN_GUARDED(code, { mhr = IMFMediaTypeHandler_GetMajorType(th, (GUID *)(uintptr_t)0x1000); });
                CHECK(code == 0 && mhr == E_POINTER, "GetMajorType(bad ptr) code=0x%lx hr=0x%lx",
                      (unsigned long)code, (unsigned long)mhr);
                IMFMediaTypeHandler_Release(th);
            }

            /* Feed a real sample to trigger drain() -> write_all() */
            IMFSample *rs = NULL;
            IMFMediaBuffer *rb = NULL;
            pMFCreateSample(&rs);
            pMFCreateMemoryBuffer(128, &rb);
            if (rs && rb) {
                IMFMediaBuffer_SetCurrentLength(rb, 128);
                IMFSample_AddBuffer(rs, rb);
                IMFSample_SetSampleTime(rs, 0);
                IMFSample_SetSampleDuration(rs, 100000);
                hr = IMFStreamSink_ProcessSample(ssink, rs);
                CHECK(SUCCEEDED(hr), "StreamSink::ProcessSample hr=0x%lx", (unsigned long)hr);
            }
            if (rb) IMFMediaBuffer_Release(rb);
            if (rs) IMFSample_Release(rs);
            IMFStreamSink_Release(ssink);
        }
        T_IMFFinalizableMediaSink *fsink = NULL;
        hr = IMFMediaSink_QueryInterface(sink, &T_IID_IMFFinalizableMediaSink, (void **)&fsink);
        CHECK(SUCCEEDED(hr) && fsink, "QI IMFFinalizableMediaSink");
        if (fsink) {
            hr = fsink->lpVtbl->BeginFinalize(fsink, NULL, NULL);
            CHECK(SUCCEEDED(hr), "BeginFinalize hr=0x%lx", (unsigned long)hr);
            fsink->lpVtbl->base.Release((IMFMediaSink *)fsink);
        }
        CHECK(mbs.write_calls >= 2, "ASF sink write_all calls >= 2 (got %d)", mbs.write_calls);
        IMFMediaSink_Shutdown(sink);
        IMFMediaSink_Release(sink);
    }

    /* 3b: H16N-1 SelfPin ContentInfo::SetProfile */
    {
        T_IMFASFContentInfo *ci2 = NULL;
        CHECK(SUCCEEDED(pMFCreateASFContentInfo((void **)&ci2)) && ci2, "SelfPin ci2");
        if (ci2) {
            MockAsfProfile sp;
            memset(&sp, 0, sizeof(sp));
            sp.iface.lpVtbl = &g_map_vtbl;
            sp.refs = 1;
            sp.stream = &ms_cfg;
            sp.release_on_copy = (IUnknown *)ci2;
            DWORD code = 0;
            HRESULT shr = E_FAIL;
            RUN_GUARDED(code, { shr = ci2->lpVtbl->SetProfile(ci2, &sp.iface); });
            CHECK(code == 0 && SUCCEEDED(shr) && sp.release_on_copy == NULL,
                  "ContentInfo::SetProfile SelfPin code=0x%lx hr=0x%lx", (unsigned long)code, (unsigned long)shr);
        }
    }

    /* 3c: H16N-1 SelfPin AsfTypeHandler::{IsMediaTypeSupported, SetCurrentMediaType} */
    for (int mode = 0; mode < 2; mode++) {
        IMFMediaSink *s2 = NULL;
        MockByteStream bs2;
        memset(&bs2, 0, sizeof(bs2));
        bs2.iface.lpVtbl = &g_mbs_vtbl;
        bs2.refs = 1;
        bs2.seekable = TRUE;
        if (SUCCEEDED(pMFCreateASFMediaSink(&bs2.iface, &s2)) && s2 && prof) {
            T_IMFASFContentInfo *sci = NULL;
            if (SUCCEEDED(IMFMediaSink_QueryInterface(s2, &T_IID_IMFASFContentInfo, (void **)&sci)) && sci) {
                sci->lpVtbl->SetProfile(sci, prof);
                sci->lpVtbl->Release(sci);
            }
            IMFStreamSink *ss = NULL;
            IMFMediaTypeHandler *th = NULL;
            if (SUCCEEDED(IMFMediaSink_GetStreamSinkByIndex(s2, 0, &ss)) && ss) {
                IMFStreamSink_GetMediaTypeHandler(ss, &th);
                IMFStreamSink_Release(ss);
            }
            IMFMediaSink_Shutdown(s2);
            IMFMediaSink_Release(s2); /* th now holds the ONLY ref (refcount == 1) */
            if (th) {
                MockMediaType mmt;
                memset(&mmt, 0, sizeof(mmt));
                mmt.iface.lpVtbl = &g_mmt_vtbl;
                mmt.refs = 1;
                mmt.major = T_MFMediaType_Audio;
                mmt.sub = T_MFAudioFormat_PCM;
                if (mode == 0) mmt.release_on_getguid = (IUnknown *)th;
                else mmt.release_on_copyall = (IUnknown *)th;
                DWORD code = 0;
                HRESULT shr = E_FAIL;
                RUN_GUARDED(code, {
                    if (mode == 0) shr = IMFMediaTypeHandler_IsMediaTypeSupported(th, &mmt.iface, NULL);
                    else shr = IMFMediaTypeHandler_SetCurrentMediaType(th, &mmt.iface);
                });
                CHECK(code == 0 && SUCCEEDED(shr), "AsfTypeHandler SelfPin mode=%d code=0x%lx hr=0x%lx",
                      mode, (unsigned long)code, (unsigned long)shr);
            }
        }
    }

    /* 3d: H16N-1 SelfPin AsfSink::SetPresentationClock */
    {
        MockByteStream bs3;
        memset(&bs3, 0, sizeof(bs3));
        bs3.iface.lpVtbl = &g_mbs_vtbl;
        bs3.refs = 1;
        bs3.seekable = TRUE;
        IMFMediaSink *s3 = NULL;
        if (SUCCEEDED(pMFCreateASFMediaSink(&bs3.iface, &s3)) && s3) {
            MockClock clk;
            memset(&clk, 0, sizeof(clk));
            clk.iface.lpVtbl = &g_mclk_vtbl;
            clk.refs = 1;
            clk.release_on_addref = (IUnknown *)s3;
            DWORD code = 0;
            HRESULT shr = E_FAIL;
            RUN_GUARDED(code, { shr = IMFMediaSink_SetPresentationClock(s3, &clk.iface); });
            CHECK(code == 0 && SUCCEEDED(shr) && clk.release_on_addref == NULL,
                  "AsfSink::SetPresentationClock SelfPin code=0x%lx hr=0x%lx", (unsigned long)code, (unsigned long)shr);
        }
    }

    /* 3e: H16N-1 Post-AppCall raw writes -> E_POINTER (no crash) */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (ro_page) {
        DWORD oldp = 0;
        /* 3e-1: AsfSink::GetPresentationClock */
        {
            MockByteStream bs4;
            memset(&bs4, 0, sizeof(bs4));
            bs4.iface.lpVtbl = &g_mbs_vtbl;
            bs4.refs = 1; bs4.seekable = TRUE;
            IMFMediaSink *s4 = NULL;
            if (SUCCEEDED(pMFCreateASFMediaSink(&bs4.iface, &s4)) && s4) {
                MockClock clk;
                memset(&clk, 0, sizeof(clk));
                clk.iface.lpVtbl = &g_mclk_vtbl;
                clk.refs = 1;
                IMFMediaSink_SetPresentationClock(s4, &clk.iface);
                VirtualProtect(ro_page, 4096, PAGE_READWRITE, &oldp);
                clk.protect_ro_on_addref = ro_page;
                DWORD code = 0;
                HRESULT shr = S_OK;
                RUN_GUARDED(code, { shr = IMFMediaSink_GetPresentationClock(s4, (IMFPresentationClock **)ro_page); });
                CHECK(code == 0 && shr == E_POINTER,
                      "GetPresentationClock post-AppCall RO code=0x%lx hr=0x%lx", (unsigned long)code, (unsigned long)shr);
                IMFMediaSink_Shutdown(s4);
                IMFMediaSink_Release(s4);
            }
        }
        /* 3e-2: MFCreateASFProfileFromPresentationDescriptor */
        {
            VirtualProtect(ro_page, 4096, PAGE_READWRITE, &oldp);
            MockPD mpd;
            memset(&mpd, 0, sizeof(mpd));
            mpd.iface.lpVtbl = &g_mpd_vtbl;
            mpd.refs = 1;
            mpd.protect_ro_on_copy = ro_page;
            DWORD code = 0;
            HRESULT shr = S_OK;
            RUN_GUARDED(code, { shr = pMFCreateASFProfFromPD(&mpd.iface, (void **)ro_page); });
            CHECK(code == 0 && shr == E_POINTER,
                  "MFCreateASFProfileFromPD post-AppCall RO code=0x%lx hr=0x%lx", (unsigned long)code, (unsigned long)shr);
        }
        /* 3e-3: MFCreatePresentationDescriptorFromASFProfile */
        {
            VirtualProtect(ro_page, 4096, PAGE_READWRITE, &oldp);
            MockAsfProfile mp2;
            memset(&mp2, 0, sizeof(mp2));
            mp2.iface.lpVtbl = &g_map_vtbl;
            mp2.refs = 1;
            mp2.stream = &ms_cfg;
            mp2.protect_ro_on_copy = ro_page;
            DWORD code = 0;
            HRESULT shr = S_OK;
            RUN_GUARDED(code, { shr = pMFCreatePDFromASFProf(&mp2.iface, (IMFPresentationDescriptor **)ro_page); });
            CHECK(code == 0 && shr == E_POINTER,
                  "MFCreatePDFromASFProfile post-AppCall RO code=0x%lx hr=0x%lx", (unsigned long)code, (unsigned long)shr);
        }
        /* 3e-4: MFCreateASFMediaSink */
        {
            VirtualProtect(ro_page, 4096, PAGE_READWRITE, &oldp);
            MockByteStream bs5;
            memset(&bs5, 0, sizeof(bs5));
            bs5.iface.lpVtbl = &g_mbs_vtbl;
            bs5.refs = 1; bs5.seekable = TRUE;
            bs5.protect_ro_on_pos = ro_page;
            DWORD code = 0;
            HRESULT shr = S_OK;
            RUN_GUARDED(code, { shr = pMFCreateASFMediaSink(&bs5.iface, (IMFMediaSink **)ro_page); });
            CHECK(code == 0 && shr == E_POINTER,
                  "MFCreateASFMediaSink post-AppCall RO code=0x%lx hr=0x%lx", (unsigned long)code, (unsigned long)shr);
        }
        /* 3e-5: MFCreateASFStreamingMediaSinkActivate post-AppCall + 3f: Ctor SEH unwind */
        if (ci && pMFCreateASFStreamSinkAct) {
            VirtualProtect(ro_page, 4096, PAGE_READWRITE, &oldp);
            MockActivate mact;
            memset(&mact, 0, sizeof(mact));
            mact.iface.lpVtbl = &g_mact_vtbl;
            mact.refs = 1;
            mact.protect_ro_on_addref = ro_page;
            DWORD code = 0;
            HRESULT shr = S_OK;
            RUN_GUARDED(code, { shr = pMFCreateASFStreamSinkAct(&mact.iface, ci, (IMFActivate **)ro_page); });
            CHECK(code == 0 && shr == E_POINTER,
                  "MFCreateASFStreamingMediaSinkActivate post-AppCall RO code=0x%lx hr=0x%lx", (unsigned long)code, (unsigned long)shr);

            IMFActivate *act_out = NULL;
            mact.raise_on_addref = TRUE;
            code = 0;
            RUN_GUARDED(code, { pMFCreateASFStreamSinkAct(&mact.iface, ci, &act_out); });
            CHECK(code == TEST_SEH_CODE && act_out == NULL,
                  "AsfSinkActivate AddRef SEH unwind code=0x%lx", (unsigned long)code);
        }
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    /* R1-1: AsfSink::Shutdown SelfPin (re-entrant Release during stream shutdown) & clock SEH unwind */
    for (int seh_mode = 0; seh_mode < 2; seh_mode++) {
        MockByteStream bs_sd;
        memset(&bs_sd, 0, sizeof(bs_sd));
        bs_sd.iface.lpVtbl = &g_mbs_vtbl;
        bs_sd.refs = 1; bs_sd.seekable = TRUE;
        IMFMediaSink *s_sd = NULL;
        if (SUCCEEDED(pMFCreateASFMediaSink(&bs_sd.iface, &s_sd)) && s_sd && prof) {
            T_IMFASFContentInfo *sci = NULL;
            if (SUCCEEDED(IMFMediaSink_QueryInterface(s_sd, &T_IID_IMFASFContentInfo, (void **)&sci)) && sci) {
                sci->lpVtbl->SetProfile(sci, prof);
                sci->lpVtbl->Release(sci);
            }
            MockClock clk_sd;
            memset(&clk_sd, 0, sizeof(clk_sd));
            clk_sd.iface.lpVtbl = &g_mclk_vtbl;
            clk_sd.refs = 1;
            IMFMediaSink_SetPresentationClock(s_sd, &clk_sd.iface);

            IMFStreamSink *ss_sd = NULL;
            if (SUCCEEDED(IMFMediaSink_GetStreamSinkByIndex(s_sd, 0, &ss_sd)) && ss_sd) {
                MockAsyncCb acb = { { &g_macb_vtbl }, 1 };
                MockShutdownState st;
                memset(&st, 0, sizeof(st));
                st.iface.lpVtbl = &g_mss_vtbl;
                st.refs = 1;
                if (seh_mode == 0) st.release_on_rel = (IUnknown *)s_sd;
                else st.raise_on_rel = TRUE;
                HRESULT bhr = IMFStreamSink_BeginGetEvent(ss_sd, &acb.iface, &st.iface);
                CHECK(SUCCEEDED(bhr), "Shutdown R1 BeginGetEvent hr=0x%lx", (unsigned long)bhr);
                IMFStreamSink_Release(ss_sd);

                DWORD code = 0;
                HRESULT shr = E_FAIL;
                RUN_GUARDED(code, { shr = IMFMediaSink_Shutdown(s_sd); });
                if (seh_mode == 0) {
                    CHECK(code == 0 && SUCCEEDED(shr) && st.release_on_rel == NULL && clk_sd.rem_sink_calls == 1 && clk_sd.refs == 1,
                          "AsfSink::Shutdown SelfPin code=0x%lx hr=0x%lx rem=%d clk_refs=%ld",
                          (unsigned long)code, (unsigned long)shr, clk_sd.rem_sink_calls, clk_sd.refs);
                } else {
                    CHECK(code == TEST_SEH_CODE && clk_sd.refs == 1,
                          "AsfSink::Shutdown clock SEH unwind code=0x%lx clk_refs=%ld",
                          (unsigned long)code, clk_sd.refs);
                    IMFMediaSink_Release(s_sd);
                }
            } else {
                IMFMediaSink_Shutdown(s_sd);
                IMFMediaSink_Release(s_sd);
            }
        }
    }

    /* R1-2: IndexerByteStream::Seek unprobed pos out-param returns E_POINTER without mutating pos_ */
    if (pMFCreateASFIndexerBS) {
        MockByteStream bs_ix;
        memset(&bs_ix, 0, sizeof(bs_ix));
        bs_ix.iface.lpVtbl = &g_mbs_vtbl;
        bs_ix.refs = 1; bs_ix.seekable = TRUE; bs_ix.len = 256;
        IMFByteStream *ibs = NULL;
        hr = pMFCreateASFIndexerBS(&bs_ix.iface, 0, &ibs);
        CHECK(SUCCEEDED(hr) && ibs, "MFCreateASFIndexerByteStream hr=0x%lx", (unsigned long)hr);
        if (ibs) {
            DWORD code = 0;
            HRESULT shr = S_OK;
            RUN_GUARDED(code, { shr = IMFByteStream_Seek(ibs, msoBegin, 16, 0, (QWORD *)(uintptr_t)0x1000); });
            CHECK(code == 0 && shr == E_POINTER,
                  "IndexerByteStream::Seek(bad pos) code=0x%lx hr=0x%lx", (unsigned long)code, (unsigned long)shr);
            QWORD cur = 999;
            hr = IMFByteStream_GetCurrentPosition(ibs, &cur);
            CHECK(SUCCEEDED(hr) && cur == 0,
                  "IndexerByteStream::Seek(bad pos) did not mutate pos_ (cur=%llu)", (unsigned long long)cur);
            IMFByteStream_Release(ibs);
        }
    }

    if (mux) mux->lpVtbl->Release(mux);
    if (ci) ci->lpVtbl->Release(ci);
    if (prof) prof->lpVtbl->base.Release((IMFAttributes *)prof);
    IMFMediaType_Release(pcm);
}

/* =========================================================================
 * TEST 4: src/mfav.cpp:396, 425 io_read -> guest IMFByteStream::Read
 * ========================================================================= */
static void test_mfav_io_read(void)
{
    if (!pMFCreateSourceReaderFromBS) return;
    for (int seekable = 1; seekable >= 0; seekable--) {
        MockByteStream bs;
        memset(&bs, 0, sizeof(bs));
        bs.iface.lpVtbl = &g_mbs_vtbl;
        bs.refs = 1;
        bs.seekable = seekable;
        bs.len = 256;
        bs.tag = seekable ? "mfav:io_read.seekable" : "mfav:io_read.nonseekable";
        void *reader = NULL;
        (void)pMFCreateSourceReaderFromBS(&bs.iface, NULL, &reader);
        if (reader) IUnknown_Release((IUnknown *)reader);
        CHECK(bs.read_calls > 0, "mfav io_read seekable=%d called Read (%d)", seekable, bs.read_calls);
    }
}

/* =========================================================================
 * TEST 5: src/mfformat.cpp:1036, 1063, 749, 750 -> guest IMFMediaType::SetBlob
 * ========================================================================= */
typedef struct {
    RECT rcSource;
    RECT rcTarget;
    DWORD dwBitRate;
    DWORD dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} T_VIDEOINFOHEADER;

typedef struct {
    RECT rcSource;
    RECT rcTarget;
    DWORD dwBitRate;
    DWORD dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    DWORD dwInterlaceFlags;
    DWORD dwCopyProtectFlags;
    DWORD dwPictAspectRatioX;
    DWORD dwPictAspectRatioY;
    DWORD dwControlFlags;
    DWORD dwReserved2;
    BITMAPINFOHEADER bmiHeader;
} T_VIDEOINFOHEADER2;

static void test_mfformat_setblob(void)
{
    MockMediaType mmt;
    memset(&mmt, 0, sizeof(mmt));
    mmt.iface.lpVtbl = &g_mmt_vtbl;
    mmt.refs = 1;
    mmt.tag = "mfformat:SetBlob";

    /* MFInitMediaTypeFromVideoInfoHeader (:1063) */
    struct { T_VIDEOINFOHEADER hdr; BYTE extra[16]; } v1;
    memset(&v1, 0, sizeof(v1));
    v1.hdr.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    v1.hdr.bmiHeader.biWidth = 64;
    v1.hdr.bmiHeader.biHeight = 64;
    v1.hdr.bmiHeader.biPlanes = 1;
    v1.hdr.bmiHeader.biBitCount = 32;
    memset(v1.extra, 0xAB, sizeof(v1.extra));
    HRESULT hr = pMFInitFromVIH(&mmt.iface, &v1, (UINT32)sizeof(v1), &T_MFVideoFormat_RGB32);
    CHECK(SUCCEEDED(hr), "MFInitMediaTypeFromVideoInfoHeader hr=0x%lx", (unsigned long)hr);

    /* MFInitMediaTypeFromVideoInfoHeader2 (:1036) */
    struct { T_VIDEOINFOHEADER2 hdr; BYTE extra[16]; } v2;
    memset(&v2, 0, sizeof(v2));
    v2.hdr.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    v2.hdr.bmiHeader.biWidth = 64;
    v2.hdr.bmiHeader.biHeight = 64;
    v2.hdr.bmiHeader.biPlanes = 1;
    v2.hdr.bmiHeader.biBitCount = 32;
    memset(v2.extra, 0xCD, sizeof(v2.extra));
    hr = pMFInitFromVIH2(&mmt.iface, &v2, (UINT32)sizeof(v2), &T_MFVideoFormat_RGB32);
    CHECK(SUCCEEDED(hr), "MFInitMediaTypeFromVideoInfoHeader2 hr=0x%lx", (unsigned long)hr);
    CHECK(mmt.set_blob_calls >= 2, "mfformat SetBlob calls >= 2 (got %d)", mmt.set_blob_calls);
}

/* =========================================================================
 * TEST 6: src/mfplat.cpp:147 MediaType::IsEqual + Serialize/Deserialize
 * ========================================================================= */
typedef struct {
    IStream iface;
    LONG refs;
    BYTE buf[4096];
    ULONG len;
    ULONG pos;
    int read_calls;
    int write_calls;
} MockIStream;

static HRESULT STDMETHODCALLTYPE mis_qi(IStream *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream))
    { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mis_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((MockIStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE mis_release(IStream *s) { return (ULONG)InterlockedDecrement(&((MockIStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mis_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockIStream *m = (MockIStream *)s;
    m->read_calls++;
    check_guest_heap(pv, "mfplat:Deserialize.IStream.Read");
    ULONG take = (m->len - m->pos) < cb ? (m->len - m->pos) : cb;
    if (take) memcpy(pv, m->buf + m->pos, take);
    m->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE mis_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MockIStream *m = (MockIStream *)s;
    m->write_calls++;
    check_guest_heap(pv, "mfplat:Serialize.IStream.Write");
    if (m->pos + cb > sizeof(m->buf)) return STG_E_MEDIUMFULL;
    memcpy(m->buf + m->pos, pv, cb);
    m->pos += cb;
    if (m->pos > m->len) m->len = m->pos;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mis_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np)
{ (void)s;(void)d;(void)o;(void)np; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mis_setsize(IStream *s, ULARGE_INTEGER n) { (void)s;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mis_copyto(IStream *s, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s;(void)d;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mis_commit(IStream *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE mis_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mis_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mis_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mis_stat(IStream *s, STATSTG *st, DWORD f) { (void)s;(void)st;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mis_clone(IStream *s, IStream **o) { (void)s;(void)o; return E_NOTIMPL; }

static IStreamVtbl g_mis_vtbl = {
    mis_qi, mis_addref, mis_release, mis_read, mis_write, mis_seek, mis_setsize,
    mis_copyto, mis_commit, mis_revert, mis_lock, mis_unlock, mis_stat, mis_clone
};

static void test_mfplat(void)
{
    /* 6a: MediaType::IsEqual -> other->GetBlob */
    IMFMediaType *mt = NULL;
    CHECK(SUCCEEDED(pMFCreateMediaType(&mt)) && mt, "MFCreateMediaType");
    if (mt) {
        BYTE ud[16];
        for (int i = 0; i < 16; i++) ud[i] = (BYTE)(0x40 + i);
        IMFAttributes_SetGUID((IMFAttributes *)mt, &T_MF_MT_MAJOR_TYPE, &T_MFMediaType_Video);
        IMFAttributes_SetGUID((IMFAttributes *)mt, &T_MF_MT_SUBTYPE, &T_MFVideoFormat_RGB32);
        IMFAttributes_SetBlob((IMFAttributes *)mt, &T_MF_MT_USER_DATA, ud, 16);

        MockMediaType other;
        memset(&other, 0, sizeof(other));
        other.iface.lpVtbl = &g_mmt_vtbl;
        other.refs = 1;
        other.major = T_MFMediaType_Video;
        other.sub = T_MFVideoFormat_RGB32;
        memcpy(other.user_data, ud, 16);
        other.user_data_len = 16;
        other.tag = "mfplat:IsEqual.GetBlob";

        DWORD flags = 0;
        HRESULT hr = IMFMediaType_IsEqual(mt, &other.iface, &flags);
        CHECK(SUCCEEDED(hr) && (flags & 8) != 0, "IsEqual hr=0x%lx flags=0x%lx", (unsigned long)hr, (unsigned long)flags);
        CHECK(other.get_blob_calls == 1, "IsEqual called other->GetBlob (%d)", other.get_blob_calls);
        IMFMediaType_Release(mt);
    }

    /* 6b: MFSerializeAttributesToStream / MFDeserializeAttributesFromStream */
    if (pMFSerializeAttrs && pMFDeserializeAttrs) {
        IMFAttributes *attrs = NULL;
        CHECK(SUCCEEDED(pMFCreateAttributes(&attrs, 4)) && attrs, "MFCreateAttributes");
        if (attrs) {
            BYTE blob[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            IMFAttributes_SetString(attrs, &T_ATTR_STR_KEY, L"hello-guest");
            IMFAttributes_SetBlob(attrs, &T_ATTR_BLOB_KEY, blob, 8);
            IMFAttributes_SetBlob(attrs, &T_ATTR_EMPTY_KEY, blob, 0);

            MockIStream stm;
            memset(&stm, 0, sizeof(stm));
            stm.iface.lpVtbl = &g_mis_vtbl;
            stm.refs = 1;
            HRESULT hr = pMFSerializeAttrs(attrs, 0, &stm.iface);
            CHECK(SUCCEEDED(hr) && stm.write_calls > 0, "MFSerializeAttributesToStream hr=0x%lx wr=%d", (unsigned long)hr, stm.write_calls);

            stm.pos = 0;
            MockMediaType dst_attrs;
            memset(&dst_attrs, 0, sizeof(dst_attrs));
            dst_attrs.iface.lpVtbl = &g_mmt_vtbl;
            dst_attrs.refs = 1;
            dst_attrs.tag = "mfplat:Deserialize.Set";
            hr = pMFDeserializeAttrs((IMFAttributes *)&dst_attrs.iface, 0, &stm.iface);
            CHECK(SUCCEEDED(hr) && stm.read_calls > 0, "MFDeserializeAttributesFromStream hr=0x%lx rd=%d", (unsigned long)hr, stm.read_calls);
            CHECK(dst_attrs.set_str_calls == 1 && dst_attrs.set_blob_calls == 2,
                  "Deserialize calls str=%d blob=%d", dst_attrs.set_str_calls, dst_attrs.set_blob_calls);
            IMFAttributes_Release(attrs);
        }
    }
}

/* =========================================================================
 * TEST 7: src/mmio.cpp:1131 rename_proc + open/read/write/flush MMIOPROC
 * ========================================================================= */
static int g_mmio_w_rename_calls = 0;
static int g_mmio_a_rename_calls = 0;
static int g_mmio_w_open_calls = 0;
static int g_mmio_w_read_calls = 0;
static int g_mmio_w_write_calls = 0;
#ifdef __i386__
static DWORD g_mmio_expected_fs0 = 0;
#endif

static LRESULT CALLBACK test_mmio_proc_w(LPSTR lpmmioinfo, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    check_guest_vm(lpmmioinfo, "mmio:procW.lpmmioinfo");
    if (uMsg == MMIOM_RENAME) {
        g_mmio_w_rename_calls++;
        check_guest_heap((const void *)lParam1, "mmio:renameA->procW.from");
        check_guest_heap((const void *)lParam2, "mmio:renameA->procW.to");
        if (lParam1) CHECK(wcscmp((const WCHAR *)lParam1, L"src.TTW1+a") == 0, "mmio renameW from mismatch");
        if (lParam2) CHECK(wcscmp((const WCHAR *)lParam2, L"dst.TTW1+b") == 0, "mmio renameW to mismatch");
        return 0;
    }
    if (uMsg == MMIOM_OPEN) {
        g_mmio_w_open_calls++;
        check_guest_heap((const void *)lParam1, "mmio:openA->procW.name");
        if (lParam1) CHECK(wcscmp((const WCHAR *)lParam1, L"open.TTW1+x") == 0, "mmio openW name mismatch");
        return 0;
    }
    if (uMsg == MMIOM_READ) {
        g_mmio_w_read_calls++;
#ifdef __i386__
        if (g_mmio_expected_fs0)
            CHECK(__readfsdword(0) == g_mmio_expected_fs0, "mmio:read fs:0=%#lx want=%#lx", (unsigned long)__readfsdword(0), (unsigned long)g_mmio_expected_fs0);
#endif
        check_guest_heap((const void *)lParam1, "mmio:fill_buf->procW.buf");
        LONG n = (LONG)lParam2;
        if (n > 16) n = 16;
        if (lParam1 && n > 0) memset((void *)lParam1, 'Z', (size_t)n);
        ((LPMMIOINFO)lpmmioinfo)->lDiskOffset += n;
        return n;
    }
    if (uMsg == MMIOM_WRITE || uMsg == MMIOM_WRITEFLUSH) {
        g_mmio_w_write_calls++;
#ifdef __i386__
        if (g_mmio_expected_fs0)
            CHECK(__readfsdword(0) == g_mmio_expected_fs0, "mmio:write fs:0=%#lx want=%#lx", (unsigned long)__readfsdword(0), (unsigned long)g_mmio_expected_fs0);
#endif
        check_guest_heap((const void *)lParam1, "mmio:flush_buf->procW.buf");
        LONG n = (LONG)lParam2;
        ((LPMMIOINFO)lpmmioinfo)->lDiskOffset += n;
        return n;
    }
    if (uMsg == MMIOM_SEEK) {
        ((LPMMIOINFO)lpmmioinfo)->lDiskOffset = (LONG)lParam1;
        return (LONG)lParam1;
    }
    if (uMsg == MMIOM_CLOSE) return 0;
    return 0;
}

static LRESULT CALLBACK test_mmio_proc_a(LPSTR lpmmioinfo, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    check_guest_vm(lpmmioinfo, "mmio:procA.lpmmioinfo");
    if (uMsg == MMIOM_RENAME) {
        g_mmio_a_rename_calls++;
        check_guest_heap((const void *)lParam1, "mmio:renameW->procA.from");
        check_guest_heap((const void *)lParam2, "mmio:renameW->procA.to");
        if (lParam1) CHECK(strcmp((const char *)lParam1, "src.TTA1+a") == 0, "mmio renameA from mismatch");
        if (lParam2) CHECK(strcmp((const char *)lParam2, "dst.TTA1+b") == 0, "mmio renameA to mismatch");
        return 0;
    }
    return 0;
}

static void test_mmio(void)
{
    FOURCC fccW = mmioFOURCC('T','T','W','1');
    FOURCC fccA = mmioFOURCC('T','T','A','1');
    LPMMIOPROC pW = mmioInstallIOProcW(fccW, test_mmio_proc_w, MMIO_INSTALLPROC | MMIO_GLOBALPROC);
    LPMMIOPROC pA = mmioInstallIOProcA(fccA, test_mmio_proc_a, MMIO_INSTALLPROC | MMIO_GLOBALPROC);
    CHECK(pW != NULL && pA != NULL, "mmioInstallIOProcW/A");

    MMIOINFO mi;
    memset(&mi, 0, sizeof(mi));
    mi.fccIOProc = fccW;
    UINT r = mmioRenameA("src.TTW1+a", "dst.TTW1+b", &mi, 0);
    CHECK(r == 0 && g_mmio_w_rename_calls == 1, "mmioRenameA->procW r=%u calls=%d", r, g_mmio_w_rename_calls);

    memset(&mi, 0, sizeof(mi));
    mi.fccIOProc = fccA;
    r = mmioRenameW(L"src.TTA1+a", L"dst.TTA1+b", &mi, 0);
    CHECK(r == 0 && g_mmio_a_rename_calls == 1, "mmioRenameW->procA r=%u calls=%d", r, g_mmio_a_rename_calls);

    /* Also verify mmioOpenA->wide proc + MMIO_ALLOCBUF + fill_buf + flush_buf */
    memset(&mi, 0, sizeof(mi));
    mi.fccIOProc = fccW;
    HMMIO h = mmioOpenA("open.TTW1+x", &mi, MMIO_READWRITE | MMIO_ALLOCBUF);
    CHECK(h != NULL && g_mmio_w_open_calls == 1, "mmioOpenA->procW h=%p calls=%d", h, g_mmio_w_open_calls);
    if (h) {
        MMIOINFO info_out;
        memset(&info_out, 0, sizeof(info_out));
        CHECK(mmioGetInfo(h, &info_out, 0) == 0, "mmioGetInfo");
        check_guest_heap(info_out.pchBuffer, "mmio:MMIO_ALLOCBUF.pchBuffer");

        char rbuf[16];
#ifdef __i386__
        g_mmio_expected_fs0 = __readfsdword(0);
#endif
        LONG got = mmioRead(h, rbuf, 16);
        CHECK(got == 16 && g_mmio_w_read_calls >= 1, "mmioRead got=%ld calls=%d", got, g_mmio_w_read_calls);

        /* Dirty the MMIO_ALLOCBUF buffer directly via mmioGetInfo/mmioSetInfo so mmioFlush exercises flush_buf() */
        memset(&info_out, 0, sizeof(info_out));
        CHECK(mmioGetInfo(h, &info_out, 0) == 0, "mmioGetInfo before flush");
        if (info_out.pchBuffer && info_out.cchBuffer >= 8) {
            memcpy(info_out.pchBuffer, "ABCDEFGH", 8);
            info_out.pchNext = info_out.pchBuffer + 8;
            info_out.dwFlags |= MMIO_DIRTY;
            CHECK(mmioSetInfo(h, &info_out, 0) == 0, "mmioSetInfo dirty");
        }
        CHECK(mmioFlush(h, 0) == 0 && g_mmio_w_write_calls >= 1, "mmioFlush calls=%d", g_mmio_w_write_calls);
#ifdef __i386__
        g_mmio_expected_fs0 = 0;
#endif
        mmioClose(h, 0);
    }

    mmioInstallIOProcW(fccW, NULL, MMIO_REMOVEPROC);
    mmioInstallIOProcA(fccA, NULL, MMIO_REMOVEPROC);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    g_mfplat = LoadLibraryA("mfplat.dll");
    g_mf = LoadLibraryA("mf.dll");
    g_mfrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(g_mfplat && g_mf, "load mfplat/mf");
    if (!g_mfplat || !g_mf) return 1;

    pMFStartup = (fn_MFStartup)GetProcAddress(g_mfplat, "MFStartup");
    pMFShutdown = (fn_MFShutdown)GetProcAddress(g_mfplat, "MFShutdown");
    pMFCreateMemoryBuffer = (fn_MFCreateMemoryBuffer)GetProcAddress(g_mfplat, "MFCreateMemoryBuffer");
    pMFCreate2DOn1D = (fn_MFCreate2DMediaBufferOn1DMediaBuffer)GetProcAddress(g_mfplat, "MFCreate2DMediaBufferOn1DMediaBuffer");
    pMFCreateMediaType = (fn_MFCreateMediaType)GetProcAddress(g_mfplat, "MFCreateMediaType");
    pMFCreateAttributes = (fn_MFCreateAttributes)GetProcAddress(g_mfplat, "MFCreateAttributes");
    pMFCreateSample = (fn_MFCreateSample)GetProcAddress(g_mfplat, "MFCreateSample");
    pMFInitFromVIH = (fn_MFInitMediaTypeFromVideoInfoHeader)GetProcAddress(g_mfplat, "MFInitMediaTypeFromVideoInfoHeader");
    pMFInitFromVIH2 = (fn_MFInitMediaTypeFromVideoInfoHeader2)GetProcAddress(g_mfplat, "MFInitMediaTypeFromVideoInfoHeader2");
    pMFInitFromMFVF = (fn_MFInitMediaTypeFromMFVideoFormat)GetProcAddress(g_mfplat, "MFInitMediaTypeFromMFVideoFormat");
    pMFSerializeAttrs = (fn_MFSerializeAttributesToStream)GetProcAddress(g_mfplat, "MFSerializeAttributesToStream");
    pMFDeserializeAttrs = (fn_MFDeserializeAttributesFromStream)GetProcAddress(g_mfplat, "MFDeserializeAttributesFromStream");
    pMFCreateASFContentInfo = (fn_MFCreateASFContentInfo)GetProcAddress(g_mf, "MFCreateASFContentInfo");
    pMFCreateASFProfile = (fn_MFCreateASFProfile)GetProcAddress(g_mf, "MFCreateASFProfile");
    pMFCreateASFMultiplexer = (fn_MFCreateASFMultiplexer)GetProcAddress(g_mf, "MFCreateASFMultiplexer");
    pMFCreateASFMediaSink = (fn_MFCreateASFMediaSink)GetProcAddress(g_mf, "MFCreateASFMediaSink");
    pMFCreateASFStreamSelector = (fn_MFCreateASFStreamSelector)GetProcAddress(g_mf, "MFCreateASFStreamSelector");
    pMFCreateASFProfFromPD = (fn_MFCreateASFProfileFromPresentationDescriptor)GetProcAddress(g_mf, "MFCreateASFProfileFromPresentationDescriptor");
    pMFCreatePDFromASFProf = (fn_MFCreatePresentationDescriptorFromASFProfile)GetProcAddress(g_mf, "MFCreatePresentationDescriptorFromASFProfile");
    pMFCreateASFStreamSinkAct = (fn_MFCreateASFStreamingMediaSinkActivate)GetProcAddress(g_mf, "MFCreateASFStreamingMediaSinkActivate");
    pMFCreateASFIndexerBS = (fn_MFCreateASFIndexerByteStream)GetProcAddress(g_mf, "MFCreateASFIndexerByteStream");
    if (g_mfrw) pMFCreateSourceReaderFromBS = (fn_MFCreateSourceReaderFromByteStream)GetProcAddress(g_mfrw, "MFCreateSourceReaderFromByteStream");

    CHECK(SUCCEEDED(pMFStartup(MF_VERSION, MFSTARTUP_NOSOCKET)), "MFStartup");

    test_mf_ext_copy2dto();
    test_mf_ext_asf();
    test_mfav_io_read();
    test_mfformat_setblob();
    test_mfplat();
    test_mmio();

    pMFShutdown();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H16_RODMF_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16_RODMF_1440 OK\n");
    return 0;
}
