/*
 * ASF in Media Foundation (mf.dll, wmcontainer.h): the content info (parses and generates real ASF
 * headers: Header Object 75B22630-668E-11CF-A6D9-00AA0062CE6C with File Properties, Stream Properties
 * and Header Extension objects, then the Data Object header), profiles, stream configurations, mutual
 * exclusions and stream prioritizations, the splitter (data packets -> samples), the multiplexer
 * (samples -> fixed-size data packets with multiple payloads), the simple-index indexer, the stream
 * selector, the indexer byte stream, and the ASF file/streaming media sinks built on them.
 *
 * Everything is plain ASF framing: payloads are carried as they come (no codecs here). Stream
 * properties map to media types as Windows does: audio streams carry a WAVEFORMATEX
 * (MFCreateWaveFormatExFromMFMediaType / MFInitMediaTypeFromWaveFormatEx), video streams a
 * BITMAPINFOHEADER (FOURCC subtype, frame size, codec data in MF_MT_USER_DATA), other streams the
 * binary media layout. Data packets written here use the canonical layout (error correction 0x82,
 * length type 0x11, property flags 0x5D: BYTE replicated data / DWORD offset / BYTE object number).
 *
 * Program objects (buffers, samples, byte streams, profiles of their own) are only called outside our
 * locks; every length read from ASF data or a program buffer is bounds-checked (tt::ByteReader).
 */
#include "mf_ext.h"
#include "util/nested_suspend.h"
#include "util/call_refs.h"
#include "util/istream_read.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/io_threads.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <pthread.h>
#include <time.h>
#include <deque>
#include <map>
#include <memory>
#include <new>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace tt_mfattr;
using tt_mfx::ActivateBase;
using tt_mfx::ObjRef;

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;   /* process_suspend.cpp */

namespace {
/* 0-spill futex lock for leaf WINAPI ASF methods (mirrors DsLock) */
struct AsfLock {
    uint32_t w = 0;
    static WINAPI __attribute__((noinline, cold)) void lock_slow(uint32_t *lk)
    {
        for (int spin = 0; spin < 40; spin++) {
            uint32_t v = __atomic_load_n(lk, __ATOMIC_RELAXED);
            if (v == 0u && __atomic_compare_exchange_n(lk, &v, 2u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return;
            __builtin_ia32_pause();
        }
        for (;;) {
            if (__atomic_exchange_n(lk, 2u, __ATOMIC_ACQUIRE) == 0u) return;
            uintptr_t prev_futex = tt_blocked_futex;
            tt_blocked_futex = (uintptr_t)lk;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
                tt_ns_blocked--; __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_blocked_futex = prev_futex;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_nosuspend_leave(); tt_nosuspend_enter();
                continue;
            }
            tt_promote_nested_suspend();
            if (__atomic_load_n(lk, __ATOMIC_RELAXED) == 2u)
                tt_futex_wait(lk, 2u, NULL);
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_blocked_futex = prev_futex;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
        }
    }
    static WINAPI __attribute__((noinline, cold)) void unlock_wake(uint32_t *lk) { tt_futex_wake(lk, 1); }
    static WINAPI __attribute__((noinline, cold)) void nosuspend_leave_slow(void) { tt_nosuspend_leave_slow(); }
    __attribute__((always_inline)) void lock()
    {
        tt_nosuspend_enter();
        uint32_t z = 0;
        if (__builtin_expect(!__atomic_compare_exchange_n(&w, &z, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0))
            lock_slow(&w);
    }
    __attribute__((always_inline)) void unlock()
    {
        if (__builtin_expect(__atomic_exchange_n(&w, 0u, __ATOMIC_RELEASE) != 1u, 0))
            unlock_wake(&w);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (--tt_nosuspend == 0) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0))
                nosuspend_leave_slow();
        }
    }
};
struct AsfGuard {
    AsfLock &l;
    __attribute__((always_inline)) explicit AsfGuard(AsfLock &m) : l(m) { l.lock(); }
    __attribute__((always_inline)) ~AsfGuard() { l.unlock(); }
    AsfGuard(const AsfGuard &) = delete;
    AsfGuard &operator=(const AsfGuard &) = delete;
};

static inline __attribute__((always_inline)) bool asf_poke_u16(void *dst, uint16_t v)
{
    uintptr_t a = (uintptr_t)dst;
    return a != 0u && a + sizeof(uint16_t) - 1u >= a && tt_probe_poke_u16(dst, v);
}
static inline __attribute__((always_inline)) bool asf_poke_u64(void *dst, uint64_t v)
{
    uintptr_t a = (uintptr_t)dst;
    return a != 0u && a + sizeof(uint64_t) - 1u >= a && tt_probe_poke_u64(dst, v);
}
static WINAPI __attribute__((noinline, cold)) bool asf_mem_writable_ms(void *p, size_t n)
{
    return p && tt_mem_writable(p, n);
}

inline QWORD ms_to_100ns_u(QWORD ms) { return ms > ~0ull / 10000 ? ~0ull : ms * 10000; }
inline LONGLONG ms_to_100ns_s(QWORD ms) { return ms > (QWORD)(INT64_MAX / 10000) ? INT64_MAX : (LONGLONG)(ms * 10000); }
}

/* ================================================================== interfaces (wmcontainer.h order) */

TT_GUID(IID_IMFASFContentInfo, 0xb1dca5cd, 0xd5da, 0x4451, 0x8e, 0x9e, 0xdb, 0x5c, 0x59, 0x91, 0x4e, 0xad);
TT_GUID(IID_IMFASFProfile, 0xd267bf6a, 0x028b, 0x4e0d, 0x90, 0x3d, 0x43, 0xf0, 0xef, 0x82, 0xd0, 0xd4);
TT_GUID(IID_IMFASFStreamConfig, 0x9e8ae8d2, 0xdbbd, 0x4200, 0x9a, 0xca, 0x06, 0xe6, 0xdf, 0x48, 0x49, 0x13);
TT_GUID(IID_IMFASFMutualExclusion, 0x12558291, 0xe399, 0x11d5, 0xbc, 0x2a, 0x00, 0xb0, 0xd0, 0xf3, 0xf4, 0xab);
TT_GUID(IID_IMFASFStreamPrioritization, 0x699bdc27, 0xbbaf, 0x49ff, 0x8e, 0x38, 0x9c, 0x39, 0xc9, 0xb5, 0xe0, 0x88);
TT_GUID(IID_IMFASFSplitter, 0x12558295, 0xe399, 0x11d5, 0xbc, 0x2a, 0x00, 0xb0, 0xd0, 0xf3, 0xf4, 0xab);
TT_GUID(IID_IMFASFMultiplexer, 0x57bdd80a, 0x9b38, 0x4838, 0xb7, 0x37, 0xc5, 0x8f, 0x67, 0x0d, 0x7d, 0x4f);
TT_GUID(IID_IMFASFIndexer, 0x53590f48, 0xdc3b, 0x4297, 0x81, 0x3f, 0x78, 0x77, 0x61, 0xad, 0x7b, 0x3e);
TT_GUID(IID_IMFASFStreamSelector, 0xd01bad4a, 0x4fa0, 0x4a60, 0x93, 0x49, 0xc2, 0x7e, 0x62, 0xda, 0x9d, 0x41);
TT_GUID(IID_IMFFinalizableMediaSink, 0xeaecb74a, 0x9a50, 0x42ce, 0x95, 0x41, 0x6a, 0x7f, 0x57, 0xaa, 0x4a, 0xd7);

struct IMFASFProfile_;
struct IMFASFStreamConfig_;
struct IMFASFMutualExclusion_;
struct IMFASFStreamPrioritization_;
struct IMFASFContentInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetHeaderSize(IMFMediaBuffer_ *start, QWORD *size) = 0;
    virtual HRESULT WINAPI ParseHeader(IMFMediaBuffer_ *header, QWORD offset) = 0;
    virtual HRESULT WINAPI GenerateHeader(IMFMediaBuffer_ *header, DWORD *size) = 0;
    virtual HRESULT WINAPI GetProfile(IMFASFProfile_ **profile) = 0;
    virtual HRESULT WINAPI SetProfile(IMFASFProfile_ *profile) = 0;
    virtual HRESULT WINAPI GeneratePresentationDescriptor(IMFPresentationDescriptor_ **pd) = 0;
    virtual HRESULT WINAPI GetEncodingConfigurationPropertyStore(WORD stream, IPropertyStore_mfx **store) = 0;
};
struct IMFASFProfile_ : IMFAttributes_ {
    virtual HRESULT WINAPI GetStreamCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetStream(DWORD index, WORD *number, IMFASFStreamConfig_ **stream) = 0;
    virtual HRESULT WINAPI GetStreamByNumber(WORD number, IMFASFStreamConfig_ **stream) = 0;
    virtual HRESULT WINAPI SetStream(IMFASFStreamConfig_ *stream) = 0;
    virtual HRESULT WINAPI RemoveStream(WORD number) = 0;
    virtual HRESULT WINAPI CreateStream(IMFMediaType_ *type, IMFASFStreamConfig_ **stream) = 0;
    virtual HRESULT WINAPI GetMutualExclusionCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetMutualExclusion(DWORD index, IMFASFMutualExclusion_ **mutex) = 0;
    virtual HRESULT WINAPI AddMutualExclusion(IMFASFMutualExclusion_ *mutex) = 0;
    virtual HRESULT WINAPI RemoveMutualExclusion(DWORD index) = 0;
    virtual HRESULT WINAPI CreateMutualExclusion(IMFASFMutualExclusion_ **mutex) = 0;
    virtual HRESULT WINAPI GetStreamPrioritization(IMFASFStreamPrioritization_ **prio) = 0;
    virtual HRESULT WINAPI AddStreamPrioritization(IMFASFStreamPrioritization_ *prio) = 0;
    virtual HRESULT WINAPI RemoveStreamPrioritization() = 0;
    virtual HRESULT WINAPI CreateStreamPrioritization(IMFASFStreamPrioritization_ **prio) = 0;
    virtual HRESULT WINAPI Clone(IMFASFProfile_ **out) = 0;
};
struct IMFASFStreamConfig_ : IMFAttributes_ {
    virtual HRESULT WINAPI GetStreamType(GUID *type) = 0;
    virtual WORD WINAPI GetStreamNumber() = 0;
    virtual HRESULT WINAPI SetStreamNumber(WORD number) = 0;
    virtual HRESULT WINAPI GetMediaType(IMFMediaType_ **type) = 0;
    virtual HRESULT WINAPI SetMediaType(IMFMediaType_ *type) = 0;
    virtual HRESULT WINAPI GetPayloadExtensionCount(WORD *n) = 0;
    virtual HRESULT WINAPI GetPayloadExtension(WORD index, GUID *id, WORD *data_size, BYTE *info, DWORD *info_size) = 0;
    virtual HRESULT WINAPI AddPayloadExtension(GUID id, WORD data_size, BYTE *info, DWORD info_size) = 0;
    virtual HRESULT WINAPI RemoveAllPayloadExtensions() = 0;
    virtual HRESULT WINAPI Clone(IMFASFStreamConfig_ **out) = 0;
};
struct IMFASFMutualExclusion_ : tt::IUnknown {
    virtual HRESULT WINAPI GetType(GUID *type) = 0;
    virtual HRESULT WINAPI SetType(const GUID &type) = 0;
    virtual HRESULT WINAPI GetRecordCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetStreamsForRecord(DWORD record, WORD *numbers, DWORD *n) = 0;
    virtual HRESULT WINAPI AddStreamForRecord(DWORD record, WORD number) = 0;
    virtual HRESULT WINAPI RemoveStreamFromRecord(DWORD record, WORD number) = 0;
    virtual HRESULT WINAPI RemoveRecord(DWORD record) = 0;
    virtual HRESULT WINAPI AddRecord(DWORD *record) = 0;
    virtual HRESULT WINAPI Clone(IMFASFMutualExclusion_ **out) = 0;
};
struct IMFASFStreamPrioritization_ : tt::IUnknown {
    virtual HRESULT WINAPI GetStreamCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetStream(DWORD index, WORD *number, WORD *flags) = 0;
    virtual HRESULT WINAPI AddStream(WORD number, WORD flags) = 0;
    virtual HRESULT WINAPI RemoveStream(DWORD index) = 0;
    virtual HRESULT WINAPI Clone(IMFASFStreamPrioritization_ **out) = 0;
};
struct ASF_MUX_STATISTICS_ { DWORD cFramesWritten, cFramesDropped; };
struct ASF_INDEX_IDENTIFIER_ { GUID guidIndexType; WORD wStreamNumber; };
struct ASF_INDEX_DESCRIPTOR_ { ASF_INDEX_IDENTIFIER_ Identifier; WORD cPerEntryBytes; WCHAR szDescription[32]; DWORD dwInterval; };
static_assert(sizeof(ASF_INDEX_IDENTIFIER_) == 20 && sizeof(ASF_INDEX_DESCRIPTOR_) == 92 &&
              offsetof(ASF_INDEX_DESCRIPTOR_, dwInterval) == 88, "wmcontainer.h layouts (both architectures)");
struct IMFASFSplitter_ : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(IMFASFContentInfo_ *ci) = 0;
    virtual HRESULT WINAPI SetFlags(DWORD flags) = 0;
    virtual HRESULT WINAPI GetFlags(DWORD *flags) = 0;
    virtual HRESULT WINAPI SelectStreams(WORD *numbers, WORD n) = 0;
    virtual HRESULT WINAPI GetSelectedStreams(WORD *numbers, WORD *n) = 0;
    virtual HRESULT WINAPI ParseData(IMFMediaBuffer_ *buffer, DWORD offset, DWORD length) = 0;
    virtual HRESULT WINAPI GetNextSample(DWORD *status, WORD *number, IMFSample_ **sample) = 0;
    virtual HRESULT WINAPI Flush() = 0;
    virtual HRESULT WINAPI GetLastSendTime(DWORD *ms) = 0;
};
struct IMFASFMultiplexer_ : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(IMFASFContentInfo_ *ci) = 0;
    virtual HRESULT WINAPI SetFlags(DWORD flags) = 0;
    virtual HRESULT WINAPI GetFlags(DWORD *flags) = 0;
    virtual HRESULT WINAPI ProcessSample(WORD number, IMFSample_ *sample, LONGLONG adjust) = 0;
    virtual HRESULT WINAPI GetNextPacket(DWORD *status, IMFSample_ **packet) = 0;
    virtual HRESULT WINAPI Flush() = 0;
    virtual HRESULT WINAPI End(IMFASFContentInfo_ *ci) = 0;
    virtual HRESULT WINAPI GetStatistics(WORD number, ASF_MUX_STATISTICS_ *stats) = 0;
    virtual HRESULT WINAPI SetSyncTolerance(DWORD ms) = 0;
};
struct IMFASFIndexer_ : tt::IUnknown {
    virtual HRESULT WINAPI SetFlags(DWORD flags) = 0;
    virtual HRESULT WINAPI GetFlags(DWORD *flags) = 0;
    virtual HRESULT WINAPI Initialize(IMFASFContentInfo_ *ci) = 0;
    virtual HRESULT WINAPI GetIndexPosition(IMFASFContentInfo_ *ci, QWORD *offset) = 0;
    virtual HRESULT WINAPI SetIndexByteStreams(IMFByteStream_ **streams, DWORD n) = 0;
    virtual HRESULT WINAPI GetIndexByteStreamCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetIndexStatus(ASF_INDEX_IDENTIFIER_ *id, BOOL *indexed, BYTE *desc, DWORD *cb) = 0;
    virtual HRESULT WINAPI SetIndexStatus(BYTE *desc, DWORD cb, BOOL generate) = 0;
    virtual HRESULT WINAPI GetSeekPositionForValue(const PROPVARIANT *value, ASF_INDEX_IDENTIFIER_ *id, QWORD *offset,
                                                   LONGLONG *approx_time, DWORD *payload) = 0;
    virtual HRESULT WINAPI GenerateIndexEntries(IMFSample_ *packet) = 0;
    virtual HRESULT WINAPI CommitIndex(IMFASFContentInfo_ *ci) = 0;
    virtual HRESULT WINAPI GetIndexWriteSpace(QWORD *cb) = 0;
    virtual HRESULT WINAPI GetCompletedIndex(IMFMediaBuffer_ *buffer, QWORD offset) = 0;
};
struct IMFASFStreamSelector_ : tt::IUnknown {
    virtual HRESULT WINAPI GetStreamCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetOutputCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetOutputStreamCount(DWORD output, DWORD *n) = 0;
    virtual HRESULT WINAPI GetOutputStreamNumbers(DWORD output, WORD *numbers) = 0;
    virtual HRESULT WINAPI GetOutputFromStream(WORD number, DWORD *output) = 0;
    virtual HRESULT WINAPI GetOutputOverride(DWORD output, int *selection) = 0;
    virtual HRESULT WINAPI SetOutputOverride(DWORD output, int selection) = 0;
    virtual HRESULT WINAPI GetOutputMutexCount(DWORD output, DWORD *n) = 0;
    virtual HRESULT WINAPI GetOutputMutex(DWORD output, DWORD mutex, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI SetOutputMutexSelection(DWORD output, DWORD mutex, WORD record) = 0;
    virtual HRESULT WINAPI GetBandwidthStepCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetBandwidthStep(DWORD step, DWORD *bitrate, WORD *numbers, int *selections) = 0;
    virtual HRESULT WINAPI BitrateToStepNumber(DWORD bitrate, DWORD *step) = 0;
    virtual HRESULT WINAPI SetStreamSelectorFlags(DWORD flags) = 0;
};
struct IMFFinalizableMediaSink_ : IMFMediaSink_ {
    virtual HRESULT WINAPI BeginFinalize(IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndFinalize(IMFAsyncResult_ *result) = 0;
};

/* ================================================================== ASF objects and helpers */

namespace {
/* ASF object and type GUIDs (in the file as little-endian GUIDs, the in-memory layout) */
TT_GUID(ASF_Header_Object, 0x75b22630, 0x668e, 0x11cf, 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c);
TT_GUID(ASF_Data_Object, 0x75b22636, 0x668e, 0x11cf, 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c);
TT_GUID(ASF_Simple_Index_Object, 0x33000890, 0xe5b1, 0x11cf, 0x89, 0xf4, 0x00, 0xa0, 0xc9, 0x03, 0x49, 0xcb);
TT_GUID(ASF_File_Properties_Object, 0x8cabdca1, 0xa947, 0x11cf, 0x8e, 0xe4, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65);
TT_GUID(ASF_Stream_Properties_Object, 0xb7dc0791, 0xa9b7, 0x11cf, 0x8e, 0xe6, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65);
TT_GUID(ASF_Header_Extension_Object, 0x5fbf03b5, 0xa92e, 0x11cf, 0x8e, 0xe3, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65);
TT_GUID(ASF_Extended_Stream_Properties_Object, 0x14e6a5cb, 0xc672, 0x4332, 0x83, 0x99, 0xa9, 0x69, 0x52, 0x06, 0x5b, 0x5a);
TT_GUID(ASF_Reserved_1, 0xabd3d211, 0xa9ba, 0x11cf, 0x8e, 0xe6, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65);
TT_GUID(ASF_Audio_Media, 0xf8699e40, 0x5b4d, 0x11cf, 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b);
TT_GUID(ASF_Video_Media, 0xbc19efc0, 0x5b4d, 0x11cf, 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b);
TT_GUID(ASF_Binary_Media, 0x3afb65e2, 0x47ef, 0x40f2, 0xac, 0x2c, 0x70, 0xa9, 0x0d, 0x71, 0xd3, 0x43);
TT_GUID(ASF_No_Error_Correction, 0x20fb5700, 0x5b55, 0x11cf, 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b);
/* profile and descriptor attributes (wmcontainer.h) */
TT_GUID(MF_ASFPROFILE_MAXPACKETSIZE, 0x22587627, 0x47de, 0x4168, 0x87, 0xf5, 0xb5, 0xaa, 0x9b, 0x12, 0xa8, 0xf0);
TT_GUID(MF_PD_ASF_FILEPROPERTIES_FILE_ID, 0x3de649b4, 0xd76d, 0x4e66, 0x9e, 0xc9, 0x78, 0x12, 0x0f, 0xb4, 0xc7, 0xe3);
TT_GUID(MF_PD_ASF_FILEPROPERTIES_CREATION_TIME, 0x3de649b6, 0xd76d, 0x4e66, 0x9e, 0xc9, 0x78, 0x12, 0x0f, 0xb4, 0xc7, 0xe3);
TT_GUID(MF_PD_ASF_FILEPROPERTIES_PACKETS, 0x3de649b7, 0xd76d, 0x4e66, 0x9e, 0xc9, 0x78, 0x12, 0x0f, 0xb4, 0xc7, 0xe3);
TT_GUID(MF_PD_ASF_FILEPROPERTIES_PLAY_DURATION, 0x3de649b8, 0xd76d, 0x4e66, 0x9e, 0xc9, 0x78, 0x12, 0x0f, 0xb4, 0xc7, 0xe3);
TT_GUID(MF_PD_ASF_FILEPROPERTIES_SEND_DURATION, 0x3de649b9, 0xd76d, 0x4e66, 0x9e, 0xc9, 0x78, 0x12, 0x0f, 0xb4, 0xc7, 0xe3);
TT_GUID(MF_PD_ASF_FILEPROPERTIES_PREROLL, 0x3de649ba, 0xd76d, 0x4e66, 0x9e, 0xc9, 0x78, 0x12, 0x0f, 0xb4, 0xc7, 0xe3);
TT_GUID(MF_PD_ASF_FILEPROPERTIES_FLAGS, 0x3de649bb, 0xd76d, 0x4e66, 0x9e, 0xc9, 0x78, 0x12, 0x0f, 0xb4, 0xc7, 0xe3);
TT_GUID(MF_PD_ASF_FILEPROPERTIES_MIN_PACKET_SIZE, 0x3de649bc, 0xd76d, 0x4e66, 0x9e, 0xc9, 0x78, 0x12, 0x0f, 0xb4, 0xc7, 0xe3);
TT_GUID(MF_PD_ASF_FILEPROPERTIES_MAX_PACKET_SIZE, 0x3de649bd, 0xd76d, 0x4e66, 0x9e, 0xc9, 0x78, 0x12, 0x0f, 0xb4, 0xc7, 0xe3);
TT_GUID(MF_PD_ASF_FILEPROPERTIES_MAX_BITRATE, 0x3de649be, 0xd76d, 0x4e66, 0x9e, 0xc9, 0x78, 0x12, 0x0f, 0xb4, 0xc7, 0xe3);
TT_GUID(MF_PD_ASF_DATA_START_OFFSET, 0xe7d5b3e7, 0x1f29, 0x45d3, 0x88, 0x22, 0x3e, 0x78, 0xfa, 0xe2, 0x72, 0xed);
TT_GUID(MF_PD_ASF_DATA_LENGTH, 0xe7d5b3e8, 0x1f29, 0x45d3, 0x88, 0x22, 0x3e, 0x78, 0xfa, 0xe2, 0x72, 0xed);

constexpr DWORD DEFAULT_PACKET_SIZE = 5000, MIN_PACKET_SIZE = 64, MAX_PACKET_SIZE = 65535;
constexpr size_t HEADER_OBJECT_FIXED = 30, DATA_OBJECT_HEADER = 50;
constexpr WORD MAX_STREAM_NUMBER = 127;
constexpr DWORD ASF_STATUSFLAGS_INCOMPLETE = 1;
constexpr int ASF_STATUS_ALLDATAUNITS = 2;
constexpr DWORD MEDIASINK_FIXED_STREAMS_ = 1, MEDIASINK_RATELESS_ = 4;

/* little-endian builder */
struct Out {
    std::vector<uint8_t> v;
    bool ok = true;
    bool bytes(const void *p, size_t n)
    {
        if (!ok) return false;
        if (!n) return true;
        size_t need = 0;
        if (!tt::checked_add(v.size(), n, &need) || !tt::try_vec_grow(v, need)) { ok = false; return false; }
        v.insert(v.end(), (const uint8_t *)p, (const uint8_t *)p + n);
        return true;
    }
    bool u8(uint8_t x) { return bytes(&x, 1); }
    bool u16(uint16_t x) { return bytes(&x, 2); }
    bool u32(uint32_t x) { return bytes(&x, 4); }
    bool u64(uint64_t x) { return bytes(&x, 8); }
    bool guid(const GUID &g) { return bytes(&g, 16); }
    size_t begin_object(const GUID &g) { size_t at = v.size(); guid(g); u64(0); return at; }
    void end_object(size_t at) { if (!ok) return; uint64_t size = v.size() - at; memcpy(v.data() + at + 16, &size, 8); }
};
bool read_guid(tt::ByteReader &r, GUID *g) { return r.read_bytes(g, sizeof *g); }
/* a variable-size field of the packet layout (length type 0..3: absent, BYTE, WORD, DWORD) */
bool read_var(tt::ByteReader &r, unsigned type, uint32_t *out)
{
    switch (type & 3) {
    case 0: *out = 0; return true;
    case 1: { uint8_t b; if (!r.read_u8(&b)) return false; *out = b; return true; }
    case 2: { uint16_t w; if (!r.read_u16(&w)) return false; *out = w; return true; }
    default: return r.read_u32(out);
    }
}

typedef HRESULT (WINAPI *wfx_from_type_t)(IMFMediaType_ *, void **, UINT *, UINT);
typedef HRESULT (WINAPI *type_from_wfx_t)(IMFMediaType_ *, const void *, UINT);

void TT_NOSP unwind_release_own(void *p) { if (p && !tt_unwind_ending) ((tt::IUnknown *)p)->Release(); }
void TT_NOSP unwind_release_guest(void *p) { if (p && !tt_unwind_ending) tt::com_release_safe((tt::IUnknown *)p); }
void TT_NOSP unwind_unlock_buf(void *p) { if (p && !tt_unwind_ending) { tt::AppCall app; ((IMFMediaBuffer_ *)p)->Unlock(); } }

/* a copy of `src` (a fresh media type with the same attributes) */
HRESULT clone_type(IMFMediaType_ *src, IMFMediaType_ **out)
{
    *out = nullptr;
    if (!src) return S_OK;
    if (!tt_probe_com_iface(src, 33, true)) return E_INVALIDARG;
    IMFMediaType_ *t = nullptr;
    HRESULT hr = tt_mf_create_media_type(&t);
    if (hr >= 0) {
        tt::UnwindUndo t_undo(static_cast<tt::IUnknown *>(t), unwind_release_own);
        { tt::AppCall app; hr = src->CopyAllItems(t); }
        t_undo.end();
    }
    if (hr < 0) { if (t) t->Release(); return hr; }
    *out = t;
    return S_OK;
}

/* ---------------------------------------------------------------- stream configuration */
struct PayloadExt { GUID id; WORD data_size; std::vector<BYTE> info; };
static bool copy_payload_ext(const PayloadExt &src, PayloadExt *dst)
{
    dst->id = src.id;
    dst->data_size = src.data_size;
    dst->info.clear();
    if (!src.info.empty()) {
        if (!tt::try_vec_grow(dst->info, src.info.size())) return false;
        dst->info.assign(src.info.begin(), src.info.end());
    }
    return true;
}
static bool copy_payload_exts(const std::vector<PayloadExt> &src, std::vector<PayloadExt> *dst)
{
    dst->clear();
    if (!tt::try_vec_grow(*dst, src.size())) return false;
    for (const PayloadExt &e : src) {
        PayloadExt ce;
        if (!copy_payload_ext(e, &ce)) { dst->clear(); return false; }
        dst->push_back(std::move(ce));
    }
    return true;
}

pthread_mutex_t stream_cfg_live_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<const void *> live_stream_configs;

class StreamConfig final : public Attributes<StreamConfig, IMFASFStreamConfig_> {
    LONG own_refs_ = 1;
    WORD number_ = 0;
    ObjRef<IMFMediaType_> *type_ = nullptr;
    std::vector<PayloadExt> exts_;
public:
    StreamConfig() = default;
    bool publish()
    {
        tt::SysvScopedLock l(stream_cfg_live_lock);
        if (!tt::try_hash_insert_probe(live_stream_configs)) return false;
        live_stream_configs.insert(static_cast<IMFASFStreamConfig_ *>(this));
        return true;
    }
    void unreg()
    {
        tt::SysvScopedLock l(stream_cfg_live_lock);
        live_stream_configs.erase(static_cast<IMFASFStreamConfig_ *>(this));
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<StreamConfig *>(p);
        if (!self || tt_unwind_ending) return;
        self->unreg();
        if (self->type_ || !self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *t = self->type_) {
                self->type_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                t->drop();
            }
            self->drain_attributes();
            retry.end();
        }
        delete self;
    }
    ~StreamConfig()
    {
        unreg();
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(StreamConfig *self) { destroy(self); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    void grab_ref() { AddRef(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFAttributes, &IID_IMFASFStreamConfig });
    }
    HRESULT WINAPI GetStreamType(GUID *type) override
    {
        if (!type) return E_POINTER;
        ObjRef<IMFMediaType_> *t = nullptr;
        {
            tt::CallLock l(&lock_);
            t = type_;
            if (t) t->grab();
        }
        if (!t) return MF_E_NOT_INITIALIZED;
        HRESULT hr = t->ptr->GetGUID(MF_MT_MAJOR_TYPE, type);
        t->drop();
        return hr;
    }
    WORD WINAPI TT_NOSP GetStreamNumber() override { return __atomic_load_n(&number_, __ATOMIC_ACQUIRE); }
    HRESULT WINAPI TT_NOSP SetStreamNumber(WORD n) override
    {
        if (!n || n > MAX_STREAM_NUMBER) return MF_E_INVALIDSTREAMNUMBER;
        __atomic_store_n(&number_, n, __ATOMIC_RELEASE);
        return S_OK;
    }
    HRESULT WINAPI GetMediaType(IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        ObjRef<IMFMediaType_> *t = nullptr;
        {
            tt::CallLock l(&lock_);
            t = type_;
            if (t) t->grab();
        }
        if (!t) return MF_E_NOT_INITIALIZED;
        tt::CallRefs refs;
        IMFMediaType_ *p = nullptr;
        {
            tt::UnwindUndo t_u(t, [](void *x) { if (x && !tt_unwind_ending) static_cast<ObjRef<IMFMediaType_> *>(x)->drop(); });
            p = t->ptr;
            if (!tt::com_addref_safe(p)) { t_u.end(); t->drop(); return E_FAIL; }
            refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<IMFMediaType_ *>(x)); });
            t_u.back();
            t_u.end();
            t->drop();
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(type), p)) return E_POINTER;
        refs.give(p);
        return S_OK;
    }
    HRESULT WINAPI SetMediaType(IMFMediaType_ *type) override
    {
        if (!type) return E_INVALIDARG;
        IMFMediaType_ *copy = nullptr;
        HRESULT hr = clone_type(type, &copy);   /* the caller's type is read outside our lock */
        if (hr < 0) return hr;
        ObjRef<IMFMediaType_> *next = new (std::nothrow) ObjRef<IMFMediaType_>(copy);
        if (!next) { copy->Release(); return E_OUTOFMEMORY; }
        ObjRef<IMFMediaType_> *old;
        { tt::CallLock l(&lock_); old = type_; type_ = next; }
        if (old) old->drop();
        return S_OK;
    }
    HRESULT WINAPI GetPayloadExtensionCount(WORD *n) override
    {
        if (!n) return E_POINTER;
        WORD cnt;
        { tt::CallLock l(&lock_); cnt = (WORD)exts_.size(); }
        return asf_poke_u16(n, cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetPayloadExtension(WORD i, GUID *id, WORD *data_size, BYTE *info, DWORD *info_size) override
    {
        if ((id && !tt_mem_writable(id, sizeof(*id))) ||
            (data_size && !tt_mem_writable(data_size, sizeof(*data_size))))
            return E_POINTER;
        DWORD cap = 0;
        if (info_size && (!tt_mem_writable(info_size, sizeof(*info_size)) || !tt_peek_copy(&cap, info_size, sizeof cap)))
            return E_INVALIDARG;
        PayloadExt e;
        {
            tt::CallLock l(&lock_);
            if (i >= exts_.size()) return MF_E_INVALIDINDEX;
            if (!copy_payload_ext(exts_[i], &e)) return E_OUTOFMEMORY;
        }
        DWORD need = (DWORD)e.info.size();
        if (info_size && info && cap >= need && need && !tt_mem_writable(info, need))
            return E_INVALIDARG;
        if (id && !tt_poke_copy(id, &e.id, sizeof e.id)) return E_POINTER;
        if (data_size && !asf_poke_u16(data_size, e.data_size)) return E_POINTER;
        if (!info_size) return S_OK;
        if (!info) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(info_size), need) ? S_OK : E_INVALIDARG;
        if (cap < need) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(info_size), need) ? MF_E_BUFFERTOOSMALL : E_INVALIDARG;
        if (need && !tt_poke_copy(info, e.info.data(), need)) return E_INVALIDARG;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(info_size), need) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI AddPayloadExtension(GUID id, WORD data_size, BYTE *info, DWORD info_size) override
    {
        if (info_size > 0xFFFF || (info_size && (!info || !tt_mem_readable(info, info_size)))) return E_INVALIDARG;
        PayloadExt e{ id, data_size, {} };
        if (info_size) {
            if (!tt::try_vec_grow(e.info, info_size)) return E_OUTOFMEMORY;
            e.info.resize(info_size);
            if (!tt_peek_copy(e.info.data(), info, info_size)) return E_INVALIDARG;
        }
        tt::CallLock l(&lock_);
        if (exts_.size() >= 0xFFFF) return E_INVALIDARG;
        if (!tt::try_vec_grow(exts_, exts_.size() + 1)) return E_OUTOFMEMORY;
        exts_.push_back(std::move(e));
        return S_OK;
    }
    HRESULT WINAPI RemoveAllPayloadExtensions() override { tt::CallLock l(&lock_); exts_.clear(); return S_OK; }
    HRESULT WINAPI TT_NOSP Clone(IMFASFStreamConfig_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        StreamConfig *c = clone();
        return tt::com_publish_owned(out, static_cast<IMFASFStreamConfig_ *>(c), c);
    }
    WINAPI __attribute__((noinline)) StreamConfig *clone()
    {
        StreamConfig *c = new (std::nothrow) StreamConfig;
        if (!c) return nullptr;
        ObjRef<IMFMediaType_> *t = nullptr;
        bool ok = true;
        {
            tt::CallLock l(&lock_);
            if (!tt::try_vec_grow(c->items_, items_.size()) || !copy_payload_exts(exts_, &c->exts_)) {
                ok = false;
            } else {
                for (const auto &it : items_) {
                    tt_mfattr::Value cv;
                    if (!tt_mfattr::copy_value(it.second, &cv)) { ok = false; break; }
                    c->items_.emplace_back(it.first, std::move(cv));
                }
            }
            if (ok) {
                c->number_ = __atomic_load_n(&number_, __ATOMIC_ACQUIRE);
                t = type_;
                if (t) t->grab();
            }
        }
        if (t) {
            IMFMediaType_ *ct = nullptr;
            if (clone_type(t->ptr, &ct) < 0) {
                ok = false;
            } else {
                c->type_ = new (std::nothrow) ObjRef<IMFMediaType_>(ct);
                if (!c->type_) { ct->Release(); ok = false; }
            }
            t->drop();
        }
        if (!ok || !c->publish()) { c->Release(); return nullptr; }
        return c;
    }
    /* snapshot for the header writer and the mux */
    bool snapshot(WORD *number, IMFMediaType_ **type, std::vector<PayloadExt> *exts)
    {
        ObjRef<IMFMediaType_> *t = nullptr;
        bool ok = true;
        {
            tt::CallLock l(&lock_);
            *number = __atomic_load_n(&number_, __ATOMIC_ACQUIRE);
            if (exts && !copy_payload_exts(exts_, exts)) {
                ok = false;
            } else {
                t = type_;
                if (t) t->grab();
            }
        }
        if (!ok) {
            *type = nullptr;
            return false;
        }
        if (t) {
            t->ptr->AddRef();
            *type = t->ptr;
            t->drop();
        } else {
            *type = nullptr;
        }
        return true;
    }
    void set_number_unchecked(WORD n) { __atomic_store_n(&number_, n, __ATOMIC_RELEASE); }
    void set_type_owned(IMFMediaType_ *t)
    {
        ObjRef<IMFMediaType_> *next = t ? new (std::nothrow) ObjRef<IMFMediaType_>(t) : nullptr;
        if (t && !next) { t->Release(); return; }
        ObjRef<IMFMediaType_> *old;
        { tt::CallLock l(&lock_); old = type_; type_ = next; }
        if (old) old->drop();
    }
    bool add_ext(PayloadExt e)
    {
        tt::CallLock l(&lock_);
        if (!tt::try_vec_grow(exts_, exts_.size() + 1)) return false;
        exts_.push_back(std::move(e));
        return true;
    }
};

StreamConfig *acquire_own_stream_config(IMFASFStreamConfig_ *p)
{
    if (!p) return nullptr;
    tt::SysvScopedLock l(stream_cfg_live_lock);
    if (!live_stream_configs.count(p)) return nullptr;
    StreamConfig *c = static_cast<StreamConfig *>(p);
    return c->try_addref() ? c : nullptr;
}

/* our copy of any IMFASFStreamConfig (ours: Clone; a program's: read through its interface, unlocked) */
HRESULT copy_stream_config(IMFASFStreamConfig_ *src, StreamConfig **out)
{
    *out = nullptr;
    if (!src) return E_INVALIDARG;
    if (StreamConfig *ours = acquire_own_stream_config(src)) {
        StreamConfig *clone = ours->clone();
        ours->Release();
        if (!clone) return E_OUTOFMEMORY;
        *out = clone;
        return S_OK;
    }
    if (!tt_probe_com_iface(src, 40, true)) return E_INVALIDARG;
    StreamConfig *c = new (std::nothrow) StreamConfig;
    if (!c) return E_OUTOFMEMORY;
    tt::UnwindUndo c_undo(static_cast<tt::IUnknown *>(c), unwind_release_own);
    HRESULT hr;
    { tt::AppCall app; hr = src->CopyAllItems(c); }
    WORD snum;
    { tt::AppCall app; snum = src->GetStreamNumber(); }
    c->set_number_unchecked(snum);
    IMFMediaType_ *t = nullptr;
    HRESULT ghr = E_FAIL;
    if (hr >= 0) { tt::AppCall app; ghr = src->GetMediaType(&t); }
    if (hr >= 0 && ghr >= 0 && t) {
        tt::UnwindUndo t_undo(static_cast<tt::IUnknown *>(t), unwind_release_guest);
        hr = c->SetMediaType(t);
        t_undo.end();
        tt::com_release_safe(t);
    }
    WORD n = 0;
    HRESULT chr = E_FAIL;
    if (hr >= 0) { tt::AppCall app; chr = src->GetPayloadExtensionCount(&n); }
    if (hr >= 0 && chr < 0) n = 0;
    for (WORD i = 0; i < n && hr >= 0; i++) {
        PayloadExt e = {};
        DWORD cb = 0;
        { tt::AppCall app; hr = src->GetPayloadExtension(i, &e.id, &e.data_size, nullptr, &cb); }
        if (hr >= 0 && cb > 0xFFFF) hr = E_INVALIDARG;
        if (hr >= 0 && cb) {
            DWORD alloc_cb = cb;
            BYTE *gbuf = (BYTE *)tt_heap_alloc(alloc_cb, false);
            if (!gbuf) { hr = E_OUTOFMEMORY; break; }
            tt::UnwindUndo gbuf_undo(gbuf, tt_heap_free, false);
            { tt::AppCall app; hr = src->GetPayloadExtension(i, &e.id, &e.data_size, gbuf, &cb); }
            if (hr >= 0) {
                DWORD copy_cb = cb <= alloc_cb ? cb : alloc_cb;
                if (copy_cb) {
                    if (!tt::try_vec_grow(e.info, copy_cb)) hr = E_OUTOFMEMORY;
                    else {
                        e.info.resize(copy_cb);
                        if (!tt_peek_copy(e.info.data(), gbuf, copy_cb)) { e.info.clear(); hr = E_INVALIDARG; }
                    }
                }
            }
            gbuf_undo.end();
            tt_heap_free(gbuf);
        }
        if (hr >= 0 && !c->add_ext(std::move(e))) hr = E_OUTOFMEMORY;
    }
    if (hr < 0) { c_undo.end(); c->Release(); return hr; }
    if (!c->publish()) { c_undo.end(); c->Release(); return E_OUTOFMEMORY; }
    c_undo.end();
    *out = c;
    return S_OK;
}

/* ---------------------------------------------------------------- mutual exclusion / prioritization */
class MutualExclusion final : public tt::Com<MutualExclusion, IMFASFMutualExclusion_> {
    AsfLock lock_;
    GUID type_ = {};
    std::vector<std::vector<WORD>> records_;
public:
    void grab_ref() { tt::Com<MutualExclusion, IMFASFMutualExclusion_>::AddRef(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFASFMutualExclusion }); }
    HRESULT WINAPI TT_NOSP GetType(GUID *t) override
    {
        if (!t) return E_POINTER;
        GUID g;
        { AsfGuard l(lock_); g = type_; }
        return tt_poke_copy(t, &g, sizeof g) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP SetType(const GUID &t) override
    {
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(t), &g)) return E_POINTER;
        AsfGuard l(lock_);
        type_ = g;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetRecordCount(DWORD *n) override
    {
        if (!n) return E_POINTER;
        DWORD cnt;
        { AsfGuard l(lock_); cnt = (DWORD)records_.size(); }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetStreamsForRecord(DWORD rec, WORD *nums, DWORD *n) override
    {
        if (!n) return E_POINTER;
        DWORD cap = 0;
        if (!tt_mem_writable(n, sizeof(*n)) || !tt_peek_copy(&cap, n, sizeof cap)) return E_POINTER;
        std::vector<WORD> r;
        {
            AsfGuard l(lock_);
            if (rec >= records_.size()) return MF_E_INVALIDINDEX;
            if (!tt::try_vec_grow(r, records_[rec].size())) return E_OUTOFMEMORY;
            r = records_[rec];
        }
        DWORD need = (DWORD)r.size();
        if (!nums || cap < need) {
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), need)) return E_POINTER;
            return nums ? MF_E_BUFFERTOOSMALL : S_OK;
        }
        if (need && !tt_poke_copy(nums, r.data(), need * sizeof(WORD))) return E_INVALIDARG;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), need)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI AddStreamForRecord(DWORD rec, WORD num) override
    {
        if (!num || num > MAX_STREAM_NUMBER) return MF_E_INVALIDSTREAMNUMBER;
        AsfGuard l(lock_);
        if (rec >= records_.size()) return MF_E_INVALIDINDEX;
        for (WORD w : records_[rec]) if (w == num) return S_OK;
        if (!tt::try_vec_grow(records_[rec], records_[rec].size() + 1u)) return E_OUTOFMEMORY;
        records_[rec].push_back(num);
        return S_OK;
    }
    HRESULT WINAPI RemoveStreamFromRecord(DWORD rec, WORD num) override
    {
        AsfGuard l(lock_);
        if (rec >= records_.size()) return MF_E_INVALIDINDEX;
        std::vector<WORD> &r = records_[rec];
        for (size_t i = 0; i < r.size(); i++) if (r[i] == num) { r.erase(r.begin() + (long)i); return S_OK; }
        return MF_E_INVALIDSTREAMNUMBER;
    }
    HRESULT WINAPI RemoveRecord(DWORD rec) override
    {
        AsfGuard l(lock_);
        if (rec >= records_.size()) return MF_E_INVALIDINDEX;
        records_.erase(records_.begin() + (long)rec);
        return S_OK;
    }
    HRESULT WINAPI AddRecord(DWORD *rec) override
    {
        if (!rec || !tt_mem_writable(rec, sizeof(*rec))) return E_POINTER;
        DWORD idx;
        {
            AsfGuard l(lock_);
            if (!tt::try_vec_grow(records_, records_.size() + 1u)) return E_OUTOFMEMORY;
            records_.emplace_back();
            idx = (DWORD)records_.size() - 1;
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(rec), idx)) return E_POINTER;
        return S_OK;
    }
    WINAPI __attribute__((noinline)) MutualExclusion *clone_me()
    {
        MutualExclusion *c = new (std::nothrow) MutualExclusion;
        if (!c) return nullptr;
        bool ok = true;
        {
            AsfGuard l(lock_);
            c->type_ = type_;
            if (!tt::try_vec_grow(c->records_, records_.size())) {
                ok = false;
            } else {
                for (const auto &r : records_) {
                    std::vector<WORD> cr;
                    if (!tt::try_vec_grow(cr, r.size())) { ok = false; break; }
                    cr = r;
                    c->records_.push_back(std::move(cr));
                }
            }
        }
        if (!ok) { c->Release(); return nullptr; }
        return c;
    }
    HRESULT WINAPI TT_NOSP Clone(IMFASFMutualExclusion_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        MutualExclusion *c = clone_me();
        return tt::com_publish_owned(out, static_cast<IMFASFMutualExclusion_ *>(c), c);
    }
};

class StreamPrioritization final : public tt::Com<StreamPrioritization, IMFASFStreamPrioritization_> {
    AsfLock lock_;
    std::vector<std::pair<WORD, WORD>> streams_;
public:
    void grab_ref() { tt::Com<StreamPrioritization, IMFASFStreamPrioritization_>::AddRef(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFASFStreamPrioritization }); }
    HRESULT WINAPI TT_NOSP GetStreamCount(DWORD *n) override
    {
        if (!n) return E_POINTER;
        DWORD cnt;
        { AsfGuard l(lock_); cnt = (DWORD)streams_.size(); }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetStream(DWORD i, WORD *num, WORD *flags) override
    {
        if (!asf_mem_writable_ms(num, sizeof(*num)) || (flags && !asf_mem_writable_ms(flags, sizeof(*flags))))
            return E_POINTER;
        WORD sn = 0, fl = 0;
        {
            AsfGuard l(lock_);
            if (i >= streams_.size()) return MF_E_INVALIDINDEX;
            sn = streams_[i].first;
            fl = streams_[i].second;
        }
        if (!asf_poke_u16(num, sn)) return E_POINTER;
        if (flags && !asf_poke_u16(flags, fl)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI AddStream(WORD num, WORD flags) override
    {
        if (!num || num > MAX_STREAM_NUMBER) return MF_E_INVALIDSTREAMNUMBER;
        AsfGuard l(lock_);
        if (!tt::try_vec_grow(streams_, streams_.size() + 1u)) return E_OUTOFMEMORY;
        streams_.emplace_back(num, flags);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP RemoveStream(DWORD i) override
    {
        AsfGuard l(lock_);
        if (i >= streams_.size()) return MF_E_INVALIDINDEX;
        for (size_t k = i; k + 1 < streams_.size(); k++) streams_[k] = streams_[k + 1];
        streams_.pop_back();
        return S_OK;
    }
    WINAPI __attribute__((noinline)) StreamPrioritization *clone_me()
    {
        StreamPrioritization *c = new (std::nothrow) StreamPrioritization;
        if (!c) return nullptr;
        bool ok = true;
        {
            AsfGuard l(lock_);
            if (!tt::try_vec_grow(c->streams_, streams_.size())) ok = false;
            else c->streams_ = streams_;
        }
        if (!ok) { c->Release(); return nullptr; }
        return c;
    }
    HRESULT WINAPI TT_NOSP Clone(IMFASFStreamPrioritization_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        StreamPrioritization *c = clone_me();
        return tt::com_publish_owned(out, static_cast<IMFASFStreamPrioritization_ *>(c), c);
    }
};

/* our copies of a program's mutual exclusion / prioritization (read through the interface, unlocked) */
HRESULT copy_mutex(IMFASFMutualExclusion_ *src, MutualExclusion **out)
{
    *out = nullptr;
    if (!src || !tt_probe_com_iface(src, 7, true)) return E_INVALIDARG;
    MutualExclusion *m = new (std::nothrow) MutualExclusion;
    if (!m) return E_OUTOFMEMORY;
    tt::UnwindUndo m_undo(static_cast<tt::IUnknown *>(m), unwind_release_own);
    GUID t = {};
    DWORD n = 0;
    HRESULT hr;
    { tt::AppCall app; hr = src->GetType(&t); }
    if (hr >= 0) hr = m->SetType(t);
    if (hr >= 0) { tt::AppCall app; hr = src->GetRecordCount(&n); }
    for (DWORD r = 0; r < n && hr >= 0; r++) {
        DWORD rec, cnt = 0;
        hr = m->AddRecord(&rec);
        if (hr >= 0) { tt::AppCall app; hr = src->GetStreamsForRecord(r, nullptr, &cnt); }
        if (hr >= 0 && cnt > MAX_STREAM_NUMBER) hr = E_INVALIDARG;
        WORD nums[MAX_STREAM_NUMBER];
        if (hr >= 0 && cnt) { tt::AppCall app; hr = src->GetStreamsForRecord(r, nums, &cnt); }
        for (DWORD i = 0; i < cnt && i < MAX_STREAM_NUMBER && hr >= 0; i++) hr = m->AddStreamForRecord(rec, nums[i]);
    }
    if (hr < 0) { m_undo.end(); m->Release(); return hr; }
    m_undo.end();
    *out = m;
    return S_OK;
}
HRESULT copy_prio(IMFASFStreamPrioritization_ *src, StreamPrioritization **out)
{
    *out = nullptr;
    if (!src || !tt_probe_com_iface(src, 5, true)) return E_INVALIDARG;
    StreamPrioritization *p = new (std::nothrow) StreamPrioritization;
    if (!p) return E_OUTOFMEMORY;
    tt::UnwindUndo p_undo(static_cast<tt::IUnknown *>(p), unwind_release_own);
    DWORD n = 0;
    HRESULT hr;
    { tt::AppCall app; hr = src->GetStreamCount(&n); }
    if (hr >= 0 && n > 0xFFFF) hr = E_INVALIDARG;
    for (DWORD i = 0; i < n && hr >= 0; i++) {
        WORD num = 0, flags = 0;
        { tt::AppCall app; hr = src->GetStream(i, &num, &flags); }
        if (hr >= 0) hr = p->AddStream(num, flags);
    }
    if (hr < 0) { p_undo.end(); p->Release(); return hr; }
    p_undo.end();
    *out = p;
    return S_OK;
}

/* ---------------------------------------------------------------- profile */
class Profile final : public Attributes<Profile, IMFASFProfile_> {
    std::vector<StreamConfig *> streams_;
    std::vector<MutualExclusion *> mutexes_;
    StreamPrioritization *prio_ = nullptr;
public:
    void grab_ref() { AddRef(); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Profile *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->streams_.empty() || !self->mutexes_.empty() || self->prio_ || !self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->streams_.empty()) {
                StreamConfig *s = self->streams_.back();
                self->streams_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                s->Release();
            }
            while (!self->mutexes_.empty()) {
                MutualExclusion *m = self->mutexes_.back();
                self->mutexes_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                m->Release();
            }
            if (auto *pr = self->prio_) {
                self->prio_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                pr->Release();
            }
            self->drain_attributes();
            retry.end();
        }
        delete self;
    }
    ~Profile() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes, &IID_IMFASFProfile }); }
    HRESULT WINAPI GetStreamCount(DWORD *n) override
    {
        if (!n) return E_POINTER;
        DWORD cnt;
        { tt::CallLock l(&lock_); cnt = (DWORD)streams_.size(); }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetStream(DWORD i, WORD *num, IMFASFStreamConfig_ **out) override
    {
        if (!num && !out) return E_POINTER;
        if (num && !asf_mem_writable_ms(num, sizeof(*num))) return E_POINTER;
        if (out && !tt::com_clear(out)) return E_POINTER;
        WORD sn = 0;
        StreamConfig *sc = nullptr;
        {
            tt::CallLock l(&lock_);
            if (i >= streams_.size()) return MF_E_INVALIDINDEX;
            if (num) sn = streams_[i]->GetStreamNumber();
            if (out) { sc = streams_[i]; sc->grab_ref(); }
        }
        if (num && !asf_poke_u16(num, sn)) { if (sc) sc->Release(); return E_POINTER; }
        if (out) return tt::com_publish_owned(out, static_cast<IMFASFStreamConfig_ *>(sc), sc);
        return S_OK;
    }
    HRESULT WINAPI GetStreamByNumber(WORD num, IMFASFStreamConfig_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        StreamConfig *sc = nullptr;
        {
            tt::CallLock l(&lock_);
            for (StreamConfig *s : streams_) if (s->GetStreamNumber() == num) { sc = s; sc->grab_ref(); break; }
        }
        if (!sc) return MF_E_INVALIDSTREAMNUMBER;
        return tt::com_publish_owned(out, static_cast<IMFASFStreamConfig_ *>(sc), sc);
    }
    HRESULT WINAPI SetStream(IMFASFStreamConfig_ *cfg) override
    {
        StreamConfig *c = nullptr;
        HRESULT hr = copy_stream_config(cfg, &c);
        if (hr < 0) return hr;
        return add_stream(c);
    }
    /* takes `c`; replaces the stream of the same number */
    HRESULT add_stream(StreamConfig *c)
    {
        WORD num = c->GetStreamNumber();
        if (!num || num > MAX_STREAM_NUMBER) { c->Release(); return MF_E_INVALIDSTREAMNUMBER; }
        StreamConfig *old = nullptr;
        bool oom = false;
        {
            tt::CallLock l(&lock_);
            for (StreamConfig *&s : streams_) if (s->GetStreamNumber() == num) { old = s; s = c; break; }
            if (!old) {
                if (!tt::try_vec_grow(streams_, streams_.size() + 1)) oom = true;
                else streams_.push_back(c);
            }
        }
        if (oom) { c->Release(); return E_OUTOFMEMORY; }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI RemoveStream(WORD num) override
    {
        StreamConfig *gone = nullptr;
        {
            tt::CallLock l(&lock_);
            for (size_t i = 0; i < streams_.size(); i++)
                if (streams_[i]->GetStreamNumber() == num) { gone = streams_[i]; streams_.erase(streams_.begin() + (long)i); break; }
        }
        if (!gone) return MF_E_INVALIDSTREAMNUMBER;
        gone->Release();
        return S_OK;
    }
    HRESULT WINAPI CreateStream(IMFMediaType_ *type, IMFASFStreamConfig_ **out) override
    {
        if (!tt::com_clear(out) || !type) return E_POINTER;
        StreamConfig *c = new (std::nothrow) StreamConfig;
        if (!c) return E_OUTOFMEMORY;
        tt::UnwindUndo c_undo(static_cast<tt::IUnknown *>(c), unwind_release_own);
        HRESULT hr = c->SetMediaType(type);
        c_undo.end();
        if (hr < 0) { c->Release(); return hr; }
        if (!c->publish()) { c->Release(); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(out, static_cast<IMFASFStreamConfig_ *>(c), c);
    }
    HRESULT WINAPI GetMutualExclusionCount(DWORD *n) override
    {
        if (!n) return E_POINTER;
        DWORD cnt;
        { tt::CallLock l(&lock_); cnt = (DWORD)mutexes_.size(); }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetMutualExclusion(DWORD i, IMFASFMutualExclusion_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        MutualExclusion *me = nullptr;
        {
            tt::CallLock l(&lock_);
            if (i >= mutexes_.size()) return MF_E_INVALIDINDEX;
            me = mutexes_[i];
            me->grab_ref();
        }
        return tt::com_publish_owned(out, static_cast<IMFASFMutualExclusion_ *>(me), me);
    }
    HRESULT WINAPI AddMutualExclusion(IMFASFMutualExclusion_ *m) override
    {
        MutualExclusion *c = nullptr;
        HRESULT hr = copy_mutex(m, &c);
        if (hr < 0) return hr;
        bool oom = false;
        {
            tt::CallLock l(&lock_);
            if (!tt::try_vec_grow(mutexes_, mutexes_.size() + 1)) oom = true;
            else mutexes_.push_back(c);
        }
        if (oom) { c->Release(); return E_OUTOFMEMORY; }
        return S_OK;
    }
    HRESULT WINAPI RemoveMutualExclusion(DWORD i) override
    {
        MutualExclusion *gone;
        {
            tt::CallLock l(&lock_);
            if (i >= mutexes_.size()) return MF_E_INVALIDINDEX;
            gone = mutexes_[i];
            mutexes_.erase(mutexes_.begin() + (long)i);
        }
        gone->Release();
        return S_OK;
    }
    HRESULT WINAPI CreateMutualExclusion(IMFASFMutualExclusion_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return tt::com_publish_owned(out, new (std::nothrow) MutualExclusion);
    }
    HRESULT WINAPI GetStreamPrioritization(IMFASFStreamPrioritization_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        StreamPrioritization *p = nullptr;
        {
            tt::CallLock l(&lock_);
            p = prio_;
            if (p) p->grab_ref();
        }
        if (!p) return MF_E_NOT_FOUND;
        return tt::com_publish_owned(out, static_cast<IMFASFStreamPrioritization_ *>(p), p);
    }
    HRESULT WINAPI AddStreamPrioritization(IMFASFStreamPrioritization_ *p) override
    {
        StreamPrioritization *c = nullptr;
        HRESULT hr = copy_prio(p, &c);
        if (hr < 0) return hr;
        StreamPrioritization *old;
        { tt::CallLock l(&lock_); old = prio_; prio_ = c; }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI RemoveStreamPrioritization() override
    {
        StreamPrioritization *old;
        { tt::CallLock l(&lock_); old = prio_; prio_ = nullptr; }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI CreateStreamPrioritization(IMFASFStreamPrioritization_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return tt::com_publish_owned(out, new (std::nothrow) StreamPrioritization);
    }
    HRESULT WINAPI TT_NOSP Clone(IMFASFProfile_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        Profile *p = clone();
        return tt::com_publish_owned(out, static_cast<IMFASFProfile_ *>(p), p);
    }
    WINAPI __attribute__((noinline)) Profile *clone()
    {
        Profile *p = new (std::nothrow) Profile;
        if (!p) return nullptr;
        std::vector<StreamConfig *> snap_streams;
        std::vector<MutualExclusion *> snap_mutexes;
        StreamPrioritization *snap_prio = nullptr;
        bool ok = true;
        {
            tt::CallLock l(&lock_);
            if (!tt::try_vec_grow(p->items_, items_.size()) ||
                !tt::try_vec_grow(snap_streams, streams_.size()) ||
                !tt::try_vec_grow(snap_mutexes, mutexes_.size()) ||
                !tt::try_vec_grow(p->streams_, streams_.size()) ||
                !tt::try_vec_grow(p->mutexes_, mutexes_.size())) {
                ok = false;
            } else {
                for (const auto &it : items_) {
                    tt_mfattr::Value cv;
                    if (!tt_mfattr::copy_value(it.second, &cv)) { ok = false; break; }
                    p->items_.emplace_back(it.first, std::move(cv));
                }
            }
            if (ok) {
                snap_streams = streams_;
                for (StreamConfig *s : snap_streams) s->grab_ref();
                snap_mutexes = mutexes_;
                for (MutualExclusion *m : snap_mutexes) m->grab_ref();
                snap_prio = prio_;
                if (snap_prio) snap_prio->grab_ref();
            }
        }
        for (StreamConfig *s : snap_streams) {
            if (ok) {
                StreamConfig *c = s->clone();
                if (!c) ok = false;
                else p->streams_.push_back(c);
            }
            s->Release();
        }
        for (MutualExclusion *m : snap_mutexes) {
            if (ok) {
                MutualExclusion *c = m->clone_me();
                if (!c) ok = false;
                else p->mutexes_.push_back(c);
            }
            m->Release();
        }
        if (snap_prio) {
            if (ok) {
                p->prio_ = snap_prio->clone_me();
                if (!p->prio_) ok = false;
            }
            snap_prio->Release();
        }
        if (!ok) { p->Release(); return nullptr; }
        return p;
    }
    /* the streams, each AddRef'd */
    bool streams(std::vector<StreamConfig *> &out)
    {
        out.clear();
        tt::CallLock l(&lock_);
        if (!tt::try_vec_grow(out, streams_.size())) return false;
        out = streams_;
        for (StreamConfig *s : out) s->grab_ref();
        return true;
    }
};
void release_all(std::vector<StreamConfig *> &v) { for (StreamConfig *s : v) s->Release(); v.clear(); }

/* our copy of any IMFASFProfile (read through the interface outside our locks) */
HRESULT copy_profile(IMFASFProfile_ *src, Profile **out)
{
    *out = nullptr;
    if (!src || !tt_probe_com_iface(src, 45, true)) return E_INVALIDARG;
    Profile *p = new (std::nothrow) Profile;
    if (!p) return E_OUTOFMEMORY;
    tt::UnwindUndo p_undo(static_cast<tt::IUnknown *>(p), unwind_release_own);
    HRESULT hr;
    { tt::AppCall app; hr = src->CopyAllItems(p); }
    DWORD n = 0;
    if (hr >= 0) { tt::AppCall app; hr = src->GetStreamCount(&n); }
    if (hr >= 0 && n > MAX_STREAM_NUMBER) hr = E_INVALIDARG;
    for (DWORD i = 0; i < n && hr >= 0; i++) {
        IMFASFStreamConfig_ *s = nullptr;
        { tt::AppCall app; hr = src->GetStream(i, nullptr, &s); }
        if (hr < 0) s = nullptr;
        else if (!s) hr = E_UNEXPECTED_;
        if (hr >= 0) {
            tt::UnwindUndo s_undo(static_cast<tt::IUnknown *>(s), unwind_release_guest);
            hr = p->SetStream(s);
            s_undo.end();
        }
        tt::com_release_safe(s);
    }
    HRESULT mhr = E_FAIL;
    if (hr >= 0) { tt::AppCall app; mhr = src->GetMutualExclusionCount(&n); }
    if (hr >= 0 && mhr >= 0) {
        for (DWORD i = 0; i < n && i < 1024 && hr >= 0; i++) {
            IMFASFMutualExclusion_ *m = nullptr;
            { tt::AppCall app; hr = src->GetMutualExclusion(i, &m); }
            if (hr < 0) m = nullptr;
            if (hr >= 0 && m) {
                tt::UnwindUndo m_undo(static_cast<tt::IUnknown *>(m), unwind_release_guest);
                hr = p->AddMutualExclusion(m);
                m_undo.end();
            }
            tt::com_release_safe(m);
        }
    }
    IMFASFStreamPrioritization_ *prio = nullptr;
    HRESULT phr = E_FAIL;
    if (hr >= 0) { tt::AppCall app; phr = src->GetStreamPrioritization(&prio); }
    if (hr >= 0 && phr >= 0 && prio) {
        tt::UnwindUndo prio_undo(static_cast<tt::IUnknown *>(prio), unwind_release_guest);
        hr = p->AddStreamPrioritization(prio);
        prio_undo.end();
        tt::com_release_safe(prio);
    }
    if (hr < 0) { p_undo.end(); p->Release(); return hr; }
    p_undo.end();
    *out = p;
    return S_OK;
}
}   /* namespace */

/* ================================================================== stream properties <-> media types */

namespace {
const GUID subtype_base_asf = { 0, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
bool is_fourcc_subtype(const GUID &g) { return !memcmp(&g.d2, &subtype_base_asf.d2, sizeof(GUID) - 4); }
GUID fourcc_subtype(DWORD code) { GUID g = subtype_base_asf; g.d1 = code; return g; }

#pragma pack(push, 1)
struct BIH_asf { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG biXPelsPerMeter, biYPelsPerMeter; DWORD biClrUsed, biClrImportant; };
#pragma pack(pop)
static_assert(sizeof(BIH_asf) == 40, "BITMAPINFOHEADER");

/* the ASF stream type and type-specific data of a media type */
HRESULT type_specific_from_media_type(IMFMediaType_ *t, GUID *stream_type, std::vector<uint8_t> *data)
{
    GUID major = {}, sub = {};
    if (t->GetGUID(MF_MT_MAJOR_TYPE, &major) < 0) return MF_E_INVALIDMEDIATYPE;
    t->GetGUID(MF_MT_SUBTYPE, &sub);
    data->clear();
    if (guid_eq(major, MFMediaType_Audio)) {
        static void *to_wfx_s;
        const wfx_from_type_t to_wfx = (wfx_from_type_t)tt_cached_builtin(&to_wfx_s, "mfplat", "MFCreateWaveFormatExFromMFMediaType");
        if (!to_wfx) return E_FAIL;
        void *wfx = nullptr;
        UINT size = 0;
        HRESULT hr = to_wfx(t, &wfx, &size, 0);
        if (hr < 0) return hr;
        if (!wfx || size < 18 || size > 0xFFFF) { if (wfx) tt_CoTaskMemFree(wfx); return MF_E_INVALIDMEDIATYPE; }
        if (!tt::try_vec_grow(*data, size)) { tt_CoTaskMemFree(wfx); return E_OUTOFMEMORY; }
        data->assign((uint8_t *)wfx, (uint8_t *)wfx + size);
        tt_CoTaskMemFree(wfx);
        *stream_type = ASF_Audio_Media;
        return S_OK;
    }
    UINT extra_size = 0;
    std::vector<uint8_t> extra;
    if (t->GetBlobSize(MF_MT_USER_DATA, &extra_size) >= 0 && extra_size) {
        if (extra_size > 0xFFFF - 40) return MF_E_INVALIDMEDIATYPE;
        if (!tt::try_vec_grow(extra, extra_size)) return E_OUTOFMEMORY;
        extra.resize(extra_size);
        if (t->GetBlob(MF_MT_USER_DATA, extra.data(), extra_size, &extra_size) < 0) return MF_E_INVALIDMEDIATYPE;
        extra.resize(extra_size);
    }
    Out o;
    if (guid_eq(major, MFMediaType_Video)) {
        ULONGLONG fs = 0;
        t->GetUINT64(MF_MT_FRAME_SIZE, &fs);
        DWORD w = (DWORD)(fs >> 32), h = (DWORD)fs;
        BIH_asf bih = {};
        bih.biSize = (DWORD)(40 + extra.size());
        bih.biWidth = (LONG)w; bih.biHeight = (LONG)h; bih.biPlanes = 1; bih.biBitCount = 24;
        DWORD code = is_fourcc_subtype(sub) ? sub.d1 : 0;
        if (code == 22 || code == 21) { bih.biCompression = 0; bih.biBitCount = 32; }        /* RGB32 / ARGB32 */
        else if (code == 20) { bih.biCompression = 0; bih.biBitCount = 24; }                 /* RGB24 */
        else if (code == 24 || code == 23) { bih.biCompression = code == 23 ? 3 : 0; bih.biBitCount = 16; }   /* RGB555 / RGB565 */
        else bih.biCompression = code;
        UINT sample_size = 0;
        if (t->GetUINT32(MF_MT_SAMPLE_SIZE, &sample_size) >= 0) bih.biSizeImage = sample_size;
        o.u32(w); o.u32(h); o.u8(2); o.u16((uint16_t)(40 + extra.size()));
        o.bytes(&bih, sizeof bih);
        o.bytes(extra.data(), extra.size());
        *stream_type = ASF_Video_Media;
    } else {   /* binary media: major/subtype, sample traits, format type, format data */
        UINT fixed = 0, indep = 0, sample_size = 0;
        t->GetUINT32(MF_MT_FIXED_SIZE_SAMPLES, &fixed);
        t->GetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, &indep);
        t->GetUINT32(MF_MT_SAMPLE_SIZE, &sample_size);
        GUID format = {};
        t->GetGUID(MF_MT_AM_FORMAT_TYPE, &format);
        o.guid(major); o.guid(sub); o.u32(fixed); o.u32(indep ? 0 : 1); o.u32(sample_size); o.guid(format);
        o.u32((uint32_t)extra.size()); o.bytes(extra.data(), extra.size());
        *stream_type = ASF_Binary_Media;
    }
    if (!o.ok) return E_OUTOFMEMORY;
    *data = std::move(o.v);
    return S_OK;
}

/* the media type of an ASF stream's type and type-specific data */
HRESULT media_type_from_type_specific(const GUID &stream_type, const uint8_t *p, size_t n, IMFMediaType_ **out)
{
    *out = nullptr;
    IMFMediaType_ *t = nullptr;
    HRESULT hr = tt_mf_create_media_type(&t);
    if (hr < 0) return hr;
    tt::ByteReader r(p, n);
    if (guid_eq(stream_type, ASF_Audio_Media)) {
        static void *from_wfx_s;
        const type_from_wfx_t from_wfx = (type_from_wfx_t)tt_cached_builtin(&from_wfx_s, "mfplat", "MFInitMediaTypeFromWaveFormatEx");
        uint16_t cb_size = 0;
        if (n < 18 || !from_wfx) hr = MF_E_ASF_INVALIDDATA_;
        else {
            memcpy(&cb_size, p + 16, 2);
            size_t used = (size_t)18 + cb_size <= n ? (size_t)18 + cb_size : n;   /* a cbSize past the data is clipped */
            std::vector<uint8_t> wfx(p, p + used);
            if (used < (size_t)18 + cb_size) { uint16_t fixed = (uint16_t)(used - 18); memcpy(wfx.data() + 16, &fixed, 2); }
            hr = from_wfx(t, wfx.data(), (UINT)used);
        }
    } else if (guid_eq(stream_type, ASF_Video_Media)) {
        uint32_t w = 0, h = 0; uint8_t flags = 0; uint16_t fmt_size = 0;
        BIH_asf bih = {};
        if (!r.read_u32(&w) || !r.read_u32(&h) || !r.read_u8(&flags) || !r.read_u16(&fmt_size) || fmt_size < 40 ||
            !r.has(fmt_size) || !r.read_bytes(&bih, sizeof bih))
            hr = MF_E_ASF_INVALIDDATA_;
        else {
            GUID sub;
            bool compressed = bih.biCompression != 0 && bih.biCompression != 3;
            if (bih.biCompression == 0) sub = fourcc_subtype(bih.biBitCount == 32 ? 22 : bih.biBitCount == 16 ? 24 : 20);
            else if (bih.biCompression == 3) sub = fourcc_subtype(23);
            else sub = fourcc_subtype(bih.biCompression);
            hr = t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
            if (hr >= 0) hr = t->SetGUID(MF_MT_SUBTYPE, sub);
            if (hr >= 0) hr = t->SetUINT64(MF_MT_FRAME_SIZE, ((ULONGLONG)w << 32) | h);
            if (hr >= 0) hr = t->SetUINT32(MF_MT_COMPRESSED, compressed);
            if (hr >= 0 && !compressed) hr = t->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
            if (hr >= 0 && bih.biSizeImage) hr = t->SetUINT32(MF_MT_SAMPLE_SIZE, bih.biSizeImage);
            size_t extra = fmt_size - 40;
            if (hr >= 0 && extra) hr = t->SetBlob(MF_MT_USER_DATA, r.cur(), (UINT)extra);
        }
    } else if (guid_eq(stream_type, ASF_Binary_Media)) {
        GUID major, sub, format; uint32_t fixed, temporal, sample_size, fmt_size;
        if (!read_guid(r, &major) || !read_guid(r, &sub) || !r.read_u32(&fixed) || !r.read_u32(&temporal) ||
            !r.read_u32(&sample_size) || !read_guid(r, &format) || !r.read_u32(&fmt_size) || !r.has(fmt_size))
            hr = MF_E_ASF_INVALIDDATA_;
        else {
            hr = t->SetGUID(MF_MT_MAJOR_TYPE, major);
            if (hr >= 0) hr = t->SetGUID(MF_MT_SUBTYPE, sub);
            if (hr >= 0) hr = t->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, fixed ? 1 : 0);
            if (hr >= 0) hr = t->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, temporal ? 0 : 1);
            if (hr >= 0 && sample_size) hr = t->SetUINT32(MF_MT_SAMPLE_SIZE, sample_size);
            if (hr >= 0 && !guid_eq(format, GUID_NULL_)) hr = t->SetGUID(MF_MT_AM_FORMAT_TYPE, format);
            if (hr >= 0 && fmt_size) hr = t->SetBlob(MF_MT_USER_DATA, r.cur(), fmt_size);
        }
    } else {   /* command and other stream types: the ASF type as the major type, the raw data kept */
        hr = t->SetGUID(MF_MT_MAJOR_TYPE, stream_type);
        if (hr >= 0 && n) hr = t->SetBlob(MF_MT_USER_DATA, p, (UINT)n);
    }
    if (hr < 0) { t->Release(); return hr; }
    *out = t;
    return S_OK;
}

/* ================================================================== the content info */

/* what the File Properties Object says */
struct FileProps {
    GUID file_id = {};
    QWORD file_size = 0, creation = 0, packets = 0, play_duration = 0, send_duration = 0, preroll = 0;
    DWORD flags = 0, min_packet = 0, max_packet = 0, max_bitrate = 0;
};
constexpr DWORD FP_BROADCAST = 1, FP_SEEKABLE = 2;

QWORD filetime_now()
{
    return tt_now_ft100();
}

class ContentInfo;
pthread_mutex_t content_info_live_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<const void *, ContentInfo *> live_content_infos;

class ContentInfo final : public tt::Com<ContentInfo, IMFASFContentInfo_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    Profile *profile_ = nullptr;
    FileProps fp_;
    QWORD header_size_ = 0;   /* the parsed or last generated header section (with the Data Object header) */
    std::map<WORD, ObjRef<IPropertyStore_mfx> *> stores_;
public:
    ContentInfo() = default;
    bool publish()
    {
        tt::SysvScopedLock l(content_info_live_lock);
        if (!tt::try_hash_insert_probe(live_content_infos)) return false;
        live_content_infos[static_cast<IMFASFContentInfo_ *>(this)] = this;
        return true;
    }
    void unreg()
    {
        tt::SysvScopedLock l(content_info_live_lock);
        live_content_infos.erase(static_cast<IMFASFContentInfo_ *>(this));
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ContentInfo *>(p);
        if (!self || tt_unwind_ending) return;
        self->unreg();
        if (self->profile_ || !self->stores_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *pr = self->profile_) {
                self->profile_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                pr->Release();
            }
            while (!self->stores_.empty()) {
                auto it = self->stores_.begin();
                auto *st = it->second;
                self->stores_.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (st) st->drop();
            }
            retry.end();
        }
        delete self;
    }
    ~ContentInfo()
    {
        unreg();
        pthread_mutex_destroy(&lock_);
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(ContentInfo *self) { destroy(self); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFASFContentInfo });
    }
    /* ---- for the splitter, multiplexer, indexer and sinks */
    Profile *profile() { tt::SysvScopedLock l(lock_); if (profile_) profile_->grab_ref(); return profile_; }
    FileProps props() { tt::SysvScopedLock l(lock_); return fp_; }
    QWORD header_size() { tt::SysvScopedLock l(lock_); return header_size_; }
    DWORD packet_size()
    {
        tt::SysvScopedLock l(lock_);
        if (fp_.max_packet) return fp_.max_packet;
        UINT p = 0;
        if (profile_ && profile_->GetUINT32(MF_ASFPROFILE_MAXPACKETSIZE, &p) >= 0 && p >= MIN_PACKET_SIZE && p <= MAX_PACKET_SIZE) return p;
        return DEFAULT_PACKET_SIZE;
    }
    /* the multiplexer's results (End): packet count and durations */
    void set_stats(QWORD packets, QWORD play_100ns, QWORD send_100ns, DWORD packet_size, bool broadcast)
    {
        tt::SysvScopedLock l(lock_);
        fp_.packets = packets;
        fp_.play_duration = play_100ns;
        fp_.send_duration = send_100ns;
        fp_.min_packet = fp_.max_packet = packet_size;
        fp_.flags = broadcast ? FP_BROADCAST : FP_SEEKABLE;
    }
    void set_profile_owned(Profile *p)
    {
        Profile *old;
        { tt::SysvScopedLock l(lock_); old = profile_; profile_ = p; }
        if (old) old->Release();
    }

    /* the header section: Header Object (File Properties, Stream Properties, Header Extension) + Data Object header */
    HRESULT build_header(std::vector<uint8_t> *out)
    {
        Profile *p = profile();
        if (!p) return MF_E_NOT_INITIALIZED;
        std::vector<StreamConfig *> streams;
        bool ok_s = p->streams(streams);
        p->Release();
        if (!ok_s) return E_OUTOFMEMORY;
        DWORD psize = packet_size();
        Out o;
        size_t header = o.begin_object(ASF_Header_Object);
        o.u32(0); o.u8(1); o.u8(2);   /* object count (patched), reserved 1 and 2 */
        uint32_t objects = 0;
        FileProps fp;
        {
            tt::SysvScopedLock l(lock_);
            if (guid_eq(fp_.file_id, GUID_NULL_)) {   /* a new file: identity and creation time once */
                typedef HRESULT (WINAPI *guid_t)(GUID *);
                guid_t create_guid = (guid_t)tt_mfx_fn("mfplat", "MFCreateGuid");
                if (create_guid) create_guid(&fp_.file_id);
                fp_.creation = filetime_now();
            }
            if (!fp_.max_packet) fp_.min_packet = fp_.max_packet = psize;
            fp = fp_;
        }
        size_t fpo = o.begin_object(ASF_File_Properties_Object);
        size_t file_size_at = o.v.size() + 16;
        o.guid(fp.file_id); o.u64(0); o.u64(fp.creation); o.u64(fp.packets); o.u64(fp.play_duration); o.u64(fp.send_duration);
        o.u64(fp.preroll); o.u32(fp.flags ? fp.flags : FP_SEEKABLE); o.u32(fp.min_packet); o.u32(fp.max_packet);
        size_t bitrate_at = o.v.size();
        o.u32(0);
        o.end_object(fpo);
        objects++;
        HRESULT hr = S_OK;
        uint64_t bitrate = 0;
        Out ext;   /* Extended Stream Properties for streams with payload extensions */
        for (StreamConfig *s : streams) {
            WORD num = 0;
            IMFMediaType_ *t = nullptr;
            std::vector<PayloadExt> exts;
            if (!s->snapshot(&num, &t, &exts)) { hr = E_OUTOFMEMORY; break; }
            GUID stype = {};
            std::vector<uint8_t> ts;
            hr = t ? type_specific_from_media_type(t, &stype, &ts) : MF_E_INVALIDMEDIATYPE;
            UINT br = 0;
            if (hr >= 0 && t->GetUINT32(MF_MT_AVG_BITRATE, &br) >= 0) bitrate += br;
            if (t) t->Release();
            if (hr < 0) break;
            size_t spo = o.begin_object(ASF_Stream_Properties_Object);
            o.guid(stype); o.guid(ASF_No_Error_Correction); o.u64(0);
            o.u32((uint32_t)ts.size()); o.u32(0); o.u16((uint16_t)(num & 0x7F)); o.u32(0);
            o.bytes(ts.data(), ts.size());
            o.end_object(spo);
            objects++;
            if (!exts.empty()) {
                size_t espo = ext.begin_object(ASF_Extended_Stream_Properties_Object);
                ext.u64(0); ext.u64(0); ext.u32(br); ext.u32(3000); ext.u32(0); ext.u32(br); ext.u32(3000); ext.u32(0);
                ext.u32(0); ext.u32(0); ext.u16(num); ext.u16(0); ext.u64(0); ext.u16(0); ext.u16((uint16_t)exts.size());
                for (const PayloadExt &e : exts) { ext.guid(e.id); ext.u16(e.data_size); ext.u32((uint32_t)e.info.size()); ext.bytes(e.info.data(), e.info.size()); }
                ext.end_object(espo);
                if (!ext.ok) { hr = E_OUTOFMEMORY; break; }
            }
            if (!o.ok) { hr = E_OUTOFMEMORY; break; }
        }
        release_all(streams);
        if (hr < 0) return hr;
        if (!o.ok) return E_OUTOFMEMORY;
        uint32_t br32 = bitrate > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)bitrate;
        memcpy(o.v.data() + bitrate_at, &br32, 4);
        size_t hext = o.begin_object(ASF_Header_Extension_Object);
        o.guid(ASF_Reserved_1); o.u16(6); o.u32((uint32_t)ext.v.size()); o.bytes(ext.v.data(), ext.v.size());
        o.end_object(hext);
        objects++;
        o.end_object(header);
        if (!o.ok) return E_OUTOFMEMORY;
        memcpy(o.v.data() + header + 24, &objects, 4);
        size_t header_object = o.v.size();
        /* the Data Object header: size covers the packets when their number is known */
        uint64_t payload_bytes = 0, data_size = 0, file_size = 0;
        if (fp.packets) {
            if (!tt::checked_mul(fp.packets, (uint64_t)fp.max_packet, &payload_bytes) ||
                !tt::checked_add((uint64_t)DATA_OBJECT_HEADER, payload_bytes, &data_size) ||
                !tt::checked_add((uint64_t)header_object, data_size, &file_size))
                return MF_E_ASF_INVALIDDATA_;
        }
        o.guid(ASF_Data_Object); o.u64(data_size); o.guid(fp.file_id); o.u64(fp.packets); o.u16(0x0101);
        if (!o.ok) return E_OUTOFMEMORY;
        memcpy(o.v.data() + file_size_at, &file_size, 8);
        {
            tt::SysvScopedLock l(lock_);
            fp_.max_bitrate = br32;
            fp_.file_size = file_size;
            header_size_ = o.v.size();
        }
        *out = std::move(o.v);
        return S_OK;
    }

    /* parses a header section (Header Object, optionally followed by the Data Object header) */
    HRESULT parse_header(const uint8_t *p, size_t n)
    {
        tt::ByteReader r(p, n);
        GUID g; uint64_t size; uint32_t count;
        uint8_t res1, res2;
        if (!read_guid(r, &g) || !r.read_u64(&size) || !r.read_u32(&count) || !r.read_u8(&res1) || !r.read_u8(&res2))
            return MF_E_ASF_PARSINGINCOMPLETE_;
        if (!guid_eq(g, ASF_Header_Object) || size < HEADER_OBJECT_FIXED) return MF_E_ASF_INVALIDDATA_;
        if (size > n) return MF_E_ASF_PARSINGINCOMPLETE_;
        tt::ByteReader objs(p + HEADER_OBJECT_FIXED, (size_t)size - HEADER_OBJECT_FIXED);
        Profile *prof = new (std::nothrow) Profile;
        if (!prof) return E_OUTOFMEMORY;
        FileProps fp;
        bool have_fp = false;
        HRESULT hr = S_OK;
        while (hr >= 0 && objs.remaining() >= 24) {
            uint64_t osize = 0;
            read_guid(objs, &g);
            objs.read_u64(&osize);
            if (osize < 24 || osize - 24 > objs.remaining()) { hr = MF_E_ASF_INVALIDDATA_; break; }
            tt::ByteReader body = objs.sub((size_t)osize - 24);
            if (guid_eq(g, ASF_File_Properties_Object)) { hr = parse_file_props(body, &fp); have_fp = hr >= 0; }
            else if (guid_eq(g, ASF_Stream_Properties_Object)) hr = parse_stream_props(body, prof);
            else if (guid_eq(g, ASF_Header_Extension_Object)) hr = parse_header_extension(body, prof);
        }
        if (hr >= 0) {   /* an extended stream properties object without its stream: no stream */
            std::vector<StreamConfig *> ss;
            if (!prof->streams(ss)) hr = E_OUTOFMEMORY;
            for (StreamConfig *s : ss) {
                WORD num; IMFMediaType_ *t = nullptr;
                s->snapshot(&num, &t, nullptr);
                if (t) t->Release(); else prof->RemoveStream(num);
            }
            release_all(ss);
        }
        if (hr >= 0 && !have_fp) hr = MF_E_ASF_INVALIDDATA_;
        if (hr >= 0 && (fp.max_packet < MIN_PACKET_SIZE || fp.max_packet > MAX_PACKET_SIZE || fp.min_packet != fp.max_packet))
            hr = MF_E_ASF_INVALIDDATA_;   /* only fixed-size packets exist in practice */
        QWORD hsize = size;
        if (hr >= 0 && n > (size_t)size) {   /* trailing bytes must be a complete Data Object header */
            if (n - (size_t)size < DATA_OBJECT_HEADER) hr = MF_E_ASF_PARSINGINCOMPLETE_;
            else {
                tt::ByteReader d(p + size, DATA_OBJECT_HEADER);
                uint64_t dsize = 0, packets = 0;
                GUID fid;
                read_guid(d, &g); d.read_u64(&dsize); read_guid(d, &fid); d.read_u64(&packets);
                if (!guid_eq(g, ASF_Data_Object)) hr = MF_E_ASF_INVALIDDATA_;
                else { hsize += DATA_OBJECT_HEADER; if (packets) fp.packets = packets; }
            }
        }
        if (hr < 0) { prof->Release(); return hr; }
        Profile *old;
        {
            tt::SysvScopedLock l(lock_);
            old = profile_;
            profile_ = prof;
            fp_ = fp;
            header_size_ = hsize;
        }
        if (old) old->Release();
        return S_OK;
    }
    static HRESULT parse_file_props(tt::ByteReader r, FileProps *fp)
    {
        if (!read_guid(r, &fp->file_id) || !r.read_u64(&fp->file_size) || !r.read_u64(&fp->creation) || !r.read_u64(&fp->packets) ||
            !r.read_u64(&fp->play_duration) || !r.read_u64(&fp->send_duration) || !r.read_u64(&fp->preroll) ||
            !r.read_u32(&fp->flags) || !r.read_u32(&fp->min_packet) || !r.read_u32(&fp->max_packet) || !r.read_u32(&fp->max_bitrate))
            return MF_E_ASF_INVALIDDATA_;
        return S_OK;
    }
    static HRESULT parse_stream_props(tt::ByteReader r, Profile *prof)
    {
        GUID stype, ectype; uint64_t offset; uint32_t ts_len, ec_len; uint16_t flags; uint32_t reserved;
        if (!read_guid(r, &stype) || !read_guid(r, &ectype) || !r.read_u64(&offset) || !r.read_u32(&ts_len) ||
            !r.read_u32(&ec_len) || !r.read_u16(&flags) || !r.read_u32(&reserved) || !r.has(ts_len))
            return MF_E_ASF_INVALIDDATA_;
        WORD num = flags & 0x7F;
        if (!num) return MF_E_ASF_INVALIDDATA_;
        IMFMediaType_ *t = nullptr;
        HRESULT hr = media_type_from_type_specific(stype, r.cur(), ts_len, &t);
        if (hr < 0) return hr;
        IMFASFStreamConfig_ *existing = nullptr;
        StreamConfig *c = nullptr;
        if (prof->GetStreamByNumber(num, &existing) >= 0 && existing) {   /* declared by an extended stream properties object */
            c = acquire_own_stream_config(existing);
            existing->Release();
        }
        if (c) { c->set_type_owned(t); c->Release(); return S_OK; }
        c = new (std::nothrow) StreamConfig;
        if (!c) { t->Release(); return E_OUTOFMEMORY; }
        c->set_number_unchecked(num);
        c->set_type_owned(t);
        if (!c->publish()) { c->Release(); return E_OUTOFMEMORY; }
        return prof->add_stream(c);
    }
    static HRESULT parse_header_extension(tt::ByteReader r, Profile *prof)
    {
        GUID reserved1; uint16_t reserved2; uint32_t size;
        if (!read_guid(r, &reserved1) || !r.read_u16(&reserved2) || !r.read_u32(&size) || !r.has(size)) return MF_E_ASF_INVALIDDATA_;
        tt::ByteReader objs = r.sub(size);
        while (objs.remaining() >= 24) {
            GUID g; uint64_t osize = 0;
            read_guid(objs, &g);
            objs.read_u64(&osize);
            if (osize < 24 || osize - 24 > objs.remaining()) return MF_E_ASF_INVALIDDATA_;
            tt::ByteReader body = objs.sub((size_t)osize - 24);
            if (guid_eq(g, ASF_Extended_Stream_Properties_Object)) {
                HRESULT hr = parse_extended_stream_props(body, prof);
                if (hr < 0) return hr;
            }
        }
        return S_OK;
    }
    /* payload extension systems (and an embedded Stream Properties Object) of one stream */
    static HRESULT parse_extended_stream_props(tt::ByteReader r, Profile *prof)
    {
        uint64_t start, end, avg_time;
        uint32_t skip32[8];
        uint16_t num, lang, names, nexts;
        if (!r.read_u64(&start) || !r.read_u64(&end) || !r.read_bytes(skip32, sizeof skip32) || !r.read_u16(&num) ||
            !r.read_u16(&lang) || !r.read_u64(&avg_time) || !r.read_u16(&names) || !r.read_u16(&nexts))
            return MF_E_ASF_INVALIDDATA_;
        num &= 0x7F;
        if (!num) return MF_E_ASF_INVALIDDATA_;
        for (uint16_t i = 0; i < names; i++) {
            uint16_t idx, len;
            if (!r.read_u16(&idx) || !r.read_u16(&len) || !r.skip(len)) return MF_E_ASF_INVALIDDATA_;
        }
        std::vector<PayloadExt> exts;
        for (uint16_t i = 0; i < nexts; i++) {
            PayloadExt e = {};
            uint32_t info_len;
            if (!read_guid(r, &e.id) || !r.read_u16(&e.data_size) || !r.read_u32(&info_len) || !r.has(info_len))
                return MF_E_ASF_INVALIDDATA_;
            if (info_len && !tt::try_vec_grow(e.info, info_len)) return E_OUTOFMEMORY;
            e.info.assign(r.cur(), r.cur() + info_len);
            r.skip(info_len);
            if (!tt::try_vec_grow(exts, exts.size() + 1u)) return E_OUTOFMEMORY;
            exts.push_back(std::move(e));
        }
        IMFASFStreamConfig_ *existing = nullptr;
        StreamConfig *c = nullptr;
        if (prof->GetStreamByNumber(num, &existing) >= 0 && existing) {   /* declared by its Stream Properties Object */
            c = acquire_own_stream_config(existing);
            existing->Release();
        }
        HRESULT hr = S_OK;
        if (c) {
            for (PayloadExt &e : exts) if (!c->add_ext(std::move(e))) { hr = E_OUTOFMEMORY; break; }
            c->Release();
        } else {
            c = new (std::nothrow) StreamConfig;
            if (!c) return E_OUTOFMEMORY;
            c->set_number_unchecked(num);
            for (PayloadExt &e : exts) if (!c->add_ext(std::move(e))) { hr = E_OUTOFMEMORY; break; }
            if (hr >= 0 && !c->publish()) hr = E_OUTOFMEMORY;
            if (hr < 0) c->Release();
            else hr = prof->add_stream(c);
        }
        if (hr >= 0 && r.remaining() >= 24) {   /* an embedded Stream Properties Object */
            GUID g; uint64_t osize = 0;
            read_guid(r, &g);
            r.read_u64(&osize);
            if (guid_eq(g, ASF_Stream_Properties_Object) && osize >= 24 && osize - 24 <= r.remaining())
                hr = parse_stream_props(r.sub((size_t)osize - 24), prof);
        }
        return hr;
    }

    /* ---- IMFASFContentInfo */
    HRESULT WINAPI GetHeaderSize(IMFMediaBuffer_ *buf, QWORD *size) override
    {
        if (!buf || !size || !tt_mem_writable(size, sizeof *size)) return E_POINTER;
        if (!tt_probe_com_iface(buf, 5, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        BYTE *data = nullptr;
        DWORD max = 0, cur = 0;
        HRESULT hr;
        { tt::AppCall app; hr = buf->Lock(&data, &max, &cur); }
        if (hr < 0) return hr;
        refs.hold(buf, unwind_unlock_buf);
        if (cur < 24 || !data || !tt_mem_readable(data, 24)) { refs.undo(buf); return MF_E_ASF_PARSINGINCOMPLETE_; }
        GUID g; uint64_t hsize;
        if (!tt_peek_copy(&g, data, 16) || !tt_peek_copy(&hsize, data + 16, 8)) { refs.undo(buf); return MF_E_ASF_PARSINGINCOMPLETE_; }
        refs.undo(buf);
        uint64_t total = 0;
        if (!guid_eq(g, ASF_Header_Object) || hsize < HEADER_OBJECT_FIXED ||
            !tt::checked_add(hsize, (uint64_t)DATA_OBJECT_HEADER, &total)) return MF_E_ASF_INVALIDDATA_;
        if (!tt_poke_copy(size, &total, sizeof total)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI ParseHeader(IMFMediaBuffer_ *buf, QWORD offset) override
    {
        if (!buf) return E_POINTER;
        if (offset || !tt_probe_com_iface(buf, 5, true)) return E_INVALIDARG;   /* Titania parses whole header sections */
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<tt::IUnknown *>(this));
        tt::CallRefs refs;
        BYTE *data = nullptr;
        DWORD max = 0, cur = 0;
        HRESULT hr;
        { tt::AppCall app; hr = buf->Lock(&data, &max, &cur); }
        if (hr < 0) return hr;
        refs.hold(buf, unwind_unlock_buf);
        std::unique_ptr<tt::TryBuf> copy(new (std::nothrow) tt::TryBuf());
        bool oom = !copy;
        tt::UnwindUndo copy_u(copy.get(), [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        size_t take = (size_t)cur;
        if (!oom && take && data && tt_mem_readable(data, take)) {
            if (!tt::can_alloc_hw(take) || !copy->append(data, take)) oom = true;   /* parse a private copy, unlocked */
        }
        refs.undo(buf);
        if (oom) return E_OUTOFMEMORY;
        if (copy->size() == 0) return MF_E_ASF_PARSINGINCOMPLETE_;
        return parse_header((const uint8_t *)copy->data(), copy->size());
    }
    HRESULT WINAPI GenerateHeader(IMFMediaBuffer_ *buf, DWORD *size) override
    {
        if (!size || !tt_mem_writable(size, sizeof *size)) return E_POINTER;
        std::unique_ptr<std::vector<uint8_t>> h(new (std::nothrow) std::vector<uint8_t>());
        if (!h) return E_OUTOFMEMORY;
        tt::UnwindUndo h_u(h.get(), [](void *p) { delete static_cast<std::vector<uint8_t> *>(p); });
        HRESULT hr = build_header(h.get());
        if (hr < 0) return hr;
        if (h->size() > 0xFFFFFFFFu) return E_OUTOFMEMORY;
        if (buf && !tt_probe_com_iface(buf, 7, true)) return E_INVALIDARG;
        const DWORD hsz = (DWORD)h->size();
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size), hsz)) return E_POINTER;
        if (!buf) return S_OK;
        tt::CallRefs refs;
        BYTE *data = nullptr;
        DWORD max = 0, cur = 0;
        { tt::AppCall app; hr = buf->Lock(&data, &max, &cur); }
        if (hr < 0) return hr;
        refs.hold(buf, unwind_unlock_buf);
        if (max < hsz) { h_u.end(); h.reset(); refs.undo(buf); return MF_E_BUFFERTOOSMALL; }
        if (!data || !tt_mem_writable(data, hsz) || !tt_poke_copy(data, h->data(), hsz)) {
            h_u.end(); h.reset(); refs.undo(buf); return E_INVALIDARG;
        }
        h_u.end();
        h.reset();
        refs.undo(buf);
        { tt::AppCall app; return buf->SetCurrentLength(hsz); }
    }
    HRESULT WINAPI GetProfile(IMFASFProfile_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        Profile *p = nullptr;
        { tt::ScopedLock l(lock_); p = profile_; if (p) p->grab_ref(); }
        if (!p) return MF_E_NOT_INITIALIZED;
        return tt::com_publish_owned(out, static_cast<IMFASFProfile_ *>(p), p);
    }
    HRESULT WINAPI SetProfile(IMFASFProfile_ *p) override
    {
        if (!p) return E_INVALIDARG;
        tt::SelfPin<ContentInfo> self_pin(this);
        Profile *copy = nullptr;
        HRESULT hr = copy_profile(p, &copy);
        if (hr >= 0) set_profile_owned(copy);
        return hr;
    }
    HRESULT WINAPI GeneratePresentationDescriptor(IMFPresentationDescriptor_ **out) override;
    HRESULT WINAPI GetEncodingConfigurationPropertyStore(WORD stream, IPropertyStore_mfx **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (stream > MAX_STREAM_NUMBER) return MF_E_INVALIDSTREAMNUMBER;
        ObjRef<IPropertyStore_mfx> *ref = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            auto it = stores_.find(stream);
            if (it != stores_.end()) { ref = it->second; ref->grab(); }
        }
        if (ref) {
            tt::CallRefs refs;
            IPropertyStore_mfx *p = nullptr;
            {
                tt::UnwindUndo ref_u(ref, [](void *x) { if (x && !tt_unwind_ending) static_cast<ObjRef<IPropertyStore_mfx> *>(x)->drop(); });
                p = ref->ptr;
                if (!tt::com_addref_safe(p)) { ref_u.end(); ref->drop(); return E_FAIL; }
                refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<IPropertyStore_mfx *>(x)); });
                ref_u.back();
                ref_u.end();
                ref->drop();
            }
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), p)) return E_POINTER;
            refs.give(p);
            return S_OK;
        }
        IPropertyStore_mfx *s = nullptr;
        HRESULT hr = tt_mfx_create_property_store(&s);
        if (hr < 0) return hr;
        ObjRef<IPropertyStore_mfx> *made = new (std::nothrow) ObjRef<IPropertyStore_mfx>(s);
        if (!made) { s->Release(); return E_OUTOFMEMORY; }
        tt::UnwindUndo ref_u((void *)nullptr, [](void *x) { if (x && !tt_unwind_ending) static_cast<ObjRef<IPropertyStore_mfx> *>(x)->drop(); });
        bool oom = false;
        {
            tt::SysvScopedLock l(lock_);
            auto it = stores_.find(stream);
            if (it != stores_.end()) {
                ref = it->second;
                ref->grab();
                ref_u.held(ref);
            } else if (!tt::try_alloc_probe(sizeof(std::pair<const WORD, ObjRef<IPropertyStore_mfx> *>) + 64u)) {
                oom = true;
            } else {
                stores_.emplace(stream, made);
                ref = made;
                ref->grab();
                ref_u.held(ref);
                made = nullptr;
            }
        }
        if (oom) { made->drop(); return E_OUTOFMEMORY; }
        if (made) made->drop();   /* another thread made it first; release strictly outside lock_ */
        tt::CallRefs refs;
        IPropertyStore_mfx *p = ref->ptr;
        if (!tt::com_addref_safe(p)) { ref_u.end(); ref->drop(); return E_FAIL; }
        refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<IPropertyStore_mfx *>(x)); });
        ref_u.back();
        ref_u.end();
        ref->drop();
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), p)) return E_POINTER;
        refs.give(p);
        return S_OK;
    }
};

/* a presentation descriptor for `prof`'s streams (identifiers: the stream numbers), with the file
 * properties as MF_PD_ASF_* attributes when `fp` is given */
HRESULT make_pd(Profile *prof, const FileProps *fp, QWORD header_size, IMFPresentationDescriptor_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    std::vector<StreamConfig *> streams;
    if (!prof->streams(streams)) return E_OUTOFMEMORY;
    std::vector<IMFStreamDescriptor_ *> sds;
    if (!tt::try_vec_grow(sds, streams.size())) { release_all(streams); return E_OUTOFMEMORY; }
    HRESULT hr = S_OK;
    for (StreamConfig *s : streams) {
        WORD num; IMFMediaType_ *t = nullptr, *copy = nullptr;
        s->snapshot(&num, &t, nullptr);
        hr = t ? clone_type(t, &copy) : MF_E_INVALIDMEDIATYPE;
        if (t) t->Release();
        IMFStreamDescriptor_ *sd = nullptr;
        if (hr >= 0) hr = tt_mf_create_stream_descriptor(num, 1, &copy, &sd);
        if (hr >= 0) {
            IMFMediaTypeHandler_ *h = nullptr;
            if (sd->GetMediaTypeHandler(&h) >= 0 && h) { h->SetCurrentMediaType(copy); h->Release(); }
            hr = s->CopyAllItems(sd);
            sds.push_back(sd);
        }
        if (copy) copy->Release();
        if (hr < 0) break;
    }
    release_all(streams);
    IMFPresentationDescriptor_ *pd = nullptr;
    if (hr >= 0) hr = tt_mf_create_presentation_descriptor((DWORD)sds.size(), sds.data(), &pd);
    for (IMFStreamDescriptor_ *sd : sds) sd->Release();
    if (hr >= 0) hr = prof->CopyAllItems(pd);
    for (DWORD i = 0; hr >= 0 && i < sds.size(); i++) pd->SelectStream(i);
    if (hr >= 0 && fp) {
        pd->SetGUID(MF_PD_ASF_FILEPROPERTIES_FILE_ID, fp->file_id);
        pd->SetUINT64(MF_PD_ASF_FILEPROPERTIES_CREATION_TIME, fp->creation);
        pd->SetUINT64(MF_PD_ASF_FILEPROPERTIES_PACKETS, fp->packets);
        pd->SetUINT64(MF_PD_ASF_FILEPROPERTIES_PLAY_DURATION, fp->play_duration);
        pd->SetUINT64(MF_PD_ASF_FILEPROPERTIES_SEND_DURATION, fp->send_duration);
        pd->SetUINT64(MF_PD_ASF_FILEPROPERTIES_PREROLL, fp->preroll);
        pd->SetUINT32(MF_PD_ASF_FILEPROPERTIES_FLAGS, fp->flags);
        pd->SetUINT32(MF_PD_ASF_FILEPROPERTIES_MIN_PACKET_SIZE, fp->min_packet);
        pd->SetUINT32(MF_PD_ASF_FILEPROPERTIES_MAX_PACKET_SIZE, fp->max_packet);
        pd->SetUINT32(MF_PD_ASF_FILEPROPERTIES_MAX_BITRATE, fp->max_bitrate);
        QWORD preroll_100ns = ms_to_100ns_u(fp->preroll);
        if (fp->play_duration) pd->SetUINT64(MF_PD_DURATION, fp->play_duration > preroll_100ns ? fp->play_duration - preroll_100ns : 0);
        if (fp->file_size) pd->SetUINT64(MF_PD_TOTAL_FILE_SIZE, fp->file_size);
        if (header_size) pd->SetUINT64(MF_PD_ASF_DATA_START_OFFSET, header_size);
        uint64_t data_len = 0;
        if (fp->packets && tt::checked_mul(fp->packets, (uint64_t)fp->max_packet, &data_len))
            pd->SetUINT64(MF_PD_ASF_DATA_LENGTH, data_len);
        pd->SetString(MF_PD_MIME_TYPE, (const WCHAR *)u"video/x-ms-asf");
    }
    if (hr < 0) { if (pd) pd->Release(); return hr; }
    return tt::com_publish_owned(out, pd);
}

HRESULT WINAPI __attribute__((noinline)) ContentInfo::GeneratePresentationDescriptor(IMFPresentationDescriptor_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    Profile *p = profile();
    if (!p) return MF_E_NOT_INITIALIZED;
    FileProps fp = props();
    HRESULT hr = make_pd(p, &fp, header_size(), out);
    p->Release();
    return hr;
}

/* our ContentInfo behind a program-supplied IMFASFContentInfo (direct live-set lookup, never guest QI) */
ContentInfo *our_content_info(IMFASFContentInfo_ *ci)
{
    if (!ci) return nullptr;
    tt::SysvScopedLock l(content_info_live_lock);
    auto it = live_content_infos.find(ci);
    if (it == live_content_infos.end()) return nullptr;
    return it->second->try_addref() ? it->second : nullptr;
}
}   /* namespace */

/* ================================================================== data packets */

namespace {
/* one payload of a data packet (a whole media object or a fragment of one) */
struct Payload {
    WORD stream;
    bool key;
    uint32_t object, offset, object_size, pres_ms;
    const uint8_t *data;
    uint32_t len;
};

/* parses one data packet of `size` bytes; false for a malformed or unsupported (opaque) packet */
bool parse_packet(const uint8_t *p, size_t size, std::vector<Payload> *out, uint32_t *send_ms)
{
    tt::ByteReader r(p, size);
    uint8_t b, prop;
    if (!r.read_u8(&b)) return false;
    if (b & 0x80) {   /* error correction data: only the plain "length in the low nibble" form exists */
        if (b & 0x70) return false;
        if (!r.skip(b & 0x0F) || !r.read_u8(&b)) return false;
    }
    uint8_t ltf = b;
    if (ltf & 0x80) return false;
    uint32_t plen, seq, pad, send;
    uint16_t dur;
    if (!r.read_u8(&prop) || !read_var(r, ltf >> 5, &plen) || !read_var(r, ltf >> 1, &seq) || !read_var(r, ltf >> 3, &pad) ||
        !r.read_u32(&send) || !r.read_u16(&dur))
        return false;
    size_t end = size;
    if (plen) { if (plen > size || plen < r.pos()) return false; end = plen; }
    if (pad > end - r.pos()) return false;
    end -= pad;
    tt::ByteReader body(p + r.pos(), end - r.pos());
    unsigned rep_t = prop & 3, off_t = (prop >> 2) & 3, obj_t = (prop >> 4) & 3, sn_t = (prop >> 6) & 3;
    if (sn_t != 1) return false;
    bool multiple = ltf & 1;
    unsigned n = 1, len_t = 0;
    if (multiple) {
        uint8_t pf;
        if (!body.read_u8(&pf)) return false;
        n = pf & 0x3F;
        len_t = pf >> 6;
        if (!len_t) return false;
    }
    for (unsigned i = 0; i < n; i++) {
        uint8_t sn;
        uint32_t obj, off, rep;
        if (!body.read_u8(&sn) || !read_var(body, obj_t, &obj) || !read_var(body, off_t, &off) || !read_var(body, rep_t, &rep))
            return false;
        Payload pl = {};
        pl.stream = sn & 0x7F;
        pl.key = (sn & 0x80) != 0;
        pl.object = obj;
        if (rep == 1) {   /* compressed payload: `off` is the presentation time, sub-payloads are whole objects */
            uint8_t delta;
            uint32_t total;
            if (!body.read_u8(&delta)) return false;
            if (multiple) { if (!read_var(body, len_t, &total) || total > body.remaining()) return false; }
            else total = (uint32_t)body.remaining();
            tt::ByteReader sub = body.sub(total);
            for (uint32_t k = 0; sub.remaining(); k++) {
                uint8_t sl;
                if (!sub.read_u8(&sl) || sl > sub.remaining()) return false;
                Payload s = pl;
                s.object = (obj + k) & 0xFF;
                s.offset = 0;
                s.object_size = sl;
                s.pres_ms = off + k * delta;
                s.data = sub.cur();
                s.len = sl;
                sub.skip(sl);
                if (!tt::try_vec_grow(*out, out->size() + 1u)) return false;
                out->push_back(s);
            }
            continue;
        }
        const uint8_t *repd = rep ? body.read_slice(rep) : nullptr;
        if (rep && !repd) return false;
        if (rep >= 8) { memcpy(&pl.object_size, repd, 4); memcpy(&pl.pres_ms, repd + 4, 4); }
        uint32_t len;
        if (multiple) { if (!read_var(body, len_t, &len)) return false; }
        else len = (uint32_t)body.remaining();
        if (len > body.remaining()) return false;
        pl.offset = off;
        pl.data = body.cur();
        pl.len = len;
        body.skip(len);
        if (rep < 8) { pl.object_size = len; pl.offset = 0; pl.pres_ms = send; }   /* no object description: the payload is the object */
        if (!tt::try_vec_grow(*out, out->size() + 1u)) return false;
        out->push_back(pl);
    }
    *send_ms = send;
    return true;
}

/* a program sample's content for the multiplexer, read outside every lock */
struct MuxSample {
    WORD stream = 0;
    LONGLONG time = 0, duration = 0;
    bool key = false;
    tt::TryBuf data;
    std::vector<uint8_t> ext;   /* ext: the replicated-data payload extension bytes */
};
/* the bytes of a sample's buffers (ConvertToContiguousBuffer) */
HRESULT sample_bytes(IMFSample_ *s, tt::TryBuf *out, size_t max)
{
    if (!s || !tt_probe_com_iface(s, 42, true)) return E_INVALIDARG;
    IMFMediaBuffer_ *b = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = s->ConvertToContiguousBuffer(&b); }
    if (hr < 0) return hr;
    if (!b || !tt_probe_com_iface(b, 5, true)) { tt::com_release_safe(b); return E_UNEXPECTED_; }
    tt::UnwindUndo b_undo(static_cast<tt::IUnknown *>(b), unwind_release_guest);
    tt::CallRefs refs;
    BYTE *data = nullptr;
    DWORD maxlen = 0, cur = 0;
    { tt::AppCall app; hr = b->Lock(&data, &maxlen, &cur); }
    if (hr >= 0) {
        refs.hold(b, unwind_unlock_buf);
        *out = tt::TryBuf();
        if (cur > max) hr = MF_E_BUFFERTOOSMALL;
        else if (cur && (!data || !tt_mem_readable(data, cur))) hr = E_INVALIDARG;
        else if (cur && (!tt::can_alloc_hw(cur) || !out->append(data, cur))) hr = E_OUTOFMEMORY;
        refs.undo(b);
    }
    b_undo.end();
    tt::com_release_safe(b);
    return hr;
}
/* the replicated-data extension bytes of the stream's payload extensions (a sample blob attribute keyed by
 * the extension system's GUID supplies the data; zeros otherwise) */
size_t ext_bytes_len(const std::vector<PayloadExt> &exts)
{
    size_t n = 0;
    for (const PayloadExt &e : exts) n += e.data_size == 0xFFFF ? 2 : e.data_size;
    return n;
}
HRESULT extract_sample(IMFSample_ *s, WORD stream, LONGLONG adjust, const std::vector<PayloadExt> &exts, bool audio, MuxSample *out)
{
    if (!s) return E_POINTER;
    if (!tt_probe_com_iface(s, 42, true)) return E_INVALIDARG;
    LONGLONG t = 0;
    HRESULT thr;
    { tt::AppCall app; thr = s->GetSampleTime(&t); }
    if (thr < 0) return MF_E_NO_SAMPLE_TIMESTAMP;
    out->stream = stream;
    out->time = t + adjust;
    HRESULT dhr;
    { tt::AppCall app; dhr = s->GetSampleDuration(&out->duration); }
    if (dhr < 0) out->duration = 0;
    UINT clean = 0;
    HRESULT chr = E_FAIL;
    if (!audio) {
        GUID gk = MFSampleExtension_CleanPoint;
        asm volatile("" : "+m"(gk));
        tt::AppCall app;
        chr = s->GetUINT32(gk, &clean);
    }
    out->key = audio || (chr >= 0 && clean);
    HRESULT hr = sample_bytes(s, &out->data, SIZE_MAX);
    if (hr < 0) return hr;
    /* Write directly into heap-boxed out->ext so no stack STL container lives across guest AppCalls. */
    out->ext.clear();
    auto append_ext = [&](const void *p, size_t n) -> bool {
        if (!n) return true;
        size_t need = 0;
        if (!tt::checked_add(out->ext.size(), n, &need) || !tt::try_vec_grow(out->ext, need)) return false;
        out->ext.insert(out->ext.end(), (const uint8_t *)p, (const uint8_t *)p + n);
        return true;
    };
    auto append_zeros = [&](size_t n) -> bool {
        if (!n) return true;
        size_t need = 0;
        if (!tt::checked_add(out->ext.size(), n, &need) || !tt::try_vec_grow(out->ext, need)) return false;
        out->ext.resize(need, 0);
        return true;
    };
    for (const PayloadExt &e : exts) {
        UINT size = 0;
        GUID gid = e.id;
        asm volatile("" : "+m"(gid));
        HRESULT bshr;
        { tt::AppCall app; bshr = s->GetBlobSize(gid, &size); }
        BYTE *gbuf = nullptr;
        UINT copy_sz = 0;
        tt::UnwindUndo gbuf_undo((void *)nullptr, tt_heap_free, false);
        if (bshr >= 0 && size && size <= 0xFFFF) {
            UINT alloc_sz = size;
            gbuf = (BYTE *)tt_heap_alloc(alloc_sz, false);
            if (!gbuf) return E_OUTOFMEMORY;
            gbuf_undo.held(gbuf);
            HRESULT bhr;
            { tt::AppCall app; bhr = s->GetBlob(gid, gbuf, alloc_sz, &size); }
            if (bhr >= 0) copy_sz = size <= alloc_sz ? size : alloc_sz;
        }
        bool ok = true;
        if (e.data_size == 0xFFFF) {
            uint16_t len16 = (uint16_t)copy_sz;
            ok = append_ext(&len16, 2) && append_ext(gbuf, copy_sz);
        } else {
            size_t take = copy_sz < e.data_size ? copy_sz : e.data_size;
            ok = append_ext(gbuf, take) && append_zeros(e.data_size - take);
        }
        gbuf_undo.end();
        if (gbuf) tt_heap_free(gbuf);
        if (!ok) return E_OUTOFMEMORY;
    }
    return S_OK;
}
struct ExtractWork {
    std::vector<PayloadExt> exts;
    MuxSample s;
};
void unwind_delete_extract_work(void *p) { delete static_cast<ExtractWork *>(p); }

/* samples -> fixed-size data packets (multiple payloads, WORD padding length, BYTE replicated data length,
 * DWORD offsets, BYTE object numbers); no program calls */
class MuxCore {
public:
    struct Stream { WORD number; bool audio, has_var_ext; std::vector<PayloadExt> exts; size_t ext_len; uint8_t object; DWORD written; };
    struct Packet { std::vector<uint8_t> bytes; uint32_t send_ms; };
    DWORD psize = 0;
    QWORD preroll_ms = 0;
    std::vector<Stream> streams;
    std::deque<Packet> ready;
    QWORD packets = 0;
    LONGLONG max_end = 0;
    uint32_t last_send = 0;

    static constexpr size_t PACKET_HEADER = 14, PAYLOAD_HEADER = 17;

    HRESULT init(ContentInfo *ci)
    {
        Profile *p = ci->profile();
        if (!p) return MF_E_NOT_INITIALIZED;
        std::vector<StreamConfig *> ss;
        bool ok_s = p->streams(ss);
        p->Release();
        if (!ok_s) return E_OUTOFMEMORY;
        psize = ci->packet_size();
        preroll_ms = ci->props().preroll;
        streams.clear();
        if (!tt::try_vec_grow(streams, ss.size())) { release_all(ss); return E_OUTOFMEMORY; }
        HRESULT hr = S_OK;
        for (StreamConfig *s : ss) {
            Stream st = {};
            IMFMediaType_ *t = nullptr;
            if (!s->snapshot(&st.number, &t, &st.exts)) { hr = E_OUTOFMEMORY; break; }
            GUID major = {};
            if (t) { t->GetGUID(MF_MT_MAJOR_TYPE, &major); t->Release(); }
            st.audio = guid_eq(major, MFMediaType_Audio);
            st.ext_len = ext_bytes_len(st.exts);
            for (const PayloadExt &e : st.exts) if (e.data_size == 0xFFFF) st.has_var_ext = true;
            if (8 + st.ext_len > 255 || PACKET_HEADER + PAYLOAD_HEADER + st.ext_len + 1 > psize) hr = MF_E_ASF_INVALIDDATA_;
            streams.push_back(std::move(st));
        }
        release_all(ss);
        if (hr >= 0 && streams.empty()) hr = MF_E_NOT_INITIALIZED;
        return hr;
    }
    Stream *find(WORD n) { for (Stream &s : streams) if (s.number == n) return &s; return nullptr; }
    bool close_packet()
    {
        if (!open_) return true;
        if (!tt::try_deque_push_ok(ready)) return false;
        size_t pad = psize - pos_;
        uint8_t *h = cur_.data();
        h[0] = 0x82; h[1] = 0; h[2] = 0;   /* error correction: 2 bytes */
        h[3] = 0x11;                       /* multiple payloads, WORD padding length */
        h[4] = 0x5D;                       /* BYTE replicated length, DWORD offset, BYTE object number, BYTE stream */
        uint16_t pad16 = (uint16_t)pad;
        memcpy(h + 5, &pad16, 2);
        memcpy(h + 7, &send_, 4);
        h[11] = 0; h[12] = 0;              /* duration */
        h[13] = (uint8_t)(0x80 | payloads_);   /* WORD payload lengths */
        ready.push_back({ std::move(cur_), send_ });
        last_send = send_;
        packets++;
        open_ = false;
        return true;
    }
    HRESULT add(const MuxSample &s)
    {
        Stream *st = find(s.stream);
        if (!st) return MF_E_INVALIDSTREAMNUMBER;
        size_t ext_len = s.ext.size();
        if (st->has_var_ext ? (ext_len < st->ext_len) : (ext_len != st->ext_len)) return E_INVALIDARG;
        if (ext_len > 255 - 8 || PACKET_HEADER + PAYLOAD_HEADER + ext_len + 1 > psize) return E_INVALIDARG;
        if (s.data.size() > 0xFFFFFFFFu) return E_INVALIDARG;
        LONGLONG t_ms = s.time / 10000;
        LONGLONG pr = preroll_ms > (QWORD)INT64_MAX ? INT64_MAX : (LONGLONG)preroll_ms;
        LONGLONG ms = 0;
        if (__builtin_add_overflow(t_ms, pr, &ms)) ms = t_ms > 0 ? INT64_MAX : INT64_MIN;
        uint32_t pres = ms < 0 ? 0 : ms > 0xFFFFFFFFLL ? 0xFFFFFFFFu : (uint32_t)ms;
        LONGLONG end_t = 0;
        if (__builtin_add_overflow(s.time, s.duration, &end_t)) end_t = s.time > 0 ? INT64_MAX : INT64_MIN;
        if (end_t > max_end) max_end = end_t;
        uint32_t total = (uint32_t)s.data.size(), done = 0;
        size_t need = PAYLOAD_HEADER + ext_len;
        do {
            if (open_ && (payloads_ >= 63 || psize - pos_ < need + 1) && !close_packet())
                return E_OUTOFMEMORY;
            if (!open_) {
                if (!tt::try_vec_grow(cur_, psize)) return E_OUTOFMEMORY;
                cur_.assign(psize, 0);
                pos_ = PACKET_HEADER;
                payloads_ = 0;
                send_ = pres > preroll_ms ? (uint32_t)(pres - preroll_ms) : 0;
                open_ = true;
            }
            size_t room = psize - pos_ - need;
            uint32_t chunk = total - done < room ? total - done : (uint32_t)room;
            if (chunk > 0xFFFF) chunk = 0xFFFF;
            uint8_t *w = cur_.data() + pos_;
            w[0] = (uint8_t)(st->number | (s.key ? 0x80 : 0));
            w[1] = st->object;
            memcpy(w + 2, &done, 4);
            w[6] = (uint8_t)(8 + ext_len);
            memcpy(w + 7, &total, 4);
            memcpy(w + 11, &pres, 4);
            if (ext_len) memcpy(w + 15, s.ext.data(), ext_len);
            uint16_t len16 = (uint16_t)chunk;
            memcpy(w + 15 + ext_len, &len16, 2);
            if (chunk) memcpy(w + need, s.data.data() + done, chunk);
            pos_ += need + chunk;
            payloads_++;
            done += chunk;
        } while (done < total);
        st->object++;
        st->written++;
        return S_OK;
    }
    bool flush() { return close_packet(); }
    QWORD play_duration() const
    {
        QWORD base = (QWORD)(max_end > 0 ? max_end : 0), pr = ms_to_100ns_u(preroll_ms), res = 0;
        return tt::checked_add(base, pr, &res) ? res : ~0ull;
    }
private:
    std::vector<uint8_t> cur_;
    size_t pos_ = 0;
    unsigned payloads_ = 0;
    uint32_t send_ = 0;
    bool open_ = false;
};

/* a sample holding `bytes` at `time` (100 ns) */
HRESULT make_sample(const uint8_t *bytes, size_t n, LONGLONG time, bool key, IMFSample_ **out)
{
    *out = nullptr;
    if (n > 0xFFFFFFFFu) return E_OUTOFMEMORY;
    IMFSample_ *s = nullptr;
    IMFMediaBuffer_ *b = nullptr;
    HRESULT hr = tt_mf_create_sample(&s);
    if (hr >= 0) hr = tt_mf_create_memory_buffer((DWORD)(n ? n : 1), &b);
    BYTE *data = nullptr;
    if (hr >= 0) hr = b->Lock(&data, nullptr, nullptr);
    if (hr >= 0) { if (n) memcpy(data, bytes, n); b->Unlock(); hr = b->SetCurrentLength((DWORD)n); }
    if (hr >= 0) hr = s->AddBuffer(b);
    if (hr >= 0) hr = s->SetSampleTime(time);
    if (hr >= 0 && key) hr = s->SetUINT32(MFSampleExtension_CleanPoint, 1);
    if (b) b->Release();
    if (hr < 0) { if (s) s->Release(); return hr; }
    *out = s;
    return S_OK;
}

/* ================================================================== splitter */

class Splitter final : public tt::Com<Splitter, IMFASFSplitter_> {
    struct Assembly { bool active = false; uint32_t object = 0, size = 0, pres = 0; bool key = false; tt::TryBuf data; };
    struct Ready { WORD stream = 0; LONGLONG time = 0; bool key = false; tt::TryBuf data; };
    AsfLock lock_;
    bool init_ = false;
    DWORD flags_ = 0, psize_ = 0;
    QWORD preroll_ = 0;
    std::vector<WORD> all_, selected_;
    tt::TryBuf pending_;
    std::map<WORD, Assembly> asm_;
    std::deque<Ready> ready_;
    size_t ready_bytes_ = 0;
    uint32_t last_send_ = 0;

    bool is_selected(WORD n) const { for (WORD w : selected_) if (w == n) return true; return false; }
    bool deliver(const Payload &p)
    {
        if (!is_selected(p.stream)) return true;
        auto it = asm_.find(p.stream);
        if (it == asm_.end()) {
            if (!tt::try_alloc_probe(sizeof(std::pair<const WORD, Assembly>) + 64u)) return false;
            it = asm_.emplace(p.stream, Assembly{}).first;
        }
        Assembly &a = it->second;
        if (p.offset == 0) {   /* a new media object (an unfinished one is lost) */
            a.active = true; a.object = p.object; a.size = p.object_size; a.pres = p.pres_ms; a.key = p.key;
            a.data = tt::TryBuf();
        } else if (!a.active || a.object != p.object || a.data.size() != p.offset) { a.active = false; a.data = tt::TryBuf(); return true; }
        if (p.len > a.size - a.data.size()) { a.active = false; a.data = tt::TryBuf(); return true; }
        if (p.len && !a.data.append(p.data, p.len)) { a.active = false; a.data = tt::TryBuf(); return false; }
        if (a.data.size() == a.size) {
            if (!tt::try_deque_push_ok(ready_)) { a.active = false; a.data = tt::TryBuf(); return false; }
            QWORD ms = a.pres > preroll_ ? a.pres - preroll_ : 0;
            ready_bytes_ += a.data.size();
            ready_.push_back({ p.stream, ms_to_100ns_s(ms), a.key, std::move(a.data) });
            a.active = false;
            a.data = tt::TryBuf();
        }
        return true;
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFASFSplitter }); }
    HRESULT WINAPI Initialize(IMFASFContentInfo_ *ci) override
    {
        ContentInfo *c = our_content_info(ci);
        if (!c) return E_INVALIDARG;
        Profile *p = c->profile();
        FileProps fp = c->props();
        DWORD psize = c->packet_size();
        c->Release();
        if (!p) return MF_E_NOT_INITIALIZED;
        std::vector<StreamConfig *> ss;
        bool ok_s = p->streams(ss);
        p->Release();
        if (!ok_s) return E_OUTOFMEMORY;
        std::vector<WORD> nums, sel;
        if (!tt::try_vec_grow(nums, ss.size()) || !tt::try_vec_grow(sel, ss.size())) {
            release_all(ss);
            return E_OUTOFMEMORY;
        }
        for (StreamConfig *s : ss) {
            WORD n = s->GetStreamNumber();
            nums.push_back(n);
            sel.push_back(n);
        }
        release_all(ss);
        AsfGuard l(lock_);
        init_ = true;
        psize_ = psize;
        preroll_ = fp.preroll;
        all_ = std::move(nums);
        selected_ = std::move(sel);
        pending_ = tt::TryBuf(); asm_.clear(); ready_.clear(); ready_bytes_ = 0;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetFlags(DWORD flags) override
    {
        if (flags & ~3u) return E_INVALIDARG;
        AsfGuard l(lock_);
        flags_ = flags;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetFlags(DWORD *flags) override
    {
        if (!flags) return E_POINTER;
        DWORD fl;
        { AsfGuard l(lock_); fl = flags_; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flags), fl) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SelectStreams(WORD *nums, WORD n) override
    {
        if (n && !nums) return E_INVALIDARG;
        std::vector<WORD> req;
        if (n) {
            if (!tt::try_vec_grow(req, n)) return E_OUTOFMEMORY;
            req.resize(n);
            if (!tt_peek_copy(req.data(), nums, (size_t)n * sizeof(WORD))) return E_INVALIDARG;
        }
        AsfGuard l(lock_);
        if (!init_) return MF_E_NOT_INITIALIZED;
        std::vector<WORD> sel;
        if (n && !tt::try_vec_grow(sel, n)) return E_OUTOFMEMORY;
        for (WORD i = 0; i < n; i++) {
            bool known = false;
            for (WORD w : all_) known |= w == req[i];
            if (!known) return MF_E_INVALIDSTREAMNUMBER;
            sel.push_back(req[i]);
        }
        selected_ = std::move(sel);
        return S_OK;
    }
    HRESULT WINAPI GetSelectedStreams(WORD *nums, WORD *n) override
    {
        WORD cap = 0;
        if (!n || !tt_mem_writable(n, sizeof(*n)) || !tt_peek_u16(n, &cap)) return E_POINTER;
        std::vector<WORD> sel;
        {
            AsfGuard l(lock_);
            if (!init_) return MF_E_NOT_INITIALIZED;
            if (!tt::try_vec_grow(sel, selected_.size())) return E_OUTOFMEMORY;
            sel = selected_;
        }
        WORD need = (WORD)sel.size();
        if (!nums || cap < need) {
            if (!asf_poke_u16(n, need)) return E_POINTER;
            return nums ? MF_E_BUFFERTOOSMALL : S_OK;
        }
        if (need && !tt_poke_copy(nums, sel.data(), (size_t)need * sizeof(WORD))) return E_INVALIDARG;
        if (!asf_poke_u16(n, need)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI ParseData(IMFMediaBuffer_ *buf, DWORD offset, DWORD length) override
    {
        if (!buf) return E_POINTER;
        if (!tt_probe_com_iface(buf, 5, true)) return E_INVALIDARG;
        {
            AsfGuard l(lock_);
            if (!init_) return MF_E_NOT_INITIALIZED;
        }
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        auto *copy = new (std::nothrow) tt::TryBuf();
        if (!copy) return E_OUTOFMEMORY;
        refs.hold(copy, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        BYTE *data = nullptr;
        DWORD max = 0, cur = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = buf->Lock(&data, &max, &cur); }
        if (hr < 0) return hr;
        refs.hold(buf, unwind_unlock_buf);
        if (offset > cur || (length && length > cur - offset)) hr = E_INVALIDARG;
        else {
            DWORD n = length ? length : cur - offset;
            uintptr_t start = 0;
            if (n && (!data || !tt::checked_add<uintptr_t>((uintptr_t)data, offset, &start) ||
                      !tt_mem_readable((const void *)start, n))) hr = E_INVALIDARG;
            else if (n && !copy->append((const void *)start, n)) hr = E_OUTOFMEMORY;
        }
        refs.undo(buf);
        if (hr < 0) return hr;
        AsfGuard l(lock_);
        if (!init_) return MF_E_NOT_INITIALIZED;
        if (!pending_.append(copy->data(), copy->size())) return E_OUTOFMEMORY;
        size_t at = 0;
        std::vector<Payload> payloads;
        while (psize_ && pending_.size() - at >= psize_) {
            payloads.clear();
            uint32_t send = 0;
            if (parse_packet((const uint8_t *)pending_.data() + at, psize_, &payloads, &send)) {   /* a bad packet is skipped, as Windows' */
                last_send_ = send;
                for (const Payload &p : payloads) {
                    if (!deliver(p)) { hr = E_OUTOFMEMORY; break; }
                }
                if (hr == E_OUTOFMEMORY) break;
            } else hr = MF_E_ASF_INVALIDDATA_;
            at += psize_;
        }
        if (at) pending_.drop_front(at);
        return hr;
    }
    HRESULT WINAPI GetNextSample(DWORD *status, WORD *num, IMFSample_ **out) override
    {
        if (!asf_mem_writable_ms(status, sizeof(*status)) ||
            !asf_mem_writable_ms(out, sizeof(*out)) ||
            (num && !asf_mem_writable_ms(num, sizeof(*num))))
            return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(status), 0u) || !tt::com_clear(out))
            return E_POINTER;
        Ready r;
        bool more;
        {
            AsfGuard l(lock_);
            if (!init_) return MF_E_NOT_INITIALIZED;
            if (ready_.empty()) return S_OK;
            r = std::move(ready_.front());
            ready_.pop_front();
            ready_bytes_ -= r.data.size();
            more = !ready_.empty();
        }
        IMFSample_ *smp = nullptr;
        HRESULT hr = make_sample((const uint8_t *)r.data.data(), r.data.size(), r.time, r.key, &smp);
        if (hr < 0) return hr;
        if ((num && !asf_poke_u16(num, r.stream)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(status), more ? ASF_STATUSFLAGS_INCOMPLETE : 0u)) {
            smp->Release();
            return E_POINTER;
        }
        return tt::com_publish_owned(out, smp);
    }
    HRESULT WINAPI Flush() override
    {
        AsfGuard l(lock_);
        pending_ = tt::TryBuf(); asm_.clear(); ready_.clear(); ready_bytes_ = 0;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetLastSendTime(DWORD *ms) override
    {
        if (!ms) return E_POINTER;
        DWORD t;
        { AsfGuard l(lock_); t = last_send_; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ms), t) ? S_OK : E_POINTER;
    }
};

/* ================================================================== multiplexer */

class Multiplexer final : public tt::Com<Multiplexer, IMFASFMultiplexer_> {
    AsfLock lock_;
    bool init_ = false;
    DWORD flags_ = 0, tolerance_ = 3000;
    MuxCore mux_;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFASFMultiplexer }); }
    HRESULT WINAPI Initialize(IMFASFContentInfo_ *ci) override
    {
        ContentInfo *c = our_content_info(ci);
        if (!c) return E_INVALIDARG;
        if (!tt::try_alloc_probe(((sizeof(MuxCore::Packet) > 512u ? sizeof(MuxCore::Packet) : 512u) + 16u * sizeof(void *)))) { c->Release(); return E_OUTOFMEMORY; }
        MuxCore m;
        HRESULT hr = m.init(c);
        c->Release();
        if (hr < 0) return hr;
        AsfGuard l(lock_);
        mux_ = std::move(m);
        init_ = true;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetFlags(DWORD flags) override
    {
        if (flags & ~1u) return E_INVALIDARG;
        AsfGuard l(lock_);
        flags_ = flags;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetFlags(DWORD *flags) override
    {
        if (!flags) return E_POINTER;
        DWORD fl;
        { AsfGuard l(lock_); fl = flags_; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flags), fl) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI ProcessSample(WORD num, IMFSample_ *sample, LONGLONG adjust) override
    {
        if (!sample) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<tt::IUnknown *>(this));
        std::unique_ptr<ExtractWork> work(new (std::nothrow) ExtractWork());
        if (!work) return E_OUTOFMEMORY;
        tt::UnwindUndo work_u(work.get(), unwind_delete_extract_work);
        bool audio = false;
        {
            AsfGuard l(lock_);
            if (!init_) return MF_E_NOT_INITIALIZED;
            MuxCore::Stream *st = mux_.find(num);
            if (!st) return MF_E_INVALIDSTREAMNUMBER;
            if (!tt::try_vec_grow(work->exts, st->exts.size())) return E_OUTOFMEMORY;
            work->exts = st->exts;
            audio = st->audio;
        }
        HRESULT hr = extract_sample(sample, num, adjust, work->exts, audio, &work->s);   /* program calls, unlocked */
        if (hr < 0) return hr;
        AsfGuard l(lock_);
        return mux_.add(work->s);
    }
    HRESULT WINAPI GetNextPacket(DWORD *status, IMFSample_ **out) override
    {
        if (!asf_mem_writable_ms(status, sizeof(*status)) || !asf_mem_writable_ms(out, sizeof(*out))) return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(status), 0u) || !tt::com_clear(out)) return E_POINTER;
        MuxCore::Packet p;
        bool more;
        {
            AsfGuard l(lock_);
            if (!init_) return MF_E_NOT_INITIALIZED;
            if (mux_.ready.empty()) return S_OK;
            p = std::move(mux_.ready.front());
            mux_.ready.pop_front();
            more = !mux_.ready.empty();
        }
        IMFSample_ *smp = nullptr;
        HRESULT hr = make_sample(p.bytes.data(), p.bytes.size(), (LONGLONG)p.send_ms * 10000, false, &smp);
        if (hr < 0) return hr;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(status), more ? ASF_STATUSFLAGS_INCOMPLETE : 0u)) {
            smp->Release();
            return E_POINTER;
        }
        return tt::com_publish_owned(out, smp);
    }
    HRESULT WINAPI Flush() override
    {
        AsfGuard l(lock_);
        if (!init_) return MF_E_NOT_INITIALIZED;
        return mux_.flush() ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI End(IMFASFContentInfo_ *ci) override
    {
        ContentInfo *c = our_content_info(ci);
        if (!c) return E_INVALIDARG;
        QWORD packets, play, send;
        DWORD psize;
        HRESULT hr = MF_E_NOT_INITIALIZED;
        {
            AsfGuard l(lock_);
            if (init_) {
                if (!mux_.flush()) {
                    hr = E_OUTOFMEMORY;
                } else {
                    hr = S_OK;
                    packets = mux_.packets; play = mux_.play_duration(); send = (QWORD)mux_.last_send * 10000; psize = mux_.psize;
                }
            }
        }
        if (hr < 0) { c->Release(); return hr; }
        c->set_stats(packets, play, send, psize, false);
        c->Release();
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetStatistics(WORD num, ASF_MUX_STATISTICS_ *stats) override
    {
        if (!stats) return E_POINTER;
        DWORD written = 0;
        {
            AsfGuard l(lock_);
            if (!init_) return MF_E_NOT_INITIALIZED;
            MuxCore::Stream *st = mux_.find(num);
            if (!st) return MF_E_INVALIDSTREAMNUMBER;
            written = st->written;
        }
        ASF_MUX_STATISTICS_ st = { written, 0 };
        return tt_poke_copy(stats, &st, sizeof st) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP SetSyncTolerance(DWORD ms) override { AsfGuard l(lock_); tolerance_ = ms; return S_OK; }
};

/* ================================================================== indexer (simple index objects) */

class Indexer final : public tt::Com<Indexer, IMFASFIndexer_> {
    struct KeyEntry { uint64_t time; uint32_t pkt; };
    struct Index {
        WORD stream = 0;
        QWORD interval = 10000000;   /* 100 ns; 1 s by default */
        bool generate = false;
        std::vector<std::pair<uint32_t, uint16_t>> entries;   /* packet number, packet count */
        std::vector<KeyEntry> keys;                           /* key frame time (100 ns), packet number */
    };
    AsfLock lock_;
    bool init_ = false;
    DWORD flags_ = 0, psize_ = 0;
    QWORD preroll_ = 0, header_size_ = 0, packets_ = 0, play_ = 0, seen_ = 0;
    GUID file_id_ = {};
    std::vector<WORD> streams_, video_;
    std::vector<Index> idx_;
    std::vector<uint8_t> completed_;

    Index *find(WORD n) { for (Index &i : idx_) if (i.stream == n) return &i; return nullptr; }
    bool known(WORD n) const { for (WORD w : streams_) if (w == n) return true; return false; }
    static HRESULT check_id(const ASF_INDEX_IDENTIFIER_ *id, ASF_INDEX_IDENTIFIER_ *out)
    {
        if (!id) return E_POINTER;
        if (!tt_peek_copy(out, id, sizeof *out) || !guid_eq(out->guidIndexType, GUID_NULL_)) return E_INVALIDARG;   /* time indexes only */
        return S_OK;
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFASFIndexer }); }
    HRESULT WINAPI TT_NOSP SetFlags(DWORD flags) override
    {
        if (flags & ~7u) return E_INVALIDARG;
        AsfGuard l(lock_);
        if (init_) return MF_E_INVALIDREQUEST;
        flags_ = flags;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetFlags(DWORD *flags) override
    {
        if (!flags) return E_POINTER;
        DWORD fl;
        { AsfGuard l(lock_); fl = flags_; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flags), fl) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Initialize(IMFASFContentInfo_ *ci) override
    {
        ContentInfo *c = our_content_info(ci);
        if (!c) return E_INVALIDARG;
        Profile *p = c->profile();
        FileProps fp = c->props();
        DWORD psize = c->packet_size();
        QWORD hsize = c->header_size();
        c->Release();
        if (!p) return MF_E_NOT_INITIALIZED;
        std::vector<StreamConfig *> ss;
        bool ok_s = p->streams(ss);
        p->Release();
        if (!ok_s) return E_OUTOFMEMORY;
        std::vector<WORD> nums, video;
        if (!tt::try_vec_grow(nums, ss.size()) || !tt::try_vec_grow(video, ss.size())) {
            release_all(ss);
            return E_OUTOFMEMORY;
        }
        for (StreamConfig *s : ss) {
            WORD n; IMFMediaType_ *t = nullptr;
            s->snapshot(&n, &t, nullptr);
            GUID major = {};
            if (t) { t->GetGUID(MF_MT_MAJOR_TYPE, &major); t->Release(); }
            nums.push_back(n);
            if (guid_eq(major, MFMediaType_Video)) video.push_back(n);
        }
        release_all(ss);
        if (video.empty()) video = nums;
        AsfGuard l(lock_);
        init_ = true;
        psize_ = psize; preroll_ = fp.preroll; header_size_ = hsize; packets_ = fp.packets; file_id_ = fp.file_id;
        QWORD pr100 = ms_to_100ns_u(fp.preroll);
        play_ = fp.play_duration > pr100 ? fp.play_duration - pr100 : 0;
        streams_ = std::move(nums);
        video_ = std::move(video);
        idx_.clear(); completed_.clear(); seen_ = 0;
        return S_OK;
    }
    HRESULT WINAPI GetIndexPosition(IMFASFContentInfo_ *ci, QWORD *offset) override
    {
        if (!offset) return E_POINTER;
        ContentInfo *c = our_content_info(ci);
        if (!c) return E_INVALIDARG;
        QWORD h = c->header_size(), packets = c->props().packets;
        DWORD psize = c->packet_size();
        c->Release();
        if (!h) return MF_E_NOT_INITIALIZED;
        uint64_t data_bytes = 0, pos = 0;
        if (!tt::checked_mul(packets, (uint64_t)psize, &data_bytes) || !tt::checked_add(h, data_bytes, &pos))
            return MF_E_ASF_INVALIDDATA_;
        return tt_poke_copy(offset, &pos, sizeof pos) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetIndexByteStreams(IMFByteStream_ **bss, DWORD n) override
    {
        if (!bss) return E_POINTER;
        IMFByteStream_ *bs = nullptr;
        if (n != 1 || !tt_peek_copy(&bs, bss, sizeof bs) || !bs) return E_INVALIDARG;
        {
            AsfGuard l(lock_);
            if (!init_) return MF_E_NOT_INITIALIZED;
        }
        if (!tt_probe_com_iface(bs, 10, true)) return E_INVALIDARG;
        tt::SelfPin<Indexer> self_pin(this);
        struct LenPos { QWORD len, pos; };
        auto *lp = static_cast<LenPos *>(tt_heap_alloc(sizeof(LenPos), true));
        if (!lp) return E_OUTOFMEMORY;
        tt::UnwindUndo lp_undo(lp, tt_heap_free);
        HRESULT hr;
        { tt::AppCall app; hr = bs->GetLength(&lp->len); }
        if (hr >= 0) { tt::AppCall app; hr = bs->GetCurrentPosition(&lp->pos); }
        QWORD len = lp->len, pos = lp->pos;
        lp_undo.end();
        tt_heap_free(lp);
        if (hr < 0) return hr;
        if (pos > len) return MF_E_ASF_INVALIDDATA_;
        if (len - pos > SIZE_MAX) return E_OUTOFMEMORY;
        size_t total = (size_t)(len - pos);
        tt::TryBuf data;
        hr = tt_bytestream_read_all(bs, data, total);
        if (hr < 0) return hr;
        std::vector<Index> found;
        tt::ByteReader r((const uint8_t *)data.data(), data.size());
        while (r.remaining() >= 24) {
            GUID g; uint64_t size = 0;
            read_guid(r, &g); r.read_u64(&size);
            if (size < 24 || size - 24 > r.remaining()) return MF_E_ASF_INVALIDDATA_;
            tt::ByteReader body = r.sub((size_t)size - 24);
            if (!guid_eq(g, ASF_Simple_Index_Object)) continue;
            GUID fid; uint64_t interval; uint32_t maxcount, count;
            if (!read_guid(body, &fid) || !body.read_u64(&interval) || !body.read_u32(&maxcount) || !body.read_u32(&count) ||
                count > body.remaining() / 6 || !interval) {
                return MF_E_ASF_INVALIDDATA_;
            }
            Index ix;
            ix.interval = interval;
            if (count && !tt::try_vec_grow(ix.entries, count)) return E_OUTOFMEMORY;
            for (uint32_t i = 0; i < count; i++) {
                uint32_t pkt = 0; uint16_t cnt = 0;
                body.read_u32(&pkt); body.read_u16(&cnt);
                ix.entries.emplace_back(pkt, cnt);
            }
            if (!tt::try_vec_grow(found, found.size() + 1u)) return E_OUTOFMEMORY;
            found.push_back(std::move(ix));
        }
        {
            AsfGuard l(lock_);
            size_t add = 0;
            for (size_t i = 0; i < found.size() && i < video_.size(); i++) if (!find(video_[i])) add++;
            if (add && !tt::try_vec_grow(idx_, idx_.size() + add)) return E_OUTOFMEMORY;
            for (size_t i = 0; i < found.size() && i < video_.size(); i++) {   /* simple indexes follow the video streams */
                found[i].stream = video_[i];
                Index *have = find(video_[i]);
                if (have) *have = std::move(found[i]); else idx_.push_back(std::move(found[i]));
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetIndexByteStreamCount(DWORD *n) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetIndexStatus(ASF_INDEX_IDENTIFIER_ *id, BOOL *indexed, BYTE *desc, DWORD *cb) override
    {
        ASF_INDEX_IDENTIFIER_ id_copy = {};
        HRESULT hr = check_id(id, &id_copy);
        if (hr < 0) return hr;
        if (!indexed || !tt_mem_writable(indexed, sizeof(*indexed))) return E_POINTER;
        DWORD had = 0;
        if (cb) {
            if (!tt_mem_writable(cb, sizeof(*cb)) || !tt_peek_copy(&had, cb, sizeof had)) return E_INVALIDARG;
            if (desc && had >= sizeof(ASF_INDEX_DESCRIPTOR_) && !tt_mem_writable(desc, sizeof(ASF_INDEX_DESCRIPTOR_)))
                return E_INVALIDARG;
        }
        BOOL is_indexed = FALSE;
        uint64_t interval = 10000000;
        {
            AsfGuard l(lock_);
            if (!init_) return MF_E_NOT_INITIALIZED;
            if (!known(id_copy.wStreamNumber)) return MF_E_INVALIDSTREAMNUMBER;
            Index *ix = find(id_copy.wStreamNumber);
            is_indexed = (ix && (!ix->entries.empty() || ix->generate)) ? TRUE : FALSE;
            if (ix) interval = ix->interval;
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(indexed), (uint32_t)is_indexed)) return E_POINTER;
        if (!cb) return S_OK;
        if (!desc || had < sizeof(ASF_INDEX_DESCRIPTOR_)) {
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cb), (DWORD)sizeof(ASF_INDEX_DESCRIPTOR_))) return E_INVALIDARG;
            return desc || had ? MF_E_BUFFERTOOSMALL : S_OK;
        }
        ASF_INDEX_DESCRIPTOR_ d = {};
        d.Identifier = id_copy;
        d.cPerEntryBytes = 6;
        d.dwInterval = (DWORD)(interval / 10000);
        if (!tt_poke_copy(desc, &d, sizeof d) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cb), (DWORD)sizeof d)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI SetIndexStatus(BYTE *desc, DWORD cb, BOOL generate) override
    {
        if (!desc) return E_POINTER;
        ASF_INDEX_DESCRIPTOR_ d;
        if (cb < sizeof(ASF_INDEX_DESCRIPTOR_) || !tt_peek_copy(&d, desc, sizeof d)) return E_INVALIDARG;
        ASF_INDEX_IDENTIFIER_ id_copy = {};
        HRESULT hr = check_id(&d.Identifier, &id_copy);
        if (hr < 0) return hr;
        AsfGuard l(lock_);
        if (!init_) return MF_E_NOT_INITIALIZED;
        if (!known(id_copy.wStreamNumber)) return MF_E_INVALIDSTREAMNUMBER;
        Index *ix = find(id_copy.wStreamNumber);
        if (!generate) {
            if (ix) ix->generate = false;
            return S_OK;
        }
        if (!ix) {
            if (!tt::try_vec_grow(idx_, idx_.size() + 1u)) return E_OUTOFMEMORY;
            idx_.push_back(Index{ id_copy.wStreamNumber });
            ix = &idx_.back();
        }
        ix->generate = true;
        ix->interval = (QWORD)(d.dwInterval ? d.dwInterval : 1000) * 10000;
        return S_OK;
    }
    HRESULT WINAPI GetSeekPositionForValue(const PROPVARIANT *value, ASF_INDEX_IDENTIFIER_ *id, QWORD *offset, LONGLONG *approx, DWORD *payload) override
    {
        ASF_INDEX_IDENTIFIER_ id_copy = {};
        HRESULT hr = check_id(id, &id_copy);
        if (hr < 0) return hr;
        if (!value || !offset) return E_POINTER;
        if (!tt_mem_writable(offset, sizeof(*offset)) ||
            (approx && !tt_mem_writable(approx, sizeof(*approx))) ||
            (payload && !tt_mem_writable(payload, sizeof(*payload))))
            return E_POINTER;
        PROPVARIANT val_copy = {};
        if (!tt_peek_copy(&val_copy, value, sizeof val_copy) || val_copy.vt != VT_I8 || val_copy.hVal < 0) return E_INVALIDARG;
        WORD snum = id_copy.wStreamNumber;
        QWORD tval = (QWORD)val_copy.hVal;
        QWORD out_off = 0;
        LONGLONG out_approx = 0;
        {
            AsfGuard l(lock_);
            if (!init_) return MF_E_NOT_INITIALIZED;
            Index *ix = find(snum);
            if (!ix || ix->entries.empty()) return MF_E_ASF_NOINDEX_;
            QWORD i = tval / ix->interval;
            if (play_ && tval > play_) return MF_E_ASF_OUTOFRANGE_;
            if (i >= ix->entries.size()) i = ix->entries.size() - 1;
            out_off = (QWORD)ix->entries[(size_t)i].first * psize_;
            out_approx = (LONGLONG)(i * ix->interval);
        }
        if (!asf_poke_u64(offset, out_off)) return E_POINTER;
        if (approx && !asf_poke_u64(approx, (uint64_t)out_approx)) return E_POINTER;
        if (payload && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(payload), 0u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GenerateIndexEntries(IMFSample_ *packet) override
    {
        if (!packet) return E_POINTER;
        DWORD psize;
        {
            AsfGuard l(lock_);
            if (!init_) return MF_E_NOT_INITIALIZED;
            psize = psize_;
        }
        tt::TryBuf bytes;
        HRESULT hr = sample_bytes(packet, &bytes, MAX_PACKET_SIZE);   /* program sample, unlocked */
        if (hr < 0) return hr;
        if (bytes.size() != psize) return E_INVALIDARG;
        std::vector<Payload> payloads;
        uint32_t send;
        if (!parse_packet((const uint8_t *)bytes.data(), bytes.size(), &payloads, &send)) return MF_E_ASF_INVALIDDATA_;
        AsfGuard l(lock_);
        for (const Payload &p : payloads) {
            Index *ix = find(p.stream);
            if (!ix || !ix->generate || !p.key || p.offset) continue;
            QWORD t = p.pres_ms > preroll_ ? ms_to_100ns_u(p.pres_ms - preroll_) : 0;
            if (seen_ > 0xFFFFFFFFu) continue;
            if (!tt::try_vec_grow(ix->keys, ix->keys.size() + 1u)) return E_OUTOFMEMORY;
            ix->keys.push_back({ t, (uint32_t)seen_ });
        }
        seen_++;
        return S_OK;
    }
    HRESULT WINAPI CommitIndex(IMFASFContentInfo_ *ci) override
    {
        ContentInfo *c = our_content_info(ci);
        GUID fid = {};
        QWORD play = 0;
        if (c) {
            FileProps fp = c->props();
            fid = fp.file_id;
            QWORD pr100 = ms_to_100ns_u(fp.preroll);
            play = fp.play_duration > pr100 ? fp.play_duration - pr100 : 0;
            c->Release();
        }
        AsfGuard l(lock_);
        if (!init_) return MF_E_NOT_INITIALIZED;
        if (!guid_eq(fid, GUID_NULL_)) file_id_ = fid;
        if (play) play_ = play;
        Out o;
        for (Index &ix : idx_) {
            if (!ix.generate) continue;
            if (!ix.interval) return E_INVALIDARG;
            QWORD last = play_;
            for (auto &k : ix.keys) if (k.time > last) last = k.time;
            QWORD q = last / ix.interval;
            if (q >= (QWORD)UINT32_MAX || q + 1 > (QWORD)SIZE_MAX) return E_OUTOFMEMORY;
            size_t count = (size_t)(q + 1);
            size_t obj_bytes = 0, out_need = 0;
            if (!tt::checked_mul(count, (size_t)6u, &obj_bytes) ||
                !tt::checked_add(obj_bytes, (size_t)56u, &obj_bytes) ||
                !tt::checked_add(o.v.size(), obj_bytes, &out_need))
                return E_OUTOFMEMORY;
            ix.entries.clear();
            if (!tt::try_vec_grow(ix.entries, count) || !tt::try_vec_grow(o.v, out_need)) {
                std::vector<std::pair<uint32_t, uint16_t>>().swap(ix.entries);
                return E_OUTOFMEMORY;
            }
            size_t k = 0;
            uint32_t pkt = ix.keys.empty() ? 0 : ix.keys[0].pkt;
            for (size_t i = 0; i < count; i++) {   /* the last key frame at or before each interval mark */
                while (k < ix.keys.size() && ix.keys[k].time <= (QWORD)i * ix.interval) pkt = ix.keys[k++].pkt;
                ix.entries.emplace_back(pkt, 1);
            }
            size_t at = o.begin_object(ASF_Simple_Index_Object);
            o.guid(file_id_); o.u64(ix.interval); o.u32(1); o.u32((uint32_t)ix.entries.size());
            for (auto &e : ix.entries) { o.u32(e.first); o.u16(e.second); }
            o.end_object(at);
        }
        if (!o.ok) return E_OUTOFMEMORY;
        completed_ = std::move(o.v);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetIndexWriteSpace(QWORD *cb) override
    {
        if (!cb) return E_POINTER;
        QWORD sz = 0;
        {
            AsfGuard l(lock_);
            if (!init_) return MF_E_NOT_INITIALIZED;
            sz = completed_.size();
        }
        return asf_poke_u64(cb, sz) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetCompletedIndex(IMFMediaBuffer_ *buf, QWORD offset) override
    {
        if (!buf) return E_POINTER;
        if (!tt_probe_com_iface(buf, 8, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        DWORD want = 0;
        HRESULT hr;
        { tt::AppCall app; hr = buf->GetMaxLength(&want); }
        if (hr < 0) return hr;
        auto *part = new (std::nothrow) tt::TryBuf();
        if (!part) return E_OUTOFMEMORY;
        refs.hold(part, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        {
            AsfGuard l(lock_);
            if (!init_) return MF_E_NOT_INITIALIZED;
            if (offset > completed_.size()) return E_INVALIDARG;
            size_t rem = completed_.size() - (size_t)offset;
            size_t take = rem < want ? rem : (size_t)want;
            if (take && !part->append(completed_.data() + (size_t)offset, take)) return E_OUTOFMEMORY;
        }
        BYTE *data = nullptr;
        DWORD max = 0, cur = 0;
        { tt::AppCall app; hr = buf->Lock(&data, &max, &cur); }
        if (hr < 0) return hr;
        refs.hold(buf, unwind_unlock_buf);
        DWORD n = part->size() < max ? (DWORD)part->size() : max;
        if (n && (!data || !tt_mem_writable(data, n) || !tt_poke_copy(data, part->data(), n))) return E_INVALIDARG;
        refs.undo(buf);
        { tt::AppCall app; hr = buf->SetCurrentLength(n); }
        return hr;
    }
};

/* ================================================================== stream selector */

class StreamSelector final : public tt::Com<StreamSelector, IMFASFStreamSelector_> {
    /* one output per stream (mutual exclusions are not merged into outputs) */
    AsfLock lock_;
    std::vector<WORD> streams_;
    std::vector<DWORD> bitrates_;
    std::vector<int> overrides_;
    DWORD flags_ = 0;
public:
    HRESULT init(Profile *p)
    {
        std::vector<StreamConfig *> ss;
        if (!p->streams(ss)) return E_OUTOFMEMORY;
        if (!tt::try_vec_grow(streams_, ss.size()) ||
            !tt::try_vec_grow(bitrates_, ss.size()) ||
            !tt::try_vec_grow(overrides_, ss.size())) {
            release_all(ss);
            return E_OUTOFMEMORY;
        }
        for (StreamConfig *s : ss) {
            WORD n; IMFMediaType_ *t = nullptr;
            s->snapshot(&n, &t, nullptr);
            UINT br = 0;
            if (t) { t->GetUINT32(MF_MT_AVG_BITRATE, &br); t->Release(); }
            streams_.push_back(n);
            bitrates_.push_back(br);
            overrides_.push_back(ASF_STATUS_ALLDATAUNITS);
        }
        release_all(ss);
        return S_OK;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFASFStreamSelector }); }
    HRESULT WINAPI TT_NOSP GetStreamCount(DWORD *n) override
    {
        if (!n) return E_POINTER;
        DWORD cnt;
        { AsfGuard l(lock_); cnt = (DWORD)streams_.size(); }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetOutputCount(DWORD *n) override
    {
        if (!n) return E_POINTER;
        DWORD cnt;
        { AsfGuard l(lock_); cnt = (DWORD)streams_.size(); }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetOutputStreamCount(DWORD out, DWORD *n) override
    {
        if (!asf_mem_writable_ms(n, sizeof(*n))) return E_POINTER;
        { AsfGuard l(lock_); if (out >= streams_.size()) return MF_E_INVALIDINDEX; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), 1u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetOutputStreamNumbers(DWORD out, WORD *nums) override
    {
        if (!nums) return E_POINTER;
        WORD num = 0;
        {
            AsfGuard l(lock_);
            if (out >= streams_.size()) return MF_E_INVALIDINDEX;
            num = streams_[out];
        }
        if (!asf_mem_writable_ms(nums, sizeof(num))) return E_INVALIDARG;
        return asf_poke_u16(nums, num) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetOutputFromStream(WORD num, DWORD *out) override
    {
        if (!asf_mem_writable_ms(out, sizeof(*out))) return E_POINTER;
        DWORD idx = 0;
        bool found = false;
        {
            AsfGuard l(lock_);
            for (size_t i = 0; i < streams_.size(); i++)
                if (streams_[i] == num) { idx = (DWORD)i; found = true; break; }
        }
        if (!found) return MF_E_INVALIDSTREAMNUMBER;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), idx) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetOutputOverride(DWORD out, int *sel) override
    {
        if (!asf_mem_writable_ms(sel, sizeof(*sel))) return E_POINTER;
        int val = 0;
        {
            AsfGuard l(lock_);
            if (out >= overrides_.size()) return MF_E_INVALIDINDEX;
            val = overrides_[out];
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(sel), (uint32_t)val) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP SetOutputOverride(DWORD out, int sel) override
    {
        if (sel < 0 || sel > ASF_STATUS_ALLDATAUNITS) return E_INVALIDARG;
        AsfGuard l(lock_);
        if (out >= overrides_.size()) return MF_E_INVALIDINDEX;
        overrides_[out] = sel;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetOutputMutexCount(DWORD out, DWORD *n) override
    {
        if (!asf_mem_writable_ms(n, sizeof(*n))) return E_POINTER;
        { AsfGuard l(lock_); if (out >= streams_.size()) return MF_E_INVALIDINDEX; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), 0u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetOutputMutex(DWORD out, DWORD, tt::IUnknown **m) override
    {
        if (!tt::com_clear(m)) return E_POINTER;
        (void)out;
        return MF_E_INVALIDINDEX;   /* no output has a mutex */
    }
    HRESULT WINAPI SetOutputMutexSelection(DWORD, DWORD, WORD) override { return MF_E_INVALIDINDEX; }
    HRESULT WINAPI TT_NOSP GetBandwidthStepCount(DWORD *n) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), 1u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetBandwidthStep(DWORD step, DWORD *bitrate, WORD *nums, int *sels) override
    {
        if (!asf_mem_writable_ms(bitrate, sizeof(*bitrate))) return E_POINTER;
        if (step) return MF_E_INVALIDINDEX;
        uint64_t sum = 0;
        std::vector<WORD> st;
        {
            AsfGuard l(lock_);
            for (DWORD b : bitrates_) sum += b;
            if (!tt::try_vec_grow(st, streams_.size())) return E_OUTOFMEMORY;
            st = streams_;
        }
        size_t n = st.size();
        size_t nbytes = 0, sbytes = 0;
        if (nums && n && (!tt::checked_mul(n, sizeof(WORD), &nbytes) || !tt_mem_writable(nums, nbytes))) return E_INVALIDARG;
        if (sels && n && (!tt::checked_mul(n, sizeof(int), &sbytes) || !tt_mem_writable(sels, sbytes))) return E_INVALIDARG;
        DWORD br = sum > 0xFFFFFFFFu ? 0xFFFFFFFFu : (DWORD)sum;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(bitrate), br)) return E_POINTER;
        if (nums && n && !tt_poke_copy(nums, st.data(), nbytes)) return E_INVALIDARG;
        if (sels) {
            for (size_t i = 0; i < n; i++)
                if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&sels[i]), (uint32_t)ASF_STATUS_ALLDATAUNITS)) return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP BitrateToStepNumber(DWORD bitrate, DWORD *step) override
    {
        (void)bitrate;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(step), 0u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP SetStreamSelectorFlags(DWORD flags) override
    {
        if (flags & ~3u) return E_INVALIDARG;
        AsfGuard l(lock_);
        flags_ = flags;
        return S_OK;
    }
};
}   /* namespace */

/* ================================================================== the indexer byte stream */

namespace {
constexpr HRESULT E_ACCESSDENIED_ = (HRESULT)0x80070005;

pthread_mutex_t read_result_live_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<const void *> live_read_results;

/* the byte count of one BeginRead, carried as its async result's object */
class ReadResult final : public tt::Com<ReadResult, tt::IUnknown> {
    LONG own_refs_ = 1;
    static WINAPI __attribute__((noinline, cold)) void destroy_ms(ReadResult *self) { self->unreg(); delete self; }
public:
    ULONG got = 0;
    ReadResult() = default;
    bool publish()
    {
        tt::SysvScopedLock l(read_result_live_lock);
        if (!tt::try_hash_insert_probe(live_read_results)) return false;
        live_read_results.insert(static_cast<tt::IUnknown *>(this));
        return true;
    }
    void unreg()
    {
        tt::SysvScopedLock l(read_result_live_lock);
        live_read_results.erase(static_cast<tt::IUnknown *>(this));
    }
    ~ReadResult() { unreg(); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, {}); }
};

ReadResult *acquire_own_read_result(tt::IUnknown *obj)
{
    if (!obj) return nullptr;
    tt::SysvScopedLock l(read_result_live_lock);
    if (!live_read_results.count(obj)) return nullptr;
    ReadResult *rr = static_cast<ReadResult *>(obj);
    return rr->try_addref() ? rr : nullptr;
}

/* read-only view of a byte stream from `base` on (where the index objects of an ASF file start) */
class IndexerByteStream final : public tt::Com<IndexerByteStream, IMFByteStream_> {
    LONG own_refs_ = 1;
    AsfLock lock_;
    IMFByteStream_ *inner_;
    QWORD base_, pos_ = 0;
public:
    /* Takes an already-AddRef'd inner stream (no guest AppCall inside ctor). */
    IndexerByteStream(IMFByteStream_ *inner, QWORD base) : inner_(inner), base_(base) {}
    ~IndexerByteStream() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<IndexerByteStream *>(p);
        if (!self || tt_unwind_ending) return;
        if (auto *in = self->inner_) {
            self->inner_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy, false, true);
            tt::com_release_safe(in);
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(IndexerByteStream *self) { destroy(self); }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFByteStream }); }
    HRESULT WINAPI TT_NOSP GetCapabilities(DWORD *caps) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(caps), (uint32_t)(1 | 4)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetLength(QWORD *len) override
    {
        if (!len || !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        tt::SelfPin<IndexerByteStream> self_pin(this);
        QWORD l = 0;
        HRESULT hr;
        { tt::AppCall app; hr = inner_->GetLength(&l); }
        if (hr >= 0) {
            QWORD out_l = l > base_ ? l - base_ : 0;
            if (!asf_poke_u64(len, out_l)) hr = E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI SetLength(QWORD) override { return E_ACCESSDENIED_; }
    HRESULT WINAPI TT_NOSP GetCurrentPosition(QWORD *pos) override
    {
        if (!asf_mem_writable_ms(pos, sizeof(*pos))) return E_POINTER;
        QWORD p;
        { AsfGuard l(lock_); p = pos_; }
        return asf_poke_u64(pos, p) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP SetCurrentPosition(QWORD pos) override
    {
        if (pos > ~0ull - base_) return E_INVALIDARG;
        AsfGuard l(lock_);
        pos_ = pos;
        return S_OK;
    }
    HRESULT WINAPI IsEndOfStream(BOOL *eos) override
    {
        if (!eos || !tt_mem_writable(eos, sizeof(*eos))) return E_POINTER;
        tt::SelfPin<IndexerByteStream> self_pin(this);
        QWORD len = 0;
        HRESULT hr = GetLength(&len);
        if (hr >= 0) {
            BOOL e;
            { AsfGuard l(lock_); e = pos_ >= len; }
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(eos), (uint32_t)e)) hr = E_POINTER;
        }
        return hr;
    }
    [[gnu::noinline]] HRESULT WINAPI read_body_ms(BYTE *buf, ULONG n, ULONG *got)
    {
        tt::SelfPin<IndexerByteStream> self_pin(this);
        QWORD p;
        { AsfGuard l(lock_); p = pos_; }
        uint64_t abs_pos = 0;
        if (!tt::checked_add(base_, p, &abs_pos)) return E_INVALIDARG;
        ULONG read_n = 0;
        HRESULT hr;
        { tt::AppCall app; hr = inner_->SetCurrentPosition(abs_pos); if (hr >= 0) hr = inner_->Read(buf, n, &read_n); }
        if (hr >= 0) {
            if (read_n > n) read_n = n;
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), read_n)) {
                hr = E_POINTER;
            } else {
                AsfGuard l(lock_);
                uint64_t next = 0;
                if (tt::checked_add(p, (uint64_t)read_n, &next) && next <= ~0ull - base_) pos_ = next;
                else pos_ = ~0ull - base_;
            }
        }
        return hr;
    }
    HRESULT WINAPI TT_NOSP Read(BYTE *buf, ULONG n, ULONG *got) override
    {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), 0u)) return E_POINTER;
        return read_body_ms(buf, n, got);
    }
    HRESULT WINAPI BeginRead(BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!cb) return E_INVALIDARG;
        ReadResult *rr = new (std::nothrow) ReadResult;
        if (!rr) return E_OUTOFMEMORY;
        HRESULT read_hr = Read(buf, n, &rr->got);
        if (!rr->publish()) { rr->Release(); return E_OUTOFMEMORY; }
        IMFAsyncResult_ *r = nullptr;
        HRESULT hr = tt_mf_create_async_result(rr, cb, state, &r);
        rr->Release();
        if (hr < 0) return hr;
        r->SetStatus(read_hr);
        hr = tt_mf_invoke(r);
        r->Release();
        return hr;
    }
    HRESULT WINAPI EndRead(IMFAsyncResult_ *r, ULONG *got) override
    {
        if (!r || !got) return E_INVALIDARG;
        if (!tt_mem_writable(got, sizeof(*got))) return E_POINTER;
        if (!tt_probe_com_iface(r, 8, true)) return E_INVALIDARG;
        tt::IUnknown *obj = nullptr;
        ReadResult *rr = nullptr;
        HRESULT hr;
        { tt::AppCall ac; hr = r->GetObject(&obj); }
        if (hr >= 0 && obj) {
            rr = acquire_own_read_result(obj);
            if (tt_probe_com_iface(obj, 3, true)) { tt::AppCall ac; obj->Release(); }
        }
        if (!rr) return E_INVALIDARG;
        ULONG out_got = rr->got;
        rr->Release();
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), out_got)) return E_POINTER;
        { tt::AppCall ac; return r->GetStatus(); }
    }
    HRESULT WINAPI Write(const BYTE *, ULONG, ULONG *) override { return E_ACCESSDENIED_; }
    HRESULT WINAPI BeginWrite(const BYTE *, ULONG, IMFAsyncCallback_ *, tt::IUnknown *) override { return E_ACCESSDENIED_; }
    HRESULT WINAPI EndWrite(IMFAsyncResult_ *, ULONG *) override { return E_ACCESSDENIED_; }
    HRESULT WINAPI TT_NOSP Seek(int origin, LONGLONG offset, DWORD flags, QWORD *pos) override
    {
        (void)flags;
        if (pos && !asf_mem_writable_ms(pos, sizeof(*pos))) return E_POINTER;
        QWORD np = 0;
        {
            AsfGuard l(lock_);
            QWORD from = origin == 0 ? 0 : pos_;   /* pos_ <= ~0ull - base_ always */
            if ((origin != 0 && origin != 1)
                || (offset < 0 && (QWORD)-(offset + 1) >= from)
                || (offset > 0 && (QWORD)offset > ~0ull - base_ - from)) return E_INVALIDARG;
            np = from + (QWORD)offset;
            pos_ = np;
        }
        if (pos && !asf_poke_u64(pos, np)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Flush() override { return S_OK; }
    HRESULT WINAPI Close() override { return S_OK; }
};

/* ================================================================== the ASF media sinks */

HRESULT write_all(IMFByteStream_ *bs, const uint8_t *p, size_t n)
{
    return tt_bytestream_write_all(bs, p, n);
}

/* one type per stream: the profile's */
class AsfTypeHandler final : public tt::Com<AsfTypeHandler, IMFMediaTypeHandler_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    ObjRef<IMFMediaType_> *type_;
    GUID major_ = {}, sub_ = {};
public:
    explicit AsfTypeHandler(IMFMediaType_ *t) : type_(t ? new (std::nothrow) ObjRef<IMFMediaType_>(t) : nullptr)   /* takes the reference */
    {
        if (t && !type_) { t->Release(); return; }
        if (type_) {
            type_->ptr->GetGUID(MF_MT_MAJOR_TYPE, &major_);
            type_->ptr->GetGUID(MF_MT_SUBTYPE, &sub_);
        }
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<AsfTypeHandler *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->type_) {
            tt::UnwindUndo retry(self, destroy);
            auto *t = self->type_;
            self->type_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            t->drop();
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(AsfTypeHandler *self) { destroy(self); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    ~AsfTypeHandler() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFMediaTypeHandler }); }
    HRESULT WINAPI IsMediaTypeSupported(IMFMediaType_ *type, IMFMediaType_ **closest) override
    {
        if (closest && !tt::com_clear(closest)) return E_POINTER;
        if (!type) return E_POINTER;
        if (!tt_probe_com_iface(type, 11, true)) return E_INVALIDARG;
        tt::SelfPin<AsfTypeHandler> self_pin(this);
        GUID major = {}, sub = {};
        GUID g_major = MF_MT_MAJOR_TYPE, g_sub = MF_MT_SUBTYPE;
        asm volatile("" : "+m"(g_major), "+m"(g_sub));
        {
            tt::AppCall app;
            type->GetGUID(g_major, &major);
            type->GetGUID(g_sub, &sub);
        }
        HRESULT hr;
        {
            tt::SysvScopedLock l(lock_);
            hr = guid_eq(major, major_) && guid_eq(sub, sub_) ? S_OK : MF_E_INVALIDMEDIATYPE;
        }
        return hr;
    }
    HRESULT WINAPI GetMediaTypeCount(DWORD *n) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), 1u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetMediaTypeByIndex(DWORD i, IMFMediaType_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (i) return MF_E_NO_MORE_TYPES;
        return GetCurrentMediaType(out);
    }
    HRESULT WINAPI SetCurrentMediaType(IMFMediaType_ *type) override
    {
        tt::SelfPin<AsfTypeHandler> self_pin(this);
        HRESULT hr = IsMediaTypeSupported(type, nullptr);
        if (hr < 0) return hr;
        IMFMediaType_ *copy = nullptr;
        hr = clone_type(type, &copy);
        if (hr < 0) return hr;
        ObjRef<IMFMediaType_> *next = new (std::nothrow) ObjRef<IMFMediaType_>(copy);
        if (!next) { copy->Release(); return E_OUTOFMEMORY; }
        ObjRef<IMFMediaType_> *old;
        { tt::SysvScopedLock l(lock_); old = type_; type_ = next; }
        if (old) old->drop();
        return S_OK;
    }
    HRESULT WINAPI GetCurrentMediaType(IMFMediaType_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        ObjRef<IMFMediaType_> *t = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            t = type_;
            if (t) t->grab();
        }
        if (!t) return MF_E_NOT_INITIALIZED;
        tt::CallRefs refs;
        IMFMediaType_ *p = nullptr;
        {
            tt::UnwindUndo t_u(t, [](void *x) { if (x && !tt_unwind_ending) static_cast<ObjRef<IMFMediaType_> *>(x)->drop(); });
            p = t->ptr;
            if (!tt::com_addref_safe(p)) { t_u.end(); t->drop(); return E_FAIL; }
            refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<IMFMediaType_ *>(x)); });
            t_u.back();
            t_u.end();
            t->drop();
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), p)) return E_POINTER;
        refs.give(p);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetMajorType(GUID *major) override
    {
        if (!asf_mem_writable_ms(major, sizeof(*major))) return E_POINTER;
        GUID g = major_;
        return tt_poke_copy(major, &g, sizeof g) ? S_OK : E_POINTER;
    }
};

class AsfSink;
/* owned by AsfSink; delegates AddRef/Release to AsfSink so there is no mutual ref cycle */
class AsfStreamSink final : public EventGen<AsfStreamSink, IMFStreamSink_> {
    AsfSink *sink_;
    DWORD id_;
    AsfTypeHandler *handler_;
    bool shut_ = false;
public:
    AsfStreamSink(AsfSink *sink, DWORD id, IMFMediaType_ *type);
    bool init_ok() const { return handler_ != nullptr; }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<AsfStreamSink *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->handler_ || self->queue_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *h = self->handler_) {
                self->handler_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                h->Release();
            }
            self->drain_queue();
            retry.end();
        }
        delete self;
    }
    ~AsfStreamSink() = default;
    void shutdown();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFStreamSink, &IID_IMFMediaEventGenerator });
    }
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetMediaSink(IMFMediaSink_ **out) override;
    HRESULT WINAPI TT_NOSP GetIdentifier(DWORD *id) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(id), id_) ? S_OK : E_POINTER; }
    HRESULT WINAPI TT_NOSP GetMediaTypeHandler(IMFMediaTypeHandler_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return tt::com_publish(out, static_cast<IMFMediaTypeHandler_ *>(handler_), handler_);
    }
    HRESULT WINAPI ProcessSample(IMFSample_ *sample) override;
    HRESULT WINAPI PlaceMarker(DWORD type, const PROPVARIANT *value, const PROPVARIANT *context) override;
    HRESULT WINAPI Flush() override { return S_OK; }   /* samples are written as they come */
};

class AsfSink final : public IMFFinalizableMediaSink_ {
    LONG refs_ = 1;
    bool unreg_done_ = false;
    struct ClockSink final : IMFClockStateSink_ {
        AsfSink *owner;
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI OnClockStart(LONGLONG, LONGLONG) override { owner->clock_event(MEStreamSinkStarted, true); return S_OK; }
        HRESULT WINAPI OnClockStop(LONGLONG) override { owner->clock_event(MEStreamSinkStopped, false); return S_OK; }
        HRESULT WINAPI OnClockPause(LONGLONG) override { owner->clock_event(MEStreamSinkPaused, false); return S_OK; }
        HRESULT WINAPI OnClockRestart(LONGLONG) override { owner->clock_event(MEStreamSinkStarted, true); return S_OK; }
        HRESULT WINAPI OnClockSetRate(LONGLONG, float) override { owner->clock_event(MEStreamSinkRateChanged, false); return S_OK; }
    } clock_sink_;
    /* tear-off preserving COM identity, symmetry and lifetime for IID_IMFASFContentInfo */
    struct ContentInfoTearOff final : IMFASFContentInfo_ {
        AsfSink *owner;
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI GetHeaderSize(IMFMediaBuffer_ *s, QWORD *sz) override { return owner->ci_->GetHeaderSize(s, sz); }
        HRESULT WINAPI ParseHeader(IMFMediaBuffer_ *h, QWORD off) override { return owner->ci_->ParseHeader(h, off); }
        HRESULT WINAPI GenerateHeader(IMFMediaBuffer_ *h, DWORD *sz) override { return owner->ci_->GenerateHeader(h, sz); }
        HRESULT WINAPI GetProfile(IMFASFProfile_ **p) override { return owner->ci_->GetProfile(p); }
        HRESULT WINAPI SetProfile(IMFASFProfile_ *p) override { return owner->ci_->SetProfile(p); }
        HRESULT WINAPI GeneratePresentationDescriptor(IMFPresentationDescriptor_ **pd) override { return owner->ci_->GeneratePresentationDescriptor(pd); }
        HRESULT WINAPI GetEncodingConfigurationPropertyStore(WORD st, IPropertyStore_mfx **store) override
        { return owner->ci_->GetEncodingConfigurationPropertyStore(st, store); }
    } ci_tearoff_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t idle_ = PTHREAD_COND_INITIALIZER;
    ContentInfo *ci_;
    IMFByteStream_ *bs_;
    QWORD base_;   /* where the file starts in the byte stream */
    bool streaming_, shut_ = false, finalized_ = false, started_ = false, writing_ = false;
    std::vector<AsfStreamSink *> streams_;
    ObjRef<IMFPresentationClock_> *clock_ = nullptr;
    MuxCore mux_;
    std::deque<std::vector<uint8_t>> out_;   /* header, then packets, in file order */
    size_t header_len_ = 0;
    QWORD written_ = 0;
    HRESULT write_hr_ = S_OK;

    /* creates the stream sinks, the multiplexer and the placeholder header once the profile is there */
    HRESULT ensure_locked()
    {
        if (shut_) return MF_E_SHUTDOWN;
        if (started_) return S_OK;
        Profile *p = ci_->profile();
        if (!p) return MF_E_NOT_INITIALIZED;
        std::vector<StreamConfig *> ss;
        bool ok_s = p->streams(ss);
        p->Release();
        if (!ok_s) return E_OUTOFMEMORY;
        HRESULT hr = ss.empty() ? MF_E_NOT_INITIALIZED : mux_.init(ci_);
        std::vector<uint8_t> header;
        if (hr >= 0) hr = ci_->build_header(&header);
        for (StreamConfig *s : ss) {
            if (hr < 0) break;
            WORD n; IMFMediaType_ *t = nullptr, *copy = nullptr;
            s->snapshot(&n, &t, nullptr);
            hr = t ? clone_type(t, &copy) : MF_E_INVALIDMEDIATYPE;
            if (t) t->Release();
            if (hr >= 0) {
                if (!tt::try_vec_grow(streams_, streams_.size() + 1u)) {
                    copy->Release();
                    hr = E_OUTOFMEMORY;
                } else {
                    AsfStreamSink *ss = new (std::nothrow) AsfStreamSink(this, n, copy);
                    if (!ss || !ss->init_ok()) {
                        if (ss) AsfStreamSink::destroy(ss);
                        else copy->Release();
                        hr = E_OUTOFMEMORY;
                    } else {
                        streams_.push_back(ss);
                    }
                }
            }
        }
        release_all(ss);
        if (hr >= 0 && !tt::try_deque_push_ok(out_)) hr = E_OUTOFMEMORY;
        if (hr < 0) {
            for (AsfStreamSink *s : streams_) AsfStreamSink::destroy(s);
            streams_.clear();
            return hr;
        }
        header_len_ = header.size();
        out_.push_back(std::move(header));
        started_ = true;
        return S_OK;
    }
    static void unwind_writing(void *p)
    {
        if (!p) return;
        auto *self = (AsfSink *)p;
        tt_mutex_lock_plain(&self->lock_);
        self->writing_ = false;
        if (self->write_hr_ >= 0) self->write_hr_ = E_FAIL;
        pthread_cond_broadcast(&self->idle_);
        tt_mutex_unlock_plain(&self->lock_);
    }
    /* writes out_ in order; one thread at a time writes, the byte stream is called unlocked */
    void drain()
    {
        IMFByteStream_ *bs = bs_;   /* immutable for the lifetime of AsfSink */
        if (!bs) return;
        tt::SelfPin<AsfSink> self_pin(this);
        { tt::AppCall app; bs->AddRef(); }   /* guest AddRef strictly outside lock_ */
        tt::UnwindUndo bs_undo((void *)bs, [](void *p) TT_NOSP {
            if (p && !tt_unwind_ending) { tt::AppCall app; ((IMFByteStream_ *)p)->Release(); }
        });
        tt::UnwindUndo clear_out_undo((void *)nullptr, [](void *p) {
            if (!p) return;
            auto *self = (AsfSink *)p;
            std::vector<std::vector<uint8_t>> drop;
            bool need_drain = false;
            {
                tt::SysvScopedLock l(self->lock_);
                if (self->write_hr_ < 0) {
                    while (!self->out_.empty() && tt::try_vec_grow(drop, drop.size() + 1u)) {
                        drop.push_back(std::move(self->out_.front()));
                        self->out_.pop_front();
                    }
                    need_drain = !self->out_.empty();
                }
            }
            drop.clear();
            while (need_drain) {
                std::vector<uint8_t> one;
                {
                    tt::SysvScopedLock l(self->lock_);
                    if (self->out_.empty()) break;
                    one = std::move(self->out_.front());
                    self->out_.pop_front();
                }
            }
        }, /*at_end=*/false);
        tt::UnwindUndo write_undo((void *)nullptr, unwind_writing, /*at_end=*/true);
        {
            tt::SysvScopedLock l(lock_);
            if (writing_) {
                l.unlock();
                bs_undo.end();
                { tt::AppCall app; bs->Release(); }
                return;
            }
            writing_ = true;
            clear_out_undo.held(this);
            write_undo.held(this);
        }
        auto *chunk = new (std::nothrow) std::vector<uint8_t>();
        tt::UnwindUndo chunk_undo(chunk, [](void *p) { delete static_cast<std::vector<uint8_t> *>(p); }, /*at_end=*/false);
        for (;;) {
            if (!chunk) {
                tt::SysvScopedLock l(lock_);
                write_hr_ = E_OUTOFMEMORY;
                out_.clear();
                writing_ = false;
                write_undo.end();
                clear_out_undo.end();
                pthread_cond_broadcast(&idle_);
                break;
            }
            chunk->clear();
            {
                tt::SysvScopedLock l(lock_);
                if (out_.empty() || write_hr_ < 0) {
                    out_.clear();
                    writing_ = false;
                    write_undo.end();
                    clear_out_undo.end();
                    pthread_cond_broadcast(&idle_);
                    break;
                }
                *chunk = std::move(out_.front());
                out_.pop_front();
            }
            HRESULT hr = write_all(bs, chunk->data(), chunk->size());
            size_t sz = chunk->size();
            tt::SysvScopedLock l(lock_);
            if (hr < 0) write_hr_ = hr;
            else written_ += sz;
        }
        chunk_undo.end();
        delete chunk;
        bs_undo.end();
        { tt::AppCall app; bs->Release(); }
    }
    bool take_packets_locked()
    {
        if (mux_.ready.empty()) return true;
        if (!tt::try_deque_push_n_ok(out_, mux_.ready.size())) return false;
        while (!mux_.ready.empty()) {
            out_.push_back(std::move(mux_.ready.front().bytes));
            mux_.ready.pop_front();
        }
        return true;
    }
public:
    /* Takes an already-AddRef'd bs (no guest AppCall inside ctor). */
    AsfSink(IMFByteStream_ *bs, QWORD base, bool streaming) : ci_(new (std::nothrow) ContentInfo), bs_(bs), base_(base), streaming_(streaming)
    {
        clock_sink_.owner = this;
        ci_tearoff_.owner = this;
        if (ci_) {
            bool reg_ok = ci_->publish();
            if (reg_ok) {
                tt::SysvScopedLock l(content_info_live_lock);
                if (!tt::try_hash_insert_probe(live_content_infos)) {
                    reg_ok = false;
                } else {
                    live_content_infos[static_cast<IMFASFContentInfo_ *>(&ci_tearoff_)] = ci_;
                }
            }
            if (!reg_ok) {
                ci_->Release();
                ci_ = nullptr;
            }
        }
    }
    bool init_ok() const { return ci_ != nullptr; }
    static void destroy_cb(void *x)
    {
        auto *self = static_cast<AsfSink *>(x);
        if (!self) return;
        if (!self->unreg_done_) {
            self->unreg_done_ = true;
            if (self->ci_) {
                tt::SysvScopedLock l(content_info_live_lock);
                live_content_infos.erase(static_cast<IMFASFContentInfo_ *>(&self->ci_tearoff_));
            }
        }
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb);
            while (!self->streams_.empty()) {
                AsfStreamSink *s = self->streams_.back();
                self->streams_.pop_back();
                AsfStreamSink::destroy(s);
            }
            if (auto *cl = self->clock_) { self->clock_ = nullptr; cl->drop(); }
            if (auto *b = self->bs_) { self->bs_ = nullptr; tt::com_release_safe(b); }
            if (auto *c = self->ci_) { self->ci_ = nullptr; c->Release(); }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(AsfSink *p) { destroy_cb(p); }
    ~AsfSink()
    {
        if (!unreg_done_ && ci_) {
            tt::SysvScopedLock l(content_info_live_lock);
            live_content_infos.erase(static_cast<IMFASFContentInfo_ *>(&ci_tearoff_));
        }
        pthread_cond_destroy(&idle_);
        pthread_mutex_destroy(&lock_);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_cold(this);
        return (ULONG)r;
    }
    ContentInfo *content_info() { return ci_; }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IMFClockStateSink) {
            AddRef();
            return tt_com_qi_publish_ref(out, &clock_sink_, static_cast<IMFFinalizableMediaSink_ *>(this));
        }
        if (g == IID_IMFASFContentInfo) {
            AddRef();
            return tt_com_qi_publish_ref(out, &ci_tearoff_, static_cast<IMFFinalizableMediaSink_ *>(this));
        }
        static const GUID *const kIids[] = { &IID_IMFMediaSink, &IID_IMFFinalizableMediaSink };
        HRESULT hr = tt_com_qi_check(&g, out, kIids, 2, true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<IMFFinalizableMediaSink_ *>(this),
                                     static_cast<IMFFinalizableMediaSink_ *>(this));
    }
    HRESULT WINAPI GetCharacteristics(DWORD *caps) override
    {
        if (!caps) return E_POINTER;
        {
            tt::ScopedLock l(lock_);
            if (shut_) return MF_E_SHUTDOWN;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(caps), MEDIASINK_FIXED_STREAMS_ | MEDIASINK_RATELESS_) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI AddStreamSink(DWORD, IMFMediaType_ *, IMFStreamSink_ **out) override
    {
        if (out && !tt::com_clear(out)) return E_POINTER;
        tt::ScopedLock l(lock_);
        return shut_ ? MF_E_SHUTDOWN : MF_E_STREAMSINKS_FIXED;
    }
    HRESULT WINAPI RemoveStreamSink(DWORD) override { tt::ScopedLock l(lock_); return shut_ ? MF_E_SHUTDOWN : MF_E_STREAMSINKS_FIXED; }
    HRESULT WINAPI GetStreamSinkCount(DWORD *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        DWORD cnt = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (shut_) return MF_E_SHUTDOWN;
            HRESULT hr = ensure_locked();
            if (hr < 0 && hr != MF_E_NOT_INITIALIZED) return hr;
            cnt = (DWORD)streams_.size();
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetStreamSinkByIndex(DWORD i, IMFStreamSink_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        AsfStreamSink *ss = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (shut_) return MF_E_SHUTDOWN;
            HRESULT hr = ensure_locked();
            if (hr < 0 && hr != MF_E_NOT_INITIALIZED) return hr;
            if (i >= streams_.size()) return MF_E_INVALIDINDEX;
            AddRef();   /* AsfStreamSink shares refcount with AsfSink (this) */
            ss = streams_[i];
        }
        return tt::com_publish_owned(out, static_cast<IMFStreamSink_ *>(ss), this);
    }
    HRESULT WINAPI GetStreamSinkById(DWORD id, IMFStreamSink_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        AsfStreamSink *found = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (shut_) return MF_E_SHUTDOWN;
            HRESULT hr = ensure_locked();
            if (hr < 0 && hr != MF_E_NOT_INITIALIZED) return hr;
            for (AsfStreamSink *s : streams_) {
                DWORD sid = 0;
                s->GetIdentifier(&sid);
                if (sid == id) { AddRef(); found = s; break; }
            }
        }
        if (!found) return MF_E_INVALIDSTREAMNUMBER;
        return tt::com_publish_owned(out, static_cast<IMFStreamSink_ *>(found), this);
    }
    struct ClockSetUndo {
        AsfSink *sink;
        ObjRef<IMFPresentationClock_> *next;
        bool registered;
    };
    static void TT_NOSP drop_clock_ref(void *p)
    {
        if (p && !tt_unwind_ending) { tt::AppCall app; ((ObjRef<IMFPresentationClock_> *)p)->drop(); }
    }
    static void unwind_clock_set(void *p)
    {
        auto *u = (ClockSetUndo *)p;
        if (!u) return;
        AsfSink *sink = u->sink;
        ObjRef<IMFPresentationClock_> *n = u->next;
        bool reg = u->registered;
        delete u;
        if (!tt_unwind_ending) {
            ObjRef<IMFPresentationClock_> *clear_ref = nullptr;
            if (!reg) {
                tt::SysvScopedLock l(sink->lock_);
                if (sink->clock_ == n) { clear_ref = sink->clock_; sink->clock_ = nullptr; }
            }
            if (clear_ref) {
                tt::UnwindUndo n_u(n, drop_clock_ref);
                { tt::AppCall app; clear_ref->drop(); }
                n_u.end();
            }
            if (n) { tt::AppCall app; n->drop(); }
        }
    }
    HRESULT WINAPI SetPresentationClock(IMFPresentationClock_ *clock) override
    {
        if (clock && !tt_probe_com_iface(clock, 13, true)) return E_INVALIDARG;
        tt::SelfPin<AsfSink> self_pin(this);
        ObjRef<IMFPresentationClock_> *next = nullptr;
        ClockSetUndo *undo_ctx = nullptr;
        if (clock) {
            { tt::AppCall app; clock->AddRef(); }   /* guest AddRef strictly outside lock_ */
            next = new (std::nothrow) ObjRef<IMFPresentationClock_>(clock);
            if (!next) { tt::com_release_safe(clock); return E_OUTOFMEMORY; }
            undo_ctx = new (std::nothrow) ClockSetUndo{ this, next, false };
            if (!undo_ctx) { { tt::AppCall app; next->drop(); } return E_OUTOFMEMORY; }
            next->grab();      /* local ref across AddClockStateSink */
        }
        ObjRef<IMFPresentationClock_> *old = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (shut_) {
                l.unlock();
                delete undo_ctx;
                if (next) { tt::AppCall app; next->drop(); next->drop(); }
                return MF_E_SHUTDOWN;
            }
            old = clock_;
            clock_ = next;
        }
        tt::UnwindUndo next_undo(undo_ctx, unwind_clock_set);
        if (old) {
            tt::UnwindUndo old_undo(old, drop_clock_ref);
            { tt::AppCall app; old->ptr->RemoveClockStateSink(&clock_sink_); }
            old_undo.end();
            { tt::AppCall app; old->drop(); }
        }
        if (!next) {
            next_undo.end();
            return S_OK;
        }
        HRESULT hr;
        { tt::AppCall app; hr = next->ptr->AddClockStateSink(&clock_sink_); }
        bool undo = false;
        ObjRef<IMFPresentationClock_> *clear_ref = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (hr < 0) {
                if (clock_ == next) { clear_ref = clock_; clock_ = nullptr; }
            } else if (shut_ || clock_ != next) {
                undo = true;   /* concurrent Shutdown or SetPresentationClock raced ahead */
            }
        }
        undo_ctx->registered = true;
        if (undo) { tt::AppCall app; next->ptr->RemoveClockStateSink(&clock_sink_); }
        next_undo.end();
        delete undo_ctx;
        if (clear_ref) { tt::AppCall app; clear_ref->drop(); }
        { tt::AppCall app; next->drop(); }
        return hr;
    }
    HRESULT WINAPI GetPresentationClock(IMFPresentationClock_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        ObjRef<IMFPresentationClock_> *c = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (shut_) return MF_E_SHUTDOWN;
            if (!clock_) return MF_E_NO_CLOCK;
            c = clock_;
            c->grab();   /* atomic grab, zero guest calls under lock_ */
        }
        {
            tt::UnwindUndo c_undo(c, drop_clock_ref);
            { tt::AppCall app; c->ptr->AddRef(); }
            c_undo.end();
        }
        IMFPresentationClock_ *ptr = c->ptr;
        bool ok = tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), ptr);
        {
            tt::UnwindUndo p_undo(ok ? nullptr : static_cast<tt::IUnknown *>(ptr), unwind_release_guest);
            { tt::AppCall app; c->drop(); }
            p_undo.end();
        }
        if (!ok) { tt::com_release_safe(ptr); return E_POINTER; }
        return S_OK;
    }
    [[gnu::noinline]] static void drain_shutdown_streams(void *p)
    {
        auto *v = static_cast<std::vector<AsfStreamSink *> *>(p);
        if (!v) return;
        if (!tt_unwind_ending && !v->empty()) {
            tt::UnwindUndo retry(v, drain_shutdown_streams);
            while (!v->empty()) {
                AsfStreamSink *s = v->back();
                v->pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (s) s->shutdown();
            }
            retry.end();
        }
        delete v;
    }
    HRESULT WINAPI Shutdown() override
    {
        auto *streams = new (std::nothrow) std::vector<AsfStreamSink *>();
        ObjRef<IMFPresentationClock_> *clock = nullptr;
        bool have_streams = false;
        {
            tt::SysvScopedLock l(lock_);
            if (shut_) { l.unlock(); delete streams; return MF_E_SHUTDOWN; }
            shut_ = true;
            pthread_cond_broadcast(&idle_);
            have_streams = !streams_.empty();
            if (streams && have_streams && tt::try_vec_grow(*streams, streams_.size())) {
                /* Push in reverse so pop_back() shuts streams down in forward order. */
                for (size_t i = streams_.size(); i--;) streams->push_back(streams_[i]);
            }
            clock = clock_;
            clock_ = nullptr;
        }
        if (streams && streams->empty()) { delete streams; streams = nullptr; }
        if (have_streams || clock) {
            tt::SelfPin<AsfSink> self_pin(this);
            tt::UnwindUndo c_undo(clock, drop_clock_ref);
            if (streams) {
                drain_shutdown_streams(streams);
                streams = nullptr;
            } else if (have_streams) {
                /* OOM fallback: streams_ is immutable once shut_ == true while self_pin holds this. */
                for (AsfStreamSink *s : streams_) s->shutdown();
            }
            if (clock) {
                { tt::AppCall app; clock->ptr->RemoveClockStateSink(&clock_sink_); }
                c_undo.end();
                { tt::AppCall app; clock->drop(); }
            } else {
                c_undo.end();
            }
        }
        return S_OK;
    }
    HRESULT WINAPI BeginFinalize(IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        tt::SelfPin<AsfSink> self_pin(this);
        QWORD packets, play, send;
        DWORD psize;
        {
            tt::SysvScopedLock l(lock_);
            if (shut_) return MF_E_SHUTDOWN;
            if (finalized_) return MF_E_INVALIDREQUEST;
            HRESULT hr = ensure_locked();
            if (hr < 0) return hr;
            if (!mux_.flush() || !take_packets_locked()) return E_OUTOFMEMORY;
            finalized_ = true;
            packets = mux_.packets; play = mux_.play_duration(); send = (QWORD)mux_.last_send * 10000; psize = mux_.psize;
        }
        ci_->set_stats(packets, play, send, psize, streaming_);
        drain();
        HRESULT hr;
        bool is_shut = false;
        size_t hlen = 0;
        QWORD wr = 0;
        {
            tt::SysvScopedLock l(lock_);
            while ((writing_ || (!out_.empty() && write_hr_ >= 0)) && !shut_ && !tt_process_only_exiter())
                tt_cond_wait_look(&idle_, &lock_);
            is_shut = shut_;
            hlen = header_len_;
            wr = written_;
            hr = is_shut ? MF_E_SHUTDOWN
                         : (writing_ || (!out_.empty() && write_hr_ >= 0)) ? (HRESULT)0x80004004u /* E_ABORT */
                                                                            : write_hr_;
        }
        if (hr >= 0 && !streaming_ && bs_) {   /* the final header (same size: packet count and durations filled in) */
            IMFByteStream_ *bs = bs_;
            { tt::AppCall app; bs->AddRef(); }
            tt::UnwindUndo bs_undo((void *)bs, [](void *p) TT_NOSP {
                if (p && !tt_unwind_ending) { tt::AppCall app; ((IMFByteStream_ *)p)->Release(); }
            });
            auto *header = new (std::nothrow) std::vector<uint8_t>();
            if (!header) {
                hr = E_OUTOFMEMORY;
            } else {
                tt::UnwindUndo hdr_undo(header, [](void *p) { delete static_cast<std::vector<uint8_t> *>(p); });
                hr = ci_->build_header(header);
                if (hr >= 0 && header->size() != hlen) hr = E_UNEXPECTED_;
                if (hr >= 0) { tt::AppCall app; hr = bs->SetCurrentPosition(base_); }
                if (hr >= 0) hr = write_all(bs, header->data(), header->size());
                hdr_undo.end();
                delete header;
            }
            uint64_t end_pos = 0;
            if (hr >= 0 && !tt::checked_add(base_, wr, &end_pos)) hr = MF_E_ASF_INVALIDDATA_;
            if (hr >= 0) { tt::AppCall app; hr = bs->SetCurrentPosition(end_pos); }
            if (hr >= 0) { tt::AppCall app; bs->Flush(); }
            bs_undo.end();
            { tt::AppCall app; bs->Release(); }
        }
        if (!cb) return hr;
        IMFAsyncResult_ *r = nullptr;
        HRESULT hr2 = tt_mf_create_async_result(nullptr, cb, state, &r);
        if (hr2 < 0) return hr2;
        tt::UnwindUndo r_undo(r, [](void *p) { if (p && !tt_unwind_ending) ((IMFAsyncResult_ *)p)->Release(); });
        r->SetStatus(hr);
        hr2 = tt_mf_invoke(r);
        r_undo.end();
        r->Release();
        return hr2;
    }
    HRESULT WINAPI EndFinalize(IMFAsyncResult_ *r) override
    {
        if (!r || !tt_probe_com_iface(r, 5, true)) return E_INVALIDARG;
        tt::AppCall app;
        return r->GetStatus();
    }

    /* a stream sink's sample: multiplexed, its packets queued and written in order */
    HRESULT write_sample(WORD number, IMFSample_ *sample)
    {
        tt::SelfPin<AsfSink> self_pin(this);
        std::unique_ptr<ExtractWork> work(new (std::nothrow) ExtractWork());
        if (!work) return E_OUTOFMEMORY;
        tt::UnwindUndo work_u(work.get(), unwind_delete_extract_work);
        bool audio;
        {
            tt::SysvScopedLock l(lock_);
            if (shut_) return MF_E_SHUTDOWN;
            if (finalized_) return MF_E_INVALIDREQUEST;
            HRESULT hr = ensure_locked();
            if (hr < 0) return hr;
            MuxCore::Stream *st = mux_.find(number);
            if (!st) return MF_E_INVALIDSTREAMNUMBER;
            if (!tt::try_vec_grow(work->exts, st->exts.size())) return E_OUTOFMEMORY;
            work->exts = st->exts;
            audio = st->audio;
        }
        HRESULT hr = extract_sample(sample, number, 0, work->exts, audio, &work->s);   /* the program's sample, unlocked */
        if (hr < 0) return hr;
        {
            tt::SysvScopedLock l(lock_);
            if (shut_) return MF_E_SHUTDOWN;
            if (finalized_) return MF_E_INVALIDREQUEST;
            hr = mux_.add(work->s);
            if (hr >= 0 && !take_packets_locked()) hr = E_OUTOFMEMORY;
            if (hr >= 0 && write_hr_ < 0) hr = write_hr_;
        }
        work_u.end();
        work.reset();
        if (hr >= 0) drain();
        return hr;
    }
    WINAPI __attribute__((noinline)) void clock_event(MediaEventType type, bool request)
    {
        tt::SelfPin<AsfSink> self_pin(this);
        std::vector<AsfStreamSink *> streams;
        {
            tt::SysvScopedLock l(lock_);
            if (shut_) return;
            ensure_locked();
            streams = streams_;
        }
        for (AsfStreamSink *s : streams) {
            s->event(type);
            if (request) s->event(MEStreamSinkRequestSample);
        }
    }
    void mark_broadcast() { ci_->set_stats(0, 0, 0, ci_->packet_size(), true); }
};

AsfStreamSink::AsfStreamSink(AsfSink *sink, DWORD id, IMFMediaType_ *type)
    : sink_(sink), id_(id), handler_(new (std::nothrow) AsfTypeHandler(type))
{
    if (!handler_ && type) type->Release();
}
ULONG WINAPI AsfStreamSink::AddRef() { return sink_->AddRef(); }
ULONG WINAPI AsfStreamSink::Release() { return sink_->Release(); }
void AsfStreamSink::shutdown()
{
    __atomic_store_n(&shut_, true, __ATOMIC_RELEASE);
    shutdown_queue();
}
HRESULT WINAPI TT_NOSP AsfStreamSink::GetMediaSink(IMFMediaSink_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (__atomic_load_n(&shut_, __ATOMIC_ACQUIRE)) return MF_E_STREAMSINK_REMOVED;
    return tt::com_publish(out, static_cast<IMFMediaSink_ *>(sink_), sink_);
}
HRESULT WINAPI AsfStreamSink::PlaceMarker(DWORD type, const PROPVARIANT *value, const PROPVARIANT *context)
{
    (void)type; (void)value;
    if (__atomic_load_n(&shut_, __ATOMIC_ACQUIRE)) return MF_E_STREAMSINK_REMOVED;
    return event(MEStreamSinkMarker, S_OK, context);   /* everything before it is already written */
}
HRESULT WINAPI AsfStreamSink::ProcessSample(IMFSample_ *sample)
{
    if (!sample) return E_POINTER;
    if (__atomic_load_n(&shut_, __ATOMIC_ACQUIRE)) return MF_E_STREAMSINK_REMOVED;
    HRESULT hr = sink_->write_sample((WORD)id_, sample);
    if (hr >= 0) event(MEStreamSinkRequestSample);
    return hr;
}

WINAPI __attribute__((noinline)) HRESULT create_asf_sink(IMFByteStream_ *bs, bool streaming, AsfSink **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!bs || !tt_probe_com_iface(bs, 17, true)) return E_INVALIDARG;
    QWORD base = 0;
    HRESULT ghr;
    { tt::AppCall app; ghr = bs->GetCurrentPosition(&base); }
    if (ghr < 0) base = 0;
    if (!tt::com_addref_safe(bs)) return E_INVALIDARG;
    constexpr size_t sink_probe = sizeof(AsfSink) + ((sizeof(MuxCore::Packet) > 512u ? sizeof(MuxCore::Packet) : 512u) + 16u * sizeof(void *)) +
        ((sizeof(std::vector<uint8_t>) > 512u ? sizeof(std::vector<uint8_t>) : 512u) + 16u * sizeof(void *));
    AsfSink *s = tt::try_alloc_probe(sink_probe) ? new (std::nothrow) AsfSink(bs, base, streaming) : nullptr;
    if (!s) { tt::com_release_safe(bs); return E_OUTOFMEMORY; }
    if (!s->init_ok()) { s->Release(); return E_OUTOFMEMORY; }
    if (streaming) s->mark_broadcast();
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), s)) { s->Shutdown(); s->Release(); return E_POINTER; }
    return S_OK;
}

/* the ASF sink activates: the sink on a file (or an activated byte stream) with the content info's profile */
class AsfSinkActivate final : public ActivateBase<AsfSinkActivate> {
    LONG own_refs_ = 1;
    std::vector<WCHAR> path_;
    IMFActivate_ *bs_activate_;
    Profile *profile_;
    bool streaming_;
public:
    /* Takes an already-AddRef'd bsa (no guest AppCall inside ctor). */
    AsfSinkActivate(std::vector<WCHAR> path, IMFActivate_ *bsa, Profile *profile, bool streaming)
        : path_(std::move(path)), bs_activate_(bsa), profile_(profile), streaming_(streaming) {}
    ~AsfSinkActivate() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<AsfSinkActivate *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->bs_activate_ || self->profile_ || self->object_ || !self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (auto *bsa = self->bs_activate_) {
                self->bs_activate_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(bsa);
            }
            if (auto *prof = self->profile_) {
                self->profile_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                prof->Release();
            }
            if (auto *obj = self->object_) {
                self->object_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                obj->drop();
            }
            while (!self->items_.empty()) {
                auto it = std::move(self->items_.back());
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                it.second.clear();
            }
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(AsfSinkActivate *self) { destroy(self); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT create(tt::IUnknown **out)
    {
        IMFByteStream_ *bs = nullptr;
        HRESULT hr;
        if (bs_activate_) {
            GUID giid = IID_IMFByteStream;
            asm volatile("" : "+m"(giid));
            tt::AppCall app;
            hr = bs_activate_->ActivateObject(giid, (void **)&bs);
            if (hr < 0) bs = nullptr;
        }
        else hr = tt_mf_create_file(3 /* MF_ACCESSMODE_READWRITE */, 4 /* MF_OPENMODE_DELETE_IF_EXIST */, path_.data(), &bs);
        if (hr >= 0 && !bs) hr = E_UNEXPECTED_;
        AsfSink *sink = nullptr;
        if (hr >= 0) {
            tt::UnwindUndo bs_undo(static_cast<tt::IUnknown *>(bs), unwind_release_guest);
            hr = create_asf_sink(bs, streaming_, &sink);
            bs_undo.end();
        }
        tt::com_release_safe(bs);
        if (hr < 0) return hr;
        if (profile_) {
            Profile *copy = profile_->clone();
            if (!copy) { sink->Shutdown(); sink->Release(); return E_OUTOFMEMORY; }
            sink->content_info()->set_profile_owned(copy);
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IMFMediaSink_ *>(sink))) { sink->Shutdown(); sink->Release(); return E_POINTER; }
        return S_OK;
    }
};

/* our copy of the content info's profile for an activate (none when it has no profile yet) */
HRESULT profile_of(IMFASFContentInfo_ *ci, Profile **out)
{
    *out = nullptr;
    if (!ci || !tt_probe_com_iface(ci, 7, true)) return E_INVALIDARG;
    IMFASFProfile_ *p = nullptr;
    HRESULT ghr;
    { tt::AppCall app; ghr = ci->GetProfile(&p); }
    if (ghr < 0 || !p) return S_OK;
    tt::UnwindUndo p_undo(static_cast<tt::IUnknown *>(p), unwind_release_guest);
    HRESULT hr = copy_profile(p, out);
    p_undo.end();
    tt::com_release_safe(p);
    return hr;
}
}   /* namespace */

HRESULT tt_mfx_create_asf_sink_for_types(IMFByteStream_ *bs, IMFMediaType_ *video, IMFMediaType_ *audio, IMFMediaSink_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!bs || (!video && !audio)) return E_INVALIDARG;
    Profile *p = new (std::nothrow) Profile;
    if (!p) return E_OUTOFMEMORY;
    tt::UnwindUndo p_undo(static_cast<tt::IUnknown *>(p), unwind_release_own);
    HRESULT hr = S_OK;
    WORD num = 1;
    for (IMFMediaType_ *t : { video, audio }) {
        if (!t || hr < 0) continue;
        StreamConfig *c = new (std::nothrow) StreamConfig;
        if (!c) { hr = E_OUTOFMEMORY; break; }
        tt::UnwindUndo c_undo(static_cast<tt::IUnknown *>(c), unwind_release_own);
        hr = c->SetMediaType(t);
        c->set_number_unchecked(num++);
        c_undo.end();
        if (hr >= 0) {
            if (!c->publish()) { c->Release(); hr = E_OUTOFMEMORY; }
            else hr = p->add_stream(c);
        }
        else c->Release();
    }
    AsfSink *sink = nullptr;
    if (hr >= 0) hr = create_asf_sink(bs, false, &sink);
    p_undo.end();
    if (hr < 0) { p->Release(); return hr; }
    sink->content_info()->set_profile_owned(p);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IMFMediaSink_ *>(sink))) { sink->Shutdown(); sink->Release(); return E_POINTER; }
    return S_OK;
}

/* ================================================================== exports (all documented, wmcontainer.h) */

static WINAPI HRESULT tt_MFCreateASFContentInfo(IMFASFContentInfo_ **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    ContentInfo *ci = new (std::nothrow) ContentInfo;
    if (!ci) return E_OUTOFMEMORY;
    if (!ci->publish()) { ci->Release(); return E_OUTOFMEMORY; }
    return tt::com_publish_owned(out, static_cast<IMFASFContentInfo_ *>(ci), ci);
}
static WINAPI HRESULT tt_MFCreateASFProfile(IMFASFProfile_ **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    return tt::com_publish_owned(out, new (std::nothrow) Profile);
}
/* every stream of the descriptor becomes a stream config (number: the stream identifier when it is a free
 * ASF stream number, the next free one otherwise; type: the current or first media type) */
static WINAPI HRESULT tt_MFCreateASFProfileFromPresentationDescriptor(IMFPresentationDescriptor_ *pd, IMFASFProfile_ **out)
{
    if (!pd || !out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!tt_probe_com_iface(pd, 35, true)) return E_INVALIDARG;
    Profile *p = new (std::nothrow) Profile;
    if (!p) return E_OUTOFMEMORY;
    tt::UnwindUndo p_undo(static_cast<tt::IUnknown *>(p), unwind_release_own);
    HRESULT hr;
    { tt::AppCall app; hr = pd->CopyAllItems(p); }
    DWORD n = 0;
    if (hr >= 0) { tt::AppCall app; hr = pd->GetStreamDescriptorCount(&n); }
    if (hr >= 0 && n > MAX_STREAM_NUMBER) hr = MF_E_INVALIDSTREAMNUMBER;
    bool used[MAX_STREAM_NUMBER + 1] = {};
    for (DWORD i = 0; i < n && hr >= 0; i++) {
        BOOL sel = FALSE;
        IMFStreamDescriptor_ *sd = nullptr;
        IMFMediaTypeHandler_ *h = nullptr;
        IMFMediaType_ *t = nullptr;
        DWORD id = 0;
        { tt::AppCall app; hr = pd->GetStreamDescriptorByIndex(i, &sel, &sd); }
        if (hr < 0) sd = nullptr;
        tt::UnwindUndo sd_undo(static_cast<tt::IUnknown *>(sd), unwind_release_guest);
        if (hr >= 0 && (!sd || !tt_probe_com_iface(sd, 35, true))) hr = E_UNEXPECTED_;
        if (hr >= 0) { tt::AppCall app; hr = sd->GetStreamIdentifier(&id); }
        if (hr >= 0) { tt::AppCall app; hr = sd->GetMediaTypeHandler(&h); if (hr < 0) h = nullptr; }
        tt::UnwindUndo h_undo(static_cast<tt::IUnknown *>(h), unwind_release_guest);
        if (hr >= 0 && (!h || !tt_probe_com_iface(h, 8, true))) hr = E_UNEXPECTED_;
        if (hr >= 0) {
            tt::AppCall app;
            if (h->GetCurrentMediaType(&t) < 0 || !t) {
                t = nullptr;
                hr = h->GetMediaTypeByIndex(0, &t);
                if (hr < 0) t = nullptr;
            }
        }
        tt::UnwindUndo t_undo(static_cast<tt::IUnknown *>(t), unwind_release_guest);
        if (hr >= 0 && !t) hr = MF_E_INVALIDMEDIATYPE;
        WORD num = 0;
        if (hr >= 0) {
            if (id >= 1 && id <= MAX_STREAM_NUMBER && !used[id]) num = (WORD)id;
            else for (WORD k = 1; k <= MAX_STREAM_NUMBER && !num; k++) if (!used[k]) num = k;
            if (!num) hr = MF_E_INVALIDSTREAMNUMBER;
        }
        StreamConfig *c = nullptr;
        if (hr >= 0) {
            used[num] = true;
            c = new (std::nothrow) StreamConfig;
            if (!c) {
                hr = E_OUTOFMEMORY;
            } else {
                tt::UnwindUndo c_undo(static_cast<tt::IUnknown *>(c), unwind_release_own);
                { tt::AppCall app; hr = sd->CopyAllItems(c); }
                if (hr >= 0) hr = c->SetMediaType(t);
                c->set_number_unchecked(num);
                c_undo.end();
                if (hr >= 0) {
                    if (!c->publish()) hr = E_OUTOFMEMORY;
                    else { hr = p->add_stream(c); c = nullptr; }
                }
            }
        }
        if (c) c->Release();
        t_undo.end(); tt::com_release_safe(t);
        h_undo.end(); tt::com_release_safe(h);
        sd_undo.end(); tt::com_release_safe(sd);
    }
    p_undo.end();
    if (hr < 0) { p->Release(); return hr; }
    return tt::com_publish_owned(out, static_cast<IMFASFProfile_ *>(p), p);
}
static WINAPI HRESULT tt_MFCreatePresentationDescriptorFromASFProfile(IMFASFProfile_ *profile, IMFPresentationDescriptor_ **out)
{
    if (!profile || !out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    Profile *p = nullptr;
    HRESULT hr = copy_profile(profile, &p);
    if (hr < 0) return hr;
    hr = make_pd(p, nullptr, 0, out);
    p->Release();
    return hr;
}
static WINAPI HRESULT tt_MFCreateASFSplitter(IMFASFSplitter_ **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    constexpr size_t sp_probe = sizeof(Splitter) + ((sizeof(uint8_t) > 512u ? sizeof(uint8_t) : 512u) + 16u * sizeof(void *));
    Splitter *s = tt::try_alloc_probe(sp_probe) ? new (std::nothrow) Splitter : nullptr;
    return tt::com_publish_owned(out, static_cast<IMFASFSplitter_ *>(s), s);
}
static WINAPI HRESULT tt_MFCreateASFMultiplexer(IMFASFMultiplexer_ **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    constexpr size_t mux_probe = sizeof(Multiplexer) + ((sizeof(MuxCore::Packet) > 512u ? sizeof(MuxCore::Packet) : 512u) + 16u * sizeof(void *));
    Multiplexer *m = tt::try_alloc_probe(mux_probe) ? new (std::nothrow) Multiplexer : nullptr;
    return tt::com_publish_owned(out, static_cast<IMFASFMultiplexer_ *>(m), m);
}
static WINAPI HRESULT tt_MFCreateASFIndexer(IMFASFIndexer_ **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    return tt::com_publish_owned(out, new (std::nothrow) Indexer);
}
static WINAPI HRESULT tt_MFCreateASFIndexerByteStream(IMFByteStream_ *content, QWORD index_offset, IMFByteStream_ **out)
{
    if (!content || !out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!tt_probe_com_iface(content, 10, true)) return E_INVALIDARG;
    { tt::AppCall app; content->AddRef(); }
    IndexerByteStream *ibs = new (std::nothrow) IndexerByteStream(content, index_offset);
    if (!ibs) { tt::com_release_safe(content); return E_OUTOFMEMORY; }
    return tt::com_publish_owned(out, static_cast<IMFByteStream_ *>(ibs), ibs);
}
static WINAPI HRESULT tt_MFCreateASFStreamSelector(IMFASFProfile_ *profile, IMFASFStreamSelector_ **out)
{
    if (!profile || !out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    Profile *p = nullptr;
    HRESULT hr = copy_profile(profile, &p);
    if (hr < 0) return hr;
    StreamSelector *s = new (std::nothrow) StreamSelector;
    if (!s) { p->Release(); return E_OUTOFMEMORY; }
    hr = s->init(p);
    p->Release();
    if (hr < 0) { s->Release(); return hr; }
    return tt::com_publish_owned(out, static_cast<IMFASFStreamSelector_ *>(s), s);
}
static WINAPI HRESULT tt_MFCreateASFMediaSink(IMFByteStream_ *bs, IMFMediaSink_ **out)
{
    if (!bs || !out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    AsfSink *s = nullptr;
    HRESULT hr = create_asf_sink(bs, false, &s);
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IMFMediaSink_ *>(s))) { s->Shutdown(); s->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_MFCreateASFStreamingMediaSink(IMFByteStream_ *bs, IMFMediaSink_ **out)
{
    if (!bs || !out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    AsfSink *s = nullptr;
    HRESULT hr = create_asf_sink(bs, true, &s);
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IMFMediaSink_ *>(s))) { s->Shutdown(); s->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_MFCreateASFMediaSinkActivate(const WCHAR *file, IMFASFContentInfo_ *ci, IMFActivate_ **out)
{
    if (!file || !ci || !out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    std::u16string snap;
    bool oom = false;
    if (!tt_peek_guest_wstr(file, snap, false, &oom))
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (snap.empty()) return E_INVALIDARG;
    size_t need = 0;
    if (!tt::checked_add(snap.size(), (size_t)1u, &need)) return E_OUTOFMEMORY;
    std::vector<WCHAR> path;
    if (!tt::try_vec_grow(path, need)) return E_OUTOFMEMORY;
    path.resize(need, 0);
    memcpy(path.data(), snap.data(), snap.size() * sizeof(WCHAR));
    Profile *p = nullptr;
    HRESULT hr = profile_of(ci, &p);
    if (hr < 0) return hr;
    AsfSinkActivate *a = new (std::nothrow) AsfSinkActivate(std::move(path), nullptr, p, false);
    if (!a) { if (p) p->Release(); return E_OUTOFMEMORY; }
    return tt::com_publish_owned(out, static_cast<IMFActivate_ *>(a), a);
}
static WINAPI HRESULT tt_MFCreateASFStreamingMediaSinkActivate(IMFActivate_ *bs_activate, IMFASFContentInfo_ *ci, IMFActivate_ **out)
{
    if (!bs_activate || !ci || !out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!tt_probe_com_iface(bs_activate, 34, true)) return E_INVALIDARG;
    Profile *p = nullptr;
    HRESULT hr = profile_of(ci, &p);
    if (hr < 0) return hr;
    {
        tt::UnwindUndo p_undo(static_cast<tt::IUnknown *>(p), unwind_release_own);
        { tt::AppCall app; bs_activate->AddRef(); }
        p_undo.end();
    }
    AsfSinkActivate *a = new (std::nothrow) AsfSinkActivate({}, bs_activate, p, true);
    if (!a) { tt::com_release_safe(bs_activate); if (p) p->Release(); return E_OUTOFMEMORY; }
    return tt::com_publish_owned(out, static_cast<IMFActivate_ *>(a), a);
}

TT_EXPORTS("mf", mf_ext_asf,
    TT_X(MFCreateASFContentInfo), TT_X(MFCreateASFProfile), TT_X(MFCreateASFProfileFromPresentationDescriptor),
    TT_X(MFCreatePresentationDescriptorFromASFProfile), TT_X(MFCreateASFSplitter), TT_X(MFCreateASFMultiplexer),
    TT_X(MFCreateASFIndexer), TT_X(MFCreateASFIndexerByteStream), TT_X(MFCreateASFStreamSelector),
    TT_X(MFCreateASFMediaSink), TT_X(MFCreateASFMediaSinkActivate), TT_X(MFCreateASFStreamingMediaSink),
    TT_X(MFCreateASFStreamingMediaSinkActivate))
