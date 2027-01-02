/*
 * DirectMusic & DirectSoundWave COM runtime (9 isolated builtin DLLs, 48 COM classes):
 *   - dmusic.dll   (2):  DirectMusic, DirectMusicCollection
 *   - dmime.dll    (15): DirectMusicPerformance, DirectMusicSegment, DirectMusicSegmentState,
 *                        DirectMusicAudioPath, DirectMusicGraph, DirectMusicSong,
 *                        DirectMusicLyricsTrack, DirectMusicMarkerTrack, DirectMusicParamControlTrack,
 *                        DirectMusicSegTriggerTrack, DirectMusicSeqTrack, DirectMusicSysExTrack,
 *                        DirectMusicTempoTrack, DirectMusicTimeSigTrack, DirectMusicWaveTrack
 *   - dmloader.dll (2):  DirectMusicLoader, DirectMusicContainer
 *   - dmsynth.dll  (2):  DirectMusicSynth, DirectMusicSynthSink
 *   - dmband.dll   (2):  DirectMusicBand, DirectMusicBandTrack
 *   - dmcompos.dll (5):  DirectMusicChordMap, DirectMusicChordMapTrack, DirectMusicComposer,
 *                        DirectMusicSignPostTrack, DirectMusicTemplate
 *   - dmstyle.dll  (9):  DirectMusicStyle, DirectMusicSection, DirectMusicStyleTrack,
 *                        DirectMusicAuditionTrack, DirectMusicChordTrack, DirectMusicCommandTrack,
 *                        DirectMusicMelodyFormulationTrack, DirectMusicMotifTrack, DirectMusicMuteTrack
 *   - dmscript.dll (10): DirectMusicScript, DirectMusicScriptTrack, DirectMusicScriptSourceCodeLoader,
 *                        AudioVBScript, DirectMusicScriptAutoImpAudioPath,
 *                        DirectMusicScriptAutoImpAudioPathConfig, DirectMusicScriptAutoImpPerformance,
 *                        DirectMusicScriptAutoImpSegment, DirectMusicScriptAutoImpSegmentState,
 *                        DirectMusicScriptAutoImpSong
 *   - dswave.dll   (1):  DirectSoundWave
 *
 * Software synthesis is backed by Titania's tt_midi::Engine (FluidSynth / builtin GM synth)
 * and PipeWire-ready DirectSound / audio stack.
 */
#include "titania.h"
#define DM_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include "util/ascii.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/box_vec.h"
#include "util/try_alloc.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/io_threads.h"
#include "util/live_com.h"
#include "util/try_shared.h"
#include "util/plain_lock.h"
#include "util/unwind_undo.h"
#include "util/nosuspend.h"
#include "util/retire_drain.h"
#include "util/guid.h"
#include "util/str_conv.h"
#include "util/sysv_lock.h"
#include "com.h"
#include "oleauto.h"
#include "istream.h"
#include "midi_synth.h"

extern bool tt_process_in_exit_process(void);
HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <set>
#include <string>
#include <type_traits>
#include <unordered_set>
#include <utility>
#include <vector>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

template <class T>
[[gnu::noinline, gnu::cold]] static void WINAPI tt_com_delete_ms(T *p) { delete p; }

namespace tt_dmusic {

template <class M>
static inline bool dm_map_can_insert(const M & /*m*/, size_t extra = 0) noexcept
{
    size_t need = 0;
    return tt::checked_add(sizeof(typename M::value_type) + 64u, extra, &need) &&
           tt::try_alloc_probe(need);
}

template <class D>
static inline bool dm_deque_can_push(const D &d) noexcept
{
    using T = typename D::value_type;
    const size_t chunk_bytes = sizeof(T) > 512u ? sizeof(T) : 512u;
    const size_t per_chunk = sizeof(T) < 512u ? (512u / sizeof(T)) : 1u;
    const size_t chunks = d.size() / per_chunk + 2u;
    size_t map_bytes = 0, need = 0;
    if (!tt::checked_mul(chunks + 8u, 4u * sizeof(void *), &map_bytes) ||
        !tt::checked_add(chunk_bytes, map_bytes, &need))
        return false;
    return tt::try_alloc_probe(need);
}

/* ================================================================== Constants & HRESULTs */

constexpr HRESULT dm_hr(int sev, int fac, int code)
{
    return (HRESULT)(((uint32_t)sev << 31) | ((uint32_t)fac << 16) | (uint32_t)code);
}
constexpr int FAC_DMUS = 0x878;
constexpr HRESULT DMUS_S_PARTIALLOAD_        = dm_hr(0, FAC_DMUS, 0x1091);
constexpr HRESULT DMUS_S_REQUEUE_            = dm_hr(0, FAC_DMUS, 0x1200);
constexpr HRESULT DMUS_S_FREE_               = dm_hr(0, FAC_DMUS, 0x1201);
constexpr HRESULT DMUS_S_END_                = dm_hr(0, FAC_DMUS, 0x1202);
constexpr HRESULT DMUS_S_STRING_TRUNCATED_   = dm_hr(0, FAC_DMUS, 0x1210);
constexpr HRESULT DMUS_S_LAST_TOOL_          = dm_hr(0, FAC_DMUS, 0x1211);

constexpr HRESULT DMUS_E_INSUFFICIENTBUFFER_ = dm_hr(1, FAC_DMUS, 0x1104);
constexpr HRESULT DMUS_E_NOTADLSCOL_         = dm_hr(1, FAC_DMUS, 0x1108);
constexpr HRESULT DMUS_E_INVALIDPATCH_       = dm_hr(1, FAC_DMUS, 0x1114);
constexpr HRESULT DMUS_E_INVALID_DOWNLOADID_ = dm_hr(1, FAC_DMUS, 0x1119);
constexpr HRESULT DMUS_E_NOT_DOWNLOADED_TO_PORT_ = dm_hr(1, FAC_DMUS, 0x1120);
constexpr HRESULT DMUS_E_ALREADY_DOWNLOADED_ = dm_hr(1, FAC_DMUS, 0x1121);
constexpr HRESULT DMUS_E_UNKNOWN_PROPERTY_   = dm_hr(1, FAC_DMUS, 0x1122);
constexpr HRESULT DMUS_E_SET_UNSUPPORTED_    = dm_hr(1, FAC_DMUS, 0x1123);
constexpr HRESULT DMUS_E_GET_UNSUPPORTED_    = dm_hr(1, FAC_DMUS, 0x1124);
constexpr HRESULT DMUS_E_UNKNOWNDOWNLOAD_    = dm_hr(1, FAC_DMUS, 0x112D);
constexpr HRESULT DMUS_E_NOSYNTHSINK_        = dm_hr(1, FAC_DMUS, 0x112E);
constexpr HRESULT DMUS_E_ALREADYOPEN_        = dm_hr(1, FAC_DMUS, 0x112F);
constexpr HRESULT DMUS_E_CHUNKNOTFOUND_        = dm_hr(1, FAC_DMUS, 0x1117);
constexpr HRESULT DMUS_E_ALREADYCLOSED_      = dm_hr(1, FAC_DMUS, 0x1130);
constexpr HRESULT DMUS_E_UNSUPPORTED_STREAM_ = dm_hr(1, FAC_DMUS, 0x1150);
constexpr HRESULT DMUS_E_SYNTHNOTCONFIGURED_ = dm_hr(1, FAC_DMUS, 0x1131);
constexpr HRESULT DMUS_E_SYNTHACTIVE_        = dm_hr(1, FAC_DMUS, 0x1132);
constexpr HRESULT DMUS_E_BUFFER_EMPTY_       = dm_hr(1, FAC_DMUS, 0x1135);
constexpr HRESULT DMUS_E_BUFFER_FULL_        = dm_hr(1, FAC_DMUS, 0x1136);
constexpr HRESULT DMUS_E_DSOUND_NOT_SET_     = dm_hr(1, FAC_DMUS, 0x1139);
constexpr HRESULT DMUS_E_SYNTHINACTIVE_      = dm_hr(1, FAC_DMUS, 0x113D);
constexpr HRESULT DMUS_E_DSOUND_ALREADY_SET_ = dm_hr(1, FAC_DMUS, 0x113E);
constexpr HRESULT DMUS_E_INVALID_EVENT_      = dm_hr(1, FAC_DMUS, 0x113F);
constexpr HRESULT DMUS_E_ALREADY_INITED_     = dm_hr(1, FAC_DMUS, 0x1151);
constexpr HRESULT DMUS_E_INVALID_BAND_       = dm_hr(1, FAC_DMUS, 0x1152);
constexpr HRESULT DMUS_E_AUDIOPATHS_IN_USE_  = dm_hr(1, FAC_DMUS, 0x1227);
constexpr HRESULT DMUS_E_ALREADY_EXISTS_     = dm_hr(1, FAC_DMUS, 0x1201);
constexpr HRESULT DMUS_E_NOT_FOUND_          = dm_hr(1, FAC_DMUS, 0x1161);
constexpr HRESULT DMUS_E_NOT_INIT_           = dm_hr(1, FAC_DMUS, 0x1162);
constexpr HRESULT DMUS_E_TYPE_UNSUPPORTED_   = dm_hr(1, FAC_DMUS, 0x1164);
constexpr HRESULT DMUS_E_TRACK_NOT_FOUND_    = dm_hr(1, FAC_DMUS, 0x1166);
constexpr HRESULT DMUS_E_NO_MASTER_CLOCK_    = dm_hr(1, FAC_DMUS, 0x1170);
constexpr HRESULT DMUS_E_ALREADY_SENT_       = dm_hr(1, FAC_DMUS, 0x1204);
constexpr HRESULT DMUS_E_CANNOT_FREE_        = dm_hr(1, FAC_DMUS, 0x1205);
constexpr HRESULT DMUS_E_DESCEND_CHUNK_FAIL_ = dm_hr(1, FAC_DMUS, 0x1210);
constexpr HRESULT DMUS_E_LOADER_NOCLASSID_   = dm_hr(1, FAC_DMUS, 0x1180);
constexpr HRESULT DMUS_E_LOADER_BADPATH_     = dm_hr(1, FAC_DMUS, 0x1181);
constexpr HRESULT DMUS_E_LOADER_FAILEDOPEN_  = dm_hr(1, FAC_DMUS, 0x1182);
constexpr HRESULT DMUS_E_LOADER_OBJECTNOTFOUND_ = dm_hr(1, FAC_DMUS, 0x1185);
constexpr HRESULT DMUS_E_SCRIPT_INVALID_FILE_  = dm_hr(1, FAC_DMUS, 0x1218);
constexpr HRESULT DMUS_E_SCRIPT_VARIABLE_NOT_FOUND_ = dm_hr(1, FAC_DMUS, 0x121A);
constexpr HRESULT DMUS_E_SCRIPT_ROUTINE_NOT_FOUND_  = dm_hr(1, FAC_DMUS, 0x121B);
constexpr HRESULT DMUS_E_NO_AUDIOPATH_       = dm_hr(1, FAC_DMUS, 0x122C);
constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_ = (HRESULT)0x80040111;
constexpr HRESULT STG_E_MEDIUMFULL_          = (HRESULT)0x80030070;

constexpr DWORD DMUS_MAX_DESCRIPTION_ = 128;
constexpr DWORD DMUS_MAX_NAME_        = 64;
constexpr DWORD DMUS_MAX_CATEGORY_    = 64;
constexpr DWORD DMUS_MAX_FILENAME_    = 260;
constexpr DWORD DMUS_PPQ_             = 768;

constexpr DWORD DMUS_PC_DLS_           = 0x00000001;
constexpr DWORD DMUS_PC_SOFTWARESYNTH_ = 0x00000004;
constexpr DWORD DMUS_PC_GMINHARDWARE_  = 0x00000010;
constexpr DWORD DMUS_PC_DIRECTSOUND_   = 0x00000080;
constexpr DWORD DMUS_PC_SHAREABLE_     = 0x00000100;
constexpr DWORD DMUS_PC_DLS2_          = 0x00000200;
constexpr DWORD DMUS_PC_AUDIOPATH_     = 0x00000400;
constexpr DWORD DMUS_PC_WAVE_          = 0x00000800;
constexpr DWORD DMUS_PC_SYSTEMMEMORY_  = 0x7FFFFFFF;
constexpr DWORD DMUS_PC_OUTPUTCLASS_   = 0x1;
constexpr DWORD DMUS_PORT_WINMM_DRIVER_    = 0x0;
constexpr DWORD DMUS_PORT_USER_MODE_SYNTH_ = 0x1;

constexpr DWORD DMUS_PORTPARAMS_VOICES_        = 0x01;
constexpr DWORD DMUS_PORTPARAMS_CHANNELGROUPS_ = 0x02;
constexpr DWORD DMUS_PORTPARAMS_AUDIOCHANNELS_ = 0x04;
constexpr DWORD DMUS_PORTPARAMS_SAMPLERATE_    = 0x08;
constexpr DWORD DMUS_PORTPARAMS_EFFECTS_       = 0x20;
constexpr DWORD DMUS_PORTPARAMS_SHARE_         = 0x40;
constexpr DWORD DMUS_PORTPARAMS_FEATURES_      = 0x80;

constexpr DWORD DMUS_SYNTHSTATS_VOICES_      = 0x01;
constexpr DWORD DMUS_SYNTHSTATS_TOTAL_CPU_   = 0x02;
constexpr DWORD DMUS_SYNTHSTATS_FREE_MEMORY_ = 0x20;

constexpr DWORD DMUS_OBJ_OBJECT_   = 0x001;
constexpr DWORD DMUS_OBJ_CLASS_    = 0x002;
constexpr DWORD DMUS_OBJ_NAME_     = 0x004;
constexpr DWORD DMUS_OBJ_CATEGORY_ = 0x008;
constexpr DWORD DMUS_OBJ_FILENAME_ = 0x010;
constexpr DWORD DMUS_OBJ_FULLPATH_ = 0x020;
constexpr DWORD DMUS_OBJ_URL_      = 0x040;
constexpr DWORD DMUS_OBJ_VERSION_  = 0x080;
constexpr DWORD DMUS_OBJ_DATE_     = 0x100;
constexpr DWORD DMUS_OBJ_LOADED_   = 0x200;
constexpr DWORD DMUS_OBJ_MEMORY_   = 0x400;
constexpr DWORD DMUS_OBJ_STREAM_   = 0x800;

constexpr DWORD DMUS_PATH_AUDIOPATH_       = 0x2000;
constexpr DWORD DMUS_PATH_AUDIOPATH_GRAPH_ = 0x2200;
constexpr DWORD DMUS_PATH_PERFORMANCE_     = 0x3000;
constexpr DWORD DMUS_PATH_PORT_            = 0x4000;
constexpr DWORD DMUS_PATH_BUFFER_          = 0x6000;

constexpr DWORD DMUS_PMSGF_REFTIME_        = 0x1;
constexpr DWORD DMUS_PMSGF_MUSICTIME_      = 0x2;
constexpr DWORD DMUS_PMSGF_TOOL_IMMEDIATE_ = 0x4;
constexpr DWORD DMUS_PMSGF_TOOL_ATTIME_    = 0x20;

constexpr DWORD DMUS_PMSGT_MIDI_           = 0x00;
constexpr DWORD DMUS_PMSGT_NOTE_           = 0x01;
constexpr DWORD DMUS_PMSGT_NOTIFICATION_   = 0x03;
constexpr DWORD DMUS_PMSGT_TEMPO_          = 0x04;
constexpr DWORD DMUS_PMSGT_PATCH_          = 0x07;
constexpr DWORD DMUS_PMSGT_DIRTY_          = 0x0B;

constexpr DWORD DMUS_NOTIFICATION_SEGSTART_     = 0;
constexpr DWORD DMUS_NOTIFICATION_SEGEND_       = 1;
constexpr DWORD DMUS_NOTIFICATION_SEGALMOSTEND_ = 2;
constexpr DWORD DMUS_NOTIFICATION_SEGABORT_     = 4;
constexpr DWORD DMUS_NOTIFICATION_MUSICSTARTED_ = 0;
constexpr DWORD DMUS_NOTIFICATION_MUSICSTOPPED_ = 1;

constexpr GUID GUID_NOTIFICATION_PERFORMANCE_ = { 0x81f75bc5, 0x4e5d, 0x11d2, { 0xbc, 0xc7, 0x00, 0xa0, 0xc9, 0x22, 0xe6, 0xeb } };
constexpr GUID GUID_NOTIFICATION_SEGMENT_     = { 0xd2ac2899, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
constexpr DWORD DMUS_EVENT_STRUCTURED_ = 0x1;
constexpr DWORD KSPROPERTY_TYPE_GET_   = 0x00000001;
constexpr DWORD KSPROPERTY_TYPE_SET_   = 0x00000002;
constexpr DWORD KSPROPERTY_TYPE_BASICSUPPORT_ = 0x00000200;
constexpr DWORD KSPROPERTY_SUPPORT_GET_ = 0x00000001;
constexpr DWORD KSPROPERTY_SUPPORT_SET_ = 0x00000002;

/* ================================================================== GUIDs (48 CLSIDs + IIDs) */

TT_GUID(GUID_NULL_, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

/* Standard COM IIDs */
TT_GUID(IID_IPersist_,        0x0000010c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStream_,  0x00000109, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDispatch_,       0x00020400, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IReferenceClock_, 0x56a86897, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(IID_IKsControl_,      0x28f54685, 0x06fd, 0x11d2, 0xb2, 0x7a, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96);
TT_GUID(CLSID_DirectSound_,   0x47d4d946, 0x62e8, 0x11cf, 0x93, 0xbc, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(CLSID_DirectSound8_,  0x3901cc3f, 0x84b5, 0x4fa4, 0xba, 0x35, 0xaa, 0x81, 0x72, 0xb8, 0xa0, 0x9b);
TT_GUID(IID_IDirectSound_,    0x279afa83, 0x4981, 0x11ce, 0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60);
TT_GUID(IID_IDirectSound8_,   0xc50a7e93, 0xf395, 0x4834, 0x9e, 0xf6, 0x7f, 0xa9, 0x9d, 0xe5, 0x09, 0x66);

/* --- All 48 DirectMusic / DirectSoundWave CLSIDs --- */

/* dmusic (2) */
TT_GUID(CLSID_DirectMusic_,           0x636b9f10, 0x0c7d, 0x11d1, 0x95, 0xb2, 0x00, 0x20, 0xaf, 0xdc, 0x74, 0x21);
TT_GUID(CLSID_DirectMusicCollection_, 0x480ff4b0, 0x28b2, 0x11d1, 0xbe, 0xf7, 0x00, 0xc0, 0x4f, 0xbf, 0x8f, 0xef);

/* dmime (15) */
TT_GUID(CLSID_DirectMusicAudioPath_,        0xee0b9ca0, 0xa81e, 0x11d3, 0x9b, 0xd1, 0x00, 0x80, 0xc7, 0x15, 0x0a, 0x74);
TT_GUID(CLSID_DirectMusicGraph_,            0xd2ac2884, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicLyricsTrack_,      0x995c1cf5, 0x54ff, 0x11d3, 0x8b, 0xda, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xb6);
TT_GUID(CLSID_DirectMusicMarkerTrack_,      0x55a8fd00, 0x4288, 0x11d3, 0x9b, 0xd1, 0x8a, 0x0d, 0x61, 0xc8, 0x88, 0x35);
TT_GUID(CLSID_DirectMusicParamControlTrack_,0x4be0537b, 0x5c19, 0x11d3, 0x8b, 0xdc, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xb6);
TT_GUID(CLSID_DirectMusicPerformance_,      0xd2ac2881, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicSegTriggerTrack_,  0xbae4d665, 0x4ea1, 0x11d3, 0x8b, 0xda, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xb6);
TT_GUID(CLSID_DirectMusicSegment_,          0xd2ac2882, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicSegmentState_,     0xd2ac2883, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicSeqTrack_,         0xd2ac2886, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicSong_,             0xaed5f0a5, 0xd972, 0x483d, 0xa3, 0x84, 0x64, 0x9d, 0xfe, 0xb9, 0xc1, 0x81);
TT_GUID(CLSID_DirectMusicSysExTrack_,       0xd2ac2887, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicTempoTrack_,       0xd2ac2885, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicTimeSigTrack_,     0xd2ac2888, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicWaveTrack_,        0xeed36461, 0x9ea5, 0x11d3, 0x9b, 0xd1, 0x00, 0x80, 0xc7, 0x15, 0x0a, 0x74);

/* dmloader (2) */
TT_GUID(CLSID_DirectMusicContainer_, 0x9301e380, 0x1f22, 0x11d3, 0x82, 0x26, 0xd2, 0xfa, 0x76, 0x25, 0x5d, 0x47);
TT_GUID(CLSID_DirectMusicLoader_,    0xd2ac2892, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);

/* dmsynth (2) */
TT_GUID(CLSID_DirectMusicSynth_,     0x58c2b4d0, 0x46e7, 0x11d1, 0x89, 0xac, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29);
TT_GUID(CLSID_DirectMusicSynthSink_, 0xaec17ce3, 0xa514, 0x11d1, 0xaf, 0xa6, 0x00, 0xaa, 0x00, 0x24, 0xd8, 0xb6);

/* dmband (2) */
TT_GUID(CLSID_DirectMusicBand_,      0x79ba9e00, 0xb6ee, 0x11d1, 0x86, 0xbe, 0x00, 0xc0, 0x4f, 0xbf, 0x8f, 0xef);
TT_GUID(CLSID_DirectMusicBandTrack_, 0xd2ac2894, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);

/* dmcompos (5) */
TT_GUID(CLSID_DirectMusicChordMap_,      0xd2ac288f, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicChordMapTrack_, 0xd2ac2896, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicComposer_,      0xd2ac2890, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicSignPostTrack_, 0xf17e8672, 0xc3b4, 0x11d1, 0x87, 0x0b, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicTemplate_,      0xd30bcc65, 0x60e8, 0x11d1, 0xa7, 0xce, 0x00, 0xa0, 0xc9, 0x13, 0xf7, 0x3c);

/* dmstyle (9) */
TT_GUID(CLSID_DirectMusicAuditionTrack_,          0xd2ac2897, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicChordTrack_,             0xd2ac288b, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicCommandTrack_,           0xd2ac288c, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicMelodyFormulationTrack_, 0xb0684266, 0xb57f, 0x11d2, 0x97, 0xf9, 0x00, 0xc0, 0x4f, 0xa3, 0x6e, 0x58);
TT_GUID(CLSID_DirectMusicMotifTrack_,             0xd2ac288e, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicMuteTrack_,              0xd2ac2898, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicSection_,                0x3f037241, 0x414e, 0x11d1, 0xa7, 0xce, 0x00, 0xa0, 0xc9, 0x13, 0xf7, 0x3c);
TT_GUID(CLSID_DirectMusicStyle_,                  0xd2ac288a, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(CLSID_DirectMusicStyleTrack_,             0xd2ac288d, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);

/* dmscript (10) */
TT_GUID(CLSID_AudioVBScript_,                         0x4ee17959, 0x931e, 0x49e4, 0xa2, 0xc6, 0x97, 0x7e, 0xcf, 0x36, 0x28, 0xf3);
TT_GUID(CLSID_DirectMusicScript_,                     0x810b5013, 0xe88d, 0x11d2, 0x8b, 0xc1, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xb6);
TT_GUID(CLSID_DirectMusicScriptAutoImpAudioPath_,     0x2c5f9b72, 0x7148, 0x4d97, 0xbf, 0xc9, 0x68, 0xa0, 0xe0, 0x76, 0xbe, 0xbd);
TT_GUID(CLSID_DirectMusicScriptAutoImpAudioPathConfig_,0x1cebde3e, 0x6b91, 0x484a, 0xaf, 0x48, 0x5e, 0x4f, 0x4e, 0xd6, 0xb1, 0xe1);
TT_GUID(CLSID_DirectMusicScriptAutoImpPerformance_,   0xa861c6e2, 0xfcfc, 0x11d2, 0x8b, 0xc9, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xb6);
TT_GUID(CLSID_DirectMusicScriptAutoImpSegment_,       0x4062c116, 0x0270, 0x11d3, 0x8b, 0xcb, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xb6);
TT_GUID(CLSID_DirectMusicScriptAutoImpSegmentState_,  0xebf2320a, 0x2502, 0x11d3, 0x8b, 0xd1, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xb6);
TT_GUID(CLSID_DirectMusicScriptAutoImpSong_,          0xa16f1761, 0xb6d8, 0x42eb, 0x8d, 0x57, 0x4a, 0x44, 0xfe, 0xdd, 0x3b, 0xd2);
TT_GUID(CLSID_DirectMusicScriptSourceCodeLoader_,     0xc70eb77f, 0xefd4, 0x4678, 0xa2, 0x7b, 0xbf, 0x16, 0x48, 0xf3, 0x0d, 0x04);
TT_GUID(CLSID_DirectMusicScriptTrack_,                0x4108fa85, 0x3586, 0x11d3, 0x8b, 0xd7, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xb6);

/* dswave (1) */
TT_GUID(CLSID_DirectSoundWave_, 0x8a667154, 0xf9cb, 0x11d2, 0xad, 0x8a, 0x00, 0x60, 0xb0, 0x57, 0x5a, 0xbc);

/* --- DirectMusic Interface IIDs --- */
TT_GUID(IID_IDirectMusic_,                     0x6536115a, 0x7b2d, 0x11d2, 0xba, 0x18, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12);
TT_GUID(IID_IDirectMusic2_,                    0x6fc2cae1, 0xbc78, 0x11d2, 0xaf, 0xa6, 0x00, 0xaa, 0x00, 0x24, 0xd8, 0xb6);
TT_GUID(IID_IDirectMusic8_,                    0x2d3629f7, 0x813d, 0x4939, 0x85, 0x08, 0xf0, 0x5c, 0x6b, 0x75, 0xfd, 0x97);
TT_GUID(IID_IDirectMusicBuffer_,               0xd2ac2878, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicCollection_,           0xd2ac287c, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicDownload_,             0xd2ac287b, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicDownloadedInstrument_, 0xd2ac287e, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicInstrument_,           0xd2ac287d, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicPort_,                 0x08f2d8c9, 0x37c2, 0x11d2, 0xb9, 0xf9, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12);
TT_GUID(IID_IDirectMusicPortDownload_,         0xd2ac287a, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicThru_,                 0xced153e7, 0x3606, 0x11d2, 0xb9, 0xf9, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12);

TT_GUID(IID_IDirectMusicAudioPath_,     0xc87631f5, 0x23be, 0x4986, 0x88, 0x36, 0x05, 0x83, 0x2f, 0xcc, 0x48, 0xf9);
TT_GUID(IID_IDirectMusicBand_,          0xd2ac28c0, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicBandTrackPrivate_, 0x53466056, 0x6dc4, 0x11d1, 0xbf, 0x7b, 0x00, 0xc0, 0x4f, 0xbf, 0x8f, 0xef);
TT_GUID(IID_IDirectMusicChordMap_,      0xd2ac28be, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicComposer_,      0xd2ac28bf, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicContainer_,     0x9301e386, 0x1f22, 0x11d3, 0x82, 0x26, 0xd2, 0xfa, 0x76, 0x25, 0x5d, 0x47);
TT_GUID(IID_IDirectMusicGetLoader_,     0x68a04844, 0xd13d, 0x11d1, 0xaf, 0xa6, 0x00, 0xaa, 0x00, 0x24, 0xd8, 0xb6);
TT_GUID(IID_IDirectMusicGraph_,         0x2befc277, 0x5497, 0x11d2, 0xbc, 0xcb, 0x00, 0xa0, 0xc9, 0x22, 0xe6, 0xeb);
TT_GUID(IID_IDirectMusicLoader_,        0x2ffaaca2, 0x5dca, 0x11d2, 0xaf, 0xa6, 0x00, 0xaa, 0x00, 0x24, 0xd8, 0xb6);
TT_GUID(IID_IDirectMusicLoader8_,       0x19e7c08c, 0x0a44, 0x4e6a, 0xa1, 0x16, 0x59, 0x5a, 0x7c, 0xd5, 0xde, 0x8c);
TT_GUID(IID_IDirectMusicObject_,        0xd2ac28b5, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicPatternTrack_,  0x51c22e10, 0xb49f, 0x46fc, 0xbe, 0xc2, 0xe6, 0x28, 0x8f, 0xb9, 0xed, 0xe6);
TT_GUID(IID_IDirectMusicPerformance_,   0x07d43d03, 0x6523, 0x11d2, 0x87, 0x1d, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicPerformance2_,  0x6fc2cae0, 0xbc78, 0x11d2, 0xaf, 0xa6, 0x00, 0xaa, 0x00, 0x24, 0xd8, 0xb6);
TT_GUID(IID_IDirectMusicPerformance8_,  0x679c4137, 0xc62e, 0x4147, 0xb2, 0xb4, 0x9d, 0x56, 0x9a, 0xcb, 0x25, 0x4c);
TT_GUID(IID_IDirectMusicScript_,        0x2252373a, 0x5814, 0x489b, 0x82, 0x09, 0x31, 0xfe, 0xde, 0xba, 0xf1, 0x37);
TT_GUID(IID_IDirectMusicWavePRIVATE_,   0x69e934e4, 0x97f1, 0x4f1d, 0x88, 0xe8, 0xf2, 0xac, 0x88, 0x67, 0x13, 0x27);
TT_GUID(IID_IDirectMusicSegment_,       0xf96029a2, 0x4282, 0x11d2, 0x87, 0x17, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicSegment2_,      0xd38894d1, 0xc052, 0x11d2, 0x87, 0x2f, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicSegment8_,      0xc6784488, 0x41a3, 0x418f, 0xaa, 0x15, 0xb3, 0x50, 0x93, 0xba, 0x42, 0xd4);
TT_GUID(IID_IDirectMusicSegmentState_,  0xa3afdcc7, 0xd3ee, 0x11d1, 0xbc, 0x8d, 0x00, 0xa0, 0xc9, 0x22, 0xe6, 0xeb);
TT_GUID(IID_IDirectMusicSegmentState8_, 0xa50e4730, 0x0ae4, 0x48a7, 0x98, 0x39, 0xbc, 0x04, 0xbf, 0xe0, 0x77, 0x72);
TT_GUID(IID_IDirectMusicSong_,          0xa862b2ec, 0x3676, 0x4982, 0x85, 0x0a, 0x78, 0x42, 0x77, 0x5e, 0x1d, 0x86);
TT_GUID(IID_IDirectMusicStyle_,         0xd2ac28bd, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicStyle8_,        0xfd24ad8a, 0xa260, 0x453d, 0xbf, 0x50, 0x6f, 0x93, 0x84, 0xf7, 0x09, 0x85);
TT_GUID(IID_IDirectMusicTool_,          0xd2ac28ba, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicTool8_,         0x0e674303, 0x3b05, 0x11d3, 0x9b, 0xd1, 0xf9, 0xe7, 0xf0, 0xa0, 0x15, 0x36);
TT_GUID(IID_IDirectMusicTrack_,         0xf96029a1, 0x4282, 0x11d2, 0x87, 0x17, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(IID_IDirectMusicTrack8_,        0x0e674304, 0x3b05, 0x11d3, 0x9b, 0xd1, 0xf9, 0xe7, 0xf0, 0xa0, 0x15, 0x36);
TT_GUID(IID_IDirectMusicSynth_,         0x09823661, 0x5c85, 0x11d2, 0xaf, 0xa6, 0x00, 0xaa, 0x00, 0x24, 0xd8, 0xb6);
TT_GUID(IID_IDirectMusicSynth8_,        0x53cab625, 0x2711, 0x4c9f, 0x9d, 0xe7, 0x1b, 0x7f, 0x92, 0x5f, 0x6f, 0xc8);
TT_GUID(IID_IDirectMusicSynthSink_,     0x09823663, 0x5c85, 0x11d2, 0xaf, 0xa6, 0x00, 0xaa, 0x00, 0x24, 0xd8, 0xb6);

/* Parameter, Property, Format & Default GUIDs */
TT_GUID(GUID_DirectMusicAllTypes_,     0xd2ac2893, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_DefaultGMCollection_,     0xf17e8673, 0xc3b4, 0x11d1, 0x87, 0x0b, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_Synth_Default_,           0x26bb9432, 0x45fe, 0x48d3, 0xa3, 0x75, 0x24, 0x72, 0xc5, 0xe3, 0xe7, 0x86);
TT_GUID(GUID_SystemClock_,             0x58d58419, 0x71b4, 0x11d1, 0xa7, 0x4c, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12);
TT_GUID(GUID_DSoundClock_,             0x58d58420, 0x71b4, 0x11d1, 0xa7, 0x4c, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12);
TT_GUID(GUID_EmulatedMidiPort_,        0x79873b20, 0x7d3a, 0x4f35, 0x9a, 0x1c, 0x53, 0x2a, 0x9f, 0x11, 0x60, 0x01);
TT_GUID(KSDATAFORMAT_SUBTYPE_MIDI_,    0x1d262760, 0xe957, 0x11cf, 0xa5, 0xd6, 0x28, 0xdb, 0x04, 0xc1, 0x00, 0x00);
TT_GUID(KSDATAFORMAT_SUBTYPE_DMUSIC_,  0x1a82f8bc, 0x3f8b, 0x11d2, 0xb7, 0x74, 0x00, 0x60, 0x08, 0x33, 0x16, 0xc1);

TT_GUID(GUID_PerfMasterTempo_,         0xd2ac28b0, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_PerfMasterVolume_,        0xd2ac28b1, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_PerfMasterGrooveLevel_,   0xd2ac28b2, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_PerfAutoDownload_,        0xfb09565b, 0x3631, 0x11d2, 0xbc, 0xb8, 0x00, 0xa0, 0xc9, 0x22, 0xe6, 0xeb);

TT_GUID(GUID_BandParam_,               0x02bb1938, 0xcb8b, 0x11d2, 0x8b, 0xb9, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xb6);
TT_GUID(GUID_ChordParam_,              0xd2ac289e, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_CommandParam_,            0xd2ac289d, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_CommandParam2_,           0x28f97ef7, 0x9538, 0x11d2, 0x97, 0xa9, 0x00, 0xc0, 0x4f, 0xa3, 0x6e, 0x58);
TT_GUID(GUID_CommandParamNext_,        0x472afe7a, 0x281b, 0x11d3, 0x81, 0x7d, 0x00, 0xc0, 0x4f, 0xa3, 0x6e, 0x58);
TT_GUID(GUID_RhythmParam_,             0xd2ac289f, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_Valid_Start_Time_,        0x7f6b1760, 0x1fdb, 0x11d3, 0x82, 0x26, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_SeedVariations_,          0x65b76fa5, 0xff37, 0x11d2, 0x81, 0x4e, 0x00, 0xc0, 0x4f, 0xa3, 0x6e, 0x58);
TT_GUID(GUID_Variations_,              0x11f72cce, 0x26e6, 0x4ecd, 0xaf, 0x2e, 0xd6, 0x68, 0xe6, 0x67, 0x07, 0xd8);
TT_GUID(GUID_IDirectMusicBand_,        0xd2ac28ac, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_IDirectMusicChordMap_,    0xd2ac28ad, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_IDirectMusicStyle_,       0xd2ac28a1, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_MuteParam_,               0xd2ac28af, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_Play_Marker_,             0xd8761a41, 0x801a, 0x11d3, 0x9b, 0xd1, 0xda, 0xf7, 0xe1, 0xc3, 0xd8, 0x34);
TT_GUID(GUID_TempoParam_,              0xd2ac28a5, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_TimeSignature_,           0xd2ac28a4, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_Download_,                0xd2ac28a7, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_Unload_,                  0xd2ac28a8, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_DownloadToAudioPath_,     0x9f2c0341, 0xc5c4, 0x11d3, 0x9b, 0xd1, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_UnloadFromAudioPath_,     0x9f2c0342, 0xc5c4, 0x11d3, 0x9b, 0xd1, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_Enable_Auto_Download_,    0xd2ac28a9, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_Disable_Auto_Download_,   0xd2ac28aa, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_Clear_All_Bands_,         0xd2ac28ab, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_ConnectToDLSCollection_,  0x1db1ae6b, 0xe92e, 0x11d1, 0xa8, 0xc5, 0x00, 0xc0, 0x4f, 0xa3, 0x72, 0x6e);
TT_GUID(GUID_StandardMIDIFile_,        0x06621075, 0xe92e, 0x11d1, 0xa8, 0xc5, 0x00, 0xc0, 0x4f, 0xa3, 0x72, 0x6e);
TT_GUID(GUID_EnableTempo_,             0x45fc707e, 0x1db4, 0x11d2, 0xbc, 0xac, 0x00, 0xa0, 0xc9, 0x22, 0xe6, 0xeb);
TT_GUID(GUID_DisableTempo_,            0x45fc707d, 0x1db4, 0x11d2, 0xbc, 0xac, 0x00, 0xa0, 0xc9, 0x22, 0xe6, 0xeb);
TT_GUID(GUID_EnableTimeSig_,           0x45fc707c, 0x1db4, 0x11d2, 0xbc, 0xac, 0x00, 0xa0, 0xc9, 0x22, 0xe6, 0xeb);
TT_GUID(GUID_DisableTimeSig_,          0x45fc707b, 0x1db4, 0x11d2, 0xbc, 0xac, 0x00, 0xa0, 0xc9, 0x22, 0xe6, 0xeb);

/* Synth/Port KS Properties */
TT_GUID(GUID_DMUS_PROP_GM_Hardware_,   0x178f2f24, 0xc364, 0x11d1, 0xa7, 0x60, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12);
TT_GUID(GUID_DMUS_PROP_GS_Capable_,    0x6496aba2, 0x61b0, 0x11d2, 0xaf, 0xa6, 0x00, 0xaa, 0x00, 0x24, 0xd8, 0xb6);
TT_GUID(GUID_DMUS_PROP_DLS1_,          0x178f2f27, 0xc364, 0x11d1, 0xa7, 0x60, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12);
TT_GUID(GUID_DMUS_PROP_DLS2_,          0xf14599e5, 0x4689, 0x11d2, 0xaf, 0xa6, 0x00, 0xaa, 0x00, 0x24, 0xd8, 0xb6);
TT_GUID(GUID_DMUS_PROP_Effects_,       0xcda8d611, 0x684a, 0x11d2, 0x87, 0x1e, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
TT_GUID(GUID_DMUS_PROP_MemorySize_,    0x178f2f28, 0xc364, 0x11d1, 0xa7, 0x60, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12);
TT_GUID(GUID_DMUS_PROP_Volume_,        0xfedfae25, 0xe46e, 0x11d1, 0xaa, 0xce, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12);
TT_GUID(GUID_DMUS_PROP_SetSynthSink_,  0x0a3a5ba5, 0x37b6, 0x11d2, 0xb9, 0xf9, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12);
TT_GUID(GUID_DMUS_PROP_SinkUsesDSound_,0xbe208857, 0x8952, 0x11d2, 0xba, 0x1c, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12);

/* ================================================================== Windows ABI Structs */

typedef int32_t MUSIC_TIME_;
typedef int64_t SAMPLE_TIME_;
typedef int64_t SAMPLE_POSITION_;

struct FILETIME_dm { DWORD dwLowDateTime; DWORD dwHighDateTime; };
struct DMUS_VERSION_ { DWORD dwVersionMS; DWORD dwVersionLS; };

struct DMUS_BUFFERDESC_ {
    DWORD dwSize;
    DWORD dwFlags;
    GUID  guidBufferFormat;
    DWORD cbBuffer;
};
static_assert(sizeof(DMUS_BUFFERDESC_) == 28);

struct DMUS_PORTCAPS_ {
    DWORD dwSize;
    DWORD dwFlags;
    GUID  guidPort;
    DWORD dwClass;
    DWORD dwType;
    DWORD dwMemorySize;
    DWORD dwMaxChannelGroups;
    DWORD dwMaxVoices;
    DWORD dwMaxAudioChannels;
    DWORD dwEffectFlags;
    WCHAR wszDescription[DMUS_MAX_DESCRIPTION_];
};
static_assert(sizeof(DMUS_PORTCAPS_) == 308);

struct DMUS_PORTPARAMS7_ {
    DWORD dwSize;
    DWORD dwValidParams;
    DWORD dwVoices;
    DWORD dwChannelGroups;
    DWORD dwAudioChannels;
    DWORD dwSampleRate;
    DWORD dwEffectFlags;
    BOOL  fShare;
};
static_assert(sizeof(DMUS_PORTPARAMS7_) == 32);

struct DMUS_PORTPARAMS8_ {
    DWORD dwSize;
    DWORD dwValidParams;
    DWORD dwVoices;
    DWORD dwChannelGroups;
    DWORD dwAudioChannels;
    DWORD dwSampleRate;
    DWORD dwEffectFlags;
    BOOL  fShare;
    DWORD dwFeatures;
};
static_assert(sizeof(DMUS_PORTPARAMS8_) == 36);

struct DMUS_SYNTHSTATS_ {
    DWORD dwSize;
    DWORD dwValidStats;
    DWORD dwVoices;
    DWORD dwTotalCPU;
    DWORD dwCPUPerVoice;
    DWORD dwLostNotes;
    DWORD dwFreeMemory;
    LONG  lPeakVolume;
};
static_assert(sizeof(DMUS_SYNTHSTATS_) == 32);

struct DMUS_SYNTHSTATS8_ {
    DWORD dwSize;
    DWORD dwValidStats;
    DWORD dwVoices;
    DWORD dwTotalCPU;
    DWORD dwCPUPerVoice;
    DWORD dwLostNotes;
    DWORD dwFreeMemory;
    LONG  lPeakVolume;
    DWORD dwSynthMemUse;
};
static_assert(sizeof(DMUS_SYNTHSTATS8_) == 36);

struct DMUS_CLOCKINFO7_ {
    DWORD dwSize;
    DWORD ctType;
    GUID  guidClock;
    WCHAR wszDescription[DMUS_MAX_DESCRIPTION_];
};
static_assert(sizeof(DMUS_CLOCKINFO7_) == 280);

struct DMUS_CLOCKINFO8_ {
    DWORD dwSize;
    DWORD ctType;
    GUID  guidClock;
    WCHAR wszDescription[DMUS_MAX_DESCRIPTION_];
    DWORD dwFlags;
};
static_assert(sizeof(DMUS_CLOCKINFO8_) == 284);

struct DMUS_OBJECTDESC_ {
    DWORD dwSize;
    DWORD dwValidData;
    GUID  guidObject;
    GUID  guidClass;
    FILETIME_dm ftDate;
    DMUS_VERSION_ vVersion;
    WCHAR wszName[DMUS_MAX_NAME_];
    WCHAR wszCategory[DMUS_MAX_CATEGORY_];
    WCHAR wszFileName[DMUS_MAX_FILENAME_];
    alignas(8) int64_t llMemLength;
    BYTE *pbMemData;
    IStream_ *pStream;
};
static_assert(offsetof(DMUS_OBJECTDESC_, llMemLength) == 832);
static_assert(offsetof(DMUS_OBJECTDESC_, pbMemData) == 840);
static_assert(sizeof(DMUS_OBJECTDESC_) == (TT_64 ? 856 : 848));

struct DMUS_AUDIOPARAMS_ {
    DWORD dwSize;
    BOOL  fInitNow;
    DWORD dwValidData;
    DWORD dwFeatures;
    DWORD dwVoices;
    DWORD dwSampleRate;
    GUID  clsidDefaultSynth;
};
static_assert(sizeof(DMUS_AUDIOPARAMS_) == 40);

struct DMUS_TIMESIGNATURE_ {
    MUSIC_TIME_ mtTime;
    BYTE bBeatsPerMeasure;
    BYTE bBeat;
    WORD wGridsPerBeat;
};
static_assert(sizeof(DMUS_TIMESIGNATURE_) == 8);

struct DMUS_TEMPO_PARAM_ {
    MUSIC_TIME_ mtTime;
    alignas(8) double dblTempo;
};
static_assert(sizeof(DMUS_TEMPO_PARAM_) == 16);

struct DMUS_PMSG_ {
    DWORD dwSize;
    alignas(8) REFERENCE_TIME rtTime;
    MUSIC_TIME_ mtTime;
    DWORD dwFlags;
    DWORD dwPChannel;
    DWORD dwVirtualTrackID;
    void *pTool;
    void *pGraph;
    DWORD dwType;
    DWORD dwVoiceID;
    DWORD dwGroupID;
    void *punkUser;
};
static_assert(offsetof(DMUS_PMSG_, rtTime) == 8);
static_assert(offsetof(DMUS_PMSG_, mtTime) == 16);
static_assert(offsetof(DMUS_PMSG_, pTool) == 32);
static_assert(sizeof(DMUS_PMSG_) == (TT_64 ? 72 : 56));

struct DMUS_NOTIFICATION_PMSG_ {
    DMUS_PMSG_ hdr;
    GUID  guidNotificationType;
    DWORD dwNotificationOption;
    DWORD dwField1;
    DWORD dwField2;
};
static_assert(sizeof(DMUS_NOTIFICATION_PMSG_) == (TT_64 ? 104 : 88));

struct DMUS_MIDI_PMSG_ {
    DMUS_PMSG_ hdr;
    BYTE bStatus;
    BYTE bByte1;
    BYTE bByte2;
    BYTE bPad[1];
};
static_assert(sizeof(DMUS_MIDI_PMSG_) == (TT_64 ? 80 : 64));

struct DMUS_NOTE_PMSG_ {
    DMUS_PMSG_ hdr;
    MUSIC_TIME_ mtDuration;
    WORD wMusicValue;
    WORD wMeasure;
    short nOffset;
    BYTE bBeat;
    BYTE bGrid;
    BYTE bVelocity;
    BYTE bFlags;
    BYTE bTimeRange;
    BYTE bDurRange;
    BYTE bVelRange;
    BYTE bPlayModeFlags;
    BYTE bSubChordLevel;
    BYTE bMidiValue;
    char cTranspose;
};
static_assert(sizeof(DMUS_NOTE_PMSG_) == (TT_64 ? 96 : 80));

struct DMUS_PATCH_PMSG_ {
    DMUS_PMSG_ hdr;
    BYTE byInstrument;
    BYTE byMSB;
    BYTE byLSB;
    BYTE byPad[1];
};
static_assert(sizeof(DMUS_PATCH_PMSG_) == (TT_64 ? 80 : 64));

struct DMUS_SCRIPT_ERRORINFO_ {
    DWORD   dwSize;
    HRESULT hr;
    ULONG   ulLineNumber;
    LONG    ichCharPosition;
    WCHAR   wszSourceFile[DMUS_MAX_FILENAME_];
    WCHAR   wszSourceComponent[DMUS_MAX_FILENAME_];
    WCHAR   wszDescription[DMUS_MAX_FILENAME_];
    WCHAR   wszSourceLineText[DMUS_MAX_FILENAME_];
};
static_assert(sizeof(DMUS_SCRIPT_ERRORINFO_) == 2096);

struct DMUS_VOICE_STATE_ {
    BOOL bExists;
    alignas(8) SAMPLE_POSITION_ spPosition;
};
static_assert(offsetof(DMUS_VOICE_STATE_, spPosition) == 8);
static_assert(sizeof(DMUS_VOICE_STATE_) == 16);

#pragma pack(push, 4)
struct DMUS_EVENTHEADER_ {
    DWORD cbEvent;
    DWORD dwChannelGroup;
    REFERENCE_TIME rtDelta;
    DWORD dwFlags;
};
#pragma pack(pop)
static_assert(offsetof(DMUS_EVENTHEADER_, rtDelta) == 8);
static_assert(sizeof(DMUS_EVENTHEADER_) == 20);

#pragma pack(push, 2)
struct WAVEFORMATEX_dm {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
};
#pragma pack(pop)
static_assert(sizeof(WAVEFORMATEX_dm) == 18);

struct KSIDENTIFIER_ {
    GUID  Set;
    ULONG Id;
    ULONG Flags;
};
static_assert(sizeof(KSIDENTIFIER_) == 24);

struct DMUS_DOWNLOADINFO_ {
    DWORD dwDLType;
    DWORD dwDLId;
    DWORD dwNumOffsetTableEntries;
    DWORD cbSize;
};
static_assert(sizeof(DMUS_DOWNLOADINFO_) == 16);

struct DSBUFFERDESC_dm {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwBufferBytes;
    DWORD dwReserved;
    WAVEFORMATEX_dm *lpwfxFormat;
    GUID guid3DAlgorithm;
};
static_assert(sizeof(DSBUFFERDESC_dm) == (TT_64 ? 40 : 36));

/* ================================================================== Safe Helpers */

static inline bool read_guid(const GUID *p, GUID &out)
{
    return p && tt_probe_peek_copy(&out, p, sizeof(GUID));
}

static bool read_wstr_safe(const WCHAR *ws, size_t max_chars, std::u16string &out) { return tt_read_guest_wstr(ws, out, max_chars); }

template <class T> static inline __attribute__((always_inline)) bool zero_out(T **p) { return tt::com_clear(p); }

/* an output written with our lock held: false when the program has freed it since the check */
template <class T, class V> static inline __attribute__((always_inline)) bool put_guest(T *p, const V &v)
{
    if constexpr (std::is_pointer_v<T>) {
        T t = (T)v;
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(p), const_cast<void *>(static_cast<const void *>(t)));
    } else if constexpr (sizeof(T) == 4 && std::is_integral_v<T>) {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(p), static_cast<uint32_t>(static_cast<T>(v)));
    } else {
        const T t = (T)v;
        return tt_probe_poke_copy(p, &t, sizeof t);
    }
}

static bool write_wstr_safe(WCHAR *dst, size_t cap, const std::u16string &src, bool *truncated = nullptr)
{
    if (truncated) *truncated = false;
    size_t bytes = 0;
    if (!dst || cap == 0 || !tt::checked_mul(cap, sizeof(WCHAR), &bytes) || !tt_mem_writable(dst, bytes))
        return false;
    size_t n = src.size();
    if (n >= cap) {
        n = cap - 1;
        if (truncated) *truncated = true;
    }
    return tt_probe_poke_copy(dst, src.data(), n * sizeof(WCHAR)) && put_guest(dst + n, 0);
}

static std::u16string to_lower_u16(const std::u16string &s) { return tt_u16_ascii_lower(s); }

static REFERENCE_TIME monotonic_reftime()
{
    return (REFERENCE_TIME)tt_monotonic_100ns();
}

static int64_t mul_div_i64(int64_t val, int64_t num, int64_t den)
{
    if (den <= 0) return 0;
    int64_t q = val / den;
    int64_t r = val % den;
    int64_t p1 = 0, p2 = 0, out = 0;
    if (!tt::checked_mul(q, num, &p1) || !tt::checked_mul(r, num, &p2)) return 0;
    if (!tt::checked_add(p1, p2 / den, &out)) return p1;
    return out;
}

static bool guid_less(const GUID &a, const GUID &b) { return memcmp(&a, &b, sizeof(GUID)) < 0; }
struct GuidLess { bool operator()(const GUID &a, const GUID &b) const { return guid_less(a, b); } };

/* Safe guest-memory IStream reader without holding locks (streaming chunks, fallible TryBuf) */
static HRESULT read_entire_stream(IStream_ *stm, tt::TryBuf &out)
{
    if (!tt_probe_com_iface(stm, 4, true)) return E_POINTER;
    return tt_istream_read_all(stm, out);
}

[[gnu::noinline, gnu::section(".text")]]
static HRESULT dm_write_guest_stream(IStream_ *stm, const void *src, size_t len)
{
    return tt_istream_write_exact(stm, src, len, nullptr, E_OUTOFMEMORY, true, true);
}

/* ================================================================== COM Base & Interfaces */

/* Pointer-typed REFIID avoids C++ UB on NULL guest REFIID pointers while matching Windows ABI identically. */
struct DMUnknown {
    virtual HRESULT WINAPI QueryInterface(const GUID *riid, void **ppv) = 0;
    virtual ULONG   WINAPI AddRef() = 0;
    virtual ULONG   WINAPI Release() = 0;
};

struct DMClassFactory : DMUnknown {
    virtual HRESULT WINAPI CreateInstance(DMUnknown *pUnkOuter, const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI LockServer(BOOL fLock) = 0;
};

struct DMReferenceClock : DMUnknown {
    virtual HRESULT WINAPI GetTime(REFERENCE_TIME *pTime) = 0;
    virtual HRESULT WINAPI AdviseTime(REFERENCE_TIME baseTime, REFERENCE_TIME streamTime, HANDLE hEvent, DWORD_PTR *pdwAdviseCookie) = 0;
    virtual HRESULT WINAPI AdvisePeriodic(REFERENCE_TIME startTime, REFERENCE_TIME periodTime, HANDLE hSemaphore, DWORD_PTR *pdwAdviseCookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD_PTR dwAdviseCookie) = 0;
};

struct DMPersistStream : DMUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IStream_ *pStm) = 0;
    virtual HRESULT WINAPI Save(IStream_ *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) = 0;
};

struct DMKsControl : DMUnknown {
    virtual HRESULT WINAPI KsProperty(KSIDENTIFIER_ *Property, ULONG PropertyLength, void *PropertyData, ULONG DataLength, ULONG *BytesReturned) = 0;
    virtual HRESULT WINAPI KsMethod(KSIDENTIFIER_ *Method, ULONG MethodLength, void *MethodData, ULONG DataLength, ULONG *BytesReturned) = 0;
    virtual HRESULT WINAPI KsEvent(KSIDENTIFIER_ *Event, ULONG EventLength, void *EventData, ULONG DataLength, ULONG *BytesReturned) = 0;
};

struct DMDispatch : DMUnknown {
    virtual HRESULT WINAPI GetTypeInfoCount(UINT *pctinfo) = 0;
    virtual HRESULT WINAPI GetTypeInfo(UINT iTInfo, LCID lcid, ITypeInfo **ppTInfo) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(const GUID *riid, WCHAR **rgszNames, UINT cNames, LCID lcid, DISPID *rgDispId) = 0;
    virtual HRESULT WINAPI Invoke(DISPID dispIdMember, const GUID *riid, LCID lcid, WORD wFlags,
                                  DISPPARAMS *pDispParams, VARIANT *pVarResult, EXCEPINFO *pExcepInfo, UINT *puArgErr) = 0;
};

struct IDirectSound_dm : DMUnknown {
    virtual HRESULT WINAPI CreateSoundBuffer(const void *desc, void **out, DMUnknown *outer) = 0;
    virtual HRESULT WINAPI GetCaps(void *caps) = 0;
    virtual HRESULT WINAPI DuplicateSoundBuffer(void *src, void **out) = 0;
    virtual HRESULT WINAPI SetCooperativeLevel(HWND hwnd, DWORD level) = 0;
    virtual HRESULT WINAPI Compact() = 0;
    virtual HRESULT WINAPI GetSpeakerConfig(DWORD *config) = 0;
    virtual HRESULT WINAPI SetSpeakerConfig(DWORD config) = 0;
    virtual HRESULT WINAPI Initialize(const GUID *guid) = 0;
    virtual HRESULT WINAPI VerifyCertification(DWORD *certified) = 0;
};

/* Thread-safe COM reference holder backed by tt::ComBox: atomic pin under lock,
 * deletes host box before probing + invoking guest Release() under tt::AppCall. */
template <class T>
static inline HRESULT dm_qi_local(T *p, const GUID &iid, void **out)
{
    GUID g = iid;
    tt::AppCall app;
    return p->QueryInterface(&g, out);
}

template <class T>
static inline void dm_guest_addref(T *p)
{
    (void)tt::com_addref_safe(p);
}

template <class T>
static inline void dm_guest_release(T *p)
{
    tt::com_release_safe(p);
}

static inline void dm_callref_release(void *p)
{
    tt::com_release_safe(static_cast<DMUnknown *>(p));
}

template <class T>
using ComRef = tt::ComBox<T>;

/* Forward declarations of DirectMusic COM interfaces */
struct IDirectMusicBuffer_;
struct IDirectMusicInstrument_;
struct IDirectMusicDownloadedInstrument_;
struct IDirectMusicCollection_;
struct IDirectMusicDownload_;
struct IDirectMusicPortDownload_;
struct IDirectMusicPort_;
struct IDirectMusicThru_;
struct IDirectMusic8_;
struct IDirectMusicObject_;
struct IDirectMusicLoader8_;
struct IDirectMusicContainer_;
struct IDirectMusicBand_;
struct IDirectMusicSegment8_;
struct IDirectMusicSegmentState8_;
struct IDirectMusicAudioPath_;
struct IDirectMusicGraph_;
struct IDirectMusicTool8_;
struct IDirectMusicTrack8_;
struct IDirectMusicPerformance8_;
struct IDirectMusicSong_;
struct IDirectMusicStyle8_;
struct IDirectMusicChordMap_;
struct IDirectMusicComposer_;
struct IDirectMusicPatternTrack_;
struct IDirectMusicScript_;
struct IDirectMusicSynth8_;
struct IDirectMusicSynthSink_;

struct IDirectMusicBuffer_ : DMUnknown {
    virtual HRESULT WINAPI Flush() = 0;
    virtual HRESULT WINAPI TotalTime(REFERENCE_TIME *prtTime) = 0;
    virtual HRESULT WINAPI PackStructured(REFERENCE_TIME rt, DWORD dwChannelGroup, DWORD dwChannelMessage) = 0;
    virtual HRESULT WINAPI PackUnstructured(REFERENCE_TIME rt, DWORD dwChannelGroup, DWORD cb, BYTE *lpb) = 0;
    virtual HRESULT WINAPI ResetReadPtr() = 0;
    virtual HRESULT WINAPI GetNextEvent(REFERENCE_TIME *prt, DWORD *pdwChannelGroup, DWORD *pdwLength, BYTE **ppData) = 0;
    virtual HRESULT WINAPI GetRawBufferPtr(BYTE **ppData) = 0;
    virtual HRESULT WINAPI GetStartTime(REFERENCE_TIME *prt) = 0;
    virtual HRESULT WINAPI GetUsedBytes(DWORD *pcb) = 0;
    virtual HRESULT WINAPI GetMaxBytes(DWORD *pcb) = 0;
    virtual HRESULT WINAPI GetBufferFormat(GUID *pGuidFormat) = 0;
    virtual HRESULT WINAPI SetStartTime(REFERENCE_TIME rt) = 0;
    virtual HRESULT WINAPI SetUsedBytes(DWORD cb) = 0;
};

struct IDirectMusicInstrument_ : DMUnknown {
    virtual HRESULT WINAPI GetPatch(DWORD *pdwPatch) = 0;
    virtual HRESULT WINAPI SetPatch(DWORD dwPatch) = 0;
};

struct IDirectMusicDownloadedInstrument_ : DMUnknown {
};

struct IDirectMusicCollection_ : DMUnknown {
    virtual HRESULT WINAPI GetInstrument(DWORD dwPatch, IDirectMusicInstrument_ **ppInstrument) = 0;
    virtual HRESULT WINAPI EnumInstrument(DWORD dwIndex, DWORD *pdwPatch, WCHAR *pwszName, DWORD dwNameLen) = 0;
};

struct IDirectMusicDownload_ : DMUnknown {
    virtual HRESULT WINAPI GetBuffer(void **ppvBuffer, DWORD *pdwSize) = 0;
};

struct IDirectMusicPortDownload_ : DMUnknown {
    virtual HRESULT WINAPI GetBuffer(DWORD dwDLId, IDirectMusicDownload_ **ppIDMDownload) = 0;
    virtual HRESULT WINAPI AllocateBuffer(DWORD dwSize, IDirectMusicDownload_ **ppIDMDownload) = 0;
    virtual HRESULT WINAPI GetDLId(DWORD *pdwStartDLId, DWORD dwCount) = 0;
    virtual HRESULT WINAPI GetAppend(DWORD *pdwAppend) = 0;
    virtual HRESULT WINAPI Download(IDirectMusicDownload_ *pIDMDownload) = 0;
    virtual HRESULT WINAPI Unload(IDirectMusicDownload_ *pIDMDownload) = 0;
};

struct IDirectMusicPort_ : DMUnknown {
    virtual HRESULT WINAPI PlayBuffer(IDirectMusicBuffer_ *pBuffer) = 0;
    virtual HRESULT WINAPI SetReadNotificationHandle(HANDLE hEvent) = 0;
    virtual HRESULT WINAPI Read(IDirectMusicBuffer_ *pBuffer) = 0;
    virtual HRESULT WINAPI DownloadInstrument(IDirectMusicInstrument_ *pInstrument, IDirectMusicDownloadedInstrument_ **ppDownloadedInstrument, void *pNoteRanges, DWORD dwNumNoteRanges) = 0;
    virtual HRESULT WINAPI UnloadInstrument(IDirectMusicDownloadedInstrument_ *pDownloadedInstrument) = 0;
    virtual HRESULT WINAPI GetLatencyClock(DMReferenceClock **ppClock) = 0;
    virtual HRESULT WINAPI GetRunningStats(DMUS_SYNTHSTATS_ *pStats) = 0;
    virtual HRESULT WINAPI Compact() = 0;
    virtual HRESULT WINAPI GetCaps(DMUS_PORTCAPS_ *pPortCaps) = 0;
    virtual HRESULT WINAPI DeviceIoControl(DWORD dwIoControlCode, void *lpInBuffer, DWORD nInBufferSize, void *lpOutBuffer, DWORD nOutBufferSize, DWORD *lpBytesReturned, void *lpOverlapped) = 0;
    virtual HRESULT WINAPI SetNumChannelGroups(DWORD dwChannelGroups) = 0;
    virtual HRESULT WINAPI GetNumChannelGroups(DWORD *pdwChannelGroups) = 0;
    virtual HRESULT WINAPI Activate(BOOL fActive) = 0;
    virtual HRESULT WINAPI SetChannelPriority(DWORD dwChannelGroup, DWORD dwChannel, DWORD dwPriority) = 0;
    virtual HRESULT WINAPI GetChannelPriority(DWORD dwChannelGroup, DWORD dwChannel, DWORD *pdwPriority) = 0;
    virtual HRESULT WINAPI SetDirectSound(void *pDirectSound, void *pDirectSoundBuffer) = 0;
    virtual HRESULT WINAPI GetFormat(WAVEFORMATEX_dm *pWaveFormatEx, DWORD *pdwWaveFormatExSize, DWORD *pdwBufferSize) = 0;
};

struct IDirectMusicThru_ : DMUnknown {
    virtual HRESULT WINAPI ThruChannel(DWORD dwSourceChannelGroup, DWORD dwSourceChannel, DWORD dwDestinationChannelGroup, DWORD dwDestinationChannel, IDirectMusicPort_ *pDestinationPort) = 0;
};

struct IDirectMusic8_ : DMUnknown {
    virtual HRESULT WINAPI EnumPort(DWORD dwIndex, DMUS_PORTCAPS_ *pPortCaps) = 0;
    virtual HRESULT WINAPI CreateMusicBuffer(DMUS_BUFFERDESC_ *pBufferDesc, IDirectMusicBuffer_ **ppBuffer, DMUnknown *pUnkOuter) = 0;
    virtual HRESULT WINAPI CreatePort(const GUID *rclsidPort, DMUS_PORTPARAMS8_ *pPortParams, IDirectMusicPort_ **ppPort, DMUnknown *pUnkOuter) = 0;
    virtual HRESULT WINAPI EnumMasterClock(DWORD dwIndex, DMUS_CLOCKINFO8_ *lpClockInfo) = 0;
    virtual HRESULT WINAPI GetMasterClock(GUID *pguidClock, DMReferenceClock **ppReferenceClock) = 0;
    virtual HRESULT WINAPI SetMasterClock(const GUID *rguidClock) = 0;
    virtual HRESULT WINAPI Activate(BOOL fEnable) = 0;
    virtual HRESULT WINAPI GetDefaultPort(GUID *pguidPort) = 0;
    virtual HRESULT WINAPI SetDirectSound(void *pDirectSound, HWND hWnd) = 0;
    virtual HRESULT WINAPI SetExternalMasterClock(DMReferenceClock *pClock) = 0;
};

struct IDirectMusicObject_ : DMUnknown {
    virtual HRESULT WINAPI GetDescriptor(DMUS_OBJECTDESC_ *pDesc) = 0;
    virtual HRESULT WINAPI SetDescriptor(DMUS_OBJECTDESC_ *pDesc) = 0;
    virtual HRESULT WINAPI ParseDescriptor(IStream_ *pStream, DMUS_OBJECTDESC_ *pDesc) = 0;
};

struct IDirectMusicLoader8_ : DMUnknown {
    virtual HRESULT WINAPI GetObject(DMUS_OBJECTDESC_ *pDesc, const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI SetObject(DMUS_OBJECTDESC_ *pDesc) = 0;
    virtual HRESULT WINAPI SetSearchDirectory(const GUID *rguidClass, WCHAR *pwzPath, BOOL fClear) = 0;
    virtual HRESULT WINAPI ScanDirectory(const GUID *rguidClass, WCHAR *pwzFileExtension, WCHAR *pwzScanFileName) = 0;
    virtual HRESULT WINAPI CacheObject(IDirectMusicObject_ *pObject) = 0;
    virtual HRESULT WINAPI ReleaseObject(IDirectMusicObject_ *pObject) = 0;
    virtual HRESULT WINAPI ClearCache(const GUID *rguidClass) = 0;
    virtual HRESULT WINAPI EnableCache(const GUID *rguidClass, BOOL fEnable) = 0;
    virtual HRESULT WINAPI EnumObject(const GUID *rguidClass, DWORD dwIndex, DMUS_OBJECTDESC_ *pDesc) = 0;
    virtual void    WINAPI CollectGarbage() = 0;
    virtual HRESULT WINAPI ReleaseObjectByUnknown(DMUnknown *pObject) = 0;
    virtual HRESULT WINAPI LoadObjectFromFile(const GUID *rguidClassID, const GUID *iidInterfaceID, WCHAR *pwzFilePath, void **ppObject) = 0;
};

struct IDirectMusicContainer_ : DMUnknown {
    virtual HRESULT WINAPI EnumObject(const GUID *rguidClass, DWORD dwIndex, DMUS_OBJECTDESC_ *pDesc, WCHAR *pwszAlias) = 0;
};

struct IDirectMusicBand_ : DMUnknown {
    virtual HRESULT WINAPI CreateSegment(IDirectMusicSegment8_ **ppSegment) = 0;
    virtual HRESULT WINAPI Download(IDirectMusicPerformance8_ *pPerformance) = 0;
    virtual HRESULT WINAPI Unload(IDirectMusicPerformance8_ *pPerformance) = 0;
};

struct IDirectMusicTool8_ : DMUnknown {
    virtual HRESULT WINAPI Init(IDirectMusicGraph_ *pGraph) = 0;
    virtual HRESULT WINAPI GetMsgDeliveryType(DWORD *pdwDeliveryType) = 0;
    virtual HRESULT WINAPI GetMediaTypeArraySize(DWORD *pdwNumElements) = 0;
    virtual HRESULT WINAPI GetMediaTypes(DWORD **padwMediaTypes, DWORD dwNumElements) = 0;
    virtual HRESULT WINAPI ProcessPMsg(IDirectMusicPerformance8_ *pPerf, DMUS_PMSG_ *pPMSG) = 0;
    virtual HRESULT WINAPI Flush(IDirectMusicPerformance8_ *pPerf, DMUS_PMSG_ *pPMSG, REFERENCE_TIME rtTime) = 0;
    virtual HRESULT WINAPI Clone(IDirectMusicTool8_ **ppTool) = 0;
};

struct IDirectMusicGraph_ : DMUnknown {
    virtual HRESULT WINAPI StampPMsg(DMUS_PMSG_ *pPMSG) = 0;
    virtual HRESULT WINAPI InsertTool(IDirectMusicTool8_ *pTool, DWORD *pdwPChannels, DWORD cPChannels, LONG lIndex) = 0;
    virtual HRESULT WINAPI GetTool(DWORD dwIndex, IDirectMusicTool8_ **ppTool) = 0;
    virtual HRESULT WINAPI RemoveTool(IDirectMusicTool8_ *pTool) = 0;
};

struct IDirectMusicTrack8_ : DMUnknown {
    virtual HRESULT WINAPI Init(IDirectMusicSegment8_ *pSegment) = 0;
    virtual HRESULT WINAPI InitPlay(IDirectMusicSegmentState8_ *pSegmentState, IDirectMusicPerformance8_ *pPerformance, void **ppStateData, DWORD dwVirtualTrackID, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI EndPlay(void *pStateData) = 0;
    virtual HRESULT WINAPI Play(void *pStateData, MUSIC_TIME_ mtStart, MUSIC_TIME_ mtEnd, MUSIC_TIME_ mtOffset, DWORD dwFlags, IDirectMusicPerformance8_ *pPerf, IDirectMusicSegmentState8_ *pSegSt, DWORD dwVirtualID) = 0;
    virtual HRESULT WINAPI GetParam(const GUID *rguidType, MUSIC_TIME_ mtTime, MUSIC_TIME_ *pmtNext, void *pParam) = 0;
    virtual HRESULT WINAPI SetParam(const GUID *rguidType, MUSIC_TIME_ mtTime, void *pParam) = 0;
    virtual HRESULT WINAPI IsParamSupported(const GUID *rguidType) = 0;
    virtual HRESULT WINAPI AddNotificationType(const GUID *rguidNotificationType) = 0;
    virtual HRESULT WINAPI RemoveNotificationType(const GUID *rguidNotificationType) = 0;
    virtual HRESULT WINAPI Clone(MUSIC_TIME_ mtStart, MUSIC_TIME_ mtEnd, IDirectMusicTrack8_ **ppTrack) = 0;
    virtual HRESULT WINAPI PlayEx(void *pStateData, REFERENCE_TIME rtStart, REFERENCE_TIME rtEnd, REFERENCE_TIME rtOffset, DWORD dwFlags, IDirectMusicPerformance8_ *pPerf, IDirectMusicSegmentState8_ *pSegSt, DWORD dwVirtualID) = 0;
    virtual HRESULT WINAPI GetParamEx(const GUID *rguidType, REFERENCE_TIME rtTime, REFERENCE_TIME *prtNext, void *pParam, void *pStateData, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI SetParamEx(const GUID *rguidType, REFERENCE_TIME rtTime, void *pParam, void *pStateData, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI Compose(DMUnknown *pContext, DWORD dwTrackGroup, IDirectMusicTrack8_ **ppResultTrack) = 0;
    virtual HRESULT WINAPI Join(IDirectMusicTrack8_ *pNewTrack, MUSIC_TIME_ mtJoin, DMUnknown *pContext, DWORD dwTrackGroup, IDirectMusicTrack8_ **ppResultTrack) = 0;
};

struct IDirectMusicSegment8_ : DMUnknown {
    virtual HRESULT WINAPI GetLength(MUSIC_TIME_ *pmtLength) = 0;
    virtual HRESULT WINAPI SetLength(MUSIC_TIME_ mtLength) = 0;
    virtual HRESULT WINAPI GetRepeats(DWORD *pdwRepeats) = 0;
    virtual HRESULT WINAPI SetRepeats(DWORD dwRepeats) = 0;
    virtual HRESULT WINAPI GetDefaultResolution(DWORD *pdwResolution) = 0;
    virtual HRESULT WINAPI SetDefaultResolution(DWORD dwResolution) = 0;
    virtual HRESULT WINAPI GetTrack(const GUID *rguidType, DWORD dwGroupBits, DWORD dwIndex, IDirectMusicTrack8_ **ppTrack) = 0;
    virtual HRESULT WINAPI GetTrackGroup(IDirectMusicTrack8_ *pTrack, DWORD *pdwGroupBits) = 0;
    virtual HRESULT WINAPI InsertTrack(IDirectMusicTrack8_ *pTrack, DWORD dwGroupBits) = 0;
    virtual HRESULT WINAPI RemoveTrack(IDirectMusicTrack8_ *pTrack) = 0;
    virtual HRESULT WINAPI InitPlay(IDirectMusicSegmentState8_ **ppSegState, IDirectMusicPerformance8_ *pPerformance, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetGraph(IDirectMusicGraph_ **ppGraph) = 0;
    virtual HRESULT WINAPI SetGraph(IDirectMusicGraph_ *pGraph) = 0;
    virtual HRESULT WINAPI AddNotificationType(const GUID *rguidNotificationType) = 0;
    virtual HRESULT WINAPI RemoveNotificationType(const GUID *rguidNotificationType) = 0;
    virtual HRESULT WINAPI GetParam(const GUID *rguidType, DWORD dwGroupBits, DWORD dwIndex, MUSIC_TIME_ mtTime, MUSIC_TIME_ *pmtNext, void *pParam) = 0;
    virtual HRESULT WINAPI SetParam(const GUID *rguidType, DWORD dwGroupBits, DWORD dwIndex, MUSIC_TIME_ mtTime, void *pParam) = 0;
    virtual HRESULT WINAPI Clone(MUSIC_TIME_ mtStart, MUSIC_TIME_ mtEnd, IDirectMusicSegment8_ **ppSegment) = 0;
    virtual HRESULT WINAPI SetStartPoint(MUSIC_TIME_ mtStart) = 0;
    virtual HRESULT WINAPI GetStartPoint(MUSIC_TIME_ *pmtStart) = 0;
    virtual HRESULT WINAPI SetLoopPoints(MUSIC_TIME_ mtStart, MUSIC_TIME_ mtEnd) = 0;
    virtual HRESULT WINAPI GetLoopPoints(MUSIC_TIME_ *pmtStart, MUSIC_TIME_ *pmtEnd) = 0;
    virtual HRESULT WINAPI SetPChannelsUsed(DWORD dwNumPChannels, DWORD *paPChannels) = 0;
    virtual HRESULT WINAPI SetTrackConfig(const GUID *rguidTrackClassID, DWORD dwGroupBits, DWORD dwIndex, DWORD dwFlagsOn, DWORD dwFlagsOff) = 0;
    virtual HRESULT WINAPI GetAudioPathConfig(DMUnknown **ppAudioPathConfig) = 0;
    virtual HRESULT WINAPI Compose(MUSIC_TIME_ mtTime, IDirectMusicSegment8_ *pFromSegment, IDirectMusicSegment8_ *pToSegment, IDirectMusicSegment8_ **ppComposedSegment) = 0;
    virtual HRESULT WINAPI Download(DMUnknown *pAudioPath) = 0;
    virtual HRESULT WINAPI Unload(DMUnknown *pAudioPath) = 0;
};

struct IDirectMusicSegmentState8_ : DMUnknown {
    virtual HRESULT WINAPI GetRepeats(DWORD *pdwRepeats) = 0;
    virtual HRESULT WINAPI GetSegment(IDirectMusicSegment8_ **ppSegment) = 0;
    virtual HRESULT WINAPI GetStartTime(MUSIC_TIME_ *pmtStart) = 0;
    virtual HRESULT WINAPI GetSeek(MUSIC_TIME_ *pmtSeek) = 0;
    virtual HRESULT WINAPI GetStartPoint(MUSIC_TIME_ *pmtStart) = 0;
    virtual HRESULT WINAPI SetTrackConfig(const GUID *rguidTrackClassID, DWORD dwGroupBits, DWORD dwIndex, DWORD dwFlagsOn, DWORD dwFlagsOff) = 0;
    virtual HRESULT WINAPI GetObjectInPath(DWORD dwPChannel, DWORD dwStage, DWORD dwBuffer, const GUID *guidObject, DWORD dwIndex, const GUID *iidInterface, void **ppObject) = 0;
};

struct IDirectMusicAudioPath_ : DMUnknown {
    virtual HRESULT WINAPI GetObjectInPath(DWORD dwPChannel, DWORD dwStage, DWORD dwBuffer, const GUID *guidObject, DWORD dwIndex, const GUID *iidInterface, void **ppObject) = 0;
    virtual HRESULT WINAPI Activate(BOOL fActivate) = 0;
    virtual HRESULT WINAPI SetVolume(LONG lVolume, DWORD dwDuration) = 0;
    virtual HRESULT WINAPI ConvertPChannel(DWORD dwPChannelIn, DWORD *pdwPChannelOut) = 0;
};

struct IDirectMusicPerformance8_ : DMUnknown {
    virtual HRESULT WINAPI Init(IDirectMusic8_ **ppDirectMusic, void *pDirectSound, HWND hWnd) = 0;
    virtual HRESULT WINAPI PlaySegment(IDirectMusicSegment8_ *pSegment, DWORD dwFlags, int64_t i64StartTime, IDirectMusicSegmentState8_ **ppSegmentState) = 0;
    virtual HRESULT WINAPI Stop(IDirectMusicSegment8_ *pSegment, IDirectMusicSegmentState8_ *pSegmentState, MUSIC_TIME_ mtTime, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetSegmentState(IDirectMusicSegmentState8_ **ppSegmentState, MUSIC_TIME_ mtTime) = 0;
    virtual HRESULT WINAPI SetPrepareTime(DWORD dwMilliSeconds) = 0;
    virtual HRESULT WINAPI GetPrepareTime(DWORD *pdwMilliSeconds) = 0;
    virtual HRESULT WINAPI SetBumperLength(DWORD dwMilliSeconds) = 0;
    virtual HRESULT WINAPI GetBumperLength(DWORD *pdwMilliSeconds) = 0;
    virtual HRESULT WINAPI SendPMsg(DMUS_PMSG_ *pPMSG) = 0;
    virtual HRESULT WINAPI MusicToReferenceTime(MUSIC_TIME_ mtTime, REFERENCE_TIME *prtTime) = 0;
    virtual HRESULT WINAPI ReferenceToMusicTime(REFERENCE_TIME rtTime, MUSIC_TIME_ *pmtTime) = 0;
    virtual HRESULT WINAPI IsPlaying(IDirectMusicSegment8_ *pSegment, IDirectMusicSegmentState8_ *pSegState) = 0;
    virtual HRESULT WINAPI GetTime(REFERENCE_TIME *prtNow, MUSIC_TIME_ *pmtNow) = 0;
    virtual HRESULT WINAPI AllocPMsg(ULONG cb, DMUS_PMSG_ **ppPMSG) = 0;
    virtual HRESULT WINAPI FreePMsg(DMUS_PMSG_ *pPMSG) = 0;
    virtual HRESULT WINAPI GetGraph(IDirectMusicGraph_ **ppGraph) = 0;
    virtual HRESULT WINAPI SetGraph(IDirectMusicGraph_ *pGraph) = 0;
    virtual HRESULT WINAPI SetNotificationHandle(HANDLE hNotification, REFERENCE_TIME rtMinimum) = 0;
    virtual HRESULT WINAPI GetNotificationPMsg(DMUS_NOTIFICATION_PMSG_ **ppNotificationPMsg) = 0;
    virtual HRESULT WINAPI AddNotificationType(const GUID *rguidNotificationType) = 0;
    virtual HRESULT WINAPI RemoveNotificationType(const GUID *rguidNotificationType) = 0;
    virtual HRESULT WINAPI AddPort(IDirectMusicPort_ *pPort) = 0;
    virtual HRESULT WINAPI RemovePort(IDirectMusicPort_ *pPort) = 0;
    virtual HRESULT WINAPI AssignPChannelBlock(DWORD dwBlockNum, IDirectMusicPort_ *pPort, DWORD dwGroup) = 0;
    virtual HRESULT WINAPI AssignPChannel(DWORD dwPChannel, IDirectMusicPort_ *pPort, DWORD dwGroup, DWORD dwMChannel) = 0;
    virtual HRESULT WINAPI PChannelInfo(DWORD dwPChannel, IDirectMusicPort_ **ppPort, DWORD *pdwGroup, DWORD *pdwMChannel) = 0;
    virtual HRESULT WINAPI DownloadInstrument(IDirectMusicInstrument_ *pInst, DWORD dwPChannel, IDirectMusicDownloadedInstrument_ **ppDownInst, void *pNoteRanges, DWORD dwNumNoteRanges, IDirectMusicPort_ **ppPort, DWORD *pdwGroup, DWORD *pdwMChannel) = 0;
    virtual HRESULT WINAPI Invalidate(MUSIC_TIME_ mtTime, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetParam(const GUID *rguidType, DWORD dwGroupBits, DWORD dwIndex, MUSIC_TIME_ mtTime, MUSIC_TIME_ *pmtNext, void *pParam) = 0;
    virtual HRESULT WINAPI SetParam(const GUID *rguidType, DWORD dwGroupBits, DWORD dwIndex, MUSIC_TIME_ mtTime, void *pParam) = 0;
    virtual HRESULT WINAPI GetGlobalParam(const GUID *rguidType, void *pParam, DWORD dwSize) = 0;
    virtual HRESULT WINAPI SetGlobalParam(const GUID *rguidType, void *pParam, DWORD dwSize) = 0;
    virtual HRESULT WINAPI GetLatencyTime(REFERENCE_TIME *prtTime) = 0;
    virtual HRESULT WINAPI GetQueueTime(REFERENCE_TIME *prtTime) = 0;
    virtual HRESULT WINAPI AdjustTime(REFERENCE_TIME rtAmount) = 0;
    virtual HRESULT WINAPI CloseDown() = 0;
    virtual HRESULT WINAPI GetResolvedTime(REFERENCE_TIME rtTime, REFERENCE_TIME *prtResolved, DWORD dwTimeResolveFlags) = 0;
    virtual HRESULT WINAPI MIDIToMusic(BYTE bMIDIValue, void *pChord, BYTE bPlayMode, BYTE bChordLevel, WORD *pwMusicValue) = 0;
    virtual HRESULT WINAPI MusicToMIDI(WORD wMusicValue, void *pChord, BYTE bPlayMode, BYTE bChordLevel, BYTE *pbMIDIValue) = 0;
    virtual HRESULT WINAPI TimeToRhythm(MUSIC_TIME_ mtTime, DMUS_TIMESIGNATURE_ *pTimeSig, WORD *pwMeasure, BYTE *pbBeat, BYTE *pbGrid, int16_t *pnOffset) = 0;
    virtual HRESULT WINAPI RhythmToTime(WORD wMeasure, BYTE bBeat, BYTE bGrid, int16_t nOffset, DMUS_TIMESIGNATURE_ *pTimeSig, MUSIC_TIME_ *pmtTime) = 0;
    virtual HRESULT WINAPI InitAudio(IDirectMusic8_ **ppDirectMusic, void **ppDirectSound, HWND hWnd, DWORD dwDefaultPathType, DWORD dwPChannelCount, DWORD dwFlags, DMUS_AUDIOPARAMS_ *pParams) = 0;
    virtual HRESULT WINAPI PlaySegmentEx(DMUnknown *pSource, WCHAR *pwzSegmentName, DMUnknown *pTransition, DWORD dwFlags, int64_t i64StartTime, IDirectMusicSegmentState8_ **ppSegmentState, DMUnknown *pFrom, DMUnknown *pAudioPath) = 0;
    virtual HRESULT WINAPI StopEx(DMUnknown *pObjectToStop, int64_t i64StopTime, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI ClonePMsg(DMUS_PMSG_ *pSourcePMSG, DMUS_PMSG_ **ppCopyPMSG) = 0;
    virtual HRESULT WINAPI CreateAudioPath(DMUnknown *pSourceConfig, BOOL fActivate, IDirectMusicAudioPath_ **ppNewPath) = 0;
    virtual HRESULT WINAPI CreateStandardAudioPath(DWORD dwType, DWORD dwPChannelCount, BOOL fActivate, IDirectMusicAudioPath_ **ppNewPath) = 0;
    virtual HRESULT WINAPI SetDefaultAudioPath(IDirectMusicAudioPath_ *pAudioPath) = 0;
    virtual HRESULT WINAPI GetDefaultAudioPath(IDirectMusicAudioPath_ **ppAudioPath) = 0;
    virtual HRESULT WINAPI GetParamEx(const GUID *rguidType, DWORD dwTrackID, DWORD dwGroupBits, DWORD dwIndex, MUSIC_TIME_ mtTime, MUSIC_TIME_ *pmtNext, void *pParam) = 0;
};

struct IDirectMusicSong_ : DMUnknown {
    virtual HRESULT WINAPI Compose() = 0;
    virtual HRESULT WINAPI GetParam(const GUID *rguidType, DWORD dwGroupBits, DWORD dwIndex, MUSIC_TIME_ mtTime, MUSIC_TIME_ *pmtNext, void *pParam) = 0;
    virtual HRESULT WINAPI GetSegment(WCHAR *pwzName, IDirectMusicSegment8_ **ppSegment) = 0;
    virtual HRESULT WINAPI GetAudioPathConfig(DMUnknown **ppAudioPathConfig) = 0;
    virtual HRESULT WINAPI Download(DMUnknown *pAudioPath) = 0;
    virtual HRESULT WINAPI Unload(DMUnknown *pAudioPath) = 0;
    virtual HRESULT WINAPI EnumSegment(DWORD dwIndex, IDirectMusicSegment8_ **ppSegment) = 0;
};

struct IDirectMusicChordMap_ : DMUnknown {
    virtual HRESULT WINAPI GetScale(DWORD *pdwScale) = 0;
};

struct IDirectMusicStyle8_ : DMUnknown {
    virtual HRESULT WINAPI GetBand(WCHAR *pwszName, IDirectMusicBand_ **ppBand) = 0;
    virtual HRESULT WINAPI EnumBand(DWORD dwIndex, WCHAR *pwszName) = 0;
    virtual HRESULT WINAPI GetDefaultBand(IDirectMusicBand_ **ppBand) = 0;
    virtual HRESULT WINAPI EnumMotif(DWORD dwIndex, WCHAR *pwszName) = 0;
    virtual HRESULT WINAPI GetMotif(WCHAR *pwszName, IDirectMusicSegment8_ **ppSegment) = 0;
    virtual HRESULT WINAPI GetDefaultChordMap(IDirectMusicChordMap_ **ppChordMap) = 0;
    virtual HRESULT WINAPI EnumChordMap(DWORD dwIndex, WCHAR *pwszName) = 0;
    virtual HRESULT WINAPI GetChordMap(WCHAR *pwszName, IDirectMusicChordMap_ **ppChordMap) = 0;
    virtual HRESULT WINAPI GetTimeSignature(DMUS_TIMESIGNATURE_ *pTimeSig) = 0;
    virtual HRESULT WINAPI GetEmbellishmentLength(DWORD dwType, DWORD dwLevel, DWORD *pdwMin, DWORD *pdwMax) = 0;
    virtual HRESULT WINAPI GetTempo(double *pTempo) = 0;
    virtual HRESULT WINAPI EnumPattern(DWORD dwIndex, DWORD dwPatternType, WCHAR *pwszName) = 0;
};

struct IDirectMusicComposer_ : DMUnknown {
    virtual HRESULT WINAPI ComposeSegmentFromTemplate(IDirectMusicStyle8_ *pStyle, IDirectMusicSegment8_ *pTemplate, WORD wActivity, IDirectMusicChordMap_ *pChordMap, IDirectMusicSegment8_ **ppSegment) = 0;
    virtual HRESULT WINAPI ComposeSegmentFromShape(IDirectMusicStyle8_ *pStyle, WORD wNumMeasures, WORD wShape, WORD wActivity, BOOL fIntro, BOOL fEnd, IDirectMusicChordMap_ *pChordMap, IDirectMusicSegment8_ **ppSegment) = 0;
    virtual HRESULT WINAPI ComposeTransition(IDirectMusicSegment8_ *pFromSeg, IDirectMusicSegment8_ *pToSeg, MUSIC_TIME_ mtTime, WORD wCommand, DWORD dwFlags, IDirectMusicChordMap_ *pChordMap, IDirectMusicSegment8_ **ppTransSeg) = 0;
    virtual HRESULT WINAPI AutoTransition(IDirectMusicPerformance8_ *pPerformance, IDirectMusicSegment8_ *pToSeg, WORD wCommand, DWORD dwFlags, IDirectMusicChordMap_ *pChordMap, IDirectMusicSegment8_ **ppTransSeg, IDirectMusicSegmentState8_ **ppToSegState, IDirectMusicSegmentState8_ **ppTransSegState) = 0;
    virtual HRESULT WINAPI ComposeTemplateFromShape(WORD wNumMeasures, WORD wShape, BOOL fIntro, BOOL fEnd, WORD wEndLength, IDirectMusicSegment8_ **ppTemplate) = 0;
    virtual HRESULT WINAPI ChangeChordMap(IDirectMusicSegment8_ *pSegment, BOOL fTrackScale, IDirectMusicChordMap_ *pChordMap) = 0;
};

struct IDirectMusicPatternTrack_ : DMUnknown {
    virtual HRESULT WINAPI CreateSegment(IDirectMusicStyle8_ *pStyle, IDirectMusicSegment8_ **ppSegment) = 0;
    virtual HRESULT WINAPI SetVariation(IDirectMusicSegmentState8_ *pSegState, DWORD dwVariationFlags, DWORD dwPart) = 0;
    virtual HRESULT WINAPI SetPatternByName(IDirectMusicSegmentState8_ *pSegState, WCHAR *wszName, IDirectMusicStyle8_ *pStyle, DWORD dwPatternType, DWORD *pdwLength) = 0;
};

struct IDirectMusicScript_ : DMUnknown {
    virtual HRESULT WINAPI Init(IDirectMusicPerformance8_ *pPerformance, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) = 0;
    virtual HRESULT WINAPI CallRoutine(WCHAR *pwszRoutineName, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) = 0;
    virtual HRESULT WINAPI SetVariableVariant(WCHAR *pwszVariableName, VARIANT varValue, BOOL fSetRef, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) = 0;
    virtual HRESULT WINAPI GetVariableVariant(WCHAR *pwszVariableName, VARIANT *pvarValue, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) = 0;
    virtual HRESULT WINAPI SetVariableNumber(WCHAR *pwszVariableName, LONG lValue, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) = 0;
    virtual HRESULT WINAPI GetVariableNumber(WCHAR *pwszVariableName, LONG *plValue, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) = 0;
    virtual HRESULT WINAPI SetVariableObject(WCHAR *pwszVariableName, DMUnknown *punkValue, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) = 0;
    virtual HRESULT WINAPI GetVariableObject(WCHAR *pwszVariableName, const GUID *riid, void **ppv, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) = 0;
    virtual HRESULT WINAPI EnumRoutine(DWORD dwIndex, WCHAR *pwszName) = 0;
    virtual HRESULT WINAPI EnumVariable(DWORD dwIndex, WCHAR *pwszName) = 0;
};

struct IDirectMusicSynth8_ : DMUnknown {
    virtual HRESULT WINAPI Open(DMUS_PORTPARAMS8_ *pPortParams) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI SetNumChannelGroups(DWORD dwGroups) = 0;
    virtual HRESULT WINAPI Download(HANDLE *phDownload, void *pvData, BOOL *pbFree) = 0;
    virtual HRESULT WINAPI Unload(HANDLE hDownload, HRESULT (WINAPI *lpFreeHandle)(HANDLE, HANDLE), HANDLE hUserData) = 0;
    virtual HRESULT WINAPI PlayBuffer(REFERENCE_TIME rt, BYTE *pbBuffer, DWORD cbBuffer) = 0;
    virtual HRESULT WINAPI GetRunningStats(DMUS_SYNTHSTATS_ *pStats) = 0;
    virtual HRESULT WINAPI GetPortCaps(DMUS_PORTCAPS_ *pCaps) = 0;
    virtual HRESULT WINAPI SetMasterClock(DMReferenceClock *pClock) = 0;
    virtual HRESULT WINAPI GetLatencyClock(DMReferenceClock **ppClock) = 0;
    virtual HRESULT WINAPI Activate(BOOL fEnable) = 0;
    virtual HRESULT WINAPI SetSynthSink(IDirectMusicSynthSink_ *pSynthSink) = 0;
    virtual HRESULT WINAPI Render(int16_t *pBuffer, DWORD dwLength, int64_t llPosition) = 0;
    virtual HRESULT WINAPI SetChannelPriority(DWORD dwChannelGroup, DWORD dwChannel, DWORD dwPriority) = 0;
    virtual HRESULT WINAPI GetChannelPriority(DWORD dwChannelGroup, DWORD dwChannel, DWORD *pdwPriority) = 0;
    virtual HRESULT WINAPI GetFormat(WAVEFORMATEX_dm *pWaveFormatEx, DWORD *pdwWaveFormatExSize) = 0;
    virtual HRESULT WINAPI GetAppend(DWORD *pdwAppend) = 0;
    virtual HRESULT WINAPI PlayVoice(REFERENCE_TIME rt, DWORD dwVoiceId, DWORD dwChannelGroup, DWORD dwChannel, DWORD dwDLId, LONG prPitch, LONG vrVolume, SAMPLE_TIME_ stVoiceStart, SAMPLE_TIME_ stLoopStart, SAMPLE_TIME_ stLoopEnd) = 0;
    virtual HRESULT WINAPI StopVoice(REFERENCE_TIME rt, DWORD dwVoiceId) = 0;
    virtual HRESULT WINAPI GetVoiceState(DWORD *dwVoice, DWORD cbVoice, DMUS_VOICE_STATE_ *dwVoiceState) = 0;
    virtual HRESULT WINAPI Refresh(DWORD dwDownloadID, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI AssignChannelToBuses(DWORD dwChannelGroup, DWORD dwChannel, DWORD *pdwBuses, DWORD cBuses) = 0;
};

struct IDirectMusicSynthSink_ : DMUnknown {
    virtual HRESULT WINAPI Init(IDirectMusicSynth8_ *pSynth) = 0;
    virtual HRESULT WINAPI SetMasterClock(DMReferenceClock *pClock) = 0;
    virtual HRESULT WINAPI GetLatencyClock(DMReferenceClock **ppClock) = 0;
    virtual HRESULT WINAPI Activate(BOOL fEnable) = 0;
    virtual HRESULT WINAPI SampleToRefTime(int64_t llSampleTime, REFERENCE_TIME *prfTime) = 0;
    virtual HRESULT WINAPI RefTimeToSample(REFERENCE_TIME rfTime, int64_t *pllSampleTime) = 0;
    virtual HRESULT WINAPI SetDirectSound(void *pDirectSound, void *pDirectSoundBuffer) = 0;
    virtual HRESULT WINAPI GetDesiredBufferSize(DWORD *pdwBufferSizeInSamples) = 0;
};

/* ================================================================== Shared RefCount & Tear-Offs */

/* Base template for concrete COM objects (NO virtual destructor!) */
template <class Derived, class PrimaryIface>
class DMComBase : public PrimaryIface {
protected:
    std::atomic<uint32_t> refs_{ 1 };
public:
    bool try_addref()
    {
        uint32_t cur = refs_.load(std::memory_order_acquire);
        while (cur > 0) {
            if (refs_.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override
    {
        return refs_.fetch_add(1, std::memory_order_acq_rel) + 1;
    }
    ULONG WINAPI Release() override
    {
        uint32_t r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) tt_com_delete_ms(static_cast<Derived *>(this));
        return r;
    }
};

/* Embedded tear-off helper: delegates AddRef/Release/QI to owning DMUnknown (preserves IUnknown identity!) */
struct DmObjectCore {
    pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
    GUID clsid = {};
    DMUS_OBJECTDESC_ desc = {};
    tt::TryBuf raw_data;
    bool dirty = false;

    explicit DmObjectCore(const GUID &c) : clsid(c)
    {
        desc.dwSize = sizeof(DMUS_OBJECTDESC_);
        desc.guidClass = c;
        desc.dwValidData = DMUS_OBJ_CLASS_;
    }
    ~DmObjectCore() { pthread_mutex_destroy(&mtx); }

    HRESULT get_descriptor(DMUS_OBJECTDESC_ *pDesc, bool require_size = true, DWORD extra_valid = 0)
    {
        if (!pDesc || !tt_mem_writable(pDesc, sizeof(DWORD))) return E_POINTER;
        if (require_size) {
            DWORD sz = 0;
            if (!tt_probe_peek_copy(&sz, pDesc, sizeof(DWORD))) return E_POINTER;
            if (sz < sizeof(DMUS_OBJECTDESC_)) return E_INVALIDARG;
        }
        if (!tt_mem_writable(pDesc, sizeof(DMUS_OBJECTDESC_))) return E_POINTER;
        DMUS_OBJECTDESC_ snap = {};
        {
            tt::SysvScopedLock l(mtx);
            snap = desc;
            snap.dwSize = sizeof(DMUS_OBJECTDESC_);
            snap.guidClass = clsid;
            snap.dwValidData |= DMUS_OBJ_CLASS_ | extra_valid;
            snap.pStream = nullptr;
        }
        return tt_probe_poke_copy(pDesc, &snap, sizeof(DMUS_OBJECTDESC_)) ? S_OK : E_POINTER;
    }

    HRESULT set_descriptor(DMUS_OBJECTDESC_ *pDesc, bool require_size = true)
    {
        if (!pDesc) return E_POINTER;
        if (require_size) {
            DWORD sz = 0;
            if (!tt_probe_peek_copy(&sz, pDesc, sizeof(DWORD))) return E_POINTER;
            if (sz < sizeof(DMUS_OBJECTDESC_)) return E_INVALIDARG;
        }
        DMUS_OBJECTDESC_ in = {};
        if (!tt_probe_peek_copy(&in, pDesc, sizeof(DMUS_OBJECTDESC_))) return E_POINTER;

        constexpr DWORD SUPPORTED = DMUS_OBJ_OBJECT_ | DMUS_OBJ_NAME_ | DMUS_OBJ_CATEGORY_ |
                                    DMUS_OBJ_FILENAME_ | DMUS_OBJ_FULLPATH_ | DMUS_OBJ_VERSION_ | DMUS_OBJ_DATE_;
        DWORD keep = in.dwValidData & SUPPORTED;
        bool stripped = (in.dwValidData & ~SUPPORTED) != 0;
        {
            tt::SysvScopedLock l(mtx);
            if (keep & DMUS_OBJ_OBJECT_)   desc.guidObject = in.guidObject;
            if (keep & DMUS_OBJ_NAME_)     { memcpy(desc.wszName, in.wszName, sizeof(desc.wszName)); desc.wszName[DMUS_MAX_NAME_ - 1] = 0; }
            if (keep & DMUS_OBJ_CATEGORY_) { memcpy(desc.wszCategory, in.wszCategory, sizeof(desc.wszCategory)); desc.wszCategory[DMUS_MAX_CATEGORY_ - 1] = 0; }
            if (keep & DMUS_OBJ_FILENAME_) { memcpy(desc.wszFileName, in.wszFileName, sizeof(desc.wszFileName)); desc.wszFileName[DMUS_MAX_FILENAME_ - 1] = 0; }
            if (keep & DMUS_OBJ_VERSION_)  desc.vVersion = in.vVersion;
            if (keep & DMUS_OBJ_DATE_)     desc.ftDate = in.ftDate;
            desc.dwValidData |= keep;
            if (keep) dirty = true;
        }
        if (stripped) (void)tt::com_poke_u32_ms(&pDesc->dwValidData, keep);
        return stripped ? S_FALSE : S_OK;
    }

    void parse_riff_metadata(const uint8_t *data, size_t len, DMUS_OBJECTDESC_ &out, bool info_only = false, bool unfo_only = false, bool dls_mode = false,
                             bool unfo_accept_inam = false, bool accept_category = true, bool accept_version = true, bool accept_name = true, bool catg_adds_date = false)
    {
        /* Parse simple RIFF <size> <form> subchunks: guid/dlid (16 bytes), vers (8 bytes), LIST INFO/UNFO -> INAM/UNAM/UCAT */
        if (!data || len < 12 || memcmp(data, "RIFF", 4) != 0) return;
        size_t pos = 12;
        while (pos + 8 <= len) {
            char fcc[4];
            uint32_t ck_sz = 0;
            memcpy(fcc, data + pos, 4);
            memcpy(&ck_sz, data + pos + 4, 4);
            pos += 8;
            if (ck_sz > len - pos) break;
            if (!memcmp(fcc, dls_mode ? "dlid" : "guid", 4) && ck_sz >= 16) {
                memcpy(&out.guidObject, data + pos, 16);
                out.dwValidData |= DMUS_OBJ_OBJECT_;
            } else if (accept_version && !memcmp(fcc, "vers", 4) && ck_sz >= 8) {
                memcpy(&out.vVersion, data + pos, 8);
                out.dwValidData |= DMUS_OBJ_VERSION_;
            } else if (!dls_mode && accept_category && !memcmp(fcc, "catg", 4) && ck_sz >= 2) {
                size_t chars = std::min<size_t>(ck_sz / 2, DMUS_MAX_CATEGORY_ - 1);
                memcpy(out.wszCategory, data + pos, chars * 2);
                out.wszCategory[chars] = 0;
                out.dwValidData |= DMUS_OBJ_CATEGORY_;
                if (catg_adds_date) out.dwValidData |= DMUS_OBJ_DATE_;
            } else if (!memcmp(fcc, "LIST", 4) && ck_sz >= 4) {
                bool is_info = !unfo_only && !memcmp(data + pos, "INFO", 4);
                bool is_unfo = !info_only && !memcmp(data + pos, "UNFO", 4);
                if (is_info || is_unfo) {
                    size_t sub = pos + 4, end = pos + ck_sz;
                    while (sub + 8 <= end) {
                        char sfcc[4];
                        uint32_t ssz = 0;
                        memcpy(sfcc, data + sub, 4);
                        memcpy(&ssz, data + sub + 4, 4);
                        sub += 8;
                        if (ssz > end - sub) break;
                        if (is_unfo && accept_name && (!memcmp(sfcc, "UNAM", 4) || (unfo_accept_inam && !memcmp(sfcc, "INAM", 4))) && ssz >= 2) {
                            size_t chars = std::min<size_t>(ssz / 2, DMUS_MAX_NAME_ - 1);
                            memcpy(out.wszName, data + sub, chars * 2);
                            out.wszName[chars] = 0;
                            out.dwValidData |= DMUS_OBJ_NAME_;
                        } else if (is_unfo && accept_category && !memcmp(sfcc, "UCAT", 4) && ssz >= 2) {
                            size_t chars = std::min<size_t>(ssz / 2, DMUS_MAX_CATEGORY_ - 1);
                            memcpy(out.wszCategory, data + sub, chars * 2);
                            out.wszCategory[chars] = 0;
                            out.dwValidData |= DMUS_OBJ_CATEGORY_;
                        } else if (is_info && accept_name && !memcmp(sfcc, "INAM", 4) && ssz >= 1 && !(out.dwValidData & DMUS_OBJ_NAME_)) {
                            size_t chars = std::min<size_t>(ssz, DMUS_MAX_NAME_ - 1);
                            size_t n = 0;
                            for (; n < chars && data[sub + n]; n++)
                                out.wszName[n] = (WCHAR)data[sub + n];
                            out.wszName[n] = 0;
                            out.dwValidData |= DMUS_OBJ_NAME_;
                        }
                        sub += ssz + (ssz & 1u);
                    }
                }
            }
            pos += ck_sz + (ck_sz & 1u);
        }
    }
    void parse_riff_metadata(const std::vector<uint8_t> &bytes, DMUS_OBJECTDESC_ &out, bool info_only = false, bool unfo_only = false, bool dls_mode = false,
                             bool unfo_accept_inam = false, bool accept_category = true, bool accept_version = true, bool accept_name = true, bool catg_adds_date = false)
    {
        parse_riff_metadata(bytes.data(), bytes.size(), out, info_only, unfo_only, dls_mode, unfo_accept_inam, accept_category, accept_version, accept_name, catg_adds_date);
    }

    HRESULT parse_descriptor(IStream_ *pStream, DMUS_OBJECTDESC_ *pDesc,
                             const char *expect_form = nullptr, HRESULT bad_form_hr = S_OK,
                             bool set_class_flag = true, bool info_only = false,
                             bool require_size = false, bool null_desc_invalidarg = false,
                             bool unfo_only = false, bool dls_mode = false,
                             bool unfo_accept_inam = false, bool accept_category = true,
                             bool accept_version = true, bool accept_name = true,
                             bool catg_adds_date = false, const char *alt_form = nullptr)
    {
        if (!pStream || !tt_mem_readable(pStream, sizeof(void *))) return E_POINTER;
        if (!pDesc) return null_desc_invalidarg ? E_INVALIDARG : E_POINTER;
        if (!tt_mem_writable(pDesc, sizeof(DWORD))) return E_POINTER;
        if (require_size) {
            DWORD sz = 0;
            if (!tt_probe_peek_copy(&sz, pDesc, sizeof(DWORD))) return E_POINTER;
            if (sz != sizeof(DMUS_OBJECTDESC_)) return E_INVALIDARG;
        }
        if (!tt_mem_writable(pDesc, sizeof(DMUS_OBJECTDESC_))) return E_POINTER;

        tt::TryBuf buf;
        HRESULT hr = read_entire_stream(pStream, buf);
        if (hr < 0) return hr;

        bool matched_alt = false;
        if (expect_form) {
            bool ok_riff = buf.size() >= 12 && memcmp(buf.data(), "RIFF", 4) == 0;
            bool m1 = ok_riff && memcmp(buf.data() + 8, expect_form, 4) == 0;
            bool m2 = ok_riff && alt_form && memcmp(buf.data() + 8, alt_form, 4) == 0;
            if (!m1 && !m2)
                return bad_form_hr;
            matched_alt = m2 && !m1;
        }
        if (dls_mode && buf.size() <= 12) {
            DMUS_OBJECTDESC_ out = {};
            out.dwSize = sizeof(DMUS_OBJECTDESC_);
            out.guidClass = clsid;
            if (!tt_probe_poke_copy(pDesc, &out, sizeof(DMUS_OBJECTDESC_))) return E_POINTER;
            return DMUS_E_CHUNKNOTFOUND_;
        }

        DMUS_OBJECTDESC_ out = {};
        out.dwSize = sizeof(DMUS_OBJECTDESC_);
        out.guidClass = clsid;
        out.dwValidData = set_class_flag ? DMUS_OBJ_CLASS_ : 0;
        if (matched_alt && alt_form && !memcmp(alt_form, "WAVE", 4))
            parse_riff_metadata((const uint8_t *)buf.data(), buf.size(), out, /*info_only*/true, /*unfo_only*/false, false, false, /*accept_category*/false, true, true, false);
        else
            parse_riff_metadata((const uint8_t *)buf.data(), buf.size(), out, info_only, unfo_only, dls_mode, unfo_accept_inam, accept_category, accept_version, accept_name, catg_adds_date);
        return tt_probe_poke_copy(pDesc, &out, sizeof(DMUS_OBJECTDESC_)) ? S_OK : E_POINTER;
    }

    HRESULT get_class_id(GUID *pClassID)
    {
        if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
        return tt_probe_poke_copy(pClassID, &clsid, sizeof(GUID)) ? S_OK : E_POINTER;
    }

    HRESULT is_dirty()
    {
        tt::ScopedLock l(mtx);
        return dirty ? S_OK : S_FALSE;
    }

    HRESULT load_stream(IStream_ *pStm, void (*post_load)(void *, const uint8_t *, size_t) = nullptr, void *post_ctx = nullptr,
                        bool *is_smf_out = nullptr, size_t *smf_end_out = nullptr)
    {
        tt::TryBuf loaded;
        HRESULT hr = read_entire_stream(pStm, loaded);
        if (hr < 0) return hr;
        const uint8_t *p = (const uint8_t *)loaded.data();
        const size_t n = loaded.size();
        if (tt_guid_eq(clsid, CLSID_DirectMusicSegment_)) {
            bool ok_riff = n >= 12 && memcmp(p, "RIFF", 4) == 0 &&
                (memcmp(p + 8, "DMSG", 4) == 0 ||
                 memcmp(p + 8, "WAVE", 4) == 0 ||
                 memcmp(p + 8, "RMID", 4) == 0);
            bool ok_midi = n >= 14 && memcmp(p, "MThd", 4) == 0;
            if (!ok_riff && !ok_midi) return DMUS_E_UNSUPPORTED_STREAM_;
        }
        if (is_smf_out && smf_end_out) {
            *is_smf_out = false;
            *smf_end_out = 0;
            if (n >= 14 && memcmp(p, "MThd", 4) == 0) {
                uint32_t hdr_len = tt_rd32_be(p + 4);
                size_t hdr_skip = hdr_len >= 6u ? (size_t)hdr_len : 6u;
                size_t pos = hdr_skip > n - 8u ? n : 8u + hdr_skip;
                while (pos < n) {
                    if (pos + 4u > n) { pos = n; break; }
                    if (memcmp(p + pos, "MTrk", 4) != 0) { pos += 4u; break; }
                    if (pos + 8u > n) { pos = n; break; }
                    uint32_t clen = tt_rd32_be(p + pos + 4u);
                    pos += 8u;
                    size_t avail = n - pos;
                    pos += (clen < avail ? (size_t)clen : avail);
                }
                *is_smf_out = true;
                *smf_end_out = pos;
            }
        }
        DMUS_OBJECTDESC_ parsed = {};
        parsed.dwSize = sizeof(parsed);
        parsed.guidClass = clsid;
        parse_riff_metadata(p, n, parsed);
        if (post_load) post_load(post_ctx, p, n);
        {
            tt::SysvScopedLock l(mtx);
            raw_data = std::move(loaded);
            dirty = false;
            desc.dwValidData |= DMUS_OBJ_LOADED_;
            if (parsed.dwValidData & DMUS_OBJ_OBJECT_) { desc.guidObject = parsed.guidObject; desc.dwValidData |= DMUS_OBJ_OBJECT_; }
            if (parsed.dwValidData & DMUS_OBJ_VERSION_) { desc.vVersion = parsed.vVersion; desc.dwValidData |= DMUS_OBJ_VERSION_; }
            if (parsed.dwValidData & DMUS_OBJ_NAME_) { memcpy(desc.wszName, parsed.wszName, sizeof(desc.wszName)); desc.dwValidData |= DMUS_OBJ_NAME_; }
        }
        return S_OK;
    }

    HRESULT save_stream(IStream_ *pStm, BOOL fClearDirty)
    {
        if (!tt_probe_com_iface(pStm, 5, true)) return E_POINTER;
        tt::Box<tt::TryBuf> snap;
        if (!snap) return E_OUTOFMEMORY;
        bool copy_ok = true;
        {
            tt::SysvScopedLock l(mtx);
            if (raw_data.size() > 0) copy_ok = snap->append(raw_data.data(), raw_data.size());
        }
        if (!copy_ok) return E_OUTOFMEMORY;
        if (snap->size() > 0) {
            HRESULT hr = tt_istream_write_exact(pStm, snap->data(), snap->size(), nullptr, STG_E_MEDIUMFULL_, false, true);
            if (hr < 0) return hr;
        }
        if (fClearDirty) {
            tt::SysvScopedLock l(mtx);
            dirty = false;
        }
        return S_OK;
    }

    HRESULT get_size_max(uint64_t *pcbSize)
    {
        if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(uint64_t))) return E_POINTER;
        uint64_t sz = 0;
        { tt::ScopedLock l(mtx); sz = raw_data.size(); }
        if (!put_guest(pcbSize, sz)) return E_POINTER;
        return S_OK;
    }
};

/* Embedded tear-off implementing IDirectMusicObject */
class DmObjectTearOff final : public IDirectMusicObject_ {
    DMUnknown *outer_;
    DmObjectCore *core_;
    bool script_mode_ = false;
    bool container_mode_ = false;
    bool collection_mode_ = false;
public:
    DmObjectTearOff(DMUnknown *o, DmObjectCore *c, bool script_mode = false, bool container_mode = false, bool collection_mode = false)
        : outer_(o), core_(c), script_mode_(script_mode), container_mode_(container_mode), collection_mode_(collection_mode) {}
    HRESULT WINAPI QueryInterface(const GUID *riid, void **ppv) override { return outer_->QueryInterface(riid, ppv); }
    ULONG   WINAPI AddRef() override  { return outer_->AddRef(); }
    ULONG   WINAPI Release() override { return outer_->Release(); }
    HRESULT WINAPI GetDescriptor(DMUS_OBJECTDESC_ *pDesc) override
    {
        if (script_mode_) return core_->get_descriptor(pDesc, false, DMUS_OBJ_VERSION_);
        if (container_mode_ || collection_mode_ ||
            tt_guid_eq(core_->clsid, CLSID_DirectMusicBand_) ||
            tt_guid_eq(core_->clsid, CLSID_DirectMusicChordMap_) ||
            tt_guid_eq(core_->clsid, CLSID_DirectMusicStyle_) ||
            tt_guid_eq(core_->clsid, CLSID_DirectMusicSegment_))
            return core_->get_descriptor(pDesc, false);
        return core_->get_descriptor(pDesc);
    }
    HRESULT WINAPI SetDescriptor(DMUS_OBJECTDESC_ *pDesc) override
    {
        return core_->set_descriptor(pDesc, !container_mode_ && !collection_mode_);
    }
    HRESULT WINAPI ParseDescriptor(IStream_ *pStream, DMUS_OBJECTDESC_ *pDesc) override
    {
        tt::SelfPin<DMUnknown> self_pin(outer_);
        if (script_mode_)
            return core_->parse_descriptor(pStream, pDesc, "DMSC", DMUS_E_SCRIPT_INVALID_FILE_, false, false);
        if (container_mode_)
            return core_->parse_descriptor(pStream, pDesc, "DMCN", DMUS_E_DESCEND_CHUNK_FAIL_, true, false, true, true, true);
        if (collection_mode_)
            return core_->parse_descriptor(pStream, pDesc, "DLS ", DMUS_E_NOTADLSCOL_, true, true, false, false, false, true);
        if (tt_guid_eq(core_->clsid, CLSID_DirectMusicBand_))
            return core_->parse_descriptor(pStream, pDesc, "DMBD", DMUS_E_INVALID_BAND_, true, false, false, false, true, false,
                                           /*unfo_accept_inam*/true, true, true, true, /*catg_adds_date*/true);
        if (tt_guid_eq(core_->clsid, CLSID_DirectMusicChordMap_))
            return core_->parse_descriptor(pStream, pDesc, "DMPR", DMUS_E_CHUNKNOTFOUND_, true, false, false, false, true, false,
                                           false, /*accept_category*/false, /*accept_version*/false, /*accept_name*/false);
        if (tt_guid_eq(core_->clsid, CLSID_DirectMusicStyle_))
            return core_->parse_descriptor(pStream, pDesc, "DMST", DMUS_E_CHUNKNOTFOUND_, true, false, false, false, true, false,
                                           /*unfo_accept_inam*/true, /*accept_category*/false, true, true);
        if (tt_guid_eq(core_->clsid, CLSID_DirectMusicSegment_))
            return core_->parse_descriptor(pStream, pDesc, "DMSG", E_FAIL, true, false, false, false, true, false,
                                           false, true, true, true, false, "WAVE");
        if (tt_guid_eq(core_->clsid, CLSID_DirectMusicAudioPath_))
            return core_->parse_descriptor(pStream, pDesc, "DMAP", DMUS_E_CHUNKNOTFOUND_, true, false, true, true, true);
        if (tt_guid_eq(core_->clsid, CLSID_DirectMusicGraph_))
            return core_->parse_descriptor(pStream, pDesc, "DMTG", DMUS_E_CHUNKNOTFOUND_, true, false, true, true, true);
        return core_->parse_descriptor(pStream, pDesc);
    }
};

/* Embedded tear-off implementing IPersistStream (with optional post-load hook) */
struct DmBytesView {
    const uint8_t *p_;
    size_t n_;
    const uint8_t *data() const { return p_; }
    size_t size() const { return n_; }
    bool empty() const { return n_ == 0; }
    uint8_t operator[](size_t i) const { return p_[i]; }
};
typedef void (*DmPostLoadHook)(void *ctx, DmBytesView bytes);
class DmPersistTearOff final : public DMPersistStream {
    DMUnknown *outer_;
    DmObjectCore *core_;
    DmPostLoadHook hook_ = nullptr;
    void *hook_ctx_ = nullptr;
    bool unimpl_save_ = false;
    bool unimpl_clsid_ = false;
    bool unimpl_size_max_ = false;
    bool smf_pos_fix_ = false;
    static void invoke_hook(void *p, const uint8_t *data, size_t len)
    {
        auto *self = static_cast<DmPersistTearOff *>(p);
        if (self->hook_) self->hook_(self->hook_ctx_, DmBytesView{ data, len });
    }
public:
    DmPersistTearOff(DMUnknown *o, DmObjectCore *c, DmPostLoadHook h = nullptr, void *ctx = nullptr,
                     bool unimpl_save = false, bool unimpl_clsid = false, bool unimpl_size_max = false, bool smf_pos_fix = false)
        : outer_(o), core_(c), hook_(h), hook_ctx_(ctx), unimpl_save_(unimpl_save), unimpl_clsid_(unimpl_clsid),
          unimpl_size_max_(unimpl_size_max || unimpl_save), smf_pos_fix_(smf_pos_fix) {}
    HRESULT WINAPI QueryInterface(const GUID *riid, void **ppv) override { return outer_->QueryInterface(riid, ppv); }
    ULONG   WINAPI AddRef() override  { return outer_->AddRef(); }
    ULONG   WINAPI Release() override { return outer_->Release(); }
    HRESULT WINAPI GetClassID(GUID *pClassID) override { return unimpl_clsid_ ? E_NOTIMPL : core_->get_class_id(pClassID); }
    HRESULT WINAPI IsDirty() override { return core_->is_dirty(); }
    HRESULT WINAPI Load(IStream_ *pStm) override
    {
        tt::SelfPin<DMUnknown> self_pin(outer_);
        uint64_t start_pos = 0;
        bool has_start = false;
        if (smf_pos_fix_ && tt_probe_com_iface(pStm, 6, true)) {
            uint64_t cur = 0;
            HRESULT shr = tt_istream_seek(pStm, 0, 1 /* STREAM_SEEK_CUR */, &cur, true);
            if (shr == S_OK) { start_pos = cur; has_start = true; }
        }
        bool is_smf = false;
        size_t smf_end = 0;
        HRESULT hr = core_->load_stream(pStm, hook_ ? &invoke_hook : nullptr, this,
                                        (smf_pos_fix_ && has_start) ? &is_smf : nullptr,
                                        (smf_pos_fix_ && has_start) ? &smf_end : nullptr);
        if (hr >= 0 && is_smf) {
            uint64_t upos = smf_end;
            if (upos <= (uint64_t)INT64_MAX && start_pos <= (uint64_t)INT64_MAX - upos &&
                tt_probe_com_iface(pStm, 6, true))
                (void)tt_istream_seek(pStm, (int64_t)(start_pos + upos), 0 /* STREAM_SEEK_SET */, nullptr, true);
        }
        return hr;
    }
    HRESULT WINAPI Save(IStream_ *pStm, BOOL fClearDirty) override
    {
        tt::SelfPin<DMUnknown> self_pin(outer_);
        return unimpl_save_ ? E_NOTIMPL : core_->save_stream(pStm, fClearDirty);
    }
    HRESULT WINAPI TT_NOSP GetSizeMax(uint64_t *pcbSize) override { return unimpl_size_max_ ? E_NOTIMPL : core_->get_size_max(pcbSize); }
};

/* ================================================================== Master Clock */

class DmMasterClock final : public DMComBase<DmMasterClock, DMReferenceClock> {
    std::atomic<DWORD_PTR> next_cookie_{ 1 };
    int64_t offset_100ns_ = 0;
public:
    explicit DmMasterClock(int64_t offset = 0) : offset_100ns_(offset) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IReferenceClock_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMReferenceClock *>(this), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI TT_NOSP GetTime(REFERENCE_TIME *pTime) override
    {
        if (!pTime || !tt_mem_writable(pTime, sizeof(REFERENCE_TIME))) return E_POINTER;
        REFERENCE_TIME t = (REFERENCE_TIME)((uint64_t)monotonic_reftime() + (uint64_t)offset_100ns_);
        return put_guest(pTime, t) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI AdviseTime(REFERENCE_TIME, REFERENCE_TIME, HANDLE, DWORD_PTR *) override { return E_NOTIMPL; }
    HRESULT WINAPI AdvisePeriodic(REFERENCE_TIME, REFERENCE_TIME, HANDLE, DWORD_PTR *) override { return E_NOTIMPL; }
    HRESULT WINAPI Unadvise(DWORD_PTR) override { return E_NOTIMPL; }
};

/* ================================================================== dmsynth.dll */

static void fill_sw_synth_portcaps(DMUS_PORTCAPS_ &out)
{
    memset(&out, 0, sizeof(out));
    out.dwSize = sizeof(DMUS_PORTCAPS_);
    out.dwFlags = DMUS_PC_DLS_ | DMUS_PC_SOFTWARESYNTH_ | DMUS_PC_DIRECTSOUND_ |
                  DMUS_PC_DLS2_ | DMUS_PC_AUDIOPATH_ | DMUS_PC_WAVE_;
    out.guidPort = CLSID_DirectMusicSynth_;
    out.dwClass = DMUS_PC_OUTPUTCLASS_;
    out.dwType = DMUS_PORT_USER_MODE_SYNTH_;
    out.dwMemorySize = DMUS_PC_SYSTEMMEMORY_;
    out.dwMaxChannelGroups = 1000;
    out.dwMaxVoices = 1000;
    out.dwMaxAudioChannels = 2;
    out.dwEffectFlags = 1; /* DMUS_EFFECT_REVERB */
    std::u16string name = tt_ascii_to_u16("Microsoft Software Synthesizer");
    for (size_t i = 0; i < name.size() && i < DMUS_MAX_DESCRIPTION_ - 1; i++) out.wszDescription[i] = (WCHAR)name[i];
}

static void fill_emulated_portcaps(DMUS_PORTCAPS_ &out)
{
    memset(&out, 0, sizeof(out));
    out.dwSize = sizeof(DMUS_PORTCAPS_);
    out.dwFlags = DMUS_PC_SHAREABLE_ | DMUS_PC_GMINHARDWARE_;
    out.guidPort = GUID_EmulatedMidiPort_;
    out.dwClass = DMUS_PC_OUTPUTCLASS_;
    out.dwType = DMUS_PORT_WINMM_DRIVER_;
    out.dwMemorySize = 0;
    out.dwMaxChannelGroups = 1;
    out.dwMaxVoices = 64;
    out.dwMaxAudioChannels = 2;
    out.dwEffectFlags = 0;
    std::u16string name = tt_ascii_to_u16("Microsoft GS Wavetable Synth");
    for (size_t i = 0; i < name.size() && i < DMUS_MAX_DESCRIPTION_ - 1; i++) out.wszDescription[i] = (WCHAR)name[i];
}

class DirectMusicSynthObj;

class SynthKsTearOff final : public DMKsControl {
    DirectMusicSynthObj *outer_;
public:
    explicit SynthKsTearOff(DirectMusicSynthObj *o) : outer_(o) {}
    HRESULT WINAPI QueryInterface(const GUID *riid, void **ppv) override;
    ULONG   WINAPI AddRef() override;
    ULONG   WINAPI Release() override;
    HRESULT WINAPI KsProperty(KSIDENTIFIER_ *Property, ULONG PropertyLength, void *PropertyData, ULONG DataLength, ULONG *BytesReturned) override;
    HRESULT WINAPI KsMethod(KSIDENTIFIER_ *, ULONG, void *, ULONG, ULONG *) override { return DMUS_E_UNKNOWN_PROPERTY_; }
    HRESULT WINAPI KsEvent(KSIDENTIFIER_ *, ULONG, void *, ULONG, ULONG *) override  { return DMUS_E_UNKNOWN_PROPERTY_; }
};

class DirectMusicSynthObj final : public DMComBase<DirectMusicSynthObj, IDirectMusicSynth8_> {
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    SynthKsTearOff ks_tearoff_;
    bool open_ = false;
    bool active_ = false;
    uint64_t open_gen_ = 0;
    DWORD voices_ = 64;
    DWORD channel_groups_ = 1;
    DWORD audio_channels_ = 2;
    DWORD sample_rate_ = 22050;
    DWORD effect_flags_ = 0;
    LONG  volume_ = 0;
    tt_midi::Engine *engine_ = nullptr;
    ComRef<DMReferenceClock> master_clock_;
    ComRef<IDirectMusicSynthSink_> sink_;
    std::map<uint64_t, DWORD> chan_priority_;
    std::map<uintptr_t, std::vector<uint8_t>> downloads_;
    std::map<DWORD, SAMPLE_POSITION_> active_voices_map_;
    uintptr_t next_dl_handle_ = 1;

public:
    DirectMusicSynthObj() : ks_tearoff_(this) {}
    ~DirectMusicSynthObj()
    {
        if (engine_) { delete engine_; engine_ = nullptr; }
        pthread_mutex_destroy(&mtx_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DirectMusicSynthObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (auto *eng = self->engine_) {
            self->engine_ = nullptr;
            delete eng;
        }
        if (auto *sk = self->sink_.detach()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo sk_u(sk, [](void *q) { if (q && !tt_unwind_ending) static_cast<tt::ComBoxNode<IDirectMusicSynthSink_> *>(q)->release(); }, false, true);
            if (sk->ptr && tt_probe_com_slots(sk->ptr, { 3 })) { tt::AppCall app; (void)sk->ptr->Init(nullptr); }
            sk_u.end();
            sk->release();
        }
        if (auto *mc = self->master_clock_.detach()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            mc->release();
        }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(DirectMusicSynthObj *self) { destroy(self); }
    ULONG WINAPI Release() override
    {
        uint32_t r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (__builtin_expect(r == 0, 0)) destroy_ms(this);
        return r;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicSynth_) || tt_guid_eq(iid, IID_IDirectMusicSynth8_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicSynth8_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IKsControl_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMKsControl *>(&ks_tearoff_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    DWORD current_sample_rate()
    {
        tt::ScopedLock l(mtx_);
        return sample_rate_;
    }

    DWORD current_channels()
    {
        tt::ScopedLock l(mtx_);
        return audio_channels_;
    }

    DWORD current_channel_groups()
    {
        tt::SysvScopedLock l(mtx_);
        return channel_groups_;
    }

    HRESULT WINAPI TT_NOSP ks_property(KSIDENTIFIER_ *Property, ULONG PropertyLength, void *PropertyData, ULONG DataLength, ULONG *BytesReturned)
    {
        if (!Property || PropertyLength < sizeof(KSIDENTIFIER_) || !tt_mem_readable(Property, sizeof(KSIDENTIFIER_)))
            return E_INVALIDARG;
        if (BytesReturned && !tt::com_poke_u32_ms(BytesReturned, 0u))
            return E_POINTER;
        KSIDENTIFIER_ prop = {};
        if (!tt_probe_peek_copy(&prop, Property, sizeof(prop))) return E_INVALIDARG;
        if (prop.Flags & KSPROPERTY_TYPE_BASICSUPPORT_) {
            if (!PropertyData || DataLength < sizeof(DWORD) || !tt_mem_writable(PropertyData, sizeof(DWORD)))
                return E_INVALIDARG;
            DWORD sup = KSPROPERTY_SUPPORT_GET_;
            if (tt_guid_eq(prop.Set, GUID_DMUS_PROP_Volume_) || tt_guid_eq(prop.Set, GUID_DMUS_PROP_Effects_))
                sup |= KSPROPERTY_SUPPORT_SET_;
            if (!tt::com_poke_u32_ms(static_cast<uint32_t *>(PropertyData), sup)) return E_INVALIDARG;
            if (BytesReturned && !tt::com_poke_u32_ms(BytesReturned, sizeof(DWORD))) return E_POINTER;
            return S_OK;
        }
        if (prop.Flags & KSPROPERTY_TYPE_GET_) {
            if (!PropertyData || DataLength < sizeof(DWORD) || !tt_mem_writable(PropertyData, sizeof(DWORD)))
                return E_INVALIDARG;
            if (prop.Id != 0) return DMUS_E_UNKNOWN_PROPERTY_;
            DWORD val = 0;
            if (tt_guid_eq(prop.Set, GUID_DMUS_PROP_GM_Hardware_) || tt_guid_eq(prop.Set, GUID_DMUS_PROP_GS_Capable_) ||
                tt_guid_eq(prop.Set, GUID_DMUS_PROP_DLS1_) || tt_guid_eq(prop.Set, GUID_DMUS_PROP_DLS2_) ||
                tt_guid_eq(prop.Set, GUID_DMUS_PROP_SinkUsesDSound_)) {
                val = 1;
            } else if (tt_guid_eq(prop.Set, GUID_DMUS_PROP_MemorySize_)) {
                val = DMUS_PC_SYSTEMMEMORY_;
            } else if (tt_guid_eq(prop.Set, GUID_DMUS_PROP_Effects_)) {
                tt::ScopedLock l(mtx_);
                val = effect_flags_;
            } else if (tt_guid_eq(prop.Set, GUID_DMUS_PROP_Volume_)) {
                return DMUS_E_GET_UNSUPPORTED_;
            } else {
                return DMUS_E_UNKNOWN_PROPERTY_;
            }
            if (!tt::com_poke_u32_ms(static_cast<uint32_t *>(PropertyData), val)) return E_INVALIDARG;
            if (BytesReturned && !tt::com_poke_u32_ms(BytesReturned, sizeof(DWORD))) return E_POINTER;
            return S_OK;
        }
        if (prop.Flags & KSPROPERTY_TYPE_SET_) {
            if (!PropertyData || DataLength < sizeof(DWORD) || !tt_mem_readable(PropertyData, sizeof(DWORD)))
                return E_INVALIDARG;
            DWORD val = 0;
            if (!tt_probe_peek_copy(&val, PropertyData, sizeof(DWORD))) return E_INVALIDARG;
            if (tt_guid_eq(prop.Set, GUID_DMUS_PROP_Volume_)) {
                if (prop.Id > 1) return DMUS_E_UNKNOWN_PROPERTY_;
                tt::ScopedLock l(mtx_);
                volume_ = (LONG)val;
                return S_OK;
            }
            if (prop.Id != 0) return DMUS_E_UNKNOWN_PROPERTY_;
            if (tt_guid_eq(prop.Set, GUID_DMUS_PROP_Effects_)) {
                tt::ScopedLock l(mtx_);
                effect_flags_ = val;
                return S_OK;
            }
            return DMUS_E_SET_UNSUPPORTED_;
        }
        return E_INVALIDARG;
    }

    HRESULT WINAPI Open(DMUS_PORTPARAMS8_ *pPortParams) override
    {
        {
            tt::SysvScopedLock l(mtx_);
            if (open_) return DMUS_E_ALREADYOPEN_;
        }
        DWORD voices = 64, cgroups = 1, ch = 2, rate = 22050, fx = 0;
        bool modified = false;
        DMUS_PORTPARAMS8_ p = {};
        size_t copy_sz = 0;
        if (pPortParams) {
            DWORD sz = 0;
            if (!tt_probe_peek_copy(&sz, pPortParams, sizeof(DWORD))) return E_POINTER;
            if (sz < sizeof(DMUS_PORTPARAMS7_)) return E_INVALIDARG;
            copy_sz = sz >= sizeof(DMUS_PORTPARAMS8_) ? sizeof(DMUS_PORTPARAMS8_) : sizeof(DMUS_PORTPARAMS7_);
            if (!tt_mem_writable(pPortParams, copy_sz)) return E_POINTER;
            if (!tt_probe_peek_copy(&p, pPortParams, copy_sz)) return E_POINTER;
            if (p.dwValidParams & DMUS_PORTPARAMS_VOICES_) {
                if (p.dwVoices == 0 || p.dwVoices > 1000) { voices = 64; modified = true; }
                else voices = p.dwVoices;
            }
            if (p.dwValidParams & DMUS_PORTPARAMS_CHANNELGROUPS_) {
                if (p.dwChannelGroups == 0 || p.dwChannelGroups > 1000) { cgroups = 1; modified = true; }
                else cgroups = p.dwChannelGroups;
            }
            if (p.dwValidParams & DMUS_PORTPARAMS_AUDIOCHANNELS_) {
                if (p.dwAudioChannels < 1 || p.dwAudioChannels > 2) { ch = 2; modified = true; }
                else ch = p.dwAudioChannels;
            }
            if (p.dwValidParams & DMUS_PORTPARAMS_SAMPLERATE_) {
                if (p.dwSampleRate < 11025 || p.dwSampleRate > 96000) { rate = 22050; modified = true; }
                else rate = p.dwSampleRate;
            }
            if (p.dwValidParams & DMUS_PORTPARAMS_EFFECTS_) fx = p.dwEffectFlags;

            p.dwVoices = voices;
            p.dwChannelGroups = cgroups;
            p.dwAudioChannels = ch;
            p.dwSampleRate = rate;
            p.dwEffectFlags = fx;
            p.dwValidParams = DMUS_PORTPARAMS_VOICES_ | DMUS_PORTPARAMS_CHANNELGROUPS_ |
                              DMUS_PORTPARAMS_AUDIOCHANNELS_ | DMUS_PORTPARAMS_SAMPLERATE_ | DMUS_PORTPARAMS_EFFECTS_;
            if (copy_sz >= sizeof(DMUS_PORTPARAMS8_)) p.dwValidParams |= DMUS_PORTPARAMS_FEATURES_;
        }
        tt_midi::Engine *new_eng = tt_midi::create_engine(rate);
        tt_midi::Engine *old_eng = nullptr;
        uint64_t my_gen = 0;
        {
            tt::SysvScopedLock l(mtx_);
            if (open_) {
                l.unlock();
                delete new_eng;
                return DMUS_E_ALREADYOPEN_;
            }
            voices_ = voices;
            channel_groups_ = cgroups;
            audio_channels_ = ch;
            sample_rate_ = rate;
            effect_flags_ = fx;
            old_eng = engine_;
            engine_ = new_eng;
            open_ = true;
            active_ = false;   /* M3: re-opening after Close starts inactive */
            my_gen = ++open_gen_;
        }
        delete old_eng;
        if (pPortParams && !tt_probe_poke_copy(pPortParams, &p, copy_sz)) {
            tt_midi::Engine *drop_eng = nullptr;
            {
                tt::SysvScopedLock l(mtx_);
                if (open_ && open_gen_ == my_gen) {
                    open_ = false;
                    active_ = false;
                    drop_eng = engine_;
                    engine_ = nullptr;
                }
            }
            delete drop_eng;
            return E_POINTER;
        }
        return modified ? S_FALSE : S_OK;
    }

    HRESULT WINAPI Close() override
    {
        tt::SysvScopedLock l(mtx_);
        if (!open_) return DMUS_E_ALREADYCLOSED_;
        open_ = false;
        if (engine_) { delete engine_; engine_ = nullptr; }
        downloads_.clear();
        active_voices_map_.clear();
        return S_OK;
    }

    HRESULT WINAPI SetNumChannelGroups(DWORD dwGroups) override
    {
        if (dwGroups == 0) return E_INVALIDARG;
        tt::ScopedLock l(mtx_);
        if (!open_) return DMUS_E_SYNTHNOTCONFIGURED_;
        channel_groups_ = dwGroups;
        return S_OK;
    }

    HRESULT WINAPI Download(HANDLE *phDownload, void *pvData, BOOL *pbFree) override
    {
        if (!phDownload || !tt_mem_writable(phDownload, sizeof(HANDLE))) return E_POINTER;
        if (!pbFree || !tt_mem_writable(pbFree, sizeof(BOOL))) return E_POINTER;
        if (!pvData || !tt_mem_readable(pvData, 4)) return E_POINTER;
        uintptr_t h = 0;
        {
            tt::SysvScopedLock l(mtx_);
            if (!open_) return DMUS_E_SYNTHNOTCONFIGURED_;
            if (!dm_map_can_insert(downloads_)) return E_OUTOFMEMORY;
            h = next_dl_handle_++;
            downloads_[h] = {};
        }
        if (!put_guest(phDownload, h) || !put_guest(pbFree, TRUE)) {
            tt::SysvScopedLock l(mtx_);
            downloads_.erase(h);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI Unload(HANDLE hDownload, HRESULT (WINAPI *lpFreeHandle)(HANDLE, HANDLE), HANDLE hUserData) override
    {
        if (lpFreeHandle && !tt_code_callable((const void *)lpFreeHandle)) return E_INVALIDARG;
        bool found = false;
        {
            tt::SysvScopedLock l(mtx_);
            if (!open_) return DMUS_E_SYNTHNOTCONFIGURED_;
            auto it = downloads_.find((uintptr_t)hDownload);
            if (it != downloads_.end()) {
                downloads_.erase(it);
                found = true;
            }
        }
        if (!found) return E_FAIL;
        if (lpFreeHandle) { tt::AppCall app; (void)lpFreeHandle(hDownload, hUserData); }
        return S_OK;
    }

    HRESULT WINAPI PlayBuffer(REFERENCE_TIME, BYTE *pbBuffer, DWORD cbBuffer) override
    {
        if (cbBuffer == 0) return S_OK;
        if (!pbBuffer || !tt_mem_readable(pbBuffer, cbBuffer)) return E_POINTER;
        std::unique_ptr<BYTE, decltype(&free)> copy((BYTE *)malloc(cbBuffer), &free);
        if (!copy) return E_OUTOFMEMORY;
        if (!tt_probe_peek_copy(copy.get(), pbBuffer, cbBuffer)) return E_POINTER;

        tt::SysvScopedLock l(mtx_);
        if (!open_) return DMUS_E_SYNTHNOTCONFIGURED_;
        if (!engine_) return S_OK;

        const BYTE *cp = copy.get();
        const size_t csz = (size_t)cbBuffer;
        size_t pos = 0;
        while (pos + sizeof(DMUS_EVENTHEADER_) <= csz) {
            DMUS_EVENTHEADER_ hdr = {};
            memcpy(&hdr, cp + pos, sizeof(hdr));
            size_t payload_off = pos + sizeof(DMUS_EVENTHEADER_);
            if (hdr.cbEvent > csz - payload_off) break;
            if ((hdr.dwFlags & DMUS_EVENT_STRUCTURED_) && hdr.cbEvent >= 1 && hdr.cbEvent <= 4) {
                uint32_t msg = 0;
                memcpy(&msg, cp + payload_off, hdr.cbEvent);
                engine_->short_msg(msg);
            } else if (hdr.cbEvent >= 2 && cp[payload_off] == 0xF0 && cp[payload_off + hdr.cbEvent - 1] == 0xF7) {
                engine_->sysex(cp + payload_off, hdr.cbEvent);
            }
            size_t adv = 0;
            if (!tt::checked_add((size_t)sizeof(DMUS_EVENTHEADER_), (size_t)hdr.cbEvent, &adv)) break;
            if (adv > SIZE_MAX - 7u) break;
            size_t aligned = (adv + 7u) & ~size_t(7u);
            if (aligned == 0 || aligned > csz - pos) break;
            pos += aligned;
        }
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP GetRunningStats(DMUS_SYNTHSTATS_ *pStats) override
    {
        if (!pStats || !tt_mem_readable(pStats, sizeof(DWORD))) return E_POINTER;
        DWORD sz = 0;
        if (!tt_probe_peek_copy(&sz, pStats, sizeof(DWORD))) return E_POINTER;
        if (sz < sizeof(DMUS_SYNTHSTATS_)) return E_INVALIDARG;
        size_t out_sz = sz >= sizeof(DMUS_SYNTHSTATS8_) ? sizeof(DMUS_SYNTHSTATS8_) : sizeof(DMUS_SYNTHSTATS_);
        if (!tt_mem_writable(pStats, out_sz)) return E_POINTER;
        DMUS_SYNTHSTATS8_ st = {};
        {
            tt::SysvScopedLock l(mtx_);
            st.dwSize = (DWORD)out_sz;
            st.dwValidStats = DMUS_SYNTHSTATS_VOICES_ | DMUS_SYNTHSTATS_TOTAL_CPU_ | DMUS_SYNTHSTATS_FREE_MEMORY_;
            st.dwVoices = engine_ ? engine_->active_voices() : 0;
            st.dwTotalCPU = 0;
            st.dwFreeMemory = DMUS_PC_SYSTEMMEMORY_;
        }
        return tt_probe_poke_copy(pStats, &st, out_sz) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI TT_NOSP GetPortCaps(DMUS_PORTCAPS_ *pCaps) override
    {
        if (!pCaps || !tt_mem_readable(pCaps, sizeof(DWORD))) return E_POINTER;
        DWORD sz = 0;
        if (!tt_probe_peek_copy(&sz, pCaps, sizeof(DWORD))) return E_POINTER;
        if (sz < sizeof(DMUS_PORTCAPS_)) return E_INVALIDARG;
        if (!tt_mem_writable(pCaps, sizeof(DMUS_PORTCAPS_))) return E_POINTER;
        DMUS_PORTCAPS_ caps;
        fill_sw_synth_portcaps(caps);
        return tt_probe_poke_copy(pCaps, &caps, sizeof(caps)) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI SetMasterClock(DMReferenceClock *pClock) override
    {
        if (!tt_probe_com_slots(pClock, { 3 })) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        ComRef<DMReferenceClock> next = ComRef<DMReferenceClock>::retain(pClock);
        ComRef<DMReferenceClock> old;
        {
            tt::SysvScopedLock l(mtx_);
            old = std::move(master_clock_);
            master_clock_ = std::move(next);
        }
        return S_OK;
    }

    HRESULT WINAPI GetLatencyClock(DMReferenceClock **ppClock) override
    {
        if (!tt_probe_out_ptr((void **)ppClock)) return E_POINTER;
        ComRef<IDirectMusicSynthSink_> sk;
        {
            tt::SysvScopedLock l(mtx_);
            sk = sink_;
        }
        if (!sk) return DMUS_E_NOSYNTHSINK_;
        if (!tt_probe_com_slots(sk.get(), { 5 })) return E_POINTER;
        { tt::AppCall app; return sk.get()->GetLatencyClock(ppClock); }
    }

    HRESULT WINAPI Activate(BOOL fEnable) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        ComRef<IDirectMusicSynthSink_> sk;
        {
            tt::SysvScopedLock l(mtx_);
            sk = sink_;
            if (!fEnable) {
                if (!active_) return S_FALSE;
                active_ = false;
                if (engine_) engine_->all_notes_off();
                if (!open_ || !sk) return DMUS_E_SYNTHNOTCONFIGURED_;
            } else {
                if (!open_) return DMUS_E_SYNTHNOTCONFIGURED_;
                if (!sk) return DMUS_E_NOSYNTHSINK_;
                if (active_) return S_FALSE;
            }
        }
        if (!tt_probe_com_slots(sk.get(), { 6 })) return fEnable ? DMUS_E_SYNTHNOTCONFIGURED_ : E_POINTER;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = sk.get()->Activate(fEnable); }
        if (fEnable) {
            if (hr < 0) return DMUS_E_SYNTHNOTCONFIGURED_;
            tt::SysvScopedLock l(mtx_);
            active_ = true;
            return S_OK;
        }
        return hr < 0 ? hr : S_OK;
    }

    HRESULT WINAPI SetSynthSink(IDirectMusicSynthSink_ *pSynthSink) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        if (pSynthSink && !tt_probe_com_slots(pSynthSink, { 3 })) return E_POINTER;
        tt::ComBoxPin<IDirectMusicSynthSink_> next(ComRef<IDirectMusicSynthSink_>::retain(pSynthSink));
        tt::ComBoxPin<IDirectMusicSynthSink_> old;
        {
            tt::SysvScopedLock l(mtx_);
            old.set(std::move(sink_));
            if (auto *n = next.node()) { n->pin(); sink_ = ComRef<IDirectMusicSynthSink_>(n); }
        }
        if (old && old.get() != next.get() && tt_probe_com_slots(old.get(), { 3 })) {
            tt::AppCall app;
            (void)old.get()->Init(nullptr);
        }
        old.reset();
        if (next && tt_probe_com_slots(next.get(), { 3 })) {
            tt::AppCall app;
            (void)next.get()->Init(this);
        }
        next.reset();
        return S_OK;
    }

    HRESULT WINAPI Render(int16_t *pBuffer, DWORD dwLength, int64_t) override
    {
        if (dwLength == 0) return S_OK;
        DWORD ch = 0;
        {
            tt::SysvScopedLock l(mtx_);
            if (!open_) return DMUS_E_SYNTHNOTCONFIGURED_;
            if (!active_) return DMUS_E_SYNTHINACTIVE_;
            ch = audio_channels_;
        }

        size_t total_samples = 0, byte_len = 0;
        if (!tt::checked_mul((size_t)dwLength, (size_t)ch, &total_samples) ||
            !tt::checked_mul(total_samples, sizeof(int16_t), &byte_len))
            return E_INVALIDARG;
        if (!pBuffer || !tt_mem_writable(pBuffer, byte_len)) return E_POINTER;

        /* Render in 128-frame chunks (1536 B stack, <4 KiB guard-page safe) via tt_midi::Engine */
        constexpr DWORD kChunk = 128u;
        float tmp[kChunk * 2];
        int16_t out[kChunk * 2];
        DWORD done = 0;
        while (done < dwLength) {
            DWORD chunk = std::min<DWORD>(dwLength - done, kChunk);
            {
                tt::SysvScopedLock l(mtx_);
                if (!open_) return DMUS_E_SYNTHNOTCONFIGURED_;
                if (!active_) return DMUS_E_SYNTHINACTIVE_;
                if (audio_channels_ != ch) return E_INVALIDARG;
                memset(tmp, 0, (size_t)chunk * 2 * sizeof(float));   /* no engine: silence */
                if (engine_) engine_->render(tmp, chunk);
            }
            if (ch == 2) {
                for (DWORD i = 0; i < chunk * 2; i++) {
                    float s = tmp[i];
                    if (s > 1.0f) s = 1.0f;
                    else if (s < -1.0f) s = -1.0f;
                    out[i] = (int16_t)(s * 32767.0f);
                }
            } else {
                for (DWORD i = 0; i < chunk; i++) {
                    float s = 0.5f * (tmp[i * 2] + tmp[i * 2 + 1]);
                    if (s > 1.0f) s = 1.0f;
                    else if (s < -1.0f) s = -1.0f;
                    out[i] = (int16_t)(s * 32767.0f);
                }
            }
            if (!tt_probe_poke_copy(pBuffer + (size_t)done * ch, out, (size_t)chunk * ch * sizeof *out)) return E_POINTER;
            done += chunk;
        }
        return S_OK;
    }

    HRESULT WINAPI SetChannelPriority(DWORD dwChannelGroup, DWORD dwChannel, DWORD dwPriority) override
    {
        if (dwChannel >= 16) return E_INVALIDARG;
        const uint64_t key = ((uint64_t)dwChannelGroup << 4) | dwChannel;
        tt::SysvScopedLock l(mtx_);
        if (chan_priority_.find(key) == chan_priority_.end() && !dm_map_can_insert(chan_priority_))
            return E_OUTOFMEMORY;
        chan_priority_[key] = dwPriority;
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP GetChannelPriority(DWORD dwChannelGroup, DWORD dwChannel, DWORD *pdwPriority) override
    {
        if (!pdwPriority || !tt_mem_writable(pdwPriority, sizeof(DWORD))) return E_POINTER;
        if (dwChannel >= 16) return E_INVALIDARG;
        DWORD prio = 0x80000000u;
        {
            tt::ScopedLock l(mtx_);
            auto it = chan_priority_.find(((uint64_t)dwChannelGroup << 4) | dwChannel);
            if (it != chan_priority_.end()) prio = it->second;
        }
        if (!put_guest(pdwPriority, prio)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP GetFormat(WAVEFORMATEX_dm *pWaveFormatEx, DWORD *pdwWaveFormatExSize) override
    {
        if (!pdwWaveFormatExSize || !tt_mem_writable(pdwWaveFormatExSize, sizeof(DWORD))) return E_POINTER;
        {
            tt::ScopedLock l(mtx_);
            if (!open_) return DMUS_E_SYNTHNOTCONFIGURED_;
        }
        DWORD in_sz = 0;
        if (!tt_probe_peek_copy(&in_sz, pdwWaveFormatExSize, sizeof(DWORD))) return E_POINTER;
        if (!pWaveFormatEx) {
            return tt::com_poke_u32_ms(pdwWaveFormatExSize, sizeof(WAVEFORMATEX_dm)) ? S_OK : E_POINTER;
        }
        if (in_sz < sizeof(WAVEFORMATEX_dm)) {
            if (!tt::com_poke_u32_ms(pdwWaveFormatExSize, sizeof(WAVEFORMATEX_dm))) return E_POINTER;
            return DMUS_E_INSUFFICIENTBUFFER_;
        }
        if (!tt_mem_writable(pWaveFormatEx, sizeof(WAVEFORMATEX_dm))) return E_POINTER;
        WAVEFORMATEX_dm wf = {};
        {
            tt::ScopedLock l(mtx_);
            wf.wFormatTag = 1; /* WAVE_FORMAT_PCM */
            wf.nChannels = (WORD)audio_channels_;
            wf.nSamplesPerSec = sample_rate_;
            wf.wBitsPerSample = 16;
            wf.nBlockAlign = (WORD)(wf.nChannels * 2);
            wf.nAvgBytesPerSec = wf.nSamplesPerSec * wf.nBlockAlign;
            wf.cbSize = 0;
        }
        if (!tt_probe_poke_copy(pWaveFormatEx, &wf, sizeof(wf))) return E_POINTER;
        return tt::com_poke_u32_ms(pdwWaveFormatExSize, sizeof(WAVEFORMATEX_dm)) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI GetAppend(DWORD *pdwAppend) override
    {
        return tt::com_poke_u32_ms(pdwAppend, 2u) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI PlayVoice(REFERENCE_TIME, DWORD dwVoiceId, DWORD, DWORD, DWORD, LONG, LONG, SAMPLE_TIME_ stStart, SAMPLE_TIME_, SAMPLE_TIME_) override
    {
        tt::SysvScopedLock l(mtx_);
        if (!open_) return DMUS_E_SYNTHNOTCONFIGURED_;
        if (active_voices_map_.find(dwVoiceId) == active_voices_map_.end() && !dm_map_can_insert(active_voices_map_))
            return E_OUTOFMEMORY;
        active_voices_map_[dwVoiceId] = stStart;
        return S_OK;
    }

    HRESULT WINAPI StopVoice(REFERENCE_TIME, DWORD dwVoiceId) override
    {
        tt::SysvScopedLock l(mtx_);
        active_voices_map_.erase(dwVoiceId);
        return S_OK;
    }

    HRESULT WINAPI GetVoiceState(DWORD *dwVoice, DWORD cbVoice, DMUS_VOICE_STATE_ *dwVoiceState) override
    {
        if (cbVoice == 0) return S_OK;
        size_t in_bytes = 0, out_bytes = 0;
        if (!tt::checked_mul((size_t)cbVoice, sizeof(DWORD), &in_bytes) ||
            !tt::checked_mul((size_t)cbVoice, sizeof(DMUS_VOICE_STATE_), &out_bytes))
            return E_INVALIDARG;
        if (!dwVoice || !tt_mem_readable(dwVoice, in_bytes)) return E_POINTER;
        if (!dwVoiceState || !tt_mem_writable(dwVoiceState, out_bytes)) return E_POINTER;
        constexpr DWORD kChunk = 128u;
        DWORD ids[kChunk];
        DMUS_VOICE_STATE_ states[kChunk];
        DWORD done = 0;
        while (done < cbVoice) {
            DWORD n = std::min<DWORD>(cbVoice - done, kChunk);
            if (!tt_probe_peek_copy(ids, &dwVoice[done], (size_t)n * sizeof(DWORD))) return E_POINTER;
            {
                tt::SysvScopedLock l(mtx_);
                for (DWORD i = 0; i < n; i++) {
                    auto it = active_voices_map_.find(ids[i]);
                    states[i] = {};
                    if (it != active_voices_map_.end()) { states[i].bExists = TRUE; states[i].spPosition = it->second; }
                }
            }
            if (!tt_probe_poke_copy(&dwVoiceState[done], states, (size_t)n * sizeof(DMUS_VOICE_STATE_))) return E_POINTER;
            done += n;
        }
        return S_OK;
    }

    HRESULT WINAPI Refresh(DWORD, DWORD) override { return S_OK; }

    HRESULT WINAPI AssignChannelToBuses(DWORD, DWORD dwChannel, DWORD *pdwBuses, DWORD cBuses) override
    {
        if (dwChannel >= 16) return E_INVALIDARG;
        if (cBuses > 0) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cBuses, sizeof(DWORD), &bytes)) return E_INVALIDARG;
            if (!pdwBuses || !tt_mem_readable(pdwBuses, bytes)) return E_POINTER;
        }
        return S_OK;
    }
};

HRESULT WINAPI TT_NOSP SynthKsTearOff::QueryInterface(const GUID *riid, void **ppv) { return outer_->QueryInterface(riid, ppv); }
ULONG   WINAPI SynthKsTearOff::AddRef()  { return outer_->AddRef(); }
ULONG   WINAPI SynthKsTearOff::Release() { return outer_->Release(); }
HRESULT WINAPI TT_NOSP SynthKsTearOff::KsProperty(KSIDENTIFIER_ *p, ULONG pl, void *d, ULONG dl, ULONG *br) { return outer_->ks_property(p, pl, d, dl, br); }

class DirectMusicSynthSinkObj;

class SinkKsTearOff final : public DMKsControl {
    DirectMusicSynthSinkObj *outer_;
public:
    explicit SinkKsTearOff(DirectMusicSynthSinkObj *o) : outer_(o) {}
    HRESULT WINAPI QueryInterface(const GUID *riid, void **ppv) override;
    ULONG   WINAPI AddRef() override;
    ULONG   WINAPI Release() override;
    HRESULT WINAPI TT_NOSP KsProperty(KSIDENTIFIER_ *Property, ULONG PropertyLength, void *PropertyData, ULONG DataLength, ULONG *BytesReturned) override
    {
        if (!Property || PropertyLength < sizeof(KSIDENTIFIER_) || !tt_mem_readable(Property, sizeof(KSIDENTIFIER_)))
            return E_INVALIDARG;
        if (BytesReturned && !tt::com_poke_u32_ms(BytesReturned, 0u))
            return E_POINTER;
        KSIDENTIFIER_ prop = {};
        if (!tt_probe_peek_copy(&prop, Property, sizeof(prop))) return E_INVALIDARG;
        if ((prop.Flags & KSPROPERTY_TYPE_GET_) && tt_guid_eq(prop.Set, GUID_DMUS_PROP_SinkUsesDSound_)) {
            if (!PropertyData || DataLength < sizeof(DWORD) || !tt_mem_writable(PropertyData, sizeof(DWORD)))
                return E_INVALIDARG;
            if (!tt::com_poke_u32_ms(static_cast<uint32_t *>(PropertyData), 1u)) return E_INVALIDARG;
            if (BytesReturned && !tt::com_poke_u32_ms(BytesReturned, sizeof(DWORD))) return E_POINTER;
            return S_OK;
        }
        return DMUS_E_UNKNOWN_PROPERTY_;
    }
    HRESULT WINAPI KsMethod(KSIDENTIFIER_ *, ULONG, void *, ULONG, ULONG *) override { return DMUS_E_UNKNOWN_PROPERTY_; }
    HRESULT WINAPI KsEvent(KSIDENTIFIER_ *, ULONG, void *, ULONG, ULONG *) override  { return DMUS_E_UNKNOWN_PROPERTY_; }
};

class DirectMusicSynthSinkObj final : public DMComBase<DirectMusicSynthSinkObj, IDirectMusicSynthSink_> {
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    SinkKsTearOff ks_tearoff_;
    IDirectMusicSynth8_ *synth_ = nullptr; /* non-owning weak ref; Windows Init(pSynth) does not AddRef */
    ComRef<DMReferenceClock> master_clock_;
    ComRef<DMUnknown> dsound_;
    ComRef<DMUnknown> dsbuf_;
    bool active_ = false;
    DWORD sample_rate_ = 22050;
    DWORD channels_ = 2;

public:
    DirectMusicSynthSinkObj() : ks_tearoff_(this) {}
    ~DirectMusicSynthSinkObj() { pthread_mutex_destroy(&mtx_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DirectMusicSynthSinkObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (auto *n = self->dsbuf_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (auto *n = self->dsound_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (auto *n = self->master_clock_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(DirectMusicSynthSinkObj *self) { destroy(self); }
    ULONG WINAPI Release() override
    {
        uint32_t r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (__builtin_expect(r == 0, 0)) destroy_ms(this);
        return r;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicSynthSink_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicSynthSink_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IKsControl_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMKsControl *>(&ks_tearoff_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Init(IDirectMusicSynth8_ *pSynth) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        if (pSynth && !tt_probe_com_slots(pSynth, { 18 })) return E_POINTER;
        DWORD rate = 22050, ch = 2;
        if (pSynth) {
            WAVEFORMATEX_dm wf = {};
            DWORD sz = sizeof(wf);
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = pSynth->GetFormat(&wf, &sz); }
            if (hr == S_OK && wf.nSamplesPerSec >= 8000 && wf.nChannels >= 1) {
                rate = std::min<DWORD>(std::max<DWORD>(wf.nSamplesPerSec, 8000u), 192000u);
                ch = std::min<DWORD>(std::max<DWORD>(wf.nChannels, 1u), 8u);
            }
        }
        {
            tt::SysvScopedLock l(mtx_);
            synth_ = pSynth;
            sample_rate_ = rate;
            channels_ = ch;
        }
        return S_OK;
    }

    HRESULT WINAPI SetMasterClock(DMReferenceClock *pClock) override
    {
        if (!tt_probe_com_slots(pClock, { 3 })) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        ComRef<DMReferenceClock> next = ComRef<DMReferenceClock>::retain(pClock);
        ComRef<DMReferenceClock> old;
        {
            tt::SysvScopedLock l(mtx_);
            old = std::move(master_clock_);
            master_clock_ = std::move(next);
        }
        return S_OK;
    }

    HRESULT WINAPI GetLatencyClock(DMReferenceClock **ppClock) override
    {
        if (!tt_probe_out_ptr((void **)ppClock)) return E_POINTER;
        ComRef<DMReferenceClock> clk;
        {
            tt::SysvScopedLock l(mtx_);
            clk = master_clock_;
        }
        if (clk) {
            if (!tt::com_addref_safe(clk.get())) return E_POINTER;
            if (!put_guest(ppClock, clk.get())) { dm_callref_release(clk.get()); return E_POINTER; }
            return S_OK;
        }
        auto *mc = new (std::nothrow) DmMasterClock();
        return tt::com_publish_owned(ppClock, static_cast<DMReferenceClock *>(mc), mc);
    }

    HRESULT WINAPI Activate(BOOL fEnable) override
    {
        tt::ScopedLock l(mtx_);
        active_ = (fEnable != FALSE);
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP SampleToRefTime(int64_t llSampleTime, REFERENCE_TIME *prfTime) override
    {
        if (!prfTime || !tt_mem_writable(prfTime, sizeof(REFERENCE_TIME))) return E_POINTER;
        DWORD rate = 22050;
        { tt::ScopedLock l(mtx_); rate = sample_rate_; }
        if (rate == 0) rate = 22050;
        REFERENCE_TIME out = mul_div_i64(llSampleTime, 10000000, (int64_t)rate);
        return put_guest(prfTime, out) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI TT_NOSP RefTimeToSample(REFERENCE_TIME rfTime, int64_t *pllSampleTime) override
    {
        if (!pllSampleTime || !tt_mem_writable(pllSampleTime, sizeof(int64_t))) return E_POINTER;
        DWORD rate = 22050;
        { tt::ScopedLock l(mtx_); rate = sample_rate_; }
        int64_t out = mul_div_i64(rfTime, (int64_t)rate, 10000000);
        return put_guest(pllSampleTime, out) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI SetDirectSound(void *pDirectSound, void *pDirectSoundBuffer) override
    {
        DMUnknown *ds = (DMUnknown *)pDirectSound;
        DMUnknown *buf = (DMUnknown *)pDirectSoundBuffer;
        if (ds && !tt_probe_com_slots(ds, { 0 })) return E_POINTER;
        if (buf && !tt_probe_com_slots(buf, { 0 })) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        tt::ComBoxPin<DMUnknown> next_ds(ComRef<DMUnknown>::retain(ds));
        ComRef<DMUnknown> next_buf = ComRef<DMUnknown>::retain(buf);
        ComRef<DMUnknown> old_buf;
        {
            tt::SysvScopedLock l(mtx_);
            ComRef<DMUnknown> old_ds = std::move(dsound_);
            dsound_ = next_ds.take();
            next_ds.set(std::move(old_ds));
            old_buf = std::move(dsbuf_); dsbuf_ = std::move(next_buf);
        }
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP GetDesiredBufferSize(DWORD *pdwBufferSizeInSamples) override
    {
        if (!pdwBufferSizeInSamples || !tt_mem_writable(pdwBufferSizeInSamples, sizeof(DWORD))) return E_POINTER;
        DWORD total = 0;
        {
            tt::ScopedLock l(mtx_);
            DWORD rc = 0;
            if (!tt::checked_mul(sample_rate_, channels_, &rc) || !tt::checked_mul(rc, (DWORD)2u, &total))
                return E_INVALIDARG;
        }
        if (!put_guest(pdwBufferSizeInSamples, total)) return E_POINTER;
        return S_OK;
    }
};

HRESULT WINAPI TT_NOSP SinkKsTearOff::QueryInterface(const GUID *riid, void **ppv) { return outer_->QueryInterface(riid, ppv); }
ULONG   WINAPI SinkKsTearOff::AddRef()  { return outer_->AddRef(); }
ULONG   WINAPI SinkKsTearOff::Release() { return outer_->Release(); }

/* ================================================================== dmusic.dll */

class DirectMusicBufferObj final : public DMComBase<DirectMusicBufferObj, IDirectMusicBuffer_> {
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    GUID format_ = KSDATAFORMAT_SUBTYPE_MIDI_;
    BYTE *data_ = nullptr;
    DWORD cap_ = 0;
    DWORD used_ = 0;
    DWORD read_pos_ = 0;
    REFERENCE_TIME start_time_ = 0;
public:
    DirectMusicBufferObj(const GUID &fmt, DWORD cap) : format_(fmt), cap_(0)
    {
        if (cap > 0xFFFFFFFCu) return;
        DWORD want = cap ? ((cap + 3u) & ~3u) : 1024u;
        data_ = (BYTE *)tt_heap_alloc(want, true);
        if (data_) cap_ = want;
    }
    ~DirectMusicBufferObj()
    {
        if (data_) { tt_heap_free(data_); data_ = nullptr; }
        pthread_mutex_destroy(&mtx_);
    }
    bool valid() const { return data_ != nullptr; }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicBuffer_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicBuffer_ *>(this), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Flush() override
    {
        tt::ScopedLock l(mtx_);
        used_ = 0; read_pos_ = 0;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP TotalTime(REFERENCE_TIME *prtTime) override
    {
        if (!prtTime || !tt_mem_writable(prtTime, sizeof(REFERENCE_TIME))) return E_POINTER;
        REFERENCE_TIME max_delta = 0;
        {
            tt::ScopedLock l(mtx_);
            size_t pos = 0;
            while (pos + sizeof(DMUS_EVENTHEADER_) <= used_) {
                DMUS_EVENTHEADER_ h = {};
                memcpy(&h, data_ + pos, sizeof(h));
                if (h.rtDelta > max_delta) max_delta = h.rtDelta;
                size_t raw_adv = 0;
                if (!tt::checked_add((size_t)sizeof(DMUS_EVENTHEADER_), (size_t)h.cbEvent, &raw_adv) || raw_adv > SIZE_MAX - 7u) break;
                size_t adv = (raw_adv + 7u) & ~size_t(7u);
                if (adv == 0 || adv > used_ - pos) break;
                pos += adv;
            }
        }
        if (!put_guest(prtTime, max_delta)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI PackStructured(REFERENCE_TIME rt, DWORD dwChannelGroup, DWORD dwChannelMessage) override
    {
        if (dwChannelMessage == 0 || (dwChannelMessage & 0x80u) == 0) return DMUS_E_INVALID_EVENT_;
        BYTE bytes[4];
        memcpy(bytes, &dwChannelMessage, 4);
        tt::SysvScopedLock l(mtx_);
        size_t need = (sizeof(DMUS_EVENTHEADER_) + 3u + 7u) & ~size_t(7u);
        if (need > cap_ - used_) return DMUS_E_BUFFER_FULL_;
        if (used_ == 0) start_time_ = rt;
        DMUS_EVENTHEADER_ h = {};
        h.cbEvent = 3;
        h.dwChannelGroup = dwChannelGroup;
        h.rtDelta = (REFERENCE_TIME)((uint64_t)rt - (uint64_t)start_time_);
        h.dwFlags = DMUS_EVENT_STRUCTURED_;
        memset(data_ + used_, 0, need);
        memcpy(data_ + used_, &h, sizeof(h));
        memcpy(data_ + used_ + sizeof(h), bytes, 3);
        used_ += (DWORD)need;
        return S_OK;
    }
    HRESULT WINAPI PackUnstructured(REFERENCE_TIME rt, DWORD dwChannelGroup, DWORD cb, BYTE *lpb) override
    {
        if (cb == 0) return S_OK;
        if (!lpb || !tt_mem_readable(lpb, cb)) return E_POINTER;
        size_t total = 0;
        if (!tt::checked_add((size_t)sizeof(DMUS_EVENTHEADER_), (size_t)cb, &total) || total > SIZE_MAX - 7u)
            return DMUS_E_BUFFER_FULL_;
        size_t need = (total + 7u) & ~size_t(7u);
        {
            tt::SysvScopedLock l(mtx_);
            if (need > cap_ - used_) return DMUS_E_BUFFER_FULL_;
        }
        uint8_t sbo[4096];
        tt::TryBuf staged;
        uint8_t *src = sbo;
        if (cb > sizeof(sbo)) {
            if (!staged.resize(cb)) return E_OUTOFMEMORY;
            src = staged.bytes();
        }
        if (!tt_probe_peek_copy(src, lpb, cb)) return E_POINTER;
        tt::SysvScopedLock l(mtx_);
        if (need > cap_ - used_) return DMUS_E_BUFFER_FULL_;
        if (used_ == 0) start_time_ = rt;
        DMUS_EVENTHEADER_ h = {};
        h.cbEvent = cb;
        h.dwChannelGroup = dwChannelGroup;
        h.rtDelta = (REFERENCE_TIME)((uint64_t)rt - (uint64_t)start_time_);
        h.dwFlags = 0;
        memset(data_ + used_, 0, need);
        memcpy(data_ + used_, &h, sizeof(h));
        memcpy(data_ + used_ + sizeof(h), src, cb);
        used_ += (DWORD)need;
        return S_OK;
    }
    HRESULT WINAPI ResetReadPtr() override
    {
        tt::ScopedLock l(mtx_);
        read_pos_ = 0;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetNextEvent(REFERENCE_TIME *prt, DWORD *pdwChannelGroup, DWORD *pdwLength, BYTE **ppData) override
    {
        if (prt && !tt_mem_writable(prt, sizeof(REFERENCE_TIME))) return E_POINTER;
        if (pdwChannelGroup && !tt_mem_writable(pdwChannelGroup, sizeof(DWORD))) return E_POINTER;
        if (pdwLength && !tt_mem_writable(pdwLength, sizeof(DWORD))) return E_POINTER;
        if (ppData && !tt_mem_writable(ppData, sizeof(BYTE *))) return E_POINTER;
        if (ppData && !zero_out(ppData)) return E_POINTER;
        DMUS_EVENTHEADER_ h = {};
        REFERENCE_TIME start;
        BYTE *data;
        {
            tt::ScopedLock l(mtx_);
            if (read_pos_ + sizeof(DMUS_EVENTHEADER_) > used_) return S_FALSE;
            memcpy(&h, data_ + read_pos_, sizeof(h));
            size_t payload = read_pos_ + sizeof(DMUS_EVENTHEADER_);
            if (h.cbEvent > used_ - payload) return S_FALSE;
            start = start_time_;
            data = data_ + payload;
            size_t raw_adv = 0;
            if (!tt::checked_add((size_t)sizeof(DMUS_EVENTHEADER_), (size_t)h.cbEvent, &raw_adv) || raw_adv > SIZE_MAX - 7u) {
                read_pos_ = used_;
            } else {
                size_t adv = (raw_adv + 7u) & ~size_t(7u);
                read_pos_ += (DWORD)std::min<size_t>(adv, used_ - read_pos_);
            }
        }
        REFERENCE_TIME out_rt = (REFERENCE_TIME)((uint64_t)start + (uint64_t)h.rtDelta);
        if (prt && !put_guest(prt, out_rt)) return E_POINTER;   /* the program's memory: never under mtx_ */
        if (pdwChannelGroup && !put_guest(pdwChannelGroup, h.dwChannelGroup)) return E_POINTER;
        if (pdwLength && !put_guest(pdwLength, h.cbEvent)) return E_POINTER;
        if (ppData && !put_guest(ppData, data)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetRawBufferPtr(BYTE **ppData) override
    {
        if (!tt_probe_out_ptr((void **)ppData)) return E_POINTER;
        BYTE *d = nullptr;
        { tt::ScopedLock l(mtx_); d = data_; }
        if (!put_guest(ppData, d)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetStartTime(REFERENCE_TIME *prt) override
    {
        if (!prt || !tt_mem_writable(prt, sizeof(REFERENCE_TIME))) return E_POINTER;
        REFERENCE_TIME st = 0;
        {
            tt::ScopedLock l(mtx_);
            if (used_ == 0) return DMUS_E_BUFFER_EMPTY_;
            st = start_time_;
        }
        if (!put_guest(prt, st)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetUsedBytes(DWORD *pcb) override
    {
        if (!pcb || !tt_mem_writable(pcb, sizeof(DWORD))) return E_POINTER;
        DWORD u = 0;
        { tt::ScopedLock l(mtx_); u = used_; }
        if (!put_guest(pcb, u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetMaxBytes(DWORD *pcb) override
    {
        if (!pcb || !tt_mem_writable(pcb, sizeof(DWORD))) return E_POINTER;
        DWORD c = 0;
        { tt::ScopedLock l(mtx_); c = cap_; }
        if (!put_guest(pcb, c)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetBufferFormat(GUID *pGuidFormat) override
    {
        if (!pGuidFormat || !tt_mem_writable(pGuidFormat, sizeof(GUID))) return E_POINTER;
        GUID fmt = {};
        { tt::ScopedLock l(mtx_); fmt = format_; }
        if (!put_guest(pGuidFormat, fmt)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetStartTime(REFERENCE_TIME rt) override
    {
        tt::ScopedLock l(mtx_);
        start_time_ = rt;
        return S_OK;
    }
    HRESULT WINAPI SetUsedBytes(DWORD cb) override
    {
        tt::ScopedLock l(mtx_);
        if (cb > cap_) return DMUS_E_BUFFER_FULL_;
        used_ = cb;
        if (read_pos_ > used_) read_pos_ = used_;
        return S_OK;
    }
};

class DirectMusicInstrumentObj final : public DMComBase<DirectMusicInstrumentObj, IDirectMusicInstrument_> {
    std::atomic<DWORD> patch_{ 0 };
public:
    explicit DirectMusicInstrumentObj(DWORD p) : patch_(p) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicInstrument_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicInstrument_ *>(this), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetPatch(DWORD *pdwPatch) override
    {
        return tt::com_poke_u32_ms(pdwPatch, patch_.load(std::memory_order_relaxed)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetPatch(DWORD dwPatch) override
    {
        patch_.store(dwPatch, std::memory_order_relaxed);
        return S_OK;
    }
};

class DirectMusicDownloadedInstObj final : public DMComBase<DirectMusicDownloadedInstObj, IDirectMusicDownloadedInstrument_> {
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicDownloadedInstrument_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicDownloadedInstrument_ *>(this), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
};

class DirectMusicDownloadObj final : public DMComBase<DirectMusicDownloadObj, IDirectMusicDownload_> {
    BYTE *buf_ = nullptr;
    DWORD size_ = 0;
public:
    explicit DirectMusicDownloadObj(DWORD sz) : size_(sz)
    {
        if (sz > 0) {
            buf_ = (BYTE *)tt_heap_alloc(sz, true);
            if (!buf_) size_ = 0;
        }
    }
    ~DirectMusicDownloadObj() { if (buf_) { tt_heap_free(buf_); buf_ = nullptr; } }
    bool valid(DWORD want) const { return want == 0 || (buf_ != nullptr && size_ == want); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicDownload_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicDownload_ *>(this), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetBuffer(void **ppvBuffer, DWORD *pdwSize) override
    {
        if (!ppvBuffer || !tt_mem_writable(ppvBuffer, sizeof(void *))) return E_POINTER;
        if (!pdwSize || !tt_mem_writable(pdwSize, sizeof(DWORD))) return E_POINTER;
        if (!tt::com_poke_ptr_ms(ppvBuffer, buf_) || !tt::com_poke_u32_ms(pdwSize, size_)) return E_POINTER;
        return S_OK;
    }
};

class DirectMusicCollectionObj final : public DMComBase<DirectMusicCollectionObj, IDirectMusicCollection_> {
    DmObjectCore core_;
    DmObjectTearOff dmobj_;
    DmPersistTearOff persist_;
    pthread_mutex_t inst_mtx_ = PTHREAD_MUTEX_INITIALIZER;
    struct InstEntry {
        DWORD patch = 0;
        std::u16string name;
        ComRef<DirectMusicInstrumentObj> obj;
    };
    std::vector<InstEntry> instruments_;

    static void on_dls_loaded(void *ctx, DmBytesView bytes)
    {
        auto *self = (DirectMusicCollectionObj *)ctx;
        if (bytes.size() < 12 || memcmp(bytes.data(), "RIFF", 4) != 0 || memcmp(bytes.data() + 8, "DLS ", 4) != 0)
            return;
        std::vector<InstEntry> parsed;
        size_t pos = 12;
        while (pos + 8 <= bytes.size()) {
            char fcc[4]; uint32_t csz = 0;
            memcpy(fcc, bytes.data() + pos, 4);
            memcpy(&csz, bytes.data() + pos + 4, 4);
            pos += 8;
            if (csz > bytes.size() - pos) break;
            if (!memcmp(fcc, "LIST", 4) && csz >= 4 && !memcmp(bytes.data() + pos, "lins", 4)) {
                size_t lp = pos + 4, lend = pos + csz;
                while (lp + 8 <= lend) {
                    char lfcc[4]; uint32_t lsz = 0;
                    memcpy(lfcc, bytes.data() + lp, 4);
                    memcpy(&lsz, bytes.data() + lp + 4, 4);
                    lp += 8;
                    if (lsz > lend - lp) break;
                    if (!memcmp(lfcc, "LIST", 4) && lsz >= 4 && !memcmp(bytes.data() + lp, "ins ", 4)) {
                        DWORD patch = 0;
                        bool has_insh = false;
                        std::u16string iname;
                        size_t ip = lp + 4, iend = lp + lsz;
                        while (ip + 8 <= iend) {
                            char ifcc[4]; uint32_t isz = 0;
                            memcpy(ifcc, bytes.data() + ip, 4);
                            memcpy(&isz, bytes.data() + ip + 4, 4);
                            ip += 8;
                            if (isz > iend - ip) break;
                            if (!memcmp(ifcc, "insh", 4) && isz >= 12) {
                                uint32_t bank = 0, inst = 0;
                                memcpy(&bank, bytes.data() + ip + 4, 4);
                                memcpy(&inst, bytes.data() + ip + 8, 4);
                                patch = (bank & 0x80000000u) | ((bank & 0x7F7Fu) << 8) | (inst & 0x7Fu);
                                has_insh = true;
                            } else if (!memcmp(ifcc, "LIST", 4) && isz >= 4 && !memcmp(bytes.data() + ip, "INFO", 4)) {
                                size_t sp = ip + 4, send = ip + isz;
                                while (sp + 8 <= send) {
                                    char sfcc[4]; uint32_t ssz = 0;
                                    memcpy(sfcc, bytes.data() + sp, 4);
                                    memcpy(&ssz, bytes.data() + sp + 4, 4);
                                    sp += 8;
                                    if (ssz > send - sp) break;
                                    if (!memcmp(sfcc, "INAM", 4) && ssz > 0) {
                                        size_t n = 0;
                                        while (n < ssz && bytes[sp + n]) n++;
                                        iname.assign(n, 0);
                                        for (size_t k = 0; k < n; k++) iname[k] = (char16_t)bytes[sp + k];
                                    }
                                    sp += ssz + (ssz & 1u);
                                }
                            }
                            ip += isz + (isz & 1u);
                        }
                        if (has_insh) parsed.push_back({ patch, std::move(iname), {} });
                    }
                    lp += lsz + (lsz & 1u);
                }
            }
            pos += csz + (csz & 1u);
        }
        std::vector<InstEntry> old;
        {
            tt::SysvScopedLock l(self->inst_mtx_);
            old.swap(self->instruments_);
            self->instruments_ = std::move(parsed);
        }
    }

    static void populate_gm(std::vector<InstEntry> &out)
    {
        static const DWORD k_extra_patches[] = {
            0x10026,0x10039,0x1003c,0x10050,0x10051,0x10062,0x10066,0x10068,
            0x10078,0x10079,0x1007a,0x1007b,0x1007c,0x1007d,0x1007e,0x1007f,
            0x20066,0x20078,0x2007a,0x2007b,0x2007c,0x2007d,0x2007e,0x2007f,
            0x3007a,0x3007b,0x3007c,0x3007d,0x3007e,0x3007f,
            0x4007a,0x4007c,0x4007d,0x4007e,
            0x5007a,0x5007c,0x5007d,0x5007e,
            0x6007d,0x7007d,
            0x80000,0x80001,0x80002,0x80003,0x80004,0x80005,0x80006,0x8000b,
            0x8000c,0x8000e,0x80010,0x80011,0x80013,0x80015,0x80018,0x80019,
            0x8001a,0x8001b,0x8001c,0x8001e,0x8001f,0x80026,0x80027,0x80028,
            0x80030,0x80032,0x8003d,0x8003e,0x8003f,0x80050,0x80051,0x8006b,
            0x80073,0x80074,0x80075,0x80076,0x8007d,
            0x9000e,0x90076,0x9007d,
            0x100000,0x100004,0x100005,0x100006,0x100010,0x100013,0x100018,
            0x100019,0x10001c,0x100027,0x10003e,0x10003f,
            0x180004,0x180006,
            0x200010,0x200011,0x200018,0x200034,
            0x80000000u,0x80000008u,0x80000010u,0x80000018u,0x80000019u,
            0x80000020u,0x80000028u,0x80000030u,0x80000038u,
        };
        out.reserve(128 + sizeof(k_extra_patches) / sizeof(k_extra_patches[0]));
        for (DWORD i = 0; i < 128; i++) {
            const char *n = gm_name(i);
            char tmp[48];
            if (!n) { snprintf(tmp, sizeof(tmp), "GM Instrument %u", (unsigned)i); n = tmp; }
            out.push_back({ i, tt_ascii_to_u16(n), {} });
        }
        for (DWORD p : k_extra_patches) {
            char tmp[48];
            snprintf(tmp, sizeof(tmp), "GS Patch %#x", (unsigned)p);
            out.push_back({ p, tt_ascii_to_u16(tmp), {} });
        }
    }

    static const char *gm_name(DWORD i)
    {
        static const char *const k_gm[16] = {
            "Acoustic Grand Piano", "Bright Acoustic Piano", "Electric Grand Piano", "Honky-tonk Piano",
            "Electric Piano 1", "Electric Piano 2", "Harpsichord", "Clavi",
            "Celesta", "Glockenspiel", "Music Box", "Vibraphone",
            "Marimba", "Xylophone", "Tubular Bells", "Dulcimer",
        };
        if (i < 16) return k_gm[i];
        return nullptr;
    }

public:
    DirectMusicCollectionObj()
        : core_(CLSID_DirectMusicCollection_), dmobj_(this, &core_, false, false, true),
          persist_(this, &core_, &on_dls_loaded, this, true, true)
    {
        populate_gm(instruments_);
    }
    ~DirectMusicCollectionObj() { pthread_mutex_destroy(&inst_mtx_); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicCollection_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicCollection_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IDirectMusicObject_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicObject_ *>(&dmobj_), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IPersistStream_) || tt_guid_eq(iid, IID_IPersist_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMPersistStream *>(&persist_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetInstrument(DWORD dwPatch, IDirectMusicInstrument_ **ppInstrument) override
    {
        if (!tt_probe_out_ptr((void **)ppInstrument)) return E_POINTER;
        ComRef<DirectMusicInstrumentObj> found;
        {
            tt::SysvScopedLock l(inst_mtx_);
            InstEntry *hit = nullptr;
            for (auto &e : instruments_) {
                if (e.patch == dwPatch) { hit = &e; break; }
            }
            if (!hit) {
                for (auto &e : instruments_) {
                    if (e.patch == (dwPatch & 0x7Fu)) { hit = &e; break; }
                }
            }
            if (!hit) return DMUS_E_INVALIDPATCH_;
            if (!hit->obj) {
                auto *inst = new (std::nothrow) DirectMusicInstrumentObj(hit->patch);
                if (!inst) return E_OUTOFMEMORY;
                hit->obj = ComRef<DirectMusicInstrumentObj>::adopt(inst);
            }
            found = hit->obj;
        }
        if (!found) return E_OUTOFMEMORY;
        return tt::com_publish(ppInstrument, static_cast<IDirectMusicInstrument_ *>(found.get()), found.get());
    }

    HRESULT WINAPI EnumInstrument(DWORD dwIndex, DWORD *pdwPatch, WCHAR *pwszName, DWORD dwNameLen) override
    {
        if (!pdwPatch || !tt_mem_writable(pdwPatch, sizeof(DWORD))) return E_POINTER;
        if (pwszName && dwNameLen > 0) {
            size_t name_bytes = 0;
            if (!tt::checked_mul((size_t)dwNameLen, sizeof(WCHAR), &name_bytes) ||
                !tt_mem_writable(pwszName, name_bytes))
                return E_POINTER;
        }
        DWORD patch = 0;
        std::u16string nm;
        {
            tt::SysvScopedLock l(inst_mtx_);
            if (dwIndex >= instruments_.size()) return S_FALSE;
            patch = instruments_[dwIndex].patch;
            if (!tt::try_str_reserve(nm, instruments_[dwIndex].name.size())) return E_OUTOFMEMORY;
            nm.assign(instruments_[dwIndex].name);
        }
        bool trunc = false;
        if (pwszName && dwNameLen > 0) {
            if (!write_wstr_safe(pwszName, dwNameLen, nm, &trunc)) return E_POINTER;
        }
        if (!tt::com_poke_u32_ms(pdwPatch, patch)) return E_POINTER;
        return trunc ? DMUS_S_STRING_TRUNCATED_ : S_OK;
    }
};

class DirectMusicPortObj;

class PortDownloadTearOff final : public IDirectMusicPortDownload_ {
    DirectMusicPortObj *outer_;
public:
    explicit PortDownloadTearOff(DirectMusicPortObj *o) : outer_(o) {}
    HRESULT WINAPI QueryInterface(const GUID *riid, void **ppv) override;
    ULONG   WINAPI AddRef() override;
    ULONG   WINAPI Release() override;
    HRESULT WINAPI GetBuffer(DWORD dwDLId, IDirectMusicDownload_ **ppIDMDownload) override;
    HRESULT WINAPI AllocateBuffer(DWORD dwSize, IDirectMusicDownload_ **ppIDMDownload) override;
    HRESULT WINAPI GetDLId(DWORD *pdwStartDLId, DWORD dwCount) override;
    HRESULT WINAPI GetAppend(DWORD *pdwAppend) override;
    HRESULT WINAPI Download(IDirectMusicDownload_ *pIDMDownload) override;
    HRESULT WINAPI Unload(IDirectMusicDownload_ *pIDMDownload) override;
};

class PortThruTearOff final : public IDirectMusicThru_ {
    DirectMusicPortObj *outer_;
public:
    explicit PortThruTearOff(DirectMusicPortObj *o) : outer_(o) {}
    HRESULT WINAPI QueryInterface(const GUID *riid, void **ppv) override;
    ULONG   WINAPI AddRef() override;
    ULONG   WINAPI Release() override;
    HRESULT WINAPI ThruChannel(DWORD, DWORD, DWORD, DWORD, IDirectMusicPort_ *) override { return S_OK; }
};

class PortKsTearOff final : public DMKsControl {
    DirectMusicPortObj *outer_;
public:
    explicit PortKsTearOff(DirectMusicPortObj *o) : outer_(o) {}
    HRESULT WINAPI QueryInterface(const GUID *riid, void **ppv) override;
    ULONG   WINAPI AddRef() override;
    ULONG   WINAPI Release() override;
    HRESULT WINAPI KsProperty(KSIDENTIFIER_ *p, ULONG pl, void *d, ULONG dl, ULONG *br) override;
    HRESULT WINAPI KsMethod(KSIDENTIFIER_ *, ULONG, void *, ULONG, ULONG *) override { return DMUS_E_UNKNOWN_PROPERTY_; }
    HRESULT WINAPI KsEvent(KSIDENTIFIER_ *, ULONG, void *, ULONG, ULONG *) override  { return DMUS_E_UNKNOWN_PROPERTY_; }
};

class DirectMusicObj;
static pthread_mutex_t g_dm_parent_mtx = PTHREAD_MUTEX_INITIALIZER;

class DirectMusicPortObj final : public DMComBase<DirectMusicPortObj, IDirectMusicPort_> {
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    PortDownloadTearOff dl_tearoff_;
    PortThruTearOff thru_tearoff_;
    PortKsTearOff ks_tearoff_;
    DirectMusicObj *parent_ = nullptr;
    DirectMusicSynthObj *synth_ = nullptr;
    ComRef<DMReferenceClock> clock_;
    DMUS_PORTCAPS_ caps_ = {};
    DWORD channel_groups_ = 1;
    bool active_ = false;
    bool port_ds_set_ = false;
    bool reg_ok_ = true;
    ComRef<DMUnknown> port_dsound_;
    ComRef<DMUnknown> act_ds1_;
    ComRef<DMUnknown> act_ds2_;
    uint64_t next_dlid_ = 0;   /* H6: 64-bit so dwDLId == UINT32_MAX never wraps to 0 */
    std::map<DWORD, ComRef<IDirectMusicDownload_>> downloaded_buffers_;
    struct DlInstSlot { ComRef<DirectMusicDownloadedInstObj> obj; int count = 0; };
    std::map<IDirectMusicInstrument_ *, DlInstSlot> downloaded_insts_;

public:
    DirectMusicPortObj(const DMUS_PORTCAPS_ &caps, ComRef<DMReferenceClock> clk, DirectMusicObj *parent = nullptr);
    ~DirectMusicPortObj();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(DirectMusicPortObj *self) { destroy(self); }
    ULONG WINAPI Release() override
    {
        uint32_t r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (__builtin_expect(r == 0, 0)) destroy_ms(this);
        return r;
    }

    void clear_parent_locked() { parent_ = nullptr; }

    HRESULT init(DMUS_PORTPARAMS8_ *params)
    {
        if (!reg_ok_) return E_OUTOFMEMORY;
        synth_ = new (std::nothrow) DirectMusicSynthObj();
        if (!synth_) return E_OUTOFMEMORY;
        if (clock_) synth_->SetMasterClock(clock_.get());
        HRESULT hr = synth_->Open(params);
        if (hr < 0) return hr;
        auto *sk = new (std::nothrow) DirectMusicSynthSinkObj();
        if (sk) {
            if (clock_) (void)sk->SetMasterClock(clock_.get());
            (void)synth_->SetSynthSink(sk);
            sk->Release();
        }
        channel_groups_ = synth_->current_channel_groups();
        return hr;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicPort_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicPort_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IDirectMusicPortDownload_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicPortDownload_ *>(&dl_tearoff_), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IDirectMusicThru_) && caps_.dwClass != DMUS_PC_OUTPUTCLASS_) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicThru_ *>(&thru_tearoff_), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IKsControl_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMKsControl *>(&ks_tearoff_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI TT_NOSP ks_property(KSIDENTIFIER_ *p, ULONG pl, void *d, ULONG dl, ULONG *br)
    {
        if (p && pl >= sizeof(KSIDENTIFIER_) && tt_mem_readable(p, sizeof(KSIDENTIFIER_))) {
            KSIDENTIFIER_ prop = {};
            if (!tt_probe_peek_copy(&prop, p, sizeof(prop))) return E_INVALIDARG;
            if (!(prop.Flags & KSPROPERTY_TYPE_BASICSUPPORT_) && prop.Id != 0)
                return DMUS_E_UNKNOWN_PROPERTY_;
        }
        return synth_ ? synth_->ks_property(p, pl, d, dl, br) : DMUS_E_UNKNOWN_PROPERTY_;
    }

    HRESULT alloc_dlid(DWORD count, DWORD *out_start)
    {
        if (count == 0) return E_INVALIDARG;
        tt::ScopedLock l(mtx_);
        if (next_dlid_ > (uint64_t)UINT32_MAX || (uint64_t)count > ((uint64_t)UINT32_MAX + 1u) - next_dlid_)
            return E_OUTOFMEMORY;
        *out_start = (DWORD)next_dlid_;
        next_dlid_ += count;
        return S_OK;
    }

    HRESULT get_download_buffer(DWORD dwDLId, IDirectMusicDownload_ **pp)
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        ComRef<IDirectMusicDownload_> found;
        {
            tt::ScopedLock l(mtx_);
            if ((uint64_t)dwDLId >= next_dlid_) return DMUS_E_INVALID_DOWNLOADID_;
            auto it = downloaded_buffers_.find(dwDLId);
            if (it == downloaded_buffers_.end()) return DMUS_E_NOT_DOWNLOADED_TO_PORT_;
            found = it->second;
        }
        if (!tt::com_addref_safe(found.get())) return E_POINTER;
        if (!put_guest(pp, found.get())) { dm_guest_release(found.get()); return E_POINTER; }
        return S_OK;
    }

    HRESULT download_buffer(IDirectMusicDownload_ *p)
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        if (!tt_probe_com_slots(p, { 3 })) return E_POINTER;
        struct DlOut { void *raw; DWORD sz; };
        DlOut *out = (DlOut *)tt_heap_alloc(sizeof(DlOut), true);
        if (!out) return E_OUTOFMEMORY;
        tt::UnwindUndo out_undo(out, [](void *x) { tt_heap_free(x); }, false);
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = p->GetBuffer(&out->raw, &out->sz); }
        void *raw = out->raw;
        DWORD sz = out->sz;
        out_undo.end();
        tt_heap_free(out);
        if (hr < 0) return hr;
        if (!raw || sz < sizeof(DMUS_DOWNLOADINFO_) || !tt_mem_readable(raw, sizeof(DMUS_DOWNLOADINFO_)))
            return E_INVALIDARG;
        DMUS_DOWNLOADINFO_ info = {};
        if (!tt_probe_peek_copy(&info, raw, sizeof(info))) return E_INVALIDARG;
        if (info.dwDLType < 1 || info.dwDLType > 6) return DMUS_E_UNKNOWNDOWNLOAD_;
        ComRef<IDirectMusicDownload_> ref = ComRef<IDirectMusicDownload_>::retain(p);
        if (!ref) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(mtx_);
            if (downloaded_buffers_.find(info.dwDLId) != downloaded_buffers_.end())
                return DMUS_E_ALREADY_DOWNLOADED_;
            for (const auto &kv : downloaded_buffers_) {
                if (kv.second.get() == p) return DMUS_E_ALREADY_DOWNLOADED_;
            }
            if (!dm_map_can_insert(downloaded_buffers_)) return E_OUTOFMEMORY;
            if ((uint64_t)info.dwDLId >= next_dlid_) next_dlid_ = (uint64_t)info.dwDLId + 1u;
            downloaded_buffers_[info.dwDLId] = std::move(ref);
        }
        return S_OK;
    }

    HRESULT unload_buffer(IDirectMusicDownload_ *p)
    {
        if (!p || !tt_mem_readable(p, sizeof(void *))) return E_POINTER;
        ComRef<IDirectMusicDownload_> removed;
        {
            tt::SysvScopedLock l(mtx_);
            for (auto it = downloaded_buffers_.begin(); it != downloaded_buffers_.end(); ++it) {
                if (it->second.get() == p) {
                    removed = std::move(it->second);
                    downloaded_buffers_.erase(it);
                    break;
                }
            }
        }
        return S_OK;
    }

    HRESULT WINAPI PlayBuffer(IDirectMusicBuffer_ *pBuffer) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        if (!tt_probe_com_slots(pBuffer, { 9, 10, 11 })) return E_POINTER;
        BYTE *raw = nullptr;
        DWORD used = 0;
        REFERENCE_TIME start = 0;
        HRESULT hr1 = E_FAIL, hr2 = E_FAIL;
        { tt::AppCall app; hr1 = pBuffer->GetRawBufferPtr(&raw); }
        if (hr1 < 0) return E_INVALIDARG;
        { tt::AppCall app; hr2 = pBuffer->GetUsedBytes(&used); }
        if (hr2 < 0) return E_INVALIDARG;
        { tt::AppCall app; (void)pBuffer->GetStartTime(&start); }
        return synth_ ? synth_->PlayBuffer(start, raw, used) : S_OK;
    }
    HRESULT WINAPI SetReadNotificationHandle(HANDLE) override { return E_NOTIMPL; }
    HRESULT WINAPI Read(IDirectMusicBuffer_ *pBuf) override
    {
        if (!pBuf) return E_POINTER;
        return E_NOTIMPL;
    }
    [[gnu::noinline]] HRESULT WINAPI download_instrument_slow(IDirectMusicInstrument_ *pInst, IDirectMusicDownloadedInstrument_ **ppDown)
    {
        if (!tt_mem_readable(pInst, sizeof(void *))) return E_POINTER;
        if (!tt_probe_out_ptr((void **)ppDown)) return E_POINTER;
        ComRef<DirectMusicDownloadedInstObj> ret;
        {
            tt::SysvScopedLock l(mtx_);
            auto it = downloaded_insts_.find(pInst);
            if (it != downloaded_insts_.end()) {
                it->second.count++;
                ret = it->second.obj;
            } else {
                auto *di = new (std::nothrow) DirectMusicDownloadedInstObj();
                if (!di) return E_OUTOFMEMORY;
                ret = ComRef<DirectMusicDownloadedInstObj>::adopt(di);
                if (!ret || !dm_map_can_insert(downloaded_insts_)) return E_OUTOFMEMORY;
                downloaded_insts_[pInst] = { ret, 1 };
            }
        }
        if (!ret) return E_OUTOFMEMORY;
        return tt::com_publish(ppDown, static_cast<IDirectMusicDownloadedInstrument_ *>(ret.get()), ret.get());
    }
    HRESULT WINAPI DownloadInstrument(IDirectMusicInstrument_ *pInst, IDirectMusicDownloadedInstrument_ **ppDown, void *, DWORD) override
    {
        if (!pInst) return E_POINTER;
        return download_instrument_slow(pInst, ppDown);
    }
    HRESULT WINAPI UnloadInstrument(IDirectMusicDownloadedInstrument_ *pDown) override
    {
        if (!pDown || !tt_mem_readable(pDown, sizeof(void *))) return E_POINTER;
        ComRef<DirectMusicDownloadedInstObj> drop;
        {
            tt::ScopedLock l(mtx_);
            for (auto it = downloaded_insts_.begin(); it != downloaded_insts_.end(); ++it) {
                if (static_cast<IDirectMusicDownloadedInstrument_ *>(it->second.obj.get()) == pDown) {
                    if (--it->second.count > 0) return S_FALSE;
                    drop = std::move(it->second.obj);
                    downloaded_insts_.erase(it);
                    return S_OK;
                }
            }
        }
        return DMUS_E_NOT_DOWNLOADED_TO_PORT_;
    }
    HRESULT WINAPI GetLatencyClock(DMReferenceClock **ppClock) override
    {
        if (!tt_probe_out_ptr((void **)ppClock)) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        if (synth_) {
            HRESULT hr = synth_->GetLatencyClock(ppClock);
            if (hr >= 0) return hr;
        }
        tt::ComBoxPin<DMReferenceClock> clk;
        {
            tt::SysvScopedLock l(mtx_);
            clk.set(ComRef<DMReferenceClock>(clock_));
        }
        if (clk) {
            DMReferenceClock *raw = clk.get();
            if (!tt::com_addref_safe(raw)) return E_POINTER;
            if (!put_guest(ppClock, raw)) { dm_callref_release(raw); return E_POINTER; }
            return S_OK;
        }
        auto *mc = new (std::nothrow) DmMasterClock();
        if (!mc) return E_OUTOFMEMORY;
        if (!put_guest(ppClock, static_cast<DMReferenceClock *>(mc))) { mc->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetRunningStats(DMUS_SYNTHSTATS_ *pStats) override
    {
        return synth_ ? synth_->GetRunningStats(pStats) : E_FAIL;
    }
    HRESULT WINAPI Compact() override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetCaps(DMUS_PORTCAPS_ *pPortCaps) override
    {
        if (!pPortCaps) return E_INVALIDARG;
        if (!tt_mem_readable(pPortCaps, sizeof(DWORD))) return E_POINTER;
        DWORD sz = 0;
        if (!tt_probe_peek_copy(&sz, pPortCaps, sizeof(DWORD))) return E_POINTER;
        if (sz < sizeof(DMUS_PORTCAPS_)) return E_INVALIDARG;
        if (!tt_mem_writable(pPortCaps, sizeof(DMUS_PORTCAPS_))) return E_POINTER;
        return tt_probe_poke_copy(pPortCaps, &caps_, sizeof(caps_)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI DeviceIoControl(DWORD, void *, DWORD, void *, DWORD, DWORD *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetNumChannelGroups(DWORD dwChannelGroups) override
    {
        if (dwChannelGroups == 0 || dwChannelGroups > caps_.dwMaxChannelGroups) return E_INVALIDARG;
        { tt::ScopedLock l(mtx_); channel_groups_ = dwChannelGroups; }
        if (synth_) return synth_->SetNumChannelGroups(dwChannelGroups);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetNumChannelGroups(DWORD *pdwChannelGroups) override
    {
        if (!pdwChannelGroups || !tt_mem_writable(pdwChannelGroups, sizeof(DWORD))) return E_POINTER;
        DWORD cg = 0;
        { tt::ScopedLock l(mtx_); cg = channel_groups_; }
        if (!put_guest(pdwChannelGroups, cg)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Activate(BOOL fActive) override;
    HRESULT WINAPI SetChannelPriority(DWORD g, DWORD c, DWORD p) override
    {
        return synth_ ? synth_->SetChannelPriority(g, c, p) : S_OK;
    }
    HRESULT WINAPI TT_NOSP GetChannelPriority(DWORD g, DWORD c, DWORD *p) override
    {
        return synth_ ? synth_->GetChannelPriority(g, c, p) : E_POINTER;
    }
    HRESULT WINAPI SetDirectSound(void *pDirectSound, void *pDirectSoundBuffer) override;
    HRESULT WINAPI TT_NOSP GetFormat(WAVEFORMATEX_dm *pWF, DWORD *pWFSz, DWORD *pBufSz) override
    {
        if (!pWFSz || !tt_mem_writable(pWFSz, sizeof(DWORD))) return E_POINTER;
        if (pBufSz && !tt_mem_writable(pBufSz, sizeof(DWORD))) return E_POINTER;
        DWORD req_sz = 0;
        if (!tt_probe_peek_copy(&req_sz, pWFSz, sizeof(DWORD))) return E_POINTER;
        if (pWF && req_sz == 0 && !tt::com_poke_u32_ms(pWFSz, sizeof(WAVEFORMATEX_dm))) return E_POINTER;
        HRESULT hr = synth_ ? synth_->GetFormat(pWF, pWFSz) : E_FAIL;
        if (hr >= 0 && pBufSz) {
            DWORD sr = synth_ ? synth_->current_sample_rate() : 22050;
            DWORD ch = synth_ ? synth_->current_channels() : 2;
            if (!tt::com_poke_u32_ms(pBufSz, sr * ch * 4)) return E_POINTER;
        }
        return hr;
    }
};

HRESULT WINAPI TT_NOSP PortDownloadTearOff::QueryInterface(const GUID *riid, void **ppv) { return outer_->QueryInterface(riid, ppv); }
ULONG   WINAPI PortDownloadTearOff::AddRef()  { return outer_->AddRef(); }
ULONG   WINAPI PortDownloadTearOff::Release() { return outer_->Release(); }
HRESULT WINAPI TT_NOSP PortDownloadTearOff::GetBuffer(DWORD dwDLId, IDirectMusicDownload_ **pp) { return outer_->get_download_buffer(dwDLId, pp); }
HRESULT WINAPI PortDownloadTearOff::AllocateBuffer(DWORD dwSize, IDirectMusicDownload_ **pp)
{
    if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
    if (dwSize == 0) return E_INVALIDARG;
    auto *d = new (std::nothrow) DirectMusicDownloadObj(dwSize);
    if (!d || !d->valid(dwSize)) { if (d) d->Release(); return E_OUTOFMEMORY; }
    return tt::com_publish_owned(pp, static_cast<IDirectMusicDownload_ *>(d), d);
}
HRESULT WINAPI TT_NOSP PortDownloadTearOff::GetDLId(DWORD *pdwStartDLId, DWORD dwCount)
{
    if (!pdwStartDLId || !tt_mem_writable(pdwStartDLId, sizeof(DWORD))) return E_POINTER;
    DWORD start = 0;
    HRESULT hr = outer_->alloc_dlid(dwCount, &start);
    if (hr >= 0 && !tt::com_poke_u32_ms(pdwStartDLId, start)) return E_POINTER;
    return hr;
}
HRESULT WINAPI PortDownloadTearOff::GetAppend(DWORD *pdwAppend)
{
    return tt::com_poke_u32_ms(pdwAppend, 2u) ? S_OK : E_POINTER;
}
HRESULT WINAPI PortDownloadTearOff::Download(IDirectMusicDownload_ *p) { return outer_->download_buffer(p); }
HRESULT WINAPI PortDownloadTearOff::Unload(IDirectMusicDownload_ *p)   { return outer_->unload_buffer(p); }

HRESULT WINAPI TT_NOSP PortThruTearOff::QueryInterface(const GUID *riid, void **ppv) { return outer_->QueryInterface(riid, ppv); }
ULONG   WINAPI PortThruTearOff::AddRef()  { return outer_->AddRef(); }
ULONG   WINAPI PortThruTearOff::Release() { return outer_->Release(); }

HRESULT WINAPI TT_NOSP PortKsTearOff::QueryInterface(const GUID *riid, void **ppv) { return outer_->QueryInterface(riid, ppv); }
ULONG   WINAPI PortKsTearOff::AddRef()  { return outer_->AddRef(); }
ULONG   WINAPI PortKsTearOff::Release() { return outer_->Release(); }
HRESULT WINAPI TT_NOSP PortKsTearOff::KsProperty(KSIDENTIFIER_ *p, ULONG pl, void *d, ULONG dl, ULONG *br) { return outer_->ks_property(p, pl, d, dl, br); }

class DirectMusicObj final : public DMComBase<DirectMusicObj, IDirectMusic8_> {
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    ComRef<DMReferenceClock> master_clock_;
    GUID clock_guid_ = GUID_SystemClock_;
    ComRef<DMUnknown> dsound_;
    bool dsound_set_ = false;
    HWND hwnd_ = nullptr;
    bool active_ = false;
    std::atomic<int> active_ports_{ 0 };
    std::vector<DirectMusicPortObj *> ports_;
public:
    DirectMusicObj() : master_clock_(ComRef<DMReferenceClock>::adopt(new (std::nothrow) DmMasterClock())) {}
    ~DirectMusicObj()
    {
        {
            tt::SysvScopedLock l(g_dm_parent_mtx);
            for (auto *p : ports_) p->clear_parent_locked();
            ports_.clear();
        }
        pthread_mutex_destroy(&mtx_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DirectMusicObj *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::SysvScopedLock l(g_dm_parent_mtx);
            for (auto *pt : self->ports_) pt->clear_parent_locked();
            self->ports_.clear();
        }
        tt::UnwindUndo retry(self, destroy, false, true);
        if (auto *n = self->dsound_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (auto *n = self->master_clock_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(DirectMusicObj *self) { destroy(self); }
    ULONG WINAPI Release() override
    {
        uint32_t r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (__builtin_expect(r == 0, 0)) destroy_ms(this);
        return r;
    }

    bool register_port_locked(DirectMusicPortObj *p)
    {
        if (!tt::try_vec_grow(ports_, ports_.size() + 1)) return false;
        ports_.push_back(p);
        return true;
    }
    void unregister_port_locked(DirectMusicPortObj *p)
    {
        for (auto it = ports_.begin(); it != ports_.end(); ++it) {
            if (*it == p) { ports_.erase(it); break; }
        }
    }
    void adjust_active_ports(int delta) { active_ports_.fetch_add(delta, std::memory_order_acq_rel); }
    ComRef<DMUnknown> get_dsound_ref()
    {
        ComRef<DMUnknown> ref;
        {
            tt::SysvScopedLock l(mtx_);
            ref = dsound_;   /* ComRef copies shared_ptr<ComBox>, never calls guest AddRef under mtx_ */
        }
        return ref;
    }
    DMUnknown *replace_dsound_from_port(ComRef<DMUnknown> next, ComRef<DMUnknown> &out_old)
    {
        tt::SysvScopedLock l(mtx_);
        out_old = std::move(dsound_);
        dsound_ = std::move(next);
        return out_old.get();
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusic_) ||
            tt_guid_eq(iid, IID_IDirectMusic2_) || tt_guid_eq(iid, IID_IDirectMusic8_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusic8_ *>(this), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI TT_NOSP EnumPort(DWORD dwIndex, DMUS_PORTCAPS_ *pPortCaps) override
    {
        if (!pPortCaps || !tt_mem_readable(pPortCaps, sizeof(DWORD))) return E_POINTER;
        DWORD sz = 0;
        if (!tt_probe_peek_copy(&sz, pPortCaps, sizeof(DWORD))) return E_POINTER;
        if (sz < sizeof(DMUS_PORTCAPS_)) return E_INVALIDARG;
        if (!tt_mem_writable(pPortCaps, sizeof(DMUS_PORTCAPS_))) return E_POINTER;
        DMUS_PORTCAPS_ caps;
        if (dwIndex == 0) fill_sw_synth_portcaps(caps);
        else if (dwIndex == 1) fill_emulated_portcaps(caps);
        else return S_FALSE;
        return tt_probe_poke_copy(pPortCaps, &caps, sizeof(caps)) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI CreateMusicBuffer(DMUS_BUFFERDESC_ *pDesc, IDirectMusicBuffer_ **ppBuffer, DMUnknown *pUnkOuter) override
    {
        if (!tt_probe_out_ptr((void **)ppBuffer)) return E_POINTER;
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        if (!pDesc || !tt_mem_readable(pDesc, sizeof(DMUS_BUFFERDESC_))) return E_POINTER;
        DMUS_BUFFERDESC_ d = {};
        if (!tt_probe_peek_copy(&d, pDesc, sizeof(d))) return E_POINTER;
        if (d.dwSize < sizeof(DMUS_BUFFERDESC_)) return E_INVALIDARG;
        GUID fmt = tt_guid_eq(d.guidBufferFormat, GUID_NULL_) ? KSDATAFORMAT_SUBTYPE_MIDI_ : d.guidBufferFormat;
        auto *buf = new (std::nothrow) DirectMusicBufferObj(fmt, d.cbBuffer ? d.cbBuffer : 1024u);
        if (!buf || !buf->valid()) { if (buf) buf->Release(); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(ppBuffer, static_cast<IDirectMusicBuffer_ *>(buf), buf);
    }

    HRESULT WINAPI CreatePort(const GUID *rclsidPort, DMUS_PORTPARAMS8_ *pPortParams, IDirectMusicPort_ **ppPort, DMUnknown *pUnkOuter) override
    {
        if (!tt_probe_out_ptr((void **)ppPort)) return E_POINTER;
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        GUID clsid = {};
        if (!read_guid(rclsidPort, clsid)) return E_POINTER;
        if (!pPortParams) return E_INVALIDARG;
        if (!tt_mem_readable(pPortParams, sizeof(DWORD))) return E_POINTER;
        DWORD sz = 0;
        if (!tt_probe_peek_copy(&sz, pPortParams, sizeof(DWORD))) return E_POINTER;
        if (sz < sizeof(DMUS_PORTPARAMS7_)) return E_INVALIDARG;

        bool ds_ready = false;
        ComRef<DMReferenceClock> clk;
        {
            tt::SysvScopedLock l(mtx_);
            ds_ready = dsound_set_;
            clk = master_clock_;
        }
        if (!ds_ready) return DMUS_E_DSOUND_NOT_SET_;

        DMUS_PORTCAPS_ caps;
        if (tt_guid_eq(clsid, GUID_NULL_) || tt_guid_eq(clsid, CLSID_DirectMusicSynth_) || tt_guid_eq(clsid, GUID_Synth_Default_)) {
            fill_sw_synth_portcaps(caps);
        } else if (tt_guid_eq(clsid, GUID_EmulatedMidiPort_)) {
            fill_emulated_portcaps(caps);
        } else {
            return E_NOINTERFACE;
        }
        auto *port = new (std::nothrow) DirectMusicPortObj(caps, std::move(clk), this);
        if (!port) return E_OUTOFMEMORY;
        HRESULT hr = port->init(pPortParams);
        if (hr < 0) {
            port->Release();
            return hr;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppPort), static_cast<IDirectMusicPort_ *>(port))) {
            port->Release();
            return E_POINTER;
        }
        return hr;
    }

    HRESULT WINAPI TT_NOSP EnumMasterClock(DWORD dwIndex, DMUS_CLOCKINFO8_ *lpClockInfo) override
    {
        if (!lpClockInfo) return E_INVALIDARG;
        if (!tt_mem_readable(lpClockInfo, sizeof(DWORD))) return E_POINTER;
        DWORD sz = 0;
        if (!tt_probe_peek_copy(&sz, lpClockInfo, sizeof(DWORD))) return E_POINTER;
        if (sz < sizeof(DMUS_CLOCKINFO7_)) return E_INVALIDARG;
        size_t out_sz = sz >= sizeof(DMUS_CLOCKINFO8_) ? sizeof(DMUS_CLOCKINFO8_) : sizeof(DMUS_CLOCKINFO7_);
        if (!tt_mem_writable(lpClockInfo, out_sz)) return E_POINTER;
        if (dwIndex >= 2) return S_FALSE;
        DMUS_CLOCKINFO8_ ci = {};
        ci.dwSize = (DWORD)out_sz;
        ci.ctType = 0; /* DMUS_CLOCK_SYSTEM */
        ci.guidClock = (dwIndex == 0) ? GUID_SystemClock_ : GUID_DSoundClock_;
        std::u16string nm = tt_ascii_to_u16(dwIndex == 0 ? "System Clock" : "DirectSound Clock");
        for (size_t i = 0; i < nm.size(); i++) ci.wszDescription[i] = (WCHAR)nm[i];
        ci.dwFlags = 1; /* DMUS_CLOCKF_GLOBAL */
        return tt_probe_poke_copy(lpClockInfo, &ci, out_sz) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI TT_NOSP GetMasterClock(GUID *pguidClock, DMReferenceClock **ppReferenceClock) override
    {
        if (pguidClock && !tt_mem_writable(pguidClock, sizeof(GUID))) return E_POINTER;
        if (ppReferenceClock && !tt_probe_out_ptr((void **)ppReferenceClock)) return E_POINTER;
        ComRef<DMReferenceClock> clk;
        GUID cg = {};
        {
            tt::ScopedLock l(mtx_);
            cg = clock_guid_;
            clk = master_clock_;
        }
        if (ppReferenceClock && clk) {
            if (!tt::com_addref_safe(clk.get())) return E_POINTER;
            if (pguidClock && !tt_probe_poke_copy(pguidClock, &cg, sizeof(GUID))) {
                dm_callref_release(clk.get());
                return E_POINTER;
            }
            if (!put_guest(ppReferenceClock, clk.get())) { dm_callref_release(clk.get()); return E_POINTER; }
        } else if (pguidClock) {
            if (!tt_probe_poke_copy(pguidClock, &cg, sizeof(GUID))) return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP SetMasterClock(const GUID *rguidClock) override
    {
        GUID cg = {};
        if (!read_guid(rguidClock, cg)) return E_POINTER;
        if (!tt_guid_eq(cg, GUID_SystemClock_) && !tt_guid_eq(cg, GUID_DSoundClock_) && !tt_guid_eq(cg, GUID_NULL_))
            return E_INVALIDARG;
        tt::ScopedLock l(mtx_);
        clock_guid_ = tt_guid_eq(cg, GUID_DSoundClock_) ? GUID_DSoundClock_ : GUID_SystemClock_;
        return S_OK;
    }

    HRESULT WINAPI Activate(BOOL fEnable) override
    {
        tt::ScopedLock l(mtx_);
        active_ = (fEnable != FALSE);
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP GetDefaultPort(GUID *pguidPort) override
    {
        if (!pguidPort || !tt_mem_writable(pguidPort, sizeof(GUID))) return E_POINTER;
        return tt_probe_poke_copy(pguidPort, &CLSID_DirectMusicSynth_, sizeof(GUID)) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI SetDirectSound(void *pDirectSound, HWND hWnd) override
    {
        if (active_ports_.load(std::memory_order_acquire) > 0) return DMUS_E_DSOUND_ALREADY_SET_;
        DMUnknown *ds = (DMUnknown *)pDirectSound;
        if (ds && !tt_probe_com_slots(ds, { 0 })) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        ComRef<DMUnknown> next = ComRef<DMUnknown>::retain(ds);
        ComRef<DMUnknown> old;
        {
            tt::SysvScopedLock l(mtx_);
            old = std::move(dsound_);
            dsound_ = std::move(next);
            dsound_set_ = true;
            hwnd_ = hWnd;
        }
        return S_OK;
    }

    HRESULT WINAPI SetExternalMasterClock(DMReferenceClock *pClock) override
    {
        if (!tt_probe_com_slots(pClock, { 3 })) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        ComRef<DMReferenceClock> next = ComRef<DMReferenceClock>::retain(pClock);
        ComRef<DMReferenceClock> old;
        {
            tt::SysvScopedLock l(mtx_);
            old = std::move(master_clock_);
            master_clock_ = std::move(next);
        }
        return S_OK;
    }
};

DirectMusicPortObj::DirectMusicPortObj(const DMUS_PORTCAPS_ &caps, ComRef<DMReferenceClock> clk, DirectMusicObj *parent)
    : dl_tearoff_(this), thru_tearoff_(this), ks_tearoff_(this), parent_(parent), clock_(std::move(clk)), caps_(caps)
{
    if (parent_) {
        tt::SysvScopedLock l(g_dm_parent_mtx);
        if (!parent_->register_port_locked(this)) {
            parent_ = nullptr;
            reg_ok_ = false;
        }
    }
}

DirectMusicPortObj::~DirectMusicPortObj()
{
    pthread_mutex_destroy(&mtx_);
}

[[gnu::noinline, gnu::cold]] void DirectMusicPortObj::destroy(void *p)
{
    auto *self = static_cast<DirectMusicPortObj *>(p);
    if (!self || tt_unwind_ending) return;
    bool was_active = false;
    {
        tt::SysvScopedLock l(self->mtx_);
        was_active = self->active_;
        self->active_ = false;
    }
    {
        tt::SysvScopedLock pl(g_dm_parent_mtx);
        if (self->parent_) {
            if (was_active) self->parent_->adjust_active_ports(-1);
            self->parent_->unregister_port_locked(self);
            self->parent_ = nullptr;
        }
    }
    tt::UnwindUndo retry(self, destroy, false, true);
    while (!self->downloaded_buffers_.empty()) {
        auto it = self->downloaded_buffers_.begin();
        auto *n = it->second.detach();
        self->downloaded_buffers_.erase(it);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (n) n->release();
    }
    while (!self->downloaded_insts_.empty()) {
        auto it = self->downloaded_insts_.begin();
        auto *n = it->second.obj.detach();
        self->downloaded_insts_.erase(it);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (n) n->release();
    }
    if (auto *n = self->act_ds1_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
    if (auto *n = self->act_ds2_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
    if (auto *n = self->port_dsound_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
    if (auto *n = self->clock_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
    if (auto *sy = self->synth_) {
        self->synth_ = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        sy->Close();
        sy->Release();
    }
    retry.end();
    delete self;
}

HRESULT WINAPI DirectMusicPortObj::Activate(BOOL fActive)
{
    tt::SelfPin<DMUnknown> self_pin(this);
    bool want = (fActive != FALSE);
    tt::ComBoxPin<DMUnknown> drop1, drop2, hold_src, r1;
    int add_refs = 0;
    {
        tt::SysvScopedLock pl(g_dm_parent_mtx);
        tt::SysvScopedLock l(mtx_);
        if (active_ == want) return S_FALSE;
        active_ = want;
        if (want) {
            if (parent_) parent_->adjust_active_ports(1);
            if (port_ds_set_) {
                hold_src.set(ComRef<DMUnknown>(port_dsound_));
                add_refs = 1;
            } else if (parent_) {
                hold_src.set(parent_->get_dsound_ref());
                add_refs = 2;
            }
        } else {
            if (parent_) parent_->adjust_active_ports(-1);
            drop1.set(std::move(act_ds1_));
            drop2.set(std::move(act_ds2_));
        }
    }
    if (add_refs > 0 && hold_src) {
        r1.set(ComRef<DMUnknown>::retain(hold_src.get()));
        ComRef<DMUnknown> r2 = (add_refs > 1) ? ComRef<DMUnknown>::retain(hold_src.get()) : ComRef<DMUnknown>{};
        tt::SysvScopedLock l(mtx_);
        if (active_) {
            drop1.set(std::move(act_ds1_));
            drop2.set(std::move(act_ds2_));
            act_ds1_ = r1.take();
            act_ds2_ = std::move(r2);
        } else {
            drop1.set(r1.take());
            drop2.set(std::move(r2));
        }
    }
    if (synth_) {
        HRESULT hr = synth_->Activate(fActive);
        if (hr == DMUS_E_NOSYNTHSINK_) return S_OK;
        return hr;
    }
    return S_OK;
}

HRESULT WINAPI DirectMusicPortObj::SetDirectSound(void *pDirectSound, void *)
{
    DMUnknown *ds = (DMUnknown *)pDirectSound;
    if (ds && !tt_probe_com_slots(ds, { 0 })) return E_POINTER;
    tt::SelfPin<DMUnknown> self_pin(this);
    tt::ComBoxPin<DMUnknown> next(ComRef<DMUnknown>::retain(ds));
    tt::ComBoxPin<DMUnknown> next_parent(ComRef<DMUnknown>::retain(ds));
    ComRef<DMUnknown> old_parent;
    {
        tt::SysvScopedLock pl(g_dm_parent_mtx);
        tt::SysvScopedLock l(mtx_);
        if (!port_ds_set_) {
            port_ds_set_ = true;
            ComRef<DMUnknown> old_ds = std::move(port_dsound_);
            port_dsound_ = next.take();
            next.set(std::move(old_ds));
        } else {
            if (parent_)
                (void)parent_->replace_dsound_from_port(next_parent.take(), old_parent);
            ComRef<DMUnknown> old_ds = std::move(port_dsound_);
            port_dsound_ = next.take();
            next.set(std::move(old_ds));
        }
    }
    return S_OK;
}

/* ================================================================== Generic & Typed Tracks */

enum class DmTrackKind {
    Lyrics, Marker, ParamControl, SegTrigger, Seq, SysEx, Tempo, TimeSig, Wave,
    Band, ChordMap, SignPost, Style, Chord, Command, MelodyFormulation, Motif, Mute, Script, Pattern
};

static const GUID &track_clsid_for(DmTrackKind k)
{
    switch (k) {
    case DmTrackKind::Lyrics:            return CLSID_DirectMusicLyricsTrack_;
    case DmTrackKind::Marker:            return CLSID_DirectMusicMarkerTrack_;
    case DmTrackKind::ParamControl:      return CLSID_DirectMusicParamControlTrack_;
    case DmTrackKind::SegTrigger:        return CLSID_DirectMusicSegTriggerTrack_;
    case DmTrackKind::Seq:               return CLSID_DirectMusicSeqTrack_;
    case DmTrackKind::SysEx:             return CLSID_DirectMusicSysExTrack_;
    case DmTrackKind::Tempo:             return CLSID_DirectMusicTempoTrack_;
    case DmTrackKind::TimeSig:           return CLSID_DirectMusicTimeSigTrack_;
    case DmTrackKind::Wave:              return CLSID_DirectMusicWaveTrack_;
    case DmTrackKind::Band:              return CLSID_DirectMusicBandTrack_;
    case DmTrackKind::ChordMap:          return CLSID_DirectMusicChordMapTrack_;
    case DmTrackKind::SignPost:          return CLSID_DirectMusicSignPostTrack_;
    case DmTrackKind::Style:             return CLSID_DirectMusicStyleTrack_;
    case DmTrackKind::Chord:             return CLSID_DirectMusicChordTrack_;
    case DmTrackKind::Command:           return CLSID_DirectMusicCommandTrack_;
    case DmTrackKind::MelodyFormulation: return CLSID_DirectMusicMelodyFormulationTrack_;
    case DmTrackKind::Motif:             return CLSID_DirectMusicMotifTrack_;
    case DmTrackKind::Mute:              return CLSID_DirectMusicMuteTrack_;
    case DmTrackKind::Script:            return CLSID_DirectMusicScriptTrack_;
    case DmTrackKind::Pattern:           return CLSID_DirectMusicAuditionTrack_;
    }
    return CLSID_DirectMusicSeqTrack_;
}

struct DMUS_BAND_PARAM_ {
    MUSIC_TIME_ mtTimePhysical;
    IDirectMusicBand_ *pBand;
};
static_assert(sizeof(DMUS_BAND_PARAM_) == (TT_64 ? 16 : 8));

struct MidiSegEvent {
    enum Kind : uint8_t { Patch = 0, Note = 1, Midi = 2 } kind = Midi;
    MUSIC_TIME_ mt = 0;
    MUSIC_TIME_ dur = 0;
    DWORD pchannel = 0;
    BYTE status = 0;
    BYTE b1 = 0;
    BYTE b2 = 0;
    BYTE msb = 0;
    BYTE lsb = 0;
};

struct DMUS_IO_SEQ_ITEM_ {
    MUSIC_TIME_ mtTime;
    MUSIC_TIME_ mtDuration;
    DWORD dwPChannel;
    int16_t nOffset;
    BYTE bStatus;
    BYTE bByte1;
    BYTE bByte2;
    BYTE pad;
};
static_assert(sizeof(DMUS_IO_SEQ_ITEM_) == 20, "DMUS_IO_SEQ_ITEM ABI");

class DirectMusicTrackObj;
static pthread_mutex_t g_dm_track_mu = PTHREAD_MUTEX_INITIALIZER;
static std::map<IDirectMusicTrack8_ *, DirectMusicTrackObj *> g_dm_tracks;

class DirectMusicTrackObj final : public DMComBase<DirectMusicTrackObj, IDirectMusicTrack8_> {
    DmTrackKind kind_;
    DmObjectCore core_;
    DmPersistTearOff persist_;
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    double tempo_ = 120.0;
    MUSIC_TIME_ tempo_mt_ = 0;
    bool has_tempo_event_ = false;
    DMUS_TIMESIGNATURE_ timesig_ = { 0, 4, 4, 4 };
    bool auto_download_ = false;
    std::vector<GUID> notif_types_;
    struct BandEntry {
        MUSIC_TIME_ mtTime;
        MUSIC_TIME_ mtPhysical;
        ComRef<IDirectMusicBand_> band;
    };
    std::vector<BandEntry> bands_;
    ComRef<IDirectMusicChordMap_> chordmap_;
    std::vector<MidiSegEvent> seq_events_;

    static void on_track_loaded(void *ctx, DmBytesView bytes)
    {
        auto *self = static_cast<DirectMusicTrackObj *>(ctx);
        if (self->kind_ == DmTrackKind::Band) {
            std::vector<MidiSegEvent> evs;
            auto parse_band_inst = [&](size_t pos, size_t end, MUSIC_TIME_ mt, std::vector<MidiSegEvent> &band_evs) {
                while (pos + 8 <= end) {
                    uint32_t csz = 0;
                    memcpy(&csz, bytes.data() + pos + 4, 4);
                    size_t data = pos + 8;
                    if (csz > end - data) csz = (uint32_t)(end - data);
                    if (memcmp(bytes.data() + pos, "LIST", 4) == 0 && csz >= 4 && memcmp(bytes.data() + data, "lbil", 4) == 0) {
                        size_t p2 = data + 4, e2 = data + csz;
                        while (p2 + 8 <= e2) {
                            uint32_t s2 = 0;
                            memcpy(&s2, bytes.data() + p2 + 4, 4);
                            size_t d2 = p2 + 8;
                            if (s2 > e2 - d2) s2 = (uint32_t)(e2 - d2);
                            if (memcmp(bytes.data() + p2, "LIST", 4) == 0 && s2 >= 4 && memcmp(bytes.data() + d2, "lbin", 4) == 0) {
                                size_t p3 = d2 + 4, e3 = d2 + s2;
                                while (p3 + 8 <= e3) {
                                    uint32_t s3 = 0;
                                    memcpy(&s3, bytes.data() + p3 + 4, 4);
                                    size_t d3 = p3 + 8;
                                    if (s3 > e3 - d3) s3 = (uint32_t)(e3 - d3);
                                    if (memcmp(bytes.data() + p3, "bins", 4) == 0 && s3 >= 32) {
                                        DWORD dwPatch = 0, dwPChannel = 0, dwFlags = 0;
                                        memcpy(&dwPatch, bytes.data() + d3 + 0, 4);
                                        memcpy(&dwPChannel, bytes.data() + d3 + 24, 4);
                                        memcpy(&dwFlags, bytes.data() + d3 + 28, 4);
                                        if (dwFlags & 0x1u /* DMUS_IO_INST_PATCH */) {
                                            MidiSegEvent ev;
                                            ev.kind = MidiSegEvent::Patch;
                                            ev.mt = mt;
                                            ev.pchannel = dwPChannel;
                                            ev.b1 = (BYTE)(dwPatch & 0x7Fu);
                                            if (dwFlags & 0x2u /* DMUS_IO_INST_BANKSELECT */) {
                                                ev.msb = (BYTE)((dwPatch >> 16) & 0x7Fu);
                                                ev.lsb = (BYTE)((dwPatch >> 8) & 0x7Fu);
                                            }
                                            band_evs.push_back(ev);
                                        }
                                    }
                                    size_t st3 = 8 + (size_t)s3 + (s3 & 1u);
                                    if (st3 > e3 - p3) break;
                                    p3 += st3;
                                }
                            }
                            size_t st2 = 8 + (size_t)s2 + (s2 & 1u);
                            if (st2 > e2 - p2) break;
                            p2 += st2;
                        }
                    }
                    size_t st = 8 + (size_t)csz + (csz & 1u);
                    if (st > end - pos) break;
                    pos += st;
                }
            };
            auto parse_lbdl = [&](size_t pos, size_t end) {
                while (pos + 8 <= end) {
                    uint32_t csz = 0;
                    memcpy(&csz, bytes.data() + pos + 4, 4);
                    size_t data = pos + 8;
                    if (csz > end - data) csz = (uint32_t)(end - data);
                    if (memcmp(bytes.data() + pos, "LIST", 4) == 0 && csz >= 4 && memcmp(bytes.data() + data, "lbnd", 4) == 0) {
                        MUSIC_TIME_ bmt = 0;
                        std::vector<MidiSegEvent> band_evs;
                        size_t p2 = data + 4, e2 = data + csz;
                        while (p2 + 8 <= e2) {
                            uint32_t s2 = 0;
                            memcpy(&s2, bytes.data() + p2 + 4, 4);
                            size_t d2 = p2 + 8;
                            if (s2 > e2 - d2) s2 = (uint32_t)(e2 - d2);
                            if ((memcmp(bytes.data() + p2, "bdih", 4) == 0 || memcmp(bytes.data() + p2, "bd2h", 4) == 0) && s2 >= 4) {
                                memcpy(&bmt, bytes.data() + d2, 4);
                            } else if (memcmp(bytes.data() + p2, "RIFF", 4) == 0 && s2 >= 4 && memcmp(bytes.data() + d2, "DMBD", 4) == 0) {
                                parse_band_inst(d2 + 4, d2 + s2, bmt, band_evs);
                            }
                            size_t st2 = 8 + (size_t)s2 + (s2 & 1u);
                            if (st2 > e2 - p2) break;
                            p2 += st2;
                        }
                        for (auto it = band_evs.rbegin(); it != band_evs.rend(); ++it) {
                            it->mt = bmt;
                            evs.push_back(*it);
                        }
                    }
                    size_t st = 8 + (size_t)csz + (csz & 1u);
                    if (st > end - pos) break;
                    pos += st;
                }
            };
            if (bytes.size() >= 12 && memcmp(bytes.data(), "RIFF", 4) == 0 && memcmp(bytes.data() + 8, "DMBT", 4) == 0) {
                size_t pos = 12, end = bytes.size();
                while (pos + 8 <= end) {
                    uint32_t csz = 0;
                    memcpy(&csz, bytes.data() + pos + 4, 4);
                    size_t data = pos + 8;
                    if (csz > end - data) csz = (uint32_t)(end - data);
                    if (memcmp(bytes.data() + pos, "LIST", 4) == 0 && csz >= 4 && memcmp(bytes.data() + data, "lbdl", 4) == 0)
                        parse_lbdl(data + 4, data + csz);
                    size_t st = 8 + (size_t)csz + (csz & 1u);
                    if (st > end - pos) break;
                    pos += st;
                }
            }
            tt::SysvScopedLock l(self->mtx_);
            self->seq_events_.swap(evs);
            return;
        }
        if (self->kind_ != DmTrackKind::Seq) return;
        std::vector<MidiSegEvent> evs;
        auto parse_chunks = [&](size_t pos, size_t end) {
            while (pos + 8 <= end) {
                uint32_t csz = 0;
                memcpy(&csz, bytes.data() + pos + 4, 4);
                size_t data = pos + 8;
                if (csz > end - data) csz = (uint32_t)(end - data);
                if (memcmp(bytes.data() + pos, "evtl", 4) == 0 && csz >= 4) {
                    uint32_t item_sz = 0;
                    memcpy(&item_sz, bytes.data() + data, 4);
                    if (item_sz >= 17 && item_sz <= csz - 4) {
                        size_t cnt = (csz - 4) / item_sz;
                        size_t need = 0;
                        if (cnt && tt::checked_add(evs.size(), cnt, &need) &&
                            tt::try_vec_grow(evs, need)) {
                            for (size_t off = 4; item_sz <= csz - off; off += item_sz) {
                                DMUS_IO_SEQ_ITEM_ it = {};
                                memcpy(&it, bytes.data() + data + off, item_sz < sizeof(it) ? item_sz : sizeof(it));
                                MidiSegEvent ev;
                                BYTE hi = it.bStatus & 0xF0u;
                                ev.mt = it.mtTime;
                                ev.pchannel = it.dwPChannel;
                                ev.status = it.bStatus;
                                ev.b1 = it.bByte1;
                                ev.b2 = it.bByte2;
                                if (hi == 0x90u) { ev.kind = MidiSegEvent::Note; ev.dur = it.mtDuration; }
                                else if (hi == 0xC0u) { ev.kind = MidiSegEvent::Patch; }
                                else { ev.kind = MidiSegEvent::Midi; }
                                evs.push_back(ev);
                            }
                        }
                    }
                }
                size_t step = 8 + (size_t)csz + (csz & 1u);
                if (step > end - pos) break;
                pos += step;
            }
        };
        if (bytes.size() >= 8 && memcmp(bytes.data(), "seqt", 4) == 0) {
            uint32_t sz = 0;
            memcpy(&sz, bytes.data() + 4, 4);
            size_t end = (sz <= bytes.size() - 8) ? (8 + (size_t)sz) : bytes.size();
            parse_chunks(8, end);
        } else {
            parse_chunks(0, bytes.size());
        }
        tt::SysvScopedLock l(self->mtx_);
        self->seq_events_.swap(evs);
    }

    bool param_supported(const GUID &g) const
    {
        switch (kind_) {
        case DmTrackKind::Tempo:
            return tt_guid_eq(g, GUID_TempoParam_) || tt_guid_eq(g, GUID_EnableTempo_) || tt_guid_eq(g, GUID_DisableTempo_);
        case DmTrackKind::TimeSig:
            return tt_guid_eq(g, GUID_TimeSignature_) || tt_guid_eq(g, GUID_EnableTimeSig_) || tt_guid_eq(g, GUID_DisableTimeSig_);
        case DmTrackKind::Band:
            return tt_guid_eq(g, GUID_BandParam_) || tt_guid_eq(g, GUID_IDirectMusicBand_) ||
                   tt_guid_eq(g, GUID_Download_) || tt_guid_eq(g, GUID_Unload_) ||
                   tt_guid_eq(g, GUID_DownloadToAudioPath_) || tt_guid_eq(g, GUID_UnloadFromAudioPath_) ||
                   tt_guid_eq(g, GUID_Enable_Auto_Download_) || tt_guid_eq(g, GUID_Disable_Auto_Download_) ||
                   tt_guid_eq(g, GUID_Clear_All_Bands_) || tt_guid_eq(g, GUID_ConnectToDLSCollection_) ||
                   tt_guid_eq(g, GUID_StandardMIDIFile_);
        case DmTrackKind::Marker:
            return tt_guid_eq(g, GUID_Play_Marker_) || tt_guid_eq(g, GUID_Valid_Start_Time_);
        case DmTrackKind::SegTrigger:
            return true;
        case DmTrackKind::Wave:
            return tt_guid_eq(g, GUID_Download_) || tt_guid_eq(g, GUID_Unload_) ||
                   tt_guid_eq(g, GUID_DownloadToAudioPath_) || tt_guid_eq(g, GUID_UnloadFromAudioPath_) ||
                   tt_guid_eq(g, GUID_Enable_Auto_Download_) || tt_guid_eq(g, GUID_Disable_Auto_Download_);
        case DmTrackKind::Style:
            return tt_guid_eq(g, GUID_IDirectMusicStyle_) || tt_guid_eq(g, GUID_DisableTimeSig_) ||
                   tt_guid_eq(g, GUID_EnableTimeSig_) || tt_guid_eq(g, GUID_SeedVariations_) ||
                   tt_guid_eq(g, GUID_TimeSignature_);
        case DmTrackKind::ChordMap:
            return tt_guid_eq(g, GUID_IDirectMusicChordMap_);
        case DmTrackKind::Chord:
            return tt_guid_eq(g, GUID_ChordParam_) || tt_guid_eq(g, GUID_RhythmParam_);
        case DmTrackKind::Command:
            return tt_guid_eq(g, GUID_CommandParam_) || tt_guid_eq(g, GUID_CommandParam2_) ||
                   tt_guid_eq(g, GUID_CommandParamNext_);
        case DmTrackKind::Motif:
            return tt_guid_eq(g, GUID_DisableTimeSig_) || tt_guid_eq(g, GUID_EnableTimeSig_) ||
                   tt_guid_eq(g, GUID_SeedVariations_) || tt_guid_eq(g, GUID_Valid_Start_Time_);
        case DmTrackKind::Mute:
            return tt_guid_eq(g, GUID_MuteParam_);
        default:
            return false;
        }
    }

    static bool track_unimpl_save(DmTrackKind k)
    {
        return k == DmTrackKind::Script || k == DmTrackKind::Band || k == DmTrackKind::ChordMap ||
               k == DmTrackKind::Motif || k == DmTrackKind::Style ||
               k == DmTrackKind::Lyrics || k == DmTrackKind::Marker || k == DmTrackKind::ParamControl ||
               k == DmTrackKind::SegTrigger || k == DmTrackKind::Seq || k == DmTrackKind::SysEx ||
               k == DmTrackKind::Tempo || k == DmTrackKind::TimeSig || k == DmTrackKind::Wave;
    }

public:
    explicit DirectMusicTrackObj(DmTrackKind k)
        : kind_(k), core_(track_clsid_for(k)),
          persist_(this, &core_, &on_track_loaded, this, track_unimpl_save(k), false, true)
    {
        tt::SysvScopedLock l(g_dm_track_mu);
        if (dm_map_can_insert(g_dm_tracks))
            g_dm_tracks[static_cast<IDirectMusicTrack8_ *>(this)] = this;
    }
    ~DirectMusicTrackObj()
    {
        {
            tt::SysvScopedLock l(g_dm_track_mu);
            g_dm_tracks.erase(static_cast<IDirectMusicTrack8_ *>(this));
        }
        std::vector<BandEntry> old;
        ComRef<IDirectMusicChordMap_> old_cm;
        { tt::SysvScopedLock l(mtx_); old.swap(bands_); old_cm = std::move(chordmap_); }
        pthread_mutex_destroy(&mtx_);
    }
    static void append_seq_events(IDirectMusicTrack8_ *trk, std::vector<MidiSegEvent> &out)
    {
        tt::SysvScopedLock gl(g_dm_track_mu);
        auto it = g_dm_tracks.find(trk);
        if (it == g_dm_tracks.end()) return;
        tt::SysvScopedLock sl(it->second->mtx_);
        size_t want = 0;
        if (!tt::checked_add(out.size(), it->second->seq_events_.size(), &want) ||
            !tt::try_vec_grow(out, want))
            return;
        out.insert(out.end(), it->second->seq_events_.begin(), it->second->seq_events_.end());
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        bool has_dmt8 = (kind_ != DmTrackKind::Marker && kind_ != DmTrackKind::TimeSig);
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicTrack_) ||
            (has_dmt8 && tt_guid_eq(iid, IID_IDirectMusicTrack8_)) ||
            (kind_ == DmTrackKind::Band && tt_guid_eq(iid, IID_IDirectMusicBandTrackPrivate_))) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicTrack8_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IPersistStream_) || tt_guid_eq(iid, IID_IPersist_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMPersistStream *>(&persist_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Init(IDirectMusicSegment8_ *pSegment) override
    {
        if (kind_ == DmTrackKind::ChordMap || kind_ == DmTrackKind::SignPost) return S_OK;
        if (!pSegment || !tt_mem_readable(pSegment, sizeof(void *))) return E_POINTER;
        return S_OK;
    }
    struct DmTrackPlayState { DWORD virtual_track_id; DWORD flags; };
    DmTrackPlayState play_state_{};
    HRESULT WINAPI InitPlay(IDirectMusicSegmentState8_ *pSegSt, IDirectMusicPerformance8_ *pPerf, void **ppStateData, DWORD dwVirtualTrackID, DWORD dwFlags) override
    {
        if (kind_ == DmTrackKind::ChordMap || kind_ == DmTrackKind::Mute) {
            if (ppStateData) {
                if (!tt_probe_out_ptr(ppStateData)) return E_POINTER;
                if (!tt::com_poke_ptr_ms(ppStateData, &play_state_)) return E_POINTER;
            }
            return S_OK;
        }
        if (!pSegSt || !pPerf) return E_POINTER;
        if (!tt_probe_out_ptr(ppStateData)) return E_POINTER;
        {
            tt::ScopedLock l(mtx_);
            play_state_ = { dwVirtualTrackID, dwFlags };
        }
        return tt::com_poke_ptr_ms(ppStateData, &play_state_) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI EndPlay(void *pStateData) override
    {
        if (kind_ == DmTrackKind::Script && !pStateData) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Play(void *pStateData, MUSIC_TIME_, MUSIC_TIME_, MUSIC_TIME_, DWORD, IDirectMusicPerformance8_ *, IDirectMusicSegmentState8_ *, DWORD) override
    {
        if (kind_ == DmTrackKind::Script && !pStateData) return E_POINTER;
        if (kind_ == DmTrackKind::Band) return DMUS_S_END_;
        return S_OK;
    }

    void set_tempo_event(MUSIC_TIME_ mt, double bpm)
    {
        tt::SysvScopedLock l(mtx_);
        tempo_mt_ = mt;
        tempo_ = bpm;
        has_tempo_event_ = true;
    }

    HRESULT WINAPI GetParam(const GUID *rguidType, MUSIC_TIME_ mtTime, MUSIC_TIME_ *pmtNext, void *pParam) override
    {
        if (kind_ == DmTrackKind::SignPost || kind_ == DmTrackKind::Seq || kind_ == DmTrackKind::SysEx) return E_NOTIMPL;
        if (kind_ == DmTrackKind::Script) return DMUS_E_GET_UNSUPPORTED_;
        GUID g = {};
        if (!read_guid(rguidType, g)) return E_POINTER;
        if (pmtNext && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pmtNext), 0u))
            return E_POINTER;
        if (kind_ == DmTrackKind::SegTrigger || kind_ == DmTrackKind::Wave) return DMUS_E_GET_UNSUPPORTED_;
        if (!param_supported(g))
            return (kind_ == DmTrackKind::Mute) ? DMUS_E_TYPE_UNSUPPORTED_ : DMUS_E_GET_UNSUPPORTED_;
        if (tt_guid_eq(g, GUID_TempoParam_)) {
            if (!pParam || !tt_mem_writable(pParam, sizeof(DMUS_TEMPO_PARAM_))) return E_POINTER;
            DMUS_TEMPO_PARAM_ tp = {};
            MUSIC_TIME_ next_t = 0;
            {
                tt::SysvScopedLock l(mtx_);
                tp.dblTempo = tempo_;
                if (has_tempo_event_) {
                    tp.mtTime = tempo_mt_ - mtTime;
                    next_t = (mtTime <= tempo_mt_) ? (tempo_mt_ - mtTime) : 0;
                }
            }
            if (!tt_probe_poke_copy(pParam, &tp, sizeof(tp))) return E_POINTER;
            if (pmtNext && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pmtNext), static_cast<uint32_t>(next_t))) return E_POINTER;
            return S_OK;
        }
        if (tt_guid_eq(g, GUID_TimeSignature_) && kind_ == DmTrackKind::TimeSig) {
            if (!pParam || !tt_mem_writable(pParam, sizeof(DMUS_TIMESIGNATURE_))) return E_POINTER;
            DMUS_TIMESIGNATURE_ ts = {};
            { tt::SysvScopedLock l(mtx_); ts = timesig_; }
            return tt_probe_poke_copy(pParam, &ts, sizeof(ts)) ? S_OK : E_POINTER;
        }
        if (tt_guid_eq(g, GUID_IDirectMusicChordMap_) && kind_ == DmTrackKind::ChordMap) {
            if (!pParam || !tt_mem_writable(pParam, sizeof(IDirectMusicChordMap_ *))) return E_POINTER;
            ComRef<IDirectMusicChordMap_> cm;
            { tt::SysvScopedLock l(mtx_); cm = chordmap_; }
            if (!cm) {
                if (!tt::com_clear(reinterpret_cast<void **>(pParam))) return E_POINTER;
                return DMUS_E_NOT_FOUND_;
            }
            if (!tt::com_addref_safe(cm.get())) return E_POINTER;
            IDirectMusicChordMap_ *raw = cm.get();
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pParam), raw)) { dm_guest_release(raw); return E_POINTER; }
            return S_OK;
        }
        if (tt_guid_eq(g, GUID_BandParam_)) {
            if (!pParam || !tt_mem_writable(pParam, sizeof(DMUS_BAND_PARAM_)))
                return E_POINTER;
            ComRef<IDirectMusicBand_> found;
            MUSIC_TIME_ phys = 0, next = 0;
            {
                tt::SysvScopedLock l(mtx_);
                if (!bands_.empty()) {
                    /* Windows dmband quirk (verified in Wine dmband.c:296-335, no todo_wine):
                     * querying before the first band returns bands_[0] with *pmtNext == 0, and
                     * *pmtNext is the absolute timestamp bands_[idx + 1].mtTime (not a delta). */
                    size_t idx = 0;
                    for (size_t i = 0; i < bands_.size(); i++) {
                        if (bands_[i].mtTime <= mtTime) idx = i;
                        else break;
                    }
                    found = bands_[idx].band;
                    phys = bands_[idx].mtPhysical;
                    if (idx + 1 < bands_.size()) next = bands_[idx + 1].mtTime;
                }
            }
            if (!found) {
                DMUS_BAND_PARAM_ empty = {};
                if (!tt_probe_poke_copy(pParam, &empty, sizeof(empty))) return E_POINTER;
                return DMUS_E_NOT_FOUND_;
            }
            if (pmtNext && !put_guest(pmtNext, next)) return E_POINTER;
            if (!tt::com_addref_safe(found.get())) {
                if (pmtNext) (void)put_guest(pmtNext, (MUSIC_TIME_)0);
                return E_POINTER;
            }
            DMUS_BAND_PARAM_ bp = { phys, found.get() };
            if (!tt_probe_poke_copy(pParam, &bp, sizeof(bp))) {
                dm_guest_release(found.get());
                if (pmtNext) (void)put_guest(pmtNext, (MUSIC_TIME_)0);
                return E_POINTER;
            }
            return S_OK;
        }
        return DMUS_E_GET_UNSUPPORTED_;
    }

    HRESULT WINAPI SetParam(const GUID *rguidType, MUSIC_TIME_ mtTime, void *pParam) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        if (kind_ == DmTrackKind::SignPost || kind_ == DmTrackKind::Seq || kind_ == DmTrackKind::SysEx) return E_NOTIMPL;
        GUID g = {};
        if (!read_guid(rguidType, g)) return E_POINTER;
        if (kind_ == DmTrackKind::SegTrigger) return S_OK;
        if (!param_supported(g))
            return (kind_ == DmTrackKind::Band || kind_ == DmTrackKind::Mute || kind_ == DmTrackKind::Wave)
                       ? DMUS_E_TYPE_UNSUPPORTED_ : DMUS_E_SET_UNSUPPORTED_;
        if ((kind_ == DmTrackKind::Chord && tt_guid_eq(g, GUID_RhythmParam_)) ||
            (kind_ == DmTrackKind::Command && tt_guid_eq(g, GUID_CommandParam2_)) ||
            (kind_ == DmTrackKind::Motif && tt_guid_eq(g, GUID_Valid_Start_Time_)) ||
            ((kind_ == DmTrackKind::Style || kind_ == DmTrackKind::TimeSig) && tt_guid_eq(g, GUID_TimeSignature_)) ||
            kind_ == DmTrackKind::Marker)
            return DMUS_E_SET_UNSUPPORTED_;
        if (tt_guid_eq(g, GUID_TempoParam_)) {
            if (!pParam || !tt_mem_readable(pParam, sizeof(DMUS_TEMPO_PARAM_))) return E_POINTER;
            DMUS_TEMPO_PARAM_ tp = {};
            if (!tt_probe_peek_copy(&tp, pParam, sizeof(tp))) return E_POINTER;
            if (tp.dblTempo >= 1.0 && tp.dblTempo <= 1000.0) {
                tt::SysvScopedLock l(mtx_);
                tempo_ = tp.dblTempo;
            }
            return S_OK;
        }
        if (tt_guid_eq(g, GUID_IDirectMusicChordMap_) && kind_ == DmTrackKind::ChordMap) {
            if (!tt_probe_com_iface(pParam, 3, true)) return E_POINTER;
            ComRef<IDirectMusicChordMap_> next = ComRef<IDirectMusicChordMap_>::retain((IDirectMusicChordMap_ *)pParam);
            ComRef<IDirectMusicChordMap_> old;
            { tt::SysvScopedLock l(mtx_); old = std::move(chordmap_); chordmap_ = std::move(next); }
            return S_OK;
        }
        if (tt_guid_eq(g, GUID_BandParam_)) {
            if (!pParam || !tt_mem_readable(pParam, sizeof(DMUS_BAND_PARAM_))) return E_POINTER;
            DMUS_BAND_PARAM_ bp = {};
            if (!tt_probe_peek_copy(&bp, pParam, sizeof(bp))) return E_POINTER;
            if (!tt_probe_com_iface(bp.pBand, 3, true)) return E_POINTER;
            ComRef<IDirectMusicBand_> ref = ComRef<IDirectMusicBand_>::retain(bp.pBand);
            tt::SysvScopedLock l(mtx_);
            if (!tt::try_vec_grow(bands_, bands_.size() + 1)) return E_OUTOFMEMORY;
            auto pos = bands_.begin();
            while (pos != bands_.end() && pos->mtTime <= mtTime) ++pos;
            bands_.insert(pos, { mtTime, bp.mtTimePhysical, std::move(ref) });
            return S_OK;
        }
        if (tt_guid_eq(g, GUID_IDirectMusicBand_)) {
            if (!tt_probe_com_iface(pParam, 3, true)) return E_POINTER;
            IDirectMusicBand_ *b = (IDirectMusicBand_ *)pParam;
            ComRef<IDirectMusicBand_> ref = ComRef<IDirectMusicBand_>::retain(b);
            tt::SysvScopedLock l(mtx_);
            if (!tt::try_vec_grow(bands_, bands_.size() + 1)) return E_OUTOFMEMORY;
            auto pos = bands_.begin();
            while (pos != bands_.end() && pos->mtTime <= mtTime) ++pos;
            bands_.insert(pos, { mtTime, mtTime, std::move(ref) });
            return S_OK;
        }
        if (tt_guid_eq(g, GUID_Clear_All_Bands_)) {
            std::vector<BandEntry> old;
            { tt::SysvScopedLock l(mtx_); old.swap(bands_); }
            return S_OK;
        }
        if (tt_guid_eq(g, GUID_Enable_Auto_Download_))  { tt::SysvScopedLock l(mtx_); auto_download_ = true;  return S_OK; }
        if (tt_guid_eq(g, GUID_Disable_Auto_Download_)) { tt::SysvScopedLock l(mtx_); auto_download_ = false; return S_OK; }
        return S_OK;
    }

    HRESULT WINAPI IsParamSupported(const GUID *rguidType) override
    {
        if (kind_ == DmTrackKind::SignPost || kind_ == DmTrackKind::Seq || kind_ == DmTrackKind::SysEx) return E_NOTIMPL;
        GUID g = {};
        if (!read_guid(rguidType, g)) return E_POINTER;
        return param_supported(g) ? S_OK : DMUS_E_TYPE_UNSUPPORTED_;
    }

    HRESULT WINAPI AddNotificationType(const GUID *rguid) override
    {
        if (kind_ == DmTrackKind::Script || kind_ == DmTrackKind::Band ||
            kind_ == DmTrackKind::ChordMap || kind_ == DmTrackKind::Mute ||
            kind_ == DmTrackKind::Lyrics || kind_ == DmTrackKind::ParamControl ||
            kind_ == DmTrackKind::SegTrigger || kind_ == DmTrackKind::Seq ||
            kind_ == DmTrackKind::SysEx || kind_ == DmTrackKind::Tempo ||
            kind_ == DmTrackKind::Wave)
            return E_NOTIMPL;
        GUID g = {};
        if (!read_guid(rguid, g)) return E_POINTER;
        tt::SysvScopedLock l(mtx_);
        for (const auto &x : notif_types_) if (tt_guid_eq(x, g)) return S_FALSE;
        if (!tt::try_vec_grow(notif_types_, notif_types_.size() + 1)) return E_OUTOFMEMORY;
        notif_types_.push_back(g);
        return S_OK;
    }

    HRESULT WINAPI RemoveNotificationType(const GUID *rguid) override
    {
        if (kind_ == DmTrackKind::Script || kind_ == DmTrackKind::Band ||
            kind_ == DmTrackKind::ChordMap || kind_ == DmTrackKind::Mute ||
            kind_ == DmTrackKind::Lyrics || kind_ == DmTrackKind::ParamControl ||
            kind_ == DmTrackKind::SegTrigger || kind_ == DmTrackKind::Seq ||
            kind_ == DmTrackKind::SysEx || kind_ == DmTrackKind::Tempo ||
            kind_ == DmTrackKind::Wave)
            return E_NOTIMPL;
        GUID g = {};
        if (!read_guid(rguid, g)) return E_POINTER;
        tt::SysvScopedLock l(mtx_);
        for (auto it = notif_types_.begin(); it != notif_types_.end(); ++it) {
            if (tt_guid_eq(*it, g)) { notif_types_.erase(it); return S_OK; }
        }
        return S_FALSE;
    }

    HRESULT WINAPI Clone(MUSIC_TIME_, MUSIC_TIME_, IDirectMusicTrack8_ **ppTrack) override
    {
        if (!tt_probe_out_ptr((void **)ppTrack)) return E_POINTER;
        auto *c = new (std::nothrow) DirectMusicTrackObj(kind_);
        if (!c) return E_OUTOFMEMORY;
        bool oom = false;
        {
            tt::SysvScopedLock l(mtx_);
            if ((!bands_.empty() && !tt::try_vec_grow(c->bands_, bands_.size())) ||
                (!seq_events_.empty() && !tt::try_vec_grow(c->seq_events_, seq_events_.size()))) {
                oom = true;
            } else {
                c->tempo_ = tempo_;
                c->timesig_ = timesig_;
                c->auto_download_ = auto_download_;
                c->bands_.assign(bands_.begin(), bands_.end());
                c->chordmap_ = chordmap_;
                c->seq_events_.assign(seq_events_.begin(), seq_events_.end());
            }
        }
        if (oom) { delete c; return E_OUTOFMEMORY; }
        return tt::com_publish_owned(ppTrack, static_cast<IDirectMusicTrack8_ *>(c), c);
    }

    HRESULT WINAPI PlayEx(void *pStateData, REFERENCE_TIME, REFERENCE_TIME, REFERENCE_TIME, DWORD, IDirectMusicPerformance8_ *, IDirectMusicSegmentState8_ *, DWORD) override
    {
        if (kind_ == DmTrackKind::Band) return DMUS_S_END_;
        if (!pStateData) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetParamEx(const GUID *rguidType, REFERENCE_TIME rtTime, REFERENCE_TIME *prtNext, void *pParam, void *, DWORD) override
    {
        if (kind_ == DmTrackKind::SignPost || kind_ == DmTrackKind::Seq || kind_ == DmTrackKind::SysEx) return E_NOTIMPL;
        if (prtNext && !tt_mem_writable(prtNext, sizeof(REFERENCE_TIME))) return E_POINTER;
        MUSIC_TIME_ mtNext = 0;
        HRESULT hr = GetParam(rguidType, (MUSIC_TIME_)(rtTime / 10000), prtNext ? &mtNext : nullptr, pParam);
        if (prtNext) {
            REFERENCE_TIME rt = (REFERENCE_TIME)mtNext * 10000;
            if (!tt_probe_poke_copy(prtNext, &rt, sizeof(rt))) return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI SetParamEx(const GUID *rguidType, REFERENCE_TIME rtTime, void *pParam, void *, DWORD) override
    {
        if (kind_ == DmTrackKind::SignPost || kind_ == DmTrackKind::Seq || kind_ == DmTrackKind::SysEx) return E_NOTIMPL;
        return SetParam(rguidType, (MUSIC_TIME_)(rtTime / 10000), pParam);
    }
    HRESULT WINAPI Compose(DMUnknown *, DWORD, IDirectMusicTrack8_ **ppResultTrack) override
    {
        if (kind_ != DmTrackKind::SignPost) return E_NOTIMPL;
        return Clone(0, 0, ppResultTrack);
    }
    HRESULT WINAPI Join(IDirectMusicTrack8_ *, MUSIC_TIME_, DMUnknown *, DWORD, IDirectMusicTrack8_ **ppResultTrack) override
    {
        if (kind_ == DmTrackKind::Band || kind_ == DmTrackKind::ChordMap || kind_ == DmTrackKind::SignPost ||
            kind_ == DmTrackKind::Chord || kind_ == DmTrackKind::Command || kind_ == DmTrackKind::Style ||
            kind_ == DmTrackKind::Tempo)
            return Clone(0, 0, ppResultTrack);
        return E_NOTIMPL;
    }
};

/* ================================================================== dmime.dll */

class DirectMusicGraphObj final : public DMComBase<DirectMusicGraphObj, IDirectMusicGraph_> {
    DmObjectCore core_;
    DmObjectTearOff dmobj_;
    DmPersistTearOff persist_;
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    struct ToolEntry { ComRef<IDirectMusicTool8_> tool; std::vector<DWORD> pchannels; };
    std::vector<ToolEntry> tools_;
public:
    DirectMusicGraphObj() : core_(CLSID_DirectMusicGraph_), dmobj_(this, &core_), persist_(this, &core_, nullptr, nullptr, true, false) {}
    ~DirectMusicGraphObj() { pthread_mutex_destroy(&mtx_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DirectMusicGraphObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->tools_.empty()) {
            auto *n = self->tools_.back().tool.detach();
            self->tools_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (n) n->release();
        }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(DirectMusicGraphObj *self) { destroy(self); }
    ULONG WINAPI Release() override
    {
        uint32_t r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (__builtin_expect(r == 0, 0)) destroy_ms(this);
        return r;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicGraph_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicGraph_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IDirectMusicObject_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicObject_ *>(&dmobj_), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IPersistStream_) || tt_guid_eq(iid, IID_IPersist_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMPersistStream *>(&persist_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI TT_NOSP StampPMsg(DMUS_PMSG_ *pPMSG) override
    {
        if (!pPMSG || !tt_mem_writable(pPMSG, sizeof(DMUS_PMSG_))) return E_POINTER;
        DMUS_PMSG_ snap = {};
        if (!tt_probe_peek_copy(&snap, pPMSG, sizeof(snap))) return E_POINTER;
        ComRef<IDirectMusicTool8_> next_tool;
        const void *cur = snap.pTool;   /* the program's memory: read without the lock */
        {
            tt::ScopedLock l(mtx_);
            if (!tools_.empty()) {
                if (!cur) {
                    next_tool = tools_[0].tool;
                } else {
                    for (size_t i = 0; i + 1 < tools_.size(); i++) {
                        if (tools_[i].tool.get() == cur) { next_tool = tools_[i + 1].tool; break; }
                    }
                }
            }
        }
        if (next_tool) {
            if (!tt::com_addref_safe(next_tool.get())) return E_POINTER;
            if (!snap.dwFlags && !tt::com_poke_u32_ms(&pPMSG->dwFlags, DMUS_PMSGF_TOOL_IMMEDIATE_)) {
                dm_guest_release(next_tool.get());
                return E_POINTER;
            }
        }
        bool set_graph = (next_tool && !snap.pGraph);
        if (set_graph) {
            AddRef();
            if (!tt::com_poke_ptr_ms(&pPMSG->pGraph, static_cast<IDirectMusicGraph_ *>(this))) {
                Release();
                dm_guest_release(next_tool.get());
                return E_POINTER;
            }
        }
        if (!tt::com_poke_ptr_ms(&pPMSG->pTool, next_tool.get())) {
            if (set_graph) {
                (void)tt::com_clear(&pPMSG->pGraph);
                Release();
            }
            if (next_tool) dm_guest_release(next_tool.get());
            return E_POINTER;
        }
        dm_guest_release((IDirectMusicTool8_ *)snap.pTool);
        return next_tool ? S_OK : DMUS_S_LAST_TOOL_;
    }

    HRESULT WINAPI InsertTool(IDirectMusicTool8_ *pTool, DWORD *pdwPChannels, DWORD cPChannels, LONG lIndex) override
    {
        if (!tt_probe_com_slots(pTool, { 3 })) return E_POINTER;
        std::vector<DWORD> pch;
        if (cPChannels > 0) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cPChannels, sizeof(DWORD), &bytes)) return E_INVALIDARG;
            if (!pdwPChannels || !tt_mem_readable(pdwPChannels, bytes)) return E_POINTER;
            if (!tt::try_alloc_probe(bytes)) return E_OUTOFMEMORY;
            pch.reserve(cPChannels);
            pch.resize(cPChannels);
            if (!tt_probe_peek_copy(pch.data(), pdwPChannels, bytes)) return E_POINTER;
        }
        tt::SelfPin<DMUnknown> self_pin(this);
        auto *node = tt::ComBoxNode<IDirectMusicTool8_>::retain(pTool);
        if (!node) return E_OUTOFMEMORY;
        ComRef<IDirectMusicTool8_> ref(node);
        node->pin();
        tt::UnwindUndo drop_node(node, [](void *p) { static_cast<tt::ComBoxNode<IDirectMusicTool8_> *>(p)->release(); });
        bool dup = false, oom = false;
        {
            tt::SysvScopedLock l(mtx_);
            for (const auto &te : tools_) {
                if (te.tool.get() == pTool) { dup = true; break; }
            }
            if (!dup) {
                if (!tt::try_vec_grow(tools_, tools_.size() + 1)) {
                    oom = true;
                } else {
                    size_t pos = (lIndex < 0) ? 0u : ((size_t)lIndex < tools_.size() ? (size_t)lIndex : tools_.size());
                    tools_.insert(tools_.begin() + (ptrdiff_t)pos, { std::move(ref), std::move(pch) });
                }
            }
        }
        if (dup || oom) {
            drop_node.end();
            node->release();
            return oom ? E_OUTOFMEMORY : DMUS_E_ALREADY_EXISTS_;
        }
        if (tt_probe_com_slots(node->ptr, { 3 })) {
            tt::AppCall app;
            (void)node->ptr->Init(this);
        }
        drop_node.end();
        node->release();
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP GetTool(DWORD dwIndex, IDirectMusicTool8_ **ppTool) override
    {
        if (!tt_probe_out_ptr((void **)ppTool)) return E_POINTER;
        ComRef<IDirectMusicTool8_> t;
        {
            tt::ScopedLock l(mtx_);
            if (dwIndex >= tools_.size()) return DMUS_E_NOT_FOUND_;
            t = tools_[dwIndex].tool;
        }
        if (t) {
            if (!tt::com_addref_safe(t.get())) return E_POINTER;
            if (!put_guest(ppTool, t.get())) { dm_callref_release(t.get()); return E_POINTER; }
        }
        return S_OK;
    }

    HRESULT WINAPI RemoveTool(IDirectMusicTool8_ *pTool) override
    {
        if (!pTool) return E_POINTER;
        ComRef<IDirectMusicTool8_> removed;
        {
            tt::SysvScopedLock l(mtx_);
            for (auto it = tools_.begin(); it != tools_.end(); ++it) {
                if (it->tool.get() == pTool) { removed = std::move(it->tool); tools_.erase(it); break; }
            }
        }
        return removed ? S_OK : DMUS_E_NOT_FOUND_;
    }
};

class DirectMusicAudioPathObj final : public DMComBase<DirectMusicAudioPathObj, IDirectMusicAudioPath_> {
    DmObjectCore core_;
    DmObjectTearOff dmobj_;
    DmPersistTearOff persist_;
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    ComRef<IDirectMusicPerformance8_> perf_;
    ComRef<IDirectMusicGraph_> graph_;
    ComRef<IDirectMusicPort_> port_;
    ComRef<DMUnknown> ds_buffer_;
    DWORD pchannel_count_ = 16;
    LONG volume_ = 0;
    bool active_ = false;
    bool is_config_ = false;
public:
    static inline tt::LiveSet<DirectMusicAudioPathObj, IDirectMusicAudioPath_> *s_live_ = nullptr;
    static WINAPI __attribute__((noinline, cold)) tt::LiveSet<DirectMusicAudioPathObj, IDirectMusicAudioPath_> *live_init_slow()
    {
        using LS = tt::LiveSet<DirectMusicAudioPathObj, IDirectMusicAudioPath_>;
        alignas(LS) static unsigned char storage[sizeof(LS)];
        static LS *s = new (storage) LS();
        __atomic_store_n(&s_live_, s, __ATOMIC_RELEASE);
        return s;
    }
    static tt::LiveSet<DirectMusicAudioPathObj, IDirectMusicAudioPath_> &live()
    {
        auto *p = __atomic_load_n(&s_live_, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *live_init_slow();
    }
    void publish() { live().add(this); }
    void unreg() { live().remove(this); }
    explicit DirectMusicAudioPathObj(IDirectMusicPerformance8_ *perf = nullptr, DWORD pchannels = 16, bool act = false)
        : core_(CLSID_DirectMusicAudioPath_), dmobj_(this, &core_), persist_(this, &core_, nullptr, nullptr, true, false),
          perf_(ComRef<IDirectMusicPerformance8_>::retain(perf)),
          graph_(ComRef<IDirectMusicGraph_>::adopt(new (std::nothrow) DirectMusicGraphObj())),
          pchannel_count_(pchannels ? pchannels : 16), active_(act), is_config_(perf == nullptr)
    {}
    ~DirectMusicAudioPathObj()
    {
        unreg();
        pthread_mutex_destroy(&mtx_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DirectMusicAudioPathObj *>(p);
        if (!self || tt_unwind_ending) return;
        self->unreg();
        tt::UnwindUndo retry(self, destroy, false, true);
        if (auto *n = self->ds_buffer_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (auto *n = self->port_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (auto *n = self->graph_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (auto *n = self->perf_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(DirectMusicAudioPathObj *self) { destroy(self); }
    ULONG WINAPI Release() override
    {
        uint32_t r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (__builtin_expect(r == 0, 0)) destroy_ms(this);
        return r;
    }

    void attach_port(IDirectMusicPort_ *p)
    {
        ComRef<IDirectMusicPort_> next = ComRef<IDirectMusicPort_>::retain(p);
        ComRef<IDirectMusicPort_> old;
        { tt::SysvScopedLock l(mtx_); old = std::move(port_); port_ = std::move(next); }
    }

    void attach_buffer(DMUnknown *buf)
    {
        ComRef<DMUnknown> next = ComRef<DMUnknown>::retain(buf);
        ComRef<DMUnknown> old;
        { tt::SysvScopedLock l(mtx_); old = std::move(ds_buffer_); ds_buffer_ = std::move(next); }
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (is_config_) {
            if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicObject_)) {
                AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicObject_ *>(&dmobj_), static_cast<DMUnknown *>(this));
            }
            if (tt_guid_eq(iid, IID_IPersistStream_) || tt_guid_eq(iid, IID_IPersist_)) {
                AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMPersistStream *>(&persist_), static_cast<DMUnknown *>(this));
            }
            return E_NOINTERFACE;
        }
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicAudioPath_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicAudioPath_ *>(this), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetObjectInPath(DWORD, DWORD dwStage, DWORD dwBuffer, const GUID *guidObject, DWORD dwIndex, const GUID *iidInterface, void **ppObject) override
    {
        if (!tt_probe_out_ptr(ppObject)) return E_POINTER;
        GUID obj_g = {}, iface_g = {};
        if (!read_guid(guidObject, obj_g) || !read_guid(iidInterface, iface_g)) return E_POINTER;
        if (dwIndex > 0) return DMUS_E_NOT_FOUND_;
        if (dwStage == DMUS_PATH_AUDIOPATH_) return QueryInterface(&iface_g, ppObject);
        ComRef<IDirectMusicGraph_> gr;
        ComRef<IDirectMusicPerformance8_> pf;
        ComRef<IDirectMusicPort_> pt;
        ComRef<DMUnknown> buf;
        DMUnknown *target = nullptr;
        {
            tt::SysvScopedLock l(mtx_);
            if (dwStage == DMUS_PATH_AUDIOPATH_GRAPH_) { gr = graph_; target = gr.get(); }
            else if (dwStage == DMUS_PATH_PERFORMANCE_) { pf = perf_; target = pf.get(); }
            else if (dwStage == DMUS_PATH_PORT_) { pt = port_; target = pt.get(); }
            else if (dwStage == DMUS_PATH_BUFFER_ && dwBuffer == 0) { buf = ds_buffer_; target = buf.get(); }
        }
        if (!target) return DMUS_E_NOT_FOUND_;
        if (!tt_probe_com_slots(target, { 0 })) return E_POINTER;
        { tt::AppCall app; return target->QueryInterface(&iface_g, ppObject); }
    }

    HRESULT WINAPI Activate(BOOL fActivate) override
    {
        tt::ScopedLock l(mtx_);
        active_ = (fActivate != FALSE);
        return S_OK;
    }

    HRESULT WINAPI SetVolume(LONG lVolume, DWORD) override
    {
        if (lVolume < -9600 || lVolume > 0) return E_INVALIDARG;
        tt::ScopedLock l(mtx_);
        volume_ = lVolume;
        return S_OK;
    }

    LONG get_volume()
    {
        tt::SysvScopedLock l(mtx_);
        return volume_;
    }

    static LONG safe_volume_of(IDirectMusicAudioPath_ *ap)
    {
        if (!ap) return 0;
        DirectMusicAudioPathObj *raw = nullptr;
        {
            auto &ls = live();
            tt::SysvScopedLock l(ls.lock);
            auto it = ls.map.find(ap);
            if (it != ls.map.end() && it->second->try_addref()) raw = it->second;
        }
        tt::ComPtr<DirectMusicAudioPathObj> o(raw);
        return o ? o->get_volume() : 0;
    }

    HRESULT WINAPI ConvertPChannel(DWORD dwPChannelIn, DWORD *pdwPChannelOut) override
    {
        if (!pdwPChannelOut || !tt_mem_writable(pdwPChannelOut, sizeof(DWORD))) return E_POINTER;
        if (dwPChannelIn >= pchannel_count_) return DMUS_E_NOT_FOUND_;
        return tt::com_poke_u32_ms(pdwPChannelOut, dwPChannelIn) ? S_OK : E_POINTER;
    }
};

class DirectMusicSegmentStateObj final : public DMComBase<DirectMusicSegmentStateObj, IDirectMusicSegmentState8_> {
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    ComRef<IDirectMusicSegment8_> segment_;
    ComRef<IDirectMusicAudioPath_> audiopath_;
    DWORD repeats_ = 0;
    MUSIC_TIME_ start_time_ = 0;
    MUSIC_TIME_ seek_ = 0;
    MUSIC_TIME_ start_point_ = 0;
    bool finished_ = false;
public:
    explicit DirectMusicSegmentStateObj(MUSIC_TIME_ start_time = 0)
        : start_time_(start_time)
    {
    }
    void init(IDirectMusicSegment8_ *seg, IDirectMusicAudioPath_ *ap)
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        bool has_seg = false;
        if (seg) {
            ComRef<IDirectMusicSegment8_> s = ComRef<IDirectMusicSegment8_>::retain(seg);
            has_seg = (bool)s;
            tt::SysvScopedLock l(mtx_);
            segment_ = std::move(s);
        }
        if (ap) {
            ComRef<IDirectMusicAudioPath_> a = ComRef<IDirectMusicAudioPath_>::retain(ap);
            tt::SysvScopedLock l(mtx_);
            audiopath_ = std::move(a);
        }
        if (has_seg) {
            struct SegInitOut { DWORD rep; MUSIC_TIME_ sp; };
            SegInitOut *out = (SegInitOut *)tt_heap_alloc(sizeof(SegInitOut), true);
            if (out) {
                tt::UnwindUndo out_undo(out, [](void *p) { tt_heap_free(p); }, false);
                if (tt_probe_com_slots(seg, { 5 }))  { tt::AppCall app; (void)seg->GetRepeats(&out->rep); }
                if (tt_probe_com_slots(seg, { 22 })) { tt::AppCall app; (void)seg->GetStartPoint(&out->sp); }
                {
                    tt::SysvScopedLock l(mtx_);
                    repeats_ = out->rep;
                    start_point_ = out->sp;
                    seek_ = start_point_;
                }
                out_undo.end();
                tt_heap_free(out);
            }
        }
    }
    ~DirectMusicSegmentStateObj() { pthread_mutex_destroy(&mtx_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DirectMusicSegmentStateObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (auto *n = self->audiopath_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (auto *n = self->segment_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(DirectMusicSegmentStateObj *self) { destroy(self); }
    ULONG WINAPI Release() override
    {
        uint32_t r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (__builtin_expect(r == 0, 0)) destroy_ms(this);
        return r;
    }

    IDirectMusicSegment8_ *raw_segment() const { return segment_.get(); }
    IDirectMusicAudioPath_ *raw_audiopath() const { return audiopath_.get(); }
    void set_seek(MUSIC_TIME_ s) { tt::SysvScopedLock l(mtx_); seek_ = s; }
    void mark_finished() { tt::SysvScopedLock l(mtx_); finished_ = true; }
    template <bool Sysv = false> bool is_finished()
    {
        std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(mtx_);
        return finished_;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicSegmentState_) || tt_guid_eq(iid, IID_IDirectMusicSegmentState8_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicSegmentState8_ *>(this), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI TT_NOSP GetRepeats(DWORD *pdwRepeats) override
    {
        if (!pdwRepeats || !tt_mem_writable(pdwRepeats, sizeof(DWORD))) return E_POINTER;
        DWORD r = 0;
        { tt::ScopedLock l(mtx_); r = repeats_; }
        if (!put_guest(pdwRepeats, r)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetSegment(IDirectMusicSegment8_ **ppSegment) override
    {
        if (!tt_probe_out_ptr((void **)ppSegment)) return E_POINTER;
        ComRef<IDirectMusicSegment8_> s;
        { tt::ScopedLock l(mtx_); s = segment_; }
        if (!s) return DMUS_E_NOT_FOUND_;
        if (!tt::com_addref_safe(s.get())) return E_POINTER;
        if (!put_guest(ppSegment, s.get())) { dm_callref_release(s.get()); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetStartTime(MUSIC_TIME_ *pmtStart) override
    {
        if (!pmtStart || !tt_mem_writable(pmtStart, sizeof(MUSIC_TIME_))) return E_POINTER;
        MUSIC_TIME_ st = 0;
        { tt::ScopedLock l(mtx_); st = start_time_; }
        if (!put_guest(pmtStart, st)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetSeek(MUSIC_TIME_ *pmtSeek) override
    {
        if (!pmtSeek || !tt_mem_writable(pmtSeek, sizeof(MUSIC_TIME_))) return E_POINTER;
        MUSIC_TIME_ sk = 0;
        { tt::ScopedLock l(mtx_); sk = seek_; }
        if (!put_guest(pmtSeek, sk)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetStartPoint(MUSIC_TIME_ *pmtStart) override
    {
        if (!pmtStart || !tt_mem_writable(pmtStart, sizeof(MUSIC_TIME_))) return E_POINTER;
        MUSIC_TIME_ sp = 0;
        { tt::ScopedLock l(mtx_); sp = start_point_; }
        if (!put_guest(pmtStart, sp)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetTrackConfig(const GUID *rguid, DWORD, DWORD, DWORD, DWORD) override
    {
        GUID g = {};
        if (!read_guid(rguid, g)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetObjectInPath(DWORD dwPChannel, DWORD dwStage, DWORD dwBuffer, const GUID *guidObject, DWORD dwIndex, const GUID *iidInterface, void **ppObject) override
    {
        ComRef<IDirectMusicAudioPath_> ap;
        { tt::SysvScopedLock l(mtx_); ap = audiopath_; }
        if (!ap) {
            if (!tt_probe_out_ptr(ppObject)) return E_POINTER;
            return DMUS_E_NO_AUDIOPATH_;
        }
        if (!tt_probe_com_slots(ap.get(), { 3 })) return E_POINTER;
        { tt::AppCall app; return ap.get()->GetObjectInPath(dwPChannel, dwStage, dwBuffer, guidObject, dwIndex, iidInterface, ppObject); }
    }
};

static inline uint16_t dm_be16(const uint8_t *p) { return tt_rd16_be(p); }
static inline uint32_t dm_be32(const uint8_t *p) { return tt_rd32_be(p); }

static bool dm_read_vlq(const uint8_t *buf, size_t end, size_t &pos, uint32_t &out)
{
    uint32_t v = 0;
    for (int i = 0; i < 4 && pos < end; i++) {
        uint8_t b = buf[pos++];
        v = (v << 7) | (b & 0x7Fu);
        if (!(b & 0x80u)) { out = v; return true; }
    }
    return false;
}

class DirectMusicSegmentObj;
static pthread_mutex_t g_dm_seg_mu = PTHREAD_MUTEX_INITIALIZER;
static std::map<IDirectMusicSegment8_ *, DirectMusicSegmentObj *> g_dm_segs;

class DirectMusicSegmentObj final : public DMComBase<DirectMusicSegmentObj, IDirectMusicSegment8_> {
    DmObjectCore core_;
    DmObjectTearOff dmobj_;
    DmPersistTearOff persist_;
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    MUSIC_TIME_ length_ = 1;
    DWORD repeats_ = 0;
    DWORD resolution_ = 0;
    MUSIC_TIME_ start_point_ = 0;
    MUSIC_TIME_ loop_start_ = 0;
    MUSIC_TIME_ loop_end_ = 0;
    struct TrackEntry { ComRef<IDirectMusicTrack8_> track; DWORD group; DWORD flags; };
    std::vector<TrackEntry> tracks_;
    std::vector<MidiSegEvent> midi_events_;
    bool std_midi_file_ = false;
    ComRef<IDirectMusicGraph_> graph_;
    std::vector<DWORD> pchannels_;
    std::vector<GUID> notifs_;
    static void on_segment_loaded(void *ctx, DmBytesView bytes)
    {
        auto *self = static_cast<DirectMusicSegmentObj *>(ctx);
        std::vector<TrackEntry> new_tracks;
        std::vector<MidiSegEvent> parsed_events;
        MUSIC_TIME_ smf_length = 0;

        if (bytes.size() >= 12 && memcmp(bytes.data(), "RIFF", 4) == 0 && memcmp(bytes.data() + 8, "WAVE", 4) == 0) {
            if (auto *wt = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Wave))
                new_tracks.push_back({ ComRef<IDirectMusicTrack8_>::adopt(wt), 1, 0 });
        } else if (bytes.size() >= 14 && memcmp(bytes.data(), "MThd", 4) == 0) {
            uint32_t hdr_len = dm_be32(bytes.data() + 4);
            uint16_t ppqn = dm_be16(bytes.data() + 12);
            if (ppqn == 0 || (ppqn & 0x8000u)) ppqn = (uint16_t)DMUS_PPQ_;
            size_t hdr_skip = hdr_len >= 6u ? (size_t)hdr_len : 6u;
            size_t pos = hdr_skip > bytes.size() - 8u ? bytes.size() : 8u + hdr_skip;

            bool has_tempo = false;
            bool has_timesig = false;
            MUSIC_TIME_ tempo_mt = 0;
            double tempo_bpm = 120.0;
            /* Open notes per (channel, key), FIFO: a note-off ends the oldest matching note-on in O(1)
             * (a linear scan + erase was O(n^2) for a hostile file with millions of same-key notes).
             * One table for all tracks, reset by its used keys (64 KiB per MTrk chunk before). */
            struct KeyQ { std::vector<size_t> ev; size_t head = 0; };
            std::vector<KeyQ> open_notes;
            std::vector<uint16_t> used_keys;

            while (pos + 8u <= bytes.size()) {
                uint32_t clen = dm_be32(bytes.data() + pos + 4u);
                bool is_mtrk = memcmp(bytes.data() + pos, "MTrk", 4) == 0;
                pos += 8u;
                size_t avail = bytes.size() - pos;
                size_t cend = pos + (clen < avail ? (size_t)clen : avail);
                if (!is_mtrk || clen == 0) {
                    pos = cend;
                    continue;
                }
                if (open_notes.empty()) open_notes.resize(16u * 128u);
                for (uint16_t k : used_keys) { open_notes[k].ev.clear(); open_notes[k].head = 0; }
                used_keys.clear();
                uint64_t tick = 0;
                uint8_t run_status = 0;
                size_t p = pos;
                while (p < cend) {
                    uint32_t delta = 0;
                    if (!dm_read_vlq(bytes.data(), cend, p, delta) || p >= cend) break;
                    tick += delta;
                    uint64_t mt64 = (tick * (uint64_t)DMUS_PPQ_) / ppqn;
                    MUSIC_TIME_ mt = mt64 > (uint64_t)INT32_MAX ? INT32_MAX : (MUSIC_TIME_)mt64;   /* no int32 wrap to negative */
                    uint8_t st = bytes[p];
                    if (st & 0x80u) {
                        p++;
                        if (st < 0xF0u) run_status = st;
                    } else {
                        if (!run_status) break;
                        st = run_status;
                    }
                    if (st == 0xFFu) {
                        if (p >= cend) break;
                        uint8_t mtype = bytes[p++];
                        uint32_t mlen = 0;
                        if (!dm_read_vlq(bytes.data(), cend, p, mlen) || mlen > cend - p) break;
                        if (mtype == 0x51u && mlen == 3u && !has_tempo) {
                            uint32_t us = ((uint32_t)bytes[p] << 16) | ((uint32_t)bytes[p + 1] << 8) | bytes[p + 2];
                            if (us > 0) {
                                has_tempo = true;
                                tempo_mt = mt;
                                tempo_bpm = 60000000.0 / (double)us;
                            }
                        } else if (mtype == 0x58u && mlen == 4u) {
                            has_timesig = true;
                        }
                        p += mlen;
                        continue;
                    }
                    if (st == 0xF0u || st == 0xF7u) {
                        uint32_t slen = 0;
                        if (!dm_read_vlq(bytes.data(), cend, p, slen) || slen > cend - p) break;
                        p += slen;
                        continue;
                    }
                    uint8_t hi = st & 0xF0u;
                    DWORD ch = st & 0x0Fu;
                    if (hi == 0xC0u || hi == 0xD0u) {
                        if (p >= cend) break;
                        uint8_t d1 = bytes[p++];
                        if (hi == 0xC0u) {
                            MidiSegEvent ev;
                            ev.kind = MidiSegEvent::Patch;
                            ev.mt = mt > 0 ? mt - 1 : 0;
                            ev.pchannel = ch;
                            ev.b1 = d1;
                            parsed_events.push_back(ev);
                        } else {
                            MidiSegEvent ev;
                            ev.kind = MidiSegEvent::Midi;
                            ev.mt = mt;
                            ev.pchannel = ch;
                            ev.status = hi;
                            ev.b1 = d1;
                            parsed_events.push_back(ev);
                        }
                    } else if (hi >= 0x80u && hi <= 0xE0u) {
                        if (p + 2u > cend) break;
                        uint8_t d1 = bytes[p++];
                        uint8_t d2 = bytes[p++];
                        if (hi == 0x90u && d2 > 0) {
                            MidiSegEvent ev;
                            ev.kind = MidiSegEvent::Note;
                            ev.mt = mt;
                            ev.dur = 1;
                            ev.pchannel = ch;
                            ev.b1 = d1;
                            ev.b2 = d2;
                            size_t idx = parsed_events.size();
                            parsed_events.push_back(ev);
                            KeyQ &q = open_notes[ch * 128u + (d1 & 0x7Fu)];
                            if (q.ev.empty()) used_keys.push_back((uint16_t)(ch * 128u + (d1 & 0x7Fu)));
                            q.ev.push_back(idx);
                        } else if (hi == 0x80u || (hi == 0x90u && d2 == 0)) {
                            KeyQ &q = open_notes[ch * 128u + (d1 & 0x7Fu)];
                            if (q.head < q.ev.size()) {
                                MidiSegEvent &on = parsed_events[q.ev[q.head++]];
                                on.dur = mt > on.mt ? (mt - on.mt) : 1;
                                if (q.head == q.ev.size()) { q.ev.clear(); q.head = 0; }
                            }
                        } else {
                            MidiSegEvent ev;
                            ev.kind = MidiSegEvent::Midi;
                            ev.mt = mt;
                            ev.pchannel = ch;
                            ev.status = hi;
                            ev.b1 = d1;
                            ev.b2 = d2;
                            parsed_events.push_back(ev);
                        }
                    } else {
                        break;
                    }
                }
                pos = cend;
            }

            std::stable_sort(parsed_events.begin(), parsed_events.end(),
                [](const MidiSegEvent &a, const MidiSegEvent &b) {
                    if (a.mt != b.mt) return a.mt < b.mt;
                    return (uint8_t)a.kind < (uint8_t)b.kind;
                });
            for (const auto &ev : parsed_events) {
                int64_t end_mt = (int64_t)ev.mt + (ev.kind == MidiSegEvent::Note ? (int64_t)ev.dur : 0);
                MUSIC_TIME_ len = end_mt >= INT32_MAX ? INT32_MAX : (MUSIC_TIME_)(end_mt + 1);
                if (len > smf_length) smf_length = len;
            }

            if (auto *bt = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Band))
                new_tracks.push_back({ ComRef<IDirectMusicTrack8_>::adopt(bt), 1, 0 });
            if (auto *ct = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Chord))
                new_tracks.push_back({ ComRef<IDirectMusicTrack8_>::adopt(ct), 1, 0 });
            if (has_tempo) {
                if (auto *tt = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Tempo)) {
                    tt->set_tempo_event(tempo_mt, tempo_bpm);
                    new_tracks.push_back({ ComRef<IDirectMusicTrack8_>::adopt(tt), 1, 0 });
                }
            }
            if (has_timesig) {
                if (auto *tst = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::TimeSig))
                    new_tracks.push_back({ ComRef<IDirectMusicTrack8_>::adopt(tst), 1, 0 });
            }
            if (auto *st = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Seq))
                new_tracks.push_back({ ComRef<IDirectMusicTrack8_>::adopt(st), 1, 0 });
        }

        std::vector<TrackEntry> old_tracks;
        {
            tt::SysvScopedLock l(self->mtx_);
            old_tracks.swap(self->tracks_);   /* L8: reload replaces previously loaded tracks */
            self->tracks_.swap(new_tracks);
            self->midi_events_.swap(parsed_events);
            if (smf_length > self->length_) self->length_ = smf_length;
            self->std_midi_file_ = false;
        }
    }
public:
    explicit DirectMusicSegmentObj(const GUID &clsid = CLSID_DirectMusicSegment_)
        : core_(clsid), dmobj_(this, &core_), persist_(this, &core_, &on_segment_loaded, this, true, false, true, true)
    {
        tt::SysvScopedLock l(g_dm_seg_mu);
        if (dm_map_can_insert(g_dm_segs))
            g_dm_segs[static_cast<IDirectMusicSegment8_ *>(this)] = this;
    }
    ~DirectMusicSegmentObj()
    {
        {
            tt::SysvScopedLock l(g_dm_seg_mu);
            g_dm_segs.erase(static_cast<IDirectMusicSegment8_ *>(this));
        }
        pthread_mutex_destroy(&mtx_);
    }
    static std::vector<MidiSegEvent> copy_midi_events(IDirectMusicSegment8_ *seg, bool *std_midi = nullptr)
    {
        std::vector<MidiSegEvent> out;
        std::vector<IDirectMusicTrack8_ *> raw_trks;
        if (std_midi) *std_midi = false;
        {
            tt::SysvScopedLock gl(g_dm_seg_mu);
            auto it = g_dm_segs.find(seg);
            if (it != g_dm_segs.end()) {
                tt::SysvScopedLock sl(it->second->mtx_);
                if (tt::try_vec_grow(out, it->second->midi_events_.size()))
                    out.assign(it->second->midi_events_.begin(), it->second->midi_events_.end());
                if (std_midi) *std_midi = it->second->std_midi_file_;
                if (tt::try_vec_grow(raw_trks, it->second->tracks_.size())) {
                    for (const auto &te : it->second->tracks_)
                        if (te.track) raw_trks.push_back(te.track.get());
                }
            }
        }
        bool added_track = false;
        for (IDirectMusicTrack8_ *t : raw_trks) {
            size_t before = out.size();
            DirectMusicTrackObj::append_seq_events(t, out);
            if (out.size() > before) added_track = true;
        }
        if (added_track) {
            std::stable_sort(out.begin(), out.end(), [](const MidiSegEvent &a, const MidiSegEvent &b) {
                if (a.mt != b.mt) return a.mt < b.mt;
                return (uint8_t)a.kind < (uint8_t)b.kind;
            });
        }
        return out;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        /* Note: DX7 IDirectMusicSegment2 has different vtable slots than IDirectMusicSegment8; return E_NOINTERFACE (matching Wine). */
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicSegment_) || tt_guid_eq(iid, IID_IDirectMusicSegment8_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicSegment8_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (!tt_guid_eq(core_.clsid, CLSID_DirectMusicTemplate_) && tt_guid_eq(iid, IID_IDirectMusicObject_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicObject_ *>(&dmobj_), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IPersistStream_) || tt_guid_eq(iid, IID_IPersist_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMPersistStream *>(&persist_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI TT_NOSP GetLength(MUSIC_TIME_ *pmtLength) override
    {
        if (!pmtLength || !tt_mem_writable(pmtLength, sizeof(MUSIC_TIME_))) return E_POINTER;
        MUSIC_TIME_ len = 0;
        { tt::ScopedLock l(mtx_); len = length_; }
        if (!put_guest(pmtLength, len)) return E_POINTER;
        return S_OK;
    }
    template <bool Sysv = false> HRESULT set_length_impl(MUSIC_TIME_ mtLength)
    {
        if (mtLength < 0) return E_INVALIDARG;
        std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(mtx_);
        length_ = mtLength;
        return S_OK;
    }
    HRESULT WINAPI SetLength(MUSIC_TIME_ mtLength) override { return set_length_impl<false>(mtLength); }
    HRESULT WINAPI TT_NOSP GetRepeats(DWORD *pdwRepeats) override
    {
        if (!pdwRepeats || !tt_mem_writable(pdwRepeats, sizeof(DWORD))) return E_POINTER;
        DWORD r = 0;
        { tt::ScopedLock l(mtx_); r = repeats_; }
        if (!put_guest(pdwRepeats, r)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetRepeats(DWORD dwRepeats) override
    {
        tt::ScopedLock l(mtx_);
        repeats_ = dwRepeats;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetDefaultResolution(DWORD *pdwResolution) override
    {
        if (!pdwResolution || !tt_mem_writable(pdwResolution, sizeof(DWORD))) return E_POINTER;
        DWORD res = 0;
        { tt::ScopedLock l(mtx_); res = resolution_; }
        if (!put_guest(pdwResolution, res)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetDefaultResolution(DWORD dwResolution) override
    {
        tt::ScopedLock l(mtx_);
        resolution_ = dwResolution;
        return S_OK;
    }
    static void drain_track_snap(std::vector<TrackEntry> &v)
    {
        while (!v.empty()) {
            TrackEntry tmp = std::move(v.back());
            v.pop_back();
        }
    }
    HRESULT WINAPI GetTrack(const GUID *rguidType, DWORD dwGroupBits, DWORD dwIndex, IDirectMusicTrack8_ **ppTrack) override
    {
        if (!tt_probe_out_ptr((void **)ppTrack)) return E_POINTER;
        GUID want = {};
        if (!read_guid(rguidType, want)) return E_POINTER;
        bool any = tt_guid_eq(want, GUID_NULL_) || tt_guid_eq(want, GUID_DirectMusicAllTypes_);

        auto *snap = new (std::nothrow) std::vector<TrackEntry>();
        if (!snap) return E_OUTOFMEMORY;
        tt::UnwindUndo snap_undo(snap, [](void *p) { delete static_cast<std::vector<TrackEntry> *>(p); });
        bool oom = false;
        {
            tt::SysvScopedLock l(mtx_);
            if (!tt::try_vec_grow(*snap, tracks_.size())) oom = true;
            else *snap = tracks_;
        }
        if (oom) {
            snap_undo.end();
            delete snap;
            return E_OUTOFMEMORY;
        }
        IDirectMusicTrack8_ *found = nullptr;
        DWORD match = 0;
        for (auto &t : *snap) {
            if (!t.track || !(t.group & dwGroupBits)) continue;
            bool ok = any;
            if (!ok && tt_probe_com_slots(t.track.get(), { 0 })) {
                DMPersistStream *ps = nullptr;
                HRESULT qhr = dm_qi_local(t.track.get(), IID_IPersistStream_, (void **)&ps);
                if (qhr == S_OK && ps) {
                    tt::CallRefs refs;
                    refs.hold(ps, dm_callref_release);
                    if (tt_probe_com_slots(ps, { 3 })) {
                        GUID cid = {};
                        HRESULT ghr = E_FAIL;
                        { tt::AppCall app; ghr = ps->GetClassID(&cid); }
                        if (ghr == S_OK && tt_guid_eq(cid, want)) ok = true;
                    }
                }
            }
            if (ok) {
                if (match == dwIndex) { found = t.track.get(); break; }
                match++;
            }
        }
        HRESULT hr = S_OK;
        if (!found) hr = DMUS_E_NOT_FOUND_;
        else if (!tt::com_addref_safe(found)) hr = E_POINTER;
        else if (!put_guest(ppTrack, found)) { dm_callref_release(found); hr = E_POINTER; }
        drain_track_snap(*snap);
        snap_undo.end();
        delete snap;
        return hr;
    }
    HRESULT WINAPI TT_NOSP GetTrackGroup(IDirectMusicTrack8_ *pTrack, DWORD *pdwGroupBits) override
    {
        if (!pTrack || !pdwGroupBits || !tt_mem_writable(pdwGroupBits, sizeof(DWORD))) return E_POINTER;
        DWORD grp = 0;
        bool found = false;
        {
            tt::ScopedLock l(mtx_);
            for (const auto &t : tracks_) {
                if (t.track.get() == pTrack) { grp = t.group; found = true; break; }
            }
        }
        if (!found) return DMUS_E_TRACK_NOT_FOUND_;
        return put_guest(pdwGroupBits, grp) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI InsertTrack(IDirectMusicTrack8_ *pTrack, DWORD dwGroupBits) override
    {
        if (!tt_probe_com_slots(pTrack, { 3 })) return E_POINTER;
        if (dwGroupBits == 0) return E_INVALIDARG;
        tt::SelfPin<DMUnknown> self_pin(this);
        auto *node = tt::ComBoxNode<IDirectMusicTrack8_>::retain(pTrack);
        if (!node) return E_OUTOFMEMORY;
        ComRef<IDirectMusicTrack8_> ref(node);
        node->pin();
        tt::UnwindUndo drop_node(node, [](void *p) { static_cast<tt::ComBoxNode<IDirectMusicTrack8_> *>(p)->release(); });
        bool oom = false;
        {
            tt::SysvScopedLock l(mtx_);
            if (!tt::try_vec_grow(tracks_, tracks_.size() + 1)) oom = true;
            else tracks_.push_back({ std::move(ref), dwGroupBits, 0x38u /* DEFAULT */ });
        }
        if (oom) {
            drop_node.end();
            node->release();
            return E_OUTOFMEMORY;
        }
        if (tt_probe_com_slots(node->ptr, { 3 })) {
            tt::AppCall app;
            (void)node->ptr->Init(this);
        }
        drop_node.end();
        node->release();
        return S_OK;
    }
    HRESULT WINAPI RemoveTrack(IDirectMusicTrack8_ *pTrack) override
    {
        if (!pTrack) return E_POINTER;
        ComRef<IDirectMusicTrack8_> rem;
        {
            tt::ScopedLock l(mtx_);
            for (auto it = tracks_.begin(); it != tracks_.end(); ++it) {
                if (it->track.get() == pTrack) { rem = std::move(it->track); tracks_.erase(it); break; }
            }
        }
        return rem ? S_OK : DMUS_E_TRACK_NOT_FOUND_;
    }
    HRESULT WINAPI InitPlay(IDirectMusicSegmentState8_ **ppSegState, IDirectMusicPerformance8_ *, DWORD) override
    {
        if (!tt_probe_out_ptr((void **)ppSegState)) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        auto *st = new (std::nothrow) DirectMusicSegmentStateObj(0);
        if (!st) return E_OUTOFMEMORY;
        tt::CallRefs st_refs;
        st_refs.hold(st, dm_callref_release);
        st->init(this, nullptr);
        if (!put_guest(ppSegState, static_cast<IDirectMusicSegmentState8_ *>(st))) return E_POINTER;
        st_refs.give(st);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetGraph(IDirectMusicGraph_ **ppGraph) override
    {
        if (!tt_probe_out_ptr((void **)ppGraph)) return E_POINTER;
        ComRef<IDirectMusicGraph_> g;
        { tt::ScopedLock l(mtx_); g = graph_; }
        if (!g) return DMUS_E_NOT_FOUND_;
        if (!tt::com_addref_safe(g.get())) return E_POINTER;
        if (!put_guest(ppGraph, g.get())) { dm_callref_release(g.get()); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI SetGraph(IDirectMusicGraph_ *pGraph) override
    {
        if (pGraph && !tt_probe_com_slots(pGraph, { 0 })) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        ComRef<IDirectMusicGraph_> next = ComRef<IDirectMusicGraph_>::retain(pGraph);
        ComRef<IDirectMusicGraph_> old;
        { tt::SysvScopedLock l(mtx_); old = std::move(graph_); graph_ = std::move(next); }
        return S_OK;
    }
    HRESULT WINAPI AddNotificationType(const GUID *rguid) override
    {
        GUID g = {};
        if (!read_guid(rguid, g)) return E_POINTER;
        tt::SysvScopedLock l(mtx_);
        for (const auto &x : notifs_) if (tt_guid_eq(x, g)) return S_FALSE;
        if (!tt::try_vec_grow(notifs_, notifs_.size() + 1)) return E_OUTOFMEMORY;
        notifs_.push_back(g);
        return S_OK;
    }
    HRESULT WINAPI RemoveNotificationType(const GUID *rguid) override
    {
        GUID g = {};
        if (!read_guid(rguid, g)) return E_POINTER;
        tt::SysvScopedLock l(mtx_);
        for (auto it = notifs_.begin(); it != notifs_.end(); ++it) {
            if (tt_guid_eq(*it, g)) { notifs_.erase(it); return S_OK; }
        }
        return S_FALSE;
    }
    HRESULT WINAPI GetParam(const GUID *rguidType, DWORD dwGroupBits, DWORD dwIndex, MUSIC_TIME_ mtTime, MUSIC_TIME_ *pmtNext, void *pParam) override
    {
        GUID g = {};
        if (!read_guid(rguidType, g)) return E_POINTER;
        if (pmtNext && !tt_mem_writable(pmtNext, sizeof(MUSIC_TIME_))) return E_POINTER;
        tt::BoxVec<TrackEntry> snap;
        if (!snap.v) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(mtx_);
            if (!tt::try_vec_grow(*snap.v, tracks_.size())) return E_OUTOFMEMORY;
            *snap.v = tracks_;
        }
        HRESULT hr = DMUS_E_TRACK_NOT_FOUND_;
        DWORD matched = 0;
        for (auto &t : *snap.v) {
            if (!t.track || !(t.group & dwGroupBits)) continue;
            if (!tt_probe_com_slots(t.track.get(), { 9 })) continue;
            HRESULT sup = E_FAIL;
            { tt::AppCall app; sup = t.track.get()->IsParamSupported(&g); }
            if (sup == S_OK) {
                if (matched == dwIndex || dwIndex == 0x80000000u) {
                    if (!tt_probe_com_slots(t.track.get(), { 7 })) { hr = E_POINTER; break; }
                    { tt::AppCall app; hr = t.track.get()->GetParam(&g, mtTime, pmtNext, pParam); }
                    break;
                }
                matched++;
            }
        }
        drain_track_snap(*snap.v);
        return hr;
    }
    HRESULT WINAPI SetParam(const GUID *rguidType, DWORD dwGroupBits, DWORD dwIndex, MUSIC_TIME_ mtTime, void *pParam) override
    {
        GUID g = {};
        if (!read_guid(rguidType, g)) return E_POINTER;
        tt::BoxVec<TrackEntry> snap;
        if (!snap.v) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(mtx_);
            if (!tt::try_vec_grow(*snap.v, tracks_.size())) return E_OUTOFMEMORY;
            *snap.v = tracks_;
            if (tt_guid_eq(g, GUID_StandardMIDIFile_)) std_midi_file_ = true;
        }
        HRESULT hr = DMUS_E_TRACK_NOT_FOUND_;
        DWORD matched = 0;
        const bool all_tracks = (dwIndex == 0x80000000u || dwIndex == 0xFFFFFFFFu);
        for (auto &t : *snap.v) {
            if (!t.track || !(t.group & dwGroupBits)) continue;
            if (!tt_probe_com_slots(t.track.get(), { 9 })) continue;
            HRESULT sup = E_FAIL;
            { tt::AppCall app; sup = t.track.get()->IsParamSupported(&g); }
            if (sup == S_OK) {
                if (matched == dwIndex || all_tracks) {
                    if (!tt_probe_com_slots(t.track.get(), { 8 })) { hr = E_POINTER; if (!all_tracks) break; }
                    else { tt::AppCall app; hr = t.track.get()->SetParam(&g, mtTime, pParam); }
                    if (!all_tracks) break;
                }
                matched++;
            }
        }
        drain_track_snap(*snap.v);
        return hr;
    }
    HRESULT WINAPI Clone(MUSIC_TIME_, MUSIC_TIME_, IDirectMusicSegment8_ **ppSegment) override
    {
        if (!tt_probe_out_ptr((void **)ppSegment)) return E_POINTER;
        auto *c = new (std::nothrow) DirectMusicSegmentObj(core_.clsid);
        if (!c) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(mtx_);
            c->length_ = length_;
            c->repeats_ = repeats_;
            c->resolution_ = resolution_;
            c->start_point_ = start_point_;
            c->loop_start_ = loop_start_;
            c->loop_end_ = loop_end_;
        }
        return tt::com_publish_owned(ppSegment, static_cast<IDirectMusicSegment8_ *>(c), c);
    }
    HRESULT WINAPI SetStartPoint(MUSIC_TIME_ mtStart) override
    {
        if (mtStart < 0) return E_INVALIDARG;
        tt::ScopedLock l(mtx_);
        start_point_ = mtStart;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetStartPoint(MUSIC_TIME_ *pmtStart) override
    {
        if (!pmtStart || !tt_mem_writable(pmtStart, sizeof(MUSIC_TIME_))) return E_POINTER;
        MUSIC_TIME_ sp = 0;
        { tt::ScopedLock l(mtx_); sp = start_point_; }
        if (!put_guest(pmtStart, sp)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetLoopPoints(MUSIC_TIME_ mtStart, MUSIC_TIME_ mtEnd) override
    {
        if (mtStart < 0 || (mtEnd != 0 && mtEnd < mtStart)) return E_INVALIDARG;
        tt::ScopedLock l(mtx_);
        loop_start_ = mtStart;
        loop_end_ = mtEnd;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetLoopPoints(MUSIC_TIME_ *pmtStart, MUSIC_TIME_ *pmtEnd) override
    {
        if (!pmtStart || !tt_mem_writable(pmtStart, sizeof(MUSIC_TIME_))) return E_POINTER;
        if (!pmtEnd || !tt_mem_writable(pmtEnd, sizeof(MUSIC_TIME_))) return E_POINTER;
        MUSIC_TIME_ ls = 0, le = 0;
        { tt::ScopedLock l(mtx_); ls = loop_start_; le = loop_end_; }
        if (!put_guest(pmtStart, ls)) return E_POINTER;
        if (!put_guest(pmtEnd, le)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetPChannelsUsed(DWORD dwNumPChannels, DWORD *paPChannels) override
    {
        std::vector<DWORD> v;
        if (dwNumPChannels > 0) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)dwNumPChannels, sizeof(DWORD), &bytes)) return E_INVALIDARG;
            if (!paPChannels || !tt_mem_readable(paPChannels, bytes)) return E_POINTER;
            if (!tt::try_alloc_probe(bytes)) return E_OUTOFMEMORY;
            v.reserve(dwNumPChannels);
            v.resize(dwNumPChannels);
            if (!tt_probe_peek_copy(v.data(), paPChannels, bytes)) return E_POINTER;
        }
        tt::SysvScopedLock l(mtx_);
        pchannels_.swap(v);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetTrackConfig(const GUID *rguid, DWORD, DWORD, DWORD, DWORD) override
    {
        GUID g = {};
        if (!read_guid(rguid, g)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetAudioPathConfig(DMUnknown **ppAudioPathConfig) override
    {
        if (!tt_probe_out_ptr((void **)ppAudioPathConfig)) return E_POINTER;
        return DMUS_E_NO_AUDIOPATH_;
    }
    HRESULT WINAPI Compose(MUSIC_TIME_, IDirectMusicSegment8_ *, IDirectMusicSegment8_ *, IDirectMusicSegment8_ **ppComposed) override
    {
        return Clone(0, 0, ppComposed);
    }
    HRESULT WINAPI Download(DMUnknown *pAudioPath) override
    {
        if (!pAudioPath || !tt_mem_readable(pAudioPath, sizeof(void *))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Unload(DMUnknown *pAudioPath) override
    {
        if (!pAudioPath || !tt_mem_readable(pAudioPath, sizeof(void *))) return E_POINTER;
        return S_OK;
    }
};

class DirectMusicPerformanceObj;

class PerfGraphTearOff final : public IDirectMusicGraph_ {
    DirectMusicPerformanceObj *outer_;
public:
    explicit PerfGraphTearOff(DirectMusicPerformanceObj *o) : outer_(o) {}
    HRESULT WINAPI QueryInterface(const GUID *riid, void **ppv) override;
    ULONG   WINAPI AddRef() override;
    ULONG   WINAPI Release() override;
    HRESULT WINAPI StampPMsg(DMUS_PMSG_ *pPMSG) override;
    HRESULT WINAPI InsertTool(IDirectMusicTool8_ *pTool, DWORD *pdwPChannels, DWORD cPChannels, LONG lIndex) override;
    HRESULT WINAPI GetTool(DWORD dwIndex, IDirectMusicTool8_ **ppTool) override;
    HRESULT WINAPI RemoveTool(IDirectMusicTool8_ *pTool) override;
};

class PerfOutputTool final : public IDirectMusicTool8_ {
    DirectMusicPerformanceObj *outer_;
public:
    explicit PerfOutputTool(DirectMusicPerformanceObj *o) : outer_(o) {}
    HRESULT WINAPI QueryInterface(const GUID *riid, void **ppv) override;
    ULONG   WINAPI AddRef() override;
    ULONG   WINAPI Release() override;
    HRESULT WINAPI Init(IDirectMusicGraph_ *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetMsgDeliveryType(DWORD *pdwDeliveryType) override { return tt::com_poke_u32_ms(pdwDeliveryType, DMUS_PMSGF_TOOL_IMMEDIATE_) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetMediaTypeArraySize(DWORD *pdwNumElements) override { return tt::com_poke_u32_ms(pdwNumElements, 0u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetMediaTypes(DWORD **, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI ProcessPMsg(IDirectMusicPerformance8_ *pPerf, DMUS_PMSG_ *pPMSG) override
    {
        DMUS_PMSG_ hdr = {};
        if (!pPMSG || !tt_probe_peek_copy(&hdr, pPMSG, sizeof(hdr))) return E_POINTER;
        if (hdr.dwType == DMUS_PMSGT_NOTE_ && hdr.dwSize >= sizeof(DMUS_NOTE_PMSG_) && tt_mem_writable(pPMSG, sizeof(DMUS_NOTE_PMSG_))) {
            DMUS_NOTE_PMSG_ n = {};
            if (!tt_probe_peek_copy(&n, pPMSG, sizeof(n))) return E_POINTER;
            if ((n.bFlags & 1 /* DMUS_NOTEF_NOTEON */) && n.mtDuration > 0) {
                MUSIC_TIME_ delta = n.mtDuration > 1 ? n.mtDuration - 1 : 1;
                n.hdr.mtTime = (MUSIC_TIME_)((uint32_t)n.hdr.mtTime + (uint32_t)delta);
                n.bFlags &= (BYTE)~1;
                n.nOffset = 0;
                if (tt_probe_com_slots(pPerf, { 12 })) { tt::AppCall app; (void)pPerf->MusicToReferenceTime(n.hdr.mtTime, &n.hdr.rtTime); }
                if (!tt_probe_poke_copy(pPMSG, &n, sizeof(n))) return E_POINTER;
                return DMUS_S_REQUEUE_;
            }
        }
        return DMUS_S_FREE_;
    }
    HRESULT WINAPI Flush(IDirectMusicPerformance8_ *, DMUS_PMSG_ *, REFERENCE_TIME) override { return S_OK; }
    HRESULT WINAPI Clone(IDirectMusicTool8_ **) override { return E_NOTIMPL; }
};

class DirectMusicPerformanceObj final : public DMComBase<DirectMusicPerformanceObj, IDirectMusicPerformance8_> {
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    PerfGraphTearOff graph_tearoff_;
    PerfOutputTool output_tool_;
    bool inited_ = false;
    bool audiopaths_in_use_ = false;
    ComRef<IDirectMusic8_> dmusic_;
    ComRef<DMUnknown> dsound_;
    ComRef<IDirectMusicAudioPath_> default_ap_;
    ComRef<IDirectMusicGraph_> graph_;
    ComRef<DMReferenceClock> clock_;
    std::vector<ComRef<IDirectMusicPort_>> ports_;
    struct PChannelMap { ComRef<IDirectMusicPort_> port; DWORD group; DWORD mchan; };
    std::map<DWORD, PChannelMap> pchannels_;
    std::vector<ComRef<DirectMusicSegmentStateObj>> playing_;
    struct TimedMidi {
        MUSIC_TIME_ mt = 0;
        uint32_t msg = 0;
        uint8_t kind = 0; /* 0=other, 1=note_on, 2=note_off */
        uint16_t note_key = 0;
    };
    struct SoundingBits {
        uint64_t words[32] = {};   /* 16 MIDI channels x 128 notes = 2048 bits = 256 bytes */
        static inline unsigned word_idx(uint16_t nk) { return (unsigned)((((nk >> 8) & 0x0Fu) << 1) | ((nk & 0x7Fu) >> 6)); }
        static inline uint64_t bit_mask(uint16_t nk) { return 1ull << (nk & 63u); }
        void set(uint16_t nk) { words[word_idx(nk)] |= bit_mask(nk); }
        void clear(uint16_t nk) { words[word_idx(nk)] &= ~bit_mask(nk); }
        void drain_note_offs(std::vector<uint32_t> &dst)
        {
            for (unsigned i = 0; i < 32; ++i) {
                uint64_t w = words[i];
                if (!w) continue;
                words[i] = 0;
                const unsigned ch = i >> 1;
                const unsigned key_base = (i & 1u) << 6;
                while (w) {
                    unsigned b = (unsigned)__builtin_ctzll(w);
                    w &= w - 1;
                    if (tt::try_vec_grow(dst, dst.size() + 1u))
                        dst.push_back(0x80u | ch | ((key_base | b) << 8));
                }
            }
        }
    };
    static_assert(sizeof(SoundingBits) == 256, "SoundingBits");
    struct ActivePlay {
        ComRef<DirectMusicSegmentStateObj> state;
        ComRef<IDirectMusicAudioPath_> ap;
        std::vector<TimedMidi> events;
        MUSIC_TIME_ length = 1;
        MUSIC_TIME_ loop_start = 0;
        MUSIC_TIME_ loop_end = 0;
        DWORD repeats_left = 0;
        double cur_mt = 0.0;
        size_t next_ev = 0;
        uint64_t last_ns = 0;
        bool finite_auto_end = false;
        SoundingBits sounding;
    };
    std::vector<ActivePlay> active_plays_;
    std::vector<uint32_t> pending_msgs_;
    pthread_cond_t player_cv_{};
    HANDLE player_thr_ = nullptr;
    bool player_spawning_ = false;
    bool player_stop_ = false;
    uint64_t player_gen_ = 0;
    std::atomic<uint32_t> life_refs_{ 1 };
    DWORD prepare_ms_ = 1000;
    DWORD bumper_ms_ = 50;
    float master_tempo_ = 1.0f;
    LONG  master_volume_ = 0;
    char  master_groove_ = 0;
    BOOL  auto_download_ = FALSE;
    REFERENCE_TIME time_offset_ = 0;
    REFERENCE_TIME start_rt_ = 0;
    HANDLE notif_event_ = nullptr;
    std::vector<GUID> notif_types_;
    std::deque<DMUS_NOTIFICATION_PMSG_ *> notif_queue_;
    struct PMsgSlot { ULONG cb = 0; bool sent = false; };
    std::map<void *, PMsgSlot> live_pmsgs_;

    static void free_pmsg_raw(void *ptr)
    {
        if (!ptr || !tt_mem_readable(ptr, sizeof(DMUS_PMSG_))) return;
        DMUS_PMSG_ *pPMSG = (DMUS_PMSG_ *)ptr;
        DMUnknown *t = (DMUnknown *)pPMSG->pTool;
        DMUnknown *g = (DMUnknown *)pPMSG->pGraph;
        DMUnknown *u = (DMUnknown *)pPMSG->punkUser;
        tt_heap_free(pPMSG);
        tt::CallRefs refs;
        if (u) refs.hold(u, dm_callref_release);
        if (g) refs.hold(g, dm_callref_release);
        if (t) refs.hold(t, dm_callref_release);
    }

    static uint64_t mono_ns()
    {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
    }

    struct PlayerStart { DirectMusicPerformanceObj *self; uint64_t gen; };
public:
    struct PlayerSpawnToken {
        DirectMusicPerformanceObj *self = nullptr;
        PlayerStart *ps = nullptr;
        HANDLE stale = nullptr;
        tt_object *stale_obj = nullptr;
        bool worker_ref = false;
        bool spawner_ref = false;
        bool spawning_flag = false;
        PlayerSpawnToken *next_retired = nullptr;
        static inline PlayerSpawnToken *retired_head = nullptr;
        static void drain_retired()
        {
            if (__builtin_expect(!__atomic_load_n(&retired_head, __ATOMIC_ACQUIRE), 1)) return;
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
                mark_spawn_drain();
                return;
            }
            tt::UnwindUndo repush(nullptr, [](void *q) { retire_spawn_token_list(static_cast<PlayerSpawnToken *>(q)); }, /*at_end=*/true);
            PlayerSpawnToken *list = nullptr;
            {
                tt::NoSuspend ns;
                list = __atomic_exchange_n(&retired_head, (PlayerSpawnToken *)nullptr, __ATOMIC_ACQ_REL);
                repush.held(list);
            }
            while (list) {
                PlayerSpawnToken *cur = list;
                {
                    tt::NoSuspend ns;
                    list = cur->next_retired;
                    repush.held(list);
                    cur->next_retired = nullptr;
                }
                DirectMusicPerformanceObj *s = cur->self;
                PlayerStart *p = cur->ps;
                HANDLE st = cur->stale;
                tt_object *st_obj = cur->stale_obj;
                bool wref = cur->worker_ref, sref = cur->spawner_ref;
                delete cur;
                delete p;
                if (st && st_obj) tt_handle_close_if(st, st_obj);
                if (st_obj) tt_object_release(st_obj);
                if (wref && s) s->drop_life_ref(/*host_only=*/true);
                if (sref && s) s->drop_life_ref(/*host_only=*/true);
            }
            repush.end();
        }
    };
private:

    /* Detach all guest COM refs/pmsgs without calling guest Release/tt_heap_free (host-only teardown). */
    void detach_all_host_only()
    {
        notif_queue_.clear();
        live_pmsgs_.clear();
        for (auto &ap : active_plays_) { (void)ap.state.detach(); (void)ap.ap.detach(); }
        active_plays_.clear();
        for (auto &p : playing_) (void)p.detach();
        playing_.clear();
        for (auto &p : ports_) (void)p.detach();
        ports_.clear();
        for (auto &kv : pchannels_) (void)kv.second.port.detach();
        pchannels_.clear();
        (void)clock_.detach();
        (void)graph_.detach();
        (void)default_ap_.detach();
        (void)dsound_.detach();
        (void)dmusic_.detach();
    }
    /* Pop and release one guest COM ref / pmsg at a time under chained-SEH retry; returns false when drained. */
    bool drain_one_locked()
    {
        void *pmsg = nullptr;
        tt::ComBoxNode<DirectMusicSegmentStateObj> *st = nullptr;
        tt::ComBoxNode<IDirectMusicAudioPath_> *ap = nullptr;
        tt::ComBoxNode<IDirectMusicPort_> *pt = nullptr;
        tt::ComBoxNode<DMReferenceClock> *clk = nullptr;
        tt::ComBoxNode<IDirectMusicGraph_> *gr = nullptr;
        tt::ComBoxNode<DMUnknown> *ds = nullptr;
        tt::ComBoxNode<IDirectMusic8_> *dm = nullptr;
        {
            tt::SysvScopedLock l(mtx_);
            inited_ = false;
            audiopaths_in_use_ = false;
            player_stop_ = false;
            pending_msgs_.clear();
            notif_types_.clear();
            if (!notif_queue_.empty()) {
                DMUS_NOTIFICATION_PMSG_ *np = notif_queue_.front();
                notif_queue_.pop_front();
                live_pmsgs_.erase(np);
                pmsg = np;
            } else if (!live_pmsgs_.empty()) {
                auto it = live_pmsgs_.begin();
                pmsg = it->first;
                live_pmsgs_.erase(it);
            } else if (!active_plays_.empty()) {
                auto &a = active_plays_.back();
                if ((st = a.state.detach()) != nullptr) {
                } else if ((ap = a.ap.detach()) != nullptr) {
                } else {
                    active_plays_.pop_back();
                    return true;
                }
            } else if (!playing_.empty()) {
                st = playing_.back().detach();
                playing_.pop_back();
            } else if (!ports_.empty()) {
                pt = ports_.back().detach();
                ports_.pop_back();
            } else if (!pchannels_.empty()) {
                auto it = pchannels_.begin();
                pt = it->second.port.detach();
                pchannels_.erase(it);
            } else if ((clk = clock_.detach()) != nullptr) {
            } else if ((gr = graph_.detach()) != nullptr) {
            } else if ((ap = default_ap_.detach()) != nullptr) {
            } else if ((ds = dsound_.detach()) != nullptr) {
            } else if ((dm = dmusic_.detach()) != nullptr) {
            } else {
                return false;
            }
        }
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (pmsg) free_pmsg_raw(pmsg);
        else if (st) st->release();
        else if (ap) ap->release();
        else if (pt) pt->release();
        else if (clk) clk->release();
        else if (gr) gr->release();
        else if (ds) ds->release();
        else if (dm) dm->release();
        return true;
    }
    [[gnu::noinline, gnu::cold]] static void drain_and_drop(void *p)
    {
        auto *self = static_cast<DirectMusicPerformanceObj *>(p);
        if (!self) return;
        if (!tt_unwind_ending && tt_thread_has_teb() && tt_nosuspend == 0) {
            tt::UnwindUndo retry(self, drain_and_drop, false, true);
            while (self->drain_one_locked()) {}
            retry.end();
        }
        self->drop_life_ref();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DirectMusicPerformanceObj *>(p);
        if (!self) return;
        if (tt_unwind_ending || !tt_thread_has_teb() || tt_nosuspend != 0) {
            self->detach_all_host_only();
            delete self;
            return;
        }
        tt::UnwindUndo retry(self, destroy, false, true);
        while (self->drain_one_locked()) {}
        retry.end();
        delete self;
    }
    void add_life_ref() { life_refs_.fetch_add(1, std::memory_order_acq_rel); }
    void drop_life_ref(bool host_only = false)
    {
        if (life_refs_.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            if (host_only) {
                detach_all_host_only();
                delete this;
            } else {
                destroy(this);
            }
        }
    }
    static void mark_spawn_drain();
    static void retire_spawn_token(PlayerSpawnToken *tok);
    static void retire_spawn_token_list(PlayerSpawnToken *list);
    static void undo_player_spawn(void *p)
    {
        auto *tok = static_cast<PlayerSpawnToken *>(p);
        if (!tok) return;
        if (tok->spawning_flag && tok->self) {
            tt::PlainLock l(tok->self->mtx_);
            tok->self->player_spawning_ = false;
            tok->self->player_gen_++;
            pthread_cond_broadcast(&tok->self->player_cv_);
        }
        retire_spawn_token(tok);
    }

    static bool is_parked_play(const ActivePlay &p)
    {
        return !p.finite_auto_end && p.repeats_left == 0 &&
               p.next_ev >= p.events.size() && p.cur_mt >= (double)p.length;
    }

    bool all_plays_parked() const
    {
        for (const auto &p : active_plays_)
            if (!is_parked_play(p)) return false;
        return true;
    }

    static DWORD WINAPI player_thread_entry(void *arg)
    {
        auto *ps = static_cast<PlayerStart *>(arg);
        DirectMusicPerformanceObj *self = ps->self;
        uint64_t gen = ps->gen;
        delete ps;
        self->player_loop(gen);
        self->drop_life_ref();
        return 0;
    }

    void player_loop(uint64_t my_gen)
    {
        using OpenFn = UINT (WINAPI *)(HANDLE *, UINT, DWORD_PTR, DWORD_PTR, DWORD);
        using ShortFn = UINT (WINAPI *)(HANDLE, DWORD);
        using VolFn = UINT (WINAPI *)(HANDLE, DWORD);
        using CloseFn = UINT (WINAPI *)(HANDLE);
        auto mopen  = DM_API("winmm", "midiOutOpen", OpenFn);
        auto mshort = DM_API("winmm", "midiOutShortMsg", ShortFn);
        auto mvol   = DM_API("winmm", "midiOutSetVolume", VolFn);
        auto mreset = DM_API("winmm", "midiOutReset", CloseFn);
        auto mclose = DM_API("winmm", "midiOutClose", CloseFn);
        HANDLE hmo = nullptr;
        DWORD applied_vol = 0xFFFFFFFFu;
        bool vol_set = false;

        std::vector<uint32_t> batch;
        std::vector<ActivePlay> finished_plays;
        (void)tt::try_vec_grow(batch, 64u);

        for (;;) {
            batch.clear();
            finished_plays.clear();
            bool want_open = false;
            DWORD want_vol = 0xFFFFu | (0xFFFFu << 16);
            uint64_t sleep_ns = 0;

            {
                tt::SysvScopedLock l(mtx_);
                auto should_stop = [&]() { return player_stop_ || player_gen_ != my_gen || tt_process_in_exit_process(); };
                while (!should_stop() && pending_msgs_.empty() && all_plays_parked()) {
                    tt_cond_wait_look(&player_cv_, &mtx_);
                }
                if (should_stop()) break;

                if (!pending_msgs_.empty()) {
                    if (tt::try_vec_grow(batch, batch.size() + pending_msgs_.size()))
                        batch.insert(batch.end(), pending_msgs_.begin(), pending_msgs_.end());
                    pending_msgs_.clear();
                }

                uint64_t now = mono_ns();
                double tempo = (master_tempo_ >= 0.01f && master_tempo_ <= 100.0f) ? (double)master_tempo_ : 1.0;
                double ticks_per_ns = (1536.0 * tempo) / 1e9; /* 120 BPM * 768 PPQ = 1536 ticks/s */

                LONG ap_vol = 0;
                if (!active_plays_.empty()) {
                    want_open = true;
                    if (active_plays_.back().ap) {
                        ap_vol = DirectMusicAudioPathObj::safe_volume_of(active_plays_.back().ap.get());
                    } else if (default_ap_) {
                        ap_vol = DirectMusicAudioPathObj::safe_volume_of(default_ap_.get());
                    }
                }
                LONG total_db100 = std::clamp<LONG>(master_volume_ + ap_vol, -9600, 0);
                double gain = total_db100 <= -9600 ? 0.0 : std::pow(10.0, (double)total_db100 / 2000.0);
                DWORD v16 = (DWORD)std::clamp<long>((long)(gain * 65535.0 + 0.5), 0L, 65535L);
                want_vol = v16 | (v16 << 16);

                uint64_t min_wait_ns = 12000000ull; /* 12 ms ceiling */
                bool any_advancing = false;
                for (auto it = active_plays_.begin(); it != active_plays_.end(); ) {
                    ActivePlay &p = *it;
                    if (is_parked_play(p)) {
                        p.last_ns = now;
                        ++it;
                        continue;
                    }
                    uint64_t dt = now > p.last_ns ? (now - p.last_ns) : 0;
                    p.last_ns = now;
                    p.cur_mt += (double)dt * ticks_per_ns;

                    bool done_seg = false;
                    while (!done_seg) {
                        MUSIC_TIME_ pass_end = (p.repeats_left > 0 && p.loop_end > p.loop_start) ? p.loop_end : p.length;
                        if (pass_end <= 0) pass_end = 1;
                        double limit = std::min<double>(p.cur_mt, (double)pass_end);
                        while (p.next_ev < p.events.size() && (double)p.events[p.next_ev].mt <= limit) {
                            const TimedMidi &ev = p.events[p.next_ev++];
                            if (tt::try_vec_grow(batch, batch.size() + 1))
                                batch.push_back(ev.msg);
                            if (ev.kind == 1) {
                                p.sounding.set(ev.note_key);
                            } else if (ev.kind == 2) {
                                p.sounding.clear(ev.note_key);
                            }
                        }
                        if (p.cur_mt >= (double)pass_end) {
                            if (p.repeats_left > 0) {
                                const bool inf_rep = (p.repeats_left == 0xFFFFFFFFu);
                                if (!inf_rep) p.repeats_left--;
                                p.sounding.drain_note_offs(batch);
                                double span = (double)pass_end - (double)p.loop_start;
                                double over = p.cur_mt - (double)pass_end;
                                if (span > 0.0 && over >= span) {
                                    if (inf_rep) {
                                        over = std::fmod(over, span);
                                    } else if (p.repeats_left > 0) {
                                        double skip = std::floor(over / span);
                                        DWORD take = skip >= (double)p.repeats_left ? p.repeats_left : (DWORD)skip;
                                        p.repeats_left -= take;
                                        over -= (double)take * span;
                                        if (over < 0.0) over = 0.0;
                                    }
                                }
                                double next_mt = (double)p.loop_start + over;
                                p.next_ev = 0;
                                while (p.next_ev < p.events.size() && p.events[p.next_ev].mt < p.loop_start)
                                    p.next_ev++;
                                if (!(span > 0.0) || !(next_mt < p.cur_mt)) {
                                    p.cur_mt = (double)p.loop_start;
                                    break;
                                }
                                p.cur_mt = next_mt;
                            } else if (p.finite_auto_end) {
                                p.sounding.drain_note_offs(batch);
                                p.state.get()->set_seek(p.length);
                                p.state.get()->mark_finished();
                                done_seg = true;
                            } else {
                                p.cur_mt = (double)p.length;
                                break;
                            }
                        } else {
                            break;
                        }
                    }

                    if (done_seg && tt::try_vec_grow(finished_plays, finished_plays.size() + 1)) {
                        DirectMusicSegmentStateObj *raw = p.state.get();
                        for (auto pit = playing_.begin(); pit != playing_.end(); ++pit) {
                            if (pit->get() == raw) { playing_.erase(pit); break; }
                        }
                        finished_plays.push_back(std::move(p));
                        it = active_plays_.erase(it);
                    } else {
                        p.state.get()->set_seek((MUSIC_TIME_)p.cur_mt);
                        if (!is_parked_play(p)) {
                            any_advancing = true;
                            MUSIC_TIME_ pass_end = (p.repeats_left > 0 && p.loop_end > p.loop_start) ? p.loop_end : p.length;
                            double next_mt = (double)pass_end;
                            if (p.next_ev < p.events.size() && (double)p.events[p.next_ev].mt < next_mt)
                                next_mt = (double)p.events[p.next_ev].mt;
                            double rem = next_mt - p.cur_mt;
                            if (rem > 0.0 && ticks_per_ns > 0.0) {
                                uint64_t rem_ns = (uint64_t)(rem / ticks_per_ns);
                                if (rem_ns < min_wait_ns) min_wait_ns = rem_ns;
                            }
                        }
                        ++it;
                    }
                }
                sleep_ns = any_advancing ? std::max<uint64_t>(min_wait_ns, 2000000ull) : 0;
            }

            if (want_open && !hmo && mopen) {
                (void)mopen(&hmo, 0xFFFFFFFFu, 0, 0, 0);
            }
            if (hmo) {
                if ((!vol_set || want_vol != applied_vol) && mvol) {
                    (void)mvol(hmo, want_vol);
                    applied_vol = want_vol;
                    vol_set = true;
                }
                if (mshort) {
                    for (uint32_t msg : batch) (void)mshort(hmo, msg);
                }
            }
            finished_plays.clear();

            if (sleep_ns > 0) {
                struct timespec ts{};
                clock_gettime(CLOCK_MONOTONIC, &ts);
                int64_t deadline_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec + (int64_t)sleep_ns;
                tt::SysvScopedLock l(mtx_);
                if (!player_stop_ && player_gen_ == my_gen && !tt_process_in_exit_process() && !all_plays_parked() && pending_msgs_.empty())
                    tt_cond_wait_look(&player_cv_, &mtx_, deadline_ns);
            }
        }

        if (hmo) {
            if (mreset) (void)mreset(hmo);
            if (mclose) (void)mclose(hmo);
        }
    }

    void enqueue_segment_playback(IDirectMusicSegment8_ *seg, DirectMusicSegmentStateObj *st, IDirectMusicAudioPath_ *ap)
    {
        if (!seg || !st) return;
        MUSIC_TIME_ len = 1, sp = 0, ls = 0, le = 0;
        DWORD reps = 0;
        if (tt_probe_com_slots(seg, { 3 }))  { tt::AppCall app; (void)seg->GetLength(&len); }
        if (tt_probe_com_slots(seg, { 22 })) { tt::AppCall app; (void)seg->GetStartPoint(&sp); }
        if (tt_probe_com_slots(seg, { 24 })) { tt::AppCall app; (void)seg->GetLoopPoints(&ls, &le); }
        if (tt_probe_com_slots(seg, { 5 }))  { tt::AppCall app; (void)seg->GetRepeats(&reps); }
        if (len <= 0) len = 1;
        if (sp < 0 || sp >= len) sp = 0;
        if (ls < 0 || ls >= len) ls = 0;
        if (le <= ls || le > len) le = len;

        std::vector<MidiSegEvent> raw_evs = DirectMusicSegmentObj::copy_midi_events(seg, nullptr);
        ActivePlay play;
        play.state = ComRef<DirectMusicSegmentStateObj>::retain(st);
        play.ap = ComRef<IDirectMusicAudioPath_>::retain(ap);
        play.length = len;
        play.loop_start = ls;
        play.loop_end = le;
        play.repeats_left = reps;
        play.cur_mt = (double)sp;
        play.last_ns = mono_ns();
        play.finite_auto_end = (len > 1) || !raw_evs.empty();

        for (const auto &ev : raw_evs) {
            if (!tt::try_vec_grow(play.events, play.events.size() + 3)) break;
            uint8_t ch = (uint8_t)(ev.pchannel & 0x0Fu);
            if (ev.kind == MidiSegEvent::Patch) {
                play.events.push_back({ ev.mt, (uint32_t)(0xB0u | ch | ((uint32_t)ev.msb << 16)), 0, 0 });
                play.events.push_back({ ev.mt, (uint32_t)(0xB0u | ch | (32u << 8) | ((uint32_t)ev.lsb << 16)), 0, 0 });
                play.events.push_back({ ev.mt, (uint32_t)(0xC0u | ch | ((uint32_t)(ev.b1 & 0x7Fu) << 8)), 0, 0 });
            } else if (ev.kind == MidiSegEvent::Note) {
                uint8_t key = ev.b1 & 0x7Fu;
                uint8_t vel = ev.b2 & 0x7Fu;
                uint16_t nk = (uint16_t)(((uint16_t)ch << 8) | key);
                play.events.push_back({ ev.mt, (uint32_t)(0x90u | ch | ((uint32_t)key << 8) | ((uint32_t)vel << 16)), 1, nk });
                int64_t raw_off = (int64_t)ev.mt + (int64_t)(ev.dur > 0 ? ev.dur : 1);
                MUSIC_TIME_ off_mt = (MUSIC_TIME_)std::min<int64_t>(raw_off, INT32_MAX);
                play.events.push_back({ off_mt, (uint32_t)(0x80u | ch | ((uint32_t)key << 8)), 2, nk });
            } else if (ev.status >= 0x80u && ev.status < 0xF0u) {
                uint32_t m = (uint32_t)((ev.status & 0xF0u) | ch) | ((uint32_t)(ev.b1 & 0x7Fu) << 8) | ((uint32_t)(ev.b2 & 0x7Fu) << 16);
                play.events.push_back({ ev.mt, m, 0, 0 });
            }
        }
        std::stable_sort(play.events.begin(), play.events.end(),
            [](const TimedMidi &a, const TimedMidi &b) { return a.mt < b.mt; });
        while (play.next_ev < play.events.size() && play.events[play.next_ev].mt < sp)
            play.next_ev++;
        st->set_seek(sp);

        PlayerSpawnToken::drain_retired();
        bool need_spawn = false;
        uint64_t spawn_gen = 0;
        PlayerSpawnToken *tok = nullptr;
        PlayerStart *ps = nullptr;
        tt::UnwindUndo spawn_undo(nullptr, undo_player_spawn, /*at_end=*/true);
        {
            tt::SysvScopedLock l(mtx_);
            if (!inited_ || st->is_finished<true>() || !tt::try_vec_grow(active_plays_, active_plays_.size() + 1)) return;
            active_plays_.push_back(std::move(play));
            if (!player_thr_ && !player_spawning_ && !player_stop_) {
                tok = new (std::nothrow) PlayerSpawnToken();
                ps = tok ? new (std::nothrow) PlayerStart{ this, player_gen_ } : nullptr;
                if (tok && ps) {
                    player_spawning_ = true;
                    spawn_gen = player_gen_;
                    tok->self = this;
                    tok->ps = ps;
                    tok->worker_ref = true;
                    tok->spawner_ref = true;
                    tok->spawning_flag = true;
                    add_life_ref(); /* owned by player_thread_entry */
                    add_life_ref(); /* owned by this spawner until post-spawn cleanup completes */
                    spawn_undo.held(tok);
                    tt_nosuspend_enter();
                    need_spawn = true;
                } else {
                    delete ps;
                    delete tok;
                    tok = nullptr;
                    ps = nullptr;
                }
            }
            pthread_cond_broadcast(&player_cv_);
        }
        if (need_spawn) {
            DWORD err = 0;
            tok->ps = nullptr;
            tok->worker_ref = false;
            HANDLE h = tt_thread_create_native((void *)player_thread_entry, ps, &err);
            tt_object *h_obj = h ? tt_handle_get(h, TT_OBJ_THREAD) : nullptr;
            if (h) {
                tok->stale = h; /* owned by tok until published to player_thr_ or closed */
                tok->stale_obj = h_obj;
            } else {
                tok->ps = ps;
                tok->worker_ref = true;
            }
            HANDLE stale = nullptr;
            bool join_stale = false;
            {
                tt::SysvScopedLock l(mtx_);
                if (h) {
                    if (!player_stop_ && player_gen_ == spawn_gen) {
                        player_thr_ = h;
                        tok->stale = nullptr;
                        player_spawning_ = false;
                        tok->spawning_flag = false;
                        pthread_cond_broadcast(&player_cv_);
                    } else {
                        stale = h;
                        join_stale = !tt_process_in_exit_process();
                        if (!join_stale) {
                            player_spawning_ = false;
                            tok->spawning_flag = false;
                            pthread_cond_broadcast(&player_cv_);
                        }
                    }
                } else {
                    player_spawning_ = false;
                    tok->spawning_flag = false;
                    pthread_cond_broadcast(&player_cv_);
                }
            }
            tt_nosuspend_leave();
            if (!h) {
                PlayerStart *dead_ps = nullptr;
                {
                    tt::NoSuspend ns;
                    dead_ps = tok->ps;
                    tok->ps = nullptr;
                    tok->worker_ref = false;
                }
                delete dead_ps;
                drop_life_ref();
            } else if (!stale) {
                tt_object *drop_obj = nullptr;
                {
                    tt::NoSuspend ns;
                    drop_obj = tok->stale_obj;
                    tok->stale_obj = nullptr;
                }
                if (drop_obj) tt_object_release(drop_obj);
            }
            if (stale) {
                if (join_stale) {
                    using WaitFn = DWORD (WINAPI *)(HANDLE, DWORD);
                    if (auto wf = DM_API("kernel32", "WaitForSingleObject", WaitFn))
                        wf(stale, 0xFFFFFFFFu /* INFINITE */);
                }
                tt_object *stale_obj = nullptr;
                {
                    tt::NoSuspend ns;
                    tok->stale = nullptr;
                    stale_obj = tok->stale_obj;
                    tok->stale_obj = nullptr;
                }
                if (stale_obj) { tt_handle_close_if(stale, stale_obj); tt_object_release(stale_obj); }
                if (join_stale) {
                    tt::SysvScopedLock l(mtx_);
                    player_spawning_ = false;
                    tok->spawning_flag = false;
                    pthread_cond_broadcast(&player_cv_);
                }
            }
            {
                tt::NoSuspend ns;
                spawn_undo.end();
                tok->spawner_ref = false;
            }
            delete tok;
            drop_life_ref();
        }
    }

    void stop_player_thread()
    {
        HANDLE thr = nullptr;
        {
            tt::SysvScopedLock l(mtx_);
            player_stop_ = true;
            player_gen_++;
            pthread_cond_broadcast(&player_cv_);
            while (player_spawning_ && !tt_process_in_exit_process()) tt_cond_wait_look(&player_cv_, &mtx_);
            thr = player_thr_;
            player_thr_ = nullptr;
        }
        if (thr) {
            if (!tt_process_in_exit_process()) {
                using WaitFn = DWORD (WINAPI *)(HANDLE, DWORD);
                if (auto wf = DM_API("kernel32", "WaitForSingleObject", WaitFn))
                    wf(thr, 0xFFFFFFFFu /* INFINITE */);
            }
            using CloseFn = BOOL (WINAPI *)(HANDLE);
            if (auto ch = DM_API("kernel32", "CloseHandle", CloseFn)) ch(thr);
        }
    }

    void release_all_resources(bool free_guest_pmsgs)
    {
        stop_player_thread();
        ComRef<IDirectMusic8_> dm;
        ComRef<DMUnknown> ds;
        ComRef<IDirectMusicAudioPath_> ap;
        ComRef<IDirectMusicGraph_> gr;
        ComRef<DMReferenceClock> clk;
        std::vector<ComRef<IDirectMusicPort_>> ps;
        std::vector<ComRef<DirectMusicSegmentStateObj>> pl;
        std::vector<ActivePlay> aplays;
        std::map<DWORD, PChannelMap> pcs;
        std::vector<DMUS_NOTIFICATION_PMSG_ *> nq;
        std::map<void *, PMsgSlot> pmsgs;
        {
            tt::SysvScopedLock l(mtx_);
            inited_ = false;
            audiopaths_in_use_ = false;
            player_stop_ = false;
            dm = std::move(dmusic_);
            ds = std::move(dsound_);
            ap = std::move(default_ap_);
            gr = std::move(graph_);
            clk = std::move(clock_);
            ps.swap(ports_);
            pl.swap(playing_);
            aplays.swap(active_plays_);
            pending_msgs_.clear();
            pcs.swap(pchannels_);
            notif_types_.clear();
            while (!notif_queue_.empty() && tt::try_vec_grow(nq, nq.size() + 1u)) {
                DMUS_NOTIFICATION_PMSG_ *np = notif_queue_.front();
                notif_queue_.pop_front();
                live_pmsgs_.erase(np);
                nq.push_back(np);
            }
            for (DMUS_NOTIFICATION_PMSG_ *np : notif_queue_) live_pmsgs_.erase(np);
            bool need_drain = !notif_queue_.empty();
            if (free_guest_pmsgs) pmsgs.swap(live_pmsgs_);
            l.unlock();
            for (DMUS_NOTIFICATION_PMSG_ *np : nq) free_pmsg_raw(np);
            nq.clear();
            while (need_drain) {
                DMUS_NOTIFICATION_PMSG_ *np = nullptr;
                {
                    tt::SysvScopedLock l2(mtx_);
                    if (notif_queue_.empty()) break;
                    np = notif_queue_.front();
                    notif_queue_.pop_front();
                    live_pmsgs_.erase(np);
                }
                free_pmsg_raw(np);
            }
        }
        for (const auto &kv : pmsgs) free_pmsg_raw(kv.first);
        /* All ComRefs destroy here outside mtx_ */
    }

public:
    DirectMusicPerformanceObj() : graph_tearoff_(this), output_tool_(this)
    {
        pthread_condattr_t a;
        pthread_condattr_init(&a);
        pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
        pthread_cond_init(&player_cv_, &a);
        pthread_condattr_destroy(&a);
    }
    ~DirectMusicPerformanceObj()
    {
        pthread_cond_destroy(&player_cv_);
        pthread_mutex_destroy(&mtx_);
    }

    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(DirectMusicPerformanceObj *p)
    {
        p->stop_player_thread();
        drain_and_drop(p);
    }
    ULONG WINAPI Release() override
    {
        uint32_t r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) destroy_cold(this);
        return r;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicPerformance_) ||
            tt_guid_eq(iid, IID_IDirectMusicPerformance2_) || tt_guid_eq(iid, IID_IDirectMusicPerformance8_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicPerformance8_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IDirectMusicGraph_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicGraph_ *>(&graph_tearoff_), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IDirectMusicTool_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicTool8_ *>(&output_tool_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT perf_graph_stamp(DMUS_PMSG_ *pPMSG)
    {
        if (!pPMSG || !tt_mem_writable(pPMSG, sizeof(DMUS_PMSG_))) return E_POINTER;
        DMUS_PMSG_ pre = {};
        if (!tt_probe_peek_copy(&pre, pPMSG, sizeof(pre))) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        bool from_perf = (pre.pGraph == static_cast<void *>(&graph_tearoff_));
        tt::ComBoxPin<IDirectMusicGraph_> gr;
        { tt::SysvScopedLock l(mtx_); gr.set(ComRef<IDirectMusicGraph_>(graph_)); }
        if (!gr) {
            IDirectMusicTool8_ *old_t = (IDirectMusicTool8_ *)pre.pTool;
            AddRef();
            DWORD new_flags = (pre.dwFlags & ~(0x04u | 0x08u | 0x10u | 0x20u)) | 0x08u /* DMUS_PMSGF_TOOL_QUEUE */;
            if (!tt::com_poke_ptr_ms(&pPMSG->pTool, static_cast<IDirectMusicTool8_ *>(&output_tool_)) ||
                !tt::com_poke_u32_ms(&pPMSG->dwFlags, new_flags)) {
                (void)tt::com_poke_ptr_ms(&pPMSG->pTool, old_t);
                Release();
                return E_POINTER;
            }
            dm_guest_release(old_t);
            return S_OK;
        }
        if (pre.pTool == static_cast<void *>(&output_tool_)) {
            IDirectMusicTool8_ *old_t = (IDirectMusicTool8_ *)pre.pTool;
            if (!tt::com_clear(&pPMSG->pTool)) return E_POINTER;
            dm_guest_release(old_t);
            return DMUS_S_LAST_TOOL_;
        }
        HRESULT hr = E_FAIL;
        if (tt_probe_com_iface(gr.get(), 4, true)) {
            tt::AppCall app;
            hr = gr.get()->StampPMsg(pPMSG);
        }
        DMUS_PMSG_ post = {};
        if (!tt_probe_peek_copy(&post, pPMSG, sizeof(post))) return E_POINTER;
        if (hr == S_OK && post.pGraph != static_cast<IDirectMusicGraph_ *>(&graph_tearoff_)) {
            IDirectMusicGraph_ *old_g = (IDirectMusicGraph_ *)post.pGraph;
            AddRef();
            void *ng = static_cast<IDirectMusicGraph_ *>(&graph_tearoff_);
            if (!put_guest(&pPMSG->pGraph, ng)) { Release(); return E_POINTER; }
            dm_guest_release(old_g);
        } else if (hr == DMUS_S_LAST_TOOL_ && from_perf) {
            IDirectMusicTool8_ *old_t = (IDirectMusicTool8_ *)post.pTool;
            IDirectMusicGraph_ *old_g = (IDirectMusicGraph_ *)post.pGraph;
            AddRef();
            void *nt = static_cast<IDirectMusicTool8_ *>(&output_tool_);
            void *ng = nullptr;
            if (!put_guest(&pPMSG->pTool, nt) || !put_guest(&pPMSG->pGraph, ng)) {
                (void)tt::com_poke_ptr_ms(&pPMSG->pTool, old_t);
                Release();
                return E_POINTER;
            }
            dm_guest_release(old_t);
            dm_guest_release(old_g);
            return S_OK;
        }
        return hr;
    }
    HRESULT perf_graph_insert(IDirectMusicTool8_ *, DWORD *, DWORD, LONG) { return E_NOTIMPL; }
    HRESULT perf_graph_get(DWORD, IDirectMusicTool8_ **out) { if (out) (void)tt::com_clear(out); return E_NOTIMPL; }
    HRESULT perf_graph_remove(IDirectMusicTool8_ *) { return E_NOTIMPL; }

    HRESULT WINAPI Init(IDirectMusic8_ **ppDirectMusic, void *pDirectSound, HWND hWnd) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        IDirectMusic8_ *in_dm = nullptr;
        if (ppDirectMusic) {
            if (!tt_mem_writable(ppDirectMusic, sizeof(void *)) ||
                !tt_probe_peek_copy(&in_dm, ppDirectMusic, sizeof(in_dm)))
                return E_POINTER;
        }
        if (pDirectSound && !tt_probe_com_iface(pDirectSound, 3, true)) return E_POINTER;
        {
            tt::SysvScopedLock l(mtx_);
            if (inited_) return DMUS_E_ALREADY_INITED_;
        }
        tt::ComBoxPin<IDirectMusic8_> dm;
        bool created_dm = false;
        if (in_dm) {
            if (!tt_probe_com_iface(in_dm, 12, true)) return E_POINTER;
            dm.set(ComRef<IDirectMusic8_>::retain(in_dm));
        } else {
            IDirectMusic8_ *raw = new (std::nothrow) DirectMusicObj();
            if (!raw) return E_OUTOFMEMORY;
            dm.set(ComRef<IDirectMusic8_>::adopt(raw));
            if (!dm) return E_OUTOFMEMORY;
            created_dm = true;
        }
        tt::ComBoxPin<DMUnknown> ds(ComRef<DMUnknown>::retain((DMUnknown *)pDirectSound));
        if (dm && tt_probe_com_iface(dm.get(), 12, true)) {
            tt::AppCall app;
            (void)dm.get()->SetDirectSound(ds.get(), hWnd);
        }
        DMReferenceClock *raw_clk = nullptr;
        if (dm && tt_probe_com_iface(dm.get(), 8, true)) {
            tt::AppCall app;
            (void)dm.get()->GetMasterClock(nullptr, &raw_clk);
        }
        if (!raw_clk) raw_clk = new (std::nothrow) DmMasterClock();
        tt::ComBoxPin<DMReferenceClock> clk(ComRef<DMReferenceClock>::adopt(raw_clk));

        bool won = false;
        REFERENCE_TIME init_rt = 0;
        if (clk && tt_probe_com_iface(clk.get(), 4, true)) {
            tt::AppCall app;
            (void)clk.get()->GetTime(&init_rt);
        }
        else init_rt = monotonic_reftime();
        {
            tt::SysvScopedLock l(mtx_);
            if (!inited_) {
                if (auto *n = dm.node()) { n->pin(); dmusic_ = ComRef<IDirectMusic8_>(n); }
                if (auto *n = ds.node()) { n->pin(); dsound_ = ComRef<DMUnknown>(n); }
                if (auto *n = clk.node()) { n->pin(); clock_ = ComRef<DMReferenceClock>(n); }
                start_rt_ = init_rt;
                inited_ = true;
                won = true;
            }
        }
        if (!won) return DMUS_E_ALREADY_INITED_;
        if (ppDirectMusic && created_dm) {
            if (!tt::com_addref_safe(dm.get())) return E_POINTER;
            if (!put_guest(ppDirectMusic, dm.get())) { dm_callref_release(dm.get()); return E_POINTER; }
        }
        return S_OK;
    }

    HRESULT WINAPI InitAudio(IDirectMusic8_ **ppDirectMusic, void **ppDirectSound, HWND hWnd,
                             DWORD dwDefaultPathType, DWORD dwPChannelCount, DWORD, DMUS_AUDIOPARAMS_ *pParams) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        if (ppDirectMusic && !tt_mem_writable(ppDirectMusic, sizeof(void *))) return E_POINTER;
        void *ds_in = nullptr;
        if (ppDirectSound) {
            if (!tt_mem_writable(ppDirectSound, sizeof(void *)) ||
                !tt_probe_peek_copy(&ds_in, ppDirectSound, sizeof(ds_in)))
                return E_POINTER;
        }
        DMUS_AUDIOPARAMS_ ap_copy = {};
        bool has_params = false;
        if (pParams) {
            if (!tt_mem_readable(pParams, sizeof(DWORD))) return E_POINTER;
            DWORD sz = 0;
            if (!tt_probe_peek_copy(&sz, pParams, sizeof(DWORD))) return E_POINTER;
            if (sz < sizeof(DMUS_AUDIOPARAMS_)) return E_INVALIDARG;
            if (!tt_mem_writable(pParams, sizeof(DMUS_AUDIOPARAMS_))) return E_POINTER;
            if (!tt_probe_peek_copy(&ap_copy, pParams, sizeof(ap_copy))) return E_POINTER;
            has_params = true;
        }
        {
            tt::SysvScopedLock l(mtx_);
            if (inited_) return DMUS_E_ALREADY_INITED_;
        }

        tt::ComBoxPin<IDirectSound_dm> created_ds;
        if (!ds_in) {
            IDirectSound_dm *ds_raw = nullptr;
            if (tt_com_create(CLSID_DirectSound8_, IID_IDirectSound8_, (void **)&ds_raw) < 0 || !ds_raw) {
                (void)tt_com_create(CLSID_DirectSound_, IID_IDirectSound_, (void **)&ds_raw);
            }
            if (ds_raw) {
                created_ds.set(ComRef<IDirectSound_dm>::adopt(ds_raw));
                if (!created_ds) return E_OUTOFMEMORY;
                (void)created_ds.get()->Initialize(nullptr);
                if (hWnd) (void)created_ds.get()->SetCooperativeLevel(hWnd, 2 /* DSSCL_PRIORITY */);
                ds_in = created_ds.get();
            }
        }

        HRESULT hr = Init(ppDirectMusic, ds_in, hWnd);
        if (hr < 0) return hr;

        if (ppDirectSound && created_ds) {
            created_ds.get()->AddRef();
            if (!put_guest(ppDirectSound, static_cast<void *>(created_ds.get()))) {
                created_ds.get()->Release();
                return E_POINTER;
            }
        }

        DWORD req_voices = 64, req_rate = 22050;
        if (has_params) {
            if (ap_copy.dwVoices == 0) ap_copy.dwVoices = 64;
            if (ap_copy.dwSampleRate == 0) ap_copy.dwSampleRate = 22050;
            ap_copy.clsidDefaultSynth = CLSID_DirectMusicSynth_;
            req_voices = ap_copy.dwVoices;
            req_rate = ap_copy.dwSampleRate;
            if (!tt_probe_poke_copy(pParams, &ap_copy, sizeof(ap_copy))) return E_POINTER;
        }

        /* Attach default software synth port */
        tt::ComBoxPin<IDirectMusic8_> dm;
        { tt::SysvScopedLock l(mtx_); dm.set(ComRef<IDirectMusic8_>(dmusic_)); }
        IDirectMusicPort_ *def_port = nullptr;
        tt::CallRefs port_refs;
        DWORD clamped_pc = std::min<DWORD>(dwPChannelCount, 16000u);
        DWORD cgroups = std::max<DWORD>(1u, (clamped_pc + 15u) / 16u);
        if (dm && tt_probe_com_slots(dm.get(), { 5 })) {
            DMUS_PORTPARAMS8_ pp = {};
            pp.dwSize = sizeof(pp);
            pp.dwValidParams = DMUS_PORTPARAMS_VOICES_ | DMUS_PORTPARAMS_CHANNELGROUPS_ |
                               DMUS_PORTPARAMS_AUDIOCHANNELS_ | DMUS_PORTPARAMS_SAMPLERATE_;
            pp.dwVoices = req_voices;
            pp.dwChannelGroups = cgroups;
            pp.dwAudioChannels = 2;
            pp.dwSampleRate = req_rate;
            GUID synth_clsid = CLSID_DirectMusicSynth_;
            HRESULT phr = E_FAIL;
            { tt::AppCall app; phr = dm.get()->CreatePort(&synth_clsid, &pp, &def_port, nullptr); }
            if (phr >= 0 && def_port) {
                port_refs.hold(def_port, dm_callref_release);
                if (tt_probe_com_slots(def_port, { 15 })) { tt::AppCall app; (void)def_port->Activate(TRUE); }
                (void)AddPort(def_port);
            } else {
                def_port = nullptr;
            }
        }
        if (dwDefaultPathType != 0) {
            DWORD pc_count = clamped_pc ? cgroups * 16u : 64u;
            if (def_port) {
                for (DWORD pc = 0; pc < pc_count; ++pc)
                    (void)AssignPChannel(pc, def_port, (pc / 16u) + 1u, pc % 16u);
            }
            { tt::SysvScopedLock l(mtx_); audiopaths_in_use_ = true; }
            IDirectMusicAudioPath_ *path = nullptr;
            if (CreateStandardAudioPath(dwDefaultPathType, pc_count, TRUE, &path) == S_OK && path) {
                port_refs.hold(path, dm_callref_release);
                if (def_port) static_cast<DirectMusicAudioPathObj *>(path)->attach_port(def_port);
                (void)SetDefaultAudioPath(path);
            }
        }
        return S_OK;
    }

    void dispatch_pmsg_through_graph(DMUS_PMSG_ *msg)
    {
        if (!msg) return;
        tt::SelfPin<DMUnknown> self_pin(this);
        HRESULT hr = perf_graph_stamp(msg);
        if (hr != S_OK || !msg->pTool) {
            (void)FreePMsg(msg);
            return;
        }
        tt::Box<std::unordered_set<void *>> visited;
        if (!visited) {
            (void)FreePMsg(msg);
            return;
        }
        for (;;) {
            void *cur_tool = nullptr;
            if (!tt_probe_peek_copy(&cur_tool, &msg->pTool, sizeof(cur_tool)) || !cur_tool) break;
            if (visited->count(cur_tool)) break;
            if (!tt::try_hash_insert_probe(*visited)) break;
            visited->insert(cur_tool);
            IDirectMusicTool8_ *tool = (IDirectMusicTool8_ *)cur_tool;
            if (!tt_probe_com_slots(tool, { 7 })) break;
            HRESULT thr = S_OK;
            {
                tt::CallRefs refs;
                if (!tt::com_addref_safe(tool)) break;
                refs.hold(tool, dm_callref_release);
                { tt::AppCall app; thr = tool->ProcessPMsg(this, msg); }
            }
            if (thr == DMUS_S_FREE_) break;
            if (thr == DMUS_S_REQUEUE_) {
                void *after_tool = nullptr;
                if (!tt_probe_peek_copy(&after_tool, &msg->pTool, sizeof(after_tool))) break;
                if (after_tool == static_cast<void *>(tool)) {
                    if (perf_graph_stamp(msg) != S_OK) break;
                }
                continue;
            }
            break;
        }
        (void)FreePMsg(msg);
    }

    bool has_notif_type(const GUID &g)
    {
        tt::SysvScopedLock l(mtx_);
        for (const GUID &x : notif_types_)
            if (tt_guid_eq(x, g)) return true;
        return false;
    }

    bool graph_has_tool()
    {
        tt::ComBoxPin<IDirectMusicGraph_> gr;
        { tt::SysvScopedLock l(mtx_); gr.set(ComRef<IDirectMusicGraph_>(graph_)); }
        if (!gr || !tt_probe_com_slots(gr.get(), { 5 })) return false;
        IDirectMusicTool8_ *first_tool = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = gr.get()->GetTool(0, &first_tool); }
        if (hr != S_OK || !first_tool) return false;
        tt::com_release_safe(first_tool);
        return true;
    }

    void emit_notif(bool has_tool, bool enqueue, REFERENCE_TIME rt, MUSIC_TIME_ mt,
                    const GUID &type, DWORD opt, DMUnknown *punk_user)
    {
        if (!has_notif_type(type)) return;
        if (has_tool) {
            DMUS_PMSG_ *raw = nullptr;
            if (AllocPMsg(sizeof(DMUS_NOTIFICATION_PMSG_), &raw) == S_OK && raw) {
                auto *n = (DMUS_NOTIFICATION_PMSG_ *)raw;
                n->hdr.rtTime = rt;
                n->hdr.mtTime = mt;
                n->hdr.dwFlags = DMUS_PMSGF_MUSICTIME_ | DMUS_PMSGF_REFTIME_ | DMUS_PMSGF_TOOL_IMMEDIATE_;
                n->hdr.dwGroupID = 0xFFFFFFFFu;
                n->hdr.dwType = DMUS_PMSGT_NOTIFICATION_;
                if (punk_user && tt::com_addref_safe(punk_user)) n->hdr.punkUser = punk_user;
                n->guidNotificationType = type;
                n->dwNotificationOption = opt;
                dispatch_pmsg_through_graph(&n->hdr);
            }
        }
        if (enqueue) {
            DMUS_PMSG_ *raw = nullptr;
            if (AllocPMsg(sizeof(DMUS_NOTIFICATION_PMSG_), &raw) == S_OK && raw) {
                auto *n = (DMUS_NOTIFICATION_PMSG_ *)raw;
                n->hdr.rtTime = rt;
                n->hdr.mtTime = mt;
                n->hdr.dwFlags = DMUS_PMSGF_MUSICTIME_ | DMUS_PMSGF_REFTIME_ | DMUS_PMSGF_TOOL_ATTIME_;
                n->hdr.dwGroupID = 0xFFFFFFFFu;
                n->hdr.dwType = DMUS_PMSGT_NOTIFICATION_;
                if (punk_user && tt::com_addref_safe(punk_user)) n->hdr.punkUser = punk_user;
                n->guidNotificationType = type;
                n->dwNotificationOption = opt;
                HANDLE ev = nullptr;
                bool queued = false;
                {
                    tt::SysvScopedLock l(mtx_);
                    if (dm_deque_can_push(notif_queue_)) {
                        notif_queue_.push_back(n);
                        queued = true;
                        ev = notif_event_;
                    }
                }
                if (!queued) {
                    (void)FreePMsg(&n->hdr);
                } else if (ev) {
                    tt::Ref eo = tt::handle(ev, TT_OBJ_EVENT);
                    if (eo) tt_event_set(eo.get());
                }
            }
        }
    }

    void dispatch_segment_events(IDirectMusicSegment8_ *pSegment, MUSIC_TIME_ start_mt, DirectMusicSegmentStateObj *st)
    {
        bool has_tool = graph_has_tool();
        bool any_notif = false;
        { tt::SysvScopedLock l(mtx_); any_notif = !notif_types_.empty(); }
        if (!has_tool && !any_notif) return;

        REFERENCE_TIME now_rt = 0;
        MUSIC_TIME_ now_mt = start_mt;
        GetTime(&now_rt, start_mt == 0 ? &now_mt : nullptr);
        if (now_rt <= 0) now_rt = 1;
        MUSIC_TIME_ seg_len = 0;
        if (pSegment && tt_probe_com_slots(pSegment, { 3 })) { tt::AppCall app; pSegment->GetLength(&seg_len); }

        emit_notif(has_tool, true, now_rt, now_mt, GUID_NOTIFICATION_PERFORMANCE_, DMUS_NOTIFICATION_MUSICSTARTED_, nullptr);
        emit_notif(has_tool, true, now_rt, now_mt, GUID_NOTIFICATION_SEGMENT_, DMUS_NOTIFICATION_SEGSTART_, st);

        bool has_midi_events = false;
        if (has_tool) {
            bool std_midi = false;
            std::vector<MidiSegEvent> events = DirectMusicSegmentObj::copy_midi_events(pSegment, &std_midi);
            has_midi_events = !events.empty();
            DMUS_PMSG_ *dirty = nullptr;
            if (AllocPMsg(sizeof(DMUS_PMSG_), &dirty) == S_OK && dirty) {
                dirty->rtTime = now_rt;
                dirty->mtTime = now_mt;
                dirty->dwFlags = DMUS_PMSGF_MUSICTIME_ | DMUS_PMSGF_REFTIME_ | DMUS_PMSGF_TOOL_IMMEDIATE_;
                dirty->dwGroupID = 0xFFFFFFFFu;
                dirty->dwType = DMUS_PMSGT_DIRTY_;
                dispatch_pmsg_through_graph(dirty);
            }
            if (std_midi) {
                bool has_patch[16] = {};
                for (const auto &ev : events) {
                    if (ev.kind == MidiSegEvent::Patch && ev.pchannel < 16)
                        has_patch[ev.pchannel] = true;
                }
                for (DWORD ch = 0; ch < 16; ch++) {
                    if (has_patch[ch]) continue;
                    DMUS_PMSG_ *raw = nullptr;
                    if (AllocPMsg(sizeof(DMUS_PATCH_PMSG_), &raw) == S_OK && raw) {
                        auto *pm = (DMUS_PATCH_PMSG_ *)raw;
                        pm->hdr.mtTime = start_mt;
                        pm->hdr.dwFlags = DMUS_PMSGF_MUSICTIME_;
                        pm->hdr.dwPChannel = ch;
                        pm->hdr.dwType = DMUS_PMSGT_PATCH_;
                        pm->byInstrument = 0;
                        dispatch_pmsg_through_graph(raw);
                    }
                }
            }
            for (const auto &ev : events) {
                if (ev.kind == MidiSegEvent::Patch) {
                    DMUS_PMSG_ *raw = nullptr;
                    if (AllocPMsg(sizeof(DMUS_PATCH_PMSG_), &raw) == S_OK && raw) {
                        auto *pm = (DMUS_PATCH_PMSG_ *)raw;
                        pm->hdr.rtTime = now_rt;
                        pm->hdr.mtTime = start_mt + ev.mt;
                        pm->hdr.dwFlags = DMUS_PMSGF_MUSICTIME_ | DMUS_PMSGF_REFTIME_;
                        pm->hdr.dwPChannel = ev.pchannel;
                        pm->hdr.dwVirtualTrackID = 1;
                        pm->hdr.dwGroupID = 1;
                        pm->hdr.dwType = DMUS_PMSGT_PATCH_;
                        pm->byInstrument = ev.b1;
                        pm->byMSB = ev.msb;
                        pm->byLSB = ev.lsb;
                        dispatch_pmsg_through_graph(raw);
                    }
                } else if (ev.kind == MidiSegEvent::Note) {
                    DMUS_PMSG_ *raw = nullptr;
                    if (AllocPMsg(sizeof(DMUS_NOTE_PMSG_), &raw) == S_OK && raw) {
                        auto *nm = (DMUS_NOTE_PMSG_ *)raw;
                        nm->hdr.rtTime = now_rt;
                        nm->hdr.mtTime = start_mt + ev.mt;
                        nm->hdr.dwFlags = DMUS_PMSGF_MUSICTIME_ | DMUS_PMSGF_REFTIME_;
                        nm->hdr.dwPChannel = ev.pchannel;
                        nm->hdr.dwVirtualTrackID = 1;
                        nm->hdr.dwGroupID = 1;
                        nm->hdr.dwType = DMUS_PMSGT_NOTE_;
                        nm->mtDuration = ev.dur;
                        nm->wMusicValue = ev.b1;
                        nm->bMidiValue = ev.b1;
                        nm->bVelocity = ev.b2;
                        nm->bFlags = 1 /* DMUS_NOTEF_NOTEON */;
                        dispatch_pmsg_through_graph(raw);
                    }
                } else {
                    DMUS_PMSG_ *raw = nullptr;
                    if (AllocPMsg(sizeof(DMUS_MIDI_PMSG_), &raw) == S_OK && raw) {
                        auto *mm = (DMUS_MIDI_PMSG_ *)raw;
                        mm->hdr.rtTime = now_rt;
                        mm->hdr.mtTime = start_mt + ev.mt;
                        mm->hdr.dwFlags = DMUS_PMSGF_MUSICTIME_ | DMUS_PMSGF_REFTIME_;
                        mm->hdr.dwPChannel = ev.pchannel;
                        mm->hdr.dwVirtualTrackID = 1;
                        mm->hdr.dwGroupID = 1;
                        mm->hdr.dwType = DMUS_PMSGT_MIDI_;
                        mm->bStatus = ev.status;
                        mm->bByte1 = ev.b1;
                        mm->bByte2 = ev.b2;
                        dispatch_pmsg_through_graph(raw);
                    }
                }
            }
        }
        if (seg_len > 0) {
            emit_notif(has_tool, true, now_rt, now_mt + seg_len - 1450, GUID_NOTIFICATION_SEGMENT_, DMUS_NOTIFICATION_SEGALMOSTEND_, st);
            emit_notif(has_tool, true, now_rt, now_mt + seg_len, GUID_NOTIFICATION_SEGMENT_, DMUS_NOTIFICATION_SEGEND_, st);
            if (has_tool && (start_mt == 0 || has_midi_events)) {
                DMUS_PMSG_ *end_dirty = nullptr;
                if (AllocPMsg(sizeof(DMUS_PMSG_), &end_dirty) == S_OK && end_dirty) {
                    end_dirty->rtTime = now_rt;
                    end_dirty->mtTime = now_mt + seg_len;
                    end_dirty->dwFlags = DMUS_PMSGF_MUSICTIME_ | DMUS_PMSGF_REFTIME_ | DMUS_PMSGF_TOOL_IMMEDIATE_;
                    end_dirty->dwGroupID = 0xFFFFFFFFu;
                    end_dirty->dwType = DMUS_PMSGT_DIRTY_;
                    dispatch_pmsg_through_graph(end_dirty);
                }
            }
            emit_notif(has_tool, true, now_rt, now_mt + seg_len, GUID_NOTIFICATION_PERFORMANCE_, DMUS_NOTIFICATION_MUSICSTOPPED_, nullptr);
        }
    }

    HRESULT WINAPI PlaySegment(IDirectMusicSegment8_ *pSegment, DWORD, int64_t i64StartTime, IDirectMusicSegmentState8_ **ppSegmentState) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        if (ppSegmentState && !tt_probe_out_ptr((void **)ppSegmentState)) return E_POINTER;
        if (!tt_probe_com_slots(pSegment, { 3 })) return E_POINTER;
        tt::ComBoxPin<IDirectMusicAudioPath_> ap;
        {
            tt::SysvScopedLock l(mtx_);
            if (!inited_) return DMUS_E_NOT_INIT_;
            ap.set(ComRef<IDirectMusicAudioPath_>(default_ap_));
        }
        auto *st = new (std::nothrow) DirectMusicSegmentStateObj((MUSIC_TIME_)i64StartTime);
        if (!st) return E_OUTOFMEMORY;
        tt::CallRefs st_refs;
        st_refs.hold(st, dm_callref_release);
        st->init(pSegment, ap.get());
        st->AddRef();
        ComRef<DirectMusicSegmentStateObj> ref = ComRef<DirectMusicSegmentStateObj>::adopt(st);
        if (!ref) return E_OUTOFMEMORY;
        bool oom = false;
        {
            tt::SysvScopedLock l(mtx_);
            if (!tt::try_vec_grow(playing_, playing_.size() + 1)) oom = true;
            else playing_.push_back(std::move(ref));
        }
        if (oom) return E_OUTOFMEMORY;
        enqueue_segment_playback(pSegment, st, ap.get());
        dispatch_segment_events(pSegment, (MUSIC_TIME_)i64StartTime, st);
        if (ppSegmentState) {
            if (!put_guest(ppSegmentState, static_cast<IDirectMusicSegmentState8_ *>(st)))
                return E_POINTER;
            st_refs.give(st);
        }
        return S_OK;
    }

    HRESULT WINAPI PlaySegmentEx(DMUnknown *pSource, WCHAR *, DMUnknown *, DWORD dwFlags, int64_t i64StartTime,
                                 IDirectMusicSegmentState8_ **ppSegmentState, DMUnknown *, DMUnknown *pAudioPath) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        if (ppSegmentState && !tt_probe_out_ptr((void **)ppSegmentState)) return E_POINTER;
        if (!tt_probe_com_slots(pSource, { 0 })) return E_POINTER;
        if (pAudioPath && !tt_probe_com_slots(pAudioPath, { 0 })) return E_POINTER;
        tt::CallRefs refs;
        IDirectMusicSegment8_ *raw_seg = nullptr;
        HRESULT qhr = dm_qi_local(pSource, IID_IDirectMusicSegment8_, (void **)&raw_seg);
        if (qhr < 0 || !raw_seg) {
            raw_seg = nullptr;
            qhr = dm_qi_local(pSource, IID_IDirectMusicSegment_, (void **)&raw_seg);
        }
        if (qhr < 0 || !raw_seg) return E_INVALIDARG;
        refs.hold(raw_seg, dm_callref_release);

        IDirectMusicAudioPath_ *raw_ap = nullptr;
        if (pAudioPath) {
            HRESULT ahr = dm_qi_local(pAudioPath, IID_IDirectMusicAudioPath_, (void **)&raw_ap);
            if (ahr == S_OK && raw_ap) refs.hold(raw_ap, dm_callref_release);
            else raw_ap = nullptr;
        }
        tt::ComBoxPin<IDirectMusicAudioPath_> ap;
        bool is_init = false;
        {
            tt::SysvScopedLock l(mtx_);
            is_init = inited_;
            if (is_init && !raw_ap && !pAudioPath) ap.set(ComRef<IDirectMusicAudioPath_>(default_ap_));
        }
        if (!is_init) return DMUS_E_NOT_INIT_;
        IDirectMusicAudioPath_ *use_ap = raw_ap ? raw_ap : ap.get();

        auto *st = new (std::nothrow) DirectMusicSegmentStateObj((MUSIC_TIME_)i64StartTime);
        if (!st) return E_OUTOFMEMORY;
        refs.hold(st, dm_callref_release);
        st->init(raw_seg, use_ap);
        (void)dwFlags;
        st->AddRef();
        ComRef<DirectMusicSegmentStateObj> ref = ComRef<DirectMusicSegmentStateObj>::adopt(st);
        if (!ref) return E_OUTOFMEMORY;
        bool oom = false;
        {
            tt::SysvScopedLock l(mtx_);
            if (!tt::try_vec_grow(playing_, playing_.size() + 1)) oom = true;
            else playing_.push_back(std::move(ref));
        }
        if (oom) return E_OUTOFMEMORY;
        enqueue_segment_playback(raw_seg, st, use_ap);
        dispatch_segment_events(raw_seg, (MUSIC_TIME_)i64StartTime, st);
        if (ppSegmentState) {
            if (!put_guest(ppSegmentState, static_cast<IDirectMusicSegmentState8_ *>(st)))
                return E_POINTER;
            refs.give(st);
        }
        return S_OK;
    }

    HRESULT WINAPI Stop(IDirectMusicSegment8_ *pSegment, IDirectMusicSegmentState8_ *pSegmentState, MUSIC_TIME_, DWORD) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        std::vector<ComRef<DirectMusicSegmentStateObj>> to_rel;
        std::vector<ActivePlay> stopped_plays;
        {
            tt::SysvScopedLock l(mtx_);
            if (!tt::try_vec_grow(to_rel, playing_.size()) ||
                !tt::try_vec_grow(stopped_plays, active_plays_.size()))
                return E_OUTOFMEMORY;
            for (auto it = playing_.begin(); it != playing_.end(); ) {
                bool match = (!pSegment && !pSegmentState) ||
                             (pSegmentState && static_cast<IDirectMusicSegmentState8_ *>(it->get()) == pSegmentState) ||
                             (pSegment && it->get()->raw_segment() == pSegment);
                if (match) {
                    it->get()->mark_finished();
                    to_rel.push_back(std::move(*it));
                    it = playing_.erase(it);
                } else ++it;
            }
            for (auto it = active_plays_.begin(); it != active_plays_.end(); ) {
                bool match = (!pSegment && !pSegmentState) ||
                             (pSegmentState && static_cast<IDirectMusicSegmentState8_ *>(it->state.get()) == pSegmentState) ||
                             (pSegment && it->state.get()->raw_segment() == pSegment);
                if (match) {
                    it->sounding.drain_note_offs(pending_msgs_);
                    stopped_plays.push_back(std::move(*it));
                    it = active_plays_.erase(it);
                } else ++it;
            }
            if (!stopped_plays.empty()) pthread_cond_broadcast(&player_cv_);
        }
        if (!to_rel.empty() && graph_has_tool()) {
            REFERENCE_TIME now_rt = 0;
            MUSIC_TIME_ now_mt = 0;
            GetTime(&now_rt, &now_mt);
            if (now_rt <= 0) now_rt = 1;
            for (const auto &st : to_rel) {
                emit_notif(true, false, now_rt, now_mt, GUID_NOTIFICATION_SEGMENT_, DMUS_NOTIFICATION_SEGABORT_, st.get());
                DMUS_PMSG_ *dirty = nullptr;
                if (AllocPMsg(sizeof(DMUS_PMSG_), &dirty) == S_OK && dirty) {
                    dirty->rtTime = now_rt;
                    dirty->mtTime = now_mt;
                    dirty->dwFlags = DMUS_PMSGF_MUSICTIME_ | DMUS_PMSGF_REFTIME_ | DMUS_PMSGF_TOOL_IMMEDIATE_;
                    dirty->dwGroupID = 0xFFFFFFFFu;
                    dirty->dwType = DMUS_PMSGT_DIRTY_;
                    dispatch_pmsg_through_graph(dirty);
                }
            }
        }
        return S_OK;
    }

    HRESULT WINAPI StopEx(DMUnknown *pObj, int64_t, DWORD) override
    {
        if (!pObj) return Stop(nullptr, nullptr, 0, 0);
        if (!tt_probe_com_slots(pObj, { 0 })) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        tt::CallRefs refs;
        IDirectMusicSegment8_ *seg = nullptr;
        HRESULT qhr = dm_qi_local(pObj, IID_IDirectMusicSegment8_, (void **)&seg);
        if (qhr == S_OK && seg) {
            refs.hold(seg, dm_callref_release);
            return Stop(seg, nullptr, 0, 0);
        }
        IDirectMusicSegmentState8_ *st = nullptr;
        qhr = dm_qi_local(pObj, IID_IDirectMusicSegmentState8_, (void **)&st);
        if (qhr == S_OK && st) {
            refs.hold(st, dm_callref_release);
            return Stop(nullptr, st, 0, 0);
        }
        return Stop(nullptr, nullptr, 0, 0);
    }

    HRESULT WINAPI GetSegmentState(IDirectMusicSegmentState8_ **ppSegmentState, MUSIC_TIME_) override
    {
        if (!tt_probe_out_ptr((void **)ppSegmentState)) return E_POINTER;
        ComRef<DirectMusicSegmentStateObj> st;
        {
            tt::ScopedLock l(mtx_);
            if (!playing_.empty()) st = playing_.back();
        }
        if (!st) return DMUS_E_NOT_FOUND_;
        return tt::com_publish(ppSegmentState, static_cast<IDirectMusicSegmentState8_ *>(st.get()), st.get());
    }

    HRESULT WINAPI SetPrepareTime(DWORD dwMilliSeconds) override { tt::ScopedLock l(mtx_); prepare_ms_ = dwMilliSeconds; return S_OK; }
    HRESULT WINAPI TT_NOSP GetPrepareTime(DWORD *pdwMilliSeconds) override
    {
        if (!pdwMilliSeconds || !tt_mem_writable(pdwMilliSeconds, sizeof(DWORD))) return E_POINTER;
        DWORD v = 0;
        { tt::ScopedLock l(mtx_); v = prepare_ms_; }
        return put_guest(pdwMilliSeconds, v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetBumperLength(DWORD dwMilliSeconds) override { tt::ScopedLock l(mtx_); bumper_ms_ = dwMilliSeconds; return S_OK; }
    HRESULT WINAPI TT_NOSP GetBumperLength(DWORD *pdwMilliSeconds) override
    {
        if (!pdwMilliSeconds || !tt_mem_writable(pdwMilliSeconds, sizeof(DWORD))) return E_POINTER;
        DWORD v = 0;
        { tt::ScopedLock l(mtx_); v = bumper_ms_; }
        return put_guest(pdwMilliSeconds, v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SendPMsg(DMUS_PMSG_ *pPMSG) override
    {
        if (!pPMSG || !tt_mem_writable(pPMSG, sizeof(DMUS_PMSG_))) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        {
            tt::SysvScopedLock l(mtx_);
            if (!inited_) return DMUS_E_NO_MASTER_CLOCK_;
            auto it = live_pmsgs_.find(pPMSG);
            if (it != live_pmsgs_.end() && it->second.sent) return DMUS_E_ALREADY_SENT_;
        }
        DMUS_PMSG_ snap = {};
        if (!tt_probe_peek_copy(&snap, pPMSG, sizeof(snap))) return E_POINTER;
        DWORD flags = snap.dwFlags;
        if (!(flags & (DMUS_PMSGF_REFTIME_ | DMUS_PMSGF_MUSICTIME_))) return E_INVALIDARG;
        if ((flags & DMUS_PMSGF_MUSICTIME_) && !(flags & DMUS_PMSGF_REFTIME_)) {
            REFERENCE_TIME rt = 0;
            if (music_to_reftime_impl<true>(snap.mtTime, &rt) >= 0) {
                if (!put_guest(&pPMSG->rtTime, rt)) return E_POINTER;
                flags |= DMUS_PMSGF_REFTIME_;
            }
        } else if ((flags & DMUS_PMSGF_REFTIME_) && !(flags & DMUS_PMSGF_MUSICTIME_)) {
            MUSIC_TIME_ mt = 0;
            if (reftime_to_music_impl<true>(snap.rtTime, &mt) >= 0) {
                if (!put_guest(&pPMSG->mtTime, mt)) return E_POINTER;
                flags |= DMUS_PMSGF_MUSICTIME_;
            }
        }
        if (!(flags & (0x04u | 0x08u | 0x10u | 0x20u)))
            flags |= 0x08u /* DMUS_PMSGF_TOOL_QUEUE */;
        if (!tt::com_poke_u32_ms(&pPMSG->dwFlags, flags)) return E_POINTER;
        const bool no_tool = !snap.pTool;   /* the program's memory: read without the lock */
        {
            tt::SysvScopedLock l(mtx_);
            auto it = live_pmsgs_.find(pPMSG);
            if (it != live_pmsgs_.end()) {
                if (it->second.sent) return DMUS_E_ALREADY_SENT_;
                if (no_tool) { it->second.sent = true; return S_OK; }
            } else if (no_tool) {
                return S_OK;
            }
        }
        tt::Box<std::unordered_set<void *>> visited;
        if (!visited) return E_OUTOFMEMORY;
        for (;;) {
            void *cur_tool = nullptr;
            if (!tt_probe_peek_copy(&cur_tool, &pPMSG->pTool, sizeof(cur_tool)) || !cur_tool) break;
            if (visited->count(cur_tool)) break;
            if (!tt::try_hash_insert_probe(*visited)) break;
            visited->insert(cur_tool);
            IDirectMusicTool8_ *tool = (IDirectMusicTool8_ *)cur_tool;
            if (!tt_probe_com_slots(tool, { 7 })) break;
            HRESULT thr = S_OK;
            {
                tt::CallRefs refs;
                if (!tt::com_addref_safe(tool)) break;
                refs.hold(tool, dm_callref_release);
                { tt::AppCall app; thr = tool->ProcessPMsg(this, pPMSG); }
            }
            if (thr == DMUS_S_FREE_) {
                (void)FreePMsg(pPMSG);
                break;
            }
            if (thr == DMUS_S_REQUEUE_) {
                void *after_tool = nullptr;
                if (!tt_probe_peek_copy(&after_tool, &pPMSG->pTool, sizeof(after_tool))) break;
                if (after_tool == static_cast<void *>(tool)) {
                    if (perf_graph_stamp(pPMSG) != S_OK) { (void)FreePMsg(pPMSG); break; }
                }
                continue;
            }
            break;
        }
        return S_OK;
    }
    template <bool Sysv = false> HRESULT music_to_reftime_impl(MUSIC_TIME_ mtTime, REFERENCE_TIME *prtTime)
    {
        if (!prtTime || !tt_mem_writable(prtTime, sizeof(REFERENCE_TIME))) return E_POINTER;
        if (!put_guest(prtTime, (REFERENCE_TIME)0)) return E_POINTER;
        REFERENCE_TIME base = 0;
        {
            std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(mtx_);
            if (!inited_) return DMUS_E_NO_MASTER_CLOCK_;
            base = start_rt_;
        }
        /* Default 120 BPM: 1 beat (768 ticks) = 5,000,000 * 100ns */
        REFERENCE_TIME out = base + mul_div_i64((int64_t)mtTime, 5000000, (int64_t)DMUS_PPQ_);
        return put_guest(prtTime, out) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP MusicToReferenceTime(MUSIC_TIME_ mtTime, REFERENCE_TIME *prtTime) override
    {
        return music_to_reftime_impl<false>(mtTime, prtTime);
    }
    template <bool Sysv = false> HRESULT reftime_to_music_impl(REFERENCE_TIME rtTime, MUSIC_TIME_ *pmtTime)
    {
        if (!pmtTime || !tt_mem_writable(pmtTime, sizeof(MUSIC_TIME_))) return E_POINTER;
        if (!put_guest(pmtTime, (MUSIC_TIME_)0)) return E_POINTER;
        REFERENCE_TIME base = 0;
        {
            std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(mtx_);
            if (!inited_) return DMUS_E_NO_MASTER_CLOCK_;
            base = start_rt_;
        }
        int64_t delta = rtTime - base;
        int64_t q = delta / 5000000;
        int64_t r = delta % 5000000;
        int64_t rem = r * (int64_t)DMUS_PPQ_;
        rem += (rem >= 0) ? 2500000 : -2500000;
        MUSIC_TIME_ out = (MUSIC_TIME_)(q * (int64_t)DMUS_PPQ_ + rem / 5000000);
        return put_guest(pmtTime, out) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP ReferenceToMusicTime(REFERENCE_TIME rtTime, MUSIC_TIME_ *pmtTime) override
    {
        return reftime_to_music_impl<false>(rtTime, pmtTime);
    }
    HRESULT WINAPI IsPlaying(IDirectMusicSegment8_ *pSegment, IDirectMusicSegmentState8_ *pSegState) override
    {
        tt::ScopedLock l(mtx_);
        for (const auto &st : playing_) {
            if (st.get()->is_finished()) continue;
            if ((!pSegment && !pSegState) ||
                (pSegState && static_cast<IDirectMusicSegmentState8_ *>(st.get()) == pSegState) ||
                (pSegment && st.get()->raw_segment() == pSegment))
                return S_OK;
        }
        return S_FALSE;
    }
    HRESULT WINAPI GetTime(REFERENCE_TIME *prtNow, MUSIC_TIME_ *pmtNow) override
    {
        if (prtNow && !tt_mem_writable(prtNow, sizeof(REFERENCE_TIME))) return E_POINTER;
        if (pmtNow && !tt_mem_writable(pmtNow, sizeof(MUSIC_TIME_))) return E_POINTER;
        tt::ComBoxPin<DMReferenceClock> clk;
        REFERENCE_TIME off = 0, base = 0;
        {
            tt::SysvScopedLock l(mtx_);
            if (!inited_) return DMUS_E_NOT_INIT_;
            clk.set(ComRef<DMReferenceClock>(clock_));
            off = time_offset_;
            base = start_rt_;
        }
        REFERENCE_TIME now = 0;
        if (clk && tt_probe_com_slots(clk.get(), { 3 })) { tt::AppCall app; (void)clk.get()->GetTime(&now); }
        else now = monotonic_reftime();
        clk.reset();
        now = (REFERENCE_TIME)((uint64_t)now + (uint64_t)off);
        MUSIC_TIME_ mt = (MUSIC_TIME_)mul_div_i64(now - base, (int64_t)DMUS_PPQ_, 5000000);
        if (prtNow && !tt_probe_poke_copy(prtNow, &now, sizeof(now))) return E_POINTER;
        if (pmtNow && !tt_probe_poke_copy(pmtNow, &mt, sizeof(mt))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI AllocPMsg(ULONG cb, DMUS_PMSG_ **ppPMSG) override
    {
        if (!tt_probe_out_ptr((void **)ppPMSG)) return E_POINTER;
        if (cb < sizeof(DMUS_PMSG_)) return E_INVALIDARG;
        void *mem = tt_heap_alloc(cb, true);
        if (!mem) return E_OUTOFMEMORY;
        DMUS_PMSG_ *m = (DMUS_PMSG_ *)mem;
        m->dwSize = cb;
        bool oom = false;
        {
            tt::SysvScopedLock l(mtx_);
            if (!tt::try_alloc_probe(sizeof(decltype(live_pmsgs_)::value_type) + sizeof(void *) * 4u + 64u)) oom = true;
            else live_pmsgs_[mem] = { cb, false };
        }
        if (oom) {
            tt_heap_free(mem);
            return E_OUTOFMEMORY;
        }
        if (!tt_probe_poke_copy(ppPMSG, &m, sizeof m)) {
            bool owned = false;
            {
                tt::SysvScopedLock l(mtx_);
                owned = live_pmsgs_.erase(mem) != 0;
            }
            if (owned) tt_heap_free(mem);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI FreePMsg(DMUS_PMSG_ *pPMSG) override
    {
        if (!pPMSG || !tt_mem_readable(pPMSG, sizeof(DMUS_PMSG_))) return E_POINTER;
        {
            tt::SysvScopedLock l(mtx_);
            auto it = live_pmsgs_.find(pPMSG);
            if (it == live_pmsgs_.end()) return E_INVALIDARG;
            if (it->second.sent) return DMUS_E_CANNOT_FREE_;
            live_pmsgs_.erase(it);
        }
        free_pmsg_raw(pPMSG);
        return S_OK;
    }
    HRESULT WINAPI ClonePMsg(DMUS_PMSG_ *pSrc, DMUS_PMSG_ **ppCopy) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        if (!tt_probe_out_ptr((void **)ppCopy)) return E_POINTER;
        if (!pSrc || !tt_mem_readable(pSrc, sizeof(DMUS_PMSG_))) return E_POINTER;
        ULONG recorded_sz = 0;
        {
            tt::SysvScopedLock l(mtx_);
            auto it = live_pmsgs_.find(pSrc);
            if (it == live_pmsgs_.end()) return E_INVALIDARG;
            recorded_sz = it->second.cb;
        }
        DMUS_PMSG_ hdr = {};
        if (!tt_probe_peek_copy(&hdr, pSrc, sizeof(hdr))) return E_POINTER;
        DWORD sz = hdr.dwSize;
        if (sz < sizeof(DMUS_PMSG_) || sz > recorded_sz || !tt_mem_readable(pSrc, sz)) return E_INVALIDARG;
        void *src_tool = hdr.pTool, *src_graph = hdr.pGraph, *src_user = hdr.punkUser;
        tt::CallRefs refs;
        void *kept_tool = nullptr, *kept_graph = nullptr, *kept_user = nullptr;
        if (src_tool && tt::com_addref_safe((DMUnknown *)src_tool)) {
            kept_tool = src_tool;
            refs.hold(kept_tool, dm_callref_release);
        }
        if (src_graph && tt::com_addref_safe((DMUnknown *)src_graph)) {
            kept_graph = src_graph;
            refs.hold(kept_graph, dm_callref_release);
        }
        if (src_user && tt::com_addref_safe((DMUnknown *)src_user)) {
            kept_user = src_user;
            refs.hold(kept_user, dm_callref_release);
        }
        DMUS_PMSG_ *dst = nullptr;
        HRESULT hr = AllocPMsg(sz, &dst);
        if (hr < 0) return hr;
        if (!tt_probe_peek_copy(dst, pSrc, sz)) { (void)FreePMsg(dst); return E_POINTER; }
        dst->dwSize = sz; /* restore against concurrent guest dwSize tampering */
        dst->pTool = kept_tool;
        dst->pGraph = kept_graph;
        dst->punkUser = kept_user;
        if (!put_guest(ppCopy, dst)) {
            dst->pTool = nullptr; dst->pGraph = nullptr; dst->punkUser = nullptr;
            (void)FreePMsg(dst);
            return E_POINTER;
        }
        if (kept_user) refs.give(kept_user);
        if (kept_graph) refs.give(kept_graph);
        if (kept_tool) refs.give(kept_tool);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetGraph(IDirectMusicGraph_ **ppGraph) override
    {
        if (!tt_probe_out_ptr((void **)ppGraph)) return E_POINTER;
        ComRef<IDirectMusicGraph_> g;
        { tt::ScopedLock l(mtx_); g = graph_; }
        if (!g) return DMUS_E_NOT_FOUND_;
        if (!tt::com_addref_safe(g.get())) return E_POINTER;
        if (!put_guest(ppGraph, g.get())) { dm_callref_release(g.get()); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI SetGraph(IDirectMusicGraph_ *pGraph) override
    {
        if (pGraph && !tt_probe_com_slots(pGraph, { 0 })) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        ComRef<IDirectMusicGraph_> next = ComRef<IDirectMusicGraph_>::retain(pGraph);
        ComRef<IDirectMusicGraph_> old;
        { tt::SysvScopedLock l(mtx_); old = std::move(graph_); graph_ = std::move(next); }
        return S_OK;
    }
    HRESULT WINAPI SetNotificationHandle(HANDLE hNotification, REFERENCE_TIME) override
    {
        tt::ScopedLock l(mtx_);
        notif_event_ = hNotification;
        return S_OK;
    }
    HRESULT WINAPI GetNotificationPMsg(DMUS_NOTIFICATION_PMSG_ **ppMsg) override
    {
        if (!tt_probe_out_ptr((void **)ppMsg)) return E_POINTER;
        DMUS_NOTIFICATION_PMSG_ *msg = nullptr;
        {
            tt::SysvScopedLock l(mtx_);
            if (notif_queue_.empty()) return S_FALSE;
            msg = notif_queue_.front();
            notif_queue_.pop_front();
        }
        if (!put_guest(ppMsg, msg)) {
            bool requeued = false;
            {
                tt::SysvScopedLock l(mtx_);
                if (dm_deque_can_push(notif_queue_)) {
                    notif_queue_.push_front(msg);
                    requeued = true;
                }
            }
            if (!requeued) (void)FreePMsg(&msg->hdr);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI AddNotificationType(const GUID *rguid) override
    {
        GUID g = {};
        if (!read_guid(rguid, g)) return E_POINTER;
        tt::SysvScopedLock l(mtx_);
        for (const GUID &x : notif_types_)
            if (tt_guid_eq(x, g)) return S_FALSE;
        if (!tt::try_vec_grow(notif_types_, notif_types_.size() + 1)) return E_OUTOFMEMORY;
        notif_types_.push_back(g);
        return S_OK;
    }
    HRESULT WINAPI RemoveNotificationType(const GUID *rguid) override
    {
        GUID g = {};
        if (!read_guid(rguid, g)) return E_POINTER;
        tt::SysvScopedLock l(mtx_);
        for (auto it = notif_types_.begin(); it != notif_types_.end(); ++it) {
            if (tt_guid_eq(*it, g)) { notif_types_.erase(it); return S_OK; }
        }
        return S_FALSE;
    }
    HRESULT WINAPI AddPort(IDirectMusicPort_ *pPort) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        if (pPort && !tt_mem_readable(pPort, sizeof(void *))) return E_POINTER;
        if (!pPort) {
            /* NULL port means add default port */
            tt::ComBoxPin<IDirectMusic8_> dm;
            { tt::SysvScopedLock l(mtx_); dm.set(ComRef<IDirectMusic8_>(dmusic_)); }
            if (!dm || !tt_probe_com_slots(dm.get(), { 5 })) return DMUS_E_NOT_INIT_;
            DMUS_PORTPARAMS8_ pp = {}; pp.dwSize = sizeof(pp);
            IDirectMusicPort_ *defp = nullptr;
            GUID synth_clsid = CLSID_DirectMusicSynth_;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = dm.get()->CreatePort(&synth_clsid, &pp, &defp, nullptr); }
            if (hr < 0 || !defp) return hr;
            tt::CallRefs refs;
            refs.hold(defp, dm_callref_release);
            if (tt_probe_com_slots(defp, { 15 })) { tt::AppCall app; (void)defp->Activate(TRUE); }
            refs.give(defp);
            ComRef<IDirectMusicPort_> ref = ComRef<IDirectMusicPort_>::adopt(defp);
            if (!ref) return E_OUTOFMEMORY;
            bool oom = false;
            {
                tt::SysvScopedLock l(mtx_);
                size_t need_ch = 0;
                for (DWORD ch = 0; ch < 16; ++ch)
                    if (pchannels_.find(ch) == pchannels_.end()) need_ch++;
                if (!tt::try_vec_grow(ports_, ports_.size() + 1) ||
                    (need_ch && !tt::try_alloc_probe(need_ch * (sizeof(decltype(pchannels_)::value_type) + 64u)))) {
                    oom = true;
                } else {
                    ports_.push_back(ref);
                    for (DWORD ch = 0; ch < 16; ++ch) {
                        if (pchannels_.find(ch) == pchannels_.end())
                            pchannels_[ch] = { ref, 1, ch };
                    }
                }
            }
            return oom ? E_OUTOFMEMORY : S_OK;
        }
        ComRef<IDirectMusicPort_> ref = ComRef<IDirectMusicPort_>::retain(pPort);
        tt::SysvScopedLock l(mtx_);
        if (!tt::try_vec_grow(ports_, ports_.size() + 1)) return E_OUTOFMEMORY;
        ports_.push_back(std::move(ref));
        return S_OK;
    }
    HRESULT WINAPI RemovePort(IDirectMusicPort_ *pPort) override
    {
        if (!pPort) return E_POINTER;
        ComRef<IDirectMusicPort_> rem;
        {
            tt::ScopedLock l(mtx_);
            for (auto it = ports_.begin(); it != ports_.end(); ++it) {
                if (it->get() == pPort) { rem = std::move(*it); ports_.erase(it); break; }
            }
        }
        return rem ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI AssignPChannelBlock(DWORD dwBlockNum, IDirectMusicPort_ *pPort, DWORD dwGroup) override
    {
        {
            tt::ScopedLock l(mtx_);
            if (audiopaths_in_use_) return DMUS_E_AUDIOPATHS_IN_USE_;
        }
        if (dwBlockNum >= 0x0FFFFFFEu) return E_INVALIDARG;
        for (DWORD i = 0; i < 16; i++) {
            HRESULT hr = AssignPChannel(dwBlockNum * 16 + i, pPort, dwGroup, i);
            if (hr < 0) return hr;
        }
        return S_OK;
    }
    HRESULT WINAPI AssignPChannel(DWORD dwPChannel, IDirectMusicPort_ *pPort, DWORD dwGroup, DWORD dwMChannel) override
    {
        if (dwMChannel >= 16) return E_INVALIDARG;
        if (pPort && !tt_probe_com_slots(pPort, { 0 })) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        ComRef<IDirectMusicPort_> next = ComRef<IDirectMusicPort_>::retain(pPort);
        ComRef<IDirectMusicPort_> old;
        {
            tt::SysvScopedLock l(mtx_);
            if (audiopaths_in_use_) return DMUS_E_AUDIOPATHS_IN_USE_;
            bool need_block = false;
            DWORD base = dwPChannel & ~15u;
            if (next && dwPChannel < 0xFFFFFFF0u) {
                bool block_init = false;
                for (DWORD i = 0; i < 16; i++) {
                    if (pchannels_.find(base + i) != pchannels_.end()) { block_init = true; break; }
                }
                need_block = !block_init;
            }
            auto it = pchannels_.find(dwPChannel);
            size_t need_nodes = need_block ? 16u : ((next && it == pchannels_.end()) ? 1u : 0u);
            if (need_nodes && !tt::try_alloc_probe(need_nodes * (sizeof(decltype(pchannels_)::value_type) + 64u)))
                return E_OUTOFMEMORY;
            if (need_block) {
                for (DWORD i = 0; i < 16; i++)
                    pchannels_[base + i] = { next, 0, i };
                it = pchannels_.find(dwPChannel);
            }
            if (it != pchannels_.end()) old = std::move(it->second.port);
            if (next) pchannels_[dwPChannel] = { std::move(next), dwGroup, dwMChannel };
            else if (it != pchannels_.end()) pchannels_.erase(it);
        }
        return S_OK;
    }
    HRESULT WINAPI PChannelInfo(DWORD dwPChannel, IDirectMusicPort_ **ppPort, DWORD *pdwGroup, DWORD *pdwMChannel) override
    {
        if (dwPChannel >= 0xFFFFFFF0u) return E_INVALIDARG;
        if (ppPort && !tt_probe_out_ptr((void **)ppPort)) return E_POINTER;
        if (pdwGroup && !tt_mem_writable(pdwGroup, sizeof(DWORD))) return E_POINTER;
        if (pdwMChannel && !tt_mem_writable(pdwMChannel, sizeof(DWORD))) return E_POINTER;
        ComRef<IDirectMusicPort_> p;
        DWORD grp = 0, mc = 0;
        {
            tt::SysvScopedLock l(mtx_);
            auto it = pchannels_.find(dwPChannel);
            if (it == pchannels_.end()) return E_INVALIDARG;
            p = it->second.port;
            grp = it->second.group;
            mc = it->second.mchan;
        }
        tt::CallRefs refs;
        IDirectMusicPort_ *out_p = nullptr;
        if (ppPort && p) {
            if (!tt::com_addref_safe(p.get())) return E_POINTER;
            out_p = p.get();
            refs.hold(out_p, dm_callref_release);
        }
        if (pdwGroup && !put_guest(pdwGroup, grp)) return E_POINTER;
        if (pdwMChannel && !put_guest(pdwMChannel, mc)) return E_POINTER;
        if (out_p) {
            if (!put_guest(ppPort, out_p)) return E_POINTER;
            refs.give(out_p);
        }
        return S_OK;
    }
    HRESULT WINAPI DownloadInstrument(IDirectMusicInstrument_ *pInst, DWORD dwPChannel, IDirectMusicDownloadedInstrument_ **ppDown,
                                      void *pNoteRanges, DWORD dwNumNoteRanges, IDirectMusicPort_ **ppPort, DWORD *pdwGroup, DWORD *pdwMChannel) override
    {
        if (!pInst || !tt_mem_readable(pInst, sizeof(void *))) return E_POINTER;
        if (!tt_probe_out_ptr((void **)ppDown)) return E_POINTER;
        if (ppPort && !tt_probe_out_ptr((void **)ppPort)) return E_POINTER;
        IDirectMusicPort_ *port = nullptr;
        HRESULT hr = PChannelInfo(dwPChannel, &port, pdwGroup, pdwMChannel);
        if (hr < 0 || !port) return hr < 0 ? hr : E_INVALIDARG;
        tt::CallRefs refs;
        refs.hold(port, dm_callref_release);
        if (!tt_probe_com_slots(port, { 6 })) return E_POINTER;
        { tt::AppCall app; hr = port->DownloadInstrument(pInst, ppDown, pNoteRanges, dwNumNoteRanges); }
        if (hr >= 0 && ppPort) {
            if (!put_guest(ppPort, port)) return E_POINTER;
            refs.give(port);
        }
        return hr;
    }
    HRESULT WINAPI Invalidate(MUSIC_TIME_, DWORD) override { return S_OK; }
    HRESULT WINAPI TT_NOSP GetParam(const GUID *rguidType, DWORD, DWORD, MUSIC_TIME_, MUSIC_TIME_ *pmtNext, void *pParam) override
    {
        GUID g = {};
        if (!read_guid(rguidType, g)) return E_POINTER;
        if (pmtNext && !put_guest(pmtNext, (MUSIC_TIME_)0)) return E_POINTER;
        if (tt_guid_eq(g, GUID_TempoParam_)) {
            if (!pParam || !tt_mem_writable(pParam, sizeof(DMUS_TEMPO_PARAM_))) return E_POINTER;
            DMUS_TEMPO_PARAM_ tp = { 0, 120.0 };
            return tt_probe_poke_copy(pParam, &tp, sizeof(tp)) ? S_OK : E_POINTER;
        }
        return DMUS_E_NOT_FOUND_;
    }
    HRESULT WINAPI TT_NOSP SetParam(const GUID *rguidType, DWORD, DWORD, MUSIC_TIME_, void *) override
    {
        GUID g = {};
        return read_guid(rguidType, g) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetGlobalParam(const GUID *rguidType, void *pParam, DWORD dwSize) override
    {
        GUID g = {};
        if (!read_guid(rguidType, g)) return E_POINTER;
        if (!pParam || dwSize == 0 || !tt_mem_writable(pParam, dwSize)) return E_POINTER;
        if (tt_guid_eq(g, GUID_PerfMasterTempo_)) {
            if (dwSize < sizeof(float)) return E_INVALIDARG;
            float v = 1.0f;
            { tt::ScopedLock l(mtx_); v = master_tempo_; }
            if (!tt_probe_poke_copy(pParam, &v, sizeof(float))) return E_POINTER;
            return S_OK;
        }
        if (tt_guid_eq(g, GUID_PerfMasterVolume_)) {
            if (dwSize < sizeof(LONG)) return E_INVALIDARG;
            LONG v = 0;
            { tt::ScopedLock l(mtx_); v = master_volume_; }
            if (!tt_probe_poke_copy(pParam, &v, sizeof(LONG))) return E_POINTER;
            return S_OK;
        }
        if (tt_guid_eq(g, GUID_PerfMasterGrooveLevel_)) {
            if (dwSize < 1) return E_INVALIDARG;
            char v = 0;
            { tt::ScopedLock l(mtx_); v = master_groove_; }
            if (!tt_probe_poke_copy(pParam, &v, 1)) return E_POINTER;
            return S_OK;
        }
        if (tt_guid_eq(g, GUID_PerfAutoDownload_)) {
            if (dwSize < sizeof(BOOL)) return E_INVALIDARG;
            BOOL v = FALSE;
            { tt::ScopedLock l(mtx_); v = auto_download_; }
            if (!tt_probe_poke_copy(pParam, &v, sizeof(BOOL))) return E_POINTER;
            return S_OK;
        }
        return E_INVALIDARG;
    }
    HRESULT WINAPI SetGlobalParam(const GUID *rguidType, void *pParam, DWORD dwSize) override
    {
        GUID g = {};
        if (!read_guid(rguidType, g)) return E_POINTER;
        if (!pParam || dwSize == 0 || !tt_mem_readable(pParam, dwSize)) return E_POINTER;
        if (tt_guid_eq(g, GUID_PerfMasterTempo_)) {
            if (dwSize < sizeof(float)) return E_INVALIDARG;
            float t = 1.0f; if (!tt_probe_peek_copy(&t, pParam, sizeof(float))) return E_POINTER;
            if (t < 0.01f || t > 100.0f) return E_INVALIDARG;
            tt::SysvScopedLock l(mtx_);
            master_tempo_ = t;
            pthread_cond_broadcast(&player_cv_);
            return S_OK;
        }
        if (tt_guid_eq(g, GUID_PerfMasterVolume_)) {
            if (dwSize < sizeof(LONG)) return E_INVALIDARG;
            LONG v = 0; if (!tt_probe_peek_copy(&v, pParam, sizeof(LONG))) return E_POINTER;
            tt::SysvScopedLock l(mtx_);
            master_volume_ = v;
            pthread_cond_broadcast(&player_cv_);
            return S_OK;
        }
        if (tt_guid_eq(g, GUID_PerfMasterGrooveLevel_)) {
            if (dwSize < 1) return E_INVALIDARG;
            char v = 0; if (!tt_probe_peek_copy(&v, pParam, 1)) return E_POINTER;
            tt::SysvScopedLock l(mtx_);
            master_groove_ = v;
            return S_OK;
        }
        if (tt_guid_eq(g, GUID_PerfAutoDownload_)) {
            if (dwSize < sizeof(BOOL)) return E_INVALIDARG;
            BOOL v = FALSE; if (!tt_probe_peek_copy(&v, pParam, sizeof(BOOL))) return E_POINTER;
            tt::SysvScopedLock l(mtx_);
            auto_download_ = v;
            return S_OK;
        }
        return E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetLatencyTime(REFERENCE_TIME *prtTime) override
    {
        if (!prtTime || !tt_mem_writable(prtTime, sizeof(REFERENCE_TIME))) return E_POINTER;
        REFERENCE_TIME now = 0;
        HRESULT hr = GetTime(&now, nullptr);
        if (hr < 0) return hr;
        REFERENCE_TIME out = (REFERENCE_TIME)((uint64_t)now + 200000ull); /* +20 ms latency */
        return put_guest(prtTime, out) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetQueueTime(REFERENCE_TIME *prtTime) override
    {
        if (!prtTime || !tt_mem_writable(prtTime, sizeof(REFERENCE_TIME))) return E_POINTER;
        REFERENCE_TIME now = 0;
        HRESULT hr = GetTime(&now, nullptr);
        if (hr < 0) return hr;
        DWORD prep = 1000;
        { tt::ScopedLock l(mtx_); prep = prepare_ms_; }
        REFERENCE_TIME out = (REFERENCE_TIME)((uint64_t)now + (uint64_t)prep * 10000ull);
        return put_guest(prtTime, out) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI AdjustTime(REFERENCE_TIME rtAmount) override
    {
        tt::ScopedLock l(mtx_);
        time_offset_ = (REFERENCE_TIME)((uint64_t)time_offset_ + (uint64_t)rtAmount);
        return S_OK;
    }
    HRESULT WINAPI CloseDown() override
    {
        release_all_resources(false);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetResolvedTime(REFERENCE_TIME rtTime, REFERENCE_TIME *prtResolved, DWORD) override
    {
        if (!prtResolved || !tt_mem_writable(prtResolved, sizeof(REFERENCE_TIME))) return E_POINTER;
        return put_guest(prtResolved, rtTime) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP MIDIToMusic(BYTE bMIDIValue, void *, BYTE, BYTE, WORD *pwMusicValue) override
    {
        if (!pwMusicValue || !tt_mem_writable(pwMusicValue, sizeof(WORD))) return E_POINTER;
        return put_guest(pwMusicValue, (WORD)bMIDIValue) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP MusicToMIDI(WORD wMusicValue, void *, BYTE, BYTE, BYTE *pbMIDIValue) override
    {
        if (!pbMIDIValue || !tt_mem_writable(pbMIDIValue, sizeof(BYTE))) return E_POINTER;
        return put_guest(pbMIDIValue, (BYTE)(wMusicValue & 0x7Fu)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP TimeToRhythm(MUSIC_TIME_ mtTime, DMUS_TIMESIGNATURE_ *pTS, WORD *pwM, BYTE *pbB, BYTE *pbG, int16_t *pnOff) override
    {
        if (!pTS || !tt_mem_readable(pTS, sizeof(DMUS_TIMESIGNATURE_))) return E_POINTER;
        if (pwM && !tt_mem_writable(pwM, sizeof(WORD))) return E_POINTER;
        if (pbB && !tt_mem_writable(pbB, sizeof(BYTE))) return E_POINTER;
        if (pbG && !tt_mem_writable(pbG, sizeof(BYTE))) return E_POINTER;
        if (pnOff && !tt_mem_writable(pnOff, sizeof(int16_t))) return E_POINTER;
        DMUS_TIMESIGNATURE_ ts = {};
        if (!tt_probe_peek_copy(&ts, pTS, sizeof(ts))) return E_POINTER;
        DWORD bpm = ts.bBeatsPerMeasure ? ts.bBeatsPerMeasure : 4;
        DWORD beat_ticks = DMUS_PPQ_ * 4 / (ts.bBeat ? ts.bBeat : 4);
        if (beat_ticks == 0) beat_ticks = DMUS_PPQ_;
        DWORD grids = ts.wGridsPerBeat ? ts.wGridsPerBeat : 4;
        DWORD grid_ticks = std::max<DWORD>(1, beat_ticks / grids);
        int64_t rel = (int64_t)mtTime - (int64_t)ts.mtTime;
        if (rel < 0) rel = 0;
        int64_t meas = rel / (int64_t)(bpm * beat_ticks);
        int64_t rem = rel % (int64_t)(bpm * beat_ticks);
        int64_t beat = rem / (int64_t)beat_ticks;
        rem %= (int64_t)beat_ticks;
        int64_t grid = rem / (int64_t)grid_ticks;
        int64_t off = rem % (int64_t)grid_ticks;
        if (pwM && !put_guest(pwM, (WORD)meas)) return E_POINTER;
        if (pbB && !put_guest(pbB, (BYTE)beat)) return E_POINTER;
        if (pbG && !put_guest(pbG, (BYTE)grid)) return E_POINTER;
        if (pnOff && !put_guest(pnOff, (int16_t)off)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP RhythmToTime(WORD wM, BYTE bB, BYTE bG, int16_t nOff, DMUS_TIMESIGNATURE_ *pTS, MUSIC_TIME_ *pmtTime) override
    {
        if (!pTS || !tt_mem_readable(pTS, sizeof(DMUS_TIMESIGNATURE_))) return E_POINTER;
        if (!pmtTime || !tt_mem_writable(pmtTime, sizeof(MUSIC_TIME_))) return E_POINTER;
        DMUS_TIMESIGNATURE_ ts = {};
        if (!tt_probe_peek_copy(&ts, pTS, sizeof(ts))) return E_POINTER;
        DWORD bpm = ts.bBeatsPerMeasure ? ts.bBeatsPerMeasure : 4;
        DWORD beat_ticks = DMUS_PPQ_ * 4 / (ts.bBeat ? ts.bBeat : 4);
        if (beat_ticks == 0) beat_ticks = DMUS_PPQ_;
        DWORD grids = ts.wGridsPerBeat ? ts.wGridsPerBeat : 4;
        DWORD grid_ticks = std::max<DWORD>(1, beat_ticks / grids);
        int64_t t = (int64_t)ts.mtTime + (int64_t)wM * (int64_t)bpm * (int64_t)beat_ticks +
                    (int64_t)bB * (int64_t)beat_ticks + (int64_t)bG * (int64_t)grid_ticks + (int64_t)nOff;
        return put_guest(pmtTime, (MUSIC_TIME_)t) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CreateAudioPath(DMUnknown *pSourceConfig, BOOL fActivate, IDirectMusicAudioPath_ **ppNewPath) override
    {
        if (!tt_probe_out_ptr((void **)ppNewPath)) return E_POINTER;
        if (!pSourceConfig || !tt_mem_readable(pSourceConfig, sizeof(void *))) return E_POINTER;
        return CreateStandardAudioPath(1, 16, fActivate, ppNewPath);
    }
    HRESULT WINAPI CreateStandardAudioPath(DWORD, DWORD dwPChannelCount, BOOL fActivate, IDirectMusicAudioPath_ **ppNewPath) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        if (!tt_probe_out_ptr((void **)ppNewPath)) return E_POINTER;
        tt::ComBoxPin<DMUnknown> ds_unk;
        {
            tt::SysvScopedLock l(mtx_);
            if (!inited_) return DMUS_E_NOT_INIT_;
            ds_unk.set(ComRef<DMUnknown>(dsound_));
        }
        auto *ap = new (std::nothrow) DirectMusicAudioPathObj(this, dwPChannelCount ? dwPChannelCount : 16, fActivate != FALSE);
        if (!ap) return E_OUTOFMEMORY;
        ap->publish();
        tt::CallRefs ap_refs;
        ap_refs.hold(ap, dm_callref_release);
        if (ds_unk && tt_probe_com_slots(ds_unk.get(), { 0 })) {
            tt::CallRefs ds_refs;
            IDirectSound_dm *ds = nullptr;
            HRESULT qhr = dm_qi_local(ds_unk.get(), IID_IDirectSound8_, (void **)&ds);
            if (qhr < 0 || !ds) {
                ds = nullptr;
                qhr = dm_qi_local(ds_unk.get(), IID_IDirectSound_, (void **)&ds);
            }
            if (qhr >= 0 && ds) {
                ds_refs.hold(ds, dm_callref_release);
                if (tt_probe_com_slots(ds, { 3 })) {
                    WAVEFORMATEX_dm wf = {};
                    wf.wFormatTag = 1;
                    wf.nChannels = 2;
                    wf.nSamplesPerSec = 22050;
                    wf.wBitsPerSample = 16;
                    wf.nBlockAlign = 4;
                    wf.nAvgBytesPerSec = 88200;
                    DSBUFFERDESC_dm bd = {};
                    bd.dwSize = sizeof(bd);
                    bd.dwFlags = 0x000080E0u; /* DSBCAPS_CTRLFREQUENCY | CTRLPAN | CTRLVOLUME | GLOBALFOCUS */
                    bd.dwBufferBytes = 88200;
                    bd.lpwfxFormat = &wf;
                    void *dsbuf = nullptr;
                    HRESULT chr = E_FAIL;
                    { tt::AppCall app; chr = ds->CreateSoundBuffer(&bd, &dsbuf, nullptr); }
                    if (chr >= 0 && dsbuf) {
                        ds_refs.hold(dsbuf, dm_callref_release);
                        ap->attach_buffer(static_cast<DMUnknown *>(dsbuf));
                    }
                }
            }
        }
        if (!put_guest(ppNewPath, static_cast<IDirectMusicAudioPath_ *>(ap))) return E_POINTER;
        ap_refs.give(ap);
        return S_OK;
    }
    HRESULT WINAPI SetDefaultAudioPath(IDirectMusicAudioPath_ *pAudioPath) override
    {
        if (pAudioPath && !tt_probe_com_slots(pAudioPath, { 0 })) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        ComRef<IDirectMusicAudioPath_> next = ComRef<IDirectMusicAudioPath_>::retain(pAudioPath);
        ComRef<IDirectMusicAudioPath_> old;
        { tt::SysvScopedLock l(mtx_); old = std::move(default_ap_); default_ap_ = std::move(next); }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetDefaultAudioPath(IDirectMusicAudioPath_ **ppAudioPath) override
    {
        if (!tt_probe_out_ptr((void **)ppAudioPath)) return E_POINTER;
        ComRef<IDirectMusicAudioPath_> ap;
        { tt::ScopedLock l(mtx_); ap = default_ap_; }
        if (!ap) return S_FALSE;
        if (!tt::com_addref_safe(ap.get())) return E_POINTER;
        if (!put_guest(ppAudioPath, ap.get())) { dm_callref_release(ap.get()); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetParamEx(const GUID *rguidType, DWORD, DWORD dwGroupBits, DWORD dwIndex, MUSIC_TIME_ mtTime, MUSIC_TIME_ *pmtNext, void *pParam) override
    {
        return GetParam(rguidType, dwGroupBits, dwIndex, mtTime, pmtNext, pParam);
    }
};

HRESULT WINAPI TT_NOSP PerfGraphTearOff::QueryInterface(const GUID *riid, void **ppv) { return outer_->QueryInterface(riid, ppv); }
ULONG   WINAPI PerfGraphTearOff::AddRef()  { return outer_->AddRef(); }
ULONG   WINAPI PerfGraphTearOff::Release() { return outer_->Release(); }
HRESULT WINAPI PerfGraphTearOff::StampPMsg(DMUS_PMSG_ *pPMSG) { return outer_->perf_graph_stamp(pPMSG); }
HRESULT WINAPI PerfGraphTearOff::InsertTool(IDirectMusicTool8_ *t, DWORD *pch, DWORD cnt, LONG idx) { return outer_->perf_graph_insert(t, pch, cnt, idx); }
HRESULT WINAPI PerfGraphTearOff::GetTool(DWORD idx, IDirectMusicTool8_ **out) { return outer_->perf_graph_get(idx, out); }
HRESULT WINAPI PerfGraphTearOff::RemoveTool(IDirectMusicTool8_ *t) { return outer_->perf_graph_remove(t); }

HRESULT WINAPI TT_NOSP PerfOutputTool::QueryInterface(const GUID *riid, void **ppv) { return outer_->QueryInterface(riid, ppv); }
ULONG   WINAPI PerfOutputTool::AddRef() { return outer_->AddRef(); }
ULONG   WINAPI PerfOutputTool::Release() { return outer_->Release(); }

class DirectMusicSongObj final : public DMComBase<DirectMusicSongObj, IDirectMusicSong_> {
    DmObjectCore core_;
    DmObjectTearOff dmobj_;
    DmPersistTearOff persist_;
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<ComRef<IDirectMusicSegment8_>> segments_;
public:
    DirectMusicSongObj() : core_(CLSID_DirectMusicSong_), dmobj_(this, &core_), persist_(this, &core_) {}
    ~DirectMusicSongObj() { pthread_mutex_destroy(&mtx_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DirectMusicSongObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->segments_.empty()) {
            auto *n = self->segments_.back().detach();
            self->segments_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (n) n->release();
        }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(DirectMusicSongObj *self) { destroy(self); }
    ULONG WINAPI Release() override
    {
        uint32_t r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (__builtin_expect(r == 0, 0)) destroy_ms(this);
        return r;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicSong_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicSong_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IDirectMusicObject_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicObject_ *>(&dmobj_), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IPersistStream_) || tt_guid_eq(iid, IID_IPersist_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMPersistStream *>(&persist_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Compose() override { return S_OK; }
    HRESULT WINAPI TT_NOSP GetParam(const GUID *rguidType, DWORD, DWORD, MUSIC_TIME_, MUSIC_TIME_ *pmtNext, void *) override
    {
        GUID g = {};
        if (!read_guid(rguidType, g)) return E_POINTER;
        if (pmtNext && !put_guest(pmtNext, (MUSIC_TIME_)0)) return E_POINTER;
        return DMUS_E_NOT_FOUND_;
    }
    HRESULT WINAPI GetSegment(WCHAR *pwzName, IDirectMusicSegment8_ **ppSegment) override
    {
        if (!tt_probe_out_ptr((void **)ppSegment)) return E_POINTER;
        std::u16string nm;
        if (pwzName && !read_wstr_safe(pwzName, DMUS_MAX_NAME_, nm)) return E_POINTER;
        return DMUS_E_NOT_FOUND_;
    }
    HRESULT WINAPI GetAudioPathConfig(DMUnknown **ppAudioPathConfig) override
    {
        if (!tt_probe_out_ptr((void **)ppAudioPathConfig)) return E_POINTER;
        return DMUS_E_NO_AUDIOPATH_;
    }
    HRESULT WINAPI Download(DMUnknown *pAP) override { return (pAP && tt_mem_readable(pAP, sizeof(void *))) ? S_OK : E_POINTER; }
    HRESULT WINAPI Unload(DMUnknown *pAP) override   { return (pAP && tt_mem_readable(pAP, sizeof(void *))) ? S_OK : E_POINTER; }
    HRESULT WINAPI EnumSegment(DWORD dwIndex, IDirectMusicSegment8_ **ppSegment) override
    {
        if (!tt_probe_out_ptr((void **)ppSegment)) return E_POINTER;
        ComRef<IDirectMusicSegment8_> s;
        {
            tt::ScopedLock l(mtx_);
            if (dwIndex >= segments_.size()) return S_FALSE;
            s = segments_[dwIndex];
        }
        if (s) {
            if (!tt::com_addref_safe(s.get())) return E_POINTER;
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppSegment), s.get())) {
                dm_callref_release(s.get());
                return E_POINTER;
            }
        }
        return S_OK;
    }
};

/* ================================================================== dmband.dll */

class DirectMusicBandObj final : public DMComBase<DirectMusicBandObj, IDirectMusicBand_> {
    DmObjectCore core_;
    DmObjectTearOff dmobj_;
    DmPersistTearOff persist_;
public:
    DirectMusicBandObj() : core_(CLSID_DirectMusicBand_), dmobj_(this, &core_), persist_(this, &core_, nullptr, nullptr, true, true) {}

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicBand_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicBand_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IDirectMusicObject_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicObject_ *>(&dmobj_), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IPersistStream_) || tt_guid_eq(iid, IID_IPersist_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMPersistStream *>(&persist_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CreateSegment(IDirectMusicSegment8_ **ppSegment) override
    {
        if (!tt_probe_out_ptr((void **)ppSegment)) return E_POINTER;
        auto *seg = new (std::nothrow) DirectMusicSegmentObj();
        if (!seg) return E_OUTOFMEMORY;
        auto *bt = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Band);
        if (bt) { (void)seg->InsertTrack(bt, 1); bt->Release(); }
        return tt::com_publish_owned(ppSegment, static_cast<IDirectMusicSegment8_ *>(seg), seg);
    }
    HRESULT WINAPI Download(IDirectMusicPerformance8_ *pPerf) override
    {
        return (pPerf && tt_mem_readable(pPerf, sizeof(void *))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Unload(IDirectMusicPerformance8_ *pPerf) override
    {
        return (pPerf && tt_mem_readable(pPerf, sizeof(void *))) ? S_OK : E_POINTER;
    }
};

/* ================================================================== dmcompos.dll */

class DirectMusicChordMapObj final : public DMComBase<DirectMusicChordMapObj, IDirectMusicChordMap_> {
    DmObjectCore core_;
    DmObjectTearOff dmobj_;
    DmPersistTearOff persist_;
    std::atomic<DWORD> scale_{ 0x00AB5AB5u }; /* C major scale bitmask */
public:
    DirectMusicChordMapObj() : core_(CLSID_DirectMusicChordMap_), dmobj_(this, &core_), persist_(this, &core_, nullptr, nullptr, true, false) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicChordMap_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicChordMap_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IDirectMusicObject_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicObject_ *>(&dmobj_), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IPersistStream_) || tt_guid_eq(iid, IID_IPersist_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMPersistStream *>(&persist_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetScale(DWORD *pdwScale) override
    {
        return tt::com_poke_u32_ms(pdwScale, scale_.load(std::memory_order_relaxed)) ? S_OK : E_POINTER;
    }
};

class DirectMusicComposerObj final : public DMComBase<DirectMusicComposerObj, IDirectMusicComposer_> {
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicComposer_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicComposer_ *>(this), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI ComposeSegmentFromTemplate(IDirectMusicStyle8_ *pStyle, IDirectMusicSegment8_ *pTemplate, WORD, IDirectMusicChordMap_ *, IDirectMusicSegment8_ **ppSegment) override
    {
        if (!tt_probe_out_ptr((void **)ppSegment)) return E_POINTER;
        if (!pStyle || !pTemplate) return E_POINTER;
        auto *seg = new (std::nothrow) DirectMusicSegmentObj();
        return tt::com_publish_owned(ppSegment, static_cast<IDirectMusicSegment8_ *>(seg), seg);
    }
    HRESULT WINAPI ComposeSegmentFromShape(IDirectMusicStyle8_ *pStyle, WORD wNumMeasures, WORD, WORD, BOOL, BOOL, IDirectMusicChordMap_ *, IDirectMusicSegment8_ **ppSegment) override
    {
        if (!tt_probe_out_ptr((void **)ppSegment)) return E_POINTER;
        if (!pStyle) return E_POINTER;
        auto *seg = new (std::nothrow) DirectMusicSegmentObj();
        if (!seg) return E_OUTOFMEMORY;
        (void)seg->set_length_impl<true>((MUSIC_TIME_)(std::max<WORD>(1, wNumMeasures) * DMUS_PPQ_ * 4));
        return tt::com_publish_owned(ppSegment, static_cast<IDirectMusicSegment8_ *>(seg), seg);
    }
    HRESULT WINAPI ComposeTransition(IDirectMusicSegment8_ *, IDirectMusicSegment8_ *, MUSIC_TIME_, WORD, DWORD, IDirectMusicChordMap_ *, IDirectMusicSegment8_ **ppTransSeg) override
    {
        if (!tt_probe_out_ptr((void **)ppTransSeg)) return E_POINTER;
        auto *seg = new (std::nothrow) DirectMusicSegmentObj();
        return tt::com_publish_owned(ppTransSeg, static_cast<IDirectMusicSegment8_ *>(seg), seg);
    }
    HRESULT WINAPI AutoTransition(IDirectMusicPerformance8_ *pPerf, IDirectMusicSegment8_ *pToSeg, WORD, DWORD, IDirectMusicChordMap_ *,
                                  IDirectMusicSegment8_ **ppTransSeg, IDirectMusicSegmentState8_ **ppToSegState, IDirectMusicSegmentState8_ **ppTransSegState) override
    {
        if (!tt_probe_com_slots(pPerf, { 4 })) return E_POINTER;
        if (ppTransSeg && !tt_probe_out_ptr((void **)ppTransSeg)) return E_POINTER;
        if (ppToSegState && !tt_probe_out_ptr((void **)ppToSegState)) return E_POINTER;
        if (ppTransSegState && !tt_probe_out_ptr((void **)ppTransSegState)) return E_POINTER;
        auto *trans = new (std::nothrow) DirectMusicSegmentObj();
        if (!trans) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(trans, dm_callref_release);
        if (ppTransSegState) { tt::AppCall app; (void)pPerf->PlaySegment(trans, 0, 0, ppTransSegState); }
        if (pToSeg && ppToSegState) { tt::AppCall app; (void)pPerf->PlaySegment(pToSeg, 0, 0, ppToSegState); }
        if (ppTransSeg) {
            if (!put_guest(ppTransSeg, static_cast<IDirectMusicSegment8_ *>(trans))) return E_POINTER;
            refs.give(trans);
        }
        return S_OK;
    }
    HRESULT WINAPI ComposeTemplateFromShape(WORD wNumMeasures, WORD, BOOL, BOOL, WORD, IDirectMusicSegment8_ **ppTemplate) override
    {
        if (!tt_probe_out_ptr((void **)ppTemplate)) return E_POINTER;
        auto *seg = new (std::nothrow) DirectMusicSegmentObj(CLSID_DirectMusicTemplate_);
        if (!seg) return E_OUTOFMEMORY;
        (void)seg->set_length_impl<true>((MUSIC_TIME_)(std::max<WORD>(1, wNumMeasures) * DMUS_PPQ_ * 4));
        return tt::com_publish_owned(ppTemplate, static_cast<IDirectMusicSegment8_ *>(seg), seg);
    }
    HRESULT WINAPI ChangeChordMap(IDirectMusicSegment8_ *pSeg, BOOL, IDirectMusicChordMap_ *pCM) override
    {
        if (!pSeg || !pCM) return E_POINTER;
        return S_OK;
    }
};

/* ================================================================== dmstyle.dll */

class DirectMusicStyleObj final : public DMComBase<DirectMusicStyleObj, IDirectMusicStyle8_> {
    DmObjectCore core_;
    DmObjectTearOff dmobj_;
    DmPersistTearOff persist_;
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    double tempo_ = 120.0;
    DMUS_TIMESIGNATURE_ timesig_ = { 0, 4, 4, 4 };
public:
    DirectMusicStyleObj() : core_(CLSID_DirectMusicStyle_), dmobj_(this, &core_), persist_(this, &core_, nullptr, nullptr, true, false) {}
    ~DirectMusicStyleObj() { pthread_mutex_destroy(&mtx_); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicStyle_) || tt_guid_eq(iid, IID_IDirectMusicStyle8_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicStyle8_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IDirectMusicObject_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicObject_ *>(&dmobj_), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IPersistStream_) || tt_guid_eq(iid, IID_IPersist_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMPersistStream *>(&persist_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetBand(WCHAR *pwszName, IDirectMusicBand_ **ppBand) override
    {
        if (!tt_probe_out_ptr((void **)ppBand)) return E_POINTER;
        std::u16string nm;
        if (!read_wstr_safe(pwszName, DMUS_MAX_NAME_, nm)) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI EnumBand(DWORD, WCHAR *pwszName) override
    {
        if (!pwszName || !tt_mem_writable(pwszName, sizeof(WCHAR))) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI GetDefaultBand(IDirectMusicBand_ **ppBand) override
    {
        if (!tt_probe_out_ptr((void **)ppBand)) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI EnumMotif(DWORD, WCHAR *pwszName) override
    {
        if (!pwszName || !tt_mem_writable(pwszName, sizeof(WCHAR))) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI GetMotif(WCHAR *pwszName, IDirectMusicSegment8_ **ppSegment) override
    {
        if (!tt_probe_out_ptr((void **)ppSegment)) return E_POINTER;
        std::u16string nm;
        if (!read_wstr_safe(pwszName, DMUS_MAX_NAME_, nm)) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI GetDefaultChordMap(IDirectMusicChordMap_ **ppCM) override
    {
        if (!tt_probe_out_ptr((void **)ppCM)) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI EnumChordMap(DWORD, WCHAR *pwszName) override
    {
        if (!pwszName || !tt_mem_writable(pwszName, sizeof(WCHAR))) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI GetChordMap(WCHAR *pwszName, IDirectMusicChordMap_ **ppCM) override
    {
        if (!tt_probe_out_ptr((void **)ppCM)) return E_POINTER;
        std::u16string nm;
        if (!read_wstr_safe(pwszName, DMUS_MAX_NAME_, nm)) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI TT_NOSP GetTimeSignature(DMUS_TIMESIGNATURE_ *pTS) override
    {
        if (!pTS || !tt_mem_writable(pTS, sizeof(DMUS_TIMESIGNATURE_))) return E_POINTER;
        DMUS_TIMESIGNATURE_ ts = {};
        { tt::ScopedLock l(mtx_); ts = timesig_; }
        if (!put_guest(pTS, ts)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetEmbellishmentLength(DWORD, DWORD, DWORD *pdwMin, DWORD *pdwMax) override
    {
        if (!pdwMin || !tt_mem_writable(pdwMin, sizeof(DWORD))) return E_POINTER;
        if (!pdwMax || !tt_mem_writable(pdwMax, sizeof(DWORD))) return E_POINTER;
        if (!tt::com_poke_u32_ms(pdwMin, 0u) || !tt::com_poke_u32_ms(pdwMax, 0u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetTempo(double *pTempo) override
    {
        if (!pTempo || !tt_mem_writable(pTempo, sizeof(double))) return E_POINTER;
        double t = 0.0;
        { tt::ScopedLock l(mtx_); t = tempo_; }
        if (!put_guest(pTempo, t)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI EnumPattern(DWORD, DWORD, WCHAR *pwszName) override
    {
        if (!pwszName || !tt_mem_writable(pwszName, sizeof(WCHAR))) return E_POINTER;
        return S_FALSE;
    }
};

class DirectMusicPatternTrackObj;
class PatternTrackIfaceTearOff final : public IDirectMusicPatternTrack_ {
    DirectMusicPatternTrackObj *outer_;
public:
    explicit PatternTrackIfaceTearOff(DirectMusicPatternTrackObj *o) : outer_(o) {}
    HRESULT WINAPI QueryInterface(const GUID *riid, void **ppv) override;
    ULONG   WINAPI AddRef() override;
    ULONG   WINAPI Release() override;
    HRESULT WINAPI CreateSegment(IDirectMusicStyle8_ *pStyle, IDirectMusicSegment8_ **ppSegment) override
    {
        if (!tt_probe_out_ptr((void **)ppSegment)) return E_POINTER;
        if (!pStyle || !tt_mem_readable(pStyle, sizeof(void *))) return E_POINTER;
        auto *seg = new (std::nothrow) DirectMusicSegmentObj();
        return tt::com_publish_owned(ppSegment, static_cast<IDirectMusicSegment8_ *>(seg), seg);
    }
    HRESULT WINAPI SetVariation(IDirectMusicSegmentState8_ *pSegState, DWORD, DWORD) override
    {
        return (pSegState && tt_mem_readable(pSegState, sizeof(void *))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetPatternByName(IDirectMusicSegmentState8_ *pSegState, WCHAR *wszName, IDirectMusicStyle8_ *pStyle, DWORD, DWORD *pdwLength) override
    {
        if (!pSegState || !pStyle) return E_POINTER;
        if (pdwLength && !tt_mem_writable(pdwLength, sizeof(DWORD))) return E_POINTER;
        std::u16string nm;
        if (!read_wstr_safe(wszName, DMUS_MAX_NAME_, nm)) return E_POINTER;
        if (pdwLength && !tt::com_poke_u32_ms(pdwLength, DMUS_PPQ_ * 4)) return E_POINTER;
        return S_OK;
    }
};

class DirectMusicPatternTrackObj final : public DMComBase<DirectMusicPatternTrackObj, IDirectMusicTrack8_> {
    DmObjectCore core_;
    DmPersistTearOff persist_;
    PatternTrackIfaceTearOff pat_;
    static bool param_supported(const GUID &g)
    {
        return tt_guid_eq(g, GUID_DisableTimeSig_) || tt_guid_eq(g, GUID_EnableTimeSig_) ||
               tt_guid_eq(g, GUID_SeedVariations_) || tt_guid_eq(g, GUID_Valid_Start_Time_) ||
               tt_guid_eq(g, GUID_Variations_);
    }
public:
    DirectMusicPatternTrackObj()
        : core_(CLSID_DirectMusicAuditionTrack_), persist_(this, &core_, nullptr, nullptr, false, false, true), pat_(this) {}

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicTrack_) || tt_guid_eq(iid, IID_IDirectMusicTrack8_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicTrack8_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IDirectMusicPatternTrack_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicPatternTrack_ *>(&pat_), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IPersistStream_) || tt_guid_eq(iid, IID_IPersist_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMPersistStream *>(&persist_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Init(IDirectMusicSegment8_ *p) override { return p ? S_OK : E_POINTER; }
    HRESULT WINAPI InitPlay(IDirectMusicSegmentState8_ *s, IDirectMusicPerformance8_ *p, void **pp, DWORD, DWORD) override
    {
        if (!s || !p || !tt_probe_out_ptr(pp)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI EndPlay(void *) override { return S_OK; }
    HRESULT WINAPI Play(void *, MUSIC_TIME_, MUSIC_TIME_, MUSIC_TIME_, DWORD, IDirectMusicPerformance8_ *, IDirectMusicSegmentState8_ *, DWORD) override { return S_OK; }
    HRESULT WINAPI TT_NOSP GetParam(const GUID *g, MUSIC_TIME_, MUSIC_TIME_ *pn, void *) override
    {
        GUID x = {}; if (!read_guid(g, x)) return E_POINTER;
        if (pn && !put_guest(pn, (MUSIC_TIME_)0)) return E_POINTER;
        return DMUS_E_GET_UNSUPPORTED_;
    }
    HRESULT WINAPI TT_NOSP SetParam(const GUID *g, MUSIC_TIME_, void *) override
    {
        GUID x = {}; return read_guid(g, x) ? DMUS_E_SET_UNSUPPORTED_ : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP IsParamSupported(const GUID *g) override
    {
        GUID x = {};
        if (!read_guid(g, x)) return E_POINTER;
        return param_supported(x) ? S_OK : DMUS_E_TYPE_UNSUPPORTED_;
    }
    HRESULT WINAPI TT_NOSP AddNotificationType(const GUID *g) override { GUID x = {}; return read_guid(g, x) ? S_OK : E_POINTER; }
    HRESULT WINAPI TT_NOSP RemoveNotificationType(const GUID *g) override { GUID x = {}; return read_guid(g, x) ? S_OK : E_POINTER; }
    HRESULT WINAPI Clone(MUSIC_TIME_, MUSIC_TIME_, IDirectMusicTrack8_ **pp) override
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        auto *c = new (std::nothrow) DirectMusicPatternTrackObj();
        return tt::com_publish_owned(pp, static_cast<IDirectMusicTrack8_ *>(c), c);
    }
    HRESULT WINAPI PlayEx(void *pStateData, REFERENCE_TIME, REFERENCE_TIME, REFERENCE_TIME, DWORD, IDirectMusicPerformance8_ *, IDirectMusicSegmentState8_ *, DWORD) override
    {
        return pStateData ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetParamEx(const GUID *g, REFERENCE_TIME, REFERENCE_TIME *pn, void *, void *, DWORD) override
    {
        GUID x = {}; if (!read_guid(g, x)) return E_POINTER;
        if (pn && !put_guest(pn, (REFERENCE_TIME)0)) return E_POINTER;
        return DMUS_E_GET_UNSUPPORTED_;
    }
    HRESULT WINAPI TT_NOSP SetParamEx(const GUID *g, REFERENCE_TIME, void *, void *, DWORD) override
    {
        GUID x = {}; return read_guid(g, x) ? DMUS_E_SET_UNSUPPORTED_ : E_POINTER;
    }
    HRESULT WINAPI Compose(DMUnknown *, DWORD, IDirectMusicTrack8_ **) override { return E_NOTIMPL; }
    HRESULT WINAPI Join(IDirectMusicTrack8_ *, MUSIC_TIME_, DMUnknown *, DWORD, IDirectMusicTrack8_ **) override { return E_NOTIMPL; }
};

HRESULT WINAPI TT_NOSP PatternTrackIfaceTearOff::QueryInterface(const GUID *riid, void **ppv) { return outer_->QueryInterface(riid, ppv); }
ULONG   WINAPI PatternTrackIfaceTearOff::AddRef()  { return outer_->AddRef(); }
ULONG   WINAPI PatternTrackIfaceTearOff::Release() { return outer_->Release(); }

/* Generic DirectMusicObject + IPersistStream object (DirectMusicSection, DirectSoundWave) */
class DirectMusicSimpleObject final : public DMComBase<DirectMusicSimpleObject, IDirectMusicObject_> {
    DmObjectCore core_;
    DmPersistTearOff persist_;
    pthread_mutex_t wave_mtx_ = PTHREAD_MUTEX_INITIALIZER;
    WAVEFORMATEX_dm wave_fmt_ = { 1, 2, 22050, 88200, 4, 16, 0 };
    tt::TryBuf pcm_data_;

    static void on_wave_load(void *ctx, DmBytesView bytes)
    {
        auto *self = static_cast<DirectMusicSimpleObject *>(ctx);
        if (bytes.size() < 12 || memcmp(bytes.data(), "RIFF", 4) != 0 || memcmp(bytes.data() + 8, "WAVE", 4) != 0)
            return;
        WAVEFORMATEX_dm fmt = { 1, 2, 22050, 88200, 4, 16, 0 };
        tt::TryBuf pcm;
        size_t pos = 12;
        while (pos + 8 <= bytes.size()) {
            char fcc[4]; uint32_t sz = 0;
            memcpy(fcc, bytes.data() + pos, 4);
            memcpy(&sz, bytes.data() + pos + 4, 4);
            pos += 8;
            if (sz > bytes.size() - pos) break;
            if (!memcmp(fcc, "fmt ", 4) && sz >= 16) {
                memset(&fmt, 0, sizeof(fmt));
                memcpy(&fmt, bytes.data() + pos, std::min<size_t>(sz, sizeof(WAVEFORMATEX_dm)));
            } else if (!memcmp(fcc, "data", 4)) {
                pcm = tt::TryBuf();
                if (!pcm.append(bytes.data() + pos, sz)) return;
            }
            pos += sz + (sz & 1u);
        }
        tt::SysvScopedLock l(self->wave_mtx_);
        self->wave_fmt_ = fmt;
        self->pcm_data_.swap(pcm);
    }

public:
    explicit DirectMusicSimpleObject(const GUID &clsid)
        : core_(clsid),
          persist_(this, &core_, tt_guid_eq(clsid, CLSID_DirectSoundWave_) ? &on_wave_load : nullptr, this,
                   tt_guid_eq(clsid, CLSID_DirectSoundWave_), false) {}
    ~DirectMusicSimpleObject() { pthread_mutex_destroy(&wave_mtx_); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicObject_) ||
            (tt_guid_eq(core_.clsid, CLSID_DirectSoundWave_) && tt_guid_eq(iid, IID_IDirectMusicWavePRIVATE_))) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicObject_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IPersistStream_) || tt_guid_eq(iid, IID_IPersist_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMPersistStream *>(&persist_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetDescriptor(DMUS_OBJECTDESC_ *pDesc) override { return core_.get_descriptor(pDesc); }
    HRESULT WINAPI SetDescriptor(DMUS_OBJECTDESC_ *pDesc) override { return core_.set_descriptor(pDesc); }
    HRESULT WINAPI ParseDescriptor(IStream_ *pStm, DMUS_OBJECTDESC_ *pDesc) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        if (tt_guid_eq(core_.clsid, CLSID_DirectSoundWave_))
            return core_.parse_descriptor(pStm, pDesc, "WAVE", DMUS_E_CHUNKNOTFOUND_, false, true,
                                          false, false, false, false, false, /*accept_category*/false);
        return core_.parse_descriptor(pStm, pDesc);
    }
};

/* ================================================================== dmscript.dll */

class DirectMusicScriptObj final : public DMComBase<DirectMusicScriptObj, IDirectMusicScript_> {
    DmObjectCore core_;
    DmObjectTearOff dmobj_;
    DmPersistTearOff persist_;
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    ComRef<IDirectMusicPerformance8_> perf_;
    struct VarHolder {
        LONG refs = 1;
        enum Kind { Num, Obj, Var } kind = Num;
        LONG num = 0;
        ComRef<DMUnknown> obj;
        VARIANT var = {};
        VarHolder() { tt_VariantInit(&var); }
        ~VarHolder() { if (kind == Var && !tt_unwind_ending) (void)tt_VariantClear(&var); }
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
        void release()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                auto *o = obj.detach();
                VARIANT v{};
                bool has_var = (kind == Var);
                if (has_var) { v = var; tt_VariantInit(&var); kind = Num; }
                delete this;
                if (!tt_unwind_ending) {
                    if (o) o->release();
                    if (has_var) (void)tt_VariantClear(&v);
                }
            }
        }
        VarHolder(const VarHolder &) = delete;
        VarHolder &operator=(const VarHolder &) = delete;
    };
    struct VarHolderRef {
        VarHolder *p = nullptr;
        VarHolderRef() = default;
        explicit VarHolderRef(VarHolder *h) noexcept : p(h) {}
        VarHolderRef(const VarHolderRef &o) noexcept : p(o.p) { if (p) p->pin(); }
        VarHolderRef(VarHolderRef &&o) noexcept : p(o.p) { o.p = nullptr; }
        VarHolderRef &operator=(const VarHolderRef &o) noexcept
        {
            if (p != o.p) { VarHolder *old = p; p = o.p; if (p) p->pin(); if (old) old->release(); }
            return *this;
        }
        VarHolderRef &operator=(VarHolderRef &&o) noexcept
        {
            if (this != &o) { VarHolder *old = p; p = o.p; o.p = nullptr; if (old) old->release(); }
            return *this;
        }
        ~VarHolderRef() { if (p) p->release(); }
        VarHolder *detach() noexcept { VarHolder *h = p; p = nullptr; return h; }
    };
    struct VarHolderPin {
        VarHolder *p;
        tt::UnwindUndo undo;
        __attribute__((always_inline)) explicit VarHolderPin(VarHolder *h = nullptr)
            : p(h), undo(h, [](void *x) { if (x) static_cast<VarHolder *>(x)->release(); }) {}
        __attribute__((always_inline)) ~VarHolderPin() { reset(); }
        void set(VarHolder *h) { VarHolder *old = p; p = h; undo.held(h); if (old) old->release(); }
        VarHolder *detach() { VarHolder *h = p; p = nullptr; undo.held(nullptr); return h; }
        void reset() { if (p) { undo.end(); VarHolder *h = p; p = nullptr; h->release(); } }
        VarHolderPin(const VarHolderPin &) = delete;
        VarHolderPin &operator=(const VarHolderPin &) = delete;
    };
    static bool read_var_key(const WCHAR *ws, char16_t (&buf)[DMUS_MAX_NAME_ + 1], size_t &out_len)
    {
        std::u16string nm;
        if (!read_wstr_safe(ws, DMUS_MAX_NAME_, nm)) return false;
        std::u16string k = to_lower_u16(nm);
        out_len = std::min<size_t>(k.size(), DMUS_MAX_NAME_);
        if (out_len) memcpy(buf, k.data(), out_len * sizeof(char16_t));
        buf[out_len] = 0;
        return true;
    }
    std::map<std::u16string, VarHolderRef> vars_;
    std::map<std::u16string, VarHolderRef>::const_iterator enum_it_{};
    size_t enum_idx_ = 0;
    bool enum_valid_ = false;
    std::vector<std::u16string> routines_;

    static void clear_err(DMUS_SCRIPT_ERRORINFO_ *ei, HRESULT hr = S_OK)
    {
        if (ei && tt_mem_readable(ei, sizeof(DWORD))) {
            DWORD sz = 0;
            if (!tt_probe_peek_copy(&sz, ei, sizeof(DWORD))) return;
            if (sz >= sizeof(DMUS_SCRIPT_ERRORINFO_) && tt_mem_writable(ei, sizeof(DMUS_SCRIPT_ERRORINFO_))) {
                if (tt_poke_zero(ei, sizeof(DMUS_SCRIPT_ERRORINFO_))) {
                    (void)tt::com_poke_u32_ms(&ei->dwSize, sizeof(DMUS_SCRIPT_ERRORINFO_));
                    (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&ei->hr), static_cast<uint32_t>(hr));
                }
            }
        }
    }

public:
    DirectMusicScriptObj() : core_(CLSID_DirectMusicScript_), dmobj_(this, &core_, true), persist_(this, &core_, nullptr, nullptr, true, true) {}
    ~DirectMusicScriptObj() { pthread_mutex_destroy(&mtx_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DirectMusicScriptObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (auto *n = self->perf_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        while (!self->vars_.empty()) {
            auto it = self->vars_.begin();
            VarHolder *h = it->second.detach();
            self->vars_.erase(it);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (h) h->release();
        }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(DirectMusicScriptObj *self) { destroy(self); }
    ULONG WINAPI Release() override
    {
        uint32_t r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (__builtin_expect(r == 0, 0)) destroy_ms(this);
        return r;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicScript_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicScript_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IDirectMusicObject_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicObject_ *>(&dmobj_), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IPersistStream_) || tt_guid_eq(iid, IID_IPersist_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMPersistStream *>(&persist_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Init(IDirectMusicPerformance8_ *pPerformance, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) override
    {
        clear_err(pErrorInfo, S_OK);
        if (!pPerformance || !tt_probe_com_slots(pPerformance, { 0 })) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        ComRef<IDirectMusicPerformance8_> next = ComRef<IDirectMusicPerformance8_>::retain(pPerformance);
        ComRef<IDirectMusicPerformance8_> old;
        { tt::SysvScopedLock l(mtx_); old = std::move(perf_); perf_ = std::move(next); }
        return S_OK;
    }

    HRESULT WINAPI CallRoutine(WCHAR *pwszRoutineName, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) override
    {
        std::u16string nm;
        if (!read_wstr_safe(pwszRoutineName, DMUS_MAX_NAME_, nm)) return E_POINTER;
        clear_err(pErrorInfo, DMUS_E_SCRIPT_ROUTINE_NOT_FOUND_);
        return DMUS_E_SCRIPT_ROUTINE_NOT_FOUND_;
    }

    HRESULT WINAPI SetVariableVariant(WCHAR *pwszVar, VARIANT varValue, BOOL, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        clear_err(pErrorInfo, S_OK);
        char16_t key_buf[DMUS_MAX_NAME_ + 1];
        size_t key_len = 0;
        if (!read_var_key(pwszVar, key_buf, key_len)) return E_POINTER;
        auto *raw_h = new (std::nothrow) VarHolder();
        if (!raw_h) return E_OUTOFMEMORY;
        raw_h->kind = VarHolder::Var;
        VarHolderPin holder(raw_h);
        HRESULT hr = tt_VariantCopy(&raw_h->var, &varValue);
        if (hr < 0) return hr;
        VarHolderRef next(holder.detach()), old;
        {
            std::u16string key(key_buf, key_len);
            tt::SysvScopedLock l(mtx_);
            auto it = vars_.find(key);
            if (it != vars_.end()) { old = std::move(it->second); it->second = std::move(next); }
            else {
                if (!dm_map_can_insert(vars_)) return E_OUTOFMEMORY;
                auto ins = vars_.emplace(std::move(key), std::move(next));
                if (enum_valid_ && ins.second && ins.first->first < enum_it_->first) enum_idx_++;
            }
        }
        return S_OK;
    }

    HRESULT WINAPI GetVariableVariant(WCHAR *pwszVar, VARIANT *pvarValue, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) override
    {
        if (!pvarValue || !tt_mem_writable(pvarValue, sizeof(VARIANT))) return E_POINTER;
        char16_t key_buf[DMUS_MAX_NAME_ + 1];
        size_t key_len = 0;
        if (!read_var_key(pwszVar, key_buf, key_len)) return E_POINTER;
        VARIANT empty_v = {};
        tt_VariantInit(&empty_v);
        if (!tt_probe_poke_copy(pvarValue, &empty_v, sizeof(empty_v))) return E_POINTER;
        VarHolderPin holder;
        {
            std::u16string key(key_buf, key_len);
            tt::SysvScopedLock l(mtx_);
            auto it = vars_.find(key);
            if (it != vars_.end() && it->second.p) {
                it->second.p->pin();
                holder.set(it->second.p);
            }
        }
        if (!holder.p) {
            clear_err(pErrorInfo, DMUS_E_SCRIPT_VARIABLE_NOT_FOUND_);
            return DMUS_E_SCRIPT_VARIABLE_NOT_FOUND_;
        }
        clear_err(pErrorInfo, S_OK);
        if (holder.p->kind == VarHolder::Num) {
            VARIANT out_v = {};
            out_v.vt = VT_I4;
            out_v.lVal = holder.p->num;
            return tt_probe_poke_copy(pvarValue, &out_v, sizeof(out_v)) ? S_OK : E_POINTER;
        }
        if (holder.p->kind == VarHolder::Var) {
            VARIANT tmp = {};
            tt_VariantInit(&tmp);
            HRESULT chr = tt_VariantCopy(&tmp, &holder.p->var);
            if (chr < 0) return chr;
            if (!tt_probe_poke_copy(pvarValue, &tmp, sizeof(tmp))) {
                (void)tt_VariantClear(&tmp);
                return E_POINTER;
            }
            return S_OK;
        }
        if (holder.p->obj && !tt::com_addref_safe(holder.p->obj.get())) return E_POINTER;
        VARIANT out_v = {};
        out_v.vt = VT_UNKNOWN;
        out_v.punkVal = (tt::IUnknown *)holder.p->obj.get();
        if (!tt_probe_poke_copy(pvarValue, &out_v, sizeof(out_v))) {
            if (holder.p->obj) dm_callref_release(holder.p->obj.get());
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI SetVariableNumber(WCHAR *pwszVar, LONG lValue, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) override
    {
        clear_err(pErrorInfo, S_OK);
        char16_t key_buf[DMUS_MAX_NAME_ + 1];
        size_t key_len = 0;
        if (!read_var_key(pwszVar, key_buf, key_len)) return E_POINTER;
        auto *raw_h = new (std::nothrow) VarHolder();
        if (!raw_h) return E_OUTOFMEMORY;
        raw_h->kind = VarHolder::Num;
        raw_h->num = lValue;
        VarHolderRef holder(raw_h), old;
        {
            std::u16string key(key_buf, key_len);
            tt::SysvScopedLock l(mtx_);
            auto it = vars_.find(key);
            if (it != vars_.end()) { old = std::move(it->second); it->second = std::move(holder); }
            else {
                if (!dm_map_can_insert(vars_)) return E_OUTOFMEMORY;
                auto ins = vars_.emplace(std::move(key), std::move(holder));
                if (enum_valid_ && ins.second && ins.first->first < enum_it_->first) enum_idx_++;
            }
        }
        return S_OK;
    }

    HRESULT WINAPI GetVariableNumber(WCHAR *pwszVar, LONG *plValue, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) override
    {
        if (!plValue || !tt_mem_writable(plValue, sizeof(LONG))) return E_POINTER;
        std::u16string nm;
        if (!read_wstr_safe(pwszVar, DMUS_MAX_NAME_, nm)) return E_POINTER;
        std::u16string key = to_lower_u16(nm);
        VarHolderRef holder;
        {
            tt::SysvScopedLock l(mtx_);
            auto it = vars_.find(key);
            if (it != vars_.end()) holder = it->second;
        }
        if (!holder.p) {
            clear_err(pErrorInfo, DMUS_E_SCRIPT_VARIABLE_NOT_FOUND_);
            return DMUS_E_SCRIPT_VARIABLE_NOT_FOUND_;
        }
        clear_err(pErrorInfo, S_OK);
        if (holder.p->kind == VarHolder::Num) return put_guest(plValue, holder.p->num) ? S_OK : E_POINTER;
        if (holder.p->kind == VarHolder::Var && holder.p->var.vt == VT_I4) return put_guest(plValue, holder.p->var.lVal) ? S_OK : E_POINTER;
        return E_FAIL;
    }

    HRESULT WINAPI SetVariableObject(WCHAR *pwszVar, DMUnknown *punkValue, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) override
    {
        tt::SelfPin<DMUnknown> self_pin(this);
        clear_err(pErrorInfo, S_OK);
        char16_t key_buf[DMUS_MAX_NAME_ + 1];
        size_t key_len = 0;
        if (!read_var_key(pwszVar, key_buf, key_len)) return E_POINTER;
        if (punkValue && !tt_probe_com_slots(punkValue, { 0 })) return E_POINTER;
        auto *raw_h = new (std::nothrow) VarHolder();
        if (!raw_h) return E_OUTOFMEMORY;
        raw_h->kind = VarHolder::Obj;
        VarHolderPin holder(raw_h);
        raw_h->obj = ComRef<DMUnknown>::retain(punkValue);
        VarHolderRef next(holder.detach()), old;
        {
            std::u16string key(key_buf, key_len);
            tt::SysvScopedLock l(mtx_);
            auto it = vars_.find(key);
            if (it != vars_.end()) { old = std::move(it->second); it->second = std::move(next); }
            else {
                if (!dm_map_can_insert(vars_)) return E_OUTOFMEMORY;
                auto ins = vars_.emplace(std::move(key), std::move(next));
                if (enum_valid_ && ins.second && ins.first->first < enum_it_->first) enum_idx_++;
            }
        }
        return S_OK;
    }

    HRESULT WINAPI GetVariableObject(WCHAR *pwszVar, const GUID *riid, void **ppv, DMUS_SCRIPT_ERRORINFO_ *pErrorInfo) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        char16_t key_buf[DMUS_MAX_NAME_ + 1];
        size_t key_len = 0;
        if (!read_var_key(pwszVar, key_buf, key_len)) return E_POINTER;
        VarHolderPin holder;
        {
            std::u16string key(key_buf, key_len);
            tt::SysvScopedLock l(mtx_);
            auto it = vars_.find(key);
            if (it != vars_.end() && it->second.p) {
                it->second.p->pin();
                holder.set(it->second.p);
            }
        }
        DMUnknown *obj = nullptr;
        if (holder.p) {
            if (holder.p->kind == VarHolder::Obj) obj = holder.p->obj.get();
            else if (holder.p->kind == VarHolder::Var && holder.p->var.vt == VT_UNKNOWN) obj = (DMUnknown *)holder.p->var.punkVal;
            else if (holder.p->kind == VarHolder::Var && holder.p->var.vt == VT_DISPATCH) obj = (DMUnknown *)holder.p->var.pdispVal;
        }
        if (!obj) {
            clear_err(pErrorInfo, DMUS_E_SCRIPT_VARIABLE_NOT_FOUND_);
            return DMUS_E_SCRIPT_VARIABLE_NOT_FOUND_;
        }
        clear_err(pErrorInfo, S_OK);
        if (!tt_probe_com_slots(obj, { 0 })) return E_POINTER;
        { tt::AppCall app; return obj->QueryInterface(&iid, ppv); }
    }

    HRESULT WINAPI EnumRoutine(DWORD dwIndex, WCHAR *pwszName) override
    {
        if (!pwszName || !tt_mem_writable(pwszName, sizeof(WCHAR) * DMUS_MAX_NAME_)) return E_POINTER;
        std::u16string out;
        {
            tt::SysvScopedLock l(mtx_);
            if (dwIndex >= routines_.size()) return S_FALSE;
            if (!tt::try_str_reserve(out, routines_[dwIndex].size())) return E_OUTOFMEMORY;
            out = routines_[dwIndex];
        }
        return write_wstr_safe(pwszName, DMUS_MAX_NAME_, out) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI EnumVariable(DWORD dwIndex, WCHAR *pwszName) override
    {
        if (!pwszName || !tt_mem_writable(pwszName, sizeof(WCHAR) * DMUS_MAX_NAME_)) return E_POINTER;
        std::u16string out;
        {
            tt::SysvScopedLock l(mtx_);
            if (dwIndex >= vars_.size()) return S_FALSE;
            size_t idx = dwIndex;
            if (!enum_valid_) {
                enum_it_ = vars_.cbegin();
                enum_idx_ = 0;
                enum_valid_ = true;
            }
            size_t d_cur = idx >= enum_idx_ ? (idx - enum_idx_) : (enum_idx_ - idx);
            size_t d_beg = idx;
            size_t d_end = vars_.size() - idx;
            if (d_beg < d_cur && d_beg <= d_end) {
                enum_it_ = vars_.cbegin();
                enum_idx_ = 0;
            } else if (d_end < d_cur) {
                enum_it_ = vars_.cend();
                enum_idx_ = vars_.size();
            }
            std::advance(enum_it_, (ptrdiff_t)idx - (ptrdiff_t)enum_idx_);
            enum_idx_ = idx;
            if (!tt::try_str_reserve(out, enum_it_->first.size())) return E_OUTOFMEMORY;
            out = enum_it_->first;
        }
        return write_wstr_safe(pwszName, DMUS_MAX_NAME_, out) ? S_OK : E_POINTER;
    }
};

/* Automation/Dispatch object for AudioVBScript, DirectMusicScriptSourceCodeLoader, and all 6 DirectMusicScriptAutoImp* */
class DirectMusicDispatchObj final : public DMComBase<DirectMusicDispatchObj, DMDispatch> {
    DmObjectCore core_;
    DmObjectTearOff dmobj_;
    DmPersistTearOff persist_;
public:
    explicit DirectMusicDispatchObj(const GUID &clsid)
        : core_(clsid), dmobj_(this, &core_), persist_(this, &core_) {}

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDispatch_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMDispatch *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IDirectMusicObject_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicObject_ *>(&dmobj_), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IPersistStream_) || tt_guid_eq(iid, IID_IPersist_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMPersistStream *>(&persist_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetTypeInfoCount(UINT *pctinfo) override
    {
        return tt::com_poke_u32_ms(pctinfo, 0u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ppTInfo) override
    {
        if (!tt_probe_out_ptr((void **)ppTInfo)) return E_POINTER;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID *riid, WCHAR **rgszNames, UINT cNames, LCID, DISPID *rgDispId) override
    {
        GUID g = {};
        if (riid && (!read_guid(riid, g) || !tt_guid_eq(g, GUID_NULL_))) return (HRESULT)0x80020001; /* DISP_E_UNKNOWNINTERFACE */
        if (cNames == 0) return S_OK;
        size_t nb = 0, ib = 0;
        if (!tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &nb) || !tt::checked_mul((size_t)cNames, sizeof(DISPID), &ib))
            return E_INVALIDARG;
        if (!rgszNames || !tt_mem_readable(rgszNames, nb) || !rgDispId || !tt_mem_writable(rgDispId, ib))
            return E_POINTER;
        for (UINT i = 0; i < cNames; i++) {
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&rgDispId[i]), static_cast<uint32_t>(-1)))
                return E_POINTER;
        }
        WCHAR *name0 = nullptr;
        if (!tt_probe_peek_copy(&name0, rgszNames, sizeof(name0))) return E_POINTER;
        std::u16string n0;
        if (!read_wstr_safe(name0, 128, n0)) return E_POINTER;
        std::u16string low = to_lower_u16(n0);
        if (low == u"play") return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&rgDispId[0]), 1u) ? S_OK : E_POINTER;
        if (low == u"stop") return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&rgDispId[0]), 2u) ? S_OK : E_POINTER;
        if (low == u"load") return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&rgDispId[0]), 3u) ? S_OK : E_POINTER;
        if (low == u"setvolume") return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&rgDispId[0]), 4u) ? S_OK : E_POINTER;
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI TT_NOSP Invoke(DISPID id, const GUID *riid, LCID, WORD, DISPPARAMS *, VARIANT *pVarResult, EXCEPINFO *, UINT *) override
    {
        GUID g = {};
        if (riid && (!read_guid(riid, g) || !tt_guid_eq(g, GUID_NULL_))) return (HRESULT)0x80020001;
        if (pVarResult) {
            if (!tt_mem_writable(pVarResult, sizeof(VARIANT))) return E_POINTER;
            if (!tt_poke_zero(&pVarResult->vt, sizeof(pVarResult->vt))) return E_POINTER;
        }
        if (id >= 1 && id <= 4) return S_OK;
        return DISP_E_MEMBERNOTFOUND;
    }
};

/* ================================================================== dmloader.dll */

class DirectMusicContainerObj final : public DMComBase<DirectMusicContainerObj, IDirectMusicContainer_> {
    DmObjectCore core_;
    DmObjectTearOff dmobj_;
    DmPersistTearOff persist_;
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    struct Entry { DMUS_OBJECTDESC_ desc; std::u16string alias; };
    std::vector<Entry> items_;
public:
    DirectMusicContainerObj()
        : core_(CLSID_DirectMusicContainer_), dmobj_(this, &core_, false, true),
          persist_(this, &core_, nullptr, nullptr, true, false) {}
    ~DirectMusicContainerObj() { pthread_mutex_destroy(&mtx_); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicContainer_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicContainer_ *>(this), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IDirectMusicObject_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicObject_ *>(&dmobj_), static_cast<DMUnknown *>(this));
        }
        if (tt_guid_eq(iid, IID_IPersistStream_) || tt_guid_eq(iid, IID_IPersist_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMPersistStream *>(&persist_), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI EnumObject(const GUID *rguidClass, DWORD dwIndex, DMUS_OBJECTDESC_ *pDesc, WCHAR *pwszAlias) override
    {
        GUID cls = {};
        if (!read_guid(rguidClass, cls)) return E_POINTER;
        if (pDesc) {
            if (!tt_mem_readable(pDesc, sizeof(DWORD))) return E_POINTER;
            DWORD sz = 0;
            if (!tt_probe_peek_copy(&sz, pDesc, sizeof(DWORD))) return E_POINTER;
            if (sz < sizeof(DMUS_OBJECTDESC_) || !tt_mem_writable(pDesc, sizeof(DMUS_OBJECTDESC_))) return E_INVALIDARG;
        }
        if (pwszAlias && !tt_mem_writable(pwszAlias, sizeof(WCHAR) * DMUS_MAX_NAME_)) return E_POINTER;
        bool found = false;
        DMUS_OBJECTDESC_ out_desc = {};
        std::u16string out_alias;
        {
            tt::SysvScopedLock l(mtx_);
            bool all = tt_guid_eq(cls, GUID_DirectMusicAllTypes_) || tt_guid_eq(cls, GUID_NULL_);
            DWORD n = 0;
            for (const auto &it : items_) {
                if (!all && !tt_guid_eq(it.desc.guidClass, cls)) continue;
                if (n == dwIndex) {
                    out_desc = it.desc;
                    if (pwszAlias) {
                        if (!tt::try_str_reserve(out_alias, it.alias.size())) return E_OUTOFMEMORY;
                        out_alias = it.alias;
                    }
                    found = true;
                    break;
                }
                n++;
            }
        }
        if (!found) return S_FALSE;
        if (pDesc && !put_guest(pDesc, out_desc)) return E_POINTER;
        if (pwszAlias && !write_wstr_safe(pwszAlias, DMUS_MAX_NAME_, out_alias)) return E_POINTER;
        return S_OK;
    }
};

class DirectMusicLoaderObj final : public DMComBase<DirectMusicLoaderObj, IDirectMusicLoader8_> {
    pthread_mutex_t mtx_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<GUID, std::u16string, GuidLess> search_dirs_;
    std::map<GUID, bool, GuidLess> cache_enabled_;
    struct CacheEntry {
        DMUS_OBJECTDESC_ desc = {};
        ComRef<IDirectMusicObject_> obj;
    };
    std::vector<CacheEntry> cache_;

    static void sanitize_desc(DMUS_OBJECTDESC_ &d)
    {
        d.dwSize = sizeof(DMUS_OBJECTDESC_);
        d.dwValidData &= ~(DMUS_OBJ_MEMORY_ | DMUS_OBJ_STREAM_);
        d.pbMemData = nullptr;
        d.llMemLength = 0;
        d.pStream = nullptr;
    }

    bool is_cache_enabled_locked(const GUID &cls) const
    {
        auto it = cache_enabled_.find(cls);
        if (it != cache_enabled_.end()) return it->second;
        auto all = cache_enabled_.find(GUID_DirectMusicAllTypes_);
        return (all != cache_enabled_.end()) ? all->second : true;
    }

    static bool desc_matches(const DMUS_OBJECTDESC_ &a, const DMUS_OBJECTDESC_ &want)
    {
        if (!tt_guid_eq(want.guidClass, GUID_NULL_) && !tt_guid_eq(want.guidClass, GUID_DirectMusicAllTypes_) &&
            !tt_guid_eq(a.guidClass, want.guidClass))
            return false;
        if ((want.dwValidData & DMUS_OBJ_OBJECT_) && (a.dwValidData & DMUS_OBJ_OBJECT_) &&
            tt_guid_eq(a.guidObject, want.guidObject))
            return true;
        if ((want.dwValidData & DMUS_OBJ_FILENAME_) && (a.dwValidData & DMUS_OBJ_FILENAME_)) {
            std::u16string s1, s2;
            for (size_t i = 0; i < DMUS_MAX_FILENAME_ && a.wszFileName[i]; i++) s1.push_back((char16_t)a.wszFileName[i]);
            for (size_t i = 0; i < DMUS_MAX_FILENAME_ && want.wszFileName[i]; i++) s2.push_back((char16_t)want.wszFileName[i]);
            if (!s1.empty() && to_lower_u16(s1) == to_lower_u16(s2)) return true;
        }
        if ((want.dwValidData & DMUS_OBJ_NAME_) && (a.dwValidData & DMUS_OBJ_NAME_)) {
            std::u16string s1, s2;
            for (size_t i = 0; i < DMUS_MAX_NAME_ && a.wszName[i]; i++) s1.push_back((char16_t)a.wszName[i]);
            for (size_t i = 0; i < DMUS_MAX_NAME_ && want.wszName[i]; i++) s2.push_back((char16_t)want.wszName[i]);
            if (!s1.empty() && to_lower_u16(s1) == to_lower_u16(s2)) return true;
        }
        return false;
    }

    HRESULT load_file_to_stream(const GUID &cls, const std::u16string &fname, bool full_path, IStream_ **out_stm)
    {
        *out_stm = nullptr;
        std::u16string candidate = fname;
        if (!full_path) {
            std::u16string dir;
            {
                tt::SysvScopedLock l(mtx_);
                auto it = search_dirs_.find(cls);
                if (it == search_dirs_.end()) it = search_dirs_.find(GUID_DirectMusicAllTypes_);
                if (it != search_dirs_.end()) {
                    if (!tt::try_str_reserve(dir, it->second.size())) return E_OUTOFMEMORY;
                    dir.assign(it->second);
                }
            }
            if (!dir.empty()) {
                if (dir.back() != u'\\' && dir.back() != u'/') dir.push_back(u'\\');
                candidate = dir + fname;
            }
        }
        std::string utf8 = tt_u16_to_utf8(candidate);
        char *unix_path = tt_win_to_unix(utf8.c_str());
        if (!unix_path) return DMUS_E_LOADER_FAILEDOPEN_;
        struct stat st = {};
        int fd = tt_open_regular_ro(unix_path, &st, false);
        free(unix_path);
        if (fd < 0) return DMUS_E_LOADER_FAILEDOPEN_;
        IStream_ *stm = tt_create_memory_stream();
        if (!stm) { close(fd); return E_OUTOFMEMORY; }
        std::unique_ptr<BYTE, decltype(&free)> chunk((BYTE *)malloc(65536u), &free);
        if (!chunk) { close(fd); stm->Release(); return E_OUTOFMEMORY; }
        HRESULT hr = S_OK;
        for (;;) {
            ssize_t n = tt_read_some_fd(fd, chunk.get(), 65536u);
            if (n < 0) { hr = DMUS_E_LOADER_FAILEDOPEN_; break; }
            if (n == 0) break;
            HRESULT whr = tt_istream_write_exact(stm, chunk.get(), (size_t)n, nullptr, E_OUTOFMEMORY, false, true);
            if (whr < 0) { hr = whr; break; }
        }
        close(fd);
        if (hr >= 0) hr = tt_istream_seek(stm, 0, 0, nullptr, true);
        if (hr < 0) { stm->Release(); return hr; }
        *out_stm = stm;
        return S_OK;
    }

public:
    DirectMusicLoaderObj() = default;
    ~DirectMusicLoaderObj() { pthread_mutex_destroy(&mtx_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DirectMusicLoaderObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->cache_.empty()) {
            auto *n = self->cache_.back().obj.detach();
            self->cache_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (n) n->release();
        }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(DirectMusicLoaderObj *self) { destroy(self); }
    ULONG WINAPI Release() override
    {
        uint32_t r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (__builtin_expect(r == 0, 0)) destroy_ms(this);
        return r;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IDirectMusicLoader_) || tt_guid_eq(iid, IID_IDirectMusicLoader8_)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<IDirectMusicLoader8_ *>(this), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetObject(DMUS_OBJECTDESC_ *pDesc, const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID want_iid = {};
        if (!read_guid(riid, want_iid)) return E_POINTER;
        if (!pDesc || !tt_mem_readable(pDesc, sizeof(DWORD))) return E_POINTER;
        DWORD sz = 0;
        if (!tt_probe_peek_copy(&sz, pDesc, sizeof(DWORD))) return E_POINTER;
        if (sz < sizeof(DMUS_OBJECTDESC_) || !tt_mem_readable(pDesc, sizeof(DMUS_OBJECTDESC_))) return E_INVALIDARG;
        DMUS_OBJECTDESC_ d = {};
        if (!tt_probe_peek_copy(&d, pDesc, sizeof(d))) return E_POINTER;
        if (!(d.dwValidData & DMUS_OBJ_CLASS_) || tt_guid_eq(d.guidClass, GUID_NULL_))
            return DMUS_E_LOADER_NOCLASSID_;

        /* 1. Check cache first (loaded object OR metadata-only entry from ScanDirectory/SetObject) */
        tt::ComBoxPin<IDirectMusicObject_> cached;
        std::unique_ptr<DMUS_OBJECTDESC_> meta_hit(new (std::nothrow) DMUS_OBJECTDESC_{});
        if (!meta_hit) return E_OUTOFMEMORY;
        bool found_meta = false;
        {
            tt::SysvScopedLock l(mtx_);
            for (auto &e : cache_) {
                if (desc_matches(e.desc, d)) {
                    if (e.obj) {
                        cached.set(ComRef<IDirectMusicObject_>(e.obj));
                        break;
                    } else if (!found_meta) {
                        *meta_hit = e.desc;
                        found_meta = true;
                    }
                }
            }
        }
        if (cached) {
            meta_hit.reset();
            if (!tt_probe_com_slots(cached.get(), { 0 })) return E_POINTER;
            { tt::AppCall app; return cached.get()->QueryInterface(&want_iid, ppv); }
        }
        cached.reset();
        if (found_meta) {
            /* Merge missing source/identity fields from ScanDirectory/SetObject entry */
            if (!(d.dwValidData & (DMUS_OBJ_FILENAME_ | DMUS_OBJ_FULLPATH_ | DMUS_OBJ_MEMORY_ | DMUS_OBJ_STREAM_)) &&
                (meta_hit->dwValidData & (DMUS_OBJ_FILENAME_ | DMUS_OBJ_FULLPATH_))) {
                memcpy(d.wszFileName, meta_hit->wszFileName, sizeof(d.wszFileName));
                d.dwValidData |= (meta_hit->dwValidData & (DMUS_OBJ_FILENAME_ | DMUS_OBJ_FULLPATH_));
            }
            if (!(d.dwValidData & DMUS_OBJ_OBJECT_) && (meta_hit->dwValidData & DMUS_OBJ_OBJECT_)) {
                d.guidObject = meta_hit->guidObject;
                d.dwValidData |= DMUS_OBJ_OBJECT_;
            }
            if (!(d.dwValidData & DMUS_OBJ_NAME_) && (meta_hit->dwValidData & DMUS_OBJ_NAME_)) {
                memcpy(d.wszName, meta_hit->wszName, sizeof(d.wszName));
                d.dwValidData |= DMUS_OBJ_NAME_;
            }
            if (!(d.dwValidData & DMUS_OBJ_CATEGORY_) && (meta_hit->dwValidData & DMUS_OBJ_CATEGORY_)) {
                memcpy(d.wszCategory, meta_hit->wszCategory, sizeof(d.wszCategory));
                d.dwValidData |= DMUS_OBJ_CATEGORY_;
            }
            if (!(d.dwValidData & DMUS_OBJ_VERSION_) && (meta_hit->dwValidData & DMUS_OBJ_VERSION_)) {
                d.vVersion = meta_hit->vVersion;
                d.dwValidData |= DMUS_OBJ_VERSION_;
            }
        }
        meta_hit.reset();

        /* 2. Build stream from MEMORY / STREAM / FILENAME (or default GM collection) */
        IStream_ *load_stm = nullptr;
        bool release_stm = false;
        bool have_source = false;

        if ((d.dwValidData & DMUS_OBJ_OBJECT_) && tt_guid_eq(d.guidObject, GUID_DefaultGMCollection_) &&
            tt_guid_eq(d.guidClass, CLSID_DirectMusicCollection_)) {
            have_source = true;
        } else if (d.dwValidData & DMUS_OBJ_MEMORY_) {
            if (d.llMemLength <= 0 || (uint64_t)d.llMemLength > (uint64_t)SIZE_MAX ||
                !d.pbMemData || !tt_mem_readable(d.pbMemData, (size_t)d.llMemLength))
                return E_INVALIDARG;
            load_stm = tt_create_memory_stream();
            if (!load_stm) return E_OUTOFMEMORY;
            HRESULT whr = dm_write_guest_stream(load_stm, d.pbMemData, (size_t)d.llMemLength);
            if (whr < 0) { load_stm->Release(); return whr; }
            HRESULT shr = tt_istream_seek(load_stm, 0, 0, nullptr, true);
            if (shr < 0) { load_stm->Release(); return shr; }
            release_stm = true;
            have_source = true;
        } else if (d.dwValidData & DMUS_OBJ_STREAM_) {
            if (!tt_probe_com_slots(d.pStream, { 3 })) return E_POINTER;
            load_stm = d.pStream;
            have_source = true;
        } else if (d.dwValidData & (DMUS_OBJ_FILENAME_ | DMUS_OBJ_FULLPATH_)) {
            std::u16string fn;
            for (size_t i = 0; i < DMUS_MAX_FILENAME_ && d.wszFileName[i]; i++) fn.push_back((char16_t)d.wszFileName[i]);
            if (fn.empty()) return DMUS_E_LOADER_FAILEDOPEN_;
            HRESULT lhr = load_file_to_stream(d.guidClass, fn, (d.dwValidData & DMUS_OBJ_FULLPATH_) != 0, &load_stm);
            if (lhr < 0) return lhr;
            release_stm = true;
            have_source = true;
        }

        if (!have_source) return DMUS_E_LOADER_OBJECTNOTFOUND_;

        tt::CallRefs load_refs;
        AddRef();
        load_refs.hold(this);
        if (release_stm && load_stm) load_refs.hold(load_stm, dm_callref_release);

        /* 3. Create target COM object via Titania COM registry */
        IDirectMusicObject_ *dmobj_raw = nullptr;
        HRESULT hr = tt_com_create(d.guidClass, IID_IDirectMusicObject_, (void **)&dmobj_raw);
        if (hr < 0 || !dmobj_raw) return DMUS_E_LOADER_OBJECTNOTFOUND_;
        load_refs.hold(dmobj_raw, dm_callref_release);

        if (load_stm) {
            if (tt_probe_com_slots(dmobj_raw, { 0 })) {
                DMPersistStream *ps = nullptr;
                HRESULT qhr = dm_qi_local(dmobj_raw, IID_IPersistStream_, (void **)&ps);
                if (qhr == S_OK && ps) {
                    tt::CallRefs ps_refs;
                    ps_refs.hold(ps, dm_callref_release);
                    if (tt_probe_com_slots(ps, { 5 })) {
                        tt::AppCall app;
                        hr = ps->Load(load_stm);
                    } else {
                        hr = E_POINTER;
                    }
                }
            }
            if (hr < 0) return hr;
        }

        sanitize_desc(d);
        if (tt_probe_com_slots(dmobj_raw, { 4 })) { tt::AppCall app; (void)dmobj_raw->SetDescriptor(&d); }

        /* Refresh descriptor from object to capture any RIFF-parsed metadata (guid/UNAM/vers/LOADED) */
        DMUS_OBJECTDESC_ final_desc = {};
        final_desc.dwSize = sizeof(final_desc);
        HRESULT ghr = E_FAIL;
        if (tt_probe_com_slots(dmobj_raw, { 3 })) { tt::AppCall app; ghr = dmobj_raw->GetDescriptor(&final_desc); }
        if (ghr < 0) final_desc = d;
        sanitize_desc(final_desc);
        final_desc.dwValidData |= DMUS_OBJ_LOADED_;

        auto *dmobj_node = tt::ComBoxNode<IDirectMusicObject_>::adopt(dmobj_raw);
        load_refs.give(dmobj_raw);
        if (!dmobj_node) return E_OUTOFMEMORY;
        dmobj_node->pin();
        tt::UnwindUndo dmobj_undo(dmobj_node, [](void *p) { static_cast<tt::ComBoxNode<IDirectMusicObject_> *>(p)->release(); });
        ComRef<IDirectMusicObject_> dmobj(dmobj_node);

        /* 4. Cache if enabled (update matching metadata-only entry in place to avoid duplicates) */
        ComRef<IDirectMusicObject_> replaced_obj;
        {
            tt::SysvScopedLock l(mtx_);
            if (is_cache_enabled_locked(d.guidClass)) {
                bool updated = false;
                for (auto &e : cache_) {
                    if (desc_matches(e.desc, final_desc) || desc_matches(e.desc, d)) {
                        replaced_obj = std::move(e.obj);
                        e.desc = final_desc;
                        e.obj = dmobj;
                        updated = true;
                        break;
                    }
                }
                if (!updated && tt::try_vec_grow(cache_, cache_.size() + 1))
                    cache_.push_back({ final_desc, dmobj });
            }
        }
        dmobj.reset();
        replaced_obj.reset();

        if (!tt_probe_com_slots(dmobj_node->ptr, { 0 })) {
            dmobj_undo.end();
            dmobj_node->release();
            return E_POINTER;
        }
        HRESULT qhr = E_FAIL;
        { tt::AppCall app; qhr = dmobj_node->ptr->QueryInterface(&want_iid, ppv); }
        dmobj_undo.end();
        dmobj_node->release();
        return qhr;
    }

    HRESULT WINAPI SetObject(DMUS_OBJECTDESC_ *pDesc) override
    {
        if (!pDesc || !tt_mem_readable(pDesc, sizeof(DWORD))) return E_POINTER;
        DWORD sz = 0;
        if (!tt_probe_peek_copy(&sz, pDesc, sizeof(DWORD))) return E_POINTER;
        if (sz < sizeof(DMUS_OBJECTDESC_) || !tt_mem_readable(pDesc, sizeof(DMUS_OBJECTDESC_))) return E_INVALIDARG;
        DMUS_OBJECTDESC_ d = {};
        if (!tt_probe_peek_copy(&d, pDesc, sizeof(d))) return E_POINTER;
        if (!(d.dwValidData & DMUS_OBJ_CLASS_) || tt_guid_eq(d.guidClass, GUID_NULL_)) return DMUS_E_LOADER_NOCLASSID_;
        sanitize_desc(d);
        tt::SysvScopedLock l(mtx_);
        for (auto &e : cache_) {
            if (desc_matches(e.desc, d)) { e.desc = d; return S_OK; }
        }
        if (!tt::try_vec_grow(cache_, cache_.size() + 1)) return E_OUTOFMEMORY;
        cache_.push_back({ d, {} });
        return S_OK;
    }

    HRESULT WINAPI SetSearchDirectory(const GUID *rguidClass, WCHAR *pwzPath, BOOL fClear) override
    {
        GUID cls = {};
        if (!read_guid(rguidClass, cls)) return E_POINTER;
        std::u16string path;
        if (!pwzPath || !read_wstr_safe(pwzPath, DMUS_MAX_FILENAME_, path)) return E_POINTER;
        if (!path.empty()) {
            std::string u8 = tt_u16_to_utf8(path);
            char *unix_dir = tt_win_to_unix(u8.c_str());
            struct stat st{};
            bool ok = unix_dir && stat(unix_dir, &st) == 0 && S_ISDIR(st.st_mode);
            free(unix_dir);
            if (!ok) return DMUS_E_LOADER_BADPATH_;
        }
        std::u16string path_low = to_lower_u16(path);
        std::vector<ComRef<IDirectMusicObject_>> to_rel;
        bool same = false;
        {
            tt::SysvScopedLock l(mtx_);
            auto it = search_dirs_.find(cls);
            if (it != search_dirs_.end()) {
                same = (it->second.size() == path_low.size());
                for (size_t i = 0; same && i < path_low.size(); i++) {
                    char16_t c = it->second[i];
                    if (c >= 'A' && c <= 'Z') c = (char16_t)(c - 'A' + 'a');
                    if (c != path_low[i]) same = false;
                }
            }
            if (fClear && !tt::try_vec_grow(to_rel, cache_.size())) return E_OUTOFMEMORY;
            if (it == search_dirs_.end() && !dm_map_can_insert(search_dirs_)) return E_OUTOFMEMORY;
            if (it != search_dirs_.end()) it->second.swap(path);
            else search_dirs_.emplace(cls, std::move(path));
            if (fClear) {
                bool all = tt_guid_eq(cls, GUID_DirectMusicAllTypes_);
                for (auto cit = cache_.begin(); cit != cache_.end(); ) {
                    if (all || tt_guid_eq(cit->desc.guidClass, cls)) {
                        if (cit->obj) to_rel.push_back(std::move(cit->obj));
                        cit = cache_.erase(cit);
                    } else ++cit;
                }
            }
        }
        return same ? S_FALSE : S_OK;
    }

    HRESULT WINAPI ScanDirectory(const GUID *rguidClass, WCHAR *pwzExt, WCHAR *) override
    {
        GUID cls = {};
        if (!read_guid(rguidClass, cls)) return E_POINTER;
        if (tt_guid_eq(cls, GUID_DirectMusicAllTypes_) || tt_guid_eq(cls, GUID_NULL_))
            return (HRESULT)0x80040154u; /* REGDB_E_CLASSNOTREG */
        std::u16string ext;
        if (pwzExt && !read_wstr_safe(pwzExt, 64, ext)) return E_POINTER;
        std::u16string dir;
        {
            tt::SysvScopedLock l(mtx_);
            auto it = search_dirs_.find(cls);
            if (it == search_dirs_.end()) it = search_dirs_.find(GUID_DirectMusicAllTypes_);
            if (it != search_dirs_.end()) {
                if (!tt::try_str_reserve(dir, it->second.size())) return E_OUTOFMEMORY;
                dir.assign(it->second);
            }
        }
        if (dir.empty()) return S_FALSE;
        std::string u8 = tt_u16_to_utf8(dir);
        char *unix_dir = tt_win_to_unix(u8.c_str());
        if (!unix_dir) return S_FALSE;
        DIR *dp = opendir(unix_dir);
        free(unix_dir);
        if (!dp) return S_FALSE;

        std::string ext_low;
        if (!ext.empty() && ext != u"*") {
            ext_low = tt_u16_to_utf8(to_lower_u16(ext));
            if (!ext_low.empty() && ext_low[0] != '.') ext_low = "." + ext_low;
        }
        size_t found = 0;
        struct dirent *de;
        while ((de = readdir(dp)) != nullptr) {
            if (de->d_name[0] == '.') continue;
            std::string nm(de->d_name);
            if (!ext_low.empty()) {
                std::string nl = nm;
                for (char &c : nl) c = (char)tolower((unsigned char)c);
                if (nl.size() < ext_low.size() || nl.compare(nl.size() - ext_low.size(), ext_low.size(), ext_low) != 0)
                    continue;
            }
            DMUS_OBJECTDESC_ d = {};
            d.dwSize = sizeof(d);
            d.guidClass = cls;
            d.dwValidData = DMUS_OBJ_CLASS_ | DMUS_OBJ_FILENAME_ | DMUS_OBJ_NAME_;
            std::u16string u16 = tt_ascii_to_u16(nm.c_str());
            for (size_t i = 0; i < u16.size() && i < DMUS_MAX_FILENAME_ - 1; i++) d.wszFileName[i] = (WCHAR)u16[i];
            for (size_t i = 0; i < u16.size() && i < DMUS_MAX_NAME_ - 1; i++) d.wszName[i] = (WCHAR)u16[i];
            tt::SysvScopedLock l(mtx_);
            bool exists = false;
            for (const auto &e : cache_) {
                if (desc_matches(e.desc, d)) { exists = true; break; }
            }
            if (!exists) {
                if (!tt::try_vec_grow(cache_, cache_.size() + 1)) { closedir(dp); return E_OUTOFMEMORY; }
                cache_.push_back({ d, {} });
            }
            found++;
        }
        closedir(dp);
        return found ? S_OK : S_FALSE;
    }

    HRESULT WINAPI CacheObject(IDirectMusicObject_ *pObject) override
    {
        if (!tt_probe_com_slots(pObject, { 3 })) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        DMUS_OBJECTDESC_ d = {};
        d.dwSize = sizeof(d);
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = pObject->GetDescriptor(&d); }
        if (hr < 0) return hr;
        sanitize_desc(d);
        d.dwValidData |= DMUS_OBJ_LOADED_;
        ComRef<IDirectMusicObject_> ref = ComRef<IDirectMusicObject_>::retain(pObject);
        bool dup = false, oom = false;
        {
            tt::SysvScopedLock l(mtx_);
            for (auto &e : cache_) {
                if (e.obj.get() == pObject) { dup = true; break; }
            }
            if (!dup) {
                if (!tt::try_vec_grow(cache_, cache_.size() + 1)) oom = true;
                else cache_.push_back({ d, std::move(ref) });
            }
        }
        if (oom) return E_OUTOFMEMORY;
        return dup ? S_FALSE : S_OK;
    }

    template <bool Sysv = false> HRESULT release_object_impl(IDirectMusicObject_ *pObject)
    {
        if (!pObject) return E_POINTER;
        ComRef<IDirectMusicObject_> rem;
        {
            std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(mtx_);
            for (auto &e : cache_) {
                if (e.obj.get() == pObject) { rem = std::move(e.obj); break; }
            }
        }
        return rem ? S_OK : S_FALSE;
    }
    HRESULT WINAPI ReleaseObject(IDirectMusicObject_ *pObject) override
    {
        return release_object_impl<false>(pObject);
    }

    HRESULT WINAPI ClearCache(const GUID *rguidClass) override
    {
        GUID cls = {};
        if (!read_guid(rguidClass, cls)) return E_POINTER;
        bool all = tt_guid_eq(cls, GUID_DirectMusicAllTypes_);
        std::vector<ComRef<IDirectMusicObject_>> to_rel;
        {
            tt::SysvScopedLock l(mtx_);
            if (!tt::try_vec_grow(to_rel, cache_.size())) return E_OUTOFMEMORY;
            for (auto &e : cache_) {
                if ((all || tt_guid_eq(e.desc.guidClass, cls)) && e.obj) {
                    to_rel.push_back(std::move(e.obj));
                }
            }
        }
        return S_OK;
    }

    HRESULT WINAPI EnableCache(const GUID *rguidClass, BOOL fEnable) override
    {
        GUID cls = {};
        if (!read_guid(rguidClass, cls)) return E_POINTER;
        bool want = (fEnable != FALSE);
        bool already = false;
        {
            tt::SysvScopedLock l(mtx_);
            already = (is_cache_enabled_locked(cls) == want);
            if (cache_enabled_.find(cls) == cache_enabled_.end() && !dm_map_can_insert(cache_enabled_))
                return E_OUTOFMEMORY;
            cache_enabled_[cls] = want;
            if (tt_guid_eq(cls, GUID_DirectMusicAllTypes_)) {
                for (auto &kv : cache_enabled_) {
                    kv.second = want;
                }
            }
        }
        if (!want) (void)ClearCache(&cls);
        return already ? S_FALSE : S_OK;
    }

    HRESULT WINAPI EnumObject(const GUID *rguidClass, DWORD dwIndex, DMUS_OBJECTDESC_ *pDesc) override
    {
        GUID cls = {};
        if (!read_guid(rguidClass, cls)) return E_POINTER;
        if (!pDesc || !tt_mem_readable(pDesc, sizeof(DWORD))) return E_POINTER;
        DWORD sz = 0;
        if (!tt_probe_peek_copy(&sz, pDesc, sizeof(DWORD))) return E_POINTER;
        if (sz < sizeof(DMUS_OBJECTDESC_) || !tt_mem_writable(pDesc, sizeof(DMUS_OBJECTDESC_))) return E_INVALIDARG;
        bool all = tt_guid_eq(cls, GUID_DirectMusicAllTypes_) || tt_guid_eq(cls, GUID_NULL_);
        bool found = false;
        DMUS_OBJECTDESC_ out = {};
        {
            tt::SysvScopedLock l(mtx_);
            DWORD n = 0;
            for (const auto &e : cache_) {
                if (!all && !tt_guid_eq(e.desc.guidClass, cls)) continue;
                if (n == dwIndex) {
                    out = e.desc;
                    sanitize_desc(out);
                    found = true;
                    break;
                }
                n++;
            }
        }
        if (!found) return S_FALSE;
        return put_guest(pDesc, out) ? S_OK : E_POINTER;
    }

    void WINAPI CollectGarbage() override {}

    HRESULT WINAPI ReleaseObjectByUnknown(DMUnknown *pObject) override
    {
        if (!tt_probe_com_slots(pObject, { 0 })) return E_POINTER;
        tt::SelfPin<DMUnknown> self_pin(this);
        tt::CallRefs refs;
        IDirectMusicObject_ *dmobj = nullptr;
        HRESULT qhr = dm_qi_local(pObject, IID_IDirectMusicObject_, (void **)&dmobj);
        if (qhr < 0 || !dmobj) return S_FALSE;
        refs.hold(dmobj, dm_callref_release);
        return release_object_impl<true>(dmobj);
    }

    HRESULT WINAPI LoadObjectFromFile(const GUID *rguidClassID, const GUID *iidInterfaceID, WCHAR *pwzFilePath, void **ppObject) override
    {
        if (!tt_probe_out_ptr(ppObject)) return E_POINTER;
        GUID cls = {}, iid = {};
        if (!read_guid(rguidClassID, cls) || !read_guid(iidInterfaceID, iid)) return E_POINTER;
        std::u16string path;
        if (!read_wstr_safe(pwzFilePath, DMUS_MAX_FILENAME_, path) || path.empty()) return E_INVALIDARG;
        DMUS_OBJECTDESC_ d = {};
        d.dwSize = sizeof(d);
        d.guidClass = cls;
        bool is_abs = (path.size() >= 2 && path[1] == u':') || path[0] == u'\\' || path[0] == u'/';
        d.dwValidData = DMUS_OBJ_CLASS_ | DMUS_OBJ_FILENAME_ | (is_abs ? DMUS_OBJ_FULLPATH_ : 0u);
        for (size_t i = 0; i < path.size() && i < DMUS_MAX_FILENAME_ - 1; i++) d.wszFileName[i] = (WCHAR)path[i];
        return GetObject(&d, &iid, ppObject);
    }
};

/* ================================================================== Factory Dispatch */

enum class DmDllKind {
    DMusic, DMIme, DMLoader, DMSynth, DMBand, DMCompos, DMStyle, DMScript, DSWave
};

static HRESULT dm_create_object(const GUID &clsid, const GUID &iid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    DMUnknown *obj = nullptr;

    /* dmusic (2) */
    if (tt_guid_eq(clsid, CLSID_DirectMusic_))           obj = new (std::nothrow) DirectMusicObj();
    else if (tt_guid_eq(clsid, CLSID_DirectMusicCollection_)) obj = new (std::nothrow) DirectMusicCollectionObj();

    /* dmime (15) */
    else if (tt_guid_eq(clsid, CLSID_DirectMusicPerformance_)) {
        constexpr size_t dmp_probe = sizeof(DirectMusicPerformanceObj) + 512u + 32u * sizeof(void *);
        obj = tt::try_alloc_probe(dmp_probe) ? new (std::nothrow) DirectMusicPerformanceObj() : nullptr;
    }
    else if (tt_guid_eq(clsid, CLSID_DirectMusicSegment_))          obj = new (std::nothrow) DirectMusicSegmentObj(CLSID_DirectMusicSegment_);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicSegmentState_))     obj = new (std::nothrow) DirectMusicSegmentStateObj();
    else if (tt_guid_eq(clsid, CLSID_DirectMusicAudioPath_)) {
        auto *ap = new (std::nothrow) DirectMusicAudioPathObj();
        if (ap) ap->publish();
        obj = ap;
    }
    else if (tt_guid_eq(clsid, CLSID_DirectMusicGraph_))            obj = new (std::nothrow) DirectMusicGraphObj();
    else if (tt_guid_eq(clsid, CLSID_DirectMusicSong_))             obj = new (std::nothrow) DirectMusicSongObj();
    else if (tt_guid_eq(clsid, CLSID_DirectMusicLyricsTrack_))      obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Lyrics);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicMarkerTrack_))      obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Marker);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicParamControlTrack_))obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::ParamControl);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicSegTriggerTrack_))  obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::SegTrigger);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicSeqTrack_))         obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Seq);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicSysExTrack_))       obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::SysEx);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicTempoTrack_))       obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Tempo);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicTimeSigTrack_))     obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::TimeSig);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicWaveTrack_))        obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Wave);

    /* dmloader (2) */
    else if (tt_guid_eq(clsid, CLSID_DirectMusicLoader_))    obj = new (std::nothrow) DirectMusicLoaderObj();
    else if (tt_guid_eq(clsid, CLSID_DirectMusicContainer_)) obj = new (std::nothrow) DirectMusicContainerObj();

    /* dmsynth (2) */
    else if (tt_guid_eq(clsid, CLSID_DirectMusicSynth_))     obj = new (std::nothrow) DirectMusicSynthObj();
    else if (tt_guid_eq(clsid, CLSID_DirectMusicSynthSink_)) obj = new (std::nothrow) DirectMusicSynthSinkObj();

    /* dmband (2) */
    else if (tt_guid_eq(clsid, CLSID_DirectMusicBand_))      obj = new (std::nothrow) DirectMusicBandObj();
    else if (tt_guid_eq(clsid, CLSID_DirectMusicBandTrack_)) obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Band);

    /* dmcompos (5) */
    else if (tt_guid_eq(clsid, CLSID_DirectMusicChordMap_))      obj = new (std::nothrow) DirectMusicChordMapObj();
    else if (tt_guid_eq(clsid, CLSID_DirectMusicChordMapTrack_)) obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::ChordMap);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicComposer_))      obj = new (std::nothrow) DirectMusicComposerObj();
    else if (tt_guid_eq(clsid, CLSID_DirectMusicSignPostTrack_)) obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::SignPost);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicTemplate_))      obj = new (std::nothrow) DirectMusicSegmentObj(CLSID_DirectMusicTemplate_);

    /* dmstyle (9) */
    else if (tt_guid_eq(clsid, CLSID_DirectMusicStyle_))                  obj = new (std::nothrow) DirectMusicStyleObj();
    else if (tt_guid_eq(clsid, CLSID_DirectMusicSection_))                obj = new (std::nothrow) DirectMusicSimpleObject(CLSID_DirectMusicSection_);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicStyleTrack_))             obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Style);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicAuditionTrack_))          obj = new (std::nothrow) DirectMusicPatternTrackObj();
    else if (tt_guid_eq(clsid, CLSID_DirectMusicChordTrack_))             obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Chord);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicCommandTrack_))           obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Command);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicMelodyFormulationTrack_)) obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::MelodyFormulation);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicMotifTrack_))             obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Motif);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicMuteTrack_))              obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Mute);

    /* dmscript (10) */
    else if (tt_guid_eq(clsid, CLSID_DirectMusicScript_))                     obj = new (std::nothrow) DirectMusicScriptObj();
    else if (tt_guid_eq(clsid, CLSID_DirectMusicScriptTrack_))                obj = new (std::nothrow) DirectMusicTrackObj(DmTrackKind::Script);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicScriptSourceCodeLoader_))     obj = new (std::nothrow) DirectMusicDispatchObj(CLSID_DirectMusicScriptSourceCodeLoader_);
    else if (tt_guid_eq(clsid, CLSID_AudioVBScript_))                         obj = new (std::nothrow) DirectMusicDispatchObj(CLSID_AudioVBScript_);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicScriptAutoImpAudioPath_))     obj = new (std::nothrow) DirectMusicDispatchObj(CLSID_DirectMusicScriptAutoImpAudioPath_);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicScriptAutoImpAudioPathConfig_)) obj = new (std::nothrow) DirectMusicDispatchObj(CLSID_DirectMusicScriptAutoImpAudioPathConfig_);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicScriptAutoImpPerformance_))   obj = new (std::nothrow) DirectMusicDispatchObj(CLSID_DirectMusicScriptAutoImpPerformance_);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicScriptAutoImpSegment_))       obj = new (std::nothrow) DirectMusicDispatchObj(CLSID_DirectMusicScriptAutoImpSegment_);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicScriptAutoImpSegmentState_))  obj = new (std::nothrow) DirectMusicDispatchObj(CLSID_DirectMusicScriptAutoImpSegmentState_);
    else if (tt_guid_eq(clsid, CLSID_DirectMusicScriptAutoImpSong_))          obj = new (std::nothrow) DirectMusicDispatchObj(CLSID_DirectMusicScriptAutoImpSong_);

    /* dswave (1) */
    else if (tt_guid_eq(clsid, CLSID_DirectSoundWave_)) obj = new (std::nothrow) DirectMusicSimpleObject(CLSID_DirectSoundWave_);
    else return CLASS_E_CLASSNOTAVAILABLE_;

    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(&iid, ppv);
    obj->Release();
    return hr;
}

static bool clsid_belongs_to_dll(DmDllKind dll, const GUID &c)
{
    switch (dll) {
    case DmDllKind::DMusic:
        return tt_guid_eq(c, CLSID_DirectMusic_) || tt_guid_eq(c, CLSID_DirectMusicCollection_);
    case DmDllKind::DMIme:
        return tt_guid_eq(c, CLSID_DirectMusicAudioPath_) || tt_guid_eq(c, CLSID_DirectMusicGraph_) ||
               tt_guid_eq(c, CLSID_DirectMusicLyricsTrack_) || tt_guid_eq(c, CLSID_DirectMusicMarkerTrack_) ||
               tt_guid_eq(c, CLSID_DirectMusicParamControlTrack_) || tt_guid_eq(c, CLSID_DirectMusicPerformance_) ||
               tt_guid_eq(c, CLSID_DirectMusicSegTriggerTrack_) || tt_guid_eq(c, CLSID_DirectMusicSegment_) ||
               tt_guid_eq(c, CLSID_DirectMusicSegmentState_) || tt_guid_eq(c, CLSID_DirectMusicSeqTrack_) ||
               tt_guid_eq(c, CLSID_DirectMusicSong_) || tt_guid_eq(c, CLSID_DirectMusicSysExTrack_) ||
               tt_guid_eq(c, CLSID_DirectMusicTempoTrack_) || tt_guid_eq(c, CLSID_DirectMusicTimeSigTrack_) ||
               tt_guid_eq(c, CLSID_DirectMusicWaveTrack_);
    case DmDllKind::DMLoader:
        return tt_guid_eq(c, CLSID_DirectMusicContainer_) || tt_guid_eq(c, CLSID_DirectMusicLoader_);
    case DmDllKind::DMSynth:
        return tt_guid_eq(c, CLSID_DirectMusicSynth_) || tt_guid_eq(c, CLSID_DirectMusicSynthSink_);
    case DmDllKind::DMBand:
        return tt_guid_eq(c, CLSID_DirectMusicBand_) || tt_guid_eq(c, CLSID_DirectMusicBandTrack_);
    case DmDllKind::DMCompos:
        return tt_guid_eq(c, CLSID_DirectMusicChordMap_) || tt_guid_eq(c, CLSID_DirectMusicChordMapTrack_) ||
               tt_guid_eq(c, CLSID_DirectMusicComposer_) || tt_guid_eq(c, CLSID_DirectMusicSignPostTrack_) ||
               tt_guid_eq(c, CLSID_DirectMusicTemplate_);
    case DmDllKind::DMStyle:
        return tt_guid_eq(c, CLSID_DirectMusicAuditionTrack_) || tt_guid_eq(c, CLSID_DirectMusicChordTrack_) ||
               tt_guid_eq(c, CLSID_DirectMusicCommandTrack_) || tt_guid_eq(c, CLSID_DirectMusicMelodyFormulationTrack_) ||
               tt_guid_eq(c, CLSID_DirectMusicMotifTrack_) || tt_guid_eq(c, CLSID_DirectMusicMuteTrack_) ||
               tt_guid_eq(c, CLSID_DirectMusicSection_) || tt_guid_eq(c, CLSID_DirectMusicStyle_) ||
               tt_guid_eq(c, CLSID_DirectMusicStyleTrack_);
    case DmDllKind::DMScript:
        return tt_guid_eq(c, CLSID_AudioVBScript_) || tt_guid_eq(c, CLSID_DirectMusicScript_) ||
               tt_guid_eq(c, CLSID_DirectMusicScriptAutoImpAudioPath_) || tt_guid_eq(c, CLSID_DirectMusicScriptAutoImpAudioPathConfig_) ||
               tt_guid_eq(c, CLSID_DirectMusicScriptAutoImpPerformance_) || tt_guid_eq(c, CLSID_DirectMusicScriptAutoImpSegment_) ||
               tt_guid_eq(c, CLSID_DirectMusicScriptAutoImpSegmentState_) || tt_guid_eq(c, CLSID_DirectMusicScriptAutoImpSong_) ||
               tt_guid_eq(c, CLSID_DirectMusicScriptSourceCodeLoader_) || tt_guid_eq(c, CLSID_DirectMusicScriptTrack_);
    case DmDllKind::DSWave:
        return tt_guid_eq(c, CLSID_DirectSoundWave_);
    }
    return false;
}

class DmClassFactoryObj final : public DMComBase<DmClassFactoryObj, DMClassFactory> {
    GUID clsid_;
public:
    explicit DmClassFactoryObj(const GUID &c) : clsid_(c) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        if (tt_guid_eq(iid, IID_IUnknown) || tt_guid_eq(iid, IID_IClassFactory)) {
            AddRef(); return tt_com_qi_publish_ref(ppv, static_cast<DMClassFactory *>(this), static_cast<DMUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CreateInstance(DMUnknown *pUnkOuter, const GUID *riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        GUID iid = {};
        if (!read_guid(riid, iid)) return E_POINTER;
        return dm_create_object(clsid_, iid, ppv);
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};

static HRESULT dm_dll_get_class_object(DmDllKind dll, const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID clsid = {}, iid = {};
    if (!read_guid(rclsid, clsid) || !read_guid(riid, iid)) return E_INVALIDARG;
    if (!clsid_belongs_to_dll(dll, clsid)) return CLASS_E_CLASSNOTAVAILABLE_;
    auto *cf = new (std::nothrow) DmClassFactoryObj(clsid);
    if (!cf) return E_OUTOFMEMORY;
    HRESULT hr = cf->QueryInterface(&iid, ppv);
    cf->Release();
    return hr;
}

/* Per-DLL entry points */
static HRESULT WINAPI tt_dmusic_DllGetClassObject(const GUID *c, const GUID *i, void **p)   { return dm_dll_get_class_object(DmDllKind::DMusic, c, i, p); }
static HRESULT WINAPI tt_dmloader_DllGetClassObject(const GUID *c, const GUID *i, void **p) { return dm_dll_get_class_object(DmDllKind::DMLoader, c, i, p); }
static HRESULT WINAPI tt_dmsynth_DllGetClassObject(const GUID *c, const GUID *i, void **p)  { return dm_dll_get_class_object(DmDllKind::DMSynth, c, i, p); }
static HRESULT WINAPI tt_dswave_DllGetClassObject(const GUID *c, const GUID *i, void **p)   { return dm_dll_get_class_object(DmDllKind::DSWave, c, i, p); }
#if !TT_64
static HRESULT WINAPI tt_dmime_DllGetClassObject(const GUID *c, const GUID *i, void **p)    { return dm_dll_get_class_object(DmDllKind::DMIme, c, i, p); }
static HRESULT WINAPI tt_dmband_DllGetClassObject(const GUID *c, const GUID *i, void **p)   { return dm_dll_get_class_object(DmDllKind::DMBand, c, i, p); }
static HRESULT WINAPI tt_dmcompos_DllGetClassObject(const GUID *c, const GUID *i, void **p) { return dm_dll_get_class_object(DmDllKind::DMCompos, c, i, p); }
static HRESULT WINAPI tt_dmstyle_DllGetClassObject(const GUID *c, const GUID *i, void **p)  { return dm_dll_get_class_object(DmDllKind::DMStyle, c, i, p); }
static HRESULT WINAPI tt_dmscript_DllGetClassObject(const GUID *c, const GUID *i, void **p) { return dm_dll_get_class_object(DmDllKind::DMScript, c, i, p); }
#endif

static HRESULT WINAPI tt_dm_DllCanUnloadNow(void)     { return S_FALSE; }
static HRESULT WINAPI tt_dm_DllRegisterServer(void)   { return S_OK; }
static HRESULT WINAPI tt_dm_DllUnregisterServer(void) { return S_OK; }

/* Template factory bridge for TT_COM_CLASS */
template <const GUID *ClsidPtr>
static HRESULT dm_factory_fn(const GUID &iid, void **out)
{
    return dm_create_object(*ClsidPtr, iid, out);
}

static void dm_drain_retired_spawns(void)
{
    DirectMusicPerformanceObj::PlayerSpawnToken::drain_retired();
}
TT_RETIRE_DRAIN_HOOK(g_dmusic_spawn_drain_hook, dm_drain_retired_spawns)
void DirectMusicPerformanceObj::mark_spawn_drain()
{
    tt_retire_drain_mark(&g_dmusic_spawn_drain_hook);
}
void DirectMusicPerformanceObj::retire_spawn_token(PlayerSpawnToken *tok)
{
    if (!tok) return;
    PlayerSpawnToken *h = __atomic_load_n(&PlayerSpawnToken::retired_head, __ATOMIC_RELAXED);
    do { tok->next_retired = h; }
    while (!__atomic_compare_exchange_n(&PlayerSpawnToken::retired_head, &h, tok, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_dmusic_spawn_drain_hook);
}
void DirectMusicPerformanceObj::retire_spawn_token_list(PlayerSpawnToken *list)
{
    if (!list) return;
    PlayerSpawnToken *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    PlayerSpawnToken *h = __atomic_load_n(&PlayerSpawnToken::retired_head, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&PlayerSpawnToken::retired_head, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_dmusic_spawn_drain_hook);
}

} // namespace tt_dmusic

/* ================================================================== All 48 TT_COM_CLASS Registrations */

using namespace tt_dmusic;

/* dmusic (2) */
TT_COM_CLASS(DirectMusic,           CLSID_DirectMusic_,           dm_factory_fn<&CLSID_DirectMusic_>)
TT_COM_CLASS(DirectMusicCollection, CLSID_DirectMusicCollection_, dm_factory_fn<&CLSID_DirectMusicCollection_>)

/* dmime (15) — 32-bit only on Windows 11 */
#if !TT_64
TT_COM_CLASS(DirectMusicAudioPath,         CLSID_DirectMusicAudioPath_,         dm_factory_fn<&CLSID_DirectMusicAudioPath_>)
TT_COM_CLASS(DirectMusicGraph,             CLSID_DirectMusicGraph_,             dm_factory_fn<&CLSID_DirectMusicGraph_>)
TT_COM_CLASS(DirectMusicLyricsTrack,       CLSID_DirectMusicLyricsTrack_,       dm_factory_fn<&CLSID_DirectMusicLyricsTrack_>)
TT_COM_CLASS(DirectMusicMarkerTrack,       CLSID_DirectMusicMarkerTrack_,       dm_factory_fn<&CLSID_DirectMusicMarkerTrack_>)
TT_COM_CLASS(DirectMusicParamControlTrack, CLSID_DirectMusicParamControlTrack_, dm_factory_fn<&CLSID_DirectMusicParamControlTrack_>)
TT_COM_CLASS(DirectMusicPerformance,       CLSID_DirectMusicPerformance_,       dm_factory_fn<&CLSID_DirectMusicPerformance_>)
TT_COM_CLASS(DirectMusicSegTriggerTrack,   CLSID_DirectMusicSegTriggerTrack_,   dm_factory_fn<&CLSID_DirectMusicSegTriggerTrack_>)
TT_COM_CLASS(DirectMusicSegment,           CLSID_DirectMusicSegment_,           dm_factory_fn<&CLSID_DirectMusicSegment_>)
TT_COM_CLASS(DirectMusicSegmentState,      CLSID_DirectMusicSegmentState_,      dm_factory_fn<&CLSID_DirectMusicSegmentState_>)
TT_COM_CLASS(DirectMusicSeqTrack,          CLSID_DirectMusicSeqTrack_,          dm_factory_fn<&CLSID_DirectMusicSeqTrack_>)
TT_COM_CLASS(DirectMusicSong,              CLSID_DirectMusicSong_,              dm_factory_fn<&CLSID_DirectMusicSong_>)
TT_COM_CLASS(DirectMusicSysExTrack,        CLSID_DirectMusicSysExTrack_,        dm_factory_fn<&CLSID_DirectMusicSysExTrack_>)
TT_COM_CLASS(DirectMusicTempoTrack,        CLSID_DirectMusicTempoTrack_,        dm_factory_fn<&CLSID_DirectMusicTempoTrack_>)
TT_COM_CLASS(DirectMusicTimeSigTrack,      CLSID_DirectMusicTimeSigTrack_,      dm_factory_fn<&CLSID_DirectMusicTimeSigTrack_>)
TT_COM_CLASS(DirectMusicWaveTrack,         CLSID_DirectMusicWaveTrack_,         dm_factory_fn<&CLSID_DirectMusicWaveTrack_>)
#endif

/* dmloader (2) */
TT_COM_CLASS(DirectMusicContainer, CLSID_DirectMusicContainer_, dm_factory_fn<&CLSID_DirectMusicContainer_>)
TT_COM_CLASS(DirectMusicLoader,    CLSID_DirectMusicLoader_,    dm_factory_fn<&CLSID_DirectMusicLoader_>)

/* dmsynth (2) */
TT_COM_CLASS(DirectMusicSynth,     CLSID_DirectMusicSynth_,     dm_factory_fn<&CLSID_DirectMusicSynth_>)
TT_COM_CLASS(DirectMusicSynthSink, CLSID_DirectMusicSynthSink_, dm_factory_fn<&CLSID_DirectMusicSynthSink_>)

/* dmband (2), dmcompos (5), dmstyle (9), dmscript (10) — 32-bit only on Windows 11 */
#if !TT_64
/* dmband (2) */
TT_COM_CLASS(DirectMusicBand,      CLSID_DirectMusicBand_,      dm_factory_fn<&CLSID_DirectMusicBand_>)
TT_COM_CLASS(DirectMusicBandTrack, CLSID_DirectMusicBandTrack_, dm_factory_fn<&CLSID_DirectMusicBandTrack_>)

/* dmcompos (5) */
TT_COM_CLASS(DirectMusicChordMap,      CLSID_DirectMusicChordMap_,      dm_factory_fn<&CLSID_DirectMusicChordMap_>)
TT_COM_CLASS(DirectMusicChordMapTrack, CLSID_DirectMusicChordMapTrack_, dm_factory_fn<&CLSID_DirectMusicChordMapTrack_>)
TT_COM_CLASS(DirectMusicComposer,      CLSID_DirectMusicComposer_,      dm_factory_fn<&CLSID_DirectMusicComposer_>)
TT_COM_CLASS(DirectMusicSignPostTrack, CLSID_DirectMusicSignPostTrack_, dm_factory_fn<&CLSID_DirectMusicSignPostTrack_>)
TT_COM_CLASS(DirectMusicTemplate,      CLSID_DirectMusicTemplate_,      dm_factory_fn<&CLSID_DirectMusicTemplate_>)

/* dmstyle (9) */
TT_COM_CLASS(DirectMusicAuditionTrack,          CLSID_DirectMusicAuditionTrack_,          dm_factory_fn<&CLSID_DirectMusicAuditionTrack_>)
TT_COM_CLASS(DirectMusicChordTrack,             CLSID_DirectMusicChordTrack_,             dm_factory_fn<&CLSID_DirectMusicChordTrack_>)
TT_COM_CLASS(DirectMusicCommandTrack,           CLSID_DirectMusicCommandTrack_,           dm_factory_fn<&CLSID_DirectMusicCommandTrack_>)
TT_COM_CLASS(DirectMusicMelodyFormulationTrack, CLSID_DirectMusicMelodyFormulationTrack_, dm_factory_fn<&CLSID_DirectMusicMelodyFormulationTrack_>)
TT_COM_CLASS(DirectMusicMotifTrack,             CLSID_DirectMusicMotifTrack_,             dm_factory_fn<&CLSID_DirectMusicMotifTrack_>)
TT_COM_CLASS(DirectMusicMuteTrack,              CLSID_DirectMusicMuteTrack_,              dm_factory_fn<&CLSID_DirectMusicMuteTrack_>)
TT_COM_CLASS(DirectMusicSection,                CLSID_DirectMusicSection_,                dm_factory_fn<&CLSID_DirectMusicSection_>)
TT_COM_CLASS(DirectMusicStyle,                  CLSID_DirectMusicStyle_,                  dm_factory_fn<&CLSID_DirectMusicStyle_>)
TT_COM_CLASS(DirectMusicStyleTrack,             CLSID_DirectMusicStyleTrack_,             dm_factory_fn<&CLSID_DirectMusicStyleTrack_>)

/* dmscript (10) */
TT_COM_CLASS(AudioVBScript,                         CLSID_AudioVBScript_,                         dm_factory_fn<&CLSID_AudioVBScript_>)
TT_COM_CLASS(DirectMusicScript,                     CLSID_DirectMusicScript_,                     dm_factory_fn<&CLSID_DirectMusicScript_>)
TT_COM_CLASS(DirectMusicScriptAutoImpAudioPath,     CLSID_DirectMusicScriptAutoImpAudioPath_,     dm_factory_fn<&CLSID_DirectMusicScriptAutoImpAudioPath_>)
TT_COM_CLASS(DirectMusicScriptAutoImpAudioPathConfig,CLSID_DirectMusicScriptAutoImpAudioPathConfig_,dm_factory_fn<&CLSID_DirectMusicScriptAutoImpAudioPathConfig_>)
TT_COM_CLASS(DirectMusicScriptAutoImpPerformance,   CLSID_DirectMusicScriptAutoImpPerformance_,   dm_factory_fn<&CLSID_DirectMusicScriptAutoImpPerformance_>)
TT_COM_CLASS(DirectMusicScriptAutoImpSegment,       CLSID_DirectMusicScriptAutoImpSegment_,       dm_factory_fn<&CLSID_DirectMusicScriptAutoImpSegment_>)
TT_COM_CLASS(DirectMusicScriptAutoImpSegmentState,  CLSID_DirectMusicScriptAutoImpSegmentState_,  dm_factory_fn<&CLSID_DirectMusicScriptAutoImpSegmentState_>)
TT_COM_CLASS(DirectMusicScriptAutoImpSong,          CLSID_DirectMusicScriptAutoImpSong_,          dm_factory_fn<&CLSID_DirectMusicScriptAutoImpSong_>)
TT_COM_CLASS(DirectMusicScriptSourceCodeLoader,     CLSID_DirectMusicScriptSourceCodeLoader_,     dm_factory_fn<&CLSID_DirectMusicScriptSourceCodeLoader_>)
TT_COM_CLASS(DirectMusicScriptTrack,                CLSID_DirectMusicScriptTrack_,                dm_factory_fn<&CLSID_DirectMusicScriptTrack_>)
#endif

/* dswave (1) */
TT_COM_CLASS(DirectSoundWave, CLSID_DirectSoundWave_, dm_factory_fn<&CLSID_DirectSoundWave_>)

/* ================================================================== 9 Isolated Builtin DLL Export Tables */

TT_EXPORTS("dmusic", dmusic,
    { "DllCanUnloadNow",     (void *)tt_dm_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_dmusic_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_dm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dm_DllUnregisterServer }
)

#if !TT_64
TT_EXPORTS("dmime", dmime,
    { "DllCanUnloadNow",     (void *)tt_dm_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_dmime_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_dm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dm_DllUnregisterServer }
)
#endif

TT_EXPORTS("dmloader", dmloader,
    { "DllCanUnloadNow",     (void *)tt_dm_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_dmloader_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_dm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dm_DllUnregisterServer }
)

TT_EXPORTS("dmsynth", dmsynth,
    { "DllCanUnloadNow",     (void *)tt_dm_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_dmsynth_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_dm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dm_DllUnregisterServer }
)

#if !TT_64
TT_EXPORTS("dmband", dmband,
    { "DllCanUnloadNow",     (void *)tt_dm_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_dmband_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_dm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dm_DllUnregisterServer }
)

TT_EXPORTS("dmcompos", dmcompos,
    { "DllCanUnloadNow",     (void *)tt_dm_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_dmcompos_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_dm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dm_DllUnregisterServer }
)

TT_EXPORTS("dmstyle", dmstyle,
    { "DllCanUnloadNow",     (void *)tt_dm_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_dmstyle_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_dm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dm_DllUnregisterServer }
)

TT_EXPORTS("dmscript", dmscript,
    { "DllCanUnloadNow",     (void *)tt_dm_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_dmscript_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_dm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dm_DllUnregisterServer }
)
#endif

TT_EXPORTS("dswave", dswave,
    { "DllCanUnloadNow",     (void *)tt_dm_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_dswave_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_dm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dm_DllUnregisterServer }
)
