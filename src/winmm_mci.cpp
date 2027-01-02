/*
 * winmm MCI: mciSendCommandA/W, mciSendStringA/W and the helpers, with the device types games use.
 *
 *   waveaudio  WAV files (any format waveOut takes, ACM codecs through the mapper): open/close,
 *              play (from/to, wait, notify), stop, pause/resume, seek, status, set time format
 *              (milliseconds, bytes, samples), capability, info. "open new" (recording) opens, but
 *              record/save answer as Windows does without a capture device.
 *   sequencer  standard MIDI files (format 0/1, PPQN or SMPTE division, tempo map) played on the
 *              MIDI mapper (src/winmm_midi.cpp); controller/program state is chased on seek.
 *   mpegvideo, avivideo  the audio of any file FFmpeg reads (MP3 music is the common case), probed at
 *              open and decoded by the player a buffer at a time (memory stays bounded), played like
 *              waveaudio, plus "play ... repeat" and "setaudio ... volume/left/right/on/off"; no
 *              video window.
 *   cdaudio    no drive: MCIERR_CANNOT_LOAD_DRIVER, as Windows without a CD-ROM.
 *
 * Commands run under one lock, which "play ... wait" releases while it waits (a stop or close from
 * another thread ends the wait); a play runs on a player thread and posts
 * MM_MCINOTIFY (successful, aborted by stop/seek/close/another play, superseded by another notify
 * command) to the window given with "notify". "play file.wav" auto-opens the file under its own
 * name and closes it when playback ends or stops. The string parser follows Windows' error codes
 * (Wine's Windows-verified mci tests): MCIERR_MISSING_COMMAND_STRING, MISSING_DEVICE_NAME,
 * UNRECOGNIZED_COMMAND/KEYWORD, BAD_INTEGER, NO_CLOSING_QUOTE, CANNOT_USE_ALL, ...
 */
#include "titania.h"
#include "com.h"
#include "util/code_ptr.h"
#include "util/dib.h"
#include "util/endian.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/box_vec.h"
#include "util/unwind_undo.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/io_threads.h"
#include "util/keep_errno.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/host_io.h"
#include "util/str_conv.h"
#include "util/sysv_lock.h"
#include "winmm_int.h"

HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);
#ifdef TT_HAVE_FFMPEG
#include "mf_ffmpeg.h"
#endif
#include <errno.h>
#include <limits.h>
#include <time.h>
#include <string>
#include <vector>
#include <algorithm>
#include <atomic>
#include <memory>
#include <unordered_map>

namespace {

typedef DWORD MCIERROR;
enum : MCIERROR {
    MCIERR_INVALID_DEVICE_ID = 257, MCIERR_UNRECOGNIZED_KEYWORD = 259, MCIERR_UNRECOGNIZED_COMMAND = 261, MCIERR_HARDWARE = 262,
    MCIERR_INVALID_DEVICE_NAME = 263, MCIERR_OUT_OF_MEMORY = 264, MCIERR_DEVICE_OPEN = 265, MCIERR_CANNOT_LOAD_DRIVER = 266,
    MCIERR_MISSING_COMMAND_STRING = 267, MCIERR_PARAM_OVERFLOW = 268, MCIERR_MISSING_STRING_ARGUMENT = 269, MCIERR_BAD_INTEGER = 270,
    MCIERR_PARSER_INTERNAL = 271, MCIERR_DRIVER_INTERNAL = 272, MCIERR_MISSING_PARAMETER = 273, MCIERR_UNSUPPORTED_FUNCTION = 274,
    MCIERR_FILE_NOT_FOUND = 275, MCIERR_DEVICE_NOT_READY = 276, MCIERR_INTERNAL = 277, MCIERR_DRIVER = 278, MCIERR_CANNOT_USE_ALL = 279,
    MCIERR_MULTIPLE = 280, MCIERR_EXTENSION_NOT_FOUND = 281, MCIERR_OUTOFRANGE = 282, MCIERR_FLAGS_NOT_COMPATIBLE = 284,
    MCIERR_FILE_NOT_SAVED = 286, MCIERR_DEVICE_TYPE_REQUIRED = 287, MCIERR_DEVICE_LOCKED = 288, MCIERR_DUPLICATE_ALIAS = 289,
    MCIERR_BAD_CONSTANT = 290, MCIERR_MUST_USE_SHAREABLE = 291, MCIERR_MISSING_DEVICE_NAME = 292, MCIERR_BAD_TIME_FORMAT = 293,
    MCIERR_NO_CLOSING_QUOTE = 294, MCIERR_DUPLICATE_FLAGS = 295, MCIERR_INVALID_FILE = 296, MCIERR_NULL_PARAMETER_BLOCK = 297,
    MCIERR_UNNAMED_RESOURCE = 298, MCIERR_NEW_REQUIRES_ALIAS = 299, MCIERR_NOTIFY_ON_AUTO_OPEN = 300, MCIERR_NO_ELEMENT_ALLOWED = 301,
    MCIERR_NONAPPLICABLE_FUNCTION = 302, MCIERR_ILLEGAL_FOR_AUTO_OPEN = 303, MCIERR_FILENAME_REQUIRED = 304, MCIERR_EXTRA_CHARACTERS = 305,
    MCIERR_DEVICE_NOT_INSTALLED = 306, MCIERR_GET_CD = 307, MCIERR_SET_CD = 308, MCIERR_SET_DRIVE = 309, MCIERR_DEVICE_LENGTH = 310,
    MCIERR_DEVICE_ORD_LENGTH = 311, MCIERR_NO_INTEGER = 312, MCIERR_WAVE_OUTPUTSINUSE = 320, MCIERR_WAVE_SETOUTPUTINUSE = 321,
    MCIERR_WAVE_INPUTSINUSE = 322, MCIERR_WAVE_SETINPUTINUSE = 323, MCIERR_WAVE_OUTPUTUNSPECIFIED = 324, MCIERR_WAVE_INPUTUNSPECIFIED = 325,
    MCIERR_WAVE_OUTPUTSUNSUITABLE = 326, MCIERR_WAVE_SETOUTPUTUNSUITABLE = 327, MCIERR_WAVE_INPUTSUNSUITABLE = 328,
    MCIERR_WAVE_SETINPUTUNSUITABLE = 329, MCIERR_SEQ_DIV_INCOMPATIBLE = 336, MCIERR_SEQ_PORT_INUSE = 337, MCIERR_SEQ_PORT_NONEXISTENT = 338,
    MCIERR_SEQ_PORT_MAPNODEVICE = 339, MCIERR_SEQ_PORT_MISCERROR = 340, MCIERR_SEQ_TIMER = 341, MCIERR_SEQ_PORTUNSPECIFIED = 342,
    MCIERR_SEQ_NOMIDIPRESENT = 343, MCIERR_NO_WINDOW = 346, MCIERR_CREATEWINDOW = 347, MCIERR_FILE_READ = 348, MCIERR_FILE_WRITE = 349,
    MCIERR_NO_IDENTITY = 350,
};
constexpr UINT MCI_OPEN = 0x803, MCI_CLOSE = 0x804, MCI_ESCAPE = 0x805, MCI_PLAY = 0x806, MCI_SEEK = 0x807, MCI_STOP = 0x808, MCI_PAUSE = 0x809,
    MCI_INFO = 0x80A, MCI_GETDEVCAPS = 0x80B, MCI_SPIN = 0x80C, MCI_SET = 0x80D, MCI_STEP = 0x80E, MCI_RECORD = 0x80F, MCI_SYSINFO = 0x810,
    MCI_BREAK = 0x811, MCI_SAVE = 0x813, MCI_STATUS = 0x814, MCI_CUE = 0x830, MCI_REALIZE = 0x840, MCI_WINDOW = 0x841, MCI_PUT = 0x842,
    MCI_WHERE = 0x843, MCI_FREEZE = 0x844, MCI_UNFREEZE = 0x845, MCI_LOAD = 0x850, MCI_RESUME = 0x855, MCI_DELETE = 0x856, MCI_SOUND = 0x812,
    MCI_SETAUDIO = 0x873;
constexpr DWORD MCI_NOTIFY = 1, MCI_WAIT = 2, MCI_FROM = 4, MCI_TO = 8, MCI_TRACK = 0x10, MCI_TEST = 0x20, MCI_OPEN_SHAREABLE = 0x100, MCI_OPEN_ELEMENT = 0x200,
    MCI_OPEN_ALIAS = 0x400, MCI_OPEN_ELEMENT_ID = 0x800, MCI_OPEN_TYPE_ID = 0x1000, MCI_OPEN_TYPE = 0x2000, MCI_SEEK_TO_START = 0x100,
    MCI_SEEK_TO_END = 0x200, MCI_STATUS_ITEM = 0x100, MCI_STATUS_START = 0x200, MCI_INFO_PRODUCT = 0x100, MCI_INFO_FILE = 0x200,
    MCI_INFO_MEDIA_UPC = 0x400, MCI_INFO_MEDIA_IDENTITY = 0x800, MCI_INFO_NAME = 0x1000, MCI_INFO_COPYRIGHT = 0x2000,
    MCI_GETDEVCAPS_ITEM = 0x100, MCI_SYSINFO_QUANTITY = 0x100, MCI_SYSINFO_OPEN = 0x200, MCI_SYSINFO_NAME = 0x400,
    MCI_SYSINFO_INSTALLNAME = 0x800, MCI_SET_DOOR_OPEN = 0x100, MCI_SET_DOOR_CLOSED = 0x200, MCI_SET_TIME_FORMAT = 0x400,
    MCI_SET_AUDIO = 0x800, MCI_SET_VIDEO = 0x1000, MCI_SET_ON = 0x2000, MCI_SET_OFF = 0x4000, MCI_SEQ_SET_TEMPO = 0x10000,
    MCI_DGV_OPEN_WS = 0x10000, MCI_DGV_OPEN_PARENT = 0x20000, MCI_DGV_PLAY_REPEAT = 0x10000, MCI_WAVE_OPEN_BUFFER = 0x10000, MCI_SOUND_NAME = 0x100,
    MCI_DGV_RECT = 0x10000, MCI_DGV_PUT_SOURCE = 0x20000, MCI_DGV_PUT_DESTINATION = 0x40000, MCI_DGV_PUT_WINDOW = 0x200000,
    MCI_DGV_WHERE_SOURCE = 0x20000, MCI_DGV_WHERE_DESTINATION = 0x40000, MCI_DGV_WHERE_FRAME = 0x80000, MCI_DGV_WHERE_VIDEO = 0x100000, MCI_DGV_WHERE_WINDOW = 0x200000,
    MCI_DGV_WINDOW_HWND = 0x10000, MCI_DGV_WINDOW_STATE = 0x40000, MCI_DGV_WINDOW_TEXT = 0x80000,
    MCI_DGV_STEP_REVERSE = 0x10000, MCI_DGV_STEP_FRAMES = 0x20000,
    MCI_DGV_STATUS_NOMINAL = 0x20000, MCI_DGV_STATUS_FRAME_RATE = 0x400E,
    MCI_WAVE_SET_FORMATTAG = 0x10000,
    MCI_WAVE_SET_CHANNELS = 0x20000, MCI_WAVE_SET_SAMPLESPERSEC = 0x40000, MCI_WAVE_SET_AVGBYTESPERSEC = 0x80000,
    MCI_WAVE_SET_BLOCKALIGN = 0x100000, MCI_WAVE_SET_BITSPERSAMPLE = 0x200000, MCI_WAVE_INPUT = 0x400000, MCI_WAVE_OUTPUT = 0x800000,
    MCI_WAVE_SET_ALL = 0x3F0000, MCI_DGV_SETAUDIO_LEFT = 0x200000, MCI_DGV_SETAUDIO_RIGHT = 0x400000, MCI_DGV_SETAUDIO_ITEM = 0x800000,
    MCI_DGV_SETAUDIO_VALUE = 0x1000000,
    MCI_DGV_SETAUDIO_BASS = 0x4000, MCI_DGV_SETAUDIO_TREBLE = 0x4001, MCI_DGV_SETAUDIO_VOLUME = 0x4002,
    MCI_DGV_SETAUDIO_STREAM = 0x4003, MCI_DGV_SETAUDIO_SOURCE = 0x4004,
    MCI_DGV_SETAUDIO_SOURCE_STEREO = 0x4000, MCI_DGV_SETAUDIO_SOURCE_LEFT = 0x4001,
    MCI_DGV_SETAUDIO_SOURCE_RIGHT = 0x4002, MCI_DGV_SETAUDIO_SOURCE_AVERAGE = 0x4003,
    MCI_SAVE_FILE = 0x100;
constexpr DWORD MCI_STATUS_LENGTH = 1, MCI_STATUS_POSITION = 2, MCI_STATUS_NUMBER_OF_TRACKS = 3, MCI_STATUS_MODE = 4,
    MCI_STATUS_MEDIA_PRESENT = 5, MCI_STATUS_TIME_FORMAT = 6, MCI_STATUS_READY = 7, MCI_STATUS_CURRENT_TRACK = 8,
    MCI_WAVE_STATUS_FORMATTAG = 0x4001, MCI_WAVE_STATUS_CHANNELS = 0x4002, MCI_WAVE_STATUS_SAMPLESPERSEC = 0x4003,
    MCI_WAVE_STATUS_AVGBYTESPERSEC = 0x4004, MCI_WAVE_STATUS_BLOCKALIGN = 0x4005, MCI_WAVE_STATUS_BITSPERSAMPLE = 0x4006,
    MCI_WAVE_STATUS_LEVEL = 0x4007, MCI_SEQ_STATUS_TEMPO = 0x4002, MCI_SEQ_STATUS_PORT = 0x4003, MCI_SEQ_STATUS_DIVTYPE = 0x400A;
constexpr DWORD MCI_GETDEVCAPS_CAN_RECORD = 1, MCI_GETDEVCAPS_HAS_AUDIO = 2, MCI_GETDEVCAPS_HAS_VIDEO = 3, MCI_GETDEVCAPS_DEVICE_TYPE = 4,
    MCI_GETDEVCAPS_USES_FILES = 5, MCI_GETDEVCAPS_COMPOUND_DEVICE = 6, MCI_GETDEVCAPS_CAN_EJECT = 7, MCI_GETDEVCAPS_CAN_PLAY = 8,
    MCI_GETDEVCAPS_CAN_SAVE = 9;
constexpr DWORD MCI_MODE_NOT_READY = 524, MCI_MODE_STOP = 525, MCI_MODE_PLAY = 526, MCI_MODE_RECORD = 527, MCI_MODE_SEEK = 528,
    MCI_MODE_PAUSE = 529, MCI_MODE_OPEN = 530;
constexpr DWORD MCI_FORMAT_MILLISECONDS = 0, MCI_FORMAT_FRAMES = 3, MCI_FORMAT_BYTES = 8, MCI_FORMAT_SAMPLES = 9, MCI_SEQ_FORMAT_SONGPTR = 0x4001;
constexpr UINT MCI_DEVTYPE_CD_AUDIO = 516, MCI_DEVTYPE_DIGITAL_VIDEO = 520, MCI_DEVTYPE_WAVEFORM_AUDIO = 522, MCI_DEVTYPE_SEQUENCER = 523;
constexpr UINT MCI_ALL_DEVICE_ID = 0xFFFFFFFF, MM_MCINOTIFY = 0x3B9;   /* (MCIDEVICEID)-1 */
constexpr WPARAM MCI_NOTIFY_SUCCESSFUL = 1, MCI_NOTIFY_SUPERSEDED = 2, MCI_NOTIFY_ABORTED = 4;

#pragma pack(push, 1)   /* mmsystem.h */
struct GENERIC_PARMS { DWORD_PTR dwCallback; };
struct OPEN_PARMS { DWORD_PTR dwCallback; UINT wDeviceID; const void *lpstrDeviceType, *lpstrElementName, *lpstrAlias; };
struct DGV_OPEN_PARMS { DWORD_PTR dwCallback; UINT wDeviceID; const void *lpstrDeviceType, *lpstrElementName, *lpstrAlias; DWORD dwStyle; HWND hWndParent; };
struct DGV_RECT_PARMS { DWORD_PTR dwCallback; RECT rc; };
struct DGV_WINDOW_PARMS { DWORD_PTR dwCallback; HWND hWnd; UINT nCmdShow; const void *lpstrText; };
struct DGV_STEP_PARMS { DWORD_PTR dwCallback; DWORD dwFrames; };
struct PLAY_PARMS { DWORD_PTR dwCallback; DWORD dwFrom, dwTo; };
struct SEEK_PARMS { DWORD_PTR dwCallback; DWORD dwTo; };
struct STATUS_PARMS { DWORD_PTR dwCallback, dwReturn; DWORD dwItem, dwTrack; };
struct INFO_PARMS { DWORD_PTR dwCallback; void *lpstrReturn; DWORD dwRetSize; };
struct GETDEVCAPS_PARMS { DWORD_PTR dwCallback; DWORD dwReturn, dwItem; };
struct SYSINFO_PARMS { DWORD_PTR dwCallback; void *lpstrReturn; DWORD dwRetSize, dwNumber; UINT wDeviceType; };
struct SET_PARMS { DWORD_PTR dwCallback; DWORD dwTimeFormat, dwAudio; };
struct SEQ_SET_PARMS { DWORD_PTR dwCallback; DWORD dwTimeFormat, dwAudio, dwTempo, dwPort, dwSlave, dwMaster, dwOffset; };
struct WAVE_SET_PARMS { DWORD_PTR dwCallback; DWORD dwTimeFormat, dwAudio, dwInput, dwOutput; WORD wFormatTag, wReserved2, nChannels, wReserved3;
                        DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wReserved4, wBitsPerSample, wReserved5; };
struct RECORD_PARMS { DWORD_PTR dwCallback; DWORD dwFrom, dwTo; };
struct SAVE_PARMS { DWORD_PTR dwCallback; const void *lpfilename; };
struct SETAUDIO_PARMS { DWORD_PTR dwCallback; DWORD dwItem, dwValue, dwOver; const void *lpstrAlgorithm, *lpstrQuality; };
struct SOUND_PARMS { DWORD_PTR dwCallback; const void *lpstrSoundName; };
struct WAVEFORMATEX_ { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; };
struct WAVEHDR_ { char *lpData; DWORD dwBufferLength, dwBytesRecorded; DWORD_PTR dwUser; DWORD dwFlags, dwLoops; WAVEHDR_ *lpNext; DWORD_PTR reserved; };
struct MIDIHDR_ { char *lpData; DWORD dwBufferLength, dwBytesRecorded; DWORD_PTR dwUser; DWORD dwFlags; MIDIHDR_ *lpNext; DWORD_PTR reserved; DWORD dwOffset; DWORD_PTR dwReserved[8]; };
#pragma pack(pop)

template <size_t N> struct ApiLit {
    char s[N];
    constexpr ApiLit(const char (&p)[N]) { for (size_t i = 0; i < N; i++) s[i] = p[i]; }
};
template <ApiLit Dll, ApiLit Name> inline void *api_slot_raw()
{
    static void *slot = nullptr;
    return tt_cached_builtin(&slot, Dll.s, Name.s);
}
template <class F, ApiLit Dll, ApiLit Name> inline F api() { return (F)api_slot_raw<Dll, Name>(); }
#define K32(T, n) api<T, "kernel32", n>()

/* ------------------------------------------------------------------ strings (UTF-8 inside) */
typedef std::string str;
std::vector<WCHAR> to_w(const str &s)
{
    std::vector<WCHAR> w;
    int n = tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0);
    size_t want = n > 0 ? (size_t)n : 1u;
    if (!tt::try_vec_grow(w, want)) return w;
    w.resize(want, 0);
    if (n > 0) tt_utf8_to_utf16(s.c_str(), -1, w.data(), n);
    return w;
}
bool peek_guest_str_u8(const void *p, bool wide, str &out, bool *oom = nullptr)
{
    if (oom) *oom = false;
    out.clear();
    if (wide) {
        std::u16string ws;
        if (!tt_peek_guest_wstr((const WCHAR *)p, ws, false, oom)) return false;
        if (!tt_u16_to_utf8(ws, out)) { if (oom) *oom = true; return false; }
        return true;
    }
    std::string as;
    if (!tt_peek_guest_astr((const char *)p, as, false, oom)) return false;
    std::u16string ws;
    if (!tt_acp_to_u16(as, ws) || !tt_u16_to_utf8(ws, out)) { if (oom) *oom = true; return false; }
    return true;
}
static __attribute__((noinline, cold)) void raise_guest_fault_at(bool write, const void *p)
{
    if (!p) { tt_raise_av(write, nullptr); return; }
    tt_raise_guest_fault(write);
}
/* copies s into an A or W buffer of 'size' characters; false (buffer untouched) when it does not fit or faults */
bool put_str(const str &s, void *buf, DWORD size, bool wide, bool *fault = nullptr)
{
    if (fault) *fault = false;
    std::u16string w;
    if (!tt_utf8_to_u16(s, w)) return false;
    if (wide) {
        if (!buf || w.size() + 1 > size) return false;
        if (!tt_probe_poke_copy(buf, w.c_str(), (w.size() + 1) * sizeof(WCHAR))) {
            if (fault) *fault = true;
            return false;
        }
        return true;
    }
    std::string a;
    if (!tt_u16_to_acp(w, a)) return false;
    if (!buf || a.size() + 1 > size) return false;
    if (!tt_probe_poke_copy(buf, a.c_str(), a.size() + 1)) {
        if (fault) *fault = true;
        return false;
    }
    return true;
}
str lower(str s) { for (auto &c : s) if (c >= 'A' && c <= 'Z') c += 32; return s; }
bool ieq(const str &a, const str &b) { return lower(a) == lower(b); }
str ext_of(const str &path)
{
    size_t dot = path.find_last_of('.'), sep = path.find_last_of("\\/");
    return dot == str::npos || (sep != str::npos && dot < sep) ? str() : lower(path.substr(dot + 1));
}

/* ------------------------------------------------------------------ device types */
struct TypeInfo { const char *name; UINT devtype; bool driver; };
const TypeInfo types[] = {
    { "waveaudio", MCI_DEVTYPE_WAVEFORM_AUDIO, true }, { "sequencer", MCI_DEVTYPE_SEQUENCER, true },
    { "mpegvideo", MCI_DEVTYPE_DIGITAL_VIDEO, true }, { "avivideo", MCI_DEVTYPE_DIGITAL_VIDEO, true },
    { "cdaudio", MCI_DEVTYPE_CD_AUDIO, false }, { "digitalvideo", MCI_DEVTYPE_DIGITAL_VIDEO, false }, { "vcr", 513, false },
    { "videodisc", 514, false }, { "overlay", 515, false }, { "dat", 517, false }, { "scanner", 518, false },
    { "animation", 519, false }, { "other", 521, false },
};
const TypeInfo *type_by_name(const str &n) { for (auto &t : types) if (ieq(n, t.name)) return &t; return nullptr; }
const char *devtype_name(UINT dt) { for (auto &t : types) if (t.devtype == dt && (dt != MCI_DEVTYPE_DIGITAL_VIDEO || !strcmp(t.name, "digitalvideo"))) return t.name; return nullptr; }
/* the driver for a file extension (Windows' [MCI Extensions]) */
const char *type_by_ext(const str &e)
{
    static const char *const wave[] = { "wav" }, *const seq[] = { "mid", "rmi", "midi" },
        *const mpeg[] = { "mp3", "mp2", "mpa", "mpg", "mpeg", "m1v", "mp4", "m4a", "aac", "wma", "wmv", "asf", "ogg", "flac", "mkv", "webm", "aif", "aiff", "au", "snd" };
    for (auto x : wave) if (e == x) return "waveaudio";
    for (auto x : seq) if (e == x) return "sequencer";
    if (e == "avi") return "avivideo";
    for (auto x : mpeg) if (e == x) return "mpegvideo";
    return nullptr;
}

/* ------------------------------------------------------------------ media */
struct MidiEv { double ms; uint32_t tick; uint8_t kind; uint32_t msg; std::vector<uint8_t> sysex; };   /* kind 0 short, 1 sysex, 2 tempo */

/* ------------------------------------------------------------------ PCM sources: read by the player
 * thread a buffer at a time, never whole files (bug: mpegvideo decoded a whole file into memory at
 * open, ~10 MB a minute, aborting the process when an allocation failed) */
struct Source {
    virtual ~Source() {}
    virtual bool seek(uint64_t byte) = 0;              /* the next read starts at this PCM byte */
    virtual uint32_t read(BYTE *dst, uint32_t n) = 0;  /* bytes; 0 at the end */
};
auto k32_read = [](HANDLE f, uint64_t at, void *dst, DWORD n) -> DWORD {
    LONG hi = (LONG)(at >> 32);
    if (K32(DWORD (WINAPI *)(HANDLE, LONG, LONG *, DWORD), "SetFilePointer")(f, (LONG)(DWORD)at, &hi, 0) == 0xFFFFFFFF &&
        K32(DWORD (WINAPI *)(void), "GetLastError")()) return 0;
    DWORD got = 0;
    tt_file_read_host(f, dst, n, &got, nullptr);
    return got;
};
/* the data chunk of a WAV file */
struct WavSource : Source {
    HANDLE f; tt::Ref f_obj; uint64_t off, len, pos = 0;
    WavSource(HANDLE h, uint64_t o, uint64_t l) : f(h), f_obj(tt::handle(h, 0)), off(o), len(l) {}
    ~WavSource() override { if (f && f_obj) tt_handle_close_if(f, f_obj.get()); }
    bool seek(uint64_t byte) override { pos = byte < len ? byte : len; return true; }
    uint32_t read(BYTE *dst, uint32_t n) override
    {
        if (pos >= len) return 0;
        if (n > len - pos) n = (uint32_t)(len - pos);
        DWORD got = k32_read(f, off + pos, dst, n);
        pos += got;
        return got;
    }
};
/* silence for a video without sound: it plays for its duration */
struct SilentSource : Source {
    bool seek(uint64_t) override { return true; }
    uint32_t read(BYTE *dst, uint32_t n) override { memset(dst, 0, n); return n; }
};
/* in-memory PCM buffer produced by MCI_RECORD */
struct MemPcmSource : Source {
    std::vector<BYTE> data;
    uint64_t pos = 0;
    explicit MemPcmSource(std::vector<BYTE> d) : data(std::move(d)) {}
    bool seek(uint64_t byte) override { pos = byte < data.size() ? byte : data.size(); return true; }
    uint32_t read(BYTE *dst, uint32_t n) override
    {
        if (pos >= data.size()) return 0;
        uint64_t avail = data.size() - pos;
        if (n > avail) n = (uint32_t)avail;
        if (n) memcpy(dst, data.data() + pos, n);
        pos += n;
        return n;
    }
};
#ifdef TT_HAVE_FFMPEG
/* the audio stream of a media file, decoded on demand to 16-bit PCM (stereo at most) */
struct AvSource : Source {
    AVFormatContext *fc = nullptr; AVIOContext *io = nullptr; AVCodecContext *cc = nullptr; SwrContext *swr = nullptr;
    AVPacket *pkt = nullptr; AVFrame *fr = nullptr;
    int si = -1, ch = 2, rate = 44100;
    int swr_in_rate = 0, swr_in_fmt = -1, swr_in_ch = 0, swr_in_order = 0;
    uint64_t swr_in_mask = 0;
    tt::TryBuf pend;    /* decoded, not yet read: one frame's worth */
    uint8_t *swr_buf = nullptr;
    size_t swr_cap = 0, pend_off = 0;
    uint64_t pos = 0, skip_to = 0;   /* the PCM byte at pend[pend_off]; bytes before skip_to are dropped */
    bool eof = false;
    ~AvSource() override
    {
        free(swr_buf);
        if (swr) av.swr_free(&swr);
        if (cc) av.avcodec_free_context(&cc);
        if (fr) av.av_frame_free(&fr);
        if (pkt) av.av_packet_free(&pkt);
        tt_av_close(&fc, &io);
    }
    bool make_swr(const AVChannelLayout *in_lay, AVSampleFormat in_fmt, int in_rate)
    {
        if (swr) av.swr_free(&swr);
        swr_in_rate = 0; swr_in_fmt = -1; swr_in_ch = 0; swr_in_order = 0; swr_in_mask = 0;
        if (!in_lay || in_lay->nb_channels <= 0 || in_fmt < 0 || in_rate <= 0) return false;
        AVChannelLayout out = {};
        av.av_channel_layout_default(&out, ch);
        bool ok = av.swr_alloc_set_opts2(&swr, &out, AV_SAMPLE_FMT_S16, rate, in_lay, in_fmt, in_rate, 0, nullptr) >= 0 &&
                  av.swr_init(swr) >= 0;
        av.av_channel_layout_uninit(&out);
        if (!ok) { if (swr) av.swr_free(&swr); return false; }
        swr_in_rate = in_rate;
        swr_in_fmt = (int)in_fmt;
        swr_in_ch = in_lay->nb_channels;
        swr_in_order = (int)in_lay->order;
        swr_in_mask = in_lay->order == AV_CHANNEL_ORDER_NATIVE ? in_lay->u.mask : 0;
        return true;
    }
    bool make_swr() { return make_swr(&cc->ch_layout, cc->sample_fmt, cc->sample_rate > 0 ? cc->sample_rate : rate); }
    bool seek(uint64_t byte) override
    {
        AVStream *st = fc->streams[si];
        double secs = (double)(byte / (2 * ch)) / rate;
        int64_t ts = (int64_t)(secs * st->time_base.den / (st->time_base.num ? st->time_base.num : 1));
        if (av.av_seek_frame(fc, si, ts, AVSEEK_FLAG_BACKWARD) < 0) av.av_seek_frame(fc, si, 0, AVSEEK_FLAG_BACKWARD);
        av.avcodec_flush_buffers(cc);
        pend.drop_front(pend.size()); pend_off = 0; eof = false;
        pos = (uint64_t)-1;   /* known again with the next frame's timestamp */
        skip_to = byte;
        return make_swr();
    }
    bool decode_more()
    {
        for (;;) {
            int r = av.avcodec_receive_frame(cc, fr);
            if (r >= 0) {
                if (pos == (uint64_t)-1) {
                    int64_t pts = fr->best_effort_timestamp;
                    AVStream *st = fc->streams[si];
                    double t = (pts == AV_NOPTS_VALUE || !st->time_base.den) ? 0 : (double)pts * st->time_base.num / st->time_base.den;
                    pos = (uint64_t)(t > 0 ? t * rate : 0) * 2 * ch;
                }
                int in_rate = fr->sample_rate > 0 ? fr->sample_rate : rate;
                const AVChannelLayout *in_lay = fr->ch_layout.nb_channels > 0 ? &fr->ch_layout : &cc->ch_layout;
                int in_ch = in_lay->nb_channels;
                int in_order = (int)in_lay->order;
                uint64_t in_mask = in_lay->order == AV_CHANNEL_ORDER_NATIVE ? in_lay->u.mask : 0;
                if (!swr || swr_in_rate != in_rate || swr_in_fmt != fr->format || swr_in_ch != in_ch ||
                    swr_in_order != in_order || swr_in_mask != in_mask) {
                    if (!make_swr(in_lay, (AVSampleFormat)fr->format, in_rate)) {
                        av.av_frame_unref(fr);
                        continue;
                    }
                }
                int max = av.swr_get_out_samples(swr, fr->nb_samples);
                pend.drop_front(pend.size());
                pend_off = 0;
                size_t need = 0;
                if (max > 0 && !__builtin_mul_overflow((size_t)max, (size_t)(2 * ch), &need)) {
                    if (need > swr_cap) {
                        uint8_t *q = (uint8_t *)realloc(swr_buf, need);
                        if (!q) { av.av_frame_unref(fr); return false; }
                        swr_buf = q; swr_cap = need;
                    }
                    uint8_t *o = swr_buf;
                    int got = av.swr_convert(swr, &o, max, (const uint8_t **)fr->extended_data, fr->nb_samples);
                    if (got > 0 && !pend.append(swr_buf, (size_t)got * 2 * ch)) {
                        av.av_frame_unref(fr);
                        return false;
                    }
                }
                av.av_frame_unref(fr);
                if (pend.size()) return true;
                continue;
            }
            if (eof) return false;
            if (av.av_read_frame(fc, pkt) < 0) { av.avcodec_send_packet(cc, nullptr); eof = true; continue; }
            if (pkt->stream_index == si) av.avcodec_send_packet(cc, pkt);
            av.av_packet_unref(pkt);
        }
    }
    uint32_t read(BYTE *dst, uint32_t n) override
    {
        uint32_t done = 0;
        while (done < n) {
            if (pend_off >= pend.size() && !decode_more()) break;
            size_t avail = pend.size() - pend_off;
            if (pos < skip_to) {   /* before the seek target: drop */
                uint64_t drop = std::min<uint64_t>(avail, skip_to - pos);
                pend_off += (size_t)drop; pos += drop;
                continue;
            }
            uint32_t k = (uint32_t)std::min<size_t>(avail, n - done);
            memcpy(dst + done, pend.data() + pend_off, k);
            pend_off += k; pos += k; done += k;
        }
        return done;
    }
};

/* decoded BGRA32 frame shared between the video decoder, player thread, and WM_PAINT */
struct VideoSurface {
    std::atomic<uint32_t> refs{1};
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int w = 0, h = 0;
    RECT src_rc = {}, dest_rc = {};
    bool is_child = false;
    bool has_frame = false;
    tt::TryBuf bgra;
    ~VideoSurface() { pthread_mutex_destroy(&mu); }
};

struct VideoSurfacePtr {
    VideoSurface *p = nullptr;
    VideoSurfacePtr() = default;
    VideoSurfacePtr(std::nullptr_t) {}
    explicit VideoSurfacePtr(VideoSurface *raw) : p(raw) {}
    VideoSurfacePtr(const VideoSurfacePtr &o) : p(o.p) { if (p) p->refs.fetch_add(1, std::memory_order_relaxed); }
    VideoSurfacePtr(VideoSurfacePtr &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~VideoSurfacePtr() { reset(); }
    VideoSurfacePtr &operator=(const VideoSurfacePtr &o)
    {
        if (p != o.p) { if (o.p) o.p->refs.fetch_add(1, std::memory_order_relaxed); reset(o.p); }
        return *this;
    }
    VideoSurfacePtr &operator=(VideoSurfacePtr &&o) noexcept
    {
        if (this != &o) { VideoSurface *n = o.p; o.p = nullptr; reset(n); }
        return *this;
    }
    void reset(VideoSurface *raw = nullptr)
    {
        VideoSurface *old = p;
        p = raw;
        if (old && old->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old;
    }
    VideoSurface *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};

pthread_mutex_t g_vid_map_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HWND, VideoSurfacePtr> g_vid_surfaces;
pthread_mutex_t g_vid_cls_lock = PTHREAD_MUTEX_INITIALIZER;
bool g_vid_cls_reg = false;
const WCHAR kMciVideoCls[] = { 'T','i','t','a','n','i','a','M','c','i','V','i','d','e','o', 0 };

struct MCI_PAINTSTRUCT {
    HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore; BOOL fIncUpdate; BYTE rgbReserved[32];
};
struct MCI_WNDCLASSEXW {
    UINT cbSize, style; void *lpfnWndProc; int cbClsExtra, cbWndExtra;
    HANDLE hInstance, hIcon, hCursor, hbrBackground;
    const WCHAR *lpszMenuName, *lpszClassName; HANDLE hIconSm;
};

void draw_video_to_dc(HDC hdc, HWND hwnd, const VideoSurfacePtr &surf)
{
    if (!hdc || !surf) return;
    int fw = 0, fh = 0;
    RECT src{}, dst{};
    bool child = false;
    tt::TryBuf pix;
    {
        tt::SysvScopedLock l(surf->mu);
        if (!surf->has_frame || surf->w <= 0 || surf->h <= 0 || surf->bgra.size() == 0) return;
        fw = surf->w; fh = surf->h;
        src = surf->src_rc; dst = surf->dest_rc;
        child = surf->is_child;
        if (!pix.append(surf->bgra.data(), surf->bgra.size())) return;
    }
    RECT cl{};
    if (auto gcr = api<BOOL (WINAPI *)(HWND, RECT *), "user32", "GetClientRect">())
        gcr(hwnd, &cl);
    int dx = child ? 0 : dst.left;
    int dy = child ? 0 : dst.top;
    int dw = dst.right > 0 ? dst.right : (cl.right - cl.left);
    int dh = dst.bottom > 0 ? dst.bottom : (cl.bottom - cl.top);
    if (dw <= 0) dw = fw;
    if (dh <= 0) dh = fh;
    int sx = src.left >= 0 && src.left < fw ? src.left : 0;
    int sy = src.top >= 0 && src.top < fh ? src.top : 0;
    int sw = src.right > 0 && src.right <= fw - sx ? src.right : (fw - sx);
    int sh = src.bottom > 0 && src.bottom <= fh - sy ? src.bottom : (fh - sy);
    BITMAPINFOHEADER_ bih{};
    bih.biSize = sizeof(bih);
    bih.biWidth = fw;
    bih.biHeight = -fh; /* top-down BGRA */
    bih.biPlanes = 1;
    bih.biBitCount = 32;
    bih.biCompression = 0;
    if (auto sdi = api<int (WINAPI *)(HDC, int, int, int, int, int, int, int, int, const void *, const void *, UINT, DWORD), "gdi32", "StretchDIBits">()) {
        sdi(hdc, dx, dy, dw, dh, sx, sy, sw, sh, pix.data(), &bih, 0 /* DIB_RGB_COLORS */, 0x00CC0020u /* SRCCOPY */);
    }
}

WINAPI LONG_PTR mci_video_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x0014 /* WM_ERASEBKGND */) {
        VideoSurfacePtr surf;
        { tt::SysvScopedLock l(g_vid_map_lock); auto it = g_vid_surfaces.find(hwnd); if (it != g_vid_surfaces.end()) surf = it->second; }
        if (surf) {
            tt::SysvScopedLock l(surf->mu);
            if (surf->has_frame) return 1;
        }
    } else if (msg == 0x000F /* WM_PAINT */) {
        auto bp = api<HDC (WINAPI *)(HWND, MCI_PAINTSTRUCT *), "user32", "BeginPaint">();
        auto ep = api<BOOL (WINAPI *)(HWND, const MCI_PAINTSTRUCT *), "user32", "EndPaint">();
        if (bp && ep) {
            MCI_PAINTSTRUCT ps{};
            HDC dc = bp(hwnd, &ps);
            VideoSurfacePtr surf;
            { tt::SysvScopedLock l(g_vid_map_lock); auto it = g_vid_surfaces.find(hwnd); if (it != g_vid_surfaces.end()) surf = it->second; }
            if (dc && surf) draw_video_to_dc(dc, hwnd, surf);
            ep(hwnd, &ps);
            return 0;
        }
    } else if (msg == 0x0082 /* WM_NCDESTROY */) {
        tt::SysvScopedLock l(g_vid_map_lock);
        g_vid_surfaces.erase(hwnd);
    }
    auto dp = api<LONG_PTR (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "DefWindowProcW">();
    return dp ? dp(hwnd, msg, wp, lp) : 0;
}

const WCHAR *ensure_mci_video_class()
{
    {
        tt::SysvScopedLock l(g_vid_cls_lock);
        if (g_vid_cls_reg) return kMciVideoCls;
    }
    if (auto reg = api<WORD (WINAPI *)(const MCI_WNDCLASSEXW *), "user32", "RegisterClassExW">()) {
        MCI_WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.style = 0x000B; /* CS_VREDRAW | CS_HREDRAW | CS_DBLCLKS */
        wc.lpfnWndProc = (void *)mci_video_wndproc;
        wc.lpszClassName = kMciVideoCls;
        reg(&wc);
        tt::SysvScopedLock l(g_vid_cls_lock);
        g_vid_cls_reg = true;
    }
    return kMciVideoCls;
}

void bind_video_surface(HWND hwnd, const VideoSurfacePtr &surf)
{
    if (!hwnd || !surf) return;
    tt::SysvScopedLock l(g_vid_map_lock);
    auto it = g_vid_surfaces.find(hwnd);
    if (it != g_vid_surfaces.end()) {
        it->second = surf;
    } else if (tt::try_hash_insert_probe(g_vid_surfaces)) {
        g_vid_surfaces.emplace(hwnd, surf);
    }
}

void blit_video_hwnd(HWND hwnd, const VideoSurfacePtr &surf)
{
    if (!hwnd || !surf) return;
    auto gdc = api<HDC (WINAPI *)(HWND), "user32", "GetDC">();
    auto rdc = api<int (WINAPI *)(HWND, HDC), "user32", "ReleaseDC">();
    if (!gdc || !rdc) return;
    HDC dc = gdc(hwnd);
    if (dc) {
        draw_video_to_dc(dc, hwnd, surf);
        rdc(hwnd, dc);
    }
}

/* independent FFmpeg video decoder for mpegvideo/avivideo (handles both compressed & raw AVI) */
struct VideoDec {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    AVFormatContext *fc = nullptr;
    AVIOContext *io = nullptr;
    AVCodecContext *cc = nullptr;
    SwsContext *sws = nullptr;
    AVPacket *pkt = nullptr;
    AVFrame *fr = nullptr;
    int si = -1, w = 0, h = 0;
    int sws_w = 0, sws_h = 0, sws_fmt = -1;
    bool raw_avi = false, eof = false, has_frame = false;
    double cur_ms = -1e9;
    uint8_t *scratch = nullptr;
    size_t scratch_sz = 0;
    VideoSurfacePtr surf;

    ~VideoDec()
    {
        free(scratch);
        if (sws) av.sws_freeContext(sws);
        if (cc) av.avcodec_free_context(&cc);
        if (fr) av.av_frame_free(&fr);
        if (pkt) av.av_packet_free(&pkt);
        tt_av_close(&fc, &io);
        pthread_mutex_destroy(&mu);
    }

    bool open(const char *upath, const VideoSurfacePtr &s)
    {
        surf = s;
        if (tt_av_open(upath, nullptr, &fc, &io) != S_OK) return false;
        for (unsigned i = 0; i < fc->nb_streams; i++) {
            AVCodecParameters *cp = fc->streams[i]->codecpar;
            if (cp->codec_type == AVMEDIA_TYPE_VIDEO && cp->width > 0 && cp->height > 0) {
                si = (int)i; w = cp->width; h = cp->height; break;
            }
        }
        if (si < 0) return false;
        uint64_t stride = 0, frame_bytes = 0;
        if (!tt_dib_size((uint64_t)w, (uint64_t)h, 32, &stride, &frame_bytes, SIZE_MAX) ||
            frame_bytes == 0 || stride > (uint64_t)INT_MAX)
            return false;
        AVCodecParameters *cp = fc->streams[si]->codecpar;
        if (tt_av_raw_format(cp) != AV_PIX_FMT_NONE) {
            raw_avi = true;
        } else {
            const AVCodec *codec = av.avcodec_find_decoder(cp->codec_id);
            if (!codec || !(cc = av.avcodec_alloc_context3(codec)) ||
                av.avcodec_parameters_to_context(cc, cp) < 0 ||
                av.avcodec_open2(cc, codec, nullptr) < 0)
                return false;
        }
        pkt = av.av_packet_alloc();
        fr = av.av_frame_alloc();
        if (!pkt || !fr) return false;
        size_t alloc_sz = 0;
        if (!tt::checked_add((size_t)frame_bytes, (size_t)TT_OVERREAD, &alloc_sz)) return false;
        scratch = (uint8_t *)calloc(1, alloc_sz);
        if (!scratch) return false;
        scratch_sz = (size_t)frame_bytes;
        {
            tt::SysvScopedLock l(surf->mu);
            surf->w = w; surf->h = h;
            surf->src_rc = { 0, 0, w, h };
            surf->dest_rc = { 0, 0, w, h };
            surf->bgra.drop_front(surf->bgra.size());
            if (!surf->bgra.append(scratch, (size_t)frame_bytes)) return false;
        }
        decode_at(0.0);
        return true;
    }

    void store_frame(AVFrame *f)
    {
        if (!f || f->width <= 0 || f->height <= 0 || f->format < 0) return;
        uint64_t stride = 0, frame_bytes = 0;
        if (!tt_dib_size((uint64_t)w, (uint64_t)h, 32, &stride, &frame_bytes, SIZE_MAX) ||
            frame_bytes == 0 || stride > (uint64_t)INT_MAX || frame_bytes > scratch_sz)
            return;
        if (!sws || sws_w != f->width || sws_h != f->height || sws_fmt != f->format) {
            if (sws) av.sws_freeContext(sws);
            sws = av.sws_getContext(f->width, f->height, (AVPixelFormat)f->format,
                                    w, h, AV_PIX_FMT_BGRA, SWS_BILINEAR, nullptr, nullptr, nullptr);
            sws_w = f->width; sws_h = f->height; sws_fmt = f->format;
        }
        if (!sws) return;
        uint8_t *dst[4] = { scratch, nullptr, nullptr, nullptr };
        int dlines[4] = { (int)stride, 0, 0, 0 };
        av.sws_scale(sws, f->data, f->linesize, 0, f->height, dst, dlines);
        tt::SysvScopedLock l(surf->mu);
        surf->bgra.drop_front(surf->bgra.size());
        if (!surf->bgra.append(scratch, (size_t)frame_bytes)) return;
        surf->has_frame = true;
    }

    bool step_one_frame(double &out_ms)
    {
        AVStream *st = fc->streams[si];
        auto pts_to_ms = [&](int64_t pts) {
            if (pts == AV_NOPTS_VALUE || !st->time_base.den) return has_frame ? cur_ms : 0.0;
            return (double)pts * 1000.0 * st->time_base.num / st->time_base.den;
        };
        if (raw_avi) {
            while (av.av_read_frame(fc, pkt) >= 0) {
                bool ok = (pkt->stream_index == si && tt_av_raw_frame(st->codecpar, pkt, fr));
                if (ok) {
                    out_ms = pts_to_ms(fr->best_effort_timestamp);
                    store_frame(fr);
                    av.av_frame_unref(fr);
                    av.av_packet_unref(pkt);
                    return true;
                }
                av.av_packet_unref(pkt);
            }
            eof = true;
            return false;
        }
        for (;;) {
            int r = av.avcodec_receive_frame(cc, fr);
            if (r >= 0) {
                out_ms = pts_to_ms(fr->best_effort_timestamp);
                store_frame(fr);
                av.av_frame_unref(fr);
                return true;
            }
            if (eof) return false;
            if (av.av_read_frame(fc, pkt) < 0) {
                av.avcodec_send_packet(cc, nullptr);
                eof = true;
                continue;
            }
            if (pkt->stream_index == si) av.avcodec_send_packet(cc, pkt);
            av.av_packet_unref(pkt);
        }
    }

    bool decode_at(double target_ms)
    {
        tt::SysvScopedLock l(mu);
        if (target_ms < 0.0) target_ms = 0.0;
        if (has_frame && (target_ms < cur_ms - 1.0 || target_ms > cur_ms + 2000.0)) {
            AVStream *st = fc->streams[si];
            int64_t ts = st->time_base.num ? (int64_t)(target_ms / 1000.0 * st->time_base.den / st->time_base.num) : 0;
            if (av.av_seek_frame(fc, si, ts, AVSEEK_FLAG_BACKWARD) < 0)
                av.av_seek_frame(fc, si, 0, AVSEEK_FLAG_BACKWARD);
            if (cc) av.avcodec_flush_buffers(cc);
            eof = false;
            has_frame = false;
            cur_ms = -1e9;
        }
        bool updated = false;
        while (!eof && (!has_frame || cur_ms < target_ms - 0.5)) {
            double fms = 0.0;
            if (!step_one_frame(fms)) break;
            cur_ms = fms;
            has_frame = true;
            updated = true;
        }
        return updated;
    }
};
#endif

struct Device {
    UINT id = 0;
    str alias, type, element;
    DWORD element_id = 0;
    bool has_element_id = false;
    UINT devtype = 0;
    bool auto_open = false, zombie = false, is_new = false, closed = false;
    Device *next_orphan = nullptr;
    int waiters = 0;              /* threads in "play ... wait" (they hold no lock while waiting) */
    uint64_t play_gen = 0;        /* counts started players: a waiter only finishes its own play */
    DWORD time_format = MCI_FORMAT_MILLISECONDS;
    /* PCM (waveaudio, mpegvideo, avivideo) */
    std::vector<BYTE> fmt;        /* WAVEFORMATEX (+ extra) */
    Source *src = nullptr;
    uint64_t data_len = 0;        /* PCM bytes */
    /* sequencer */
    std::vector<MidiEv> events;
    WORD division = 24;
    DWORD tempo = 500000;         /* the file's first tempo (status tempo) */
    DWORD tempo_bpm = 0;          /* MCI_SEQ_SET_TEMPO (0: the file's) */
    double length_ms = 0;
    /* audio: set audio on/off and setaudio volume, applied by the player while it plays */
    std::atomic<bool> muted{false};
    std::atomic<DWORD> vol_l{1000}, vol_r{1000};
    std::atomic<DWORD> treble{1000}, bass{1000}, audio_source{MCI_DGV_SETAUDIO_SOURCE_STEREO}, audio_stream{1};
    std::atomic<DWORD> cur_level{0};
    /* playback & recording: a player/recorder thread owns the device while it runs */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv;
    HANDLE thread = nullptr;
    tt_object *thread_obj = nullptr;
    HANDLE out = nullptr, out_event = nullptr;   /* the waveOut/midiOut/waveIn handle, opened before the thread starts */
    bool stop_req = false, stopping = false, starting = false, running = false, recording = false, paused = false, repeat = false;
    std::vector<BYTE> rec_buf;
    double rec_limit_ms = 0;
    double pos_ms = 0, from_ms = 0, to_ms = 0;
    uint64_t started_at = 0;      /* 100 ns clock when the thread started playing at pos_ms */
    HWND notify_hwnd = nullptr;   /* a pending play notification */
    bool notify_pending = false;
    /* mciSetYieldProc / mciSetDriverData: per device, as on Windows */
    void *yield_proc = nullptr;
    DWORD yield_data = 0;
    DWORD_PTR driver_data = 0;
    /* digital video window & frame rate */
    int video_w = 0, video_h = 0;
    double video_fps = 0.0;
    HWND video_hwnd = nullptr, ext_hwnd = nullptr, child_hwnd = nullptr;
    bool video_shown = false, has_dest_rc = false;
    RECT src_rc = {}, dest_rc = {};
#ifdef TT_HAVE_FFMPEG
    VideoSurfacePtr video_surf;
    VideoDec *vdec = nullptr;
#endif

    Device()
    {
        pthread_condattr_t a;
        pthread_condattr_init(&a);
        pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
        pthread_cond_init(&cv, &a);
        pthread_condattr_destroy(&a);
    }
    ~Device()
    {
#ifdef TT_HAVE_FFMPEG
        delete vdec;
#endif
        delete src;
        pthread_cond_destroy(&cv);
        pthread_mutex_destroy(&lock);
    }
    Device(const Device &) = delete;
    Device &operator=(const Device &) = delete;
    const WAVEFORMATEX_ *wfx() const { return fmt.size() >= 16 ? (const WAVEFORMATEX_ *)fmt.data() : nullptr; }
    bool pcm() const { return devtype != MCI_DEVTYPE_SEQUENCER; }
    double speed() const { return !pcm() && tempo_bpm && tempo ? tempo_bpm / (60000000.0 / tempo) : 1.0; }
    double length() const
    {
        if (!pcm()) return length_ms;
        const WAVEFORMATEX_ *f = wfx();
        return f && f->nAvgBytesPerSec ? (double)data_len * 1000.0 / f->nAvgBytesPerSec : 0.0;
    }
    double position()
    {
        tt::SysvScopedLock l(lock);
        if (running && !paused) {
            double p = pos_ms + (double)(tt_monotonic_100ns() - started_at) / 10000.0 * speed();
            if (recording && rec_limit_ms <= 0.0) return p;
            return p < to_ms ? p : to_ms;
        }
        return pos_ms;
    }
};

/* every command (released while "play ... wait" waits); the player threads never take it. Fiber-keyed recursive, as the commands
 * use the program's parameter blocks under it: a bad one raises an ordinary exception there, see send_command */
tt::CallMutex cmd_lock;
/* Temporarily drops all recursive hold levels of cmd_lock while clearing matching tt_unwind_locks entries
 * so SEH/longjmp/TerminateThread never double-unlocks and recursive MCI callers never sleep holding cmd_lock. */
struct CmdUnlock {
    tt::CallMutexTempUnlock u_;
    explicit CmdUnlock(tt::UnwindLock<tt::CallMutex> *lk) { if (lk) u_.unlock(&lk->m); }
    ~CmdUnlock() { u_.relock(); }
    CmdUnlock(const CmdUnlock &) = delete;
    CmdUnlock &operator=(const CmdUnlock &) = delete;
};
std::vector<Device *> devices;

void cond_wait_us(pthread_cond_t *cv, pthread_mutex_t *m, int64_t us)
{
    if (us < 0) us = 0;
    if (us > 1000000000LL) us = 1000000000LL;
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t deadline_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec + us * 1000LL;
    tt_cond_wait_look(cv, m, deadline_ns);
}

void post_notify(HWND h, WPARAM status, UINT id)
{
    if (h) api<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "PostMessageW">()(h, MM_MCINOTIFY, status, id);
}

HANDLE open_read(const str &path)
{
    std::vector<WCHAR> w = to_w(path);
    if (w.empty()) return INVALID_HANDLE_VALUE;
    return K32(HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE), "CreateFileW")(w.data(), 0x80000000, 1, nullptr, 3, 0, nullptr);
}
uint64_t file_size(HANDLE f) { DWORD hi = 0, lo = K32(DWORD (WINAPI *)(HANDLE, DWORD *), "GetFileSize")(f, &hi); return (uint64_t)hi << 32 | lo; }

/* a WAV file's format and data chunk; chunk sizes are checked against the file in 64 bits (bug: on
 * i386 a huge chunk length wrapped the cursor and the walk never ended), the fmt chunk's cbSize
 * against the chunk (bug: trusted, read past the buffer) */
MCIERROR load_wave(Device *d)
{
    HANDLE f = open_read(d->element);
    if (f == (HANDLE)(LONG_PTR)-1) return MCIERR_FILE_NOT_FOUND;
    uint64_t size = file_size(f), p = 12, data_off = 0, data_len = 0;
    BYTE h[12];
    bool have_fmt = false, have_data = false;
    MCIERROR r = 0;
    if (size < 12 || k32_read(f, 0, h, 12) != 12 || memcmp(h, "RIFF", 4) || memcmp(h + 8, "WAVE", 4)) r = MCIERR_INVALID_FILE;
    while (!r && p + 8 <= size && !(have_fmt && have_data)) {
        BYTE ch[8];
        if (k32_read(f, p, ch, 8) != 8) break;
        DWORD len; memcpy(&len, ch + 4, 4);
        uint64_t body = p + 8, n = std::min<uint64_t>(len, size - body);
        if (!memcmp(ch, "fmt ", 4) && !have_fmt) {
            if (n < 16) { r = MCIERR_INVALID_FILE; break; }
            BYTE hdr18[18] = {};
            DWORD first = n < 18 ? (DWORD)n : 18u;
            if (k32_read(f, body, hdr18, first) != first) { r = MCIERR_INVALID_FILE; break; }
            WORD cb = 0;
            if (n >= 18) {
                memcpy(&cb, hdr18 + 16, 2);
                if ((uint64_t)18u + cb > n) { r = MCIERR_INVALID_FILE; break; }
            }
            size_t need = 18u + (size_t)cb;
            d->fmt.clear();
            if (!tt::try_vec_grow(d->fmt, need)) { r = MCIERR_OUT_OF_MEMORY; break; }
            d->fmt.resize(need, 0);
            memcpy(d->fmt.data(), hdr18, first);
            if (cb && k32_read(f, body + 18, d->fmt.data() + 18, cb) != cb) { r = MCIERR_INVALID_FILE; break; }
            have_fmt = true;
        } else if (!memcmp(ch, "data", 4) && !have_data) { data_off = body; data_len = n; have_data = true; }
        uint64_t next = body + len + (len & 1);
        if (next <= p) break;
        p = next;
    }
    if (!r && (!have_fmt || !have_data || !d->wfx()->nAvgBytesPerSec || !d->wfx()->nBlockAlign)) r = MCIERR_INVALID_FILE;
    if (r) { K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(f); return r; }
    d->data_len = data_len / d->wfx()->nBlockAlign * d->wfx()->nBlockAlign;
    d->src = new (std::nothrow) WavSource(f, data_off, d->data_len);
    if (!d->src) { K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(f); return MCIERR_OUT_OF_MEMORY; }
    return 0;
}

/* a media file's audio: probed at open (format, duration), decoded by the player */
MCIERROR load_media(Device *d)
{
#ifdef TT_HAVE_FFMPEG
    if (!tt_av_load()) return MCIERR_CANNOT_LOAD_DRIVER;
    std::vector<WCHAR> w = to_w(d->element), full;
    if (w.empty()) return MCIERR_OUT_OF_MEMORY;
    auto gfp = K32(DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **), "GetFullPathNameW");
    DWORD need = 1024, got = 0;
    for (;;) {
        if (!tt::try_vec_grow(full, need)) return MCIERR_OUT_OF_MEMORY;
        full.resize(need);
        got = gfp(w.data(), need, full.data(), nullptr);
        if (!got) return MCIERR_FILE_NOT_FOUND;
        if (got < need) break;
        DWORD next = got > need ? got : (need < UINT32_MAX ? need + 1u : 0u);
        if (!next) return MCIERR_OUT_OF_MEMORY;
        need = next;
    }
    if (K32(DWORD (WINAPI *)(const WCHAR *), "GetFileAttributesW")(full.data()) == 0xFFFFFFFF) return MCIERR_FILE_NOT_FOUND;
    std::string full_u8;
    if (!tt_u16_to_utf8(full.data(), (size_t)got, full_u8)) return MCIERR_OUT_OF_MEMORY;
    std::unique_ptr<char, decltype(&free)> upath(tt_win_to_unix(full_u8.c_str()), free);
    if (!upath) return MCIERR_FILE_NOT_FOUND;
    AvSource *a = new (std::nothrow) AvSource;
    if (!a) return MCIERR_OUT_OF_MEMORY;
    HRESULT hr = tt_av_open(upath.get(), nullptr, &a->fc, &a->io);
    if (hr != S_OK) { delete a; return MCIERR_INVALID_FILE; }
    for (unsigned i = 0; i < a->fc->nb_streams; i++) {
        AVCodecParameters *cp = a->fc->streams[i]->codecpar;
        if (cp->codec_type == AVMEDIA_TYPE_VIDEO && cp->width > 0 && cp->height > 0 && !d->video_w) {
            d->video_w = cp->width; d->video_h = cp->height;
            AVStream *vst = a->fc->streams[i];
            AVRational fr = vst->avg_frame_rate.num > 0 && vst->avg_frame_rate.den > 0 ? vst->avg_frame_rate : vst->r_frame_rate;
            if (fr.num > 0 && fr.den > 0) d->video_fps = (double)fr.num / fr.den;
        }
        if (cp->codec_type == AVMEDIA_TYPE_AUDIO && a->si < 0) a->si = (int)i;
    }
    if (d->video_w > 0 && d->video_h > 0) {
        VideoSurfacePtr surf(new (std::nothrow) VideoSurface());
        if (!surf) { delete a; return MCIERR_OUT_OF_MEMORY; }
        VideoDec *vd = new (std::nothrow) VideoDec;
        if (vd && vd->open(upath.get(), surf)) {
            d->video_surf = surf;
            d->vdec = vd;
        } else {
            delete vd;
        }
    }
    double secs = a->fc->duration > 0 ? a->fc->duration / 1e6 : 0;
    if (a->si < 0) {   /* a video without sound plays silently for its duration */
        delete a;
        if (secs <= 0) return MCIERR_INVALID_FILE;
        WAVEFORMATEX_ f = { 1, 2, 44100, 44100 * 4, 4, 16, 0 };
        if (!tt::try_vec_grow(d->fmt, sizeof f)) return MCIERR_OUT_OF_MEMORY;
        d->fmt.assign((BYTE *)&f, (BYTE *)&f + sizeof f);
        d->data_len = (uint64_t)(secs * 44100) * 4;
        d->src = new (std::nothrow) SilentSource;
        if (!d->src) return MCIERR_OUT_OF_MEMORY;
        return 0;
    }
    AVStream *st = a->fc->streams[a->si];
    if (st->duration > 0 && st->time_base.den) secs = (double)st->duration * st->time_base.num / st->time_base.den;
    const AVCodec *codec = av.avcodec_find_decoder(st->codecpar->codec_id);
    if (!codec || !(a->cc = av.avcodec_alloc_context3(codec)) || av.avcodec_parameters_to_context(a->cc, st->codecpar) < 0 ||
        av.avcodec_open2(a->cc, codec, nullptr) < 0 || secs <= 0) { delete a; return MCIERR_INVALID_FILE; }
    a->ch = a->cc->ch_layout.nb_channels >= 2 ? 2 : 1;
    a->rate = a->cc->sample_rate;
    if (a->rate < 1000 || a->rate > 384000 || !a->make_swr() || !(a->pkt = av.av_packet_alloc()) || !(a->fr = av.av_frame_alloc())) { delete a; return MCIERR_INVALID_FILE; }
    WAVEFORMATEX_ f = { 1, (WORD)a->ch, (DWORD)a->rate, (DWORD)(a->rate * a->ch * 2), (WORD)(a->ch * 2), 16, 0 };
    if (!tt::try_vec_grow(d->fmt, sizeof f)) { delete a; return MCIERR_OUT_OF_MEMORY; }
    d->fmt.assign((BYTE *)&f, (BYTE *)&f + sizeof f);
    d->data_len = (uint64_t)(secs * a->rate) * f.nBlockAlign;
    d->src = a;
    return 0;
#else
    (void)d;
    return MCIERR_CANNOT_LOAD_DRIVER;
#endif
}

/* a standard MIDI file (or RMID): every track's events merged by tick, with times from the tempo
 * map; offsets in 64 bits, allocation failures answered via fallible push_ev/sysex probing */
MCIERROR load_midi(Device *d)
{
    HANDLE f = open_read(d->element);
    if (f == (HANDLE)(LONG_PTR)-1) return MCIERR_FILE_NOT_FOUND;
    uint64_t fsz = file_size(f);
    if (fsz > (uint64_t)SIZE_MAX) { K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(f); return MCIERR_OUT_OF_MEMORY; }
    BYTE *b = (BYTE *)malloc(fsz ? (size_t)fsz : 1);
    if (!b) { K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(f); return MCIERR_OUT_OF_MEMORY; }
    uint64_t size = 0;
    while (size < fsz) {
        DWORD chunk = (fsz - size) > (1u << 28) ? (1u << 28) : (DWORD)(fsz - size);
        DWORD got = k32_read(f, size, b + size, chunk);
        if (!got) break;
        size += got;
    }
    K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(f);
    uint64_t p = 0;
    auto le32 = [&](uint64_t at) { DWORD v; memcpy(&v, b + at, 4); return v; };
    auto be32 = [&](uint64_t at) { return (DWORD)b[at] << 24 | (DWORD)b[at + 1] << 16 | (DWORD)b[at + 2] << 8 | b[at + 3]; };
    if (size >= 12 && !memcmp(b, "RIFF", 4) && !memcmp(b + 8, "RMID", 4)) {   /* RMID: the SMF in its 'data' chunk */
        for (uint64_t q = 12; q + 8 <= size; ) {
            uint64_t len = le32(q + 4);
            if (!memcmp(b + q, "data", 4)) { p = q + 8; break; }
            q += 8 + len + (len & 1);
        }
    }
    if (p + 14 > size || memcmp(b + p, "MThd", 4) || be32(p + 4) < 6) { free(b); return MCIERR_INVALID_FILE; }
    unsigned ntracks = (unsigned)b[p + 10] << 8 | b[p + 11];
    d->division = (WORD)(b[p + 12] << 8 | b[p + 13]);
    if (!d->division) { free(b); return MCIERR_INVALID_FILE; }
    p += 8 + (uint64_t)be32(p + 4);
    std::vector<MidiEv> evs;
    auto push_ev = [&](MidiEv &&ev) -> bool {
        if (evs.size() == evs.capacity()) {
            size_t cap = evs.capacity();
            size_t next = cap ? (cap <= evs.max_size() / 2u ? cap * 2u : evs.max_size()) : 64u;
            size_t bytes = 0;
            if (next <= evs.size() || !tt::checked_mul(next, sizeof(MidiEv), &bytes) || !tt::try_alloc_probe(bytes)) {
                next = evs.size() + 1u;
                if (next > evs.max_size() || !tt::checked_mul(next, sizeof(MidiEv), &bytes) || !tt::try_alloc_probe(bytes))
                    return false;
            }
            evs.reserve(next);
        }
        evs.push_back(std::move(ev));
        return true;
    };
    for (unsigned t = 0; t < ntracks && p + 8 <= size; ) {
        uint64_t len = be32(p + 4), q = p + 8, end = std::min<uint64_t>(q + len, size);
        bool track = !memcmp(b + p, "MTrk", 4);
        p = q + len;
        if (!track) continue;   /* unknown chunks are skipped; p only grows */
        t++;
        uint32_t tick = 0;
        uint8_t running = 0;
        auto varlen = [&](uint32_t *v) { *v = 0; for (int i = 0; i < 4 && q < end; i++) { uint8_t c = b[q++]; *v = *v << 7 | (c & 0x7F); if (!(c & 0x80)) return true; } return false; };
        while (q < end) {
            uint32_t delta;
            if (!varlen(&delta)) break;
            tick += delta;
            if (q >= end) break;
            uint8_t st = b[q];
            if (st & 0x80) q++; else st = running;
            if (st == 0xFF) {
                if (q >= end) break;
                uint8_t type = b[q++];
                uint32_t n;
                if (!varlen(&n) || n > end - q) break;
                if (type == 0x51 && n == 3) {
                    MidiEv e{}; e.tick = tick; e.kind = 2; e.msg = (uint32_t)b[q] << 16 | b[q + 1] << 8 | b[q + 2];
                    if (!push_ev(std::move(e))) { free(b); return MCIERR_OUT_OF_MEMORY; }
                }
                if (type == 0x2F) {
                    MidiEv e{}; e.tick = tick; e.kind = 3;
                    if (!push_ev(std::move(e))) { free(b); return MCIERR_OUT_OF_MEMORY; }
                    break;
                }
                q += n;
            } else if (st == 0xF0 || st == 0xF7) {
                uint32_t n;
                if (!varlen(&n) || n > end - q) break;
                MidiEv e{}; e.tick = tick; e.kind = 1;
                /* resize + memcpy: GCC 13 reports a false -Warray-bounds on push_back + insert */
                size_t pre = st == 0xF0;
                size_t sysex_sz = 0;
                if (!tt::checked_add(pre, (size_t)n, &sysex_sz) || !tt::try_vec_grow(e.sysex, sysex_sz)) {
                    free(b);
                    return MCIERR_OUT_OF_MEMORY;
                }
                e.sysex.resize(sysex_sz);
                if (pre) e.sysex[0] = 0xF0;
                if (n) memcpy(e.sysex.data() + pre, b + q, n);
                if (!push_ev(std::move(e))) { free(b); return MCIERR_OUT_OF_MEMORY; }
                q += n;
            } else if (st >= 0x80 && st < 0xF0) {
                running = st;
                int nd = (st & 0xF0) == 0xC0 || (st & 0xF0) == 0xD0 ? 1 : 2;
                if ((uint64_t)nd > end - q) break;
                MidiEv e{}; e.tick = tick; e.kind = 0;
                e.msg = st | (uint32_t)b[q] << 8 | (nd == 2 ? (uint32_t)b[q + 1] << 16 : 0);
                q += nd;
                if (!push_ev(std::move(e))) { free(b); return MCIERR_OUT_OF_MEMORY; }
            } else break;   /* corrupt */
        }
    }
    free(b);
    std::stable_sort(evs.begin(), evs.end(), [](const MidiEv &x, const MidiEv &y) { return x.tick < y.tick; });
    /* ticks to milliseconds; a tempo of 0 is ignored */
    double ms = 0; uint32_t last = 0; DWORD tempo = 500000;
    bool smpte = d->division & 0x8000, first_tempo = true;
    int fps = -(signed char)(d->division >> 8), tpf = d->division & 0xFF;
    for (auto &e : evs) {
        double us_tick = smpte ? 1e6 / ((fps == 29 ? 29.97 : fps > 0 ? fps : 25) * (tpf ? tpf : 1)) : (double)tempo / d->division;
        ms += (e.tick - last) * us_tick / 1000.0;
        last = e.tick;
        e.ms = ms;
        if (e.kind == 2 && e.msg) { tempo = e.msg; if (first_tempo) { d->tempo = tempo; first_tempo = false; } }
    }
    d->length_ms = ms;
    d->events = std::move(evs);
    return 0;
}

/* ------------------------------------------------------------------ playback */
#define wapi(n) api_slot_raw<"winmm", n>()
typedef UINT (WINAPI *HDRFN)(HANDLE, WAVEHDR_ *, UINT);
static DWORD calc_pcm_level(const BYTE *buf, DWORD bytes, const WAVEFORMATEX_ *f);

struct MciIoState {
    Device *d = nullptr;
    HANDLE dev = nullptr;
    HANDLE ev = nullptr;
    BYTE *mem = nullptr;
    WAVEHDR_ hdr[3] = {};
    uint8_t kind = 0;   /* 1 = waveOut, 2 = midiOut, 3 = waveIn */
    MciIoState *next = nullptr;
};
pthread_mutex_t mci_io_lock = PTHREAD_MUTEX_INITIALIZER;
MciIoState *retired_io_states = nullptr;
static WINAPI __attribute__((noinline, cold)) void mci_drain_retired_io_slow(void);
static inline void mci_drain_retired_io(void)
{
    if (__builtin_expect(__atomic_load_n(&retired_io_states, __ATOMIC_ACQUIRE) != nullptr, 0))
        mci_drain_retired_io_slow();
}
void mci_retire_io(MciIoState *st)
{
    if (!st) return;
    {
        tt::PlainLock l(mci_io_lock);
        st->next = retired_io_states;
        __atomic_store_n(&retired_io_states, st, __ATOMIC_RELEASE);
    }
}
static void mci_repush_io(void *arg)
{
    auto *list = static_cast<MciIoState *>(arg);
    if (!list) return;
    MciIoState *tail = list;
    while (tail->next) tail = tail->next;
    {
        tt::PlainLock l(mci_io_lock);
        tail->next = retired_io_states;
        __atomic_store_n(&retired_io_states, list, __ATOMIC_RELEASE);
    }
}
static WINAPI __attribute__((noinline, cold)) void mci_drain_retired_io_slow(void)
{
    if (__builtin_expect(!__atomic_load_n(&retired_io_states, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo rest_u(nullptr, mci_repush_io, /*at_end=*/true);
    MciIoState *list = nullptr;
    {
        tt::SysvScopedLock l(mci_io_lock);
        list = retired_io_states;
        __atomic_store_n(&retired_io_states, (MciIoState *)nullptr, __ATOMIC_RELAXED);
        rest_u.held(list);
    }
    auto close_h = K32(BOOL (WINAPI *)(HANDLE), "CloseHandle");
    while (list) {
        MciIoState *st = list;
        if (st->kind == 1) {
            if (st->dev) {
                auto wreset = (UINT (WINAPI *)(HANDLE))wapi("waveOutReset");
                auto wunprep = (HDRFN)wapi("waveOutUnprepareHeader");
                auto wclose = (UINT (WINAPI *)(HANDLE))wapi("waveOutClose");
                if (wreset) wreset(st->dev);
                if (wunprep) for (auto &h : st->hdr) if (h.dwFlags & 2) wunprep(st->dev, &h, sizeof h);
                if (wclose) wclose(st->dev);
                { tt::NoStop ns; st->dev = nullptr; }
            }
            if (st->ev && close_h) {
                HANDLE ev = nullptr;
                { tt::NoStop ns; ev = st->ev; st->ev = nullptr; }
                if (ev) close_h(ev);
            }
        } else if (st->kind == 2) {
            if (st->dev) {
                auto mreset = (UINT (WINAPI *)(HANDLE))wapi("midiOutReset");
                auto mclose = (UINT (WINAPI *)(HANDLE))wapi("midiOutClose");
                if (mreset) mreset(st->dev);
                if (mclose) mclose(st->dev);
                { tt::NoStop ns; st->dev = nullptr; }
            }
        } else if (st->kind == 3) {
            if (st->dev) {
                auto wstop = (UINT (WINAPI *)(HANDLE))wapi("waveInStop");
                auto wreset = (UINT (WINAPI *)(HANDLE))wapi("waveInReset");
                auto wunprep = (HDRFN)wapi("waveInUnprepareHeader");
                auto wclose = (UINT (WINAPI *)(HANDLE))wapi("waveInClose");
                if (wstop) wstop(st->dev);
                if (wreset) wreset(st->dev);
                if (wunprep) for (auto &h : st->hdr) if (h.dwFlags & 2) wunprep(st->dev, &h, sizeof h);
                if (wclose) wclose(st->dev);
                { tt::NoStop ns; st->dev = nullptr; }
            }
            if (st->ev && close_h) {
                HANDLE ev = nullptr;
                { tt::NoStop ns; ev = st->ev; st->ev = nullptr; }
                if (ev) close_h(ev);
            }
        }
        {
            tt::NoStop ns;
            free(st->mem);
            st->mem = nullptr;
            list = st->next;
            st->next = nullptr;
            rest_u.held(list);
            delete st;
        }
    }
    rest_u.end();
}
void retire_mci_orphan(Device *dev);
static void mci_run_unwind(void *arg)
{
    Device *d = static_cast<Device *>(arg);
    if (!d) return;
    bool orphan = false;
    {
        tt::PlainLock l(d->lock);
        d->running = false;
        d->recording = false;
        d->cur_level = 0;
        if (d->waiters > 0) d->waiters--;
        orphan = d->closed && d->waiters == 0;
    }
    pthread_cond_broadcast(&d->cv);
    if (orphan) retire_mci_orphan(d);
}
static void mci_io_unwind(void *arg)
{
    auto *st = static_cast<MciIoState *>(arg);
    if (!st) return;
    if (Device *d = st->d) {
        tt::PlainLock l(d->lock);
        if (d->out == st->dev) d->out = nullptr;
        if (d->out_event == st->ev) d->out_event = nullptr;
    }
    st->d = nullptr;
    mci_retire_io(st);
}

/* the output device, opened on the commanding thread so a failure is the command's error (bug: the
 * player thread failed silently and the play "succeeded" with a notification) */
MCIERROR open_output(Device *d)
{
    if (d->pcm()) {
        d->out_event = K32(HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *), "CreateEventW")(nullptr, FALSE, FALSE, nullptr);
        if (!d->out_event) return MCIERR_OUT_OF_MEMORY;
        if (((UINT (WINAPI *)(HANDLE *, UINT, const void *, DWORD_PTR, DWORD_PTR, DWORD))wapi("waveOutOpen"))(&d->out, 0xFFFFFFFF, d->wfx(), (DWORD_PTR)d->out_event, 0, 0x50000)) {
            K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(d->out_event);
            d->out = d->out_event = nullptr;
            return MCIERR_WAVE_OUTPUTSUNSUITABLE;
        }
        return 0;
    }
    return ((UINT (WINAPI *)(HANDLE *, UINT, DWORD_PTR, DWORD_PTR, DWORD))wapi("midiOutOpen"))(&d->out, 0xFFFFFFFF, 0, 0, 0) ? (MCIERROR)MCIERR_SEQ_NOMIDIPRESENT : (MCIERROR)0;
}

void wave_play(MciIoState *st)
{
    Device *d = st->d;
    const WAVEFORMATEX_ *f = d->wfx();
    HANDLE wo = st->dev;
    auto wprep = (HDRFN)wapi("waveOutPrepareHeader"), wunprep = (HDRFN)wapi("waveOutUnprepareHeader"), wwrite = (HDRFN)wapi("waveOutWrite");
    auto wvol = (UINT (WINAPI *)(HANDLE, DWORD))wapi("waveOutSetVolume");
    auto wait = K32(DWORD (WINAPI *)(HANDLE, DWORD), "WaitForSingleObject");
    const DWORD align = f->nBlockAlign;
    DWORD max_chunk = (1u << 20) / align * align;
    if (!max_chunk) max_chunk = align;
    const DWORD chunk = std::min<DWORD>(std::max<DWORD>(f->nAvgBytesPerSec / 10 / align, 1) * align, max_chunk);
    BYTE *mem = nullptr;
    { tt::NoStop ns; mem = st->mem = (BYTE *)malloc((size_t)chunk * 3); }
    WAVEHDR_ *hdr = st->hdr;
    auto byte_of = [&](double ms) { uint64_t bpos = (uint64_t)(ms * f->nAvgBytesPerSec / 1000.0); bpos -= bpos % align; return std::min<uint64_t>(bpos, d->data_len); };
    uint64_t cur, end;
    {
        tt::SysvScopedLock l(d->lock);
        cur = byte_of(d->pos_ms); end = byte_of(d->to_ms);
        d->started_at = tt_monotonic_100ns();
    }
    d->src->seek(cur);
#ifdef TT_HAVE_FFMPEG
    auto render_video_at = [&](double ms, bool force) {
        if (!d->vdec || !d->video_surf) return;
        bool changed = d->vdec->decode_at(ms);
        if (!changed && !force) return;
        HWND target = nullptr;
        {
            tt::SysvScopedLock l(d->lock);
            target = d->child_hwnd ? d->child_hwnd : (d->ext_hwnd ? d->ext_hwnd : d->video_hwnd);
        }
        if (target) blit_video_hwnd(target, d->video_surf);
    };
    render_video_at(d->position(), true);
#endif
    DWORD applied = 0xFFFFFFFF;
    while (mem) {
        bool stop;
        { tt::SysvScopedLock l(d->lock); stop = d->stop_req; }
        if (stop) break;
        DWORD vol = d->muted ? 0 : (d->vol_l * 65535 / 1000) | (d->vol_r * 65535 / 1000) << 16;   /* set audio / setaudio, at once */
        if (vol != applied) { wvol(wo, vol); applied = vol; }
        bool busy = false;
        for (int i = 0; i < 3; i++) {
            WAVEHDR_ &h = hdr[i];
            if (h.dwFlags & 0x10 /* INQUEUE */) { busy = true; continue; }
            if (h.dwFlags & 2) wunprep(wo, &h, sizeof h);
            if (cur >= end && d->repeat) {
                tt::SysvScopedLock l(d->lock);
                cur = byte_of(d->from_ms);
                d->src->seek(cur);
                d->pos_ms = d->from_ms; d->started_at = tt_monotonic_100ns();   /* approximate: earlier buffers may still play */
            }
            if (cur >= end) continue;
            DWORD want = (DWORD)std::min<uint64_t>(chunk, end - cur);
            DWORD n = d->src->read(mem + (size_t)chunk * i, want);
            n -= n % align;
            if (!n) { cur = end; continue; }   /* the decoder ended before the reported length */
            h = {};
            h.lpData = (char *)mem + (size_t)chunk * i; h.dwBufferLength = n;
            d->cur_level = calc_pcm_level((const BYTE *)h.lpData, n, f);
            wprep(wo, &h, sizeof h);
            wwrite(wo, &h, sizeof h);
            cur += n;
            busy = true;
        }
#ifdef TT_HAVE_FFMPEG
        if (d->vdec) render_video_at(d->position(), false);
        if (!busy) {
            if (d->vdec) {
                double fin_ms = 0;
                { tt::SysvScopedLock l(d->lock); fin_ms = d->to_ms; }
                render_video_at(fin_ms, true);
            }
            break;   /* everything played */
        }
        wait(st->ev, d->vdec ? 16 : 50);
#else
        if (!busy) break;   /* everything played */
        wait(st->ev, 50);
#endif
    }
}

void midi_play(MciIoState *st)
{
    Device *d = st->d;
    HANDLE mo = st->dev;
    auto mshort = (UINT (WINAPI *)(HANDLE, DWORD))wapi("midiOutShortMsg");
    auto mlong = [&](const std::vector<uint8_t> &s) {
        MIDIHDR_ h = {};
        h.lpData = (char *)s.data(); h.dwBufferLength = (DWORD)s.size();
        ((UINT (WINAPI *)(HANDLE, MIDIHDR_ *, UINT))wapi("midiOutPrepareHeader"))(mo, &h, sizeof h);
        ((UINT (WINAPI *)(HANDLE, MIDIHDR_ *, UINT))wapi("midiOutLongMsg"))(mo, &h, sizeof h);
        ((UINT (WINAPI *)(HANDLE, MIDIHDR_ *, UINT))wapi("midiOutUnprepareHeader"))(mo, &h, sizeof h);
    };
    auto notes_off = [&] { for (unsigned c = 0; c < 16; c++) mshort(mo, 0xB0 | c | 123 << 8); };
    for (;;) {
        double from, to, sp;
        size_t n_ev;
        {
            tt::SysvScopedLock l(d->lock);
            from = d->pos_ms; to = d->to_ms; sp = d->speed();
            n_ev = d->events.size();
        }
        size_t i = 0;
        /* chase: controller, program and pitch state and SysEx before the start, without notes */
        for (; i < n_ev && d->events[i].ms < from; i++) {
            {
                tt::SysvScopedLock l(d->lock);
                if (d->stop_req) break;
            }
            const MidiEv &e = d->events[i];
            if (e.kind == 0 && (e.msg & 0xF0) != 0x90 && (e.msg & 0xF0) != 0x80 && (e.msg & 0xF0) != 0xA0) mshort(mo, e.msg);
            else if (e.kind == 1) mlong(e.sysex);
        }
        uint64_t t0 = tt_monotonic_100ns();
        bool was_muted;
        {
            tt::SysvScopedLock l(d->lock);
            d->started_at = t0;
            was_muted = d->muted;
        }
        auto now_ms = [&] { return from + (double)(tt_monotonic_100ns() - t0) / 10000.0 * sp; };
        for (; i < n_ev && d->events[i].ms <= to && !tt_process_only_exiter(); ) {
            const MidiEv &e = d->events[i];
            bool send_notes_off = false, send_ev = false;
            uint64_t when = 0;
            {
                tt::SysvScopedLock l(d->lock);
                if (d->stop_req) break;
                if (d->muted != was_muted) {
                    was_muted = d->muted;
                    if (was_muted) send_notes_off = true;
                }
                if (!send_notes_off) {
                    double now = now_ms();
                    if (e.ms > now) {
                        cond_wait_us(&d->cv, &d->lock, (int64_t)(std::min(e.ms - now, 20.0) * 1000.0 / sp) + 1);
                        continue;
                    }
                    if (!d->muted || e.kind != 0 || (e.msg & 0xF0) != 0x90) {
                        when = t0 + (uint64_t)((e.ms - from) / sp * 10000.0);
                        send_ev = true;
                    }
                }
            }
            if (send_notes_off) { notes_off(); continue; }   /* set audio all off: at once */
            if (send_ev) {
                /* stamped with its due time: the timer's wake-up jitter does not reach the output */
                if (e.kind == 0) tt_midi_short_at(mo, e.msg, when);
                else if (e.kind == 1) mlong(e.sysex);
            }
            i++;
        }
        /* wait out the end position (the last notes' time) */
        {
            tt::SysvScopedLock l(d->lock);
            while (!d->stop_req && !tt_process_only_exiter()) {
                double now = now_ms();
                if (now >= to) break;
                cond_wait_us(&d->cv, &d->lock, (int64_t)((to - now) * 1000.0 / sp) + 1);
            }
            if (d->stop_req || !d->repeat || tt_process_only_exiter()) break;
            d->pos_ms = d->from_ms;
        }
    }
}

DWORD WINAPI player(void *arg)
{
    MciIoState *st = (MciIoState *)arg;
    Device *d = st->d;
    tt::UnwindUndo run_undo(d, mci_run_unwind, /*at_end=*/true);
    tt::UnwindUndo io_undo(st, mci_io_unwind, /*at_end=*/true);
    if (d->pcm()) wave_play(st); else midi_play(st);
    {
        tt::SysvScopedLock l(d->lock);
        if (d->out == st->dev) d->out = nullptr;
        if (d->out_event == st->ev) d->out_event = nullptr;
        st->d = nullptr;
    }
    {
        tt::NoStop ns;
        io_undo.end();
        mci_retire_io(st);
    }
    mci_drain_retired_io();
    HWND notify = nullptr;
    UINT nid = 0;
    bool orphan = false;
    {
        tt::SysvScopedLock l(d->lock);
        bool natural = !d->stop_req;
        d->running = false;
        if (natural) {
            d->pos_ms = d->to_ms;
            if (d->notify_pending) { notify = d->notify_hwnd; nid = d->id; d->notify_pending = false; }
            if (d->auto_open) d->zombie = true;   /* auto-opened: closed when it is done (cleaned up by the next command) */
        }
        run_undo.end();
        if (d->waiters > 0) d->waiters--;
        orphan = d->closed && d->waiters == 0;
        pthread_cond_broadcast(&d->cv);
    }
    if (orphan) retire_mci_orphan(d);
    if (notify) post_notify(notify, MCI_NOTIFY_SUCCESSFUL, nid);
    return 0;
}

static DWORD calc_pcm_level(const BYTE *buf, DWORD bytes, const WAVEFORMATEX_ *f)
{
    if (!buf || !bytes || !f || f->wFormatTag != 1) return 0;
    WORD ch = f->nChannels ? f->nChannels : 1;
    if (f->wBitsPerSample == 8) {
        DWORD max_l = 0, max_r = 0;
        for (DWORD i = 0; (DWORD)ch <= bytes && i <= bytes - (DWORD)ch; i += ch) {
            DWORD l = (DWORD)abs((int)buf[i] - 128);
            if (l > max_l) max_l = l;
            if (ch >= 2) {
                DWORD r = (DWORD)abs((int)buf[i + 1] - 128);
                if (r > max_r) max_r = r;
            }
        }
        return ch >= 2 ? ((max_l & 0xFFFFu) | ((max_r & 0xFFFFu) << 16)) : max_l;
    }
    if (f->wBitsPerSample == 16) {
        DWORD max_l = 0, max_r = 0;
        DWORD step = (DWORD)ch * 2u;
        for (DWORD i = 0; step <= bytes && i <= bytes - step; i += step) {
            int16_t s0 = (int16_t)tt_rd16_le(buf + i);
            DWORD l = (DWORD)(s0 == -32768 ? 32767 : abs((int)s0));
            if (l > max_l) max_l = l;
            if (ch >= 2) {
                int16_t s1 = (int16_t)tt_rd16_le(buf + i + 2);
                DWORD r = (DWORD)(s1 == -32768 ? 32767 : abs((int)s1));
                if (r > max_r) max_r = r;
            }
        }
        return ch >= 2 ? ((max_l & 0xFFFFu) | ((max_r & 0xFFFFu) << 16)) : max_l;
    }
    return 0;
}

DWORD WINAPI recorder_thread(void *arg)
{
    MciIoState *st = (MciIoState *)arg;
    Device *d = st->d;
    tt::UnwindUndo run_undo(d, mci_run_unwind, /*at_end=*/true);
    tt::UnwindUndo io_undo(st, mci_io_unwind, /*at_end=*/true);
    const WAVEFORMATEX_ *f = d->wfx();
    HANDLE wi = st->dev, ev = st->ev;
    auto wprep = (HDRFN)wapi("waveInPrepareHeader");
    auto wadd = (HDRFN)wapi("waveInAddBuffer");
    auto wstart = (UINT (WINAPI *)(HANDLE))wapi("waveInStart");
    auto wait = K32(DWORD (WINAPI *)(HANDLE, DWORD), "WaitForSingleObject");
    const DWORD align = (f && f->nBlockAlign) ? f->nBlockAlign : 2;
    const DWORD chunk = std::max<DWORD>((f && f->nAvgBytesPerSec ? f->nAvgBytesPerSec / 10 : 1600) / align, 1) * align;
    BYTE *mem = nullptr;
    { tt::NoStop ns; mem = st->mem = (BYTE *)malloc((size_t)chunk * 3); }
    WAVEHDR_ *hdr = st->hdr;
    uint64_t limit_bytes = 0;
    {
        tt::SysvScopedLock l(d->lock);
        if (d->rec_limit_ms > 0 && f && f->nAvgBytesPerSec)
            limit_bytes = (uint64_t)(d->rec_limit_ms * f->nAvgBytesPerSec / 1000.0);
    }
    if (mem && wprep && wadd && wstart) {
        for (int i = 0; i < 3; i++) {
            hdr[i].lpData = (char *)mem + (size_t)chunk * i;
            hdr[i].dwBufferLength = chunk;
            wprep(wi, &hdr[i], sizeof(hdr[i]));
            wadd(wi, &hdr[i], sizeof(hdr[i]));
        }
        wstart(wi);
        for (;;) {
            bool stop = false;
            { tt::SysvScopedLock l(d->lock); stop = d->stop_req; }
            if (stop) break;
            wait(ev, 50);
            bool hit_limit = false;
            for (int i = 0; i < 3; i++) {
                if (!(hdr[i].dwFlags & 1 /* WHDR_DONE */)) continue;
                DWORD got = hdr[i].dwBytesRecorded;
                if (got) {
                    d->cur_level = calc_pcm_level((const BYTE *)hdr[i].lpData, got, f);
                    tt::SysvScopedLock l(d->lock);
                    size_t old = d->rec_buf.size(), need = 0;
                    if (tt::checked_add<size_t>(old, got, &need) &&
                        tt::try_vec_grow(d->rec_buf, need)) {
                        d->rec_buf.resize(need);
                        memcpy(d->rec_buf.data() + old, hdr[i].lpData, got);
                        d->data_len = d->rec_buf.size();
                    }
                    if (limit_bytes && d->rec_buf.size() >= limit_bytes) { hit_limit = true; break; }
                }
                hdr[i].dwBytesRecorded = 0;
                hdr[i].dwFlags &= ~1u;
                wadd(wi, &hdr[i], sizeof(hdr[i]));
            }
            if (hit_limit) break;
        }
    }
    {
        tt::SysvScopedLock l(d->lock);
        if (d->out == st->dev) d->out = nullptr;
        if (d->out_event == st->ev) d->out_event = nullptr;
        st->d = nullptr;
    }
    {
        tt::NoStop ns;
        io_undo.end();
        mci_retire_io(st);
    }
    mci_drain_retired_io();
    d->cur_level = 0;
    HWND notify = nullptr;
    UINT nid = 0;
    bool orphan = false;
    {
        tt::SysvScopedLock l(d->lock);
        d->out = d->out_event = nullptr;
        d->running = false;
        d->recording = false;
        if (!d->stop_req) {
            if (f && f->nAvgBytesPerSec) d->pos_ms = (double)d->rec_buf.size() * 1000.0 / f->nAvgBytesPerSec;
            if (d->notify_pending) { notify = d->notify_hwnd; nid = d->id; d->notify_pending = false; }
        }
        if (!d->rec_buf.empty()) {
            delete d->src;
            d->src = new (std::nothrow) MemPcmSource(d->rec_buf);
            d->data_len = d->rec_buf.size();
        }
        run_undo.end();
        if (d->waiters > 0) d->waiters--;
        orphan = d->closed && d->waiters == 0;
        pthread_cond_broadcast(&d->cv);
    }
    if (orphan) retire_mci_orphan(d);
    if (notify) post_notify(notify, MCI_NOTIFY_SUCCESSFUL, nid);
    return 0;
}

void retire_mci_waiter_unwind(void *p);
void mci_start_unwind(void *p)
{
    auto *dev = static_cast<Device *>(p);
    if (!dev) return;
    tt::PlainLock pl(dev->lock);
    dev->starting = false;
    if (!dev->thread) {
        if (dev->waiters > 0) dev->waiters--;
        dev->running = false;
        dev->recording = false;
    }
    pthread_cond_broadcast(&dev->cv);
}
void mci_stop_unwind(void *p)
{
    auto *dev = static_cast<Device *>(p);
    if (!dev) return;
    tt::PlainLock l(dev->lock);
    dev->stopping = false;
    pthread_cond_broadcast(&dev->cv);
}
struct MciSlots {
    /* LIFO order: at_end=true entries MUST precede at_end=false entries, all hoisted before UnwindLock(cmd_lock). */
    tt::UnwindUndo wait_u{ nullptr, retire_mci_waiter_unwind, /*at_end=*/true };
    tt::UnwindUndo stop_u{ nullptr, mci_stop_unwind, /*at_end=*/true };
    tt::UnwindUndo start_u{ nullptr, mci_start_unwind, /*at_end=*/true };
    tt::UnwindUndo dev_u{ nullptr, [](void *x) { if (x && !tt_unwind_ending) delete static_cast<Device *>(x); } };
    tt::UnwindUndo str_u{ nullptr, [](void *x) { if (x && !tt_unwind_ending) delete static_cast<str *>(x); } };
    tt::UnwindUndo ids_u{ nullptr, [](void *x) { if (x && !tt_unwind_ending) delete static_cast<std::vector<UINT> *>(x); } };
    [[gnu::always_inline]] MciSlots() = default;
    [[gnu::always_inline]] ~MciSlots() = default;
    MciSlots(const MciSlots &) = delete;
    MciSlots &operator=(const MciSlots &) = delete;
};
template <class T> struct HoldSlot {
    tt::UnwindUndo &u;
    T *p;
    [[gnu::always_inline]] HoldSlot(tt::UnwindUndo &u_, T *p_) : u(u_), p(p_) { u.held(p); __atomic_signal_fence(__ATOMIC_SEQ_CST); }
    [[gnu::always_inline]] ~HoldSlot() { u.held(nullptr); __atomic_signal_fence(__ATOMIC_SEQ_CST); delete p; }
    HoldSlot(const HoldSlot &) = delete;
    HoldSlot &operator=(const HoldSlot &) = delete;
};

MCIERROR start_recorder(Device *d, double limit_ms, MciSlots &slots)
{
    if (tt_process_only_exiter()) return MCIERR_DRIVER_INTERNAL;
    if (!d->wfx()) return MCIERR_WAVE_INPUTSUNSUITABLE;
    HANDLE ev = K32(HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *), "CreateEventW")(nullptr, FALSE, FALSE, nullptr);
    if (!ev) return MCIERR_OUT_OF_MEMORY;
    HANDLE wi = nullptr;
    auto wopen = (UINT (WINAPI *)(HANDLE *, UINT, const void *, DWORD_PTR, DWORD_PTR, DWORD))wapi("waveInOpen");
    if (!wopen || wopen(&wi, 0xFFFFFFFFu /* WAVE_MAPPER */, d->wfx(), (DWORD_PTR)ev, 0, 0x50000 /* CALLBACK_EVENT */)) {
        K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(ev);
        return MCIERR_WAVE_INPUTSUNSUITABLE;
    }
    MciIoState *st = new (std::nothrow) MciIoState();
    if (!st) {
        ((UINT (WINAPI *)(HANDLE))wapi("waveInClose"))(wi);
        K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(ev);
        return MCIERR_OUT_OF_MEMORY;
    }
    st->d = d; st->dev = wi; st->ev = ev; st->kind = 3;
    tt::SysvScopedLock l(d->lock);
    d->out = wi;
    d->out_event = ev;
    d->running = true;
    d->recording = true;
    d->paused = false;
    d->stop_req = false;
    d->rec_limit_ms = limit_ms;
    d->to_ms = limit_ms > 0.0 ? limit_ms : 1e15;
    d->started_at = tt_monotonic_100ns();
    d->play_gen++;
    d->starting = true;
    d->waiters++;   /* pins d while recorder_thread is alive; released at thread exit / mci_run_unwind */
    slots.start_u.held(d);
    pthread_cond_broadcast(&d->cv);
    bool ok = false;
    {
        tt::NoStop ns;
        l.unlock();
        DWORD err;
        HANDLE th = tt_thread_create_native((void *)recorder_thread, st, &err);
        tt_object *th_obj = th ? tt_handle_get(th, TT_OBJ_THREAD) : nullptr;
        tt::SysvScopedLock l2(d->lock);
        d->starting = false;
        if (!th) {
            d->waiters--;
            d->running = false;
            d->recording = false;
            d->out = d->out_event = nullptr;
        } else {
            d->thread = th;
            d->thread_obj = th_obj;
            ok = true;
        }
        slots.start_u.held(nullptr);
        pthread_cond_broadcast(&d->cv);
    }
    if (!ok) {
        delete st;
        ((UINT (WINAPI *)(HANDLE))wapi("waveInClose"))(wi);
        K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(ev);
        return MCIERR_OUT_OF_MEMORY;
    }
    return 0;
}

MCIERROR save_wave_file(Device *d, const str &path)
{
    const WAVEFORMATEX_ *f = d->wfx();
    if (!f || path.empty()) return MCIERR_FILE_NOT_SAVED;
    std::vector<WCHAR> wp = to_w(path);
    if (wp.empty()) return MCIERR_OUT_OF_MEMORY;
    auto cf = K32(HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE), "CreateFileW");
    auto ch = K32(BOOL (WINAPI *)(HANDLE), "CloseHandle");
    if (!cf || !ch) return MCIERR_FILE_NOT_SAVED;
    HANDLE hf = cf(wp.data(), 0x40000000u /* GENERIC_WRITE */, 0, nullptr, 2 /* CREATE_ALWAYS */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return MCIERR_FILE_NOT_SAVED;
    auto write_all = [&](const void *buf, DWORD len) -> bool {
        const BYTE *p = (const BYTE *)buf;
        while (len > 0) {
            DWORD w = 0;
            if (!tt_file_write_host(hf, p, len, &w, nullptr) || w == 0) return false;
            p += w; len -= w;
        }
        return true;
    };
    DWORD fmt_sz = (f->wFormatTag == 1) ? 16u : (DWORD)(18u + f->cbSize);
    if (fmt_sz > (DWORD)d->fmt.size()) fmt_sz = (DWORD)d->fmt.size();
    DWORD pad_sz = fmt_sz & 1u;
    uint64_t pcm_bytes = !d->rec_buf.empty() ? (uint64_t)d->rec_buf.size() : (d->src ? d->data_len : 0u);
    if (pcm_bytes > 0xFFFFFFFFu - (20u + fmt_sz + pad_sz)) { ch(hf); return MCIERR_FILE_NOT_SAVED; } /* RIFF32 wire-format limit */
    DWORD data_sz = (DWORD)pcm_bytes;
    DWORD riff_sz = 4u + 8u + fmt_sz + pad_sz + 8u + data_sz;
    BYTE hdr[20];
    memcpy(hdr, "RIFF", 4); tt_wr32_le(hdr + 4, riff_sz);
    memcpy(hdr + 8, "WAVEfmt ", 8); tt_wr32_le(hdr + 16, fmt_sz);
    BYTE dhdr[8];
    memcpy(dhdr, "data", 4); tt_wr32_le(dhdr + 4, data_sz);
    BYTE pad = 0;
    bool ok = write_all(hdr, 20) && write_all(d->fmt.data(), fmt_sz) &&
              (!pad_sz || write_all(&pad, 1)) && write_all(dhdr, 8);
    bool oom = false;
    if (ok && data_sz > 0) {
        if (!d->rec_buf.empty()) {
            size_t off = 0;
            while (off < data_sz) {
                DWORD chunk = (DWORD)std::min<size_t>(65536u, data_sz - off);
                if (!write_all(d->rec_buf.data() + off, chunk)) { ok = false; break; }
                off += chunk;
            }
        } else if (d->src) {
            d->src->seek(0);
            std::unique_ptr<BYTE[]> buf(new (std::nothrow) BYTE[65536u]);
            if (!buf) { ok = false; oom = true; }
            else {
                DWORD rem = data_sz;
                while (rem > 0) {
                    DWORD want = std::min<DWORD>(65536u, rem);
                    DWORD got = d->src->read(buf.get(), want);
                    if (!got) { ok = false; break; }
                    if (!write_all(buf.get(), got)) { ok = false; break; }
                    rem -= got;
                }
            }
        }
    }
    ch(hf);
    return oom ? MCIERR_OUT_OF_MEMORY : ok ? (MCIERROR)0 : MCIERR_FILE_NOT_SAVED;
}

/* ends playback (the position stays where it got to); a pending play notification is aborted.
 * Drops cmd_lock (via lk) while joining the player/recorder thread so concurrent/re-entrant MCI calls
 * never deadlock on cmd_lock. Caller must keep d alive (d->waiters > 0). Returns false if ExitProcess
 * prevented joining the player thread (caller must not free d). */
bool stop_player(Device *d, MciSlots &slots, bool abort_notify = true, tt::UnwindLock<tt::CallMutex> *lk = nullptr, uint64_t only_gen = 0)
{
    for (;;) {
        HANDLE t = nullptr;
        {
            tt::SysvScopedLock l(d->lock);
            if (only_gen && d->play_gen != only_gen) return true;
            if (d->stopping || d->starting) {
                if (tt_process_only_exiter()) return false;
                l.unlock();
                CmdUnlock u(lk);
                tt::SysvScopedLock l2(d->lock);
                while ((d->stopping || d->starting) && (!only_gen || d->play_gen == only_gen) && !tt_process_only_exiter())
                    tt_cond_wait_look(&d->cv, &d->lock);
                continue;
            }
            if (!d->thread) return true;
            if (d->running && !d->paused) {
                double p = d->pos_ms + (double)(tt_monotonic_100ns() - d->started_at) / 10000.0 * d->speed();
                d->pos_ms = (d->recording && d->rec_limit_ms <= 0.0) ? p : std::min(d->to_ms, p);
            }
            d->stop_req = true;
            if (tt_process_only_exiter()) {
                d->running = false;
                d->recording = false;
                d->stop_req = false;
                HWND nh = (abort_notify && d->notify_pending) ? d->notify_hwnd : nullptr;
                UINT nid = d->id;
                if (nh) d->notify_pending = false;
                l.unlock();
                pthread_cond_broadcast(&d->cv);
                if (nh) { CmdUnlock u(lk); post_notify(nh, MCI_NOTIFY_ABORTED, nid); }
                return false;
            }
            t = d->thread;
            d->stopping = true;
            slots.stop_u.held(d);   /* armed inside d->lock: zero terminate window; keeps d->thread & stop_req intact */
        }
        pthread_cond_broadcast(&d->cv);
        {
            CmdUnlock u(lk);
            K32(DWORD (WINAPI *)(HANDLE, DWORD), "WaitForSingleObject")(t, 0xFFFFFFFF);   /* joined: never freed under it */
        }
        HWND nh = nullptr;
        UINT nid = 0;
        tt_object *t_obj = nullptr;
        {
            tt::SysvScopedLock l(d->lock);
            slots.stop_u.held(nullptr);
            d->thread = nullptr;
            t_obj = d->thread_obj;
            d->thread_obj = nullptr;
            d->stopping = false;
            d->running = false;
            d->recording = false;
            d->stop_req = false;
            if (abort_notify && d->notify_pending) { nh = d->notify_hwnd; nid = d->id; d->notify_pending = false; }
            pthread_cond_broadcast(&d->cv);
        }
        if (t_obj) {
            tt_handle_close_if(t, t_obj);
            tt_object_release(t_obj);
        } else {
            K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(t);
        }
        if (nh) { CmdUnlock u(lk); post_notify(nh, MCI_NOTIFY_ABORTED, nid); continue; }
        return true;
    }
}
MCIERROR start_player(Device *d, MciSlots &slots)
{
    if (tt_process_only_exiter()) return MCIERR_DRIVER_INTERNAL;
    if (MCIERROR r = open_output(d)) return r;
    MciIoState *st = new (std::nothrow) MciIoState();
    if (!st) {
        bool is_pcm = d->pcm();
        HANDLE out = d->out, out_ev = d->out_event;
        d->out = d->out_event = nullptr;
        if (is_pcm) {
            if (out) ((UINT (WINAPI *)(HANDLE))wapi("waveOutClose"))(out);
            if (out_ev) K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(out_ev);
        } else {
            if (out) ((UINT (WINAPI *)(HANDLE))wapi("midiOutClose"))(out);
        }
        return MCIERR_OUT_OF_MEMORY;
    }
    st->d = d; st->dev = d->out; st->ev = d->out_event; st->kind = d->pcm() ? 1 : 2;
    tt::SysvScopedLock l(d->lock);
    d->running = true; d->paused = false; d->stop_req = false;
    d->started_at = tt_monotonic_100ns();
    d->play_gen++;
    d->starting = true;
    d->waiters++;   /* pins d while player thread is alive; released at thread exit / mci_run_unwind */
    slots.start_u.held(d);
    pthread_cond_broadcast(&d->cv);
    bool ok = false;
    bool is_pcm = false;
    HANDLE out = nullptr, out_ev = nullptr;
    {
        tt::NoStop ns;
        l.unlock();
        DWORD err;   /* (native: skips DLL_THREAD_ATTACH/DETACH so FreeLibrary teardown cannot deadlock on loader lock) */
        HANDLE th = tt_thread_create_native((void *)player, st, &err);
        tt_object *th_obj = th ? tt_handle_get(th, TT_OBJ_THREAD) : nullptr;
        tt::SysvScopedLock l2(d->lock);
        d->starting = false;
        if (!th) {
            d->waiters--;
            d->running = false;
            is_pcm = d->pcm();
            out = d->out; out_ev = d->out_event;
            d->out = d->out_event = nullptr;
        } else {
            d->thread = th;
            d->thread_obj = th_obj;
            ok = true;
        }
        slots.start_u.held(nullptr);
        pthread_cond_broadcast(&d->cv);
    }
    if (!ok) {
        delete st;
        if (is_pcm) {
            if (out) ((UINT (WINAPI *)(HANDLE))wapi("waveOutClose"))(out);
            if (out_ev) K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(out_ev);
        } else {
            if (out) ((UINT (WINAPI *)(HANDLE))wapi("midiOutClose"))(out);
        }
        return MCIERR_OUT_OF_MEMORY;
    }
    return 0;
}

void destroy_hwnd(HWND h)
{
    if (!h) return;
#ifdef TT_HAVE_FFMPEG
    { tt::SysvScopedLock l(g_vid_map_lock); g_vid_surfaces.erase(h); }
#endif
    auto dw = api<BOOL (WINAPI *)(HWND), "user32", "DestroyWindow">();
    if (!dw || !dw(h)) {
        if (auto pm = api<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "PostMessageW">())
            pm(h, 0x0010 /* WM_CLOSE */, 0, 0);
    }
}
void destroy_video_hwnds(HWND vh, HWND ch, tt::UnwindLock<tt::CallMutex> *lk)
{
    if (!vh && !ch) return;
    CmdUnlock u(lk);
    destroy_hwnd(ch);
    destroy_hwnd(vh);
}
/* closes a device; a thread waiting in "play ... wait" or stop_player frees it when it wakes */
void destroy(Device *d, MciSlots &slots, tt::UnwindLock<tt::CallMutex> *lk = nullptr)
{
    devices.erase(std::remove(devices.begin(), devices.end(), d), devices.end());
    {
        tt::SysvScopedLock l(d->lock);
        if (d->closed) return;
        d->closed = true;
        d->waiters++;
        slots.wait_u.held(d);
        pthread_cond_broadcast(&d->cv);
    }
    bool joined = stop_player(d, slots, true, lk);
    HWND vh = d->video_hwnd, ch = d->child_hwnd;
    d->video_hwnd = d->ext_hwnd = d->child_hwnd = nullptr;
    bool has_waiters = false;
    {
        tt::SysvScopedLock l(d->lock);
        slots.wait_u.held(nullptr);
        d->waiters--;
        has_waiters = d->waiters != 0;
    }
    if (has_waiters || !joined) {
        destroy_video_hwnds(vh, ch, lk);
        return;
    }
    delete d;
    destroy_video_hwnds(vh, ch, lk);
}
pthread_mutex_t orphan_lock = PTHREAD_MUTEX_INITIALIZER;
Device *closed_orphans = nullptr;
struct PendingHwnd { HWND h; PendingHwnd *next; };
PendingHwnd *pending_orphan_hwnds = nullptr;
void drain_closed_orphans(void);
TT_RETIRE_DRAIN_HOOK(g_mci_orphan_drain_hook, drain_closed_orphans)
void retire_mci_orphan(Device *dev)
{
    if (!dev) return;
    {
        tt::PlainLock ol(orphan_lock);
        dev->next_orphan = closed_orphans;
        __atomic_store_n(&closed_orphans, dev, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_mci_orphan_drain_hook);
}
void retire_mci_waiter_unwind(void *p)
{
    Device *dev = (Device *)p;
    if (!dev) return;
    bool orphan = false;
    {
        tt::PlainLock l(dev->lock);
        dev->waiters--;
        orphan = dev->closed && dev->waiters == 0;
    }
    if (orphan) retire_mci_orphan(dev);
}
static void repush_closed_orphans(void *p)
{
    auto *rem = static_cast<Device *>(p);
    if (!rem) return;
    Device *tail = rem;
    while (tail->next_orphan) tail = tail->next_orphan;
    {
        tt::PlainLock ol(orphan_lock);
        tail->next_orphan = closed_orphans;
        __atomic_store_n(&closed_orphans, rem, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_mci_orphan_drain_hook);
}
void drain_closed_orphans(void)
{
    if (__builtin_expect(!__atomic_load_n(&closed_orphans, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_mci_orphan_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_closed_orphans, /*at_end=*/true);
    Device *orphans = nullptr;
    {
        tt::SysvScopedLock ol(orphan_lock);
        orphans = closed_orphans;
        __atomic_store_n(&closed_orphans, (Device *)nullptr, __ATOMIC_RELEASE);
        repush.held(orphans);
    }
    while (orphans) {
        Device *d = orphans;
        if (HANDLE th = d->thread) {
            tt_object *th_obj = d->thread_obj;
            d->thread = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (th_obj) tt_handle_close_if(th, th_obj);
        }
        if (tt_object *th_obj = d->thread_obj) {
            d->thread_obj = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_object_release(th_obj);
        }
        /* TT_RETIRE_DRAIN_HOOK must stay 100% host-only: never invoke user32!DestroyWindow here. */
        HWND *hslots[2] = { &d->child_hwnd, &d->video_hwnd };
        for (HWND *hp : hslots) {
            HWND h = *hp;
            if (!h) continue;
            *hp = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
#ifdef TT_HAVE_FFMPEG
            { tt::SysvScopedLock l(g_vid_map_lock); g_vid_surfaces.erase(h); }
#endif
            if (auto *ph = new (std::nothrow) PendingHwnd{ h, nullptr }) {
                tt::SysvScopedLock ol(orphan_lock);
                ph->next = pending_orphan_hwnds;
                __atomic_store_n(&pending_orphan_hwnds, ph, __ATOMIC_RELEASE);
            }
        }
        d->ext_hwnd = nullptr;
        {
            tt::NoStop ns;
            orphans = d->next_orphan;
            d->next_orphan = nullptr;
            repush.held(orphans);
        }
        delete d;
    }
    repush.end();
}
void drain_closed_orphans_lk(tt::UnwindLock<tt::CallMutex> *lk)
{
    if (__builtin_expect(__atomic_load_n(&retired_io_states, __ATOMIC_ACQUIRE) != nullptr, 0)) {
        CmdUnlock u(lk);
        mci_drain_retired_io_slow();
    }
    if (__builtin_expect(__atomic_load_n(&closed_orphans, __ATOMIC_ACQUIRE) != nullptr, 0)) {
        CmdUnlock u(lk);
        drain_closed_orphans();
    }
    if (__builtin_expect(!__atomic_load_n(&pending_orphan_hwnds, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
    for (;;) {
        PendingHwnd *ph = nullptr;
        {
            tt::SysvScopedLock ol(orphan_lock);
            ph = pending_orphan_hwnds;
            if (ph) __atomic_store_n(&pending_orphan_hwnds, ph->next, __ATOMIC_RELEASE);
        }
        if (!ph) break;
        HWND h = ph->h;
        delete ph;
        destroy_video_hwnds(h, nullptr, lk);
    }
}
Device *by_id(UINT id) { for (auto *d : devices) if (d->id == id) return d; return nullptr; }
Device *by_alias(const str &a) { for (auto *d : devices) if (ieq(d->alias, a)) return d; return nullptr; }
/* auto-opened devices whose playback ended, plus closed devices whose last waiter was terminated */
void reap(MciSlots &slots, tt::UnwindLock<tt::CallMutex> *lk = nullptr)
{
    drain_closed_orphans_lk(lk);
    for (;;) {
        Device *hit = nullptr;
        for (auto *d : devices) { tt::SysvScopedLock l(d->lock); if (d->zombie && !d->waiters) { hit = d; break; } }
        if (!hit) break;
        destroy(hit, slots, lk);
    }
}
/* Stops a device's player/recorder thread with cmd_lock released while pinning d via waiters,
 * then re-validates d by id. Returns false if the device was closed concurrently. */
bool stop_player_cmd(Device *&d, UINT id, bool abort_notify, MciSlots &slots, tt::UnwindLock<tt::CallMutex> *lk, uint64_t only_gen = 0)
{
    {
        tt::SysvScopedLock l(d->lock);
        if ((only_gen && d->play_gen != only_gen) || (!d->thread && !d->stopping && !d->starting)) return true;
        d->waiters++;
        slots.wait_u.held(d);
    }
    stop_player(d, slots, abort_notify, lk, only_gen);
    bool is_closed, last_waiter;
    {
        tt::SysvScopedLock l(d->lock);
        slots.wait_u.held(nullptr);
        d->waiters--;
        is_closed = d->closed;
        last_waiter = (d->waiters == 0);
    }
    if (is_closed) {
        if (last_waiter) {
            HWND vh = d->video_hwnd, ch = d->child_hwnd;
            d->video_hwnd = d->ext_hwnd = d->child_hwnd = nullptr;
            delete d;
            destroy_video_hwnds(vh, ch, lk);
        }
        d = nullptr;
        return false;
    }
    d = by_id(id);
    return d != nullptr;
}

/* ------------------------------------------------------------------ time formats */
bool valid_format(Device *d, DWORD f)
{
    if (f == MCI_FORMAT_MILLISECONDS) return true;
    if (d->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO) return f == MCI_FORMAT_BYTES || f == MCI_FORMAT_SAMPLES;
    if (d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO) return f == MCI_FORMAT_FRAMES;
    if (d->devtype == MCI_DEVTYPE_SEQUENCER) return f == MCI_SEQ_FORMAT_SONGPTR;
    return false;
}
double to_ms(Device *d, DWORD v)
{
    const WAVEFORMATEX_ *f = d->wfx();
    switch (d->time_format) {
    case MCI_FORMAT_FRAMES: { double fps = d->video_fps > 0 ? d->video_fps : 30.0; return (double)v * 1000.0 / fps; }
    case MCI_FORMAT_BYTES: return f && f->nAvgBytesPerSec ? (double)v * 1000.0 / f->nAvgBytesPerSec : 0;
    case MCI_FORMAT_SAMPLES: return f && f->nSamplesPerSec ? (double)v * 1000.0 / f->nSamplesPerSec : 0;
    case MCI_SEQ_FORMAT_SONGPTR: return (double)v * (d->tempo / 4.0) / 1000.0;   /* sixteenth notes at the first tempo */
    default: return v;
    }
}
DWORD from_ms(Device *d, double ms)
{
    const WAVEFORMATEX_ *f = d->wfx();
    switch (d->time_format) {
    case MCI_FORMAT_FRAMES: { double fps = d->video_fps > 0 ? d->video_fps : 30.0; return (DWORD)(ms * fps / 1000.0 + 0.5); }
    case MCI_FORMAT_BYTES: { DWORD b = f ? (DWORD)(ms * f->nAvgBytesPerSec / 1000.0 + 0.5) : 0; return f && f->nBlockAlign ? b - b % f->nBlockAlign : b; }
    case MCI_FORMAT_SAMPLES: return f ? (DWORD)(ms * f->nSamplesPerSec / 1000.0 + 0.5) : 0;
    case MCI_SEQ_FORMAT_SONGPTR: return (DWORD)(ms * 1000.0 / (d->tempo / 4.0) + 0.5);
    default: return (DWORD)(ms + 0.5);
    }
}

/* ------------------------------------------------------------------ the commands (binary form; strings are UTF-8) */
struct Ctx {
    bool wide;                   /* string buffers in the parameter blocks are WCHAR */
    str *ret = nullptr;          /* mciSendString: the textual result instead of the parameter block's buffer */
    tt::UnwindLock<tt::CallMutex> *lk = nullptr; /* cmd_lock, released while "play ... wait" waits or during window calls */
    MciSlots *slots = nullptr;   /* hoisted off-lock UnwindUndo slots */
};

/* where a notification goes, and what pending one it replaces */
void notify_done(Device *d, DWORD flags, DWORD_PTR param, MCIERROR r)
{
    if (r || !(flags & MCI_NOTIFY) || !param) return;
    DWORD_PTR cb = 0;
    tt_guest_read(&cb, &((const GENERIC_PARMS *)param)->dwCallback, sizeof cb);
    HWND h = (HWND)cb;
    if (d) {
        tt::SysvScopedLock l(d->lock);
        if (d->notify_pending) { post_notify(d->notify_hwnd, MCI_NOTIFY_SUPERSEDED, d->id); d->notify_pending = false; }
    }
    post_notify(h, MCI_NOTIFY_SUCCESSFUL, d ? d->id : 0);
}

MCIERROR do_open(DWORD flags, OPEN_PARMS *p, const str &type_in, const str &elem, const str &alias_in, Device **out, MciSlots &slots, tt::UnwindLock<tt::CallMutex> *lk = nullptr)
{
    if (flags & MCI_OPEN_SHAREABLE) {
        if (type_in.empty() || ieq(type_in, "waveaudio") || ieq(type_in, "sequencer") || ieq(type_in, "mpegvideo") || ieq(type_in, "avivideo"))
            if (!ieq(type_in, "cdaudio")) return MCIERR_UNSUPPORTED_FUNCTION;   /* file devices cannot be shared (Windows) */
    }
    if (!(flags & MCI_OPEN_TYPE) && !(flags & MCI_OPEN_ELEMENT)) return MCIERR_MISSING_PARAMETER;
    Device *d = nullptr;
    bool is_cd = false, had_element = false;
    {
        str type = type_in, element = elem, alias = alias_in;
        if (type.empty()) {
            size_t bang = element.find('!');
            if (bang != str::npos && bang > 0) { type = element.substr(0, bang); element = element.substr(bang + 1); }
            else if (type_by_name(element) && !(flags & MCI_OPEN_TYPE)) { type = element; element.clear(); }
            else {
                const char *t = type_by_ext(ext_of(element));
                if (!t) return ext_of(element).empty() ? MCIERR_INVALID_DEVICE_NAME : MCIERR_EXTENSION_NOT_FOUND;   /* no extension: a device name */
                type = t;
            }
        }
        if (!element.empty() && element[0] == '!') element = element.substr(1);
        const TypeInfo *ti = type_by_name(type);
        if (!ti) return element.empty() ? MCIERR_INVALID_DEVICE_NAME : MCIERR_FILE_NOT_FOUND;   /* "nosuchdevice!file": the name reaches mciwave */
        if (ti->devtype == MCI_DEVTYPE_CD_AUDIO) {
            is_cd = true;
        } else {
            if (!ti->driver) return MCIERR_INVALID_DEVICE_NAME;
            bool is_new = ieq(element, "new") || ((flags & MCI_OPEN_ELEMENT) && element.empty() && ti->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO);
            if (is_new && ti->devtype != MCI_DEVTYPE_WAVEFORM_AUDIO) return MCIERR_FILE_NOT_FOUND;
            if (alias.empty()) alias = !element.empty() && !is_new ? element : is_new ? str() : type;
            if (alias.empty()) return MCIERR_NEW_REQUIRES_ALIAS;
            if (by_alias(alias)) return !element.empty() && !(flags & MCI_OPEN_ALIAS) ? MCIERR_DEVICE_OPEN : MCIERR_DUPLICATE_ALIAS;
            d = new (std::nothrow) Device();
            if (!d) return MCIERR_OUT_OF_MEMORY;
            d->type = ti->name; d->devtype = ti->devtype; d->alias = alias; d->is_new = is_new;
            if (ieq(d->type, "avivideo")) d->time_format = MCI_FORMAT_FRAMES;
            d->element = is_new ? str() : element;
            had_element = !element.empty();
            MCIERROR r = 0;
            if (!d->element.empty()) {
                if (d->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO) r = load_wave(d);
                else if (d->devtype == MCI_DEVTYPE_SEQUENCER) r = load_midi(d);
                else r = load_media(d);
            } else if (is_new) {
                WAVEFORMATEX_ f = { 1, 1, 11025, 11025, 1, 8, 0 };   /* mciwave's default recording format */
                if (!tt::try_vec_grow(d->fmt, sizeof f)) r = MCIERR_OUT_OF_MEMORY;
                else d->fmt.assign((BYTE *)&f, (BYTE *)&f + sizeof f);
            }
            if (r) { delete d; return r; }
        }
    }
    if (is_cd) {
        if (p) tt_guest_touch(&p->wDeviceID, sizeof p->wDeviceID);   /* Win11 (sweep121): read-only block faults */
        return MCIERR_CANNOT_LOAD_DRIVER;   /* no CD-ROM drive */
    }
    slots.dev_u.held(d);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (p) tt_guest_touch(&p->wDeviceID, sizeof p->wDeviceID);   /* a parameter block that cannot take the ID raises its exception here, before there is a window */
    if (d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO && d->video_w > 0 && d->video_h > 0) {
        const bool is_mpeg = ieq(d->type, "mpegvideo");
        const auto *dp = (const DGV_OPEN_PARMS *)p;
        DWORD style = is_mpeg ? 0x06CE0000u : 0x00CF0000u;
        if (dp && (flags & MCI_DGV_OPEN_WS)) tt_guest_read(&style, &dp->dwStyle, sizeof style);
        HWND parent = nullptr;
        if (dp && (flags & MCI_DGV_OPEN_PARENT)) tt_guest_read(&parent, &dp->hWndParent, sizeof parent);
        RECT rc = { 0, 0, d->video_w, d->video_h };
        RECT client_rc = rc;
        static const WCHAR kEmpty[] = { 0 };
        HWND vh = nullptr;
        {
            CmdUnlock u(lk);
#ifdef TT_HAVE_FFMPEG
            const WCHAR *cls = ensure_mci_video_class();
#else
            static const WCHAR kCls[] = { 'S', 'T', 'A', 'T', 'I', 'C', 0 };
            const WCHAR *cls = kCls;
#endif
            if (auto adj = api<BOOL (WINAPI *)(RECT *, DWORD, BOOL, DWORD), "user32", "AdjustWindowRectEx">())
                adj(&rc, (is_mpeg && !(flags & MCI_DGV_OPEN_WS)) ? 0x00CF0000u /* WS_OVERLAPPEDWINDOW: matches Windows mciqtz32 */ : style, FALSE, 0);
            int w = rc.right - rc.left, h = rc.bottom - rc.top;
            if (is_mpeg && !(style & 0x40000000u)) {
                if (auto gsm = api<int (WINAPI *)(int), "user32", "GetSystemMetrics">()) {
                    int cxmin = gsm(28 /* SM_CXMIN */);
                    if (w < cxmin) w = cxmin;
                }
            }
            if (auto cw = api<HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HANDLE, void *), "user32", "CreateWindowExW">())
                vh = cw(0, cls, kEmpty, style, 0, 0, w, h, parent, nullptr, nullptr, nullptr);
            if (vh) {
                if (auto gcr = api<BOOL (WINAPI *)(HWND, RECT *), "user32", "GetClientRect">()) gcr(vh, &client_rc);
#ifdef TT_HAVE_FFMPEG
                if (d->video_surf) bind_video_surface(vh, d->video_surf);
#endif
            }
        }
        if (by_alias(d->alias)) {
            destroy_video_hwnds(vh, nullptr, lk);
            slots.dev_u.held(nullptr);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            delete d;
            return had_element && !(flags & MCI_OPEN_ALIAS) ? MCIERR_DEVICE_OPEN : MCIERR_DUPLICATE_ALIAS;
        }
        d->video_hwnd = vh;
        d->src_rc = { 0, 0, d->video_w, d->video_h };
        if (is_mpeg) {
            d->has_dest_rc = true;
            d->dest_rc = (style & (0x80000000u | 0x40000000u)) ? d->src_rc : client_rc;
        } else {
            d->dest_rc = d->src_rc;
        }
#ifdef TT_HAVE_FFMPEG
        if (d->video_surf) {
            tt::SysvScopedLock sl(d->video_surf->mu);
            d->video_surf->src_rc = d->src_rc;
            d->video_surf->dest_rc = d->dest_rc;
            d->video_surf->is_child = false;
        }
#endif
    }
    if (!tt::try_vec_grow(devices, devices.size() + 1u)) {
        if (d->video_hwnd) destroy_video_hwnds(d->video_hwnd, nullptr, lk);
        slots.dev_u.held(nullptr);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        delete d;
        return MCIERR_OUT_OF_MEMORY;
    }
    UINT id = 1;
    while (by_id(id)) id++;
    d->id = id;
    if (p) tt_guest_write(&p->wDeviceID, &id, sizeof id);   /* before the device exists for others: the write may fault */
    slots.dev_u.held(nullptr);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    devices.push_back(d);
    if (out) *out = d;
    return 0;
}

MCIERROR command(UINT id, UINT msg, DWORD flags, DWORD_PTR param, Ctx &cx);

MCIERROR do_sysinfo(UINT id, DWORD flags, SYSINFO_PARMS *p, Ctx &cx)
{
    if (!p) return MCIERR_NULL_PARAMETER_BLOCK;
    SYSINFO_PARMS sp{};
    tt_guest_read(&sp, p, sizeof sp);
    UINT want = id == MCI_ALL_DEVICE_ID ? 0 : sp.wDeviceType;   /* 0: all types */
    if (id != MCI_ALL_DEVICE_ID && id) return MCIERR_INVALID_DEVICE_NAME;
    auto installed = [&](UINT dt) { unsigned n = 0; for (auto &t : types) if (t.driver && (!dt || (t.devtype == dt && devtype_name(dt) && !strcmp(devtype_name(dt), t.name)))) n++; return n; };
    if ((flags & MCI_SYSINFO_QUANTITY) && !cx.ret) {
        unsigned n = 0;
        if (flags & MCI_SYSINFO_OPEN) { for (auto *d : devices) if (!d->zombie && (!want || d->devtype == want)) n++; }
        else n = installed(want);
        if (!sp.lpstrReturn || sp.dwRetSize < sizeof(DWORD)) return MCIERR_PARAM_OVERFLOW;
        DWORD nv = n;
        tt_guest_write(sp.lpstrReturn, &nv, sizeof nv);
        return 0;
    }
    str *result = new (std::nothrow) str();
    if (!result) return MCIERR_OUT_OF_MEMORY;
    HoldSlot<str> res_hold(cx.slots->str_u, result);
    if (flags & MCI_SYSINFO_QUANTITY) {
        unsigned n = 0;
        if (flags & MCI_SYSINFO_OPEN) { for (auto *d : devices) if (!d->zombie && (!want || d->devtype == want)) n++; }
        else n = installed(want);
        char nbuf[32];
        snprintf(nbuf, sizeof nbuf, "%u", n);
        *result = nbuf;
    } else if (flags & MCI_SYSINFO_NAME) {
        if (flags & MCI_SYSINFO_OPEN) {
            unsigned n = 0; Device *hit = nullptr;
            for (auto *d : devices) if (!d->zombie && (!want || d->devtype == want) && ++n == sp.dwNumber) { hit = d; break; }
            if (!hit) return MCIERR_OUTOFRANGE;
            if (!tt::try_str_reserve(*result, hit->alias.size())) return MCIERR_OUT_OF_MEMORY;
            result->assign(hit->alias);
        } else {
            unsigned n = 0; const char *hit = nullptr;
            for (auto &t : types) if (t.driver && (!want || t.devtype == want) && ++n == sp.dwNumber) { hit = t.name; break; }
            if (!hit) return MCIERR_OUTOFRANGE;
            size_t hlen = strlen(hit);
            if (!tt::try_str_reserve(*result, hlen)) return MCIERR_OUT_OF_MEMORY;
            result->assign(hit, hlen);
        }
    } else if (flags & MCI_SYSINFO_INSTALLNAME) {
        if (id == MCI_ALL_DEVICE_ID) return MCIERR_CANNOT_USE_ALL;
        return MCIERR_INVALID_DEVICE_NAME;
    } else return MCIERR_MISSING_PARAMETER;
    if (cx.ret) { *cx.ret = std::move(*result); return 0; }
    bool fault = false;
    while (!put_str(*result, sp.lpstrReturn, sp.dwRetSize, cx.wide, &fault)) {
        if (!fault) return MCIERR_PARAM_OVERFLOW;
        tt_raise_guest_fault(true);
    }
    return 0;
}

MCIERROR command(UINT id, UINT msg, DWORD flags, DWORD_PTR param, Ctx &cx)
{
    reap(*cx.slots, cx.lk);
    if (msg == MCI_SYSINFO) {
        MCIERROR r = do_sysinfo(id, flags, (SYSINFO_PARMS *)param, cx);
        if (!r && (flags & MCI_NOTIFY) && param) {
            DWORD_PTR cb = 0;
            tt_guest_read(&cb, &((const GENERIC_PARMS *)param)->dwCallback, sizeof cb);
            post_notify((HWND)cb, MCI_NOTIFY_SUCCESSFUL, id);
        }
        return r;
    }
    if (msg == MCI_SOUND) {
        const SOUND_PARMS *sp = (const SOUND_PARMS *)param;
        HWND cb = nullptr;
        if ((flags & MCI_NOTIFY) && sp) {
            DWORD_PTR raw_cb = 0;
            tt_guest_read(&raw_cb, &sp->dwCallback, sizeof raw_cb);
            cb = (HWND)raw_cb;
        }
        const void *sn = nullptr;
        if (sp && (flags & MCI_SOUND_NAME))
            tt_guest_read(&sn, &sp->lpstrSoundName, sizeof sn);
        str sname = "SystemDefault";
        if (sn) {
            bool oom = false;
            while (!peek_guest_str_u8(sn, cx.wide, sname, &oom)) {
                if (oom) return MCIERR_OUT_OF_MEMORY;
                str().swap(sname);
                raise_guest_fault_at(false, sn);
            }
        }
        std::vector<WCHAR> name = to_w(sname);
        if (!name.empty()) {
            CmdUnlock u(cx.lk);
            api<BOOL (WINAPI *)(const WCHAR *, HMODULE, DWORD), "winmm", "PlaySoundW">()(name.data(), nullptr, 0x10000 /* SND_ALIAS */ | (flags & MCI_WAIT ? 0 : 1 /* SND_ASYNC */));
        }
        if ((flags & MCI_NOTIFY) && param) post_notify(cb, MCI_NOTIFY_SUCCESSFUL, 0);
        return 0;
    }
    if (id == MCI_ALL_DEVICE_ID) {
        if (msg != MCI_CLOSE && msg != MCI_STOP && msg != MCI_PAUSE && msg != MCI_RESUME && msg != MCI_PLAY) return MCIERR_CANNOT_USE_ALL;
        auto *ids_v = new (std::nothrow) std::vector<UINT>();
        if (!ids_v) return MCIERR_OUT_OF_MEMORY;
        HoldSlot<std::vector<UINT>> ids_hold(cx.slots->ids_u, ids_v);
        if (!tt::try_vec_grow(*ids_v, devices.size())) return MCIERR_OUT_OF_MEMORY;
        for (auto *d : devices) ids_v->push_back(d->id);
        MCIERROR first = 0; bool differ = false;
        for (size_t i = 0; i < ids_v->size(); i++) {
            MCIERROR r = command((*ids_v)[i], msg, flags & ~MCI_NOTIFY, param, cx);
            if (i == 0) first = r; else if (r != first) differ = true;
        }
        if (differ) return MCIERR_MULTIPLE;
        if (!first && (flags & MCI_NOTIFY) && param && !ids_v->empty()) {
            DWORD_PTR cb = 0;
            tt_guest_read(&cb, &((const GENERIC_PARMS *)param)->dwCallback, sizeof cb);
            post_notify((HWND)cb, MCI_NOTIFY_SUCCESSFUL, MCI_ALL_DEVICE_ID);
        }
        return first;
    }
    Device *d = by_id(id);
    if (!d) return MCIERR_INVALID_DEVICE_ID;
    MCIERROR r = 0;
    const bool needs_media = !d->is_new && d->element.empty() && d->devtype != MCI_DEVTYPE_WAVEFORM_AUDIO;
    switch (msg) {
    case MCI_CLOSE: {
        destroy(d, *cx.slots, cx.lk);
        if ((flags & MCI_NOTIFY) && param) {
            DWORD_PTR cb = 0;
            tt_guest_read(&cb, &((const GENERIC_PARMS *)param)->dwCallback, sizeof cb);
            post_notify((HWND)cb, MCI_NOTIFY_SUCCESSFUL, id);
        }
        return 0;
    }
    case MCI_PLAY: {
        PLAY_PARMS *p = (PLAY_PARMS *)param;
        if (d->element.empty() && !d->is_new) return MCIERR_UNSUPPORTED_FUNCTION;   /* a device without a file */
        if (d->pcm() && !d->src) {   /* a "new" recording device with nothing recorded: nothing to play */
            if ((flags & MCI_NOTIFY) && p) {
                DWORD_PTR cb = 0;
                tt_guest_read(&cb, &p->dwCallback, sizeof cb);
                post_notify((HWND)cb, MCI_NOTIFY_SUCCESSFUL, id);
            }
            return 0;
        }
        double len = d->length(), from = d->position(), to = len;
        if (flags & MCI_FROM) { DWORD dwFrom = 0; tt_guest_read(&dwFrom, &p->dwFrom, sizeof dwFrom); from = to_ms(d, dwFrom); if (from > len + 0.5) return MCIERR_OUTOFRANGE; }
        if (flags & MCI_TO) { DWORD dwTo = 0; tt_guest_read(&dwTo, &p->dwTo, sizeof dwTo); to = to_ms(d, dwTo); if (to > len + 0.5) return MCIERR_OUTOFRANGE; }
        if (to < from) return MCIERR_OUTOFRANGE;
        if (from >= len && !(flags & MCI_FROM)) from = 0;   /* at the end: a new play starts over (Windows) */
        HWND notify = nullptr;
        if ((flags & MCI_NOTIFY) && p) {
            DWORD_PTR cb = 0;
            tt_guest_read(&cb, &p->dwCallback, sizeof cb);   /* read without d->lock */
            notify = (HWND)cb;
        }
        /* Bump play_gen before dropping cmd_lock so any MCI_WAIT waiter sees superseded immediately. */
        { tt::SysvScopedLock l(d->lock); d->play_gen++; pthread_cond_broadcast(&d->cv); }
        if (!stop_player_cmd(d, id, true, *cx.slots, cx.lk)) return MCIERR_INVALID_DEVICE_ID;
        {
            tt::SysvScopedLock l(d->lock);
            d->pos_ms = d->from_ms = from; d->to_ms = to;
            d->repeat = flags & MCI_DGV_PLAY_REPEAT && d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO;
            if ((flags & MCI_NOTIFY) && p) { d->notify_hwnd = notify; d->notify_pending = true; }
        }
        if (MCIERROR r2 = start_player(d, *cx.slots)) {
            tt::SysvScopedLock l(d->lock);
            d->notify_pending = false;
            return r2;
        }
        uint64_t gen;
        { tt::SysvScopedLock l(d->lock); gen = d->play_gen; }
        if (d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO) {
            HWND show_h = d->ext_hwnd ? d->ext_hwnd : d->video_hwnd;
            d->video_shown = true;
            if (show_h) {
                {
                    CmdUnlock u(cx.lk);
                    if (auto sw = api<BOOL (WINAPI *)(HWND, int), "user32", "ShowWindow">()) sw(show_h, 5 /* SW_SHOW */);
                }
                d = by_id(id);
                if (!d) return 0;
            }
        }
        if (flags & MCI_WAIT) {
            /* the wait holds no lock: other threads' MCI calls (stop/close of this device too) go on
             * (bug: cmd_lock was held for the whole play, blocking every other MCI call) */
            {
                tt::SysvScopedLock l(d->lock);
                if (d->play_gen != gen) return 0;   /* superseded while showing video window */
                d->waiters++;
                cx.slots->wait_u.held(d);
            }
            {
                CmdUnlock u(cx.lk);
                tt::SysvScopedLock l(d->lock);
                while (!d->closed && d->play_gen == gen && d->running && !tt_process_only_exiter())
                    tt_cond_wait_look(&d->cv, &d->lock);
            }
            bool is_closed, last_waiter, superseded;
            {
                tt::SysvScopedLock l(d->lock);
                cx.slots->wait_u.held(nullptr);
                d->waiters--;
                is_closed = d->closed;
                last_waiter = (d->waiters == 0);
                superseded = (d->play_gen != gen);
            }
            if (is_closed) {
                if (last_waiter) {
                    HWND vh = d->video_hwnd, ch = d->child_hwnd;
                    d->video_hwnd = d->ext_hwnd = d->child_hwnd = nullptr;
                    delete d;
                    destroy_video_hwnds(vh, ch, cx.lk);
                }
                return 0;
            }   /* closed meanwhile by another thread */
            if (superseded) return 0;   /* superseded by another play: that one keeps playing (bug: the waiter stopped it) */
            bool z, paused;
            { tt::SysvScopedLock l(d->lock); z = d->zombie; paused = d->paused; }
            if (!paused) {
                if (!stop_player_cmd(d, id, false, *cx.slots, cx.lk, gen)) return 0;
                { tt::SysvScopedLock l(d->lock); if (d->play_gen != gen) return 0; z = d->zombie; }
            }
            if (z) destroy(d, *cx.slots, cx.lk);
        }
        return 0;
    }
    case MCI_STOP:
    case MCI_PAUSE:
        if (needs_media) return MCIERR_UNSUPPORTED_FUNCTION;
        if (msg == MCI_PAUSE) {
            bool was = false;
            { tt::SysvScopedLock l(d->lock); was = d->running; }
            if (was) {
                if (!stop_player_cmd(d, id, false, *cx.slots, cx.lk)) return MCIERR_INVALID_DEVICE_ID;
                tt::SysvScopedLock l(d->lock);
                d->paused = true;
            }
        } else {
            if (!stop_player_cmd(d, id, true, *cx.slots, cx.lk)) return 0;
            { tt::SysvScopedLock l(d->lock); d->paused = false; }
            if (d->auto_open) { destroy(d, *cx.slots, cx.lk); return 0; }
        }
        break;
    case MCI_RESUME: {
        if (needs_media) return MCIERR_UNSUPPORTED_FUNCTION;
        bool p;
        { tt::SysvScopedLock l(d->lock); p = d->paused; }
        if (p) if (MCIERROR r2 = start_player(d, *cx.slots)) return r2;
        break;
    }
    case MCI_SEEK: {
        if (needs_media) return MCIERR_UNSUPPORTED_FUNCTION;
        SEEK_PARMS *p = (SEEK_PARMS *)param;
        int n = !!(flags & MCI_SEEK_TO_START) + !!(flags & MCI_SEEK_TO_END) + !!(flags & MCI_TO);
        if (n > 1) return MCIERR_FLAGS_NOT_COMPATIBLE;
        if (!n) return MCIERR_MISSING_PARAMETER;
        double len = d->length(), to = flags & MCI_SEEK_TO_END ? len : 0;
        if (flags & MCI_TO) { DWORD dwTo = 0; tt_guest_read(&dwTo, &p->dwTo, sizeof dwTo); to = to_ms(d, dwTo); if (to > len + 0.5) return MCIERR_OUTOFRANGE; }
        if (!stop_player_cmd(d, id, true, *cx.slots, cx.lk)) return MCIERR_INVALID_DEVICE_ID;
        {
            tt::SysvScopedLock l(d->lock);
            d->pos_ms = to; d->paused = false;
        }
#ifdef TT_HAVE_FFMPEG
        if (d->vdec && d->video_surf) {
            d->vdec->decode_at(to);
            HWND target = d->child_hwnd ? d->child_hwnd : (d->ext_hwnd ? d->ext_hwnd : d->video_hwnd);
            auto surf = d->video_surf;
            if (target) {
                { CmdUnlock u(cx.lk); blit_video_hwnd(target, surf); }
                d = by_id(id);
                if (!d) return MCIERR_INVALID_DEVICE_ID;
            }
        }
#endif
        break;
    }
    case MCI_CUE:
        if (needs_media) return MCIERR_UNSUPPORTED_FUNCTION;
        break;
    case MCI_RECORD: {
        if (d->devtype != MCI_DEVTYPE_WAVEFORM_AUDIO) return MCIERR_UNSUPPORTED_FUNCTION;
        if (!api<UINT (WINAPI *)(void), "winmm", "waveInGetNumDevs">()()) return MCIERR_WAVE_INPUTSUNSUITABLE;
        const RECORD_PARMS *p = (const RECORD_PARMS *)param;
        if (!p && (flags & (MCI_FROM | MCI_TO))) return MCIERR_NULL_PARAMETER_BLOCK;
        double limit_ms = 0;
        if (flags & MCI_TO) { DWORD dwTo = 0; tt_guest_read(&dwTo, &p->dwTo, sizeof dwTo); limit_ms = to_ms(d, dwTo); }
        HWND rec_cb = nullptr;
        if ((flags & MCI_NOTIFY) && p) { DWORD_PTR cb = 0; tt_guest_read(&cb, &p->dwCallback, sizeof cb); rec_cb = (HWND)cb; }
        { tt::SysvScopedLock l(d->lock); d->play_gen++; pthread_cond_broadcast(&d->cv); }
        if (!stop_player_cmd(d, id, true, *cx.slots, cx.lk)) return MCIERR_INVALID_DEVICE_ID;
        d->rec_buf.clear();
        d->data_len = 0;
        d->pos_ms = 0;
        if (flags & MCI_NOTIFY) {
            tt::SysvScopedLock l(d->lock);
            d->notify_hwnd = rec_cb;
            d->notify_pending = d->notify_hwnd != nullptr;
        }
        if (MCIERROR r2 = start_recorder(d, limit_ms, *cx.slots)) return r2;
        if (flags & MCI_WAIT) {
            uint64_t my_gen;
            {
                tt::SysvScopedLock l(d->lock);
                d->waiters++;
                my_gen = d->play_gen;
                cx.slots->wait_u.held(d);
            }
            {
                CmdUnlock u(cx.lk);
                tt::SysvScopedLock l(d->lock);
                while (!d->closed && d->play_gen == my_gen && d->running && !tt_process_only_exiter())
                    tt_cond_wait_look(&d->cv, &d->lock);
            }
            bool is_closed, last_waiter, superseded;
            {
                tt::SysvScopedLock l(d->lock);
                cx.slots->wait_u.held(nullptr);
                d->waiters--;
                is_closed = d->closed;
                last_waiter = (d->waiters == 0);
                superseded = (d->play_gen != my_gen);
            }
            if (is_closed) {
                if (last_waiter) {
                    HWND vh = d->video_hwnd, ch = d->child_hwnd;
                    d->video_hwnd = d->ext_hwnd = d->child_hwnd = nullptr;
                    delete d;
                    destroy_video_hwnds(vh, ch, cx.lk);
                }
                return 0;
            }
            if (superseded) return 0;
            bool z, paused;
            { tt::SysvScopedLock l(d->lock); z = d->zombie; paused = d->paused; }
            if (!paused) {
                if (!stop_player_cmd(d, id, false, *cx.slots, cx.lk, my_gen)) return 0;
                { tt::SysvScopedLock l(d->lock); if (d->play_gen != my_gen) return 0; z = d->zombie; }
            }
            if (z) destroy(d, *cx.slots, cx.lk);
        }
        return 0;
    }
    case MCI_SAVE: {
        if (d->devtype != MCI_DEVTYPE_WAVEFORM_AUDIO) return MCIERR_UNSUPPORTED_FUNCTION;
        const SAVE_PARMS *p = (const SAVE_PARMS *)param;
        const void *fn = nullptr;
        if (flags & MCI_SAVE_FILE) {
            if (!p) return MCIERR_FILENAME_REQUIRED;
            tt_guest_read(&fn, &p->lpfilename, sizeof fn);
            if (!fn) return MCIERR_FILENAME_REQUIRED;
        }
        str path;
        if (flags & MCI_SAVE_FILE) {
            bool oom = false;
            while (!peek_guest_str_u8(fn, cx.wide, path, &oom)) {
                if (oom) return MCIERR_OUT_OF_MEMORY;
                str().swap(path);
                raise_guest_fault_at(false, fn);
            }
        } else {
            path = d->element;
        }
        if (path.empty()) return MCIERR_UNNAMED_RESOURCE;
        if (!stop_player_cmd(d, id, true, *cx.slots, cx.lk)) return MCIERR_INVALID_DEVICE_ID;
        if (MCIERROR r2 = save_wave_file(d, path)) return r2;
        d->element = path;
        d->is_new = false;
        break;
    }
    case MCI_STATUS: {
        STATUS_PARMS *p = (STATUS_PARMS *)param;
        if (!(flags & MCI_STATUS_ITEM)) return d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO ? MCIERR_UNSUPPORTED_FUNCTION : MCIERR_MISSING_PARAMETER;
        DWORD dwItem = 0;
        tt_guest_read(&dwItem, &p->dwItem, sizeof dwItem);
        DWORD_PTR v = 0;
        bool media = !d->element.empty() || d->is_new;
        switch (dwItem) {
        case MCI_STATUS_LENGTH: if (!media) return MCIERR_UNSUPPORTED_FUNCTION; v = from_ms(d, d->length()); break;
        case MCI_STATUS_POSITION:
            if (!media) return MCIERR_UNSUPPORTED_FUNCTION;
            if (flags & MCI_TRACK) { DWORD dwTrack = 0; tt_guest_read(&dwTrack, &p->dwTrack, sizeof dwTrack); if (dwTrack != 1) return MCIERR_OUTOFRANGE; v = 0; }
            else v = flags & MCI_STATUS_START ? 0 : from_ms(d, d->position());
            break;
        case MCI_STATUS_NUMBER_OF_TRACKS: v = 1; break;
        case MCI_STATUS_CURRENT_TRACK: v = 1; break;
        case MCI_STATUS_MODE: {
            tt::SysvScopedLock l(d->lock);
            v = !media && d->devtype != MCI_DEVTYPE_WAVEFORM_AUDIO ? MCI_MODE_STOP : d->paused ? MCI_MODE_PAUSE : d->recording ? MCI_MODE_RECORD : d->running ? MCI_MODE_PLAY : MCI_MODE_STOP;
            break;
        }
        case MCI_STATUS_MEDIA_PRESENT: v = 1; break;
        case MCI_STATUS_TIME_FORMAT: v = d->time_format; break;
        case MCI_STATUS_READY: v = 1; break;
        default: {
            const WAVEFORMATEX_ *f = d->wfx();
            if (d->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO && f) {
                switch (dwItem) {
                case MCI_WAVE_STATUS_FORMATTAG: v = f->wFormatTag; break;
                case MCI_WAVE_STATUS_CHANNELS: v = f->nChannels; break;
                case MCI_WAVE_STATUS_SAMPLESPERSEC: v = f->nSamplesPerSec; break;
                case MCI_WAVE_STATUS_AVGBYTESPERSEC: v = f->nAvgBytesPerSec; break;
                case MCI_WAVE_STATUS_BLOCKALIGN: v = f->nBlockAlign; break;
                case MCI_WAVE_STATUS_BITSPERSAMPLE: v = f->wBitsPerSample; break;
                case MCI_WAVE_STATUS_LEVEL: {
                    bool active = false;
                    { tt::SysvScopedLock l(d->lock); active = d->running; }
                    if (!active && !api<UINT (WINAPI *)(void), "winmm", "waveInGetNumDevs">()())
                        return MCIERR_WAVE_INPUTSUNSUITABLE;
                    v = d->cur_level.load();
                    break;
                }
                default: return MCIERR_UNRECOGNIZED_KEYWORD;
                }
            } else if (d->devtype == MCI_DEVTYPE_SEQUENCER) {
                switch (dwItem) {
                case MCI_SEQ_STATUS_TEMPO: v = d->division & 0x8000 ? (DWORD)(-(signed char)(d->division >> 8)) : d->tempo_bpm ? d->tempo_bpm : (DWORD)(60000000 / (d->tempo ? d->tempo : 500000)); break;
                case MCI_SEQ_STATUS_PORT: v = 0xFFFFFFFF; break;   /* MIDI_MAPPER */
                case MCI_SEQ_STATUS_DIVTYPE: {   /* MCI_SEQ_DIV_PPQN, _SMPTE_24, _25, _30DROP, _30 */
                    int fps = d->division & 0x8000 ? -(signed char)(d->division >> 8) : 0;
                    v = 1216 + (fps == 24 ? 1 : fps == 25 ? 2 : fps == 29 ? 3 : fps == 30 ? 4 : 0);
                    break;
                }
                default: return MCIERR_UNRECOGNIZED_KEYWORD;
                }
            } else if (d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO && dwItem == 0x4001 /* MCI_DGV_STATUS_HWND */) {
                v = (DWORD_PTR)(d->ext_hwnd ? d->ext_hwnd : d->video_hwnd);
            } else if (d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO && dwItem == MCI_DGV_STATUS_FRAME_RATE) {
                v = d->video_fps > 0.0 ? (DWORD_PTR)(d->video_fps * 1000.0 + 0.5) : 0;
            } else if (d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO && dwItem == 0x4019 /* MCI_DGV_STATUS_VOLUME */) {
                v = flags & 0x80000 /* LEFT */ ? d->vol_l.load() : flags & 0x100000 /* RIGHT */ ? d->vol_r.load() : (d->vol_l + d->vol_r) / 2;
            } else if (d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO && dwItem == 0x401A /* MCI_DGV_STATUS_BASS */) {
                v = d->bass.load();
            } else if (d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO && dwItem == 0x401B /* MCI_DGV_STATUS_TREBLE */) {
                v = d->treble.load();
            } else if (d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO && dwItem == 0x401D /* MCI_DGV_STATUS_AUDIO_STREAM */) {
                v = d->audio_stream.load();
            } else if (d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO && dwItem == 0x401E /* MCI_DGV_STATUS_AUDIO_SOURCE */) {
                v = d->audio_source.load();
            } else return MCIERR_UNRECOGNIZED_KEYWORD;
        }
        }
        tt_guest_write(&p->dwReturn, &v, sizeof v);
        break;
    }
    case MCI_GETDEVCAPS: {
        GETDEVCAPS_PARMS *p = (GETDEVCAPS_PARMS *)param;
        if (!(flags & MCI_GETDEVCAPS_ITEM)) return MCIERR_MISSING_PARAMETER;
        DWORD dwItem = 0, rv = 0;
        tt_guest_read(&dwItem, &p->dwItem, sizeof dwItem);
        bool wave = d->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO, video = d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO;
        switch (dwItem) {
        case MCI_GETDEVCAPS_CAN_RECORD: rv = wave; break;
        case MCI_GETDEVCAPS_HAS_AUDIO: rv = 1; break;
        case MCI_GETDEVCAPS_HAS_VIDEO: rv = video; break;
        case MCI_GETDEVCAPS_DEVICE_TYPE: rv = d->devtype; break;
        case MCI_GETDEVCAPS_USES_FILES: rv = 1; break;
        case MCI_GETDEVCAPS_COMPOUND_DEVICE: rv = 1; break;
        case MCI_GETDEVCAPS_CAN_EJECT: rv = 0; break;
        case MCI_GETDEVCAPS_CAN_PLAY: rv = 1; break;
        case MCI_GETDEVCAPS_CAN_SAVE: rv = wave; break;
        case 0x4001: if (!wave) return MCIERR_UNSUPPORTED_FUNCTION; rv = api<UINT (WINAPI *)(void), "winmm", "waveInGetNumDevs">()(); break;    /* MCI_WAVE_GETDEVCAPS_INPUTS */
        case 0x4002: if (!wave) return MCIERR_UNSUPPORTED_FUNCTION; rv = api<UINT (WINAPI *)(void), "winmm", "waveOutGetNumDevs">()(); break;   /* MCI_WAVE_GETDEVCAPS_OUTPUTS */
        default: return MCIERR_UNSUPPORTED_FUNCTION;
        }
        tt_guest_write(&p->dwReturn, &rv, sizeof rv);
        break;
    }
    case MCI_INFO: {
        INFO_PARMS *p = (INFO_PARMS *)param;
        str *s = new (std::nothrow) str();
        if (!s) return MCIERR_OUT_OF_MEMORY;
        HoldSlot<str> s_hold(cx.slots->str_u, s);
        if (flags & MCI_INFO_PRODUCT) *s = d->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO ? "WAVE Audio" : d->devtype == MCI_DEVTYPE_SEQUENCER ? "MIDI Sequencer" : d->type == "avivideo" ? "Video for Windows" : "DirectShow";
        else if (flags & MCI_INFO_FILE) { if (d->is_new) return MCIERR_NONAPPLICABLE_FUNCTION; *s = d->element; }
        else if (flags & 0x10000 /* MCI_DGV_INFO_TEXT, MCI_WAVE_INPUT */ && d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO) *s = "";
        else if ((flags & 0x20000 /* MCI_DGV_INFO_ITEM: version */) || (flags & 0x400000)) *s = "1.1";
        else if (flags & (MCI_INFO_NAME | MCI_INFO_COPYRIGHT)) { if (d->devtype != MCI_DEVTYPE_SEQUENCER) return MCIERR_UNRECOGNIZED_KEYWORD; *s = ""; }
        else return flags & ~(MCI_NOTIFY | MCI_WAIT) ? MCIERR_UNRECOGNIZED_KEYWORD : MCIERR_MISSING_PARAMETER;
        if (cx.ret) *cx.ret = *s;
        else {
            INFO_PARMS ip{};
            tt_guest_read(&ip, p, sizeof ip);
            if (d->devtype == MCI_DEVTYPE_SEQUENCER) tt_guest_touch(&p->dwRetSize, sizeof p->dwRetSize);   /* Win11 (sweep123): mciseq writes p */
            bool fault = false;
            while (!put_str(*s, ip.lpstrReturn, ip.dwRetSize, cx.wide, &fault)) {
                if (fault) { tt_raise_guest_fault(true); continue; }
                /* a short buffer gets what fits (Windows) */
                if (!ip.lpstrReturn || !ip.dwRetSize) return MCIERR_PARAM_OVERFLOW;
                if (s->size() > ip.dwRetSize - 1) s->resize(ip.dwRetSize - 1);
                while (!put_str(*s, ip.lpstrReturn, ip.dwRetSize, cx.wide, &fault)) {
                    if (!fault) break;
                    tt_raise_guest_fault(true);
                }
                break;
            }
        }
        break;
    }
    case MCI_SET: {
        SEQ_SET_PARMS *p = (SEQ_SET_PARMS *)param;
        /* (bug: the wave format flags read a null block; Win11 sweep123: MCI_SET_TIME_FORMAT faults on null) */
        if (!p && (flags & (MCI_SET_AUDIO | MCI_SEQ_SET_TEMPO | MCI_WAVE_SET_ALL))) return MCIERR_NULL_PARAMETER_BLOCK;
        if (!(flags & (MCI_SET_TIME_FORMAT | MCI_SET_AUDIO | MCI_SET_VIDEO | MCI_SET_DOOR_OPEN | MCI_SET_DOOR_CLOSED | MCI_SEQ_SET_TEMPO | MCI_SET_ON | MCI_SET_OFF | MCI_WAVE_SET_ALL)))
            return MCIERR_MISSING_PARAMETER;
        if ((flags & MCI_SET_ON) && (flags & MCI_SET_OFF)) return MCIERR_FLAGS_NOT_COMPATIBLE;
        if (flags & (MCI_SET_DOOR_OPEN | MCI_SET_DOOR_CLOSED)) return MCIERR_UNSUPPORTED_FUNCTION;
        if (flags & MCI_SET_TIME_FORMAT) {
            DWORD tf = 0;
            tt_guest_read(&tf, &p->dwTimeFormat, sizeof tf);
            if (!valid_format(d, tf)) return MCIERR_BAD_TIME_FORMAT;
            d->time_format = tf;
        }
        if (flags & MCI_SET_AUDIO) {
            if (!(flags & (MCI_SET_ON | MCI_SET_OFF))) return MCIERR_MISSING_PARAMETER;
            d->muted = flags & MCI_SET_OFF;   /* the player applies it at once (bug: only at the next play) */
        }
        if ((flags & MCI_SEQ_SET_TEMPO) && d->devtype == MCI_DEVTYPE_SEQUENCER) {   /* beats per minute (bug: accepted and ignored) */
            DWORD tempo = 0;
            tt_guest_read(&tempo, &p->dwTempo, sizeof tempo);
            if (!tempo || tempo > 10000) return MCIERR_OUTOFRANGE;
            bool was;
            { tt::SysvScopedLock l(d->lock); was = d->running && !d->paused; }
            if (was && !stop_player_cmd(d, id, false, *cx.slots, cx.lk)) return MCIERR_INVALID_DEVICE_ID;
            d->tempo_bpm = tempo;
            if (was) if (MCIERROR r2 = start_player(d, *cx.slots)) return r2;
        }
        /* device-specific flags share bits: MCI_SEQ_SET_TEMPO is MCI_WAVE_SET_FORMATTAG */
        if ((flags & MCI_WAVE_SET_ALL) && d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO) return MCIERR_UNRECOGNIZED_KEYWORD;
        if ((flags & MCI_WAVE_SET_ALL) && d->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO) {   /* the recording format of a "new" waveaudio device */
            WAVE_SET_PARMS w{};
            tt_guest_read(&w, (const WAVE_SET_PARMS *)param, sizeof w);
            if (!d->is_new || d->src) return MCIERR_NONAPPLICABLE_FUNCTION;
            WAVEFORMATEX_ f = *d->wfx();
            if (flags & MCI_WAVE_SET_FORMATTAG) { if (w.wFormatTag != 1) return MCIERR_OUTOFRANGE; f.wFormatTag = w.wFormatTag; }
            if (flags & MCI_WAVE_SET_CHANNELS) { if (w.nChannels < 1 || w.nChannels > 2) return MCIERR_OUTOFRANGE; f.nChannels = w.nChannels; }
            if (flags & MCI_WAVE_SET_SAMPLESPERSEC) { if (w.nSamplesPerSec < 1000 || w.nSamplesPerSec > 192000) return MCIERR_OUTOFRANGE; f.nSamplesPerSec = w.nSamplesPerSec; }
            if (flags & MCI_WAVE_SET_BITSPERSAMPLE) { if (w.wBitsPerSample != 8 && w.wBitsPerSample != 16) return MCIERR_OUTOFRANGE; f.wBitsPerSample = w.wBitsPerSample; }
            if (flags & MCI_WAVE_SET_BLOCKALIGN) f.nBlockAlign = w.nBlockAlign;
            if (flags & MCI_WAVE_SET_AVGBYTESPERSEC) f.nAvgBytesPerSec = w.nAvgBytesPerSec;
            if (!(flags & MCI_WAVE_SET_BLOCKALIGN)) f.nBlockAlign = (WORD)(f.nChannels * f.wBitsPerSample / 8);
            if (!(flags & MCI_WAVE_SET_AVGBYTESPERSEC)) f.nAvgBytesPerSec = f.nBlockAlign * f.nSamplesPerSec;
            memcpy(d->fmt.data(), &f, sizeof f);
        }
        break;
    }
    case MCI_SETAUDIO: {   /* digital video: volume 0..1000 per side, audio on/off */
        if (d->devtype != MCI_DEVTYPE_DIGITAL_VIDEO) return MCIERR_UNRECOGNIZED_COMMAND;
        const SETAUDIO_PARMS *p = (const SETAUDIO_PARMS *)param;
        if (!p && (flags & (MCI_DGV_SETAUDIO_ITEM | MCI_DGV_SETAUDIO_VALUE))) return MCIERR_NULL_PARAMETER_BLOCK;
        if ((flags & MCI_SET_ON) && (flags & MCI_SET_OFF)) return MCIERR_FLAGS_NOT_COMPATIBLE;
        if (!(flags & (MCI_DGV_SETAUDIO_ITEM | MCI_SET_ON | MCI_SET_OFF))) return MCIERR_MISSING_PARAMETER;
        if (flags & MCI_DGV_SETAUDIO_ITEM) {
            if (!(flags & MCI_DGV_SETAUDIO_VALUE)) return MCIERR_MISSING_PARAMETER;
            DWORD dwItem = 0, dwValue = 0;
            tt_guest_read(&dwItem, &p->dwItem, sizeof dwItem);
            tt_guest_read(&dwValue, &p->dwValue, sizeof dwValue);
            switch (dwItem) {
            case MCI_DGV_SETAUDIO_VOLUME: {
                if (dwValue > 1000) return MCIERR_OUTOFRANGE;
                bool l = !(flags & MCI_DGV_SETAUDIO_RIGHT) || (flags & MCI_DGV_SETAUDIO_LEFT), r = !(flags & MCI_DGV_SETAUDIO_LEFT) || (flags & MCI_DGV_SETAUDIO_RIGHT);
                if (l) d->vol_l = dwValue;
                if (r) d->vol_r = dwValue;
                break;
            }
            case MCI_DGV_SETAUDIO_BASS:
                if (dwValue > 1000) return MCIERR_OUTOFRANGE;
                d->bass = dwValue;
                break;
            case MCI_DGV_SETAUDIO_TREBLE:
                if (dwValue > 1000) return MCIERR_OUTOFRANGE;
                d->treble = dwValue;
                break;
            case MCI_DGV_SETAUDIO_SOURCE:
                if (dwValue < MCI_DGV_SETAUDIO_SOURCE_STEREO || dwValue > MCI_DGV_SETAUDIO_SOURCE_AVERAGE) return MCIERR_OUTOFRANGE;
                d->audio_source = dwValue;
                break;
            case MCI_DGV_SETAUDIO_STREAM:
                if (dwValue == 0) return MCIERR_OUTOFRANGE;
                d->audio_stream = dwValue;
                break;
            default:
                return MCIERR_UNSUPPORTED_FUNCTION;
            }
        }
        if (flags & (MCI_SET_ON | MCI_SET_OFF)) d->muted = flags & MCI_SET_OFF;
        break;
    }
    case MCI_WHERE: {
        if (d->devtype != MCI_DEVTYPE_DIGITAL_VIDEO) return MCIERR_UNRECOGNIZED_COMMAND;
        DGV_RECT_PARMS *p = (DGV_RECT_PARMS *)param;
        if (flags & MCI_DGV_WHERE_DESTINATION) {
            tt_guest_touch(&p->rc, sizeof p->rc);
            if (d->has_dest_rc) {
                RECT out_rc = d->dest_rc;
                tt_guest_write(&p->rc, &out_rc, sizeof out_rc);
            } else if (HWND vh = d->ext_hwnd ? d->ext_hwnd : d->video_hwnd) {
                RECT rc = { 0, 0, d->video_w, d->video_h };
                {
                    CmdUnlock u(cx.lk);
                    if (auto gcr = api<BOOL (WINAPI *)(HWND, RECT *), "user32", "GetClientRect">()) gcr(vh, &rc);
                }
                tt_guest_write(&p->rc, &rc, sizeof rc);
                d = by_id(id);
            } else if (d->video_w > 0 && d->video_h > 0) {
                RECT out_rc = { 0, 0, d->video_w, d->video_h };
                tt_guest_write(&p->rc, &out_rc, sizeof out_rc);
            } else return MCIERR_UNSUPPORTED_FUNCTION;
            break;
        }
        if (flags & MCI_DGV_WHERE_WINDOW) {
            tt_guest_touch(&p->rc, sizeof p->rc);
            if (HWND vh = d->ext_hwnd ? d->ext_hwnd : d->video_hwnd) {
                RECT rc = { 0, 0, d->video_w, d->video_h };
                {
                    CmdUnlock u(cx.lk);
                    if (auto gwr = api<BOOL (WINAPI *)(HWND, RECT *), "user32", "GetWindowRect">()) gwr(vh, &rc);
                }
                RECT out_rc = { rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top };
                tt_guest_write(&p->rc, &out_rc, sizeof out_rc);
                d = by_id(id);
                break;
            }
            if (d->video_w > 0 && d->video_h > 0) { RECT out_rc = { 0, 0, d->video_w, d->video_h }; tt_guest_write(&p->rc, &out_rc, sizeof out_rc); break; }
            return MCIERR_UNSUPPORTED_FUNCTION;
        }
        if ((flags & (MCI_DGV_WHERE_SOURCE | MCI_DGV_WHERE_FRAME | MCI_DGV_WHERE_VIDEO)) && d->video_w > 0 && d->video_h > 0) {
            RECT out_rc = d->src_rc;
            tt_guest_write(&p->rc, &out_rc, sizeof out_rc);
            break;
        }
        return MCIERR_UNSUPPORTED_FUNCTION;
    }
    case MCI_PUT: {
        if (d->devtype != MCI_DEVTYPE_DIGITAL_VIDEO) return MCIERR_UNRECOGNIZED_COMMAND;
        const DGV_RECT_PARMS *p = (const DGV_RECT_PARMS *)param;
        RECT req_rc = { 0, 0, d->video_w, d->video_h };
        if (flags & MCI_DGV_RECT) tt_guest_read(&req_rc, &p->rc, sizeof req_rc);
        if (flags & MCI_DGV_PUT_DESTINATION) {
            d->dest_rc = req_rc;
            d->has_dest_rc = true;
#ifdef TT_HAVE_FFMPEG
            if (d->video_surf) {
                {
                    tt::SysvScopedLock sl(d->video_surf->mu);
                    d->video_surf->dest_rc = d->dest_rc;
                }
                HWND ch = d->child_hwnd;
                HWND target = ch ? ch : d->video_hwnd;
                RECT rc = d->dest_rc;
                auto surf = d->video_surf;
                {
                    CmdUnlock u(cx.lk);
                    if (ch) {
                        if (auto mw = api<BOOL (WINAPI *)(HWND, int, int, int, int, BOOL), "user32", "MoveWindow">())
                            mw(ch, rc.left, rc.top, rc.right > 0 ? rc.right : 1, rc.bottom > 0 ? rc.bottom : 1, TRUE);
                    }
                    if (target) blit_video_hwnd(target, surf);
                }
                d = by_id(id);
                if (!d) return MCIERR_INVALID_DEVICE_ID;
            }
#endif
            break;
        }
        if (flags & MCI_DGV_PUT_SOURCE) {
            d->src_rc = req_rc;
#ifdef TT_HAVE_FFMPEG
            if (d->video_surf) {
                {
                    tt::SysvScopedLock sl(d->video_surf->mu);
                    d->video_surf->src_rc = d->src_rc;
                }
                HWND target = d->child_hwnd ? d->child_hwnd : d->video_hwnd;
                auto surf = d->video_surf;
                if (target) {
                    { CmdUnlock u(cx.lk); blit_video_hwnd(target, surf); }
                    d = by_id(id);
                    if (!d) return MCIERR_INVALID_DEVICE_ID;
                }
            }
#endif
            break;
        }
        if (flags & MCI_DGV_PUT_WINDOW) {
            if (flags & MCI_DGV_RECT) {
                if (HWND vh = d->ext_hwnd ? d->ext_hwnd : d->video_hwnd) {
                    RECT rc = req_rc;
                    {
                        CmdUnlock u(cx.lk);
                        if (auto mw = api<BOOL (WINAPI *)(HWND, int, int, int, int, BOOL), "user32", "MoveWindow">())
                            mw(vh, rc.left, rc.top, rc.right, rc.bottom, TRUE);
                    }
                    d = by_id(id);
                }
            }
            break;
        }
        return MCIERR_UNSUPPORTED_FUNCTION;
    }
    case MCI_WINDOW: {
        if (d->devtype != MCI_DEVTYPE_DIGITAL_VIDEO) return MCIERR_UNRECOGNIZED_COMMAND;
        const DGV_WINDOW_PARMS *p = (const DGV_WINDOW_PARMS *)param;
        HWND req_hwnd = nullptr;
        UINT req_cmd = 0;
        const void *req_txt = nullptr;
        if (flags & MCI_DGV_WINDOW_HWND) tt_guest_read(&req_hwnd, &p->hWnd, sizeof req_hwnd);
        if (flags & MCI_DGV_WINDOW_STATE) tt_guest_read(&req_cmd, &p->nCmdShow, sizeof req_cmd);
        if (flags & MCI_DGV_WINDOW_TEXT) tt_guest_read(&req_txt, &p->lpstrText, sizeof req_txt);
        int req_show = (int)req_cmd;
        if (flags & MCI_DGV_WINDOW_HWND) {
            HWND target = req_hwnd;
            if (target) {
                BOOL valid = FALSE;
                {
                    CmdUnlock u(cx.lk);
                    valid = api<BOOL (WINAPI *)(HWND), "user32", "IsWindow">()(target);
                }
                if (!valid) return MCIERR_NO_WINDOW;
                d = by_id(id);
                if (!d) return MCIERR_INVALID_DEVICE_ID;
                if (target != d->ext_hwnd) {
                    HWND old_child = nullptr;
                    { tt::SysvScopedLock l(d->lock); old_child = d->child_hwnd; d->child_hwnd = nullptr; }
                    HWND def_vh = d->video_hwnd;
                    int vw = d->video_w, vh_px = d->video_h;
                    static const WCHAR kEmpty[] = { 0 };
#ifdef TT_HAVE_FFMPEG
                    auto surf = d->video_surf;
#endif
                    HWND new_child = nullptr;
                    {
                        CmdUnlock u(cx.lk);
#ifdef TT_HAVE_FFMPEG
                        const WCHAR *cls = ensure_mci_video_class();
#else
                        static const WCHAR kCls[] = { 'S', 'T', 'A', 'T', 'I', 'C', 0 };
                        const WCHAR *cls = kCls;
#endif
                        destroy_hwnd(old_child);
                        if (def_vh) if (auto sw = api<BOOL (WINAPI *)(HWND, int), "user32", "ShowWindow">()) sw(def_vh, 0 /* SW_HIDE */);
                        if (auto cw = api<HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HANDLE, void *), "user32", "CreateWindowExW">())
                            new_child = cw(0, cls, kEmpty, 0x50000000u /* WS_CHILD | WS_VISIBLE */, 0, 0, vw, vh_px, target, nullptr, nullptr, nullptr);
#ifdef TT_HAVE_FFMPEG
                        if (new_child && surf) {
                            {
                                tt::SysvScopedLock sl(surf->mu);
                                surf->dest_rc = { 0, 0, vw, vh_px };
                                surf->is_child = true;
                            }
                            bind_video_surface(new_child, surf);
                            blit_video_hwnd(new_child, surf);
                        }
#endif
                    }
                    d = by_id(id);
                    if (!d) {
                        destroy_video_hwnds(nullptr, new_child, cx.lk);
                        return MCIERR_INVALID_DEVICE_ID;
                    }
                    HWND displaced = nullptr;
                    {
                        tt::SysvScopedLock l(d->lock);
                        displaced = d->child_hwnd;
                        d->ext_hwnd = target;
                        d->child_hwnd = new_child;
                    }
                    d->dest_rc = { 0, 0, d->video_w, d->video_h };
                    d->has_dest_rc = true;
                    if (displaced) {
                        destroy_video_hwnds(nullptr, displaced, cx.lk);
                        d = by_id(id);
                        if (!d) return MCIERR_INVALID_DEVICE_ID;
                    }
                }
            } else if (d->ext_hwnd) {
                HWND old_child = nullptr, prev_ext = nullptr;
                {
                    tt::SysvScopedLock l(d->lock);
                    old_child = d->child_hwnd; d->child_hwnd = nullptr;
                    prev_ext = d->ext_hwnd; d->ext_hwnd = nullptr;
                }
                HWND def_vh = d->video_hwnd;
                bool should_show = d->video_shown;
                d->dest_rc = { 0, 0, d->video_w, d->video_h };
                d->has_dest_rc = true;
#ifdef TT_HAVE_FFMPEG
                auto surf = d->video_surf;
                if (surf) {
                    tt::SysvScopedLock sl(surf->mu);
                    surf->dest_rc = d->dest_rc;
                    surf->is_child = false;
                }
#endif
                {
                    CmdUnlock u(cx.lk);
                    BOOL ext_vis = api<BOOL (WINAPI *)(HWND), "user32", "IsWindowVisible">()(prev_ext);
                    destroy_hwnd(old_child);
                    if (def_vh && (should_show || ext_vis)) {
                        if (auto sw = api<BOOL (WINAPI *)(HWND, int), "user32", "ShowWindow">()) sw(def_vh, 5 /* SW_SHOW */);
#ifdef TT_HAVE_FFMPEG
                        if (surf) blit_video_hwnd(def_vh, surf);
#endif
                    }
                }
                d = by_id(id);
                if (!d) return MCIERR_INVALID_DEVICE_ID;
            }
        }
        if (flags & MCI_DGV_WINDOW_STATE) {
            HWND cur = d->ext_hwnd ? d->ext_hwnd : d->video_hwnd;
            int cmd_show = req_show;
            d->video_shown = cmd_show != 0;
            if (cur) {
                {
                    CmdUnlock u(cx.lk);
                    if (auto sw = api<BOOL (WINAPI *)(HWND, int), "user32", "ShowWindow">()) sw(cur, cmd_show);
                }
                d = by_id(id);
                if (!d) return MCIERR_INVALID_DEVICE_ID;
            }
        }
        if (flags & MCI_DGV_WINDOW_TEXT) {
            HWND cur = d->ext_hwnd ? d->ext_hwnd : d->video_hwnd;
            if (cur && req_txt) {
                bool ok_txt = cx.wide ? tt_safe_cwcsnlen((const WCHAR *)req_txt, SIZE_MAX / sizeof(WCHAR), nullptr)
                                      : tt_safe_cstrnlen((const char *)req_txt, SIZE_MAX, nullptr);
                if (!ok_txt) return MCIERR_NULL_PARAMETER_BLOCK;
                const void *txt = req_txt;
                {
                    CmdUnlock u(cx.lk);
                    if (cx.wide) api<BOOL (WINAPI *)(HWND, const WCHAR *), "user32", "SetWindowTextW">()(cur, (const WCHAR *)txt);
                    else api<BOOL (WINAPI *)(HWND, const char *), "user32", "SetWindowTextA">()(cur, (const char *)txt);
                }
                d = by_id(id);
                if (!d) return MCIERR_INVALID_DEVICE_ID;
            }
        }
        break;
    }
    case MCI_STEP: {
        if (d->devtype != MCI_DEVTYPE_DIGITAL_VIDEO) return MCIERR_UNRECOGNIZED_COMMAND;
        if (needs_media) return MCIERR_UNSUPPORTED_FUNCTION;
        const DGV_STEP_PARMS *p = (const DGV_STEP_PARMS *)param;
        DWORD n = 1;
        if (flags & MCI_DGV_STEP_FRAMES) tt_guest_read(&n, &p->dwFrames, sizeof n);
        double fps = d->video_fps > 0 ? d->video_fps : 30.0;
        double max_fr_d = d->length() * fps / 1000.0 + 0.5;
        double cur_fr_d = d->position() * fps / 1000.0 + 0.5;
        if (!(max_fr_d >= 0.0 && max_fr_d <= (double)UINT32_MAX && cur_fr_d >= 0.0 && cur_fr_d <= (double)UINT32_MAX))
            return MCIERR_OUTOFRANGE;
        int64_t max_fr = (int64_t)max_fr_d;
        int64_t cur_fr = (int64_t)cur_fr_d;
        int64_t dst_fr = (flags & MCI_DGV_STEP_REVERSE) ? (cur_fr - (int64_t)n) : (cur_fr + (int64_t)n);
        if (dst_fr < 0 || dst_fr > max_fr) return MCIERR_OUTOFRANGE;
        if (!(flags & MCI_TEST)) {
            if (!stop_player_cmd(d, id, true, *cx.slots, cx.lk)) return MCIERR_INVALID_DEVICE_ID;
            double dst_ms = dst_fr == max_fr ? d->length() : (double)dst_fr * 1000.0 / fps;
            {
                tt::SysvScopedLock l(d->lock);
                d->pos_ms = dst_ms; d->paused = false;
            }
#ifdef TT_HAVE_FFMPEG
            if (d->vdec && d->video_surf) {
                d->vdec->decode_at(dst_ms);
                HWND target = d->child_hwnd ? d->child_hwnd : (d->ext_hwnd ? d->ext_hwnd : d->video_hwnd);
                auto surf = d->video_surf;
                if (target) {
                    { CmdUnlock u(cx.lk); blit_video_hwnd(target, surf); }
                    d = by_id(id);
                    if (!d) return MCIERR_INVALID_DEVICE_ID;
                }
            }
#endif
        }
        break;
    }
    case MCI_REALIZE: case MCI_FREEZE: case MCI_UNFREEZE:
        return d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO ? MCIERR_UNSUPPORTED_FUNCTION : MCIERR_UNRECOGNIZED_COMMAND;
    case MCI_SPIN: case MCI_ESCAPE: case MCI_LOAD:
        return MCIERR_UNRECOGNIZED_COMMAND;
    case MCI_DELETE:
        return d->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO ? MCIERR_UNSUPPORTED_FUNCTION : MCIERR_UNRECOGNIZED_COMMAND;
    case MCI_BREAK:
        break;
    default:
        return MCIERR_UNRECOGNIZED_COMMAND;
    }
    notify_done(d, flags, param, r);
    return r;
}

/* mciSendCommand: MCI_OPEN's strings come from the parameter block */
MCIERROR send_command(UINT id, UINT msg, DWORD flags, DWORD_PTR param, bool wide)
{
    struct OpenStrings { str type, elem, alias; };
    MciSlots slots;
    tt::UnwindUndo os_undo(nullptr, [](void *x) { if (x) delete (OpenStrings *)x; });
    tt::UnwindLock l(cmd_lock);   /* released when the program's handler unwinds from a bad parameter block */
    Ctx cx{ wide };
    cx.lk = &l;
    cx.slots = &slots;
    if (msg == MCI_OPEN) {
        reap(slots, &l);
        OPEN_PARMS *p = (OPEN_PARMS *)param;
        if (!p) return MCIERR_NULL_PARAMETER_BLOCK;
        OPEN_PARMS op{};
        tt_guest_read(&op, p, sizeof op);
        auto *os = new (std::nothrow) OpenStrings();
        if (!os) return MCIERR_OUT_OF_MEMORY;
        os_undo.held(os);
        auto read_s = [&](const void *v, str &dst) -> MCIERROR {
            bool oom = false;
            while (!peek_guest_str_u8(v, wide, dst, &oom)) {
                if (oom) return MCIERR_OUT_OF_MEMORY;
                raise_guest_fault_at(false, v);
            }
            return 0;
        };
        MCIERROR r = 0;
        if (flags & MCI_OPEN_TYPE) {
            if (flags & MCI_OPEN_TYPE_ID) {
                const char *n = devtype_name((WORD)(DWORD_PTR)op.lpstrDeviceType);
                if ((WORD)(DWORD_PTR)op.lpstrDeviceType == MCI_DEVTYPE_DIGITAL_VIDEO) n = "avivideo";
                if (!n) r = MCIERR_INVALID_DEVICE_NAME;
                else os->type = n;
            } else {
                if (!op.lpstrDeviceType) r = MCIERR_NULL_PARAMETER_BLOCK;
                else r = read_s(op.lpstrDeviceType, os->type);
            }
        }
        if (!r && (flags & MCI_OPEN_ALIAS)) {
            if (!op.lpstrAlias) r = MCIERR_NULL_PARAMETER_BLOCK;
            else r = read_s(op.lpstrAlias, os->alias);
        }
        if (!r && (flags & MCI_OPEN_ELEMENT) && !ieq(os->type, "cdaudio")) {   /* Win11 (sweep121): cdaudio returns 266 without reading element */
            if (flags & MCI_OPEN_ELEMENT_ID) r = MCIERR_UNSUPPORTED_FUNCTION;
            else if (op.lpstrElementName) r = read_s(op.lpstrElementName, os->elem);
        }
        Device *d = nullptr;
        if (!r) r = do_open(flags, p, os->type, os->elem, os->alias, &d, slots, &l);
        os_undo.end();
        delete os;
        if (!r && (flags & MCI_NOTIFY)) post_notify((HWND)op.dwCallback, MCI_NOTIFY_SUCCESSFUL, d->id);
        return r;
    }
    return command(id, msg, flags, param, cx);
}

/* ------------------------------------------------------------------ the string interface */
struct Tok { str s; bool quoted; };
MCIERROR tokenize(const str &in, std::vector<Tok> *out)
{
    size_t i = 0;
    while (i < in.size()) {
        while (i < in.size() && (in[i] == ' ' || in[i] == '\t' || in[i] == '\r' || in[i] == '\n')) i++;
        if (i >= in.size()) break;
        if (in[i] == '"') {
            size_t e = in.find('"', i + 1);
            if (e == str::npos) return MCIERR_NO_CLOSING_QUOTE;
            out->push_back({ in.substr(i + 1, e - i - 1), true });
            i = e + 1;
        } else {
            size_t e = i;
            while (e < in.size() && in[e] != ' ' && in[e] != '\t' && in[e] != '\r' && in[e] != '\n') e++;
            out->push_back({ in.substr(i, e - i), false });
            i = e;
        }
    }
    return 0;
}
/* an integer: decimal, or colon-separated bytes ("1:30:0") packed low byte first, as the MCI parser does */
bool parse_int(const str &s, DWORD *v)
{
    if (s.empty()) return false;
    tt::KeepErrno ke;
    if (s.find(':') == str::npos) {
        if (s[0] < '0' || s[0] > '9') return false;
        errno = 0; char *end = nullptr;
        unsigned long long x = strtoull(s.c_str(), &end, 10);
        if (*end || errno == ERANGE || x > UINT32_MAX) return false;
        *v = (DWORD)x;
        return true;
    }
    DWORD r = 0; int part = 0; size_t i = 0;
    while (true) {
        size_t e = s.find(':', i);
        str p = s.substr(i, e == str::npos ? str::npos : e - i);
        if (p.empty() || part > 3 || p[0] < '0' || p[0] > '9') return false;
        errno = 0; char *end = nullptr;
        unsigned long x = strtoul(p.c_str(), &end, 10);
        if (*end || errno == ERANGE || x > 255) return false;
        r |= (DWORD)x << (8 * part++);
        if (e == str::npos) break;
        i = e + 1;
    }
    *v = r;
    return true;
}
bool parse_ptr(const str &s, uintptr_t *v)
{
    if (s.empty() || s[0] < '0' || s[0] > '9') return false;
    int base = (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) ? 16 : 10;
    if (base == 16 && !((s[2] >= '0' && s[2] <= '9') || (s[2] >= 'a' && s[2] <= 'f') || (s[2] >= 'A' && s[2] <= 'F'))) return false;
    tt::KeepErrno ke;
    errno = 0; char *end = nullptr;
    unsigned long long x = strtoull(s.c_str(), &end, base);
    if (*end || errno == ERANGE || x > UINTPTR_MAX) return false;
    *v = (uintptr_t)x;
    return true;
}
bool parse_signed(const str &s, LONG *v)
{
    if (s.empty()) return false;
    size_t d0 = (s[0] == '-' || s[0] == '+') ? 1 : 0;
    if (d0 >= s.size() || s[d0] < '0' || s[d0] > '9') return false;
    tt::KeepErrno ke;
    errno = 0; char *end = nullptr;
    long long x = strtoll(s.c_str(), &end, 10);
    if (*end || errno == ERANGE || x < INT32_MIN || x > INT32_MAX) return false;
    *v = (LONG)x;
    return true;
}

struct Parser {
    std::vector<Tok> t;
    size_t i;
    bool more() const { return i < t.size(); }
    bool is(const char *kw) const { return i < t.size() && !t[i].quoted && ieq(t[i].s, kw); }
    bool is2(const char *a, const char *b) const { return i + 1 < t.size() && ieq(t[i].s, a) && ieq(t[i + 1].s, b); }
};

const char *mode_name(DWORD m)
{
    switch (m) { case MCI_MODE_STOP: return "stopped"; case MCI_MODE_PLAY: return "playing"; case MCI_MODE_PAUSE: return "paused";
    case MCI_MODE_RECORD: return "recording"; case MCI_MODE_SEEK: return "seeking"; case MCI_MODE_OPEN: return "open"; default: return "not ready"; }
}
const char *format_name(DWORD f)
{
    switch (f) { case MCI_FORMAT_MILLISECONDS: return "milliseconds"; case MCI_FORMAT_FRAMES: return "frames"; case MCI_FORMAT_BYTES: return "bytes";
    case MCI_FORMAT_SAMPLES: return "samples"; case MCI_SEQ_FORMAT_SONGPTR: return "song pointer"; default: return "milliseconds"; }
}

MCIERROR send_string(const str &cmd, str *result, HWND cb)
{
    MciSlots slots;
    tt::UnwindLock l(cmd_lock);
    reap(slots, &l);
    Parser ps{};
    if (MCIERROR r = tokenize(cmd, &ps.t)) return r;
    if (ps.t.empty()) return MCIERR_MISSING_COMMAND_STRING;
    str verb = lower(ps.t[0].s);
    ps.i = 1;
    static const struct { const char *v; UINT m; } verbs[] = {
        { "open", MCI_OPEN }, { "close", MCI_CLOSE }, { "play", MCI_PLAY }, { "stop", MCI_STOP }, { "pause", MCI_PAUSE },
        { "resume", MCI_RESUME }, { "seek", MCI_SEEK }, { "status", MCI_STATUS }, { "set", MCI_SET }, { "capability", MCI_GETDEVCAPS },
        { "info", MCI_INFO }, { "sysinfo", MCI_SYSINFO }, { "cue", MCI_CUE }, { "record", MCI_RECORD }, { "save", MCI_SAVE },
        { "sound", MCI_SOUND }, { "break", MCI_BREAK }, { "window", MCI_WINDOW }, { "put", MCI_PUT }, { "where", MCI_WHERE },
        { "realize", MCI_REALIZE }, { "freeze", MCI_FREEZE }, { "unfreeze", MCI_UNFREEZE }, { "delete", MCI_DELETE },
        { "step", MCI_STEP }, { "setaudio", MCI_SETAUDIO }, { "spin", MCI_SPIN }, { "escape", MCI_ESCAPE }, { "load", MCI_LOAD },
    };
    UINT msg = 0;
    for (auto &v : verbs) if (verb == v.v) msg = v.m;
    if (msg != MCI_SOUND && !ps.more()) return MCIERR_MISSING_DEVICE_NAME;
    if (!msg) return MCIERR_UNRECOGNIZED_COMMAND;
    union { GENERIC_PARMS gen; OPEN_PARMS open; DGV_OPEN_PARMS dgv_open; DGV_RECT_PARMS rect; DGV_WINDOW_PARMS win;
            PLAY_PARMS play; SEEK_PARMS seek; STATUS_PARMS status; INFO_PARMS info; GETDEVCAPS_PARMS caps;
            SYSINFO_PARMS sys; SEQ_SET_PARMS set; WAVE_SET_PARMS wset; RECORD_PARMS rec; SAVE_PARMS save; SETAUDIO_PARMS sa; SOUND_PARMS sound; DGV_STEP_PARMS step; } pb;
    memset(&pb, 0, sizeof pb);
    pb.gen.dwCallback = (DWORD_PTR)cb;
    DWORD flags = 0;
    Ctx cx{ true };
    cx.lk = &l;
    cx.slots = &slots;

    if (msg == MCI_SOUND) {
        str name;
        while (ps.more()) {
            if (ps.is("notify")) flags |= MCI_NOTIFY; else if (ps.is("wait")) flags |= MCI_WAIT;
            else if (name.empty()) { name = ps.t[ps.i].s; flags |= MCI_SOUND_NAME; }
            else return MCIERR_UNRECOGNIZED_KEYWORD;
            ps.i++;
        }
        std::vector<WCHAR> w = to_w(name);
        if (w.empty()) return MCIERR_OUT_OF_MEMORY;
        pb.sound.lpstrSoundName = w.data();
        return command(0, MCI_SOUND, flags, (DWORD_PTR)&pb, cx);
    }
    str dev = ps.t[ps.i++].s;

    if (msg == MCI_OPEN) {
        if (ieq(dev, "all")) return MCIERR_CANNOT_USE_ALL;
        str type, alias;
        while (ps.more()) {
            if (ps.is("type") && ps.i + 1 < ps.t.size()) { if (flags & MCI_OPEN_TYPE) return MCIERR_DUPLICATE_FLAGS; type = ps.t[ps.i + 1].s; flags |= MCI_OPEN_TYPE; ps.i += 2; }
            else if (ps.is("alias") && ps.i + 1 < ps.t.size()) { if (flags & MCI_OPEN_ALIAS) return MCIERR_DUPLICATE_FLAGS; alias = ps.t[ps.i + 1].s; flags |= MCI_OPEN_ALIAS; ps.i += 2; }
            else if (ps.is("shareable")) { if (flags & MCI_OPEN_SHAREABLE) return MCIERR_DUPLICATE_FLAGS; flags |= MCI_OPEN_SHAREABLE; ps.i++; }
            else if (ps.is("notify")) { flags |= MCI_NOTIFY; ps.i++; }
            else if (ps.is("wait")) { flags |= MCI_WAIT; ps.i++; }
            else if (ps.is("buffer") && ps.i + 1 < ps.t.size()) { DWORD v; if (!parse_int(ps.t[ps.i + 1].s, &v)) return MCIERR_BAD_INTEGER; ps.i += 2; }
            else if (ps.is("style") && ps.i + 1 < ps.t.size()) {
                if (flags & MCI_DGV_OPEN_WS) return MCIERR_DUPLICATE_FLAGS;
                str sv = lower(ps.t[ps.i + 1].s);
                DWORD st = 0;
                if (sv == "child") st = 0x40000000u;           /* WS_CHILD */
                else if (sv == "popup") st = 0x80000000u;      /* WS_POPUP */
                else if (sv == "overlapped") st = 0x00CF0000u; /* WS_OVERLAPPEDWINDOW */
                else if (!parse_int(sv, &st)) return MCIERR_BAD_INTEGER;
                pb.dgv_open.dwStyle = st; flags |= MCI_DGV_OPEN_WS; ps.i += 2;
            }
            else if (ps.is("parent") && ps.i + 1 < ps.t.size()) {
                if (flags & MCI_DGV_OPEN_PARENT) return MCIERR_DUPLICATE_FLAGS;
                uintptr_t hp = 0;
                if (!parse_ptr(ps.t[ps.i + 1].s, &hp)) return MCIERR_BAD_INTEGER;
                pb.dgv_open.hWndParent = (HWND)hp; flags |= MCI_DGV_OPEN_PARENT; ps.i += 2;
            }
            else if (ps.is("type") || ps.is("alias") || ps.is("buffer") || ps.is("style") || ps.is("parent")) return MCIERR_MISSING_STRING_ARGUMENT;
            else return MCIERR_UNRECOGNIZED_KEYWORD;
        }
        if (ieq(dev, "notify") || ieq(dev, "wait")) return MCIERR_INVALID_DEVICE_NAME;
        if (ieq(dev, "new") && !(flags & MCI_OPEN_ALIAS)) return MCIERR_NEW_REQUIRES_ALIAS;
        if (!(flags & MCI_OPEN_TYPE) && type_by_name(dev)) { type = dev; flags |= MCI_OPEN_TYPE; }
        else flags |= MCI_OPEN_ELEMENT;
        Device *d = nullptr;
        MCIERROR r = do_open(flags, &pb.open, type, flags & MCI_OPEN_ELEMENT ? dev : str(), alias, &d, slots, &l);
        if (r) return r;
        if (result) { char nbuf[32]; snprintf(nbuf, sizeof nbuf, "%u", (unsigned)d->id); *result = nbuf; }
        if (flags & MCI_NOTIFY) post_notify(cb, MCI_NOTIFY_SUCCESSFUL, d->id);
        return 0;
    }

    /* the device: an alias, "all", a type name or file (auto-open) */
    UINT id = 0;
    bool autoclose = false;
    Device *d = nullptr;
    if (msg == MCI_SYSINFO) {
        if (ieq(dev, "all")) id = MCI_ALL_DEVICE_ID;
        else {
            const TypeInfo *ti = type_by_name(dev);
            if (!ti || (ti->devtype == MCI_DEVTYPE_DIGITAL_VIDEO && !ieq(dev, "digitalvideo"))) {
                if (ps.is("installname")) return MCIERR_INVALID_DEVICE_NAME;
                return MCIERR_DEVICE_TYPE_REQUIRED;
            }
            pb.sys.wDeviceType = ti->devtype;
        }
    } else if (ieq(dev, "all")) {
        id = MCI_ALL_DEVICE_ID;
        if (msg != MCI_CLOSE && msg != MCI_STOP && msg != MCI_PAUSE && msg != MCI_RESUME && msg != MCI_PLAY)
            return msg == MCI_STATUS || msg == MCI_SET || msg == MCI_INFO || msg == MCI_GETDEVCAPS || msg == MCI_SEEK ? MCIERR_CANNOT_USE_ALL : MCIERR_UNRECOGNIZED_COMMAND;
    } else if ((d = by_alias(dev)) && !d->zombie) id = d->id;
    else {
        DWORD num;
        if (parse_int(dev, &num) && by_id(num)) { d = by_id(num); id = num; }
        else {
            if (msg == MCI_CLOSE) return MCIERR_INVALID_DEVICE_NAME;
            /* auto-open */
            bool type = type_by_name(dev) != nullptr;
            if (!type && !type_by_ext(ext_of(dev))) return MCIERR_INVALID_DEVICE_NAME;
            for (size_t k = ps.i; k < ps.t.size(); k++) if (!ps.t[k].quoted && ieq(ps.t[k].s, "notify")) return MCIERR_NOTIFY_ON_AUTO_OPEN;
            MCIERROR r = do_open(type ? MCI_OPEN_TYPE : MCI_OPEN_ELEMENT, nullptr, type ? dev : str(), type ? str() : dev, str(), &d, slots, &l);
            if (r) return r;
            id = d->id;
            if (msg == MCI_PLAY) d->auto_open = true;
            else autoclose = true;
        }
    }

    /* keywords */
    MCIERROR r = 0;
    auto num_arg = [&](DWORD *v) -> MCIERROR {
        if (ps.i + 1 >= ps.t.size()) return MCIERR_BAD_INTEGER;
        if (!parse_int(ps.t[ps.i + 1].s, v)) return MCIERR_BAD_INTEGER;
        ps.i += 2;
        return 0;
    };
    enum { R_NONE, R_INT, R_BOOL, R_MODE, R_FORMAT, R_DEVTYPE, R_STR, R_RECT } rtype = R_NONE;
    std::vector<WCHAR> win_text, save_path;
    while (ps.more() && !r) {
        if (ps.is("notify")) { flags |= MCI_NOTIFY; ps.i++; continue; }
        if (ps.is("wait")) { if (flags & MCI_WAIT) { r = MCIERR_DUPLICATE_FLAGS; break; } flags |= MCI_WAIT; ps.i++; continue; }
        switch (msg) {
        case MCI_PLAY:
            if (ps.is("from")) { if ((r = num_arg(&pb.play.dwFrom))) break; flags |= MCI_FROM; }
            else if (ps.is("to")) { if ((r = num_arg(&pb.play.dwTo))) break; flags |= MCI_TO; }
            else if (ps.is("repeat")) { flags |= MCI_DGV_PLAY_REPEAT; ps.i++; }
            else if (ps.is("fullscreen") || ps.is("window")) ps.i++;
            else r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        case MCI_SEEK:
            if (ps.is2("to", "start")) { flags |= MCI_SEEK_TO_START; ps.i += 2; }
            else if (ps.is2("to", "end")) { flags |= MCI_SEEK_TO_END; ps.i += 2; }
            else if (ps.is("to")) { if ((r = num_arg(&pb.seek.dwTo))) break; flags |= MCI_TO; }
            else r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        case MCI_STATUS: {
            static const struct { const char *a, *b, *c; DWORD item; int rt; UINT dt; } items[] = {
                { "position", nullptr, nullptr, MCI_STATUS_POSITION, R_INT, 0 }, { "length", nullptr, nullptr, MCI_STATUS_LENGTH, R_INT, 0 },
                { "number", "of", "tracks", MCI_STATUS_NUMBER_OF_TRACKS, R_INT, 0 }, { "mode", nullptr, nullptr, MCI_STATUS_MODE, R_MODE, 0 },
                { "media", "present", nullptr, MCI_STATUS_MEDIA_PRESENT, R_BOOL, 0 }, { "time", "format", nullptr, MCI_STATUS_TIME_FORMAT, R_FORMAT, 0 },
                { "ready", nullptr, nullptr, MCI_STATUS_READY, R_BOOL, 0 }, { "current", "track", nullptr, MCI_STATUS_CURRENT_TRACK, R_INT, 0 },
                { "format", "tag", nullptr, MCI_WAVE_STATUS_FORMATTAG, R_INT, 0 }, { "channels", nullptr, nullptr, MCI_WAVE_STATUS_CHANNELS, R_INT, 0 },
                { "samplespersec", nullptr, nullptr, MCI_WAVE_STATUS_SAMPLESPERSEC, R_INT, 0 }, { "bytespersec", nullptr, nullptr, MCI_WAVE_STATUS_AVGBYTESPERSEC, R_INT, 0 },
                { "alignment", nullptr, nullptr, MCI_WAVE_STATUS_BLOCKALIGN, R_INT, 0 }, { "bitspersample", nullptr, nullptr, MCI_WAVE_STATUS_BITSPERSAMPLE, R_INT, 0 },
                { "level", nullptr, nullptr, MCI_WAVE_STATUS_LEVEL, R_INT, 0 }, { "tempo", nullptr, nullptr, MCI_SEQ_STATUS_TEMPO, R_INT, 0 },
                { "port", nullptr, nullptr, MCI_SEQ_STATUS_PORT, R_INT, 0 }, { "volume", nullptr, nullptr, 0x4019, R_INT, 0 },
                { "window", "handle", nullptr, 0x4001, R_INT, MCI_DEVTYPE_DIGITAL_VIDEO },
                { "frame", "rate", nullptr, MCI_DGV_STATUS_FRAME_RATE, R_INT, MCI_DEVTYPE_DIGITAL_VIDEO },
                { "bass", nullptr, nullptr, 0x401A, R_INT, MCI_DEVTYPE_DIGITAL_VIDEO },
                { "treble", nullptr, nullptr, 0x401B, R_INT, MCI_DEVTYPE_DIGITAL_VIDEO },
                { "audio", "stream", nullptr, 0x401D, R_INT, MCI_DEVTYPE_DIGITAL_VIDEO },
                { "audio", "source", nullptr, 0x401E, R_INT, MCI_DEVTYPE_DIGITAL_VIDEO },
            };
            if (ps.is("track")) { if ((r = num_arg(&pb.status.dwTrack))) break; flags |= MCI_TRACK; break; }
            if (ps.is("start")) { flags |= MCI_STATUS_START; ps.i++; break; }
            if (d && d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO && ps.is("nominal")) { flags |= MCI_DGV_STATUS_NOMINAL; ps.i++; break; }
            if (d && d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO && ps.is("left")) { flags |= 0x80000; ps.i++; break; }
            if (d && d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO && ps.is("right")) { flags |= 0x100000; ps.i++; break; }
            bool hit = false;
            for (auto &it : items) {
                if (it.dt && (!d || d->devtype != it.dt)) continue;
                size_t n = it.c ? 3 : it.b ? 2 : 1;
                if (ps.i + n > ps.t.size() || !ieq(ps.t[ps.i].s, it.a) || (it.b && !ieq(ps.t[ps.i + 1].s, it.b)) || (it.c && !ieq(ps.t[ps.i + 2].s, it.c))) continue;
                if (flags & MCI_STATUS_ITEM) { r = MCIERR_FLAGS_NOT_COMPATIBLE; hit = true; break; }
                pb.status.dwItem = it.item; flags |= MCI_STATUS_ITEM; rtype = (decltype(rtype))it.rt; ps.i += n; hit = true;
                break;
            }
            if (hit) break;
            DWORD v;   /* a numeric item ("status x 4") */
            if (parse_int(ps.t[ps.i].s, &v) && ps.t[ps.i].s.find(':') == str::npos) {
                if (flags & MCI_STATUS_ITEM) { r = MCIERR_FLAGS_NOT_COMPATIBLE; break; }
                if (v < 1 || v > 8) { r = MCIERR_BAD_CONSTANT; break; }
                pb.status.dwItem = v; flags |= MCI_STATUS_ITEM; ps.i++;
                rtype = v == MCI_STATUS_MODE ? R_MODE : v == MCI_STATUS_TIME_FORMAT ? R_FORMAT : v == MCI_STATUS_MEDIA_PRESENT || v == MCI_STATUS_READY ? R_BOOL : R_INT;
                break;
            }
            r = flags & MCI_STATUS_ITEM ? MCIERR_UNRECOGNIZED_KEYWORD : MCIERR_BAD_CONSTANT;   /* not a status item */
            break;
        }
        case MCI_SET:
            if (ps.is2("time", "format") && ps.i + 2 < ps.t.size()) {
                if (flags & MCI_SET_TIME_FORMAT) { r = MCIERR_FLAGS_NOT_COMPATIBLE; break; }
                str f = lower(ps.t[ps.i + 2].s);
                size_t used = 3;
                DWORD fmt;
                if (f == "milliseconds" || f == "ms") fmt = MCI_FORMAT_MILLISECONDS;
                else if (f == "bytes") fmt = MCI_FORMAT_BYTES;
                else if (f == "samples") fmt = MCI_FORMAT_SAMPLES;
                else if (f == "song" && ps.i + 3 < ps.t.size() && ieq(ps.t[ps.i + 3].s, "pointer")) { fmt = MCI_SEQ_FORMAT_SONGPTR; used = 4; }
                else if (f == "frames") fmt = 3; else if (f == "hms") fmt = 1; else if (f == "msf") fmt = 2; else if (f == "tmsf") fmt = 10;
                else if (f == "smpte") { fmt = 6; if (ps.i + 3 < ps.t.size()) used = 4; }
                else { r = MCIERR_BAD_CONSTANT; break; }
                pb.set.dwTimeFormat = fmt; flags |= MCI_SET_TIME_FORMAT; ps.i += used;
            } else if (ps.is("audio") && ps.i + 2 < ps.t.size()) {
                flags |= MCI_SET_AUDIO;
                str w = lower(ps.t[ps.i + 1].s);
                pb.set.dwAudio = w == "left" ? 1 : w == "right" ? 2 : 0;
                str o = lower(ps.t[ps.i + 2].s);
                if (o == "on") flags |= MCI_SET_ON; else if (o == "off") flags |= MCI_SET_OFF; else { r = MCIERR_BAD_CONSTANT; break; }
                ps.i += 3;
            } else if (ps.is2("door", "open")) { flags |= MCI_SET_DOOR_OPEN; ps.i += 2; }
            else if (ps.is2("door", "closed")) { flags |= MCI_SET_DOOR_CLOSED; ps.i += 2; }
            else if (ps.is("video") && ps.i + 1 < ps.t.size()) { flags |= MCI_SET_VIDEO | (ieq(ps.t[ps.i + 1].s, "off") ? MCI_SET_OFF : MCI_SET_ON); ps.i += 2; }
            else if (ps.is("tempo")) { if ((r = num_arg(&pb.set.dwTempo))) break; flags |= MCI_SEQ_SET_TEMPO; }
            else if (ps.is2("format", "tag") && ps.i + 2 < ps.t.size()) {
                DWORD v; str f = ps.t[ps.i + 2].s;
                if (ieq(f, "pcm")) v = 1; else if (!parse_int(f, &v)) { r = MCIERR_BAD_INTEGER; break; }
                pb.wset.wFormatTag = (WORD)v; flags |= MCI_WAVE_SET_FORMATTAG; ps.i += 3;
            } else if (ps.is("channels") || ps.is("samplespersec") || ps.is("bytespersec") || ps.is("alignment") || ps.is("bitspersample")) {
                str k = lower(ps.t[ps.i].s); DWORD v;
                if ((r = num_arg(&v))) break;
                if (k == "channels") { pb.wset.nChannels = (WORD)v; flags |= MCI_WAVE_SET_CHANNELS; }
                else if (k == "samplespersec") { pb.wset.nSamplesPerSec = v; flags |= MCI_WAVE_SET_SAMPLESPERSEC; }
                else if (k == "bytespersec") { pb.wset.nAvgBytesPerSec = v; flags |= MCI_WAVE_SET_AVGBYTESPERSEC; }
                else if (k == "alignment") { pb.wset.nBlockAlign = (WORD)v; flags |= MCI_WAVE_SET_BLOCKALIGN; }
                else { pb.wset.wBitsPerSample = (WORD)v; flags |= MCI_WAVE_SET_BITSPERSAMPLE; }
            } else if (ps.is("input") || ps.is("output")) { DWORD v; if ((r = num_arg(&v))) break; }
            else r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        case MCI_GETDEVCAPS: {
            static const struct { const char *a, *b; DWORD item; int rt; } items[] = {
                { "can", "record", MCI_GETDEVCAPS_CAN_RECORD, R_BOOL }, { "has", "audio", MCI_GETDEVCAPS_HAS_AUDIO, R_BOOL },
                { "has", "video", MCI_GETDEVCAPS_HAS_VIDEO, R_BOOL }, { "device", "type", MCI_GETDEVCAPS_DEVICE_TYPE, R_DEVTYPE },
                { "uses", "files", MCI_GETDEVCAPS_USES_FILES, R_BOOL }, { "compound", "device", MCI_GETDEVCAPS_COMPOUND_DEVICE, R_BOOL },
                { "can", "eject", MCI_GETDEVCAPS_CAN_EJECT, R_BOOL }, { "can", "play", MCI_GETDEVCAPS_CAN_PLAY, R_BOOL },
                { "can", "save", MCI_GETDEVCAPS_CAN_SAVE, R_BOOL },
            };
            bool hit = false;
            for (auto &it : items) if (ps.is2(it.a, it.b)) {
                if (flags & MCI_GETDEVCAPS_ITEM) { r = MCIERR_FLAGS_NOT_COMPATIBLE; hit = true; break; }
                pb.caps.dwItem = it.item; flags |= MCI_GETDEVCAPS_ITEM; rtype = (decltype(rtype))it.rt; ps.i += 2; hit = true; break;
            }
            if (!hit) r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        }
        case MCI_INFO:
            if (ps.is("product")) flags |= MCI_INFO_PRODUCT;
            else if (ps.is("file")) flags |= MCI_INFO_FILE;
            else if (ps.is("version")) flags |= 0x400000;
            else if (ps.is("name")) flags |= MCI_INFO_NAME;
            else if (ps.is("copyright")) flags |= MCI_INFO_COPYRIGHT;
            else if (ps.is("text")) flags |= 0x10000;
            else { r = MCIERR_UNRECOGNIZED_KEYWORD; break; }
            ps.i++; rtype = R_STR;
            break;
        case MCI_SYSINFO:
            if (ps.is("quantity")) { flags |= MCI_SYSINFO_QUANTITY; ps.i++; }
            else if (ps.is("open")) { flags |= MCI_SYSINFO_OPEN; ps.i++; }
            else if (ps.is("installname")) { flags |= MCI_SYSINFO_INSTALLNAME; ps.i++; }
            else if (ps.is("name")) { if ((r = num_arg(&pb.sys.dwNumber))) break; flags |= MCI_SYSINFO_NAME; }
            else r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        case MCI_SETAUDIO:
            if (ps.is("volume")) {
                ps.i++;
                if (ps.is("to")) ps.i++;
                if (!ps.more() || !parse_int(ps.t[ps.i].s, &pb.sa.dwValue)) { r = MCIERR_BAD_INTEGER; break; }
                ps.i++;
                pb.sa.dwItem = MCI_DGV_SETAUDIO_VOLUME; flags |= MCI_DGV_SETAUDIO_ITEM | MCI_DGV_SETAUDIO_VALUE;
            } else if (ps.is("left")) { flags |= MCI_DGV_SETAUDIO_LEFT; ps.i++; }
            else if (ps.is("right")) { flags |= MCI_DGV_SETAUDIO_RIGHT; ps.i++; }
            else if (ps.is("on")) { flags |= MCI_SET_ON; ps.i++; }
            else if (ps.is("off")) { flags |= MCI_SET_OFF; ps.i++; }
            else if (ps.is("over")) { if ((r = num_arg(&pb.sa.dwOver))) break; flags |= 0x10000; }
            else if (ps.is("treble")) {
                ps.i++; if (ps.is("to")) ps.i++;
                if (!ps.more() || !parse_int(ps.t[ps.i].s, &pb.sa.dwValue)) { r = MCIERR_BAD_INTEGER; break; }
                ps.i++; pb.sa.dwItem = MCI_DGV_SETAUDIO_TREBLE; flags |= MCI_DGV_SETAUDIO_ITEM | MCI_DGV_SETAUDIO_VALUE;
            } else if (ps.is("bass")) {
                ps.i++; if (ps.is("to")) ps.i++;
                if (!ps.more() || !parse_int(ps.t[ps.i].s, &pb.sa.dwValue)) { r = MCIERR_BAD_INTEGER; break; }
                ps.i++; pb.sa.dwItem = MCI_DGV_SETAUDIO_BASS; flags |= MCI_DGV_SETAUDIO_ITEM | MCI_DGV_SETAUDIO_VALUE;
            } else if (ps.is("source")) {
                ps.i++; if (ps.is("to")) ps.i++;
                if (!ps.more()) { r = MCIERR_MISSING_PARAMETER; break; }
                str sv = lower(ps.t[ps.i].s);
                if (sv == "stereo") pb.sa.dwValue = MCI_DGV_SETAUDIO_SOURCE_STEREO;
                else if (sv == "left") pb.sa.dwValue = MCI_DGV_SETAUDIO_SOURCE_LEFT;
                else if (sv == "right") pb.sa.dwValue = MCI_DGV_SETAUDIO_SOURCE_RIGHT;
                else if (sv == "average") pb.sa.dwValue = MCI_DGV_SETAUDIO_SOURCE_AVERAGE;
                else if (!parse_int(sv, &pb.sa.dwValue)) { r = MCIERR_BAD_CONSTANT; break; }
                ps.i++; pb.sa.dwItem = MCI_DGV_SETAUDIO_SOURCE; flags |= MCI_DGV_SETAUDIO_ITEM | MCI_DGV_SETAUDIO_VALUE;
            } else if (ps.is("stream")) {
                ps.i++; if (ps.is("to")) ps.i++;
                if (!ps.more() || !parse_int(ps.t[ps.i].s, &pb.sa.dwValue)) { r = MCIERR_BAD_INTEGER; break; }
                ps.i++; pb.sa.dwItem = MCI_DGV_SETAUDIO_STREAM; flags |= MCI_DGV_SETAUDIO_ITEM | MCI_DGV_SETAUDIO_VALUE;
            }
            else r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        case MCI_RECORD:
            if (ps.is("from")) { if ((r = num_arg(&pb.rec.dwFrom))) break; flags |= MCI_FROM; }
            else if (ps.is("to")) { if ((r = num_arg(&pb.rec.dwTo))) break; flags |= MCI_TO; }
            else if (ps.is("insert") || ps.is("overwrite")) ps.i++;
            else r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        case MCI_SAVE:
            if (!(flags & MCI_SAVE_FILE)) {
                save_path = to_w(ps.t[ps.i].s);
                if (save_path.empty()) { r = MCIERR_OUT_OF_MEMORY; break; }
                pb.save.lpfilename = save_path.data();
                flags |= MCI_SAVE_FILE;
                ps.i++;
            } else r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        case MCI_STEP:
            if (ps.is("by")) { if ((r = num_arg(&pb.step.dwFrames))) break; flags |= MCI_DGV_STEP_FRAMES; }
            else if (ps.is("reverse")) { flags |= MCI_DGV_STEP_REVERSE; ps.i++; }
            else if (ps.is("test")) { flags |= MCI_TEST; ps.i++; }
            else r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        case MCI_PUT:
            if (ps.is("window")) { flags |= MCI_DGV_PUT_WINDOW; ps.i++; }
            else if (ps.is("destination")) { flags |= MCI_DGV_PUT_DESTINATION; ps.i++; }
            else if (ps.is("source")) { flags |= MCI_DGV_PUT_SOURCE; ps.i++; }
            else if (ps.is("frame")) { flags |= 0x80000; ps.i++; }
            else if (ps.is("video")) { flags |= 0x100000; ps.i++; }
            else if (ps.is("at")) {
                LONG vals[4]; int n = 0; ps.i++;
                while (n < 4 && ps.more() && parse_signed(ps.t[ps.i].s, &vals[n])) { n++; ps.i++; }
                if (n < 4) { r = MCIERR_BAD_INTEGER; break; }
                pb.rect.rc = { vals[0], vals[1], vals[2], vals[3] };
                flags |= MCI_DGV_RECT;
            } else r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        case MCI_WHERE:
            if (ps.is("window")) { flags |= MCI_DGV_WHERE_WINDOW; rtype = R_RECT; ps.i++; }
            else if (ps.is("destination")) { flags |= MCI_DGV_WHERE_DESTINATION; rtype = R_RECT; ps.i++; }
            else if (ps.is("source")) { flags |= MCI_DGV_WHERE_SOURCE; rtype = R_RECT; ps.i++; }
            else if (ps.is("frame")) { flags |= MCI_DGV_WHERE_FRAME; rtype = R_RECT; ps.i++; }
            else if (ps.is("video")) { flags |= MCI_DGV_WHERE_VIDEO; rtype = R_RECT; ps.i++; }
            else r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        case MCI_WINDOW:
            if (ps.is("handle")) {
                if (ps.i + 1 >= ps.t.size()) { r = MCIERR_MISSING_STRING_ARGUMENT; break; }
                if (ieq(ps.t[ps.i + 1].s, "default")) pb.win.hWnd = nullptr;
                else {
                    uintptr_t hp = 0;
                    if (!parse_ptr(ps.t[ps.i + 1].s, &hp)) { r = MCIERR_BAD_INTEGER; break; }
                    pb.win.hWnd = (HWND)hp;
                }
                flags |= MCI_DGV_WINDOW_HWND; ps.i += 2;
            } else if (ps.is("text")) {
                if (ps.i + 1 >= ps.t.size()) { r = MCIERR_MISSING_STRING_ARGUMENT; break; }
                win_text = to_w(ps.t[ps.i + 1].s);
                if (win_text.empty()) { r = MCIERR_OUT_OF_MEMORY; break; }
                pb.win.lpstrText = win_text.data();
                flags |= MCI_DGV_WINDOW_TEXT; ps.i += 2;
            } else if (ps.is("state")) {
                if (ps.i + 1 >= ps.t.size()) { r = MCIERR_MISSING_STRING_ARGUMENT; break; }
                DWORD st = 0; size_t used = 2;
                str sv = lower(ps.t[ps.i + 1].s);
                if (sv == "hide") st = 0;
                else if (sv == "show") st = 5;
                else if (sv == "iconic" || sv == "minimized") st = 6;
                else if (sv == "maximized") st = 3;
                else if (sv == "restore") st = 9;
                else if (sv == "default") st = 1;
                else if (sv == "no" && ps.i + 2 < ps.t.size() && ieq(ps.t[ps.i + 2].s, "action")) { st = 4; used = 3; }
                else if (sv == "no" && ps.i + 2 < ps.t.size() && ieq(ps.t[ps.i + 2].s, "activate")) { st = 8; used = 3; }
                else if (!parse_int(sv, &st)) { r = MCIERR_BAD_CONSTANT; break; }
                pb.win.nCmdShow = st; flags |= MCI_DGV_WINDOW_STATE; ps.i += used;
            } else r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        default:
            r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        }
    }
    if (!r && msg == MCI_SYSINFO && !result) r = MCIERR_PARAM_OVERFLOW;
    str out;
    if (!r) {
        cx.ret = (msg == MCI_INFO || msg == MCI_SYSINFO) ? &out : nullptr;
        r = command(id, msg, flags, (DWORD_PTR)&pb, cx);
    }
    if (!r && result) {
        switch (msg == MCI_STATUS || msg == MCI_GETDEVCAPS || msg == MCI_WHERE ? rtype : (msg == MCI_INFO || msg == MCI_SYSINFO) ? R_STR : R_NONE) {
        case R_INT: {
            char nbuf[32];
            int n = snprintf(nbuf, sizeof nbuf, "%lu", msg == MCI_STATUS ? (unsigned long)pb.status.dwReturn : (unsigned long)pb.caps.dwReturn);
            if (n > 0 && tt::try_str_reserve(*result, (size_t)n)) result->assign(nbuf, (size_t)n);
            else if (n > 0) r = MCIERR_OUT_OF_MEMORY;
            break;
        }
        case R_BOOL: *result = (msg == MCI_STATUS ? pb.status.dwReturn : pb.caps.dwReturn) ? "true" : "false"; break;
        case R_MODE: {
            const char *mn = mode_name((DWORD)pb.status.dwReturn);
            size_t ml = strlen(mn);
            if (tt::try_str_reserve(*result, ml)) result->assign(mn, ml);
            else r = MCIERR_OUT_OF_MEMORY;
            break;
        }
        case R_FORMAT: {
            const char *fn = format_name((DWORD)pb.status.dwReturn);
            size_t fl = strlen(fn);
            if (tt::try_str_reserve(*result, fl)) result->assign(fn, fl);
            else r = MCIERR_OUT_OF_MEMORY;
            break;
        }
        case R_DEVTYPE: {
            const char *n = devtype_name(pb.caps.dwReturn);
            if (!n) n = "other";
            size_t nl = strlen(n);
            if (tt::try_str_reserve(*result, nl)) result->assign(n, nl);
            else r = MCIERR_OUT_OF_MEMORY;
            break;
        }
        case R_STR: *result = std::move(out); break;
        case R_RECT: {
            char rbuf[64];
            int n = snprintf(rbuf, sizeof rbuf, "%d %d %d %d",
                             (int)pb.rect.rc.left, (int)pb.rect.rc.top,
                             (int)pb.rect.rc.right, (int)pb.rect.rc.bottom);
            if (n > 0 && tt::try_str_reserve(*result, (size_t)n)) result->assign(rbuf, (size_t)n);
            else if (n > 0) r = MCIERR_OUT_OF_MEMORY;
            break;
        }
        default: break;
        }
    }
    if (autoclose) {
        Device *ad = by_id(id);
        if (ad) destroy(ad, slots, &l);
    }
    return r;
}

/* ------------------------------------------------------------------ error strings */
const char *error_string(DWORD e)
{
    switch (e) {
    case 0: return "The specified command was carried out.";
    case MCIERR_INVALID_DEVICE_ID: return "Invalid MCI device ID.  Use the ID returned when opening the MCI device.";
    case MCIERR_UNRECOGNIZED_KEYWORD: return "The driver cannot recognize the specified command parameter.";
    case MCIERR_UNRECOGNIZED_COMMAND: return "The driver cannot recognize the specified command.";
    case MCIERR_HARDWARE: return "There is a problem with your media device.  Make sure it is working correctly or contact the device manufacturer.";
    case MCIERR_INVALID_DEVICE_NAME: return "The specified device is not open or is not recognized by MCI.";
    case MCIERR_OUT_OF_MEMORY: return "Not enough memory available for this task.  Quit one or more applications to increase available memory, and then try again.";
    case MCIERR_DEVICE_OPEN: return "The device name is already being used as an alias by this application.  Use a unique alias.";
    case MCIERR_CANNOT_LOAD_DRIVER: return "The specified device driver will not load properly.";
    case MCIERR_MISSING_COMMAND_STRING: return "No command was specified.";
    case MCIERR_PARAM_OVERFLOW: return "The output string was too large to fit in the return buffer.  Increase the size of the buffer.";
    case MCIERR_MISSING_STRING_ARGUMENT: return "The specified command requires a character-string parameter.  Please provide one.";
    case MCIERR_BAD_INTEGER: return "The specified integer is invalid for this command.";
    case MCIERR_PARSER_INTERNAL: return "The device driver returned an invalid return type.  Check with the device manufacturer about obtaining a new driver.";
    case MCIERR_DRIVER_INTERNAL: return "There is a problem with the device driver.  Check with the device manufacturer about obtaining a new driver.";
    case MCIERR_MISSING_PARAMETER: return "The specified command requires a parameter.  Please supply one.";
    case MCIERR_UNSUPPORTED_FUNCTION: return "The MCI device you are using does not support the specified command.";
    case MCIERR_FILE_NOT_FOUND: return "Cannot find the specified file.  Make sure the path and filename are correct.";
    case MCIERR_DEVICE_NOT_READY: return "The device driver is not ready.";
    case MCIERR_INTERNAL: return "A problem occurred in initializing MCI.  Try restarting Windows.";
    case MCIERR_DRIVER: return "There is a problem with the device driver.  The driver has closed.  Cannot access error.";
    case MCIERR_CANNOT_USE_ALL: return "Cannot use 'all' as the device name with the specified command.";
    case MCIERR_MULTIPLE: return "Errors occurred in more than one device.  Specify each command and device separately to determine which devices caused the error.";
    case MCIERR_EXTENSION_NOT_FOUND: return "Cannot determine the device type from the given filename extension.";
    case MCIERR_OUTOFRANGE: return "The specified parameter is out of range for the specified command.";
    case MCIERR_FLAGS_NOT_COMPATIBLE: return "The specified parameters cannot be used together.";
    case MCIERR_FILE_NOT_SAVED: return "Cannot save the specified file.  Make sure you have enough disk space or are still connected to the network.";
    case MCIERR_DEVICE_TYPE_REQUIRED: return "Cannot find the specified device.  Make sure it is installed or that the device name is spelled correctly.";
    case MCIERR_DEVICE_LOCKED: return "The specified device is now being closed.  Wait a few seconds, and then try again.";
    case MCIERR_DUPLICATE_ALIAS: return "The specified alias is already being used in this application.  Use a unique alias.";
    case MCIERR_BAD_CONSTANT: return "The specified parameter is invalid for this command.";
    case MCIERR_MUST_USE_SHAREABLE: return "The device driver is already in use.  To share it, use the 'shareable' parameter with each 'open' command.";
    case MCIERR_MISSING_DEVICE_NAME: return "The specified command requires an alias, file, driver, or device name.  Please supply one.";
    case MCIERR_BAD_TIME_FORMAT: return "The specified value for the time format is invalid.  Refer to the MCI documentation for valid formats.";
    case MCIERR_NO_CLOSING_QUOTE: return "A closing double-quotation mark is missing from the parameter value.  Please supply one.";
    case MCIERR_DUPLICATE_FLAGS: return "A parameter or value was specified twice.  Only specify it once.";
    case MCIERR_INVALID_FILE: return "The specified file cannot be played on the specified MCI device.  The file may be corrupt, not in the correct format, or no file handler available for this format.";
    case MCIERR_NULL_PARAMETER_BLOCK: return "A null parameter block was passed to MCI.";
    case MCIERR_UNNAMED_RESOURCE: return "Cannot save an unnamed file.  Supply a filename.";
    case MCIERR_NEW_REQUIRES_ALIAS: return "You must specify an alias when using the 'new' parameter.";
    case MCIERR_NOTIFY_ON_AUTO_OPEN: return "Cannot use the 'notify' flag with auto-opened devices.";
    case MCIERR_NO_ELEMENT_ALLOWED: return "Cannot use a filename with the specified device.";
    case MCIERR_NONAPPLICABLE_FUNCTION: return "Cannot carry out the commands in the order specified.  Correct the command sequence, and then try again.";
    case MCIERR_ILLEGAL_FOR_AUTO_OPEN: return "Cannot carry out the specified command on an auto-opened device.  Wait until the device is closed, and then try again.";
    case MCIERR_FILENAME_REQUIRED: return "The filename is invalid.  Make sure the filename is not longer than 8 characters, followed by a period and an extension.";
    case MCIERR_EXTRA_CHARACTERS: return "Cannot specify extra characters after a string enclosed in quotation marks.";
    case MCIERR_DEVICE_NOT_INSTALLED: return "The specified device is not installed on the system.  Use the Drivers option in Control Panel to install the device.";
    case MCIERR_GET_CD: return "Cannot access the specified file or MCI device.  Try changing directories or restarting your computer.";
    case MCIERR_SET_CD: return "Cannot access the specified file or MCI device because the application cannot change directories.";
    case MCIERR_SET_DRIVE: return "Cannot access specified file or MCI device because the application cannot change drives.";
    case MCIERR_DEVICE_LENGTH: return "Specify a device or driver name that is less than 79 characters.";
    case MCIERR_DEVICE_ORD_LENGTH: return "Specify a device or driver name that is less than 69 characters.";
    case MCIERR_NO_INTEGER: return "The specified command requires an integer parameter.  Please provide one.";
    case MCIERR_WAVE_OUTPUTSINUSE: return "All wave devices that can play files in the current format are in use.  Wait until a wave device is free, and then try again.";
    case MCIERR_WAVE_SETOUTPUTINUSE: return "Cannot set the current wave device for play back because it is in use.  Wait until the device is free, and then try again.";
    case MCIERR_WAVE_INPUTSINUSE: return "All wave devices that can record files in the current format are in use.  Wait until a wave device is free, and then try again.";
    case MCIERR_WAVE_SETINPUTINUSE: return "Cannot set the current wave device for recording because it is in use.  Wait until the device is free, and then try again.";
    case MCIERR_WAVE_OUTPUTUNSPECIFIED: return "Any compatible waveform playback device may be used.";
    case MCIERR_WAVE_INPUTUNSPECIFIED: return "Any compatible waveform recording device may be used.";
    case MCIERR_WAVE_OUTPUTSUNSUITABLE: return "No wave device that can play files in the current format is installed.  Use the Drivers option to install the wave device.";
    case MCIERR_WAVE_SETOUTPUTUNSUITABLE: return "The device you are trying to play to cannot recognize the current file format.";
    case MCIERR_WAVE_INPUTSUNSUITABLE: return "No wave device that can record files in the current format is installed.  Use the Drivers option to install the wave device.";
    case MCIERR_WAVE_SETINPUTUNSUITABLE: return "The device you are trying to record from cannot recognize the current file format.";
    case MCIERR_SEQ_DIV_INCOMPATIBLE: return "The time formats of the \"song pointer\" and SMPTE are mutually exclusive.  You can't use them together.";
    case MCIERR_SEQ_PORT_INUSE: return "The specified MIDI port is already in use.  Wait until it is free; then try again.";
    case MCIERR_SEQ_PORT_NONEXISTENT: return "The specified MIDI device is not installed on the system.  Use the Drivers option from the Control Panel to install a MIDI device.";
    case MCIERR_SEQ_PORT_MAPNODEVICE: return "The current MIDI Mapper setup refers to a MIDI device that is not installed on the system.";
    case MCIERR_SEQ_PORT_MISCERROR: return "An error occurred with the specified port.";
    case MCIERR_SEQ_TIMER: return "All multimedia timers are being used by other applications.  Quit one of these applications; then, try again.";
    case MCIERR_SEQ_PORTUNSPECIFIED: return "There is no current MIDI port.";
    case MCIERR_SEQ_NOMIDIPRESENT: return "There are no MIDI devices installed on the system.  Use the Drivers option from the Control Panel to install a MIDI driver.";
    case MCIERR_NO_WINDOW: return "There is no display window.";
    case MCIERR_CREATEWINDOW: return "Could not create or use window.";
    case MCIERR_FILE_READ: return "Cannot read the specified file.  Make sure the file is still present, or check your disk or network connection.";
    case MCIERR_FILE_WRITE: return "Cannot write to the specified file.  Make sure you have enough disk space or are still connected to the network.";
    case MCIERR_NO_IDENTITY: return "No identity.";
    default: return e > 0xFFFFu ? "An MCI driver error occurred." : nullptr;
    }
}

} // namespace

/* ================================================================== exports */
static WINAPI MCIERROR tt_mciSendCommandW(UINT id, UINT msg, DWORD_PTR flags, DWORD_PTR param) { mci_drain_retired_io(); return send_command(id, msg, (DWORD)flags, param, true); }
static WINAPI MCIERROR tt_mciSendCommandA(UINT id, UINT msg, DWORD_PTR flags, DWORD_PTR param) { mci_drain_retired_io(); return send_command(id, msg, (DWORD)flags, param, false); }
static WINAPI MCIERROR tt_mciSendStringW(const WCHAR *cmd, WCHAR *ret, UINT size, HWND cb)
{
    mci_drain_retired_io();
    if (ret && size) {
        WCHAR z = 0;
        if (!tt_probe_poke_copy(ret, &z, sizeof z)) return MCIERR_PARAM_OVERFLOW;
    }
    bool oom = false;
    str cmd_u8;
    while (!peek_guest_str_u8(cmd, true, cmd_u8, &oom)) {
        if (oom) return MCIERR_OUT_OF_MEMORY;
        str().swap(cmd_u8);
        raise_guest_fault_at(false, cmd);
    }
    str out;
    MCIERROR r = send_string(cmd_u8, ret ? &out : nullptr, cb);
    if (r) return r;
    if (ret && size && !put_str(out, ret, size, true)) return MCIERR_PARAM_OVERFLOW;
    return 0;
}
static WINAPI MCIERROR tt_mciSendStringA(const char *cmd, char *ret, UINT size, HWND cb)
{
    mci_drain_retired_io();
    if (ret && size) {
        char z = 0;
        if (!tt_probe_poke_copy(ret, &z, sizeof z)) return MCIERR_PARAM_OVERFLOW;
    }
    bool oom = false;
    str cmd_u8;
    while (!peek_guest_str_u8(cmd, false, cmd_u8, &oom)) {
        if (oom) return MCIERR_OUT_OF_MEMORY;
        str().swap(cmd_u8);
        raise_guest_fault_at(false, cmd);
    }
    str out;
    MCIERROR r = send_string(cmd_u8, ret ? &out : nullptr, cb);
    if (r) return r;
    if (ret && size && !put_str(out, ret, size, false)) return MCIERR_PARAM_OVERFLOW;
    return 0;
}
static WINAPI BOOL tt_mciGetErrorStringW(MCIERROR e, WCHAR *buf, UINT size)
{
    const char *s = error_string(e);
    if (buf && size && !s) {
        WCHAR z = 0;
        (void)tt_probe_poke_copy(buf, &z, sizeof z);   /* an unknown code: the empty string (Win11 26100) */
    }
    if (!buf || !s) return FALSE;
    if (!size) return TRUE;
    if (size == 1) {
        WCHAR z = 0;
        (void)tt_probe_poke_copy(buf, &z, sizeof z);
        return FALSE;
    }
    std::u16string w;
    if (!tt_utf8_to_u16(s, w)) return FALSE;
    size_t n = std::min<size_t>(w.size(), size - 1);
    if (n < w.size()) w.resize(n);
    return tt_probe_poke_copy(buf, w.c_str(), (n + 1) * sizeof(WCHAR)) ? TRUE : FALSE;
}
static WINAPI BOOL tt_mciGetErrorStringA(MCIERROR e, char *buf, UINT size)
{
    const char *s = error_string(e);
    if (buf && size && !s) {
        char z = 0;
        (void)tt_probe_poke_copy(buf, &z, sizeof z);   /* an unknown code: the empty string (Win11 26100) */
    }
    if (!buf || !s) return FALSE;
    if (!size) return TRUE;
    if (size == 1) {
        char z = 0;
        (void)tt_probe_poke_copy(buf, &z, sizeof z);
        return FALSE;
    }
    size_t slen = strlen(s);
    size_t n = std::min<size_t>(slen, size - 1);
    if (n == slen) return tt_probe_poke_copy(buf, s, n + 1) ? TRUE : FALSE;
    std::string cut;
    if (!tt::try_str_reset_resize(cut, n)) return FALSE;
    memcpy(&cut[0], s, n);
    return tt_probe_poke_copy(buf, cut.c_str(), n + 1) ? TRUE : FALSE;
}
static UINT device_id(const str &name)
{
    if (name.empty()) return 0;
    if (ieq(name, "all")) return MCI_ALL_DEVICE_ID;
    MciSlots slots;
    tt::UnwindLock l(cmd_lock);
    reap(slots, &l);
    Device *d = by_alias(name);
    return d ? d->id : 0;
}
static WINAPI UINT tt_mciGetDeviceIDW(const WCHAR *name)
{
    mci_drain_retired_io();
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    bool oom = false;
    str s;
    while (!peek_guest_str_u8(name, true, s, &oom)) {
        if (oom) return 0;
        str().swap(s);
        raise_guest_fault_at(false, name);
    }
    return device_id(s);
}
static WINAPI UINT tt_mciGetDeviceIDA(const char *name)
{
    mci_drain_retired_io();
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    bool oom = false;
    str s;
    while (!peek_guest_str_u8(name, false, s, &oom)) {
        if (oom) return 0;
        str().swap(s);
        raise_guest_fault_at(false, name);
    }
    return device_id(s);
}
static UINT device_id_from_elem(DWORD elem, const str &tname)
{
    if (tname.empty()) return 0;
    MciSlots slots;
    tt::UnwindLock l(cmd_lock);
    reap(slots, &l);
    for (Device *d : devices) {
        if (!d->closed && d->has_element_id && d->element_id == elem && ieq(d->type, tname))
            return d->id;
    }
    return 0;
}
static WINAPI UINT tt_mciGetDeviceIDFromElementIDW(DWORD elem, const WCHAR *type)
{
    if (!type) return 0;
    str tname;
    bool oom = false;
    if (!peek_guest_str_u8(type, true, tname, &oom)) return 0;
    return device_id_from_elem(elem, tname);
}
static WINAPI UINT tt_mciGetDeviceIDFromElementIDA(DWORD elem, const char *type)
{
    if (!type) return 0;
    str tname;
    bool oom = false;
    if (!peek_guest_str_u8(type, false, tname, &oom)) return 0;
    return device_id_from_elem(elem, tname);
}
static WINAPI BOOL tt_mciSetYieldProc(UINT id, void *proc, DWORD data)
{
    tt::UnwindLock l(cmd_lock);
    Device *d = by_id(id);
    if (!d) return FALSE;
    d->yield_proc = proc; d->yield_data = data;
    return TRUE;
}
static WINAPI void *tt_mciGetYieldProc(UINT id, DWORD *data)
{
    if (data && !tt_mem_writable(data, sizeof *data)) return nullptr;
    void *proc = nullptr;
    DWORD ydata = 0;
    {
        tt::UnwindLock l(cmd_lock);
        Device *d = by_id(id);
        if (!d) return nullptr;
        proc = d->yield_proc;
        ydata = d->yield_data;
    }
    if (data && !tt_probe_poke_copy(data, &ydata, sizeof ydata)) return nullptr;
    return proc;
}
static WINAPI HANDLE tt_mciGetCreatorTask(UINT id)
{
    tt::UnwindLock l(cmd_lock);
    return by_id(id) ? (HANDLE)(ULONG_PTR)K32(DWORD (WINAPI *)(void), "GetCurrentThreadId")() : nullptr;
}
static WINAPI BOOL tt_mciExecute(const char *cmd)
{
    MCIERROR r = tt_mciSendStringA(cmd, nullptr, 0, nullptr);
    if (r) { char msg[256]; tt_mciGetErrorStringA(r, msg, sizeof msg); api<int (WINAPI *)(HWND, const char *, const char *, UINT), "user32", "MessageBoxA">()(nullptr, msg, "MCI", 0x10); return FALSE; }
    return TRUE;
}
/* driver-side helpers: Titania's MCI drivers are builtin, installable MCI drivers are not loaded */
static WINAPI BOOL tt_mciDriverNotify(HWND cb, UINT id, UINT status)
{
    if (!cb) return TRUE;
    if (!api<BOOL (WINAPI *)(HWND), "user32", "IsWindow">()(cb)) {
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return FALSE;
    }
    post_notify(cb, status, id);
    return TRUE;
}
/* the device's yield procedure decides whether a waiting driver should break off (nonzero: break);
 * called without the lock, the procedure may send MCI commands */
static WINAPI UINT tt_mciDriverYield(UINT id)
{
    void *proc; DWORD data;
    { tt::UnwindLock l(cmd_lock); Device *d = by_id(id); proc = d ? d->yield_proc : nullptr; data = d ? d->yield_data : 0; }
    if (!proc) {   /* no procedure: deliver pending sent messages, so a waiting driver keeps its windows answering */
        char msg[48];
        api<BOOL (WINAPI *)(void *, HWND, UINT, UINT, UINT), "user32", "PeekMessageW">()(msg, nullptr, 0, 0, 1 /* PM_REMOVE */ | 0x400000 /* PM_QS_SENDMESSAGE */);
        return 0;
    }
    if (!tt_code_callable(proc)) return 0;
    tt::AppCall app;
    return ((UINT (WINAPI *)(UINT, DWORD))proc)(id, data);
}
static WINAPI DWORD_PTR tt_mciGetDriverData(UINT id)
{
    tt::UnwindLock l(cmd_lock);
    Device *d = by_id(id);
    return d ? d->driver_data : 0;
}
static WINAPI BOOL tt_mciSetDriverData(UINT id, DWORD_PTR data)
{
    tt::UnwindLock l(cmd_lock);
    Device *d = by_id(id);
    if (!d) return FALSE;
    d->driver_data = data;
    return TRUE;
}
/* command tables: an RCDATA resource of a driver module, kept loaded until freed. Titania's parser knows
 * the builtin devices' commands; a loaded table is held for its driver, which is all mciwave/mciseq do. */
constexpr UINT MCI_NO_COMMAND_TABLE = 0xFFFFFFFF;
static std::vector<const void *> cmd_tables;
static WINAPI UINT tt_mciLoadCommandResource(HMODULE inst, const WCHAR *name, UINT type)
{
    (void)type;
    if (!name) return MCI_NO_COMMAND_TABLE;
    HANDLE rs = K32(HANDLE (WINAPI *)(HMODULE, const WCHAR *, const WCHAR *), "FindResourceW")(inst, name, (const WCHAR *)10 /* RT_RCDATA */);
    HANDLE g = rs ? K32(HANDLE (WINAPI *)(HMODULE, HANDLE), "LoadResource")(inst, rs) : nullptr;
    const void *t = g ? K32(const void *(WINAPI *)(HANDLE), "LockResource")(g) : nullptr;
    if (!t) return MCI_NO_COMMAND_TABLE;
    tt::UnwindLock l(cmd_lock);
    if (cmd_tables.empty()) {
        if (!tt::try_vec_grow(cmd_tables, 1u)) return MCI_NO_COMMAND_TABLE;
        cmd_tables.push_back(nullptr);   /* 0 is the core table */
    }
    for (size_t i = 1; i < cmd_tables.size(); i++) if (!cmd_tables[i]) {
        cmd_tables[i] = t;
        return (UINT)i;
    }
    if (cmd_tables.size() >= (size_t)MCI_NO_COMMAND_TABLE ||
        !tt::try_vec_grow(cmd_tables, cmd_tables.size() + 1u))
        return MCI_NO_COMMAND_TABLE;
    cmd_tables.push_back(t);
    return (UINT)(cmd_tables.size() - 1u);
}
static WINAPI BOOL tt_mciFreeCommandResource(UINT table)
{
    tt::UnwindLock l(cmd_lock);
    if (!table || table >= cmd_tables.size() || !cmd_tables[table]) return FALSE;
    cmd_tables[table] = nullptr;
    return TRUE;
}

TT_EXPORTS("winmm", winmm_mci,
    TT_X(mciSendCommandW), TT_X(mciSendCommandA), TT_X(mciSendStringW), TT_X(mciSendStringA), TT_X(mciGetErrorStringW),
    TT_X(mciGetErrorStringA), TT_X(mciGetDeviceIDW), TT_X(mciGetDeviceIDA), TT_X(mciGetDeviceIDFromElementIDW),
    TT_X(mciGetDeviceIDFromElementIDA), TT_X(mciSetYieldProc), TT_X(mciGetYieldProc), TT_X(mciGetCreatorTask), TT_X(mciExecute),
    TT_X(mciDriverNotify), TT_X(mciDriverYield), TT_X(mciGetDriverData), TT_X(mciSetDriverData), TT_X(mciLoadCommandResource),
    TT_X(mciFreeCommandResource))
