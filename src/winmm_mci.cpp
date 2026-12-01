/*
 * winmm MCI: mciSendCommandA/W, mciSendStringA/W and the helpers, with the device types games use.
 *
 *   waveaudio  WAV files (any format waveOut takes, ACM codecs through the mapper): open/close,
 *              play (from/to, wait, notify), stop, pause/resume, seek, status, set time format
 *              (milliseconds, bytes, samples), capability, info. "open new" (recording) opens, but
 *              record/save answer as Windows does without a capture device.
 *   sequencer  standard MIDI files (format 0/1, PPQN or SMPTE division, tempo map) played on the
 *              MIDI mapper (src/winmm_midi.cpp); controller/program state is chased on seek.
 *   mpegvideo, avivideo  the audio of any file FFmpeg reads (MP3 music is the common case), decoded
 *              at open and played like waveaudio, plus "play ... repeat"; no video window.
 *   cdaudio    no drive: MCIERR_CANNOT_LOAD_DRIVER, as Windows without a CD-ROM.
 *
 * Commands run under one lock; a play without "wait" runs on a player thread and posts
 * MM_MCINOTIFY (successful, aborted by stop/seek/close/another play, superseded by another notify
 * command) to the window given with "notify". "play file.wav" auto-opens the file under its own
 * name and closes it when playback ends or stops. The string parser follows Windows' error codes
 * (Wine's Windows-verified mci tests): MCIERR_MISSING_COMMAND_STRING, MISSING_DEVICE_NAME,
 * UNRECOGNIZED_COMMAND/KEYWORD, BAD_INTEGER, NO_CLOSING_QUOTE, CANNOT_USE_ALL, ...
 */
#include "titania.h"
#include "com.h"
#ifdef TT_HAVE_FFMPEG
#include "mf_ffmpeg.h"
#endif
#include <condition_variable>
#include <mutex>
#include <string>
#include <vector>
#include <algorithm>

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
    MCI_WHERE = 0x843, MCI_FREEZE = 0x844, MCI_UNFREEZE = 0x845, MCI_LOAD = 0x850, MCI_RESUME = 0x855, MCI_DELETE = 0x856, MCI_SOUND = 0x812;
constexpr DWORD MCI_NOTIFY = 1, MCI_WAIT = 2, MCI_FROM = 4, MCI_TO = 8, MCI_TRACK = 0x10, MCI_OPEN_SHAREABLE = 0x100, MCI_OPEN_ELEMENT = 0x200,
    MCI_OPEN_ALIAS = 0x400, MCI_OPEN_ELEMENT_ID = 0x800, MCI_OPEN_TYPE_ID = 0x1000, MCI_OPEN_TYPE = 0x2000, MCI_SEEK_TO_START = 0x100,
    MCI_SEEK_TO_END = 0x200, MCI_STATUS_ITEM = 0x100, MCI_STATUS_START = 0x200, MCI_INFO_PRODUCT = 0x100, MCI_INFO_FILE = 0x200,
    MCI_INFO_MEDIA_UPC = 0x400, MCI_INFO_MEDIA_IDENTITY = 0x800, MCI_INFO_NAME = 0x1000, MCI_INFO_COPYRIGHT = 0x2000,
    MCI_GETDEVCAPS_ITEM = 0x100, MCI_SYSINFO_QUANTITY = 0x100, MCI_SYSINFO_OPEN = 0x200, MCI_SYSINFO_NAME = 0x400,
    MCI_SYSINFO_INSTALLNAME = 0x800, MCI_SET_DOOR_OPEN = 0x100, MCI_SET_DOOR_CLOSED = 0x200, MCI_SET_TIME_FORMAT = 0x400,
    MCI_SET_AUDIO = 0x800, MCI_SET_VIDEO = 0x1000, MCI_SET_ON = 0x2000, MCI_SET_OFF = 0x4000, MCI_SEQ_SET_TEMPO = 0x20000,
    MCI_DGV_PLAY_REPEAT = 0x10000, MCI_WAVE_OPEN_BUFFER = 0x10000, MCI_SOUND_NAME = 0x100, MCI_WAVE_SET_FORMATTAG = 0x10000,
    MCI_WAVE_SET_CHANNELS = 0x20000, MCI_WAVE_SET_SAMPLESPERSEC = 0x40000, MCI_WAVE_SET_AVGBYTESPERSEC = 0x80000,
    MCI_WAVE_SET_BLOCKALIGN = 0x100000, MCI_WAVE_SET_BITSPERSAMPLE = 0x200000, MCI_WAVE_INPUT = 0x400000, MCI_WAVE_OUTPUT = 0x800000,
    MCI_WAVE_SET_ALL = 0x3F0000;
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
constexpr DWORD MCI_FORMAT_MILLISECONDS = 0, MCI_FORMAT_BYTES = 8, MCI_FORMAT_SAMPLES = 9, MCI_SEQ_FORMAT_SONGPTR = 0x4001;
constexpr UINT MCI_DEVTYPE_CD_AUDIO = 516, MCI_DEVTYPE_DIGITAL_VIDEO = 520, MCI_DEVTYPE_WAVEFORM_AUDIO = 522, MCI_DEVTYPE_SEQUENCER = 523;
constexpr UINT MCI_ALL_DEVICE_ID = 0xFFFFFFFF, MM_MCINOTIFY = 0x3B9;   /* (MCIDEVICEID)-1 */
constexpr WPARAM MCI_NOTIFY_SUCCESSFUL = 1, MCI_NOTIFY_SUPERSEDED = 2, MCI_NOTIFY_ABORTED = 4;

#pragma pack(push, 1)   /* mmsystem.h */
struct GENERIC_PARMS { DWORD_PTR dwCallback; };
struct OPEN_PARMS { DWORD_PTR dwCallback; UINT wDeviceID; const void *lpstrDeviceType, *lpstrElementName, *lpstrAlias; };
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
struct SOUND_PARMS { DWORD_PTR dwCallback; const void *lpstrSoundName; };
struct WAVEFORMATEX_ { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; };
struct WAVEHDR_ { char *lpData; DWORD dwBufferLength, dwBytesRecorded; DWORD_PTR dwUser; DWORD dwFlags, dwLoops; WAVEHDR_ *lpNext; DWORD_PTR reserved; };
struct MIDIHDR_ { char *lpData; DWORD dwBufferLength, dwBytesRecorded; DWORD_PTR dwUser; DWORD dwFlags; MIDIHDR_ *lpNext; DWORD_PTR reserved; DWORD dwOffset; DWORD_PTR dwReserved[8]; };
#pragma pack(pop)

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
#define K32(T, n) api<T>("kernel32", n)

/* ------------------------------------------------------------------ strings (UTF-8 inside) */
typedef std::string str;
str from_w(const WCHAR *w) { if (!w) return str(); int n = tt_utf16_to_utf8(w, -1, nullptr, 0); str s(n > 0 ? n : 0, 0); if (n > 0) tt_utf16_to_utf8(w, -1, &s[0], n); while (!s.empty() && !s.back()) s.pop_back(); return s; }
std::vector<WCHAR> to_w(const str &s) { int n = tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0); std::vector<WCHAR> w(n > 0 ? n : 1, 0); if (n > 0) tt_utf8_to_utf16(s.c_str(), -1, w.data(), n); return w; }
str from_a(const char *a)
{
    if (!a) return str();
    auto mb = K32(int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int), "MultiByteToWideChar");
    int n = mb(0 /* CP_ACP */, 0, a, -1, nullptr, 0);
    std::vector<WCHAR> w(n > 0 ? n : 1, 0);
    if (n > 0) mb(0, 0, a, -1, w.data(), n);
    return from_w(w.data());
}
/* copies s into an A or W buffer of 'size' characters; false (buffer untouched) when it does not fit */
bool put_str(const str &s, void *buf, DWORD size, bool wide)
{
    std::vector<WCHAR> w = to_w(s);
    size_t len = tt_wcslen(w.data());
    if (wide) {
        if (!buf || len + 1 > size) return false;
        memcpy(buf, w.data(), (len + 1) * sizeof(WCHAR));
        return true;
    }
    auto wc = K32(int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *), "WideCharToMultiByte");
    int n = wc(0, 0, w.data(), -1, nullptr, 0, nullptr, nullptr);
    if (!buf || n <= 0 || (DWORD)n > size) return false;
    wc(0, 0, w.data(), -1, (char *)buf, n, nullptr, nullptr);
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
struct Device {
    UINT id = 0;
    str alias, type, element;
    UINT devtype = 0;
    bool auto_open = false, zombie = false, is_new = false;
    DWORD time_format = MCI_FORMAT_MILLISECONDS;
    /* PCM (waveaudio, mpegvideo, avivideo) */
    std::vector<BYTE> fmt;        /* WAVEFORMATEX (+ extra) */
    std::vector<BYTE> data;
    /* sequencer */
    std::vector<MidiEv> events;
    WORD division = 24;
    DWORD tempo = 500000;         /* the file's first tempo (status tempo) */
    double length_ms = 0;
    bool muted = false;
    /* playback: a player thread owns the output device while it runs */
    std::mutex lock;
    std::condition_variable cv;
    HANDLE thread = nullptr;
    bool stop_req = false, running = false, paused = false, repeat = false;
    double pos_ms = 0, from_ms = 0, to_ms = 0;
    uint64_t started_at = 0;      /* 100 ns clock when the thread started playing at pos_ms */
    HANDLE done_event = nullptr;  /* set when a play ends by itself */
    HWND notify_hwnd = nullptr;   /* a pending play notification */
    bool notify_pending = false;

    const WAVEFORMATEX_ *wfx() const { return fmt.size() >= 16 ? (const WAVEFORMATEX_ *)fmt.data() : nullptr; }
    bool pcm() const { return devtype != MCI_DEVTYPE_SEQUENCER; }
    double length() const
    {
        if (!pcm()) return length_ms;
        const WAVEFORMATEX_ *f = wfx();
        return f && f->nAvgBytesPerSec ? (double)data.size() * 1000.0 / f->nAvgBytesPerSec : 0.0;
    }
    double position()
    {
        std::lock_guard<std::mutex> l(lock);
        if (running && !paused) {
            double p = pos_ms + (double)(tt_monotonic_100ns() - started_at) / 10000.0;
            return p < to_ms ? p : to_ms;
        }
        return pos_ms;
    }
};

std::recursive_mutex cmd_lock;   /* every command; the player threads never take it */
std::vector<Device *> devices;

void post_notify(HWND h, WPARAM status, UINT id)
{
    if (h) api<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", "PostMessageW")(h, MM_MCINOTIFY, status, id);
}

/* reads a whole file through the Windows file API */
MCIERROR read_file(const str &path, std::vector<BYTE> *out)
{
    std::vector<WCHAR> w = to_w(path);
    HANDLE f = K32(HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE), "CreateFileW")(w.data(), 0x80000000, 1, nullptr, 3, 0, nullptr);
    if (f == (HANDLE)(LONG_PTR)-1) return MCIERR_FILE_NOT_FOUND;
    DWORD hi = 0, lo = K32(DWORD (WINAPI *)(HANDLE, DWORD *), "GetFileSize")(f, &hi), got = 0;
    MCIERROR r = 0;
    if (hi || lo > 0x40000000) r = MCIERR_OUT_OF_MEMORY;
    else {
        out->resize(lo);
        if (lo && !K32(BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *), "ReadFile")(f, out->data(), lo, &got, nullptr)) r = MCIERR_FILE_READ;
        out->resize(got);
    }
    K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(f);
    return r;
}

MCIERROR load_wave(Device *d)
{
    std::vector<BYTE> b;
    if (MCIERROR r = read_file(d->element, &b)) return r;
    if (b.size() < 12 || memcmp(b.data(), "RIFF", 4) || memcmp(b.data() + 8, "WAVE", 4)) return MCIERR_INVALID_FILE;
    size_t p = 12;
    bool have_fmt = false, have_data = false;
    while (p + 8 <= b.size()) {
        DWORD len; memcpy(&len, b.data() + p + 4, 4);
        size_t body = p + 8, n = std::min<size_t>(len, b.size() - body);
        if (!memcmp(b.data() + p, "fmt ", 4) && n >= 16) {
            d->fmt.assign(b.data() + body, b.data() + body + n);
            if (d->fmt.size() < 18) d->fmt.resize(18, 0);   /* PCMWAVEFORMAT: cbSize 0 */
            have_fmt = true;
        } else if (!memcmp(b.data() + p, "data", 4)) {
            d->data.assign(b.data() + body, b.data() + body + n);
            have_data = true;
        }
        p = body + len + (len & 1);
    }
    if (!have_fmt || !have_data || !d->wfx()->nAvgBytesPerSec || !d->wfx()->nBlockAlign) return MCIERR_INVALID_FILE;
    d->data.resize(d->data.size() / d->wfx()->nBlockAlign * d->wfx()->nBlockAlign);
    return 0;
}

/* the audio of a media file, decoded to 16-bit PCM (stereo at most) */
MCIERROR load_media(Device *d)
{
#ifdef TT_HAVE_FFMPEG
    if (!tt_av_load()) return MCIERR_CANNOT_LOAD_DRIVER;
    std::vector<WCHAR> w = to_w(d->element), full(1024);
    if (!K32(DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **), "GetFullPathNameW")(w.data(), 1024, full.data(), nullptr)) return MCIERR_FILE_NOT_FOUND;
    if (K32(DWORD (WINAPI *)(const WCHAR *), "GetFileAttributesW")(full.data()) == 0xFFFFFFFF) return MCIERR_FILE_NOT_FOUND;
    char *upath = tt_win_to_unix(from_w(full.data()).c_str());
    if (!upath) return MCIERR_FILE_NOT_FOUND;
    AVFormatContext *fc = nullptr; AVIOContext *io = nullptr;
    HRESULT hr = tt_av_open(upath, nullptr, &fc, &io);
    free(upath);
    if (hr != S_OK) { tt_av_close(&fc, &io); return MCIERR_INVALID_FILE; }
    int si = -1;
    for (unsigned i = 0; i < fc->nb_streams; i++) if (fc->streams[i]->codecpar->codec_type == AVMEDIA_TYPE_AUDIO) { si = (int)i; break; }
    MCIERROR r = 0;
    AVCodecContext *cc = nullptr; SwrContext *swr = nullptr; AVPacket *pkt = av.av_packet_alloc(); AVFrame *fr = av.av_frame_alloc();
    if (si < 0) {   /* a video without sound plays silently for its duration */
        WAVEFORMATEX_ f = { 1, 2, 44100, 44100 * 4, 4, 16, 0 };
        d->fmt.assign((BYTE *)&f, (BYTE *)&f + sizeof f);
        double secs = fc->duration > 0 ? fc->duration / 1e6 : 0;
        d->data.assign((size_t)(secs * 44100) * 4, 0);
        goto done;
    }
    {
        AVCodecParameters *par = fc->streams[si]->codecpar;
        const AVCodec *codec = av.avcodec_find_decoder(par->codec_id);
        if (!codec || !(cc = av.avcodec_alloc_context3(codec)) || av.avcodec_parameters_to_context(cc, par) < 0 || av.avcodec_open2(cc, codec, nullptr) < 0) { r = MCIERR_INVALID_FILE; goto done; }
        int ch = cc->ch_layout.nb_channels >= 2 ? 2 : 1, rate = cc->sample_rate;
        AVChannelLayout out_layout = {};
        av.av_channel_layout_default(&out_layout, ch);
        if (av.swr_alloc_set_opts2(&swr, &out_layout, AV_SAMPLE_FMT_S16, rate, &cc->ch_layout, cc->sample_fmt, rate, 0, nullptr) < 0 || av.swr_init(swr) < 0) { r = MCIERR_INVALID_FILE; goto done; }
        WAVEFORMATEX_ f = { 1, (WORD)ch, (DWORD)rate, (DWORD)(rate * ch * 2), (WORD)(ch * 2), 16, 0 };
        d->fmt.assign((BYTE *)&f, (BYTE *)&f + sizeof f);
        auto take = [&](AVFrame *in) {
            int max = av.swr_get_out_samples(swr, in ? in->nb_samples : 0);
            if (max <= 0) return;
            size_t at = d->data.size();
            d->data.resize(at + (size_t)max * ch * 2);
            uint8_t *outp = d->data.data() + at;
            int got = av.swr_convert(swr, &outp, max, in ? (const uint8_t **)in->extended_data : nullptr, in ? in->nb_samples : 0);
            d->data.resize(at + (size_t)(got > 0 ? got : 0) * ch * 2);
        };
        while (av.av_read_frame(fc, pkt) >= 0) {
            if (pkt->stream_index == si && av.avcodec_send_packet(cc, pkt) >= 0)
                while (av.avcodec_receive_frame(cc, fr) >= 0) { take(fr); av.av_frame_unref(fr); }
            av.av_packet_unref(pkt);
        }
        av.avcodec_send_packet(cc, nullptr);
        while (av.avcodec_receive_frame(cc, fr) >= 0) { take(fr); av.av_frame_unref(fr); }
        take(nullptr);
        av.av_channel_layout_uninit(&out_layout);
    }
done:
    if (swr) av.swr_free(&swr);
    if (cc) av.avcodec_free_context(&cc);
    av.av_frame_free(&fr);
    av.av_packet_free(&pkt);
    tt_av_close(&fc, &io);
    return r;
#else
    (void)d;
    return MCIERR_CANNOT_LOAD_DRIVER;
#endif
}

/* a standard MIDI file: every track's events merged by tick, with times from the tempo map */
MCIERROR load_midi(Device *d)
{
    std::vector<BYTE> b;
    if (MCIERROR r = read_file(d->element, &b)) return r;
    size_t p = 0;
    if (b.size() >= 12 && !memcmp(b.data(), "RIFF", 4) && !memcmp(b.data() + 8, "RMID", 4)) {   /* RMID: the SMF in its 'data' chunk */
        size_t q = 12;
        for (; q + 8 <= b.size(); ) {
            DWORD len; memcpy(&len, b.data() + q + 4, 4);
            if (!memcmp(b.data() + q, "data", 4)) { p = q + 8; break; }
            q += 8 + len + (len & 1);
        }
    }
    auto be32 = [&](size_t at) { return (DWORD)b[at] << 24 | (DWORD)b[at + 1] << 16 | (DWORD)b[at + 2] << 8 | b[at + 3]; };
    if (p + 14 > b.size() || memcmp(b.data() + p, "MThd", 4) || be32(p + 4) < 6) return MCIERR_INVALID_FILE;
    unsigned ntracks = (unsigned)b[p + 10] << 8 | b[p + 11];
    d->division = (WORD)(b[p + 12] << 8 | b[p + 13]);
    if (!d->division) return MCIERR_INVALID_FILE;
    p += 8 + be32(p + 4);
    std::vector<MidiEv> evs;
    for (unsigned t = 0; t < ntracks && p + 8 <= b.size(); t++) {
        DWORD len = be32(p + 4);
        size_t q = p + 8, end = std::min<size_t>(q + len, b.size());
        bool track = !memcmp(b.data() + p, "MTrk", 4);
        p = q + len;
        if (!track) { t--; continue; }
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
                if (!varlen(&n) || q + n > end) break;
                if (type == 0x51 && n == 3) { MidiEv e{}; e.tick = tick; e.kind = 2; e.msg = (uint32_t)b[q] << 16 | b[q + 1] << 8 | b[q + 2]; evs.push_back(e); }
                if (type == 0x2F) { q = end; MidiEv e{}; e.tick = tick; e.kind = 3; evs.push_back(e); break; }
                q += n;
            } else if (st == 0xF0 || st == 0xF7) {
                uint32_t n;
                if (!varlen(&n) || q + n > end) break;
                MidiEv e{}; e.tick = tick; e.kind = 1;
                if (st == 0xF0) e.sysex.push_back(0xF0);
                e.sysex.insert(e.sysex.end(), b.begin() + q, b.begin() + q + n);
                evs.push_back(std::move(e));
                q += n;
            } else if (st >= 0x80 && st < 0xF0) {
                running = st;
                int nd = (st & 0xF0) == 0xC0 || (st & 0xF0) == 0xD0 ? 1 : 2;
                if (q + nd > end) break;
                MidiEv e{}; e.tick = tick; e.kind = 0;
                e.msg = st | (uint32_t)b[q] << 8 | (nd == 2 ? (uint32_t)b[q + 1] << 16 : 0);
                q += nd;
                evs.push_back(e);
            } else break;   /* corrupt */
        }
    }
    std::stable_sort(evs.begin(), evs.end(), [](const MidiEv &a, const MidiEv &b) { return a.tick < b.tick; });
    /* ticks to milliseconds */
    double ms = 0; uint32_t last = 0; DWORD tempo = 500000;
    bool smpte = d->division & 0x8000, first_tempo = true;
    int fps = -(signed char)(d->division >> 8), tpf = d->division & 0xFF;
    for (auto &e : evs) {
        double us_tick = smpte ? 1e6 / ((fps == 29 ? 29.97 : fps) * (tpf ? tpf : 1)) : (double)tempo / d->division;
        ms += (e.tick - last) * us_tick / 1000.0;
        last = e.tick;
        e.ms = ms;
        if (e.kind == 2) { tempo = e.msg; if (first_tempo) { d->tempo = tempo; first_tempo = false; } }
    }
    d->length_ms = ms;
    d->events = std::move(evs);
    return 0;
}

/* ------------------------------------------------------------------ playback */
void wave_play(Device *d)
{
    const WAVEFORMATEX_ *f = d->wfx();
    HANDLE ev = K32(HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *), "CreateEventW")(nullptr, FALSE, FALSE, nullptr);
    HANDLE wo = nullptr;
    auto wopen = api<UINT (WINAPI *)(HANDLE *, UINT, const void *, DWORD_PTR, DWORD_PTR, DWORD)>("winmm", "waveOutOpen");
    auto wprep = api<UINT (WINAPI *)(HANDLE, WAVEHDR_ *, UINT)>("winmm", "waveOutPrepareHeader");
    auto wunprep = api<UINT (WINAPI *)(HANDLE, WAVEHDR_ *, UINT)>("winmm", "waveOutUnprepareHeader");
    auto wwrite = api<UINT (WINAPI *)(HANDLE, WAVEHDR_ *, UINT)>("winmm", "waveOutWrite");
    auto wait = K32(DWORD (WINAPI *)(HANDLE, DWORD), "WaitForSingleObject");
    if (wopen(&wo, 0xFFFFFFFF, f, (DWORD_PTR)ev, 0, 0x50000 /* CALLBACK_EVENT */)) {
        K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(ev);
        return;
    }
    if (d->muted) api<UINT (WINAPI *)(HANDLE, DWORD)>("winmm", "waveOutSetVolume")(wo, 0);
    const DWORD align = f->nBlockAlign, chunk = std::max<DWORD>(f->nAvgBytesPerSec / 10 / align, 1) * align;
    WAVEHDR_ hdr[3] = {};
    auto byte_of = [&](double ms) { uint64_t bpos = (uint64_t)(ms * f->nAvgBytesPerSec / 1000.0); bpos -= bpos % align; return std::min<uint64_t>(bpos, d->data.size()); };
    uint64_t cur, end;
    {
        std::lock_guard<std::mutex> l(d->lock);
        cur = byte_of(d->pos_ms); end = byte_of(d->to_ms);
        d->started_at = tt_monotonic_100ns();
    }
    for (;;) {
        bool stop;
        { std::lock_guard<std::mutex> l(d->lock); stop = d->stop_req; }
        if (stop) break;
        bool busy = false;
        for (auto &h : hdr) {
            if (h.dwFlags & 0x10 /* INQUEUE */) { busy = true; continue; }
            if (h.dwFlags & 2) wunprep(wo, &h, sizeof h);
            if (cur >= end && d->repeat) {
                std::lock_guard<std::mutex> l(d->lock);
                cur = byte_of(d->from_ms);
                d->pos_ms = d->from_ms; d->started_at = tt_monotonic_100ns();   /* approximate: earlier buffers may still play */
            }
            if (cur >= end) continue;
            DWORD n = (DWORD)std::min<uint64_t>(chunk, end - cur);
            h = {};
            h.lpData = (char *)d->data.data() + cur; h.dwBufferLength = n;
            wprep(wo, &h, sizeof h);
            wwrite(wo, &h, sizeof h);
            cur += n;
            busy = true;
        }
        if (!busy) break;   /* everything played */
        wait(ev, 50);
    }
    api<UINT (WINAPI *)(HANDLE)>("winmm", "waveOutReset")(wo);
    for (auto &h : hdr) if (h.dwFlags & 2) wunprep(wo, &h, sizeof h);
    api<UINT (WINAPI *)(HANDLE)>("winmm", "waveOutClose")(wo);
    K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(ev);
}

void midi_play(Device *d)
{
    HANDLE mo = nullptr;
    auto mopen = api<UINT (WINAPI *)(HANDLE *, UINT, DWORD_PTR, DWORD_PTR, DWORD)>("winmm", "midiOutOpen");
    auto mshort = api<UINT (WINAPI *)(HANDLE, DWORD)>("winmm", "midiOutShortMsg");
    auto mlong = [&](const std::vector<uint8_t> &s) {
        MIDIHDR_ h = {};
        h.lpData = (char *)s.data(); h.dwBufferLength = (DWORD)s.size();
        api<UINT (WINAPI *)(HANDLE, MIDIHDR_ *, UINT)>("winmm", "midiOutPrepareHeader")(mo, &h, sizeof h);
        api<UINT (WINAPI *)(HANDLE, MIDIHDR_ *, UINT)>("winmm", "midiOutLongMsg")(mo, &h, sizeof h);
        api<UINT (WINAPI *)(HANDLE, MIDIHDR_ *, UINT)>("winmm", "midiOutUnprepareHeader")(mo, &h, sizeof h);
    };
    if (mopen(&mo, 0xFFFFFFFF, 0, 0, 0)) return;
    std::unique_lock<std::mutex> l(d->lock);
    for (;;) {
        double from = d->pos_ms, to = d->to_ms;
        size_t i = 0;
        /* chase: controller, program and pitch state and SysEx before the start, without notes */
        for (; i < d->events.size() && d->events[i].ms < from; i++) {
            const MidiEv &e = d->events[i];
            if (e.kind == 0 && (e.msg & 0xF0) != 0x90 && (e.msg & 0xF0) != 0x80 && (e.msg & 0xF0) != 0xA0) mshort(mo, e.msg);
            else if (e.kind == 1) mlong(e.sysex);
        }
        uint64_t t0 = tt_monotonic_100ns();
        d->started_at = t0;
        for (; i < d->events.size() && d->events[i].ms <= to && !d->stop_req; ) {
            double now = from + (double)(tt_monotonic_100ns() - t0) / 10000.0;
            const MidiEv &e = d->events[i];
            if (e.ms > now) {
                d->cv.wait_for(l, std::chrono::microseconds((int64_t)((e.ms - now) * 1000.0) + 1));
                continue;
            }
            if (!d->muted || e.kind != 0 || (e.msg & 0xF0) != 0x90) {
                if (e.kind == 0) mshort(mo, e.msg);
                else if (e.kind == 1) mlong(e.sysex);
            }
            i++;
        }
        /* wait out the end position (the last notes' time) */
        while (!d->stop_req) {
            double now = from + (double)(tt_monotonic_100ns() - t0) / 10000.0;
            if (now >= to) break;
            d->cv.wait_for(l, std::chrono::microseconds((int64_t)((to - now) * 1000.0) + 1));
        }
        if (d->stop_req || !d->repeat) break;
        d->pos_ms = d->from_ms;
    }
    l.unlock();
    api<UINT (WINAPI *)(HANDLE)>("winmm", "midiOutReset")(mo);
    api<UINT (WINAPI *)(HANDLE)>("winmm", "midiOutClose")(mo);
}

DWORD WINAPI player(void *arg)
{
    Device *d = (Device *)arg;
    if (d->pcm()) wave_play(d); else midi_play(d);
    HWND notify = nullptr;
    {
        std::lock_guard<std::mutex> l(d->lock);
        bool natural = !d->stop_req;
        d->running = false;
        if (natural) {
            d->pos_ms = d->to_ms;
            if (d->notify_pending) { notify = d->notify_hwnd; d->notify_pending = false; }
            if (d->auto_open) d->zombie = true;   /* auto-opened: closed when it is done (cleaned up by the next command) */
            if (d->done_event) K32(BOOL (WINAPI *)(HANDLE), "SetEvent")(d->done_event);
        }
    }
    d->cv.notify_all();
    if (notify) post_notify(notify, MCI_NOTIFY_SUCCESSFUL, d->id);
    return 0;
}

/* ends playback (the position stays where it got to); a pending play notification is aborted */
void stop_player(Device *d, bool abort_notify = true)
{
    HANDLE t;
    {
        std::lock_guard<std::mutex> l(d->lock);
        if (!d->thread) return;
        if (d->running && !d->paused) d->pos_ms = std::min(d->to_ms, d->pos_ms + (double)(tt_monotonic_100ns() - d->started_at) / 10000.0);
        d->stop_req = true;
        t = d->thread;
    }
    d->cv.notify_all();
    K32(DWORD (WINAPI *)(HANDLE, DWORD), "WaitForSingleObject")(t, 10000);
    K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(t);
    std::lock_guard<std::mutex> l(d->lock);
    d->thread = nullptr;
    d->running = false;
    d->stop_req = false;
    if (abort_notify && d->notify_pending) { post_notify(d->notify_hwnd, MCI_NOTIFY_ABORTED, d->id); d->notify_pending = false; }
}
void start_player(Device *d)
{
    std::lock_guard<std::mutex> l(d->lock);
    d->running = true; d->paused = false; d->stop_req = false;
    d->started_at = tt_monotonic_100ns();
    d->thread = K32(HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *), "CreateThread")(nullptr, 0, player, d, 0, nullptr);
}

void destroy(Device *d)
{
    stop_player(d);
    if (d->done_event) K32(BOOL (WINAPI *)(HANDLE), "CloseHandle")(d->done_event);
    devices.erase(std::remove(devices.begin(), devices.end(), d), devices.end());
    delete d;
}
/* auto-opened devices whose playback ended */
void reap()
{
    std::vector<Device *> z;
    for (auto *d : devices) { std::lock_guard<std::mutex> l(d->lock); if (d->zombie) z.push_back(d); }
    for (auto *d : z) destroy(d);
}
Device *by_id(UINT id) { for (auto *d : devices) if (d->id == id) return d; return nullptr; }
Device *by_alias(const str &a) { for (auto *d : devices) if (ieq(d->alias, a)) return d; return nullptr; }

/* ------------------------------------------------------------------ time formats */
bool valid_format(Device *d, DWORD f)
{
    if (f == MCI_FORMAT_MILLISECONDS) return true;
    if (d->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO) return f == MCI_FORMAT_BYTES || f == MCI_FORMAT_SAMPLES;
    if (d->devtype == MCI_DEVTYPE_SEQUENCER) return f == MCI_SEQ_FORMAT_SONGPTR;
    return false;
}
double to_ms(Device *d, DWORD v)
{
    const WAVEFORMATEX_ *f = d->wfx();
    switch (d->time_format) {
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
};

/* where a notification goes, and what pending one it replaces */
void notify_done(Device *d, DWORD flags, DWORD_PTR param, MCIERROR r)
{
    if (r || !(flags & MCI_NOTIFY) || !param) return;
    HWND h = (HWND)((GENERIC_PARMS *)param)->dwCallback;
    if (d) {
        std::lock_guard<std::mutex> l(d->lock);
        if (d->notify_pending) { post_notify(d->notify_hwnd, MCI_NOTIFY_SUPERSEDED, d->id); d->notify_pending = false; }
    }
    post_notify(h, MCI_NOTIFY_SUCCESSFUL, d ? d->id : 0);
}

MCIERROR do_open(DWORD flags, OPEN_PARMS *p, const str &type_in, const str &elem, const str &alias_in, Device **out)
{
    if (flags & MCI_OPEN_SHAREABLE) {
        if (type_in.empty() || ieq(type_in, "waveaudio") || ieq(type_in, "sequencer") || ieq(type_in, "mpegvideo") || ieq(type_in, "avivideo"))
            if (!ieq(type_in, "cdaudio")) return MCIERR_UNSUPPORTED_FUNCTION;   /* file devices cannot be shared (Windows) */
    }
    str type = type_in, element = elem, alias = alias_in;
    if (!(flags & MCI_OPEN_TYPE) && !(flags & MCI_OPEN_ELEMENT)) return MCIERR_MISSING_PARAMETER;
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
    if (ti->devtype == MCI_DEVTYPE_CD_AUDIO) return MCIERR_CANNOT_LOAD_DRIVER;   /* no CD-ROM drive */
    if (!ti->driver) return MCIERR_INVALID_DEVICE_NAME;
    bool is_new = ieq(element, "new") || ((flags & MCI_OPEN_ELEMENT) && element.empty() && ti->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO);
    if (is_new && ti->devtype != MCI_DEVTYPE_WAVEFORM_AUDIO) return MCIERR_FILE_NOT_FOUND;
    if (alias.empty()) alias = !element.empty() && !is_new ? element : is_new ? str() : type;
    if (alias.empty()) return MCIERR_NEW_REQUIRES_ALIAS;
    if (by_alias(alias)) return !element.empty() && !(flags & MCI_OPEN_ALIAS) ? MCIERR_DEVICE_OPEN : MCIERR_DUPLICATE_ALIAS;
    Device *d = new Device();
    d->type = ti->name; d->devtype = ti->devtype; d->alias = alias; d->is_new = is_new;
    d->element = is_new ? str() : element;
    MCIERROR r = 0;
    if (!d->element.empty()) {
        if (d->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO) r = load_wave(d);
        else if (d->devtype == MCI_DEVTYPE_SEQUENCER) r = load_midi(d);
        else r = load_media(d);
    } else if (is_new) {
        WAVEFORMATEX_ f = { 1, 1, 11025, 11025, 1, 8, 0 };   /* mciwave's default recording format */
        d->fmt.assign((BYTE *)&f, (BYTE *)&f + sizeof f);
    }
    if (r) { delete d; return r; }
    UINT id = 1;
    while (by_id(id)) id++;
    d->id = id;
    devices.push_back(d);
    if (p) p->wDeviceID = id;
    if (out) *out = d;
    return 0;
}

MCIERROR command(UINT id, UINT msg, DWORD flags, DWORD_PTR param, Ctx &cx);

MCIERROR do_sysinfo(UINT id, DWORD flags, SYSINFO_PARMS *p, Ctx &cx)
{
    if (!p) return MCIERR_NULL_PARAMETER_BLOCK;
    UINT want = id == MCI_ALL_DEVICE_ID ? 0 : p->wDeviceType;   /* 0: all types */
    if (id != MCI_ALL_DEVICE_ID && id) return MCIERR_INVALID_DEVICE_NAME;
    str result;
    auto installed = [&](UINT dt) { unsigned n = 0; for (auto &t : types) if (t.driver && (!dt || (t.devtype == dt && devtype_name(dt) && !strcmp(devtype_name(dt), t.name)))) n++; return n; };
    if (flags & MCI_SYSINFO_QUANTITY) {
        unsigned n = 0;
        if (flags & MCI_SYSINFO_OPEN) { for (auto *d : devices) if (!d->zombie && (!want || d->devtype == want)) n++; }
        else n = installed(want);
        if (cx.ret) result = std::to_string(n);
        else {
            if (!p->lpstrReturn || p->dwRetSize < sizeof(DWORD)) return MCIERR_PARAM_OVERFLOW;
            *(DWORD *)p->lpstrReturn = n;
            return 0;
        }
    } else if (flags & MCI_SYSINFO_NAME) {
        if (flags & MCI_SYSINFO_OPEN) {
            unsigned n = 0; Device *hit = nullptr;
            for (auto *d : devices) if (!d->zombie && (!want || d->devtype == want) && ++n == p->dwNumber) { hit = d; break; }
            if (!hit) return MCIERR_OUTOFRANGE;
            result = hit->alias;
        } else {
            unsigned n = 0; const char *hit = nullptr;
            for (auto &t : types) if (t.driver && (!want || t.devtype == want) && ++n == p->dwNumber) { hit = t.name; break; }
            if (!hit) return MCIERR_OUTOFRANGE;
            result = hit;
        }
    } else if (flags & MCI_SYSINFO_INSTALLNAME) {
        if (id == MCI_ALL_DEVICE_ID) return MCIERR_CANNOT_USE_ALL;
        return MCIERR_INVALID_DEVICE_NAME;
    } else return MCIERR_MISSING_PARAMETER;
    if (cx.ret) { *cx.ret = result; return 0; }
    return put_str(result, p->lpstrReturn, p->dwRetSize, cx.wide) ? (MCIERROR)0 : (MCIERROR)MCIERR_PARAM_OVERFLOW;
}

MCIERROR command(UINT id, UINT msg, DWORD flags, DWORD_PTR param, Ctx &cx)
{
    reap();
    if (msg == MCI_SYSINFO) {
        MCIERROR r = do_sysinfo(id, flags, (SYSINFO_PARMS *)param, cx);
        if (!r && (flags & MCI_NOTIFY) && param) post_notify((HWND)((GENERIC_PARMS *)param)->dwCallback, MCI_NOTIFY_SUCCESSFUL, id);
        return r;
    }
    if (msg == MCI_SOUND) {
        const SOUND_PARMS *sp = (const SOUND_PARMS *)param;
        std::vector<WCHAR> name = to_w(sp && (flags & MCI_SOUND_NAME) && sp->lpstrSoundName ? (cx.wide ? from_w((const WCHAR *)sp->lpstrSoundName) : from_a((const char *)sp->lpstrSoundName)) : str("SystemDefault"));
        api<BOOL (WINAPI *)(const WCHAR *, HMODULE, DWORD)>("winmm", "PlaySoundW")(name.data(), nullptr, 0x10000 /* SND_ALIAS */ | (flags & MCI_WAIT ? 0 : 1 /* SND_ASYNC */));
        if ((flags & MCI_NOTIFY) && param) post_notify((HWND)sp->dwCallback, MCI_NOTIFY_SUCCESSFUL, 0);
        return 0;
    }
    if (id == MCI_ALL_DEVICE_ID) {
        if (msg != MCI_CLOSE && msg != MCI_STOP && msg != MCI_PAUSE && msg != MCI_RESUME && msg != MCI_PLAY) return MCIERR_CANNOT_USE_ALL;
        std::vector<UINT> ids;
        for (auto *d : devices) ids.push_back(d->id);
        MCIERROR first = 0; bool differ = false;
        for (size_t i = 0; i < ids.size(); i++) {
            MCIERROR r = command(ids[i], msg, flags & ~MCI_NOTIFY, param, cx);
            if (i == 0) first = r; else if (r != first) differ = true;
        }
        if (differ) return MCIERR_MULTIPLE;
        if (!first && (flags & MCI_NOTIFY) && param && !ids.empty()) post_notify((HWND)((GENERIC_PARMS *)param)->dwCallback, MCI_NOTIFY_SUCCESSFUL, MCI_ALL_DEVICE_ID);
        return first;
    }
    Device *d = by_id(id);
    if (!d) return MCIERR_INVALID_DEVICE_ID;
    MCIERROR r = 0;
    const bool needs_media = !d->is_new && d->element.empty() && d->devtype != MCI_DEVTYPE_WAVEFORM_AUDIO;
    switch (msg) {
    case MCI_CLOSE:
        destroy(d);
        if ((flags & MCI_NOTIFY) && param) post_notify((HWND)((GENERIC_PARMS *)param)->dwCallback, MCI_NOTIFY_SUCCESSFUL, id);
        return 0;
    case MCI_PLAY: {
        PLAY_PARMS *p = (PLAY_PARMS *)param;
        if (d->element.empty() && !d->is_new) return MCIERR_UNSUPPORTED_FUNCTION;   /* a device without a file */
        double len = d->length(), from = d->position(), to = len;
        if ((flags & MCI_FROM) && p) { from = to_ms(d, p->dwFrom); if (from > len + 0.5) return MCIERR_OUTOFRANGE; }
        if ((flags & MCI_TO) && p) { to = to_ms(d, p->dwTo); if (to > len + 0.5) return MCIERR_OUTOFRANGE; }
        if (to < from) return MCIERR_OUTOFRANGE;
        if (from >= len && !(flags & MCI_FROM)) from = 0;   /* at the end: a new play starts over (Windows) */
        stop_player(d);
        {
            std::lock_guard<std::mutex> l(d->lock);
            d->pos_ms = d->from_ms = from; d->to_ms = to;
            d->repeat = flags & MCI_DGV_PLAY_REPEAT && d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO;
            if ((flags & MCI_NOTIFY) && p) { d->notify_hwnd = (HWND)p->dwCallback; d->notify_pending = true; }
            if (!d->done_event) d->done_event = K32(HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *), "CreateEventW")(nullptr, TRUE, FALSE, nullptr);
            K32(BOOL (WINAPI *)(HANDLE), "ResetEvent")(d->done_event);
        }
        start_player(d);
        if (flags & MCI_WAIT) {
            HANDLE t = d->thread;
            K32(DWORD (WINAPI *)(HANDLE, DWORD), "WaitForSingleObject")(t, 0xFFFFFFFF);
            stop_player(d, false);
            bool z;
            { std::lock_guard<std::mutex> l(d->lock); z = d->zombie; }
            if (z) destroy(d);
        }
        return 0;
    }
    case MCI_STOP:
    case MCI_PAUSE:
        if (needs_media) return MCIERR_UNSUPPORTED_FUNCTION;
        if (msg == MCI_PAUSE) {
            bool was = false;
            { std::lock_guard<std::mutex> l(d->lock); was = d->running; }
            if (was) {
                stop_player(d, false);
                std::lock_guard<std::mutex> l(d->lock);
                d->paused = true;
            }
        } else {
            stop_player(d);
            { std::lock_guard<std::mutex> l(d->lock); d->paused = false; }
            if (d->auto_open) { destroy(d); return 0; }
        }
        break;
    case MCI_RESUME: {
        if (needs_media) return MCIERR_UNSUPPORTED_FUNCTION;
        bool p;
        { std::lock_guard<std::mutex> l(d->lock); p = d->paused; }
        if (p) start_player(d);
        break;
    }
    case MCI_SEEK: {
        if (needs_media) return MCIERR_UNSUPPORTED_FUNCTION;
        SEEK_PARMS *p = (SEEK_PARMS *)param;
        int n = !!(flags & MCI_SEEK_TO_START) + !!(flags & MCI_SEEK_TO_END) + !!(flags & MCI_TO);
        if (n > 1) return MCIERR_FLAGS_NOT_COMPATIBLE;
        if (!n) return MCIERR_MISSING_PARAMETER;
        double len = d->length(), to = flags & MCI_SEEK_TO_END ? len : 0;
        if (flags & MCI_TO) { if (!p) return MCIERR_NULL_PARAMETER_BLOCK; to = to_ms(d, p->dwTo); if (to > len + 0.5) return MCIERR_OUTOFRANGE; }
        stop_player(d);
        std::lock_guard<std::mutex> l(d->lock);
        d->pos_ms = to; d->paused = false;
        break;
    }
    case MCI_CUE:
        if (needs_media) return MCIERR_UNSUPPORTED_FUNCTION;
        break;
    case MCI_RECORD:
        if (d->devtype != MCI_DEVTYPE_WAVEFORM_AUDIO) return MCIERR_UNSUPPORTED_FUNCTION;
        if (!api<UINT (WINAPI *)(void)>("winmm", "waveInGetNumDevs")()) return MCIERR_WAVE_INPUTSUNSUITABLE;
        return MCIERR_UNSUPPORTED_FUNCTION;   /* recording into a file: not yet */
    case MCI_SAVE:
        if (d->devtype != MCI_DEVTYPE_WAVEFORM_AUDIO) return MCIERR_UNSUPPORTED_FUNCTION;
        return MCIERR_FILE_NOT_SAVED;
    case MCI_STATUS: {
        STATUS_PARMS *p = (STATUS_PARMS *)param;
        if (!p) return MCIERR_NULL_PARAMETER_BLOCK;
        if (!(flags & MCI_STATUS_ITEM)) return d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO ? MCIERR_UNSUPPORTED_FUNCTION : MCIERR_MISSING_PARAMETER;
        DWORD_PTR v = 0;
        bool media = !d->element.empty() || d->is_new;
        switch (p->dwItem) {
        case MCI_STATUS_LENGTH: if (!media) return MCIERR_UNSUPPORTED_FUNCTION; v = from_ms(d, d->length()); break;
        case MCI_STATUS_POSITION:
            if (!media) return MCIERR_UNSUPPORTED_FUNCTION;
            if (flags & MCI_TRACK) { if (p->dwTrack != 1) return MCIERR_OUTOFRANGE; v = 0; }
            else v = flags & MCI_STATUS_START ? 0 : from_ms(d, d->position());
            break;
        case MCI_STATUS_NUMBER_OF_TRACKS: v = 1; break;
        case MCI_STATUS_CURRENT_TRACK: v = 1; break;
        case MCI_STATUS_MODE: {
            std::lock_guard<std::mutex> l(d->lock);
            v = !media && d->devtype != MCI_DEVTYPE_WAVEFORM_AUDIO ? MCI_MODE_STOP : d->paused ? MCI_MODE_PAUSE : d->running ? MCI_MODE_PLAY : MCI_MODE_STOP;
            break;
        }
        case MCI_STATUS_MEDIA_PRESENT: v = 1; break;
        case MCI_STATUS_TIME_FORMAT: v = d->time_format; break;
        case MCI_STATUS_READY: v = 1; break;
        default: {
            const WAVEFORMATEX_ *f = d->wfx();
            if (d->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO && f) {
                switch (p->dwItem) {
                case MCI_WAVE_STATUS_FORMATTAG: v = f->wFormatTag; break;
                case MCI_WAVE_STATUS_CHANNELS: v = f->nChannels; break;
                case MCI_WAVE_STATUS_SAMPLESPERSEC: v = f->nSamplesPerSec; break;
                case MCI_WAVE_STATUS_AVGBYTESPERSEC: v = f->nAvgBytesPerSec; break;
                case MCI_WAVE_STATUS_BLOCKALIGN: v = f->nBlockAlign; break;
                case MCI_WAVE_STATUS_BITSPERSAMPLE: v = f->wBitsPerSample; break;
                case MCI_WAVE_STATUS_LEVEL: return MCIERR_UNSUPPORTED_FUNCTION;
                default: return MCIERR_UNRECOGNIZED_KEYWORD;
                }
            } else if (d->devtype == MCI_DEVTYPE_SEQUENCER) {
                switch (p->dwItem) {
                case MCI_SEQ_STATUS_TEMPO: v = d->division & 0x8000 ? (DWORD)(-(signed char)(d->division >> 8)) : (DWORD)(60000000 / (d->tempo ? d->tempo : 500000)); break;
                case MCI_SEQ_STATUS_PORT: v = 0xFFFFFFFF; break;   /* MIDI_MAPPER */
                case MCI_SEQ_STATUS_DIVTYPE: {   /* MCI_SEQ_DIV_PPQN, _SMPTE_24, _25, _30DROP, _30 */
                    int fps = d->division & 0x8000 ? -(signed char)(d->division >> 8) : 0;
                    v = 1216 + (fps == 24 ? 1 : fps == 25 ? 2 : fps == 29 ? 3 : fps == 30 ? 4 : 0);
                    break;
                }
                default: return MCIERR_UNRECOGNIZED_KEYWORD;
                }
            } else return MCIERR_UNRECOGNIZED_KEYWORD;
        }
        }
        p->dwReturn = v;
        break;
    }
    case MCI_GETDEVCAPS: {
        GETDEVCAPS_PARMS *p = (GETDEVCAPS_PARMS *)param;
        if (!p) return MCIERR_NULL_PARAMETER_BLOCK;
        if (!(flags & MCI_GETDEVCAPS_ITEM)) return MCIERR_MISSING_PARAMETER;
        bool wave = d->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO, video = d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO;
        switch (p->dwItem) {
        case MCI_GETDEVCAPS_CAN_RECORD: p->dwReturn = wave; break;
        case MCI_GETDEVCAPS_HAS_AUDIO: p->dwReturn = 1; break;
        case MCI_GETDEVCAPS_HAS_VIDEO: p->dwReturn = video; break;
        case MCI_GETDEVCAPS_DEVICE_TYPE: p->dwReturn = d->devtype; break;
        case MCI_GETDEVCAPS_USES_FILES: p->dwReturn = 1; break;
        case MCI_GETDEVCAPS_COMPOUND_DEVICE: p->dwReturn = 1; break;
        case MCI_GETDEVCAPS_CAN_EJECT: p->dwReturn = 0; break;
        case MCI_GETDEVCAPS_CAN_PLAY: p->dwReturn = 1; break;
        case MCI_GETDEVCAPS_CAN_SAVE: p->dwReturn = wave; break;
        case 0x4001: if (!wave) return MCIERR_UNSUPPORTED_FUNCTION; p->dwReturn = api<UINT (WINAPI *)(void)>("winmm", "waveInGetNumDevs")(); break;    /* MCI_WAVE_GETDEVCAPS_INPUTS */
        case 0x4002: if (!wave) return MCIERR_UNSUPPORTED_FUNCTION; p->dwReturn = api<UINT (WINAPI *)(void)>("winmm", "waveOutGetNumDevs")(); break;   /* MCI_WAVE_GETDEVCAPS_OUTPUTS */
        default: return MCIERR_UNSUPPORTED_FUNCTION;
        }
        break;
    }
    case MCI_INFO: {
        INFO_PARMS *p = (INFO_PARMS *)param;
        if (!p) return MCIERR_NULL_PARAMETER_BLOCK;
        str s;
        if (flags & MCI_INFO_PRODUCT) s = d->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO ? "WAVE Audio" : d->devtype == MCI_DEVTYPE_SEQUENCER ? "MIDI Sequencer" : d->type == "avivideo" ? "Video for Windows" : "DirectShow";
        else if (flags & MCI_INFO_FILE) { if (d->is_new) return MCIERR_NONAPPLICABLE_FUNCTION; s = d->element; }
        else if (flags & 0x10000 /* MCI_DGV_INFO_TEXT, MCI_WAVE_INPUT */ && d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO) s = "";
        else if ((flags & 0x20000 /* MCI_DGV_INFO_ITEM: version */) || (flags & 0x400000)) s = "1.1";
        else if (flags & (MCI_INFO_NAME | MCI_INFO_COPYRIGHT)) { if (d->devtype != MCI_DEVTYPE_SEQUENCER) return MCIERR_UNRECOGNIZED_KEYWORD; s = ""; }
        else return flags & ~(MCI_NOTIFY | MCI_WAIT) ? MCIERR_UNRECOGNIZED_KEYWORD : MCIERR_MISSING_PARAMETER;
        if (cx.ret) *cx.ret = s;
        else if (!put_str(s, p->lpstrReturn, p->dwRetSize, cx.wide)) {
            /* a short buffer gets what fits (Windows) */
            if (!p->lpstrReturn || !p->dwRetSize) return MCIERR_PARAM_OVERFLOW;
            str cut = s.substr(0, p->dwRetSize - 1);
            put_str(cut, p->lpstrReturn, p->dwRetSize, cx.wide);
        }
        break;
    }
    case MCI_SET: {
        SEQ_SET_PARMS *p = (SEQ_SET_PARMS *)param;
        if (!p && (flags & (MCI_SET_TIME_FORMAT | MCI_SET_AUDIO | MCI_SEQ_SET_TEMPO))) return MCIERR_NULL_PARAMETER_BLOCK;
        if (!(flags & (MCI_SET_TIME_FORMAT | MCI_SET_AUDIO | MCI_SET_VIDEO | MCI_SET_DOOR_OPEN | MCI_SET_DOOR_CLOSED | MCI_SEQ_SET_TEMPO | MCI_SET_ON | MCI_SET_OFF | MCI_WAVE_SET_ALL)))
            return MCIERR_MISSING_PARAMETER;
        if ((flags & MCI_SET_ON) && (flags & MCI_SET_OFF)) return MCIERR_FLAGS_NOT_COMPATIBLE;
        if (flags & (MCI_SET_DOOR_OPEN | MCI_SET_DOOR_CLOSED)) return MCIERR_UNSUPPORTED_FUNCTION;
        if (flags & MCI_SET_TIME_FORMAT) {
            if (!valid_format(d, p->dwTimeFormat)) return MCIERR_BAD_TIME_FORMAT;
            d->time_format = p->dwTimeFormat;
        }
        if (flags & MCI_SET_AUDIO) {
            if (!(flags & (MCI_SET_ON | MCI_SET_OFF))) return MCIERR_MISSING_PARAMETER;
            d->muted = flags & MCI_SET_OFF;   /* takes effect at the next play */
        }
        /* device-specific flags share bits: MCI_SEQ_SET_TEMPO is MCI_WAVE_SET_CHANNELS */
        if ((flags & MCI_WAVE_SET_ALL) && d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO) return MCIERR_UNRECOGNIZED_KEYWORD;
        if ((flags & MCI_WAVE_SET_ALL) && d->devtype == MCI_DEVTYPE_WAVEFORM_AUDIO) {   /* the recording format of a "new" waveaudio device */
            const WAVE_SET_PARMS *w = (const WAVE_SET_PARMS *)param;
            if (!d->is_new || !d->data.empty()) return MCIERR_NONAPPLICABLE_FUNCTION;
            WAVEFORMATEX_ f = *d->wfx();
            if (flags & MCI_WAVE_SET_FORMATTAG) { if (w->wFormatTag != 1) return MCIERR_OUTOFRANGE; f.wFormatTag = w->wFormatTag; }
            if (flags & MCI_WAVE_SET_CHANNELS) { if (w->nChannels < 1 || w->nChannels > 2) return MCIERR_OUTOFRANGE; f.nChannels = w->nChannels; }
            if (flags & MCI_WAVE_SET_SAMPLESPERSEC) { if (w->nSamplesPerSec < 1000 || w->nSamplesPerSec > 192000) return MCIERR_OUTOFRANGE; f.nSamplesPerSec = w->nSamplesPerSec; }
            if (flags & MCI_WAVE_SET_BITSPERSAMPLE) { if (w->wBitsPerSample != 8 && w->wBitsPerSample != 16) return MCIERR_OUTOFRANGE; f.wBitsPerSample = w->wBitsPerSample; }
            if (flags & MCI_WAVE_SET_BLOCKALIGN) f.nBlockAlign = w->nBlockAlign;
            if (flags & MCI_WAVE_SET_AVGBYTESPERSEC) f.nAvgBytesPerSec = w->nAvgBytesPerSec;
            if (!(flags & MCI_WAVE_SET_BLOCKALIGN)) f.nBlockAlign = (WORD)(f.nChannels * f.wBitsPerSample / 8);
            if (!(flags & MCI_WAVE_SET_AVGBYTESPERSEC)) f.nAvgBytesPerSec = f.nBlockAlign * f.nSamplesPerSec;
            memcpy(d->fmt.data(), &f, sizeof f);
        }
        break;
    }
    case MCI_WINDOW: case MCI_PUT: case MCI_WHERE: case MCI_REALIZE: case MCI_FREEZE: case MCI_UNFREEZE:
        return d->devtype == MCI_DEVTYPE_DIGITAL_VIDEO ? MCIERR_UNSUPPORTED_FUNCTION : MCIERR_UNRECOGNIZED_COMMAND;
    case MCI_STEP: case MCI_SPIN: case MCI_ESCAPE: case MCI_LOAD:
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
    std::lock_guard<std::recursive_mutex> l(cmd_lock);
    Ctx cx{ wide };
    if (msg == MCI_OPEN) {
        reap();
        OPEN_PARMS *p = (OPEN_PARMS *)param;
        if (!p) return MCIERR_NULL_PARAMETER_BLOCK;
        auto s = [&](const void *v) { return wide ? from_w((const WCHAR *)v) : from_a((const char *)v); };
        str type, elem, alias;
        if (flags & MCI_OPEN_TYPE) {
            if (flags & MCI_OPEN_TYPE_ID) { const char *n = devtype_name((WORD)(DWORD_PTR)p->lpstrDeviceType); if ((WORD)(DWORD_PTR)p->lpstrDeviceType == MCI_DEVTYPE_DIGITAL_VIDEO) n = "avivideo"; if (!n) return MCIERR_INVALID_DEVICE_NAME; type = n; }
            else { if (!p->lpstrDeviceType) return MCIERR_NULL_PARAMETER_BLOCK; type = s(p->lpstrDeviceType); }
        }
        if (flags & MCI_OPEN_ELEMENT) { if (flags & MCI_OPEN_ELEMENT_ID) return MCIERR_UNSUPPORTED_FUNCTION; elem = s(p->lpstrElementName); }
        if (flags & MCI_OPEN_ALIAS) { if (!p->lpstrAlias) return MCIERR_NULL_PARAMETER_BLOCK; alias = s(p->lpstrAlias); }
        Device *d = nullptr;
        MCIERROR r = do_open(flags, p, type, elem, alias, &d);
        if (!r && (flags & MCI_NOTIFY)) post_notify((HWND)p->dwCallback, MCI_NOTIFY_SUCCESSFUL, d->id);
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
    if (s.find(':') == str::npos) {
        char *end; unsigned long x = strtoul(s.c_str(), &end, 10);
        if (*end || s[0] == '-' || s[0] == '+') return false;
        *v = (DWORD)x;
        return true;
    }
    DWORD r = 0; int part = 0; size_t i = 0;
    while (true) {
        size_t e = s.find(':', i);
        str p = s.substr(i, e == str::npos ? str::npos : e - i);
        if (p.empty() || part > 3) return false;
        char *end; unsigned long x = strtoul(p.c_str(), &end, 10);
        if (*end || x > 255) return false;
        r |= (DWORD)x << (8 * part++);
        if (e == str::npos) break;
        i = e + 1;
    }
    *v = r;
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
    switch (f) { case MCI_FORMAT_MILLISECONDS: return "milliseconds"; case MCI_FORMAT_BYTES: return "bytes"; case MCI_FORMAT_SAMPLES: return "samples";
    case MCI_SEQ_FORMAT_SONGPTR: return "song pointer"; default: return "milliseconds"; }
}

MCIERROR send_string(const str &cmd, str *result, HWND cb)
{
    std::lock_guard<std::recursive_mutex> l(cmd_lock);
    reap();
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
        { "step", MCI_STEP }, { "spin", MCI_SPIN }, { "escape", MCI_ESCAPE }, { "load", MCI_LOAD },
    };
    UINT msg = 0;
    for (auto &v : verbs) if (verb == v.v) msg = v.m;
    if (!msg) return MCIERR_UNRECOGNIZED_COMMAND;
    union { GENERIC_PARMS gen; OPEN_PARMS open; PLAY_PARMS play; SEEK_PARMS seek; STATUS_PARMS status; INFO_PARMS info; GETDEVCAPS_PARMS caps;
            SYSINFO_PARMS sys; SEQ_SET_PARMS set; WAVE_SET_PARMS wset; RECORD_PARMS rec; SOUND_PARMS sound; } pb;
    memset(&pb, 0, sizeof pb);
    pb.gen.dwCallback = (DWORD_PTR)cb;
    DWORD flags = 0;
    Ctx cx{ true };

    if (msg == MCI_SOUND) {
        str name;
        while (ps.more()) {
            if (ps.is("notify")) flags |= MCI_NOTIFY; else if (ps.is("wait")) flags |= MCI_WAIT;
            else if (name.empty()) { name = ps.t[ps.i].s; flags |= MCI_SOUND_NAME; }
            else return MCIERR_UNRECOGNIZED_KEYWORD;
            ps.i++;
        }
        std::vector<WCHAR> w = to_w(name);
        pb.sound.lpstrSoundName = w.data();
        return command(0, MCI_SOUND, flags, (DWORD_PTR)&pb, cx);
    }
    if (!ps.more()) return MCIERR_MISSING_DEVICE_NAME;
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
            else if (ps.is("style") && ps.i + 1 < ps.t.size()) ps.i += 2;
            else if (ps.is("parent") && ps.i + 1 < ps.t.size()) ps.i += 2;
            else if (ps.is("type") || ps.is("alias") || ps.is("buffer")) return MCIERR_MISSING_STRING_ARGUMENT;
            else return MCIERR_UNRECOGNIZED_KEYWORD;
        }
        if (ieq(dev, "notify") || ieq(dev, "wait")) return MCIERR_INVALID_DEVICE_NAME;
        if (ieq(dev, "new") && !(flags & MCI_OPEN_ALIAS)) return MCIERR_NEW_REQUIRES_ALIAS;
        if (!(flags & MCI_OPEN_TYPE) && type_by_name(dev)) { type = dev; flags |= MCI_OPEN_TYPE; }
        else flags |= MCI_OPEN_ELEMENT;
        Device *d = nullptr;
        MCIERROR r = do_open(flags, &pb.open, type, flags & MCI_OPEN_ELEMENT ? dev : str(), alias, &d);
        if (r) return r;
        if (result) *result = std::to_string(d->id);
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
            MCIERROR r = do_open(type ? MCI_OPEN_TYPE : MCI_OPEN_ELEMENT, nullptr, type ? dev : str(), type ? str() : dev, str(), &d);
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
    enum { R_NONE, R_INT, R_BOOL, R_MODE, R_FORMAT, R_DEVTYPE, R_STR } rtype = R_NONE;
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
            static const struct { const char *a, *b, *c; DWORD item; int rt; } items[] = {
                { "position", nullptr, nullptr, MCI_STATUS_POSITION, R_INT }, { "length", nullptr, nullptr, MCI_STATUS_LENGTH, R_INT },
                { "number", "of", "tracks", MCI_STATUS_NUMBER_OF_TRACKS, R_INT }, { "mode", nullptr, nullptr, MCI_STATUS_MODE, R_MODE },
                { "media", "present", nullptr, MCI_STATUS_MEDIA_PRESENT, R_BOOL }, { "time", "format", nullptr, MCI_STATUS_TIME_FORMAT, R_FORMAT },
                { "ready", nullptr, nullptr, MCI_STATUS_READY, R_BOOL }, { "current", "track", nullptr, MCI_STATUS_CURRENT_TRACK, R_INT },
                { "format", "tag", nullptr, MCI_WAVE_STATUS_FORMATTAG, R_INT }, { "channels", nullptr, nullptr, MCI_WAVE_STATUS_CHANNELS, R_INT },
                { "samplespersec", nullptr, nullptr, MCI_WAVE_STATUS_SAMPLESPERSEC, R_INT }, { "bytespersec", nullptr, nullptr, MCI_WAVE_STATUS_AVGBYTESPERSEC, R_INT },
                { "alignment", nullptr, nullptr, MCI_WAVE_STATUS_BLOCKALIGN, R_INT }, { "bitspersample", nullptr, nullptr, MCI_WAVE_STATUS_BITSPERSAMPLE, R_INT },
                { "level", nullptr, nullptr, MCI_WAVE_STATUS_LEVEL, R_INT }, { "tempo", nullptr, nullptr, MCI_SEQ_STATUS_TEMPO, R_INT },
                { "port", nullptr, nullptr, MCI_SEQ_STATUS_PORT, R_INT },
            };
            if (ps.is("track")) { if ((r = num_arg(&pb.status.dwTrack))) break; flags |= MCI_TRACK; break; }
            if (ps.is("start")) { flags |= MCI_STATUS_START; ps.i++; break; }
            bool hit = false;
            for (auto &it : items) {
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
        case MCI_RECORD:
            if (ps.is("from")) { if ((r = num_arg(&pb.rec.dwFrom))) break; flags |= MCI_FROM; }
            else if (ps.is("to")) { if ((r = num_arg(&pb.rec.dwTo))) break; flags |= MCI_TO; }
            else if (ps.is("insert") || ps.is("overwrite")) ps.i++;
            else r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        case MCI_PUT: case MCI_WHERE: case MCI_WINDOW: {
            if (ps.is("window") || ps.is("destination") || ps.is("source") || ps.is("frame") || ps.is("video")) {
                ps.i++;
                if (msg == MCI_PUT && ps.is("at")) {
                    DWORD v; int n = 0; ps.i++;
                    while (n < 4 && ps.more() && parse_int(ps.t[ps.i].s, &v)) { n++; ps.i++; }
                    if (n < 4) r = MCIERR_BAD_INTEGER;
                }
                break;
            }
            if (msg == MCI_WINDOW && (ps.is("handle") || ps.is("state") || ps.is("text"))) { ps.i += 2; break; }
            r = MCIERR_UNRECOGNIZED_KEYWORD;
            break;
        }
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
        switch (msg == MCI_STATUS || msg == MCI_GETDEVCAPS ? rtype : (msg == MCI_INFO || msg == MCI_SYSINFO) ? R_STR : R_NONE) {
        case R_INT: *result = std::to_string(msg == MCI_STATUS ? (unsigned long)pb.status.dwReturn : (unsigned long)pb.caps.dwReturn); break;
        case R_BOOL: *result = (msg == MCI_STATUS ? pb.status.dwReturn : pb.caps.dwReturn) ? "true" : "false"; break;
        case R_MODE: *result = mode_name((DWORD)pb.status.dwReturn); break;
        case R_FORMAT: *result = format_name((DWORD)pb.status.dwReturn); break;
        case R_DEVTYPE: { const char *n = devtype_name(pb.caps.dwReturn); *result = n ? n : "other"; break; }
        case R_STR: *result = out; break;
        default: break;
        }
    }
    if (autoclose) {
        Device *ad = by_id(id);
        if (ad) destroy(ad);
    }
    return r;
}

/* ------------------------------------------------------------------ error strings */
const char *error_string(DWORD e)
{
    switch (e) {
    case 0: return "The specified command was carried out.";
    case MCIERR_INVALID_DEVICE_ID: return "Invalid MCI device ID. Use the ID returned when opening the MCI device.";
    case MCIERR_UNRECOGNIZED_KEYWORD: return "The driver cannot recognize the specified command parameter.";
    case MCIERR_UNRECOGNIZED_COMMAND: return "The driver cannot recognize the specified command.";
    case MCIERR_HARDWARE: return "There is a problem with your media device. Make sure it is working correctly or contact the device manufacturer.";
    case MCIERR_INVALID_DEVICE_NAME: return "The specified device is not open or is not recognized by MCI.";
    case MCIERR_OUT_OF_MEMORY: return "Not enough memory available for this task. Quit one or more applications to increase available memory, and then try again.";
    case MCIERR_DEVICE_OPEN: return "The device name is already being used as an alias by this application. Use a unique alias.";
    case MCIERR_CANNOT_LOAD_DRIVER: return "The specified device driver will not load properly.";
    case MCIERR_MISSING_COMMAND_STRING: return "No command was specified.";
    case MCIERR_PARAM_OVERFLOW: return "The output string was too large to fit in the return buffer. Increase the size of the buffer.";
    case MCIERR_MISSING_STRING_ARGUMENT: return "The specified command requires a character-string parameter. Please provide one.";
    case MCIERR_BAD_INTEGER: return "The specified integer is invalid for this command.";
    case MCIERR_PARSER_INTERNAL: return "The device driver returned an invalid return type. Check with the device manufacturer about obtaining a new driver.";
    case MCIERR_DRIVER_INTERNAL: return "There is a problem with the device driver. Check with the device manufacturer about obtaining a new driver.";
    case MCIERR_MISSING_PARAMETER: return "The specified command requires a parameter. Please supply one.";
    case MCIERR_UNSUPPORTED_FUNCTION: return "The MCI device you are using does not support the specified command.";
    case MCIERR_FILE_NOT_FOUND: return "Cannot find the specified file. Make sure the path and filename are correct.";
    case MCIERR_DEVICE_NOT_READY: return "The device driver is not ready.";
    case MCIERR_INTERNAL: return "A problem occurred in initializing MCI. Try restarting Windows.";
    case MCIERR_DRIVER: return "There is a problem with the device driver. The driver has closed. Cannot access error.";
    case MCIERR_CANNOT_USE_ALL: return "Cannot use 'all' as the device name with the specified command.";
    case MCIERR_MULTIPLE: return "Errors occurred in more than one device. Specify each command and device separately to determine which devices caused the error.";
    case MCIERR_EXTENSION_NOT_FOUND: return "Cannot determine the device type from the given filename extension.";
    case MCIERR_OUTOFRANGE: return "The specified parameter is out of range for the specified command.";
    case MCIERR_FLAGS_NOT_COMPATIBLE: return "The specified parameters cannot be used together.";
    case MCIERR_FILE_NOT_SAVED: return "Cannot save the specified file. Make sure you have enough disk space or are still connected to the network.";
    case MCIERR_DEVICE_TYPE_REQUIRED: return "Cannot find the specified device. Make sure it is installed or that the device name is spelled correctly.";
    case MCIERR_DEVICE_LOCKED: return "The specified device is now being closed. Wait a few seconds, and then try again.";
    case MCIERR_DUPLICATE_ALIAS: return "The specified alias is already being used in this application. Use a unique alias.";
    case MCIERR_BAD_CONSTANT: return "The specified parameter is invalid for this command.";
    case MCIERR_MUST_USE_SHAREABLE: return "The device driver is already in use. To share it, use the 'shareable' parameter with each 'open' command.";
    case MCIERR_MISSING_DEVICE_NAME: return "The specified command requires an alias, file, driver, or device name. Please supply one.";
    case MCIERR_BAD_TIME_FORMAT: return "The specified value for the time format is invalid. Refer to the MCI documentation for valid formats.";
    case MCIERR_NO_CLOSING_QUOTE: return "A closing double-quotation mark is missing from the parameter value. Please supply one.";
    case MCIERR_DUPLICATE_FLAGS: return "A parameter or value was specified twice. Only specify it once.";
    case MCIERR_INVALID_FILE: return "The specified file cannot be played on the specified MCI device. The file may be corrupt, not in the correct format, or no file handler available for this format.";
    case MCIERR_NULL_PARAMETER_BLOCK: return "A null parameter block was passed to MCI.";
    case MCIERR_UNNAMED_RESOURCE: return "Cannot save an unnamed file. Supply a filename.";
    case MCIERR_NEW_REQUIRES_ALIAS: return "You must specify an alias when using the 'new' parameter.";
    case MCIERR_NOTIFY_ON_AUTO_OPEN: return "Cannot use the 'notify' flag with auto-opened devices.";
    case MCIERR_NO_ELEMENT_ALLOWED: return "Cannot use a filename with the specified device.";
    case MCIERR_NONAPPLICABLE_FUNCTION: return "Cannot carry out the commands in the order specified. Correct the command sequence, and then try again.";
    case MCIERR_ILLEGAL_FOR_AUTO_OPEN: return "Cannot carry out the specified command on an auto-opened device. Wait until the device is closed, and then try again.";
    case MCIERR_FILENAME_REQUIRED: return "The filename is invalid. Make sure the filename is not longer than 8 characters, followed by a period and an extension.";
    case MCIERR_EXTRA_CHARACTERS: return "Cannot specify extra characters after a string enclosed in quotation marks.";
    case MCIERR_DEVICE_NOT_INSTALLED: return "The specified device is not installed on the system. Use the Drivers option in Control Panel to install the device.";
    case MCIERR_GET_CD: return "Cannot access the specified file or MCI device. Try changing directories or restarting your computer.";
    case MCIERR_SET_CD: return "Cannot access the specified file or MCI device because the application cannot change directories.";
    case MCIERR_SET_DRIVE: return "Cannot access specified file or MCI device because the application cannot change drives.";
    case MCIERR_DEVICE_LENGTH: return "Specify a device or driver name that is less than 79 characters.";
    case MCIERR_DEVICE_ORD_LENGTH: return "Specify a device or driver name that is less than 69 characters.";
    case MCIERR_NO_INTEGER: return "The specified command requires an integer parameter. Please provide one.";
    case MCIERR_WAVE_OUTPUTSINUSE: return "All wave devices that can play files in the current format are in use. Wait until a wave device is free, and then try again.";
    case MCIERR_WAVE_SETOUTPUTINUSE: return "Cannot set the current wave device for play back because it is in use. Wait until the device is free, and then try again.";
    case MCIERR_WAVE_INPUTSINUSE: return "All wave devices that can record files in the current format are in use. Wait until a wave device is free, and then try again.";
    case MCIERR_WAVE_SETINPUTINUSE: return "Cannot set the current wave device for recording because it is in use. Wait until the device is free, and then try again.";
    case MCIERR_WAVE_OUTPUTUNSPECIFIED: return "Any compatible waveform playback device may be used.";
    case MCIERR_WAVE_INPUTUNSPECIFIED: return "Any compatible waveform recording device may be used.";
    case MCIERR_WAVE_OUTPUTSUNSUITABLE: return "No wave device that can play files in the current format is installed. Use the Drivers option to install the wave device.";
    case MCIERR_WAVE_SETOUTPUTUNSUITABLE: return "The device you are trying to play to cannot recognize the current file format.";
    case MCIERR_WAVE_INPUTSUNSUITABLE: return "No wave device that can record files in the current format is installed. Use the Drivers option to install the wave device.";
    case MCIERR_WAVE_SETINPUTUNSUITABLE: return "The device you are trying to record from cannot recognize the current file format.";
    case MCIERR_SEQ_DIV_INCOMPATIBLE: return "The time formats of the \"song pointer\" and SMPTE are mutually exclusive. You can't use them together.";
    case MCIERR_SEQ_PORT_INUSE: return "The specified MIDI port is already in use. Wait until it is free; then try again.";
    case MCIERR_SEQ_PORT_NONEXISTENT: return "The specified MIDI device is not installed on the system. Use the Drivers option from the Control Panel to install a MIDI device.";
    case MCIERR_SEQ_PORT_MAPNODEVICE: return "The current MIDI Mapper setup refers to a MIDI device that is not installed on the system.";
    case MCIERR_SEQ_PORT_MISCERROR: return "An error occurred with the specified port.";
    case MCIERR_SEQ_TIMER: return "All multimedia timers are being used by other applications. Quit one of these applications; then, try again.";
    case MCIERR_SEQ_PORTUNSPECIFIED: return "There is no current MIDI port.";
    case MCIERR_SEQ_NOMIDIPRESENT: return "There are no MIDI devices installed on the system. Use the Drivers option from the Control Panel to install a MIDI driver.";
    case MCIERR_NO_WINDOW: return "There is no display window.";
    case MCIERR_CREATEWINDOW: return "Could not create or use window.";
    case MCIERR_FILE_READ: return "Cannot read the specified file. Make sure the file is still present, or check your disk or network connection.";
    case MCIERR_FILE_WRITE: return "Cannot write to the specified file. Make sure you have enough disk space or are still connected to the network.";
    case MCIERR_NO_IDENTITY: return "No identity.";
    default: return nullptr;
    }
}

} // namespace

/* ================================================================== exports */
static WINAPI MCIERROR tt_mciSendCommandW(UINT id, UINT msg, DWORD_PTR flags, DWORD_PTR param) { return send_command(id, msg, (DWORD)flags, param, true); }
static WINAPI MCIERROR tt_mciSendCommandA(UINT id, UINT msg, DWORD_PTR flags, DWORD_PTR param) { return send_command(id, msg, (DWORD)flags, param, false); }
static WINAPI MCIERROR tt_mciSendStringW(const WCHAR *cmd, WCHAR *ret, UINT size, HWND cb)
{
    if (ret && size) ret[0] = 0;
    if (!cmd) return MCIERR_MISSING_COMMAND_STRING;
    str out;
    MCIERROR r = send_string(from_w(cmd), ret ? &out : nullptr, cb);
    if (r) return r;
    if (ret && size && !put_str(out, ret, size, true)) return MCIERR_PARAM_OVERFLOW;
    return 0;
}
static WINAPI MCIERROR tt_mciSendStringA(const char *cmd, char *ret, UINT size, HWND cb)
{
    if (ret && size) ret[0] = 0;
    if (!cmd) return MCIERR_MISSING_COMMAND_STRING;
    str out;
    MCIERROR r = send_string(from_a(cmd), ret ? &out : nullptr, cb);
    if (r) return r;
    if (ret && size && !put_str(out, ret, size, false)) return MCIERR_PARAM_OVERFLOW;
    return 0;
}
static WINAPI BOOL tt_mciGetErrorStringW(MCIERROR e, WCHAR *buf, UINT size)
{
    const char *s = error_string(e);
    if (!buf || !size || !s) return FALSE;
    std::vector<WCHAR> w = to_w(s);
    size_t n = std::min<size_t>(tt_wcslen(w.data()), size - 1);
    memcpy(buf, w.data(), n * sizeof(WCHAR));
    buf[n] = 0;
    return TRUE;
}
static WINAPI BOOL tt_mciGetErrorStringA(MCIERROR e, char *buf, UINT size)
{
    const char *s = error_string(e);
    if (!buf || !size || !s) return FALSE;
    size_t n = std::min<size_t>(strlen(s), size - 1);
    memcpy(buf, s, n);
    buf[n] = 0;
    return TRUE;
}
static UINT device_id(const str &name)
{
    if (name.empty()) return 0;
    if (ieq(name, "all")) return MCI_ALL_DEVICE_ID;
    std::lock_guard<std::recursive_mutex> l(cmd_lock);
    reap();
    Device *d = by_alias(name);
    return d ? d->id : 0;
}
static WINAPI UINT tt_mciGetDeviceIDW(const WCHAR *name) { return device_id(from_w(name)); }
static WINAPI UINT tt_mciGetDeviceIDA(const char *name) { return device_id(from_a(name)); }
static WINAPI UINT tt_mciGetDeviceIDFromElementIDW(DWORD elem, const WCHAR *type) { return 0; }   /* element IDs are not supported */
static WINAPI UINT tt_mciGetDeviceIDFromElementIDA(DWORD elem, const char *type) { return 0; }
static void *yield_proc;
static WINAPI BOOL tt_mciSetYieldProc(UINT id, void *proc, DWORD data)
{
    std::lock_guard<std::recursive_mutex> l(cmd_lock);
    if (!by_id(id)) return FALSE;
    yield_proc = proc;
    return TRUE;
}
static WINAPI void *tt_mciGetYieldProc(UINT id, DWORD *data)
{
    std::lock_guard<std::recursive_mutex> l(cmd_lock);
    if (!by_id(id)) return nullptr;
    if (data) *data = 0;
    return yield_proc;
}
static WINAPI HANDLE tt_mciGetCreatorTask(UINT id)
{
    std::lock_guard<std::recursive_mutex> l(cmd_lock);
    return by_id(id) ? (HANDLE)(ULONG_PTR)K32(DWORD (WINAPI *)(void), "GetCurrentThreadId")() : nullptr;
}
static WINAPI BOOL tt_mciExecute(const char *cmd)
{
    MCIERROR r = tt_mciSendStringA(cmd, nullptr, 0, nullptr);
    if (r) { char msg[256]; tt_mciGetErrorStringA(r, msg, sizeof msg); api<int (WINAPI *)(HWND, const char *, const char *, UINT)>("user32", "MessageBoxA")(nullptr, msg, "MCI", 0x10); return FALSE; }
    return TRUE;
}
/* driver-side helpers: Titania's MCI drivers are builtin, installable MCI drivers are not loaded */
static WINAPI BOOL tt_mciDriverNotify(HWND cb, UINT id, UINT status) { post_notify(cb, status, id); return cb != nullptr; }
static WINAPI UINT tt_mciDriverYield(UINT id) { return 0; }
static WINAPI DWORD_PTR tt_mciGetDriverData(UINT id) { return 0; }
static WINAPI BOOL tt_mciSetDriverData(UINT id, DWORD_PTR data) { return FALSE; }
static WINAPI UINT tt_mciLoadCommandResource(HANDLE inst, const WCHAR *name, UINT type) { return 0xFFFFFFFF; }   /* MCI_NO_COMMAND_TABLE */
static WINAPI BOOL tt_mciFreeCommandResource(UINT table) { return FALSE; }

TT_EXPORTS("winmm", winmm_mci,
    TT_X(mciSendCommandW), TT_X(mciSendCommandA), TT_X(mciSendStringW), TT_X(mciSendStringA), TT_X(mciGetErrorStringW),
    TT_X(mciGetErrorStringA), TT_X(mciGetDeviceIDW), TT_X(mciGetDeviceIDA), TT_X(mciGetDeviceIDFromElementIDW),
    TT_X(mciGetDeviceIDFromElementIDA), TT_X(mciSetYieldProc), TT_X(mciGetYieldProc), TT_X(mciGetCreatorTask), TT_X(mciExecute),
    TT_X(mciDriverNotify), TT_X(mciDriverYield), TT_X(mciGetDriverData), TT_X(mciSetDriverData), TT_X(mciLoadCommandResource),
    TT_X(mciFreeCommandResource))
