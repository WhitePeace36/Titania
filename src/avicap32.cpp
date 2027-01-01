/*
 * avicap32.dll: Video for Windows (VFW) capture window & V4L2 driver enumeration.
 *
 * Implements all 4 exports:
 *   capCreateCaptureWindowA / capCreateCaptureWindowW
 *   capGetDriverDescriptionA / capGetDriverDescriptionW
 *
 * Uses Linux V4L2 (/dev/video*) when capture devices exist, and provides a real
 * Win32 capture window class supporting WM_CAP_* control messages.
 */
#include "titania.h"
#include "util/acp_cut.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/v4l2_cam.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/videodev2.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

constexpr UINT MAX_VFW_DRIVERS = 10;

constexpr UINT WM_USER_          = 0x0400;
constexpr UINT WM_NCDESTROY_     = 0x0082;
constexpr DWORD WS_CHILD_        = 0x40000000u;
constexpr DWORD BI_RGB_          = 0;

constexpr UINT WM_CAP_START_                    = WM_USER_;
constexpr UINT WM_CAP_UNICODE_START_            = WM_USER_ + 100;
constexpr UINT WM_CAP_GET_CAPSTREAMPTR_         = WM_CAP_START_ + 1;
constexpr UINT WM_CAP_SET_CALLBACK_ERRORA_      = WM_CAP_START_ + 2;
constexpr UINT WM_CAP_SET_CALLBACK_STATUSA_     = WM_CAP_START_ + 3;
constexpr UINT WM_CAP_SET_CALLBACK_ERRORW_      = WM_CAP_UNICODE_START_ + 2;
constexpr UINT WM_CAP_SET_CALLBACK_STATUSW_     = WM_CAP_UNICODE_START_ + 3;
constexpr UINT WM_CAP_SET_CALLBACK_YIELD_       = WM_CAP_START_ + 4;
constexpr UINT WM_CAP_SET_CALLBACK_FRAME_       = WM_CAP_START_ + 5;
constexpr UINT WM_CAP_SET_CALLBACK_VIDEOSTREAM_ = WM_CAP_START_ + 6;
constexpr UINT WM_CAP_SET_CALLBACK_WAVESTREAM_  = WM_CAP_START_ + 7;
constexpr UINT WM_CAP_GET_USER_DATA_            = WM_CAP_START_ + 8;
constexpr UINT WM_CAP_SET_USER_DATA_            = WM_CAP_START_ + 9;
constexpr UINT WM_CAP_DRIVER_CONNECT_           = WM_CAP_START_ + 10;
constexpr UINT WM_CAP_DRIVER_DISCONNECT_        = WM_CAP_START_ + 11;
constexpr UINT WM_CAP_DRIVER_GET_NAMEA_         = WM_CAP_START_ + 12;
constexpr UINT WM_CAP_DRIVER_GET_VERSIONA_      = WM_CAP_START_ + 13;
constexpr UINT WM_CAP_DRIVER_GET_NAMEW_         = WM_CAP_UNICODE_START_ + 12;
constexpr UINT WM_CAP_DRIVER_GET_VERSIONW_      = WM_CAP_UNICODE_START_ + 13;
constexpr UINT WM_CAP_DRIVER_GET_CAPS_          = WM_CAP_START_ + 14;
constexpr UINT WM_CAP_FILE_SET_CAPTURE_FILEA_   = WM_CAP_START_ + 20;
constexpr UINT WM_CAP_FILE_GET_CAPTURE_FILEA_   = WM_CAP_START_ + 21;
constexpr UINT WM_CAP_FILE_SET_CAPTURE_FILEW_   = WM_CAP_UNICODE_START_ + 20;
constexpr UINT WM_CAP_FILE_GET_CAPTURE_FILEW_   = WM_CAP_UNICODE_START_ + 21;
constexpr UINT WM_CAP_GET_VIDEOFORMAT_          = WM_CAP_START_ + 44;
constexpr UINT WM_CAP_SET_VIDEOFORMAT_          = WM_CAP_START_ + 45;
constexpr UINT WM_CAP_SET_PREVIEW_              = WM_CAP_START_ + 50;
constexpr UINT WM_CAP_SET_OVERLAY_              = WM_CAP_START_ + 51;
constexpr UINT WM_CAP_SET_PREVIEWRATE_          = WM_CAP_START_ + 52;
constexpr UINT WM_CAP_SET_SCALE_                = WM_CAP_START_ + 53;
constexpr UINT WM_CAP_GET_STATUS_               = WM_CAP_START_ + 54;
constexpr UINT WM_CAP_SET_SCROLL_               = WM_CAP_START_ + 55;
constexpr UINT WM_CAP_GRAB_FRAME_               = WM_CAP_START_ + 60;
constexpr UINT WM_CAP_GRAB_FRAME_NOSTOP_        = WM_CAP_START_ + 61;
constexpr UINT WM_CAP_SET_SEQUENCE_SETUP_       = WM_CAP_START_ + 64;
constexpr UINT WM_CAP_GET_SEQUENCE_SETUP_       = WM_CAP_START_ + 65;
constexpr UINT WM_CAP_STOP_                     = WM_CAP_START_ + 68;
constexpr UINT WM_CAP_ABORT_                    = WM_CAP_START_ + 69;
constexpr UINT WM_CAP_SET_CALLBACK_CAPCONTROL_  = WM_CAP_START_ + 85;

struct POINT_ {
    LONG x;
    LONG y;
};

struct BITMAPINFOHEADER_ {
    DWORD biSize;
    LONG  biWidth;
    LONG  biHeight;
    WORD  biPlanes;
    WORD  biBitCount;
    DWORD biCompression;
    DWORD biSizeImage;
    LONG  biXPelsPerMeter;
    LONG  biYPelsPerMeter;
    DWORD biClrUsed;
    DWORD biClrImportant;
};

struct CAPDRIVERCAPS_ {
    UINT   wDeviceIndex;
    BOOL   fHasOverlay;
    BOOL   fHasDlgVideoSource;
    BOOL   fHasDlgVideoFormat;
    BOOL   fHasDlgVideoDisplay;
    BOOL   fCaptureInitialized;
    BOOL   fDriverSuppliesPalettes;
    HANDLE hVideoIn;
    HANDLE hVideoOut;
    HANDLE hVideoExtIn;
    HANDLE hVideoExtOut;
};

struct CAPSTATUS_ {
    UINT    uiImageWidth;
    UINT    uiImageHeight;
    BOOL    fLiveWindow;
    BOOL    fOverlayWindow;
    BOOL    fScale;
    POINT_  ptScroll;
    BOOL    fUsingDefaultPalette;
    BOOL    fAudioHardware;
    BOOL    fCapFileExists;
    DWORD   dwCurrentVideoFrame;
    DWORD   dwCurrentVideoFramesDropped;
    DWORD   dwCurrentWaveSamples;
    DWORD   dwCurrentTimeElapsedMS;
    HANDLE  hPalCurrent;
    BOOL    fCapturingNow;
    DWORD   dwReturn;
    UINT    wNumVideoAllocated;
    UINT    wNumAudioAllocated;
};

struct CAPTUREPARMS_ {
    DWORD dwRequestMicroSecPerFrame;
    BOOL  fMakeUserHitOKToCapture;
    UINT  wPercentDropForError;
    BOOL  fYield;
    DWORD dwIndexSize;
    UINT  wChunkGranularity;
    BOOL  fUsingDOSMemory;
    UINT  wNumVideoRequested;
    BOOL  fCaptureAudio;
    UINT  wNumAudioRequested;
    UINT  vKeyAbort;
    BOOL  fAbortLeftMouse;
    BOOL  fAbortRightMouse;
    BOOL  fLimitEnabled;
    UINT  wTimeLimit;
    BOOL  fMCIControl;
    BOOL  fStepMCIDevice;
    DWORD dwMCIStartTime;
    DWORD dwMCIStopTime;
    BOOL  fStepCaptureAt2x;
    UINT  wStepCaptureAverageFrames;
    DWORD dwAudioBufferSize;
    BOOL  fDisableWriteCache;
    UINT  AVStreamMaster;
};

struct VIDEOHDR_ {
    BYTE     *lpData;
    DWORD     dwBufferLength;
    DWORD     dwBytesUsed;
    DWORD     dwTimeCaptured;
    DWORD_PTR dwUser;
    DWORD     dwFlags;
    DWORD_PTR dwReserved[4];
};

typedef LRESULT (WINAPI *CAPVIDEOCALLBACK_)(HWND, VIDEOHDR_ *);

struct WNDCLASSW_ {
    UINT      style;
    LRESULT (WINAPI *lpfnWndProc)(HWND, UINT, WPARAM, LPARAM);
    int       cbClsExtra;
    int       cbWndExtra;
    HINSTANCE hInstance;
    HANDLE    hIcon;
    HANDLE    hCursor;
    HANDLE    hbrBackground;
    LPCWSTR   lpszMenuName;
    LPCWSTR   lpszClassName;
};

#define U32_API(name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "user32", "" name); })

static int xioctl(int fd, unsigned long req, void *arg)
{
    int r;
    do {
        r = ioctl(fd, req, arg);
    } while (r < 0 && errno == EINTR);
    return r;
}

struct V4lDriverInfo {
    std::string dev_path;
    std::string name;
    std::string version;
};

static bool query_v4l_driver(UINT index, V4lDriverInfo &out)
{
    if (index >= MAX_VFW_DRIVERS) return false;

    DIR *dir = opendir("/dev");
    if (!dir) return false;

    struct VideoEntry {
        uint64_t idx;
        std::string name;
    };
    std::vector<VideoEntry> entries;
    while (struct dirent *de = readdir(dir)) {
        const char *nm = de->d_name;
        if (strncmp(nm, "video", 5) != 0 || !nm[5]) continue;
        const char *p = nm + 5;
        if (p[0] == '0' && p[1] != '\0') continue;
        uint64_t v = 0;
        bool ok = true;
        for (; *p; ++p) {
            if (*p < '0' || *p > '9') { ok = false; break; }
            uint64_t d = (uint64_t)(*p - '0');
            if (v > (UINT64_MAX - d) / 10u) { ok = false; break; }
            v = v * 10u + d;
        }
        if (!ok) continue;
        std::string name;
        size_t nlen = strlen(nm);
        if (!tt::try_str_reserve(name, nlen) || !tt::try_vec_grow(entries, entries.size() + 1u)) {
            closedir(dir);
            return false;
        }
        name.assign(nm, nlen);
        entries.push_back({ v, std::move(name) });
    }
    closedir(dir);

    std::sort(entries.begin(), entries.end(), [](const VideoEntry &a, const VideoEntry &b) {
        return a.idx != b.idx ? a.idx < b.idx : a.name < b.name;
    });

    UINT found = 0;
    for (const auto &ent : entries) {
        std::string path;
        if (!tt::try_str_reserve(path, 5u + ent.name.size())) return false;
        path = "/dev/";
        path += ent.name;
        int fd;
        do { fd = open(path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW); } while (fd < 0 && errno == EINTR);
        if (fd < 0) continue;

        struct stat st {};
        if (fstat(fd, &st) < 0 || !S_ISCHR(st.st_mode)) {
            close(fd);
            continue;
        }

        struct v4l2_capability caps {};
        bool is_cap = false;
        if (xioctl(fd, VIDIOC_QUERYCAP, &caps) == 0) {
#ifdef V4L2_CAP_DEVICE_CAPS
            if (caps.capabilities & V4L2_CAP_DEVICE_CAPS)
                is_cap = (caps.device_caps & V4L2_CAP_VIDEO_CAPTURE) != 0;
            else
#endif
                is_cap = (caps.capabilities & V4L2_CAP_VIDEO_CAPTURE) != 0;
        }
        close(fd);
        if (!is_cap) continue;

        if (found == index) {
            out.dev_path = path;
            char card_buf[sizeof(caps.card) + 1];
            memcpy(card_buf, caps.card, sizeof(caps.card));
            card_buf[sizeof(caps.card)] = '\0';
            char drv_buf[sizeof(caps.driver) + 1];
            memcpy(drv_buf, caps.driver, sizeof(caps.driver));
            drv_buf[sizeof(caps.driver)] = '\0';
            char ver_buf[128];
            snprintf(ver_buf, sizeof ver_buf, "%s v%u.%u.%u", drv_buf,
                     (caps.version >> 16) & 0xffu,
                     (caps.version >> 8) & 0xffu,
                     caps.version & 0xffu);
            out.name = card_buf[0] ? card_buf : path;
            out.version = ver_buf;
            return true;
        }
        found++;
    }
    return false;
}

static bool copy_u16_to_ansi(const std::u16string &ws, LPSTR dst, INT cb)
{
    if (!dst || cb <= 0) return true;
    int need = tt_utf16_to_acp((const WCHAR *)ws.data(), (int)std::min(ws.size(), (size_t)INT_MAX), nullptr, 0);
    size_t cap = (size_t)cb;
    if (need >= 0 && (size_t)need + 1u < cap) cap = (size_t)need + 1u;
    std::vector<char> tmp;
    if (!tt::try_vec_grow(tmp, cap)) return false;
    tmp.assign(cap, '\0');
    tt_utf16_to_acp_cut((const WCHAR *)ws.data(), ws.size(), tmp.data(), cap);
    size_t n = strlen(tmp.data());
    return tt_mem_writable(dst, n + 1u) && tt_poke_copy(dst, tmp.data(), n + 1u);
}

static bool copy_utf8_to_ansi(const std::string &src, LPSTR dst, INT cb)
{
    if (!dst || cb <= 0) return true;
    std::u16string ws;
    if (!tt_utf8_to_u16(src, ws)) return false;
    return copy_u16_to_ansi(ws, dst, cb);
}

static bool copy_utf8_to_wide(const std::string &src, LPWSTR dst, INT cch)
{
    if (!dst || cch <= 0) return true;
    std::u16string ws;
    if (!tt_utf8_to_u16(src, ws)) {
        if (src.size() > (size_t)INT_MAX) return false;
        if (tt_utf8_to_utf16(src.c_str(), (int)src.size(), nullptr, 0) < 0) {
            WCHAR nul = 0;
            return tt_mem_writable(dst, sizeof(WCHAR)) && tt_poke_copy(dst, &nul, sizeof(WCHAR));
        }
        return false;
    }
    size_t copy_n = std::min(ws.size(), (size_t)cch - 1u);
    WCHAR nul = 0;
    if (!tt_mem_writable(dst, (copy_n + 1u) * sizeof(WCHAR))) return false;
    if (copy_n && !tt_poke_copy(dst, ws.data(), copy_n * sizeof(WCHAR))) return false;
    return tt_poke_copy(dst + copy_n, &nul, sizeof(WCHAR));
}

struct CapWindowState {
    LONG_PTR user_data = 0;
    bool     connected = false;
    UINT     driver_index = 0;
    uint64_t cam_gen = 0;
    std::string dev_path;
    std::unique_ptr<tt_cam::CamStream> cam;
    std::string driver_name;
    std::string driver_ver;

    bool     preview = false;
    bool     overlay = false;
    bool     scale = false;
    bool     capturing = false;
    DWORD    preview_rate_ms = 66;
    POINT_   scroll = { 0, 0 };
    DWORD    frames_captured = 0;

    std::vector<uint8_t> video_fmt;
    CAPTUREPARMS_        parms {};
    std::u16string       cap_file = u"CAPTURE.AVI";

    void *cb_error_a = nullptr;
    void *cb_error_w = nullptr;
    void *cb_status_a = nullptr;
    void *cb_status_w = nullptr;
    void *cb_yield = nullptr;
    void *cb_frame = nullptr;
    void *cb_videostream = nullptr;
    void *cb_wavestream = nullptr;
    void *cb_capcontrol = nullptr;

    CapWindowState()
    {
        BITMAPINFOHEADER_ bih {};
        bih.biSize = sizeof(BITMAPINFOHEADER_);
        bih.biWidth = 320;
        bih.biHeight = 240;
        bih.biPlanes = 1;
        bih.biBitCount = 24;
        bih.biCompression = BI_RGB_;
        bih.biSizeImage = 320u * 240u * 3u;
        video_fmt.resize(sizeof(BITMAPINFOHEADER_));
        memcpy(video_fmt.data(), &bih, sizeof(BITMAPINFOHEADER_));

        parms.dwRequestMicroSecPerFrame = 66667;
        parms.wPercentDropForError = 10;
        parms.dwIndexSize = 34952;
        parms.wNumVideoRequested = 32;
        parms.fCaptureAudio = TRUE;
        parms.wNumAudioRequested = 4;
        parms.vKeyAbort = 0x1B; /* VK_ESCAPE */
        parms.fAbortLeftMouse = TRUE;
        parms.fAbortRightMouse = TRUE;
    }

    ~CapWindowState() = default;
};

static pthread_mutex_t g_cap_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, CapWindowState *> g_cap_windows;
static uint32_t g_cap_windows_live = 0;

extern "C" void tt_avicap32_window_destroyed(HWND h)
{
    if (!h || !__atomic_load_n(&g_cap_windows_live, __ATOMIC_ACQUIRE)) return;
    CapWindowState *st = nullptr;
    pthread_mutex_lock(&g_cap_lock);
    auto it = g_cap_windows.find(h);
    if (it != g_cap_windows.end()) {
        st = it->second;
        g_cap_windows.erase(it);
        __atomic_store_n(&g_cap_windows_live, g_cap_windows.empty() ? 0u : 1u, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&g_cap_lock);
    delete st;
}
static bool g_class_registered = false;
static const WCHAR kCapClassName[] = { 'T', 'i', 't', 'a', 'n', 'i', 'a', 'A', 'v', 'i', 'C', 'a', 'p', 0 };

static CapWindowState *get_or_create_state_locked(HWND hwnd)
{
    auto it = g_cap_windows.find(hwnd);
    if (it != g_cap_windows.end()) return it->second;
    CapWindowState *st = new (std::nothrow) CapWindowState();
    if (!st) return nullptr;
    if (!tt::try_hash_insert_probe(g_cap_windows)) {
        delete st;
        return nullptr;
    }
    g_cap_windows[hwnd] = st;
    __atomic_store_n(&g_cap_windows_live, 1u, __ATOMIC_RELEASE);
    return st;
}

static std::unique_ptr<tt_cam::CamStream> disconnect_driver_locked(CapWindowState *st)
{
    st->cam_gen++;
    std::unique_ptr<tt_cam::CamStream> old_cam = std::move(st->cam);
    st->dev_path.clear();
    st->connected = false;
    st->preview = false;
    st->overlay = false;
    st->capturing = false;
    st->driver_name.clear();
    st->driver_ver.clear();
    return old_cam;
}

static uint32_t bih_to_cam_fmt(const BITMAPINFOHEADER_ &bih)
{
    if (bih.biCompression == tt_cam::FMT_YUY2) return tt_cam::FMT_YUY2;
    if (bih.biCompression == tt_cam::FMT_NV12) return tt_cam::FMT_NV12;
    if (bih.biCompression == BI_RGB_) {
        if (bih.biBitCount == 32) return tt_cam::FMT_RGB32;
        if (bih.biBitCount == 24) return tt_cam::FMT_RGB24;
    }
    return tt_cam::FMT_RGB24;
}

static size_t bih_frame_bytes(const BITMAPINFOHEADER_ &bih)
{
    if (bih.biSizeImage) return bih.biSizeImage;
    if (bih.biWidth == 0 && bih.biHeight == 0) return (size_t)(320u * 240u * 3u);
    if (bih.biWidth <= 0 || bih.biHeight == 0 || bih.biHeight == std::numeric_limits<LONG>::min()) return 0;
    uint32_t w = (uint32_t)bih.biWidth;
    uint32_t h = bih.biHeight > 0 ? (uint32_t)bih.biHeight : (uint32_t)(-bih.biHeight);
    if (bih.biCompression == BI_RGB_) {
        uint32_t bpp = bih.biBitCount ? bih.biBitCount : 24u;
        uint64_t bits = 0;
        if (__builtin_mul_overflow((uint64_t)w, (uint64_t)bpp, &bits)) return 0;
        if (bits > std::numeric_limits<uint64_t>::max() - 31ull) return 0;
        uint64_t stride = ((bits + 31ull) / 32ull) * 4ull;
        uint64_t tot = 0;
        if (__builtin_mul_overflow(stride, (uint64_t)h, &tot)) return 0;
        if (tot == 0 || tot > SIZE_MAX) return 0;
        return (size_t)tot;
    }
    return tt_cam::output_frame_bytes(bih_to_cam_fmt(bih), w, h);
}

static LRESULT WINAPI avicap_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NCDESTROY_) {
        CapWindowState *st = nullptr;
        pthread_mutex_lock(&g_cap_lock);
        auto it = g_cap_windows.find(hwnd);
        if (it != g_cap_windows.end()) {
            st = it->second;
            g_cap_windows.erase(it);
            __atomic_store_n(&g_cap_windows_live, g_cap_windows.empty() ? 0u : 1u, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&g_cap_lock);
        delete st;
        auto defw = U32_API("DefWindowProcW", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
        return defw ? defw(hwnd, msg, wp, lp) : 0;
    }

    if (msg < WM_CAP_START_ || msg > WM_CAP_UNICODE_START_ + 100) {
        auto defw = U32_API("DefWindowProcW", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
        return defw ? defw(hwnd, msg, wp, lp) : 0;
    }

    switch (msg) {
    case WM_CAP_SET_USER_DATA_: {
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) st->user_data = (LONG_PTR)lp;
        pthread_mutex_unlock(&g_cap_lock);
        return st ? TRUE : FALSE;
    }
    case WM_CAP_GET_USER_DATA_: {
        LONG_PTR ud = 0;
        pthread_mutex_lock(&g_cap_lock);
        auto it = g_cap_windows.find(hwnd);
        if (it != g_cap_windows.end()) ud = it->second->user_data;
        pthread_mutex_unlock(&g_cap_lock);
        return (LRESULT)ud;
    }
    case WM_CAP_DRIVER_CONNECT_: {
        if (wp >= MAX_VFW_DRIVERS) return FALSE;
        UINT idx = (UINT)wp;
        V4lDriverInfo info;
        bool is_mock = false;
        const char *hooks = getenv("TITANIA_TEST_HOOKS");
        if (idx == 0 && hooks && !strcmp(hooks, "1") && getenv("TITANIA_TEST_AVICAP_MOCK")) {
            info.name = "TestCapture";
            info.version = "1.0";
            is_mock = true;
        } else if (query_v4l_driver(idx, info)) {
            int fd;
            do { fd = open(info.dev_path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW); } while (fd < 0 && errno == EINTR);
            if (fd < 0) return FALSE;
            struct stat sb {};
            bool ok = (fstat(fd, &sb) == 0 && S_ISCHR(sb.st_mode));
            close(fd);
            if (!ok) return FALSE;
        } else {
            return FALSE;
        }

        std::unique_ptr<tt_cam::CamStream> old_cam;
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (!st) {
            pthread_mutex_unlock(&g_cap_lock);
            return FALSE;
        }
        old_cam = disconnect_driver_locked(st);
        st->dev_path = is_mock ? std::string() : info.dev_path;
        st->driver_index = idx;
        st->driver_name = info.name;
        st->driver_ver = info.version;
        st->connected = true;
        pthread_mutex_unlock(&g_cap_lock);
        old_cam.reset();
        return TRUE;
    }
    case WM_CAP_DRIVER_DISCONNECT_: {
        bool was_connected = false;
        std::unique_ptr<tt_cam::CamStream> old_cam;
        pthread_mutex_lock(&g_cap_lock);
        auto it = g_cap_windows.find(hwnd);
        if (it != g_cap_windows.end() && it->second->connected) {
            was_connected = true;
            old_cam = disconnect_driver_locked(it->second);
        }
        pthread_mutex_unlock(&g_cap_lock);
        old_cam.reset();
        return was_connected ? TRUE : FALSE;
    }
    case WM_CAP_DRIVER_GET_NAMEA_:
    case WM_CAP_DRIVER_GET_NAMEW_:
    case WM_CAP_DRIVER_GET_VERSIONA_:
    case WM_CAP_DRIVER_GET_VERSIONW_: {
        if (!lp || (INT)wp <= 0) return FALSE;
        std::string val;
        bool connected = false;
        pthread_mutex_lock(&g_cap_lock);
        auto it = g_cap_windows.find(hwnd);
        if (it != g_cap_windows.end() && it->second->connected) {
            connected = true;
            val = (msg == WM_CAP_DRIVER_GET_NAMEA_ || msg == WM_CAP_DRIVER_GET_NAMEW_)
                ? it->second->driver_name
                : it->second->driver_ver;
        }
        pthread_mutex_unlock(&g_cap_lock);
        if (!connected) return FALSE;
        if (msg == WM_CAP_DRIVER_GET_NAMEA_ || msg == WM_CAP_DRIVER_GET_VERSIONA_)
            return copy_utf8_to_ansi(val, (LPSTR)lp, (INT)wp) ? TRUE : FALSE;
        else
            return copy_utf8_to_wide(val, (LPWSTR)lp, (INT)wp) ? TRUE : FALSE;
    }
    case WM_CAP_DRIVER_GET_CAPS_: {
        if (wp < sizeof(CAPDRIVERCAPS_) || !lp || !tt_mem_writable((void *)lp, sizeof(CAPDRIVERCAPS_)))
            return FALSE;
        CAPDRIVERCAPS_ caps {};
        bool connected = false;
        pthread_mutex_lock(&g_cap_lock);
        auto it = g_cap_windows.find(hwnd);
        if (it != g_cap_windows.end() && it->second->connected) {
            connected = true;
            caps.wDeviceIndex = it->second->driver_index;
            caps.fCaptureInitialized = TRUE;
        }
        pthread_mutex_unlock(&g_cap_lock);
        if (!tt_poke_copy((void *)lp, &caps, sizeof caps)) return FALSE;
        return connected ? TRUE : FALSE;
    }
    case WM_CAP_GET_STATUS_: {
        if (wp < sizeof(CAPSTATUS_) || !lp || !tt_mem_writable((void *)lp, sizeof(CAPSTATUS_)))
            return FALSE;
        CAPSTATUS_ status {};
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) {
            if (st->connected && st->video_fmt.size() >= sizeof(BITMAPINFOHEADER_)) {
                BITMAPINFOHEADER_ bih {};
                memcpy(&bih, st->video_fmt.data(), sizeof bih);
                status.uiImageWidth = bih.biWidth > 0 ? (UINT)bih.biWidth : 0;
                status.uiImageHeight = bih.biHeight >= 0 ? (UINT)bih.biHeight : (UINT)(0u - (UINT)bih.biHeight);
            }
            status.fLiveWindow = st->preview ? TRUE : FALSE;
            status.fOverlayWindow = st->overlay ? TRUE : FALSE;
            status.fScale = st->scale ? TRUE : FALSE;
            status.ptScroll = st->scroll;
            status.fUsingDefaultPalette = TRUE;
            status.dwCurrentVideoFrame = st->frames_captured;
            status.fCapturingNow = st->capturing ? TRUE : FALSE;
        }
        pthread_mutex_unlock(&g_cap_lock);
        return tt_poke_copy((void *)lp, &status, sizeof status) ? TRUE : FALSE;
    }
    case WM_CAP_GET_VIDEOFORMAT_: {
        std::vector<uint8_t> fmt;
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) fmt = st->video_fmt;
        pthread_mutex_unlock(&g_cap_lock);
        if (!lp) return (LRESULT)fmt.size();
        if (wp < fmt.size() || !tt_mem_writable((void *)lp, fmt.size())) return 0;
        if (!fmt.empty() && !tt_poke_copy((void *)lp, fmt.data(), fmt.size())) return 0;
        return (LRESULT)fmt.size();
    }
    case WM_CAP_SET_VIDEOFORMAT_: {
        if (wp < sizeof(BITMAPINFOHEADER_) || !lp || !tt_mem_readable((const void *)lp, (size_t)wp))
            return FALSE;
        BITMAPINFOHEADER_ bih {};
        if (!tt_peek_copy(&bih, (const void *)lp, sizeof bih)) return FALSE;
        if (bih.biSize < sizeof(BITMAPINFOHEADER_) || (size_t)bih.biSize > (size_t)wp ||
            bih.biWidth <= 0 || bih.biHeight == 0 ||
            bih.biHeight == std::numeric_limits<LONG>::min())
            return FALSE;
        std::vector<uint8_t> fmt;
        if (!tt::try_vec_grow(fmt, (size_t)wp)) return FALSE;
        fmt.resize((size_t)wp);
        if (!tt_peek_copy(fmt.data(), (const void *)lp, (size_t)wp)) return FALSE;
        std::unique_ptr<tt_cam::CamStream> old_cam;
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) { st->video_fmt = std::move(fmt); st->cam_gen++; old_cam = std::move(st->cam); }
        pthread_mutex_unlock(&g_cap_lock);
        old_cam.reset();
        return st ? TRUE : FALSE;
    }
    case WM_CAP_SET_PREVIEW_: {
        bool ok = false;
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) {
            if (!wp) {
                st->preview = false;
                ok = true;
            } else if (st->connected) {
                st->preview = true;
                ok = true;
            }
        }
        pthread_mutex_unlock(&g_cap_lock);
        return ok ? TRUE : FALSE;
    }
    case WM_CAP_SET_OVERLAY_: {
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) st->overlay = false;
        pthread_mutex_unlock(&g_cap_lock);
        return wp ? FALSE : TRUE;
    }
    case WM_CAP_SET_PREVIEWRATE_: {
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) st->preview_rate_ms = (DWORD)wp;
        pthread_mutex_unlock(&g_cap_lock);
        return st ? TRUE : FALSE;
    }
    case WM_CAP_SET_SCALE_: {
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) st->scale = (wp != 0);
        pthread_mutex_unlock(&g_cap_lock);
        return st ? TRUE : FALSE;
    }
    case WM_CAP_SET_SCROLL_: {
        POINT_ pt {};
        if (!lp || !tt_peek_copy(&pt, (const void *)lp, sizeof pt)) return FALSE;
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) st->scroll = pt;
        pthread_mutex_unlock(&g_cap_lock);
        return st ? TRUE : FALSE;
    }
    case WM_CAP_SET_SEQUENCE_SETUP_: {
        CAPTUREPARMS_ p {};
        if (wp < sizeof(CAPTUREPARMS_) || !lp || !tt_peek_copy(&p, (const void *)lp, sizeof p))
            return FALSE;
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) st->parms = p;
        pthread_mutex_unlock(&g_cap_lock);
        return st ? TRUE : FALSE;
    }
    case WM_CAP_GET_SEQUENCE_SETUP_: {
        if (wp < sizeof(CAPTUREPARMS_) || !lp || !tt_mem_writable((void *)lp, sizeof(CAPTUREPARMS_)))
            return FALSE;
        CAPTUREPARMS_ p {};
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) p = st->parms;
        pthread_mutex_unlock(&g_cap_lock);
        return tt_poke_copy((void *)lp, &p, sizeof p) ? TRUE : FALSE;
    }
    case WM_CAP_FILE_SET_CAPTURE_FILEA_: {
        std::string as;
        if (!lp || !tt_peek_guest_astr((const char *)lp, as)) return FALSE;
        std::u16string ws;
        if (!tt_acp_to_u16(as.data(), as.size(), ws)) return FALSE;
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) st->cap_file = std::move(ws);
        pthread_mutex_unlock(&g_cap_lock);
        return st ? TRUE : FALSE;
    }
    case WM_CAP_FILE_SET_CAPTURE_FILEW_: {
        std::u16string ws;
        if (!lp || !tt_peek_guest_wstr((const WCHAR *)lp, ws)) return FALSE;
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) st->cap_file = std::move(ws);
        pthread_mutex_unlock(&g_cap_lock);
        return st ? TRUE : FALSE;
    }
    case WM_CAP_FILE_GET_CAPTURE_FILEA_: {
        if (!lp || (INT)wp <= 0) return FALSE;
        std::u16string ws;
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) ws = st->cap_file;
        pthread_mutex_unlock(&g_cap_lock);
        return copy_u16_to_ansi(ws, (LPSTR)lp, (INT)wp) ? TRUE : FALSE;
    }
    case WM_CAP_FILE_GET_CAPTURE_FILEW_: {
        if (!lp || (INT)wp <= 0) return FALSE;
        size_t max_chars = std::min((size_t)wp, (size_t)65536);
        std::u16string ws;
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) ws = st->cap_file;
        pthread_mutex_unlock(&g_cap_lock);
        size_t n = std::min(ws.size(), max_chars - 1);
        if (!tt_mem_writable((void *)lp, (n + 1) * sizeof(WCHAR))) return FALSE;
        WCHAR nul = 0;
        if (n && !tt_poke_copy((void *)lp, ws.data(), n * sizeof(WCHAR))) return FALSE;
        return tt_poke_copy((WCHAR *)lp + n, &nul, sizeof nul) ? TRUE : FALSE;
    }
    case WM_CAP_SET_CALLBACK_ERRORA_:
    case WM_CAP_SET_CALLBACK_ERRORW_:
    case WM_CAP_SET_CALLBACK_STATUSA_:
    case WM_CAP_SET_CALLBACK_STATUSW_:
    case WM_CAP_SET_CALLBACK_YIELD_:
    case WM_CAP_SET_CALLBACK_FRAME_:
    case WM_CAP_SET_CALLBACK_VIDEOSTREAM_:
    case WM_CAP_SET_CALLBACK_WAVESTREAM_:
    case WM_CAP_SET_CALLBACK_CAPCONTROL_: {
        pthread_mutex_lock(&g_cap_lock);
        CapWindowState *st = get_or_create_state_locked(hwnd);
        if (st) {
            void *cb = (void *)lp;
            switch (msg) {
            case WM_CAP_SET_CALLBACK_ERRORA_:      st->cb_error_a = cb; break;
            case WM_CAP_SET_CALLBACK_ERRORW_:      st->cb_error_w = cb; break;
            case WM_CAP_SET_CALLBACK_STATUSA_:     st->cb_status_a = cb; break;
            case WM_CAP_SET_CALLBACK_STATUSW_:     st->cb_status_w = cb; break;
            case WM_CAP_SET_CALLBACK_YIELD_:       st->cb_yield = cb; break;
            case WM_CAP_SET_CALLBACK_FRAME_:       st->cb_frame = cb; break;
            case WM_CAP_SET_CALLBACK_VIDEOSTREAM_: st->cb_videostream = cb; break;
            case WM_CAP_SET_CALLBACK_WAVESTREAM_:  st->cb_wavestream = cb; break;
            case WM_CAP_SET_CALLBACK_CAPCONTROL_:  st->cb_capcontrol = cb; break;
            default: break;
            }
        }
        pthread_mutex_unlock(&g_cap_lock);
        return st ? TRUE : FALSE;
    }
    case WM_CAP_GRAB_FRAME_:
    case WM_CAP_GRAB_FRAME_NOSTOP_: {
        CAPVIDEOCALLBACK_ frame_cb = nullptr;
        bool connected = false;
        BITMAPINFOHEADER_ bih {};
        bih.biSize = sizeof(BITMAPINFOHEADER_);
        bih.biWidth = 320;
        bih.biHeight = 240;
        bih.biPlanes = 1;
        bih.biBitCount = 24;
        bih.biCompression = BI_RGB_;
        bih.biSizeImage = 320u * 240u * 3u;
        std::string dev_path;
        std::unique_ptr<tt_cam::CamStream> cam;
        uint64_t cam_gen = 0;
        std::vector<uint8_t> cam_pixels;
        bool grabbed_v4l = false;
        pthread_mutex_lock(&g_cap_lock);
        auto it = g_cap_windows.find(hwnd);
        if (it != g_cap_windows.end() && it->second->connected) {
            CapWindowState *st = it->second;
            connected = true;
            if (msg == WM_CAP_GRAB_FRAME_) st->preview = false;
            st->frames_captured++;
            frame_cb = (CAPVIDEOCALLBACK_)st->cb_frame;
            if (st->video_fmt.size() >= sizeof(BITMAPINFOHEADER_))
                memcpy(&bih, st->video_fmt.data(), sizeof bih);
            if (frame_cb && !st->dev_path.empty()) {
                dev_path = st->dev_path;
                cam_gen = st->cam_gen;
                cam = std::move(st->cam);
            }
        }
        pthread_mutex_unlock(&g_cap_lock);
        if (!connected) return FALSE;
        if (frame_cb) {
            if (!tt_code_callable((const void *)frame_cb)) {
                if (cam) {
                    pthread_mutex_lock(&g_cap_lock);
                    auto rit = g_cap_windows.find(hwnd);
                    if (rit != g_cap_windows.end() && rit->second->connected &&
                        rit->second->cam_gen == cam_gen && !rit->second->cam)
                        rit->second->cam = std::move(cam);
                    pthread_mutex_unlock(&g_cap_lock);
                }
                return FALSE;
            }
            uint32_t cam_w = 0, cam_h = 0, cam_fmt = 0;
            if (!dev_path.empty()) {
                if (!cam) cam.reset(new (std::nothrow) tt_cam::CamStream());
                if (cam) {
                    uint32_t req_w = bih.biWidth > 0 ? (uint32_t)bih.biWidth : 320u;
                    uint32_t req_h = bih.biHeight > 0 ? (uint32_t)bih.biHeight
                                   : (bih.biHeight < 0 && bih.biHeight != std::numeric_limits<LONG>::min() ? (uint32_t)(-bih.biHeight) : 240u);
                    uint32_t out_fmt = bih_to_cam_fmt(bih);
                    if (!cam->is_open() || cam->out_format() != out_fmt ||
                        cam->width() != req_w || cam->height() != req_h) {
                        tt_cam::CamDevice dev;
                        dev.dev_path = dev_path;
                        dev.synthetic = false;
                        cam->open(dev, req_w, req_h, out_fmt);
                    }
                    if (cam->is_open()) {
                        grabbed_v4l = cam->grab_frame(cam_pixels, 250, nullptr);
                        if (grabbed_v4l) {
                            cam_w = cam->width();
                            cam_h = cam->height();
                            cam_fmt = cam->out_format();
                        }
                    }
                    pthread_mutex_lock(&g_cap_lock);
                    auto rit = g_cap_windows.find(hwnd);
                    if (rit != g_cap_windows.end() && rit->second->connected &&
                        rit->second->cam_gen == cam_gen && !rit->second->cam)
                        rit->second->cam = std::move(cam);
                    pthread_mutex_unlock(&g_cap_lock);
                    cam.reset();
                }
            }
            std::string().swap(dev_path);
            bool dib_pack = grabbed_v4l && !cam_pixels.empty() && bih.biCompression == BI_RGB_ &&
                            (cam_fmt == tt_cam::FMT_RGB24 || cam_fmt == tt_cam::FMT_RGB32) && cam_w > 0 && cam_h > 0;
            size_t src_row = dib_pack ? (size_t)cam_w * (cam_fmt == tt_cam::FMT_RGB24 ? 3u : 4u) : 0u;
            size_t dst_row = dib_pack ? ((src_row + 3u) & ~(size_t)3u) : 0u;
            size_t buf_sz = 0;
            if (dib_pack) {
                if (__builtin_mul_overflow(dst_row, (size_t)cam_h, &buf_sz) ||
                    cam_pixels.size() < src_row * (size_t)cam_h) {
                    dib_pack = false;
                    grabbed_v4l = false;
                    buf_sz = bih_frame_bytes(bih);
                }
            } else {
                buf_sz = grabbed_v4l && !cam_pixels.empty() ? cam_pixels.size() : bih_frame_bytes(bih);
            }
            if (!buf_sz || buf_sz > (size_t)std::numeric_limits<DWORD>::max() || !tt::try_alloc_probe(buf_sz))
                return FALSE;
            BYTE *frame = (BYTE *)tt_heap_alloc(buf_sz, !grabbed_v4l || dib_pack);
            if (!frame) return FALSE;
            if (dib_pack) {
                bool bottom_up = (bih.biHeight >= 0);
                for (uint32_t y = 0; y < cam_h; y++) {
                    uint32_t dy = bottom_up ? (cam_h - 1u - y) : y;
                    memcpy(frame + (size_t)dy * dst_row, cam_pixels.data() + (size_t)y * src_row, src_row);
                }
            } else if (grabbed_v4l && !cam_pixels.empty()) {
                memcpy(frame, cam_pixels.data(), buf_sz);
            }
            std::vector<uint8_t>().swap(cam_pixels);
            tt::GuestScratch<VIDEOHDR_> hdr;
            if (!hdr) { tt_heap_free(frame); return FALSE; }
            hdr->lpData = frame;
            hdr->dwBufferLength = (DWORD)buf_sz;
            hdr->dwBytesUsed = (DWORD)buf_sz;
            hdr->dwFlags = 1; /* VHDR_DONE */
            {
                tt::UnwindUndo u_frame(frame, [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
                tt::UnwindUndo u_hdr(hdr.heap ? (void *)hdr.get() : nullptr,
                                     [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
                tt::AppCall app;
                frame_cb(hwnd, hdr.get());
            }
            tt_heap_free(frame);
        }
        return TRUE;
    }
    case WM_CAP_STOP_:
    case WM_CAP_ABORT_: {
        pthread_mutex_lock(&g_cap_lock);
        auto it = g_cap_windows.find(hwnd);
        if (it != g_cap_windows.end()) it->second->capturing = false;
        pthread_mutex_unlock(&g_cap_lock);
        return TRUE;
    }
    case WM_CAP_GET_CAPSTREAMPTR_:
        return 0;
    default:
        return FALSE;
    }
}
/* this helper window's procedure as a program reads it (GetWindowLongPtr): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("avicap32", wndproc_avicap, (void *)avicap_wndproc)

static bool ensure_cap_class(void)
{
    pthread_mutex_lock(&g_cap_lock);
    bool done = g_class_registered;
    pthread_mutex_unlock(&g_cap_lock);
    if (done) return true;

    auto reg = U32_API("RegisterClassW", WORD (WINAPI *)(const WNDCLASSW_ *));
    auto load_cur = U32_API("LoadCursorW", HANDLE (WINAPI *)(HINSTANCE, LPCWSTR));
    if (!reg) return false;

    WNDCLASSW_ wc {};
    wc.lpfnWndProc = avicap_wndproc;
    wc.hCursor = load_cur ? load_cur(nullptr, (LPCWSTR)(uintptr_t)32512 /* IDC_ARROW */) : nullptr;
    wc.hbrBackground = (HANDLE)(uintptr_t)16; /* COLOR_BTNFACE + 1 */
    wc.lpszClassName = kCapClassName;

    WORD atom = reg(&wc);
    if (!atom && tt_get_last_error() != ERROR_CLASS_ALREADY_EXISTS)
        return false;

    pthread_mutex_lock(&g_cap_lock);
    g_class_registered = true;
    pthread_mutex_unlock(&g_cap_lock);
    return true;
}

} // anonymous namespace

static HWND WINAPI tt_capCreateCaptureWindowW(LPCWSTR lpszWindowName, DWORD dwStyle,
                                              INT x, INT y, INT nWidth, INT nHeight,
                                              HWND hwndParent, INT nID)
{
    std::u16string title;
    const WCHAR *title_ptr = nullptr;
    if (lpszWindowName) {
        bool oom = false;
        if (!tt_peek_guest_wstr(lpszWindowName, title, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        title_ptr = (const WCHAR *)title.c_str();
    }

    if (!ensure_cap_class()) return nullptr;

    auto create_w = U32_API("CreateWindowExW", HWND (WINAPI *)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int,
                                        HWND, HMENU, HINSTANCE, void *));
    if (!create_w) return nullptr;

    HMENU menu = (dwStyle & WS_CHILD_) ? (HMENU)(INT_PTR)nID : nullptr;
    HWND hwnd = create_w(0, kCapClassName, title_ptr, dwStyle, x, y, nWidth, nHeight,
                         hwndParent, menu, nullptr, nullptr);
    if (hwnd) {
        pthread_mutex_lock(&g_cap_lock);
        get_or_create_state_locked(hwnd);
        pthread_mutex_unlock(&g_cap_lock);
    }
    return hwnd;
}

static HWND WINAPI tt_capCreateCaptureWindowA(LPCSTR lpszWindowName, DWORD dwStyle,
                                              INT x, INT y, INT nWidth, INT nHeight,
                                              HWND hwndParent, INT nID)
{
    std::u16string title;
    const WCHAR *title_ptr = nullptr;
    if (lpszWindowName) {
        std::string snap;
        bool oom = false;
        if (!tt_peek_guest_astr(lpszWindowName, snap, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        if (snap.size() > (size_t)INT_MAX) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        if (!snap.empty()) {
            int wlen = tt_acp_to_utf16(snap.data(), (int)snap.size(), nullptr, 0);
            if (wlen < 0) return nullptr;
            if (!tt::try_str_reset_resize(title, (size_t)wlen)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
            if (wlen > 0) tt_acp_to_utf16(snap.data(), (int)snap.size(), (WCHAR *)title.data(), wlen);
        }
        title_ptr = (const WCHAR *)title.c_str();
    }
    return tt_capCreateCaptureWindowW(title_ptr, dwStyle, x, y, nWidth, nHeight, hwndParent, nID);
}

static BOOL WINAPI tt_capGetDriverDescriptionW(UINT wDriverIndex, LPWSTR lpszName, INT cbName,
                                               LPWSTR lpszVer, INT cbVer)
{
    V4lDriverInfo info;
    if (!query_v4l_driver(wDriverIndex, info)) return FALSE;
    if (!copy_utf8_to_wide(info.name, lpszName, cbName)) return FALSE;
    if (!copy_utf8_to_wide(info.version, lpszVer, cbVer)) return FALSE;
    return TRUE;
}

static BOOL WINAPI tt_capGetDriverDescriptionA(UINT wDriverIndex, LPSTR lpszName, INT cbName,
                                               LPSTR lpszVer, INT cbVer)
{
    V4lDriverInfo info;
    if (!query_v4l_driver(wDriverIndex, info)) return FALSE;
    if (!copy_utf8_to_ansi(info.name, lpszName, cbName)) return FALSE;
    if (!copy_utf8_to_ansi(info.version, lpszVer, cbVer)) return FALSE;
    return TRUE;
}

TT_EXPORTS("avicap32", avicap32,
    TT_X(capCreateCaptureWindowA),
    TT_X(capCreateCaptureWindowW),
    TT_X(capGetDriverDescriptionA),
    TT_X(capGetDriverDescriptionW))
