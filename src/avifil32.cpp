/*
 * avifil32.dll: Video for Windows AVIFile / AVIStream / IGetFrame / IAVIEditStream APIs
 * and COM servers (CLSID_AVIFile, CLSID_WAVFile, CLSID_ICMStream, CLSID_ACMStream).
 *
 * Implements a real RIFF/AVI and RIFF/WAVE reader & writer (RIFF 'AVI ' -> LIST 'hdrl'
 * ('avih', LIST 'strl' ('strh', 'strf', 'strd', 'strn')), LIST 'movi', 'idx1' index),
 * uncompressed DIB (BI_RGB / BI_RLE8 / BI_RLE4) and optional FFmpeg-backed IGetFrame
 * decoding, non-destructive EditableStream editing (Copy/Cut/Paste/Clone/SetInfo), and
 * AVISaveV / AVISave / AVIMakeFileFromStreams / clipboard helpers.
 */
#include "titania.h"
#include "util/dib.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "util/file_save.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/open_eintr.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/com_box.h"
#include "util/box_vec.h"
#include "util/com_slots.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/unwind_undo.h"
#include "util/guid.h"
#include "util/k32_alloc.h"
#include "util/stack_room.h"
#include "com.h"
#include "util/com_alloc.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "ffmpeg_libs.h"
#ifdef TT_HAVE_FFMPEG
#include "util/av_palette.h"
extern "C" {
#include <libavcodec/avcodec.h>
#include <libswscale/swscale.h>
#include <libavutil/imgutils.h>
#include <libavutil/frame.h>
}
#endif

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <string>
#include <vector>

namespace {

/* ================================================================== GUIDs & constants */

TT_GUID(IID_IPersist_,             0x0000010c, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFile_,         0x0000010b, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAVIFile_,             0x00020020, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAVIStream_,           0x00020021, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAVIStreaming_,        0x00020022, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IGetFrame_,            0x00020023, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAVIEditStream_,       0x00020024, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAVIPersistFile_,      0x00020025, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

TT_GUID(CLSID_AVIFile_,            0x00020000, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ICMStream_,          0x00020001, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_WAVFile_,            0x00020003, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_AVISimpleUnMarshal_, 0x00020009, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ACMStream_,          0x0002000f, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

constexpr DWORD make_fourcc(char a, char b, char c, char d)
{
    return (DWORD)(BYTE)a | ((DWORD)(BYTE)b << 8) | ((DWORD)(BYTE)c << 16) | ((DWORD)(BYTE)d << 24);
}

constexpr DWORD FCC_RIFF = make_fourcc('R', 'I', 'F', 'F');
constexpr DWORD FCC_LIST = make_fourcc('L', 'I', 'S', 'T');
constexpr DWORD FCC_JUNK = make_fourcc('J', 'U', 'N', 'K');
constexpr DWORD FCC_AVI  = make_fourcc('A', 'V', 'I', ' ');
constexpr DWORD FCC_WAVE = make_fourcc('W', 'A', 'V', 'E');
constexpr DWORD FCC_HDRL = make_fourcc('h', 'd', 'r', 'l');
constexpr DWORD FCC_AVIH = make_fourcc('a', 'v', 'i', 'h');
constexpr DWORD FCC_STRL = make_fourcc('s', 't', 'r', 'l');
constexpr DWORD FCC_STRH = make_fourcc('s', 't', 'r', 'h');
constexpr DWORD FCC_STRF = make_fourcc('s', 't', 'r', 'f');
constexpr DWORD FCC_STRD = make_fourcc('s', 't', 'r', 'd');
constexpr DWORD FCC_STRN = make_fourcc('s', 't', 'r', 'n');
constexpr DWORD FCC_MOVI = make_fourcc('m', 'o', 'v', 'i');
constexpr DWORD FCC_REC  = make_fourcc('r', 'e', 'c', ' ');
constexpr DWORD FCC_IDX1 = make_fourcc('i', 'd', 'x', '1');
constexpr DWORD FCC_FMT  = make_fourcc('f', 'm', 't', ' ');
constexpr DWORD FCC_DATA = make_fourcc('d', 'a', 't', 'a');

constexpr DWORD STREAMTYPE_ANY   = 0;
constexpr DWORD STREAMTYPE_VIDEO = make_fourcc('v', 'i', 'd', 's');
constexpr DWORD STREAMTYPE_AUDIO = make_fourcc('a', 'u', 'd', 's');
constexpr DWORD STREAMTYPE_MIDI  = make_fourcc('m', 'i', 'd', 's');
constexpr DWORD STREAMTYPE_TEXT  = make_fourcc('t', 'x', 't', 's');
constexpr DWORD COMPTYPE_DIB     = make_fourcc('D', 'I', 'B', ' ');

constexpr DWORD AVIF_HASINDEX_      = 0x00000010;
constexpr DWORD AVIF_MUSTUSEINDEX_  = 0x00000020;
constexpr DWORD AVIF_ISINTERLEAVED_ = 0x00000100;

constexpr DWORD AVIFILECAPS_CANREAD_       = 0x00000001;
constexpr DWORD AVIFILECAPS_CANWRITE_      = 0x00000002;
constexpr DWORD AVIFILECAPS_ALLKEYFRAMES_  = 0x00000010;
constexpr DWORD AVIFILECAPS_NOCOMPRESSION_ = 0x00000020;

constexpr DWORD AVIIF_LIST_     = 0x00000001;
constexpr DWORD AVIIF_KEYFRAME_ = 0x00000010;

constexpr LONG FIND_DIR_        = 0x0000000F;
constexpr LONG FIND_NEXT_       = 0x00000001;
constexpr LONG FIND_PREV_       = 0x00000004;
constexpr LONG FIND_FROM_START_ = 0x00000008;
constexpr LONG FIND_TYPE_       = 0x000000F0;
constexpr LONG FIND_KEY_        = 0x00000010;
constexpr LONG FIND_ANY_        = 0x00000020;
constexpr LONG FIND_FORMAT_     = 0x00000040;
constexpr LONG FIND_RET_        = 0x0000F000;
constexpr LONG FIND_POS_        = 0x00000000;
constexpr LONG FIND_LENGTH_     = 0x00001000;
constexpr LONG FIND_OFFSET_     = 0x00002000;
constexpr LONG FIND_SIZE_       = 0x00003000;
constexpr LONG FIND_INDEX_      = 0x00004000;

constexpr LONG AVISTREAMREAD_CONVENIENT_ = -1;
constexpr uintptr_t AVIGETFRAMEF_BESTDISPLAYFMT_ = 1;

constexpr UINT OF_READ_      = 0x00000000;
constexpr UINT OF_WRITE_     = 0x00000001;
constexpr UINT OF_READWRITE_ = 0x00000002;
constexpr UINT OF_CREATE_    = 0x00001000;

constexpr DWORD BI_RGB_  = 0;
constexpr DWORD BI_RLE8_ = 1;
constexpr DWORD BI_RLE4_ = 2;

constexpr UINT CF_DIB_  = 8;
constexpr UINT CF_WAVE_ = 12;

constexpr HRESULT make_avierr(unsigned code) { return (HRESULT)(0x80040000u | (0x4000u + code)); }
constexpr HRESULT AVIERR_OK_            = 0;
constexpr HRESULT AVIERR_UNSUPPORTED_   = make_avierr(101);
constexpr HRESULT AVIERR_BADFORMAT_     = make_avierr(102);
constexpr HRESULT AVIERR_MEMORY_        = make_avierr(103);
constexpr HRESULT AVIERR_INTERNAL_      = make_avierr(104);
constexpr HRESULT AVIERR_BADFLAGS_      = make_avierr(105);
constexpr HRESULT AVIERR_BADPARAM_      = make_avierr(106);
constexpr HRESULT AVIERR_BADSIZE_       = make_avierr(107);
constexpr HRESULT AVIERR_BADHANDLE_     = make_avierr(108);
constexpr HRESULT AVIERR_FILEREAD_      = make_avierr(109);
constexpr HRESULT AVIERR_FILEWRITE_     = make_avierr(110);
constexpr HRESULT AVIERR_FILEOPEN_      = make_avierr(111);
constexpr HRESULT AVIERR_COMPRESSOR_    = make_avierr(112);
constexpr HRESULT AVIERR_NOCOMPRESSOR_  = make_avierr(113);
constexpr HRESULT AVIERR_READONLY_      = make_avierr(114);
constexpr HRESULT AVIERR_NODATA_        = make_avierr(115);
constexpr HRESULT AVIERR_BUFFERTOOSMALL_= make_avierr(116);
constexpr HRESULT AVIERR_USERABORT_     = make_avierr(198);
constexpr HRESULT AVIERR_ERROR_         = make_avierr(199);
constexpr HRESULT REGDB_E_CLASSNOTREG_  = (HRESULT)0x80040154u;

static inline bool avi_clsid_is_known_file(const GUID *g)
{
    return !g || (tt_mem_readable(g, sizeof(GUID)) && (*g == CLSID_AVIFile_ || *g == CLSID_WAVFile_));
}

static inline bool avi_clsid_is_known_stream(const GUID *g)
{
    return !g || (tt_mem_readable(g, sizeof(GUID)) && (*g == CLSID_ICMStream_ || *g == CLSID_ACMStream_));
}

/* RIFF AVI chunk IDs encode stream indices in 2 hex digits (00..FF = 256 wire-format limit). */
constexpr size_t AVI_RIFF_MAX_STREAMS = 256;

/* Fallible byte buffer: returns false on OOM instead of aborting under -fno-exceptions. */
struct AviBuf {
    uint8_t *p_ = nullptr;
    size_t   n_ = 0;
    AviBuf() = default;
    ~AviBuf() { free(p_); }
    AviBuf(const AviBuf &) = delete;
    AviBuf &operator=(const AviBuf &) = delete;
    AviBuf(AviBuf &&o) noexcept : p_(o.p_), n_(o.n_) { o.p_ = nullptr; o.n_ = 0; }
    AviBuf &operator=(AviBuf &&o) noexcept
    {
        if (this != &o) { free(p_); p_ = o.p_; n_ = o.n_; o.p_ = nullptr; o.n_ = 0; }
        return *this;
    }
    bool alloc(size_t n)
    {
        if (n == 0) { clear(); return true; }
        uint8_t *q = (uint8_t *)malloc(n);
        if (!q) return false;
        free(p_); p_ = q; n_ = n;
        return true;
    }
    bool copy_from(const void *src, size_t n)
    {
        if (!alloc(n)) return false;
        if (n) memcpy(p_, src, n);
        return true;
    }
    void clear() { free(p_); p_ = nullptr; n_ = 0; }
    uint8_t *data() { return p_; }
    const uint8_t *data() const { return p_; }
    size_t size() const { return n_; }
    bool empty() const { return n_ == 0; }
};

} // namespace

namespace tt_avifil_com {

/* ================================================================== Windows ABI structs */

struct RECT_ {
    LONG left, top, right, bottom;
};
static_assert(sizeof(RECT_) == 16);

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
static_assert(sizeof(BITMAPINFOHEADER_) == 40);

struct RGBQUAD_ {
    BYTE rgbBlue, rgbGreen, rgbRed, rgbReserved;
};
static_assert(sizeof(RGBQUAD_) == 4);

#pragma pack(push, 2)
struct WAVEFORMATEX_ {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
};
#pragma pack(pop)
static_assert(sizeof(WAVEFORMATEX_) == 18);

struct AVIFILEINFOW_ {
    DWORD dwMaxBytesPerSec;
    DWORD dwFlags;
    DWORD dwCaps;
    DWORD dwStreams;
    DWORD dwSuggestedBufferSize;
    DWORD dwWidth;
    DWORD dwHeight;
    DWORD dwScale;
    DWORD dwRate;
    DWORD dwLength;
    DWORD dwEditCount;
    WCHAR szFileType[64];
};
static_assert(sizeof(AVIFILEINFOW_) == 172);

struct AVIFILEINFOA_ {
    DWORD dwMaxBytesPerSec;
    DWORD dwFlags;
    DWORD dwCaps;
    DWORD dwStreams;
    DWORD dwSuggestedBufferSize;
    DWORD dwWidth;
    DWORD dwHeight;
    DWORD dwScale;
    DWORD dwRate;
    DWORD dwLength;
    DWORD dwEditCount;
    char  szFileType[64];
};
static_assert(sizeof(AVIFILEINFOA_) == 108);

struct AVISTREAMINFOW_ {
    DWORD fccType;
    DWORD fccHandler;
    DWORD dwFlags;
    DWORD dwCaps;
    WORD  wPriority;
    WORD  wLanguage;
    DWORD dwScale;
    DWORD dwRate;
    DWORD dwStart;
    DWORD dwLength;
    DWORD dwInitialFrames;
    DWORD dwSuggestedBufferSize;
    DWORD dwQuality;
    DWORD dwSampleSize;
    RECT_ rcFrame;
    DWORD dwEditCount;
    DWORD dwFormatChangeCount;
    WCHAR szName[64];
};
static_assert(sizeof(AVISTREAMINFOW_) == 204);

struct AVISTREAMINFOA_ {
    DWORD fccType;
    DWORD fccHandler;
    DWORD dwFlags;
    DWORD dwCaps;
    WORD  wPriority;
    WORD  wLanguage;
    DWORD dwScale;
    DWORD dwRate;
    DWORD dwStart;
    DWORD dwLength;
    DWORD dwInitialFrames;
    DWORD dwSuggestedBufferSize;
    DWORD dwQuality;
    DWORD dwSampleSize;
    RECT_ rcFrame;
    DWORD dwEditCount;
    DWORD dwFormatChangeCount;
    char  szName[64];
};
static_assert(sizeof(AVISTREAMINFOA_) == 140);

struct AVICOMPRESSOPTIONS_ {
    DWORD fccType;
    DWORD fccHandler;
    DWORD dwKeyFrameEvery;
    DWORD dwQuality;
    DWORD dwBytesPerSecond;
    DWORD dwFlags;
    void *lpFormat;
    DWORD cbFormat;
    void *lpParms;
    DWORD cbParms;
    DWORD dwInterleaveEvery;
};
static_assert(sizeof(AVICOMPRESSOPTIONS_) == (TT_64 ? 56 : 44));
static_assert(offsetof(AVICOMPRESSOPTIONS_, lpFormat) == 24);
static_assert(offsetof(AVICOMPRESSOPTIONS_, cbFormat) == (TT_64 ? 32 : 28));
static_assert(offsetof(AVICOMPRESSOPTIONS_, lpParms) == (TT_64 ? 40 : 32));
static_assert(offsetof(AVICOMPRESSOPTIONS_, cbParms) == (TT_64 ? 48 : 36));
static_assert(offsetof(AVICOMPRESSOPTIONS_, dwInterleaveEvery) == (TT_64 ? 52 : 40));

typedef BOOL (WINAPI *AVISAVECALLBACK_)(int);

/* ================================================================== COM interfaces */

struct IClassFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *pUnkOuter, const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI LockServer(BOOL fLock) = 0;
};

struct IPersist_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
};

struct IPersistFile_ : IPersist_ {
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(const WCHAR *pszFileName, DWORD dwMode) = 0;
    virtual HRESULT WINAPI Save(const WCHAR *pszFileName, BOOL fRemember) = 0;
    virtual HRESULT WINAPI SaveCompleted(const WCHAR *pszFileName) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) = 0;
};

struct IAVIPersistFile_ : IPersistFile_ {
    virtual HRESULT WINAPI Reserved1() = 0;
};

struct IAVIStream_ : tt::IUnknown {
    virtual HRESULT WINAPI Create(LONG_PTR lParam1, LONG_PTR lParam2) = 0;
    virtual HRESULT WINAPI Info(AVISTREAMINFOW_ *psi, LONG lSize) = 0;
    virtual LONG    WINAPI FindSample(LONG lPos, LONG lFlags) = 0;
    virtual HRESULT WINAPI ReadFormat(LONG lPos, void *lpFormat, LONG *lpcbFormat) = 0;
    virtual HRESULT WINAPI SetFormat(LONG lPos, void *lpFormat, LONG cbFormat) = 0;
    virtual HRESULT WINAPI Read(LONG lStart, LONG lSamples, void *lpBuffer, LONG cbBuffer, LONG *plBytes, LONG *plSamples) = 0;
    virtual HRESULT WINAPI Write(LONG lStart, LONG lSamples, void *lpBuffer, LONG cbBuffer, DWORD dwFlags, LONG *plSampWritten, LONG *plBytesWritten) = 0;
    virtual HRESULT WINAPI Delete(LONG lStart, LONG lSamples) = 0;
    virtual HRESULT WINAPI ReadData(DWORD fcc, void *lp, LONG *lpcb) = 0;
    virtual HRESULT WINAPI WriteData(DWORD fcc, void *lp, LONG cb) = 0;
    virtual HRESULT WINAPI SetInfo(AVISTREAMINFOW_ *lpInfo, LONG cbInfo) = 0;
};

struct IAVIStreaming_ : tt::IUnknown {
    virtual HRESULT WINAPI Begin(LONG lStart, LONG lEnd, LONG lRate) = 0;
    virtual HRESULT WINAPI End() = 0;
};

struct IAVIEditStream_ : tt::IUnknown {
    virtual HRESULT WINAPI Cut(LONG *plStart, LONG *plLength, IAVIStream_ **ppResult) = 0;
    virtual HRESULT WINAPI Copy(LONG *plStart, LONG *plLength, IAVIStream_ **ppResult) = 0;
    virtual HRESULT WINAPI Paste(LONG *plPos, LONG *plLength, IAVIStream_ *pstream, LONG lStart, LONG lEnd) = 0;
    virtual HRESULT WINAPI Clone(IAVIStream_ **ppResult) = 0;
    virtual HRESULT WINAPI SetInfo(AVISTREAMINFOW_ *lpInfo, LONG cbInfo) = 0;
};

struct IAVIFile_ : tt::IUnknown {
    virtual HRESULT WINAPI Info(AVIFILEINFOW_ *pfi, LONG lSize) = 0;
    virtual HRESULT WINAPI GetStream(IAVIStream_ **ppStream, DWORD fccType, LONG lParam) = 0;
    virtual HRESULT WINAPI CreateStream(IAVIStream_ **ppStream, AVISTREAMINFOW_ *psi) = 0;
    virtual HRESULT WINAPI WriteData(DWORD ckid, void *lpData, LONG cbData) = 0;
    virtual HRESULT WINAPI ReadData(DWORD ckid, void *lpData, LONG *lpcbData) = 0;
    virtual HRESULT WINAPI EndRecord() = 0;
    virtual HRESULT WINAPI DeleteStream(DWORD fccType, LONG lParam) = 0;
};

struct IGetFrame_ : tt::IUnknown {
    virtual void   *WINAPI GetFrame(LONG lPos) = 0;
    virtual HRESULT WINAPI Begin(LONG lStart, LONG lEnd, LONG lRate) = 0;
    virtual HRESULT WINAPI End() = 0;
    virtual HRESULT WINAPI SetFormat(BITMAPINFOHEADER_ *lpbi, void *lpBits, int x, int y, int dx, int dy) = 0;
};

} // namespace tt_avifil_com

namespace tt_avifil_com {

/* ================================================================== low-level helpers */

static inline uint16_t rd_le16(const uint8_t *p) { return tt_rd16_le(p); }
static inline uint32_t rd_le32(const uint8_t *p) { return tt_rd32_le(p); }
static inline int16_t rd_le16s(const uint8_t *p) { return (int16_t)rd_le16(p); }
static inline void wr_le16(uint8_t *p, uint16_t v) { tt_wr16_le(p, v); }
static inline void wr_le32(uint8_t *p, uint32_t v) { tt_wr32_le(p, v); }

static bool append_u8(tt::TryBuf &v, uint8_t x) noexcept
{
    return v.append(&x, 1u);
}
static bool append_u16(tt::TryBuf &v, uint16_t x) noexcept
{
    uint8_t b[2];
    wr_le16(b, x);
    return v.append(b, 2u);
}
static bool append_u32(tt::TryBuf &v, uint32_t x) noexcept
{
    uint8_t b[4];
    wr_le32(b, x);
    return v.append(b, 4u);
}
static bool append_bytes(tt::TryBuf &v, const void *p, size_t n) noexcept
{
    return n == 0 || v.append(p, n);
}


static int open_regular_rw(const char *path, int extra_flags)
{
    int fd = tt_open_eintr(path, O_RDWR | O_NONBLOCK | O_CLOEXEC | extra_flags, 0666);
    if (fd < 0) return -1;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    return fd;
}

/* room for size bytes before the first old one is overwritten; a full disk leaves the file as it was */
static bool reserve_space(int fd, uint64_t size)
{
    struct stat st;
    if (fstat(fd, &st) != 0) return false;
    if (!tt_file_grow(fd, (uint64_t)st.st_size, size)) return true;
    if (tt_ftruncate_eintr(fd, st.st_size) != 0) {}
    return false;
}

static bool copy_fd_range(int src_fd, uint64_t src_off, int dst_fd, uint64_t dst_off, uint64_t len)
{
    std::vector<uint8_t> buf(65536);
    uint64_t done = 0;
    while (done < len) {
        size_t chunk = (size_t)std::min<uint64_t>(buf.size(), len - done);
        if (!tt_pread_all(src_fd, buf.data(), chunk, src_off + done)) return false;
        if (!tt_pwrite_all(dst_fd, buf.data(), chunk, dst_off + done)) return false;
        done += chunk;
    }
    return true;
}

static uint64_t muldiv_u64(uint64_t a, uint64_t b, uint64_t d, bool round_up)
{
    if (d == 0) return UINT64_MAX;
    uint64_t a0 = a & 0xFFFFFFFFULL, a1 = a >> 32;
    uint64_t b0 = b & 0xFFFFFFFFULL, b1 = b >> 32;
    uint64_t p00 = a0 * b0;
    uint64_t p01 = a0 * b1;
    uint64_t p10 = a1 * b0;
    uint64_t p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFULL) + (p10 & 0xFFFFFFFFULL);
    uint64_t hi  = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    uint64_t lo  = (p00 & 0xFFFFFFFFULL) | (mid << 32);
    if (round_up) {
        uint64_t add = d - 1;
        uint64_t nlo = lo + add;
        if (nlo < lo) hi++;
        lo = nlo;
    }
    if (hi >= d) return UINT64_MAX;
    if (hi == 0) return lo / d;
    uint64_t q = 0, rem = hi;
    for (int i = 63; i >= 0; i--) {
        bool top = (rem >> 63) != 0;
        rem = (rem << 1) | ((lo >> i) & 1ULL);
        if (top || rem >= d) {
            rem -= d;
            q |= (1ULL << i);
        }
    }
    return q;
}

static bool parse_avi_ckid(DWORD ckid, int *stream_idx, uint16_t *two_cc)
{
    int hi = tt_hex_val(static_cast<uint8_t>(ckid & 0xFF));
    int lo = tt_hex_val(static_cast<uint8_t>((ckid >> 8) & 0xFF));
    if (hi < 0 || lo < 0) return false;
    *stream_idx = (hi << 4) | lo;
    *two_cc = (uint16_t)(ckid >> 16);
    return true;
}

static DWORD make_avi_ckid(int stream_idx, char c0, char c1)
{
    static const char hex[] = "0123456789ABCDEF";
    char d0 = hex[(stream_idx >> 4) & 0xF];
    char d1 = hex[stream_idx & 0xF];
    return make_fourcc(d0, d1, c0, c1);
}

static void copy_ascii_to_wide_fixed(WCHAR *dst, size_t dst_cap, const char *src, size_t src_len)
{
    if (!dst || dst_cap == 0) return;
    memset(dst, 0, dst_cap * sizeof(WCHAR));
    if (!src || src_len == 0) return;
    int n = tt_acp_to_utf16(src, (int)std::min(src_len, (size_t)INT32_MAX), dst, (int)(dst_cap - 1));
    if (n < 0) {
        size_t copy = std::min(src_len, dst_cap - 1);
        for (size_t i = 0; i < copy; i++) dst[i] = (WCHAR)(unsigned char)src[i];
        dst[copy] = 0;
    } else {
        dst[std::min((size_t)n, dst_cap - 1)] = 0;
    }
}

static void copy_wide_to_ascii_fixed(char *dst, size_t dst_cap, const WCHAR *src, size_t src_cap)
{
    if (!dst || dst_cap == 0) return;
    memset(dst, 0, dst_cap);
    if (!src || src_cap == 0) return;
    size_t len = 0;
    while (len < src_cap && src[len]) len++;
    if (len == 0) return;
    int n = tt_utf16_to_acp(src, (int)len, dst, (int)(dst_cap - 1));
    if (n < 0) {
        size_t copy = std::min(len, dst_cap - 1);
        for (size_t i = 0; i < copy; i++) dst[i] = src[i] < 128 ? (char)src[i] : '?';
        dst[copy] = 0;
    } else {
        dst[std::min((size_t)n, dst_cap - 1)] = 0;
    }
}

static void copy_wide_fixed(WCHAR *dst, size_t dst_cap, const WCHAR *src)
{
    if (!dst || dst_cap == 0) return;
    memset(dst, 0, dst_cap * sizeof(WCHAR));
    if (!src) return;
    size_t i = 0;
    while (i + 1 < dst_cap && src[i]) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}

static void stream_info_w_to_a(const AVISTREAMINFOW_ &w, AVISTREAMINFOA_ &a)
{
    memset(&a, 0, sizeof a);
    a.fccType               = w.fccType;
    a.fccHandler            = w.fccHandler;
    a.dwFlags               = w.dwFlags;
    a.dwCaps                = w.dwCaps;
    a.wPriority             = w.wPriority;
    a.wLanguage             = w.wLanguage;
    a.dwScale               = w.dwScale;
    a.dwRate                = w.dwRate;
    a.dwStart               = w.dwStart;
    a.dwLength              = w.dwLength;
    a.dwInitialFrames       = w.dwInitialFrames;
    a.dwSuggestedBufferSize = w.dwSuggestedBufferSize;
    a.dwQuality             = w.dwQuality;
    a.dwSampleSize          = w.dwSampleSize;
    a.rcFrame               = w.rcFrame;
    a.dwEditCount           = w.dwEditCount;
    a.dwFormatChangeCount   = w.dwFormatChangeCount;
    copy_wide_to_ascii_fixed(a.szName, sizeof a.szName, w.szName, 64);
}

static void stream_info_a_to_w(const AVISTREAMINFOA_ &a, AVISTREAMINFOW_ &w)
{
    memset(&w, 0, sizeof w);
    w.fccType               = a.fccType;
    w.fccHandler            = a.fccHandler;
    w.dwFlags               = a.dwFlags;
    w.dwCaps                = a.dwCaps;
    w.wPriority             = a.wPriority;
    w.wLanguage             = a.wLanguage;
    w.dwScale               = a.dwScale;
    w.dwRate                = a.dwRate;
    w.dwStart               = a.dwStart;
    w.dwLength              = a.dwLength;
    w.dwInitialFrames       = a.dwInitialFrames;
    w.dwSuggestedBufferSize = a.dwSuggestedBufferSize;
    w.dwQuality             = a.dwQuality;
    w.dwSampleSize          = a.dwSampleSize;
    w.rcFrame               = a.rcFrame;
    w.dwEditCount           = a.dwEditCount;
    w.dwFormatChangeCount   = a.dwFormatChangeCount;
    size_t len = strnlen(a.szName, sizeof a.szName);
    copy_ascii_to_wide_fixed(w.szName, 64, a.szName, len);
}

static void file_info_w_to_a(const AVIFILEINFOW_ &w, AVIFILEINFOA_ &a)
{
    memset(&a, 0, sizeof a);
    a.dwMaxBytesPerSec      = w.dwMaxBytesPerSec;
    a.dwFlags               = w.dwFlags;
    a.dwCaps                = w.dwCaps;
    a.dwStreams             = w.dwStreams;
    a.dwSuggestedBufferSize = w.dwSuggestedBufferSize;
    a.dwWidth               = w.dwWidth;
    a.dwHeight              = w.dwHeight;
    a.dwScale               = w.dwScale;
    a.dwRate                = w.dwRate;
    a.dwLength              = w.dwLength;
    a.dwEditCount           = w.dwEditCount;
    copy_wide_to_ascii_fixed(a.szFileType, sizeof a.szFileType, w.szFileType, 64);
}

static bool has_wav_extension(const WCHAR *path)
{
    if (!path) return false;
    size_t len = tt_wcslen(path);
    if (len < 4) return false;
    auto lc = [](WCHAR c) -> WCHAR { return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c; };
    return path[len - 4] == '.' && lc(path[len - 3]) == 'w' && lc(path[len - 2]) == 'a' && lc(path[len - 1]) == 'v';
}

static bool dib_stride(int32_t width, uint16_t bpp, uint32_t *out_stride)
{
    if (width <= 0) return false;
    if (bpp == 0 || bpp > 32) return false;
    uint64_t bytes = 0;
    if (!tt_dib_stride((uint64_t)(uint32_t)width, bpp, &bytes) || bytes > (uint64_t)INT32_MAX) return false;
    *out_stride = (uint32_t)bytes;
    return true;
}

static bool dib_image_bytes(int32_t width, int32_t height, uint16_t bpp, uint32_t *out_stride, uint32_t *out_size)
{
    if (width <= 0) return false;
    if (height == 0 || height == INT32_MIN) return false;
    int32_t ah = height < 0 ? -height : height;
    if (bpp == 0 || bpp > 32) return false;
    const uint64_t max_dib = std::min<uint64_t>((uint64_t)INT32_MAX, (uint64_t)SIZE_MAX);
    uint64_t st = 0, sz = 0;
    if (!tt_dib_size((uint64_t)(uint32_t)width, (uint64_t)(uint32_t)ah, bpp, &st, &sz, max_dib) ||
        st > (uint64_t)INT32_MAX)
        return false;
    *out_stride = (uint32_t)st;
    *out_size = (uint32_t)sz;
    return true;
}

/* ================================================================== global module state */

static LONG g_init_count = 0;
static LONG g_server_locks = 0;
static LONG g_live_objects = 0;

struct ClipFileBox {
    LONG refs = 1;
    IAVIFile_ *file;
    explicit ClipFileBox(IAVIFile_ *f) : file(f) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) TT_COM_COLD({
            IAVIFile_ *p = file;
            delete this;
            tt::com_release_safe(p);
        });
    }
};
static pthread_mutex_t g_clip_mutex = PTHREAD_MUTEX_INITIALIZER;
static ClipFileBox *g_clip_file = nullptr;

/* ================================================================== RIFF/AVI data model */

struct ExtraChunk {
    DWORD fcc = 0;
    AviBuf data;
};

struct SampleChunk {
    uint64_t file_offset = 0;       /* payload offset in fd_ (when from_file is true) */
    uint32_t size = 0;              /* payload size in bytes */
    DWORD    ckid = 0;
    DWORD    flags = 0;             /* AVIIF_KEYFRAME etc. */
    uint64_t write_seq = 0;         /* monotonic order across streams for muxing */
    bool     from_file = false;
    AviBuf   mem_data;              /* payload when written in-memory */
};

class AviFileImpl;
class AviStreamImpl;

struct StreamData {
    AVISTREAMINFOW_ info{};
    AviBuf format;
    AviBuf strd;
    std::vector<ExtraChunk> extra;
    std::vector<SampleChunk> chunks;
    uint64_t total_bytes = 0;       /* sum of chunk sizes */
    bool     has_format = false;
    bool     deleted = false;
    AviStreamImpl *stream_obj = nullptr;
};

/* ================================================================== AviStreamImpl */

class AviStreamImpl final : public IAVIStream_ {
    struct StreamingTearOff : public IAVIStreaming_ {
        AviStreamImpl *parent_;
        explicit StreamingTearOff(AviStreamImpl *p) : parent_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return parent_->QueryInterface(iid, out); }
        ULONG   WINAPI AddRef() override { return parent_->AddRef(); }
        ULONG   WINAPI Release() override { return parent_->Release(); }
        HRESULT WINAPI Begin(LONG lStart, LONG lEnd, LONG lRate) override { (void)lStart; (void)lEnd; (void)lRate; return AVIERR_OK_; }
        HRESULT WINAPI End() override { return AVIERR_OK_; }
    };

    uint32_t refs_ = 0;
    AviFileImpl *file_;
    size_t stream_idx_;
    StreamingTearOff streaming_{ this };
    bool detached_ = false; /* set under file_->mutex_ when the file is re-opened; freed with the file */

    friend class AviFileImpl;

public:
    AviStreamImpl(AviFileImpl *file, size_t idx);
    ~AviStreamImpl();

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG   WINAPI AddRef() override;
    ULONG   WINAPI Release() override;

    HRESULT WINAPI Create(LONG_PTR lParam1, LONG_PTR lParam2) override;
    HRESULT WINAPI Info(AVISTREAMINFOW_ *psi, LONG lSize) override;
    LONG    WINAPI FindSample(LONG lPos, LONG lFlags) override;
    HRESULT WINAPI ReadFormat(LONG lPos, void *lpFormat, LONG *lpcbFormat) override;
    HRESULT WINAPI SetFormat(LONG lPos, void *lpFormat, LONG cbFormat) override;
    HRESULT WINAPI Read(LONG lStart, LONG lSamples, void *lpBuffer, LONG cbBuffer, LONG *plBytes, LONG *plSamples) override;
    HRESULT WINAPI Write(LONG lStart, LONG lSamples, void *lpBuffer, LONG cbBuffer, DWORD dwFlags, LONG *plSampWritten, LONG *plBytesWritten) override;
    HRESULT WINAPI Delete(LONG lStart, LONG lSamples) override;
    HRESULT WINAPI ReadData(DWORD fcc, void *lp, LONG *lpcb) override;
    HRESULT WINAPI WriteData(DWORD fcc, void *lp, LONG cb) override;
    HRESULT WINAPI SetInfo(AVISTREAMINFOW_ *lpInfo, LONG cbInfo) override;
};

/* ================================================================== AviFileImpl */

class AviFileImpl final : public IAVIFile_ {
    struct InnerUnk final : public tt::IUnknown {
        AviFileImpl *parent_;
        explicit InnerUnk(AviFileImpl *p) : parent_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
            GUID g{};
            if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
            if (g == IID_IUnknown) {
                AddRef();
                void *iface = parent_->outer_ ? static_cast<void *>(static_cast<tt::IUnknown *>(this))
                                              : static_cast<void *>(static_cast<IAVIFile_ *>(parent_));
                return tt_com_qi_publish_ref(out, iface, static_cast<tt::IUnknown *>(this));
            }
            /* (the other interfaces count on the outer object when there is one) */
            if (parent_->outer_ && !tt::com_outer_slot_ok(parent_->outer_, 1)) return E_FAIL;
            void *iface = nullptr;
            if (g == IID_IAVIFile_) {
                iface = static_cast<IAVIFile_ *>(parent_);
            } else if (g == IID_IPersist_ || g == IID_IPersistFile_ || g == IID_IAVIPersistFile_) {
                iface = static_cast<IAVIPersistFile_ *>(&parent_->persist_);
            } else if (parent_->is_wav_ && g == IID_IAVIStream_) {
                iface = static_cast<IAVIStream_ *>(&parent_->wav_stream_);
            } else {
                return E_NOINTERFACE;
            }
            parent_->AddRef();
            return tt_com_qi_publish_ref(out, iface, static_cast<IAVIFile_ *>(parent_));
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&parent_->refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override
        {
            LONG r = __atomic_sub_fetch(&parent_->refs_, 1, __ATOMIC_ACQ_REL);
            if (r == 0) TT_COM_COLD(delete parent_);
            return (ULONG)r;
        }
    };

    struct PersistTearOff : public IAVIPersistFile_ {
        AviFileImpl *parent_;
        explicit PersistTearOff(AviFileImpl *p) : parent_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return parent_->QueryInterface(iid, out); }
        ULONG   WINAPI AddRef() override { return parent_->AddRef(); }
        ULONG   WINAPI Release() override { return parent_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override;
        HRESULT WINAPI IsDirty() override;
        HRESULT WINAPI Load(const WCHAR *pszFileName, DWORD dwMode) override;
        HRESULT WINAPI Save(const WCHAR *pszFileName, BOOL fRemember) override;
        HRESULT WINAPI SaveCompleted(const WCHAR *pszFileName) override { (void)pszFileName; return S_OK; }
        HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) override;
        HRESULT WINAPI Reserved1() override { return E_NOTIMPL; }
    };

    struct WavStreamTearOff final : public IAVIStream_ {
        AviFileImpl *parent_;
        explicit WavStreamTearOff(AviFileImpl *p) : parent_(p) {}
        /* Returns stream 0 AddRef'd (AddRef outside mutex_: it reaches outer_->AddRef when aggregated). */
        AviStreamImpl *ensure_stream0()
        {
            AviStreamImpl *s;
            {
                tt::SysvScopedLock lk(parent_->mutex_);
                if (parent_->streams_.empty() || parent_->streams_[0].deleted) return nullptr;
                if (!parent_->streams_[0].stream_obj)
                    parent_->streams_[0].stream_obj = new (std::nothrow) AviStreamImpl(parent_, 0);
                s = parent_->streams_[0].stream_obj;
            }
            if (s) s->AddRef();
            return s;
        }
        template <typename R, typename F> R with_s0(R fail, F fn)
        {
            AviStreamImpl *s = ensure_stream0();
            if (!s) return fail;
            R r = fn(s);
            s->Release();
            return r;
        }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return parent_->QueryInterface(iid, out); }
        ULONG   WINAPI AddRef() override { return parent_->AddRef(); }
        ULONG   WINAPI Release() override { return parent_->Release(); }
        HRESULT WINAPI Create(LONG_PTR a, LONG_PTR b) override { return with_s0<HRESULT>(AVIERR_UNSUPPORTED_, [&](AviStreamImpl *s) { return s->Create(a, b); }); }
        HRESULT WINAPI Info(AVISTREAMINFOW_ *p, LONG sz) override { return with_s0<HRESULT>(AVIERR_NODATA_, [&](AviStreamImpl *s) { return s->Info(p, sz); }); }
        LONG    WINAPI FindSample(LONG p, LONG f) override { return with_s0<LONG>(-1, [&](AviStreamImpl *s) { return s->FindSample(p, f); }); }
        HRESULT WINAPI ReadFormat(LONG p, void *f, LONG *cb) override { return with_s0<HRESULT>(AVIERR_NODATA_, [&](AviStreamImpl *s) { return s->ReadFormat(p, f, cb); }); }
        HRESULT WINAPI SetFormat(LONG p, void *f, LONG cb) override { return with_s0<HRESULT>(AVIERR_NODATA_, [&](AviStreamImpl *s) { return s->SetFormat(p, f, cb); }); }
        HRESULT WINAPI Read(LONG st, LONG n, void *b, LONG cb, LONG *pb, LONG *ps) override { return with_s0<HRESULT>(AVIERR_NODATA_, [&](AviStreamImpl *s) { return s->Read(st, n, b, cb, pb, ps); }); }
        HRESULT WINAPI Write(LONG st, LONG n, void *b, LONG cb, DWORD fl, LONG *ps, LONG *pb) override { return with_s0<HRESULT>(AVIERR_NODATA_, [&](AviStreamImpl *s) { return s->Write(st, n, b, cb, fl, ps, pb); }); }
        HRESULT WINAPI Delete(LONG st, LONG n) override { return with_s0<HRESULT>(AVIERR_NODATA_, [&](AviStreamImpl *s) { return s->Delete(st, n); }); }
        HRESULT WINAPI ReadData(DWORD fcc, void *lp, LONG *cb) override { return with_s0<HRESULT>(AVIERR_NODATA_, [&](AviStreamImpl *s) { return s->ReadData(fcc, lp, cb); }); }
        HRESULT WINAPI WriteData(DWORD fcc, void *lp, LONG cb) override { return with_s0<HRESULT>(AVIERR_NODATA_, [&](AviStreamImpl *s) { return s->WriteData(fcc, lp, cb); }); }
        HRESULT WINAPI SetInfo(AVISTREAMINFOW_ *p, LONG cb) override { return with_s0<HRESULT>(AVIERR_NODATA_, [&](AviStreamImpl *s) { return s->SetInfo(p, cb); }); }
    };

    LONG refs_ = 1;
    tt::IUnknown *outer_ = nullptr;
    pthread_mutex_t mutex_ = PTHREAD_MUTEX_INITIALIZER;
    InnerUnk inner_{ this };
    PersistTearOff persist_{ this };
    WavStreamTearOff wav_stream_{ this };

    bool is_wav_ = false;
    bool writable_ = false;
    bool dirty_ = false;
    int  fd_ = -1;
    uint64_t file_size_ = 0;
    uint64_t next_write_seq_ = 1;
    std::vector<WCHAR> cur_file_w_;
    std::string cur_file_unix_;

    AVIFILEINFOW_ file_info_{};
    std::vector<StreamData> streams_;
    std::vector<ExtraChunk> file_extra_;
    std::vector<AviStreamImpl *> retired_streams_; /* detached by reset_state_locked; guest may still hold them */

    friend class AviStreamImpl;

    HRESULT parse_avi_locked();
    HRESULT parse_wav_locked();
    HRESULT parse_hdrl_locked(uint64_t start, uint64_t end);
    HRESULT parse_strl_locked(uint64_t start, uint64_t end);
    HRESULT parse_idx1_locked(uint64_t start, uint64_t end, uint64_t movi_fourcc_off, uint64_t movi_end);
    HRESULT scan_movi_locked(uint64_t start, uint64_t end, int depth);
    HRESULT flush_locked();
    HRESULT flush_avi_locked(int out_fd, bool update_offsets);
    HRESULT flush_wav_locked(int out_fd, bool update_offsets);
    HRESULT materialize_chunks_locked();
    void    recompute_file_info_locked();
    void    reset_state_locked();

public:
    explicit AviFileImpl(bool wav_mode, tt::IUnknown *outer = nullptr) : outer_(outer), is_wav_(wav_mode)
    {
        __atomic_add_fetch(&g_live_objects, 1, __ATOMIC_RELAXED);
    }

    tt::IUnknown *inner_unknown() { return &inner_; }

    ~AviFileImpl()
    {
        {
            tt::SysvScopedLock lk(mutex_);
            if (dirty_ && writable_ && fd_ >= 0) (void)flush_locked();
            reset_state_locked();
        }
        for (auto *s : retired_streams_) delete s;
        pthread_mutex_destroy(&mutex_);
        __atomic_sub_fetch(&g_live_objects, 1, __ATOMIC_RELAXED);
    }

    HRESULT open_file(const WCHAR *path, UINT mode, bool from_persist_load = false);

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (outer_) {
            if (!tt::com_outer_slot_ok(outer_, 0)) {
                (void)tt_com_qi_publish(out, nullptr);
                return E_FAIL;
            }
            tt::AppCall app;
            return outer_->QueryInterface(iid, out);
        }
        return inner_.QueryInterface(iid, out);
    }
    ULONG WINAPI AddRef() override
    {
        if (outer_) {
            if (!tt::com_outer_slot_ok(outer_, 1)) return 0;
            tt::AppCall app;
            return outer_->AddRef();
        }
        return inner_.AddRef();
    }
    ULONG WINAPI Release() override
    {
        if (outer_) {
            if (!tt::com_outer_slot_ok(outer_, 2)) return 0;
            tt::AppCall app;
            return outer_->Release();
        }
        return inner_.Release();
    }

    HRESULT WINAPI Info(AVIFILEINFOW_ *pfi, LONG lSize) override;
    HRESULT WINAPI GetStream(IAVIStream_ **ppStream, DWORD fccType, LONG lParam) override;
    HRESULT WINAPI CreateStream(IAVIStream_ **ppStream, AVISTREAMINFOW_ *psi) override;
    HRESULT WINAPI WriteData(DWORD ckid, void *lpData, LONG cbData) override;
    HRESULT WINAPI ReadData(DWORD ckid, void *lpData, LONG *lpcbData) override;
    HRESULT WINAPI EndRecord() override;
    HRESULT WINAPI DeleteStream(DWORD fccType, LONG lParam) override;
};

void AviFileImpl::reset_state_locked()
{
    if (fd_ >= 0) {
        close(fd_);
        fd_ = -1;
    }
    file_size_ = 0;
    next_write_seq_ = 1;
    dirty_ = false;
    writable_ = false;
    for (auto &s : streams_) {
        if (!s.stream_obj) continue;
        s.stream_obj->detached_ = true;
        if (tt::try_vec_grow(retired_streams_, retired_streams_.size() + 1u))
            retired_streams_.push_back(s.stream_obj);
        s.stream_obj = nullptr;
    }
    streams_.clear();
    file_extra_.clear();
    memset(&file_info_, 0, sizeof file_info_);
}

HRESULT WINAPI AviFileImpl::PersistTearOff::GetClassID(GUID *pClassID)
{
    if (!pClassID || !tt_mem_writable(pClassID, sizeof(*pClassID))) return E_POINTER;
    bool is_wav = false;
    {
        tt::SysvScopedLock lk(parent_->mutex_);
        is_wav = parent_->is_wav_;
    }
    const GUID *clsid = is_wav ? &CLSID_WAVFile_ : &CLSID_AVIFile_;
    return tt_poke_copy(pClassID, clsid, sizeof *clsid) ? S_OK : E_POINTER;
}

HRESULT WINAPI AviFileImpl::PersistTearOff::IsDirty()
{
    tt::SysvScopedLock lk(parent_->mutex_);
    return parent_->dirty_ ? S_OK : S_FALSE;
}

HRESULT WINAPI AviFileImpl::PersistTearOff::Load(const WCHAR *pszFileName, DWORD dwMode)
{
    return parent_->open_file(pszFileName, (UINT)dwMode, true);
}

HRESULT WINAPI AviFileImpl::PersistTearOff::Save(const WCHAR *pszFileName, BOOL fRemember)
{
    std::u16string fname_w;
    char *unix_path = nullptr;
    if (pszFileName) {
        if (!tt_read_guest_wstr(pszFileName, fname_w)) return AVIERR_BADPARAM_;
        char *u8 = tt_w2u((const WCHAR *)fname_w.c_str(), (int)fname_w.size());
        if (!u8) return AVIERR_MEMORY_;
        unix_path = tt_win_to_unix(u8);
        free(u8);
        if (!unix_path) return AVIERR_FILEOPEN_;
    }

    /* (inferred, as the other AVIERR_FILEOPEN for a file held without sharing) */
    if (unix_path && tt_save_share_check(unix_path)) { free(unix_path); return AVIERR_FILEOPEN_; }
    std::string next_unix;
    std::vector<WCHAR> next_w;
    if (pszFileName && fRemember) {
        size_t ulen = strlen(unix_path);
        if (!tt::try_str_reserve(next_unix, ulen) || !tt::try_vec_grow(next_w, fname_w.size() + 1u)) {
            free(unix_path);
            return AVIERR_MEMORY_;
        }
        next_unix.assign(unix_path, ulen);
        const WCHAR *fw = (const WCHAR *)fname_w.c_str();
        next_w.assign(fw, fw + fname_w.size() + 1u);
    }
    tt::SysvScopedLock lk(parent_->mutex_);
    if (!pszFileName) {
        if (!parent_->writable_ || parent_->fd_ < 0) return AVIERR_READONLY_;
        return parent_->flush_locked();
    }

    bool same_file = false;
    if (parent_->fd_ >= 0) {
        struct stat cur_st{}, dst_st{};
        if (fstat(parent_->fd_, &cur_st) == 0 && stat(unix_path, &dst_st) == 0 &&
            cur_st.st_dev == dst_st.st_dev && cur_st.st_ino == dst_st.st_ino) {
            same_file = true;
        }
    }

    if (same_file) {
        /* Materialize file-backed chunks BEFORE reopening/writing the same inode */
        HRESULT mhr = parent_->materialize_chunks_locked();
        if (mhr != AVIERR_OK_) {
            free(unix_path);
            return mhr;
        }
        int out_fd = parent_->writable_ ? parent_->fd_ : open_regular_rw(unix_path, 0);
        if (out_fd < 0) {
            free(unix_path);
            return AVIERR_FILEOPEN_;
        }
        HRESULT hr = parent_->is_wav_ ? parent_->flush_wav_locked(out_fd, true) : parent_->flush_avi_locked(out_fd, true);
        if (out_fd != parent_->fd_) {
            if (hr == AVIERR_OK_ && fRemember) {
                close(parent_->fd_);
                parent_->fd_ = out_fd;
                parent_->writable_ = true;
                parent_->dirty_ = false;
                parent_->cur_file_unix_ = std::move(next_unix);
                parent_->cur_file_w_ = std::move(next_w);
            } else {
                close(out_fd);
            }
        } else if (hr == AVIERR_OK_) {
            parent_->dirty_ = false;
        }
        free(unix_path);
        return hr;
    }

    /* (cut by the flush at its end: a full disk leaves the file that is there) */
    int out_fd = open_regular_rw(unix_path, O_CREAT);
    if (out_fd < 0) {
        free(unix_path);
        return AVIERR_FILEOPEN_;
    }
    bool update_offsets = (fRemember != 0);
    HRESULT hr = parent_->is_wav_ ? parent_->flush_wav_locked(out_fd, update_offsets)
                                  : parent_->flush_avi_locked(out_fd, update_offsets);
    if (hr == AVIERR_OK_ && fRemember) {
        if (parent_->fd_ >= 0) close(parent_->fd_);
        parent_->fd_ = out_fd;
        parent_->writable_ = true;
        parent_->dirty_ = false;
        parent_->cur_file_unix_ = std::move(next_unix);
        parent_->cur_file_w_ = std::move(next_w);
    } else {
        close(out_fd);
    }
    free(unix_path);
    return hr;
}

HRESULT WINAPI AviFileImpl::PersistTearOff::GetCurFile(WCHAR **ppszFileName)
{
    if (!tt::com_clear(ppszFileName)) return E_POINTER;
    std::vector<WCHAR> cur;
    bool oom = false;
    {
        tt::SysvScopedLock lk(parent_->mutex_);
        if (!parent_->cur_file_w_.empty()) {
            if (!tt::try_vec_grow(cur, parent_->cur_file_w_.size())) oom = true;
            else cur.assign(parent_->cur_file_w_.begin(), parent_->cur_file_w_.end());
        }
    }
    if (oom) return E_OUTOFMEMORY;
    if (cur.empty()) return S_FALSE;
    WCHAR *dup = tt_co_wcsdup(cur.data());
    if (!dup) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszFileName), dup)) {
        tt_CoTaskMemFree(dup);
        return E_POINTER;
    }
    return S_OK;
}

void AviFileImpl::recompute_file_info_locked()
{
    DWORD active = 0;
    DWORD width = 0, height = 0;
    DWORD scale = 1, rate = 1;
    DWORD length = 0;
    DWORD max_bps = 0;
    DWORD sugg = 0;
    bool have_video = false;
    bool have_any = false;

    for (const auto &s : streams_) {
        if (s.deleted) continue;
        active++;
        if (s.info.dwSuggestedBufferSize > sugg) sugg = s.info.dwSuggestedBufferSize;
        if (s.info.dwRate > 0 && s.info.dwScale > 0 && s.info.dwSampleSize > 0) {
            uint64_t bps = ((uint64_t)s.info.dwRate * s.info.dwSampleSize) / s.info.dwScale;
            if (bps > UINT32_MAX - max_bps) max_bps = UINT32_MAX;
            else max_bps += (DWORD)bps;
        }
        if (s.info.fccType == STREAMTYPE_VIDEO) {
            if (!have_video) {
                have_video = true;
                scale = s.info.dwScale ? s.info.dwScale : 1;
                rate  = s.info.dwRate  ? s.info.dwRate  : 30;
                length = s.info.dwLength;
                if (s.format.size() >= sizeof(BITMAPINFOHEADER_)) {
                    BITMAPINFOHEADER_ bih;
                    memcpy(&bih, s.format.data(), sizeof bih);
                    if (bih.biWidth > 0) width = (DWORD)bih.biWidth;
                    if (bih.biHeight != 0 && bih.biHeight != INT32_MIN)
                        height = (DWORD)(bih.biHeight < 0 ? -bih.biHeight : bih.biHeight);
                }
                if (width == 0 && s.info.rcFrame.right > s.info.rcFrame.left)
                    width = (DWORD)((uint32_t)s.info.rcFrame.right - (uint32_t)s.info.rcFrame.left);
                if (height == 0 && s.info.rcFrame.bottom > s.info.rcFrame.top)
                    height = (DWORD)((uint32_t)s.info.rcFrame.bottom - (uint32_t)s.info.rcFrame.top);
            }
        } else if (!have_any && !have_video) {
            have_any = true;
            scale = s.info.dwScale ? s.info.dwScale : 1;
            rate  = s.info.dwRate  ? s.info.dwRate  : 1;
            length = s.info.dwLength;
        }
    }

    file_info_.dwStreams = active;
    if (width) file_info_.dwWidth = width;
    if (height) file_info_.dwHeight = height;
    if (have_video || have_any) {
        if (is_wav_) {
            file_info_.dwScale = scale;
            file_info_.dwRate = rate;
        } else {
            file_info_.dwRate = 1000000;
            if (have_video && rate > 0) {
                uint64_t us = ((uint64_t)scale * 1000000ULL) / (uint64_t)rate;
                file_info_.dwScale = us > UINT32_MAX ? UINT32_MAX : (DWORD)us;
            } else {
                file_info_.dwScale = 1000;
            }
        }
        file_info_.dwLength = length;
    }
    if (sugg > file_info_.dwSuggestedBufferSize) file_info_.dwSuggestedBufferSize = sugg;
    if (max_bps > file_info_.dwMaxBytesPerSec) file_info_.dwMaxBytesPerSec = max_bps;
    file_info_.dwCaps = AVIFILECAPS_CANREAD_ | (writable_ ? AVIFILECAPS_CANWRITE_ : 0);
    if (!file_info_.szFileType[0]) {
        const char *ft = is_wav_ ? "Waveform Audio" : "Microsoft AVI File";
        copy_ascii_to_wide_fixed(file_info_.szFileType, 64, ft, strlen(ft));
    }
}

HRESULT AviFileImpl::open_file(const WCHAR *path, UINT mode, bool from_persist_load)
{
    std::u16string path_w;
    if (!path || !tt_read_guest_wstr(path, path_w) || path_w.empty()) return AVIERR_BADPARAM_;
    const WCHAR *pw = (const WCHAR *)path_w.c_str();

    char *u8 = tt_w2u(pw, (int)path_w.size());
    if (!u8) return AVIERR_MEMORY_;
    tt::Malloc<char> name(u8);
    char *unix_path = tt_win_to_unix(name);
    if (!unix_path) return AVIERR_FILEOPEN_;

    bool create = (mode & OF_CREATE_) != 0;
    UINT access = mode & 0x3u;
    bool write  = from_persist_load
        ? (access == OF_WRITE_ || access == OF_READWRITE_)
        : (create || access == OF_WRITE_ || access == OF_READWRITE_);

    DWORD err;
    int fd = !create && !write ? tt_open_regular_ro(unix_path)
                               : tt_save_open(name, unix_path, 0xC0000000u /* GENERIC_READ | GENERIC_WRITE */, create ? 2 /* CREATE_ALWAYS */ : 3 /* OPEN_EXISTING */, &err);
    if (fd < 0) {
        free(unix_path);
        return AVIERR_FILEOPEN_;
    }

    struct stat st{};
    if (fstat(fd, &st) != 0 || !(S_ISREG(st.st_mode) || (create && S_ISCHR(st.st_mode) /* NUL */)) || st.st_size < 0) {
        close(fd);
        free(unix_path);
        return AVIERR_FILEOPEN_;
    }

    std::string next_unix;
    std::vector<WCHAR> next_w;
    size_t ulen = strlen(unix_path);
    if (!tt::try_str_reserve(next_unix, ulen) || !tt::try_vec_grow(next_w, path_w.size() + 1u)) {
        close(fd);
        free(unix_path);
        return AVIERR_MEMORY_;
    }
    next_unix.assign(unix_path, ulen);
    free(unix_path);
    next_w.assign(pw, pw + path_w.size() + 1u);

    tt::SysvScopedLock lk(mutex_);
    reset_state_locked();
    fd_ = fd;
    file_size_ = (uint64_t)st.st_size;
    writable_ = write;
    cur_file_unix_ = std::move(next_unix);
    cur_file_w_ = std::move(next_w);

    if (create) {
        if (!is_wav_ && has_wav_extension(pw)) is_wav_ = true;
        dirty_ = true;
        file_info_.dwFlags = AVIF_HASINDEX_;
        recompute_file_info_locked();
        return AVIERR_OK_;
    }

    /* Inspect RIFF header */
    if (file_size_ < 12) {
        reset_state_locked();
        return AVIERR_FILEREAD_;
    }
    uint8_t hdr[12];
    if (!tt_pread_all(fd_, hdr, sizeof hdr, 0)) {
        reset_state_locked();
        return AVIERR_FILEREAD_;
    }
    DWORD riff_fcc  = rd_le32(hdr + 0);
    DWORD riff_size = rd_le32(hdr + 4);
    DWORD form_fcc  = rd_le32(hdr + 8);
    if (riff_fcc != FCC_RIFF || riff_size < 4) {
        reset_state_locked();
        return AVIERR_BADFORMAT_;
    }

    HRESULT hr = AVIERR_BADFORMAT_;
    if (form_fcc == FCC_AVI) {
        is_wav_ = false;
        hr = parse_avi_locked();
    } else if (form_fcc == FCC_WAVE) {
        if ((uint64_t)riff_size > file_size_ - 8ULL) {
            reset_state_locked();
            return AVIERR_BADFORMAT_;
        }
        is_wav_ = true;
        hr = parse_wav_locked();
    } else {
        reset_state_locked();
        return AVIERR_BADFORMAT_;
    }

    if (hr != AVIERR_OK_) {
        reset_state_locked();
        return hr;
    }
    recompute_file_info_locked();
    return AVIERR_OK_;
}

HRESULT AviFileImpl::parse_strl_locked(uint64_t start, uint64_t end)
{
    if (streams_.size() >= AVI_RIFF_MAX_STREAMS) return AVIERR_BADFORMAT_;

    StreamData sd{};
    bool have_strh = false;
    bool have_strf = false;

    uint64_t pos = start;
    while (pos <= end && end - pos >= 8) {
        uint8_t ch[8];
        if (!tt_pread_all(fd_, ch, 8, pos)) return AVIERR_FILEREAD_;
        DWORD fcc = rd_le32(ch);
        DWORD sz  = rd_le32(ch + 4);
        uint64_t payload = pos + 8;
        if ((uint64_t)sz > end - payload) return AVIERR_BADFORMAT_;

        if (fcc == FCC_STRH) {
            if (sz < 48) return AVIERR_BADFORMAT_;
            uint8_t buf[56] = {};
            size_t to_read = sz >= 56 ? 56u : (size_t)sz;
            if (!tt_pread_all(fd_, buf, to_read, payload)) return AVIERR_FILEREAD_;
            sd.info.fccType               = rd_le32(buf + 0);
            sd.info.fccHandler            = rd_le32(buf + 4);
            sd.info.dwFlags               = rd_le32(buf + 8);
            sd.info.wPriority             = rd_le16(buf + 12);
            sd.info.wLanguage             = rd_le16(buf + 14);
            sd.info.dwInitialFrames       = rd_le32(buf + 16);
            sd.info.dwScale               = rd_le32(buf + 20);
            sd.info.dwRate                = rd_le32(buf + 24);
            sd.info.dwStart               = rd_le32(buf + 28);
            sd.info.dwLength              = rd_le32(buf + 32);
            sd.info.dwSuggestedBufferSize = rd_le32(buf + 36);
            sd.info.dwQuality             = rd_le32(buf + 40);
            sd.info.dwSampleSize          = rd_le32(buf + 44);
            if (sz >= 56) {
                sd.info.rcFrame.left   = rd_le16s(buf + 48);
                sd.info.rcFrame.top    = rd_le16s(buf + 50);
                sd.info.rcFrame.right  = rd_le16s(buf + 52);
                sd.info.rcFrame.bottom = rd_le16s(buf + 54);
            }
            have_strh = true;
        } else if (fcc == FCC_STRF) {
            if (sz == 0 || sz > (DWORD)INT32_MAX) return AVIERR_BADFORMAT_;
            if (!sd.format.alloc(sz)) return AVIERR_MEMORY_;
            if (!tt_pread_all(fd_, sd.format.data(), sz, payload)) return AVIERR_FILEREAD_;
            sd.has_format = true;
            have_strf = true;
        } else if (fcc == FCC_STRD) {
            if (sz > (DWORD)INT32_MAX) return AVIERR_BADFORMAT_;
            if (!sd.strd.alloc(sz)) return AVIERR_MEMORY_;
            if (sz > 0 && !tt_pread_all(fd_, sd.strd.data(), sz, payload)) return AVIERR_FILEREAD_;
        } else if (fcc == FCC_STRN) {
            if (sz > 0) {
                char nm[64];
                size_t to_read = sz > sizeof(nm) ? sizeof(nm) : (size_t)sz;
                if (!tt_pread_all(fd_, nm, to_read, payload)) return AVIERR_FILEREAD_;
                size_t slen = strnlen(nm, to_read);
                copy_ascii_to_wide_fixed(sd.info.szName, 64, nm, slen);
            }
        } else if (fcc != FCC_JUNK) {
            if (sz > (DWORD)INT32_MAX) return AVIERR_BADFORMAT_;
            ExtraChunk ec;
            ec.fcc = fcc;
            if (!ec.data.alloc(sz)) return AVIERR_MEMORY_;
            if (sz == 0 || tt_pread_all(fd_, ec.data.data(), sz, payload)) {
                if (!tt::try_vec_grow(sd.extra, sd.extra.size() + 1u)) return AVIERR_MEMORY_;
                sd.extra.push_back(std::move(ec));
            }
        }

        uint64_t step = 8ULL + (uint64_t)sz + ((uint64_t)sz & 1ULL);
        if (step > end - pos) break;
        pos += step;
    }

    if (!have_strh || !have_strf) return AVIERR_BADFORMAT_;

    /* Validate basic format consistency for video/audio */
    if (sd.info.fccType == STREAMTYPE_VIDEO) {
        if (sd.format.size() < sizeof(BITMAPINFOHEADER_)) return AVIERR_BADFORMAT_;
        if (sd.info.rcFrame.left == 0 && sd.info.rcFrame.top == 0 &&
            sd.info.rcFrame.right == 0 && sd.info.rcFrame.bottom == 0 &&
            file_info_.dwWidth > 0 && file_info_.dwHeight > 0) {
            sd.info.rcFrame.right  = (LONG)file_info_.dwWidth;
            sd.info.rcFrame.bottom = (LONG)file_info_.dwHeight;
        }
    } else if (sd.info.fccType == STREAMTYPE_AUDIO) {
        if (sd.format.size() < 16) return AVIERR_BADFORMAT_; /* PCWAVEFORMAT / WAVEFORMATEX */
        WORD block_align = rd_le16(sd.format.data() + 12);
        if (block_align > 0) sd.info.dwSampleSize = block_align;
    }

    if (!tt::try_vec_grow(streams_, streams_.size() + 1u)) return AVIERR_MEMORY_;
    streams_.push_back(std::move(sd));
    return AVIERR_OK_;
}

HRESULT AviFileImpl::parse_hdrl_locked(uint64_t start, uint64_t end)
{
    bool have_avih = false;
    uint64_t pos = start;
    while (pos <= end && end - pos >= 8) {
        uint8_t ch[8];
        if (!tt_pread_all(fd_, ch, 8, pos)) return AVIERR_FILEREAD_;
        DWORD fcc = rd_le32(ch);
        DWORD sz  = rd_le32(ch + 4);
        uint64_t payload = pos + 8;
        if ((uint64_t)sz > end - payload) return AVIERR_BADFORMAT_;

        if (fcc == FCC_AVIH) {
            if (sz < 56) return AVIERR_BADFORMAT_;
            uint8_t avih[56];
            if (!tt_pread_all(fd_, avih, sizeof avih, payload)) return AVIERR_FILEREAD_;
            DWORD us_per_frame             = rd_le32(avih + 0);
            file_info_.dwMaxBytesPerSec    = rd_le32(avih + 4);
            file_info_.dwFlags             = rd_le32(avih + 12);
            file_info_.dwLength            = rd_le32(avih + 16);
            file_info_.dwStreams           = rd_le32(avih + 24);
            file_info_.dwSuggestedBufferSize = rd_le32(avih + 28);
            file_info_.dwWidth             = rd_le32(avih + 32);
            file_info_.dwHeight            = rd_le32(avih + 36);
            if (us_per_frame > 0) {
                file_info_.dwScale = us_per_frame;
                file_info_.dwRate  = 1000000;
            }
            have_avih = true;
        } else if (fcc == FCC_LIST) {
            if (sz < 4) return AVIERR_BADFORMAT_;
            uint8_t lt[4];
            if (!tt_pread_all(fd_, lt, 4, payload)) return AVIERR_FILEREAD_;
            DWORD list_type = rd_le32(lt);
            if (list_type == FCC_STRL) {
                HRESULT hr = parse_strl_locked(payload + 4, payload + sz);
                if (hr != AVIERR_OK_) return hr;
            }
        } else if (fcc != FCC_JUNK) {
            if (sz > (DWORD)INT32_MAX) return AVIERR_BADFORMAT_;
            ExtraChunk ec;
            ec.fcc = fcc;
            if (!ec.data.alloc(sz)) return AVIERR_MEMORY_;
            if (sz == 0 || tt_pread_all(fd_, ec.data.data(), sz, payload)) {
                if (!tt::try_vec_grow(file_extra_, file_extra_.size() + 1u)) return AVIERR_MEMORY_;
                file_extra_.push_back(std::move(ec));
            }
        }

        uint64_t step = 8ULL + (uint64_t)sz + ((uint64_t)sz & 1ULL);
        if (step > end - pos) break;
        pos += step;
    }

    if (!have_avih || streams_.empty()) return AVIERR_BADFORMAT_;
    return AVIERR_OK_;
}

HRESULT AviFileImpl::scan_movi_locked(uint64_t start, uint64_t end, int depth)
{
    (void)depth;
    if (tt_stack_ends(65536u)) return AVIERR_BADFORMAT_;

    uint64_t pos = start;
    while (pos <= end && end - pos >= 8) {
        uint8_t ch[8];
        if (!tt_pread_all(fd_, ch, 8, pos)) return AVIERR_FILEREAD_;
        DWORD fcc = rd_le32(ch);
        DWORD sz  = rd_le32(ch + 4);
        uint64_t payload = pos + 8;
        if ((uint64_t)sz > end - payload) return AVIERR_BADFORMAT_;

        if (fcc == FCC_LIST) {
            if (sz < 4) return AVIERR_BADFORMAT_;
            uint8_t lt[4];
            if (!tt_pread_all(fd_, lt, 4, payload)) return AVIERR_FILEREAD_;
            if (rd_le32(lt) == FCC_REC) {
                HRESULT hr = scan_movi_locked(payload + 4, payload + sz, depth + 1);
                if (hr != AVIERR_OK_) return hr;
            }
        } else if (fcc != FCC_JUNK) {
            int sidx = -1;
            uint16_t two = 0;
            if (parse_avi_ckid(fcc, &sidx, &two) && sidx >= 0 && (size_t)sidx < streams_.size()) {
                /* Skip palette-change 'pc' chunks from sample table */
                if (two != (uint16_t)((uint16_t)'p' | ((uint16_t)'c' << 8))) {
                    if (!tt::try_vec_grow(streams_[sidx].chunks, streams_[sidx].chunks.size() + 1u))
                        return AVIERR_MEMORY_;
                    SampleChunk sc;
                    sc.file_offset = payload;
                    sc.size = sz;
                    sc.ckid = fcc;
                    sc.flags = AVIIF_KEYFRAME_;
                    sc.write_seq = next_write_seq_++;
                    sc.from_file = true;
                    streams_[sidx].chunks.push_back(std::move(sc));
                    streams_[sidx].total_bytes += sz;
                }
            }
        }

        uint64_t step = 8ULL + (uint64_t)sz + ((uint64_t)sz & 1ULL);
        if (step > end - pos) break;
        pos += step;
    }
    return AVIERR_OK_;
}

HRESULT AviFileImpl::parse_idx1_locked(uint64_t start, uint64_t end, uint64_t movi_fourcc_off, uint64_t movi_end)
{
    uint64_t span = end - start;
    uint64_t count = span / 16ULL;
    if (count == 0) return AVIERR_OK_;

    /* Detect whether idx1 offsets are relative to 'movi' FourCC (standard) or absolute file offsets. */
    int offset_mode = 0; /* 0 = undecided, 1 = relative to movi_fourcc_off, 2 = absolute */
    const size_t BATCH = 256;
    std::vector<uint8_t> buf;
    if (!tt::try_vec_grow(buf, BATCH * 16)) return AVIERR_MEMORY_;
    buf.resize(BATCH * 16);

    uint64_t idx = 0;
    while (idx < count) {
        size_t n = (size_t)std::min<uint64_t>(BATCH, count - idx);
        if (!tt_pread_all(fd_, buf.data(), n * 16, start + idx * 16ULL)) return AVIERR_FILEREAD_;

        for (size_t i = 0; i < n; i++) {
            const uint8_t *e = buf.data() + i * 16;
            DWORD ckid   = rd_le32(e + 0);
            DWORD flags  = rd_le32(e + 4);
            DWORD offset = rd_le32(e + 8);
            DWORD length = rd_le32(e + 12);

            if (flags & AVIIF_LIST_) continue;
            if (ckid == FCC_REC || ckid == FCC_JUNK) continue;

            int sidx = -1;
            uint16_t two = 0;
            if (!parse_avi_ckid(ckid, &sidx, &two)) continue;
            if (sidx < 0 || (size_t)sidx >= streams_.size()) return AVIERR_BADFORMAT_;
            if (two == (uint16_t)((uint16_t)'p' | ((uint16_t)'c' << 8))) continue;

            uint64_t chunk_pos = 0;
            if (offset_mode == 0) {
                uint64_t rel = movi_fourcc_off + (uint64_t)offset;
                uint8_t probe[8];
                if (rel + 8 <= movi_end && tt_pread_all(fd_, probe, 8, rel) && rd_le32(probe) == ckid) {
                    offset_mode = 1;
                    chunk_pos = rel;
                } else if ((uint64_t)offset >= movi_fourcc_off + 4 && (uint64_t)offset + 8 <= movi_end &&
                           tt_pread_all(fd_, probe, 8, (uint64_t)offset) && rd_le32(probe) == ckid) {
                    offset_mode = 2;
                    chunk_pos = (uint64_t)offset;
                } else {
                    return AVIERR_BADFORMAT_;
                }
            } else {
                chunk_pos = (offset_mode == 1) ? (movi_fourcc_off + (uint64_t)offset) : (uint64_t)offset;
            }

            if (chunk_pos < movi_fourcc_off + 4 || chunk_pos > movi_end) return AVIERR_BADFORMAT_;
            if (movi_end - chunk_pos < 8) return AVIERR_BADFORMAT_;
            uint64_t payload = chunk_pos + 8;
            if ((uint64_t)length > movi_end - payload) return AVIERR_BADFORMAT_;

            if (!tt::try_vec_grow(streams_[sidx].chunks, streams_[sidx].chunks.size() + 1u))
                return AVIERR_MEMORY_;
            SampleChunk sc;
            sc.file_offset = payload;
            sc.size = length;
            sc.ckid = ckid;
            sc.flags = flags;
            sc.write_seq = next_write_seq_++;
            sc.from_file = true;
            streams_[sidx].chunks.push_back(std::move(sc));
            streams_[sidx].total_bytes += length;
        }
        idx += n;
    }

    return AVIERR_OK_;
}

HRESULT AviFileImpl::parse_avi_locked()
{
    uint8_t hdr[12];
    if (!tt_pread_all(fd_, hdr, 12, 0)) return AVIERR_FILEREAD_;
    DWORD riff_size = rd_le32(hdr + 4);
    uint64_t riff_end = 8ULL + (uint64_t)riff_size;
    if (riff_end > file_size_) riff_end = file_size_;   /* Windows opens AVI files with oversized RIFF/movi lengths */

    bool have_hdrl = false;
    bool have_movi = false;
    bool have_idx1 = false;
    uint64_t movi_fourcc_off = 0, movi_data_start = 0, movi_end = 0;
    uint64_t idx1_start = 0, idx1_end = 0;

    uint64_t pos = 12;
    while (pos <= riff_end && riff_end - pos >= 8) {
        uint8_t ch[8];
        if (!tt_pread_all(fd_, ch, 8, pos)) return AVIERR_FILEREAD_;
        DWORD fcc = rd_le32(ch);
        DWORD sz  = rd_le32(ch + 4);
        uint64_t payload = pos + 8;
        uint64_t avail = riff_end - payload;

        if (fcc == FCC_LIST) {
            if (sz < 4) return AVIERR_BADFORMAT_;
            if (avail < 4) break;
            uint8_t lt[4];
            if (!tt_pread_all(fd_, lt, 4, payload)) return AVIERR_FILEREAD_;
            DWORD list_type = rd_le32(lt);
            if (list_type == FCC_HDRL) {
                if (have_hdrl || (uint64_t)sz > avail) return AVIERR_BADFORMAT_;
                HRESULT hr = parse_hdrl_locked(payload + 4, payload + sz);
                if (hr != AVIERR_OK_) return hr;
                have_hdrl = true;
            } else if (list_type == FCC_MOVI) {
                if (!have_movi) {
                    have_movi = true;
                    movi_fourcc_off = payload;
                    movi_data_start = payload + 4;
                    movi_end = payload + std::min<uint64_t>((uint64_t)sz, avail);
                }
            } else if ((uint64_t)sz > avail) {
                break;
            }
        } else if (fcc == FCC_IDX1) {
            if ((uint64_t)sz > avail) break;
            if (!have_idx1) {
                have_idx1 = true;
                idx1_start = payload;
                idx1_end = payload + sz;
            }
        } else {
            if ((uint64_t)sz > avail) break;
            if (fcc != FCC_JUNK) {
                if (sz > (DWORD)INT32_MAX) return AVIERR_BADFORMAT_;
                ExtraChunk ec;
                ec.fcc = fcc;
                if (!ec.data.alloc(sz)) return AVIERR_MEMORY_;
                if (sz == 0 || tt_pread_all(fd_, ec.data.data(), sz, payload)) {
                    if (!tt::try_vec_grow(file_extra_, file_extra_.size() + 1u)) return AVIERR_MEMORY_;
                    file_extra_.push_back(std::move(ec));
                }
            }
        }

        uint64_t step = 8ULL + (uint64_t)sz + ((uint64_t)sz & 1ULL);
        if (step > riff_end - pos) break;
        pos += step;
    }

    if (!have_hdrl || !have_movi) return AVIERR_BADFORMAT_;

    if (have_idx1 && idx1_end > idx1_start) {
        HRESULT hr = parse_idx1_locked(idx1_start, idx1_end, movi_fourcc_off, movi_end);
        if (hr != AVIERR_OK_) return hr;
    } else {
        HRESULT hr = scan_movi_locked(movi_data_start, movi_end, 0);
        if (hr != AVIERR_OK_) return hr;
    }

    /* Reconcile stream lengths and suggested buffer sizes with actual indexed chunks */
    for (auto &s : streams_) {
        if (!s.chunks.empty()) {
            if (s.info.dwSampleSize > 0) {
                uint64_t samples = s.total_bytes / (uint64_t)s.info.dwSampleSize;
                s.info.dwLength = samples > UINT32_MAX ? UINT32_MAX : (DWORD)samples;
            } else {
                s.info.dwLength = (DWORD)s.chunks.size();
            }
        }
        DWORD max_chunk = 0;
        for (const auto &c : s.chunks) {
            if (c.size > max_chunk) max_chunk = c.size;
        }
        s.info.dwSuggestedBufferSize = max_chunk;
    }
    return AVIERR_OK_;
}

HRESULT AviFileImpl::parse_wav_locked()
{
    uint8_t hdr[12];
    if (!tt_pread_all(fd_, hdr, 12, 0)) return AVIERR_FILEREAD_;
    DWORD riff_size = rd_le32(hdr + 4);
    uint64_t riff_end = 8ULL + (uint64_t)riff_size;
    if (riff_end > file_size_) return AVIERR_BADFORMAT_;

    StreamData sd{};
    sd.info.fccType = STREAMTYPE_AUDIO;
    bool have_fmt = false;
    bool have_data = false;

    uint64_t pos = 12;
    while (pos <= riff_end && riff_end - pos >= 8) {
        uint8_t ch[8];
        if (!tt_pread_all(fd_, ch, 8, pos)) return AVIERR_FILEREAD_;
        DWORD fcc = rd_le32(ch);
        DWORD sz  = rd_le32(ch + 4);
        uint64_t payload = pos + 8;
        if ((uint64_t)sz > riff_end - payload) return AVIERR_BADFORMAT_;

        if (fcc == FCC_FMT) {
            if (sz < 16 || sz > (DWORD)INT32_MAX) return AVIERR_BADFORMAT_;
            if (!sd.format.alloc(sz)) return AVIERR_MEMORY_;
            if (!tt_pread_all(fd_, sd.format.data(), sz, payload)) return AVIERR_FILEREAD_;
            sd.has_format = true;
            have_fmt = true;
            DWORD srate  = rd_le32(sd.format.data() + 4);
            WORD  align  = rd_le16(sd.format.data() + 12);
            sd.info.dwScale = 1;
            sd.info.dwRate  = srate ? srate : 1;
            sd.info.dwSampleSize = align ? align : 1;
        } else if (fcc == FCC_DATA) {
            have_data = true;
            if (!tt::try_vec_grow(sd.chunks, sd.chunks.size() + 1u)) return AVIERR_MEMORY_;
            SampleChunk sc;
            sc.file_offset = payload;
            sc.size = sz;
            sc.ckid = FCC_DATA;
            sc.flags = AVIIF_KEYFRAME_;
            sc.write_seq = next_write_seq_++;
            sc.from_file = true;
            sd.chunks.push_back(std::move(sc));
            sd.total_bytes += sz;
        } else if (fcc != FCC_JUNK) {
            if (sz > (DWORD)INT32_MAX) return AVIERR_BADFORMAT_;
            ExtraChunk ec;
            ec.fcc = fcc;
            if (!ec.data.alloc(sz)) return AVIERR_MEMORY_;
            if (sz == 0 || tt_pread_all(fd_, ec.data.data(), sz, payload)) {
                if (!tt::try_vec_grow(file_extra_, file_extra_.size() + 1u)) return AVIERR_MEMORY_;
                file_extra_.push_back(std::move(ec));
            }
        }

        uint64_t step = 8ULL + (uint64_t)sz + ((uint64_t)sz & 1ULL);
        if (step > riff_end - pos) break;
        pos += step;
    }

    if (!have_fmt || !have_data) return AVIERR_BADFORMAT_;
    uint64_t samples = sd.total_bytes / (uint64_t)sd.info.dwSampleSize;
    sd.info.dwLength = samples > UINT32_MAX ? UINT32_MAX : (DWORD)samples;
    sd.info.dwSuggestedBufferSize = (DWORD)std::min<uint64_t>(sd.total_bytes, 65536ULL);
    if (!tt::try_vec_grow(streams_, streams_.size() + 1u)) return AVIERR_MEMORY_;
    streams_.push_back(std::move(sd));
    return AVIERR_OK_;
}

HRESULT AviFileImpl::materialize_chunks_locked()
{
    for (auto &s : streams_) {
        if (s.deleted) continue;
        for (auto &c : s.chunks) {
            if (c.from_file) {
                if (!c.mem_data.alloc(c.size)) return AVIERR_MEMORY_;
                if (c.size > 0 && !tt_pread_all(fd_, c.mem_data.data(), c.size, c.file_offset))
                    return AVIERR_FILEREAD_;
                c.from_file = false;
            }
        }
    }
    return AVIERR_OK_;
}

HRESULT AviFileImpl::flush_avi_locked(int out_fd, bool update_offsets)
{
    /* Materialize any file-backed chunks before truncating/overwriting out_fd if out_fd == fd_. */
    if (out_fd == fd_) {
        HRESULT mhr = materialize_chunks_locked();
        if (mhr != AVIERR_OK_) return mhr;
    }

    recompute_file_info_locked();

    /* Collect active streams with compacted stream indices 0..N-1 */
    std::vector<size_t> active_map;
    if (!tt::try_vec_grow(active_map, streams_.size())) return AVIERR_MEMORY_;
    bool has_chunks = false;
    for (size_t i = 0; i < streams_.size(); i++) {
        if (!streams_[i].deleted) {
            active_map.push_back(i);
            if (!streams_[i].chunks.empty()) has_chunks = true;
        }
    }
    if (active_map.empty() || (!has_chunks && file_extra_.empty())) {
        if (tt_ftruncate_eintr(out_fd, 0) != 0) return AVIERR_FILEWRITE_;
        if (out_fd == fd_) {
            file_size_ = 0;
            dirty_ = false;
        }
        return AVIERR_OK_;
    }

    /* Build LIST 'hdrl' */
    tt::TryBuf hdrl;
    DWORD us_per_frame = 33333;
    if (file_info_.dwRate > 0 && file_info_.dwScale > 0) {
        uint64_t us = ((uint64_t)file_info_.dwScale * 1000000ULL) / (uint64_t)file_info_.dwRate;
        us_per_frame = us > UINT32_MAX ? UINT32_MAX : (DWORD)us;
    }
    DWORD avih_flags = file_info_.dwFlags | AVIF_HASINDEX_;
    if (active_map.size() > 1) avih_flags |= AVIF_ISINTERLEAVED_;
    bool ok = append_u32(hdrl, FCC_HDRL) &&
              append_u32(hdrl, FCC_AVIH) &&
              append_u32(hdrl, 56) &&
              append_u32(hdrl, us_per_frame) &&
              append_u32(hdrl, file_info_.dwMaxBytesPerSec) &&
              append_u32(hdrl, 0) && /* dwPaddingGranularity */
              append_u32(hdrl, avih_flags) &&
              append_u32(hdrl, file_info_.dwLength) &&
              append_u32(hdrl, 0) && /* dwInitialFrames */
              append_u32(hdrl, (DWORD)active_map.size()) &&
              append_u32(hdrl, file_info_.dwSuggestedBufferSize) &&
              append_u32(hdrl, file_info_.dwWidth) &&
              append_u32(hdrl, file_info_.dwHeight) &&
              append_u32(hdrl, 0) && append_u32(hdrl, 0) && append_u32(hdrl, 0) && append_u32(hdrl, 0);
    if (!ok) return AVIERR_MEMORY_;

    /* Each LIST 'strl' */
    for (size_t sidx : active_map) {
        const StreamData &s = streams_[sidx];
        tt::TryBuf strl;
        auto clamp16 = [](LONG v) -> uint16_t {
            if (v < INT16_MIN) v = INT16_MIN;
            if (v > INT16_MAX) v = INT16_MAX;
            return (uint16_t)(int16_t)v;
        };
        ok = append_u32(strl, FCC_STRL) &&
             append_u32(strl, FCC_STRH) &&
             append_u32(strl, 56) &&
             append_u32(strl, s.info.fccType) &&
             append_u32(strl, s.info.fccHandler) &&
             append_u32(strl, s.info.dwFlags) &&
             append_u16(strl, s.info.wPriority) &&
             append_u16(strl, s.info.wLanguage) &&
             append_u32(strl, s.info.dwInitialFrames) &&
             append_u32(strl, s.info.dwScale ? s.info.dwScale : 1) &&
             append_u32(strl, s.info.dwRate ? s.info.dwRate : 1) &&
             append_u32(strl, s.info.dwStart) &&
             append_u32(strl, s.info.dwLength) &&
             append_u32(strl, s.info.dwSuggestedBufferSize) &&
             append_u32(strl, s.info.dwQuality) &&
             append_u32(strl, s.info.dwSampleSize) &&
             append_u16(strl, clamp16(s.info.rcFrame.left)) &&
             append_u16(strl, clamp16(s.info.rcFrame.top)) &&
             append_u16(strl, clamp16(s.info.rcFrame.right)) &&
             append_u16(strl, clamp16(s.info.rcFrame.bottom)) &&
             append_u32(strl, FCC_STRF) &&
             append_u32(strl, (DWORD)s.format.size()) &&
             append_bytes(strl, s.format.data(), s.format.size()) &&
             (!(s.format.size() & 1) || append_u8(strl, 0));
        if (!ok) return AVIERR_MEMORY_;

        /* optional 'strd' */
        if (!s.strd.empty()) {
            ok = append_u32(strl, FCC_STRD) &&
                 append_u32(strl, (DWORD)s.strd.size()) &&
                 append_bytes(strl, s.strd.data(), s.strd.size()) &&
                 (!(s.strd.size() & 1) || append_u8(strl, 0));
            if (!ok) return AVIERR_MEMORY_;
        }

        /* optional 'strn' */
        if (s.info.szName[0]) {
            char name_a[64];
            copy_wide_to_ascii_fixed(name_a, sizeof name_a, s.info.szName, 64);
            size_t nlen = strlen(name_a) + 1;
            ok = append_u32(strl, FCC_STRN) &&
                 append_u32(strl, (DWORD)nlen) &&
                 append_bytes(strl, name_a, nlen) &&
                 (!(nlen & 1) || append_u8(strl, 0));
            if (!ok) return AVIERR_MEMORY_;
        }

        /* optional extra stream chunks */
        for (const auto &ec : s.extra) {
            ok = append_u32(strl, ec.fcc) &&
                 append_u32(strl, (DWORD)ec.data.size()) &&
                 append_bytes(strl, ec.data.data(), ec.data.size()) &&
                 (!(ec.data.size() & 1) || append_u8(strl, 0));
            if (!ok) return AVIERR_MEMORY_;
        }

        if (strl.size() > UINT32_MAX) return AVIERR_FILEWRITE_;
        ok = append_u32(hdrl, FCC_LIST) &&
             append_u32(hdrl, (DWORD)strl.size()) &&
             append_bytes(hdrl, strl.data(), strl.size()) &&
             (!(strl.size() & 1) || append_u8(hdrl, 0));
        if (!ok) return AVIERR_MEMORY_;
    }

    /* Extra file-level chunks */
    tt::TryBuf extra_buf;
    for (const auto &ec : file_extra_) {
        ok = append_u32(extra_buf, ec.fcc) &&
             append_u32(extra_buf, (DWORD)ec.data.size()) &&
             append_bytes(extra_buf, ec.data.data(), ec.data.size()) &&
             (!(ec.data.size() & 1) || append_u8(extra_buf, 0));
        if (!ok) return AVIERR_MEMORY_;
    }

    /* Gather all sample chunks ordered by write_seq */
    struct ChunkRef {
        uint64_t seq;
        int      out_sidx;
        size_t   orig_sidx;
        size_t   cidx;
    };
    size_t total_chunks = 0;
    for (size_t sidx : active_map) {
        if (!tt::checked_add(total_chunks, streams_[sidx].chunks.size(), &total_chunks))
            return AVIERR_MEMORY_;
    }
    std::vector<ChunkRef> order;
    if (total_chunks && !tt::try_vec_grow(order, total_chunks)) return AVIERR_MEMORY_;
    for (size_t oi = 0; oi < active_map.size(); oi++) {
        size_t sidx = active_map[oi];
        for (size_t ci = 0; ci < streams_[sidx].chunks.size(); ci++) {
            order.push_back({ streams_[sidx].chunks[ci].write_seq, (int)oi, sidx, ci });
        }
    }
    std::sort(order.begin(), order.end(), [](const ChunkRef &a, const ChunkRef &b) {
        return a.seq < b.seq;
    });

    /* Pre-calculate exact movi & total RIFF sizes (check 32-bit RIFF limit) */
    uint64_t movi_size = 4; /* 'movi' FourCC */
    for (const auto &r : order) {
        uint32_t sz = streams_[r.orig_sidx].chunks[r.cidx].size;
        movi_size += 8ULL + (uint64_t)sz + ((uint64_t)sz & 1ULL);
    }
    uint64_t idx1_size = (uint64_t)order.size() * 16ULL;
    uint64_t total_riff_payload = 4ULL /* 'AVI ' */
        + 8ULL + (uint64_t)hdrl.size() + ((uint64_t)hdrl.size() & 1ULL)
        + (uint64_t)extra_buf.size()
        + 8ULL + movi_size
        + 8ULL + idx1_size;
    if (hdrl.size() > UINT32_MAX || movi_size > UINT32_MAX || idx1_size > UINT32_MAX || total_riff_payload > UINT32_MAX)
        return AVIERR_FILEWRITE_;

    tt::TryBuf idx1_buf;
    size_t idx1_bytes = 0;
    if (!tt::checked_mul(order.size(), (size_t)16u, &idx1_bytes) ||
        (idx1_bytes && !idx1_buf.reserve(idx1_bytes)))
        return AVIERR_MEMORY_;
    std::vector<uint64_t> new_offsets;
    if (update_offsets && !order.empty()) {
        if (!tt::try_vec_grow(new_offsets, order.size())) return AVIERR_MEMORY_;
        new_offsets.resize(order.size(), 0);
    }

    /* Write header & movi directly to out_fd */
    if (!reserve_space(out_fd, 8 + total_riff_payload)) return AVIERR_FILEWRITE_;
    uint64_t wpos = 0;
    uint8_t top[12];
    wr_le32(top + 0, FCC_RIFF);
    wr_le32(top + 4, (DWORD)total_riff_payload);
    wr_le32(top + 8, FCC_AVI);
    if (!tt_pwrite_all(out_fd, top, 12, wpos)) return AVIERR_FILEWRITE_;
    wpos += 12;

    uint8_t lh[8];
    wr_le32(lh + 0, FCC_LIST);
    wr_le32(lh + 4, (DWORD)hdrl.size());
    if (!tt_pwrite_all(out_fd, lh, 8, wpos)) return AVIERR_FILEWRITE_;
    wpos += 8;
    if (!tt_pwrite_all(out_fd, hdrl.data(), hdrl.size(), wpos)) return AVIERR_FILEWRITE_;
    wpos += hdrl.size();
    if (hdrl.size() & 1) {
        uint8_t z = 0;
        if (!tt_pwrite_all(out_fd, &z, 1, wpos)) return AVIERR_FILEWRITE_;
        wpos += 1;
    }

    if (!extra_buf.empty()) {
        if (!tt_pwrite_all(out_fd, extra_buf.data(), extra_buf.size(), wpos)) return AVIERR_FILEWRITE_;
        wpos += extra_buf.size();
    }

    uint8_t mh[12];
    wr_le32(mh + 0, FCC_LIST);
    wr_le32(mh + 4, (DWORD)movi_size);
    wr_le32(mh + 8, FCC_MOVI);
    if (!tt_pwrite_all(out_fd, mh, 12, wpos)) return AVIERR_FILEWRITE_;
    uint64_t movi_fourcc_pos = wpos + 8;
    wpos += 12;

    for (size_t k = 0; k < order.size(); k++) {
        const auto &r = order[k];
        const StreamData &s = streams_[r.orig_sidx];
        const SampleChunk &c = s.chunks[r.cidx];
        DWORD ckid = c.ckid;
        if (ckid == 0 || (int)r.orig_sidx != r.out_sidx) {
            if (s.info.fccType == STREAMTYPE_AUDIO) {
                ckid = make_avi_ckid(r.out_sidx, 'w', 'b');
            } else if (s.info.fccType == STREAMTYPE_VIDEO) {
                bool uncompressed = true;
                if (s.format.size() >= sizeof(BITMAPINFOHEADER_)) {
                    BITMAPINFOHEADER_ bih;
                    memcpy(&bih, s.format.data(), sizeof bih);
                    uncompressed = (bih.biCompression == BI_RGB_);
                }
                ckid = make_avi_ckid(r.out_sidx, 'd', uncompressed ? 'b' : 'c');
            } else {
                ckid = make_avi_ckid(r.out_sidx, 'd', 'c');
            }
        }

        uint32_t rel_off = (uint32_t)(wpos - movi_fourcc_pos);
        uint8_t ch[8];
        wr_le32(ch + 0, ckid);
        wr_le32(ch + 4, c.size);
        if (!tt_pwrite_all(out_fd, ch, 8, wpos)) return AVIERR_FILEWRITE_;
        wpos += 8;

        if (update_offsets) new_offsets[k] = wpos;
        if (c.size > 0) {
            if (!c.from_file) {
                if (c.mem_data.size() < c.size) return AVIERR_INTERNAL_;
                if (!tt_pwrite_all(out_fd, c.mem_data.data(), c.size, wpos)) return AVIERR_FILEWRITE_;
            } else {
                if (!copy_fd_range(fd_, c.file_offset, out_fd, wpos, c.size)) return AVIERR_FILEREAD_;
            }
            wpos += c.size;
            if (c.size & 1) {
                uint8_t z = 0;
                if (!tt_pwrite_all(out_fd, &z, 1, wpos)) return AVIERR_FILEWRITE_;
                wpos += 1;
            }
        }

        append_u32(idx1_buf, ckid);
        append_u32(idx1_buf, c.flags);
        append_u32(idx1_buf, rel_off);
        append_u32(idx1_buf, c.size);
    }

    uint8_t ih[8];
    wr_le32(ih + 0, FCC_IDX1);
    wr_le32(ih + 4, (DWORD)idx1_buf.size());
    if (!tt_pwrite_all(out_fd, ih, 8, wpos)) return AVIERR_FILEWRITE_;
    wpos += 8;
    if (!idx1_buf.empty()) {
        if (!tt_pwrite_all(out_fd, idx1_buf.data(), idx1_buf.size(), wpos)) return AVIERR_FILEWRITE_;
        wpos += idx1_buf.size();
    }

    if (tt_ftruncate_eintr(out_fd, (off_t)wpos) != 0) return AVIERR_FILEWRITE_;
    if (update_offsets) {
        for (size_t k = 0; k < order.size(); k++) {
            const auto &r = order[k];
            SampleChunk &c = streams_[r.orig_sidx].chunks[r.cidx];
            c.file_offset = new_offsets[k];
            if (!c.from_file) {
                c.mem_data.clear();
                c.from_file = true;
            }
        }
        file_size_ = wpos;
    }
    if (out_fd == fd_) {
        file_size_ = wpos;
        dirty_ = false;
    }
    return AVIERR_OK_;
}

HRESULT AviFileImpl::flush_wav_locked(int out_fd, bool update_offsets)
{
    StreamData *audio = nullptr;
    for (auto &s : streams_) {
        if (!s.deleted && s.info.fccType == STREAMTYPE_AUDIO && s.has_format) {
            audio = &s;
            break;
        }
    }
    if (!audio) {
        if (tt_ftruncate_eintr(out_fd, 0) != 0) return AVIERR_FILEWRITE_;
        if (out_fd == fd_) {
            file_size_ = 0;
            dirty_ = false;
        }
        return AVIERR_OK_;
    }

    if (out_fd == fd_) {
        HRESULT mhr = materialize_chunks_locked();
        if (mhr != AVIERR_OK_) return mhr;
    }

    uint64_t fmt_padded = (uint64_t)audio->format.size() + ((uint64_t)audio->format.size() & 1ULL);
    uint64_t data_bytes = audio->total_bytes;
    uint64_t data_padded = data_bytes + (data_bytes & 1ULL);
    uint64_t riff_payload = 4ULL + 8ULL + fmt_padded + 8ULL + data_padded;
    if (audio->format.size() > UINT32_MAX || data_bytes > UINT32_MAX || riff_payload > UINT32_MAX)
        return AVIERR_FILEWRITE_;

    std::vector<uint64_t> new_offsets;
    if (update_offsets && !audio->chunks.empty()) {
        if (!tt::try_vec_grow(new_offsets, audio->chunks.size())) return AVIERR_MEMORY_;
        new_offsets.resize(audio->chunks.size(), 0);
    }

    if (!reserve_space(out_fd, 8 + riff_payload)) return AVIERR_FILEWRITE_;
    uint64_t wpos = 0;
    uint8_t top[12];
    wr_le32(top + 0, FCC_RIFF);
    wr_le32(top + 4, (DWORD)riff_payload);
    wr_le32(top + 8, FCC_WAVE);
    if (!tt_pwrite_all(out_fd, top, 12, wpos)) return AVIERR_FILEWRITE_;
    wpos += 12;

    uint8_t fh[8];
    wr_le32(fh + 0, FCC_FMT);
    wr_le32(fh + 4, (DWORD)audio->format.size());
    if (!tt_pwrite_all(out_fd, fh, 8, wpos)) return AVIERR_FILEWRITE_;
    wpos += 8;
    if (!tt_pwrite_all(out_fd, audio->format.data(), audio->format.size(), wpos)) return AVIERR_FILEWRITE_;
    wpos += audio->format.size();
    if (audio->format.size() & 1) {
        uint8_t z = 0;
        if (!tt_pwrite_all(out_fd, &z, 1, wpos)) return AVIERR_FILEWRITE_;
        wpos += 1;
    }

    uint8_t dh[8];
    wr_le32(dh + 0, FCC_DATA);
    wr_le32(dh + 4, (DWORD)data_bytes);
    if (!tt_pwrite_all(out_fd, dh, 8, wpos)) return AVIERR_FILEWRITE_;
    wpos += 8;

    for (size_t k = 0; k < audio->chunks.size(); k++) {
        const auto &c = audio->chunks[k];
        if (update_offsets) new_offsets[k] = wpos;
        if (c.size == 0) continue;
        if (!c.from_file) {
            if (!tt_pwrite_all(out_fd, c.mem_data.data(), c.size, wpos)) return AVIERR_FILEWRITE_;
        } else {
            if (!copy_fd_range(fd_, c.file_offset, out_fd, wpos, c.size)) return AVIERR_FILEREAD_;
        }
        wpos += c.size;
    }
    if (data_bytes & 1) {
        uint8_t z = 0;
        if (!tt_pwrite_all(out_fd, &z, 1, wpos)) return AVIERR_FILEWRITE_;
        wpos += 1;
    }

    if (tt_ftruncate_eintr(out_fd, (off_t)wpos) != 0) return AVIERR_FILEWRITE_;
    if (update_offsets) {
        for (size_t k = 0; k < audio->chunks.size(); k++) {
            auto &c = audio->chunks[k];
            c.file_offset = new_offsets[k];
            if (!c.from_file) {
                c.mem_data.clear();
                c.from_file = true;
            }
        }
        file_size_ = wpos;
    }
    if (out_fd == fd_) {
        file_size_ = wpos;
        dirty_ = false;
    }
    return AVIERR_OK_;
}

HRESULT AviFileImpl::flush_locked()
{
    if (!writable_ || fd_ < 0) return AVIERR_READONLY_;
    return is_wav_ ? flush_wav_locked(fd_, true) : flush_avi_locked(fd_, true);
}

HRESULT WINAPI AviFileImpl::Info(AVIFILEINFOW_ *pfi, LONG lSize)
{
    if (!pfi || !tt_mem_writable(pfi, sizeof(AVIFILEINFOW_))) return AVIERR_BADPARAM_;
    if (lSize < 0) return AVIERR_BADSIZE_;
    if ((size_t)lSize < sizeof(AVIFILEINFOW_)) return AVIERR_BUFFERTOOSMALL_;
    AVIFILEINFOW_ out{};
    {
        tt::SysvScopedLock lk(mutex_);
        recompute_file_info_locked();
        out = file_info_;
    }
    if (!tt_poke_copy(pfi, &out, sizeof(AVIFILEINFOW_))) return AVIERR_BADPARAM_;
    return AVIERR_OK_;
}

HRESULT WINAPI AviFileImpl::GetStream(IAVIStream_ **ppStream, DWORD fccType, LONG lParam)
{
    if (!ppStream || !tt::com_clear(ppStream)) return AVIERR_BADPARAM_;
    if (lParam < 0) return AVIERR_NODATA_;

    AviStreamImpl *st = nullptr;
    {
        tt::SysvScopedLock lk(mutex_);
        LONG seen = 0;
        for (size_t i = 0; i < streams_.size() && !st; i++) {
            if (streams_[i].deleted) continue;
            if (fccType != STREAMTYPE_ANY && streams_[i].info.fccType != fccType) continue;
            if (seen++ != lParam) continue;
            if (!streams_[i].stream_obj) {
                streams_[i].stream_obj = new (std::nothrow) AviStreamImpl(this, i);
                if (!streams_[i].stream_obj) return AVIERR_MEMORY_;
            }
            st = streams_[i].stream_obj;
        }
    }
    if (!st) return AVIERR_NODATA_;
    /* AddRef outside mutex_ (reaches outer_->AddRef when aggregated); st cannot be freed before ~AviFileImpl. */
    st->AddRef();
    if (tt::com_publish_owned(ppStream, static_cast<IAVIStream_ *>(st), st) < 0) return AVIERR_BADPARAM_;
    return AVIERR_OK_;
}

HRESULT WINAPI AviFileImpl::CreateStream(IAVIStream_ **ppStream, AVISTREAMINFOW_ *psi)
{
    if (!ppStream || !psi) return AVIERR_BADPARAM_;
    AVISTREAMINFOW_ in_info{};
    if (!tt_peek_copy(&in_info, psi, sizeof in_info)) return AVIERR_BADPARAM_;
    if (!ppStream || !tt::com_clear(ppStream)) return AVIERR_BADPARAM_;

    AviStreamImpl *st;
    {
        tt::SysvScopedLock lk(mutex_);
        if (!writable_) return AVIERR_READONLY_;
        if (streams_.size() >= AVI_RIFF_MAX_STREAMS) return AVIERR_MEMORY_;
        if (is_wav_ && in_info.fccType != STREAMTYPE_AUDIO) return AVIERR_UNSUPPORTED_;

        StreamData sd{};
        sd.info = in_info;
        sd.info.szName[63] = 0;
        sd.info.dwLength = 0;
        sd.info.dwCaps = AVIFILECAPS_CANREAD_ | AVIFILECAPS_CANWRITE_;
        if (sd.info.dwScale == 0) sd.info.dwScale = 1;
        if (sd.info.dwRate == 0)  sd.info.dwRate  = 1;

        if (!tt::try_vec_grow(streams_, streams_.size() + 1u)) return AVIERR_MEMORY_;
        size_t idx = streams_.size();
        streams_.push_back(std::move(sd));
        dirty_ = true;
        recompute_file_info_locked();

        st = new (std::nothrow) AviStreamImpl(this, idx);
        if (!st) {
            streams_.pop_back();
            return AVIERR_MEMORY_;
        }
        streams_[idx].stream_obj = st;
    }
    st->AddRef();
    if (tt::com_publish_owned(ppStream, static_cast<IAVIStream_ *>(st), st) < 0) return AVIERR_BADPARAM_;
    return AVIERR_OK_;
}

HRESULT WINAPI AviFileImpl::WriteData(DWORD ckid, void *lpData, LONG cbData)
{
    if (cbData < 0 || (cbData > 0 && !lpData)) return AVIERR_BADPARAM_;
    AviBuf data;
    if (cbData > 0) {
        if (!tt_mem_readable(lpData, (size_t)cbData)) return AVIERR_BADPARAM_;
        if (!data.copy_from(lpData, (size_t)cbData)) return AVIERR_MEMORY_;
    }

    tt::SysvScopedLock lk(mutex_);
    if (!writable_) return AVIERR_READONLY_;

    for (auto &ec : file_extra_) {
        if (ec.fcc == ckid) {
            ec.data = std::move(data);
            dirty_ = true;
            return AVIERR_OK_;
        }
    }
    if (!tt::try_vec_grow(file_extra_, file_extra_.size() + 1u)) return AVIERR_MEMORY_;
    ExtraChunk ec;
    ec.fcc = ckid;
    ec.data = std::move(data);
    file_extra_.push_back(std::move(ec));
    dirty_ = true;
    return AVIERR_OK_;
}

HRESULT WINAPI AviFileImpl::ReadData(DWORD ckid, void *lpData, LONG *lpcbData)
{
    if (!lpcbData || !tt_mem_writable(lpcbData, sizeof(*lpcbData))) return AVIERR_BADPARAM_;
    LONG cap = 0;
    if (!tt_peek_copy(&cap, lpcbData, sizeof cap)) return AVIERR_BADPARAM_;

    bool found = false;
    bool oom = false;
    LONG need = 0;
    AviBuf out;
    {
        tt::SysvScopedLock lk(mutex_);
        for (const auto &ec : file_extra_) {
            if (ec.fcc == ckid) {
                found = true;
                if (ec.data.size() > (size_t)INT32_MAX) { oom = true; break; }
                need = (LONG)ec.data.size();
                if (lpData && cap >= need && need > 0) {
                    if (!out.copy_from(ec.data.data(), (size_t)need)) oom = true;
                }
                break;
            }
        }
    }
    if (oom) return AVIERR_MEMORY_;
    if (!found) {
        LONG zero = 0;
        return tt_poke_copy(lpcbData, &zero, sizeof zero) ? AVIERR_NODATA_ : AVIERR_BADPARAM_;
    }
    if (!lpData) {
        return tt_poke_copy(lpcbData, &need, sizeof need) ? AVIERR_OK_ : AVIERR_BADPARAM_;
    }
    if (cap < need) {
        return tt_poke_copy(lpcbData, &need, sizeof need) ? AVIERR_BUFFERTOOSMALL_ : AVIERR_BADPARAM_;
    }
    if (need > 0) {
        if (!tt_mem_writable(lpData, (size_t)need) || !tt_poke_copy(lpData, out.data(), (size_t)need))
            return AVIERR_BADPARAM_;
    }
    if (!tt_poke_copy(lpcbData, &need, sizeof need)) return AVIERR_BADPARAM_;
    return AVIERR_OK_;
}

HRESULT WINAPI AviFileImpl::EndRecord()
{
    tt::SysvScopedLock lk(mutex_);
    if (!writable_) return AVIERR_READONLY_;
    dirty_ = true;
    return AVIERR_OK_;
}

HRESULT WINAPI AviFileImpl::DeleteStream(DWORD fccType, LONG lParam)
{
    if (lParam < 0) return AVIERR_BADPARAM_;
    tt::SysvScopedLock lk(mutex_);
    if (!writable_) return AVIERR_READONLY_;

    LONG seen = 0;
    for (auto &s : streams_) {
        if (s.deleted) continue;
        if (fccType != STREAMTYPE_ANY && s.info.fccType != fccType) continue;
        if (seen == lParam) {
            s.deleted = true;
            s.chunks.clear();
            dirty_ = true;
            recompute_file_info_locked();
            return AVIERR_OK_;
        }
        seen++;
    }
    return AVIERR_NODATA_;
}

/* ================================================================== AviStreamImpl methods */

AviStreamImpl::AviStreamImpl(AviFileImpl *file, size_t idx) : file_(file), stream_idx_(idx)
{
}

AviStreamImpl::~AviStreamImpl()
{
}

HRESULT WINAPI AviStreamImpl::QueryInterface(const GUID &iid, void **out)
{
    if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
    if (g == IID_IUnknown || g == IID_IAVIStream_) {
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<IAVIStream_ *>(this), static_cast<IAVIStream_ *>(this));
    }
    if (g == IID_IAVIStreaming_) {
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<IAVIStreaming_ *>(&streaming_), static_cast<IAVIStream_ *>(this));
    }
    return E_NOINTERFACE;
}

/* Active stream holds a single ref on parent AviFileImpl (0->1 acquires, 1->0 releases),
 * matching Windows / Wine avifil32/tests/api.c:461-464 without locks or 0<->1 races. */
ULONG WINAPI AviStreamImpl::AddRef()
{
    uint32_t cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
    for (;;) {
        if (cur == 0) {
            /* Acquire parent ref before publishing 0->1; drop speculative ref if CAS loses. */
            file_->AddRef();
            if (__atomic_compare_exchange_n(&refs_, &cur, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return 1;
            file_->Release();
            continue;
        }
        if (cur >= 0x7FFFFFFFu) return cur;
        if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return cur + 1u;
    }
}

ULONG WINAPI AviStreamImpl::Release()
{
    uint32_t cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
    for (;;) {
        if (cur == 0) return (ULONG)-1;
        if (__atomic_compare_exchange_n(&refs_, &cur, cur - 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            if (cur == 1u) file_->Release(); /* 1->0: may delete this; touch no members after */
            return cur - 1u;
        }
    }
}

HRESULT WINAPI AviStreamImpl::Create(LONG_PTR lParam1, LONG_PTR lParam2)
{
    (void)lParam1; (void)lParam2;
    return AVIERR_UNSUPPORTED_;
}

HRESULT WINAPI AviStreamImpl::Info(AVISTREAMINFOW_ *psi, LONG lSize)
{
    if (!psi || !tt_mem_writable(psi, sizeof(AVISTREAMINFOW_))) return AVIERR_BADPARAM_;
    if (lSize < 0) return AVIERR_BADSIZE_;
    if ((size_t)lSize < sizeof(AVISTREAMINFOW_)) return AVIERR_BUFFERTOOSMALL_;
    AVISTREAMINFOW_ out{};
    {
        tt::SysvScopedLock lk(file_->mutex_);
        if (detached_ || stream_idx_ >= file_->streams_.size() || file_->streams_[stream_idx_].deleted)
            return AVIERR_BADHANDLE_;
        out = file_->streams_[stream_idx_].info;
    }
    if (!tt_poke_copy(psi, &out, sizeof(AVISTREAMINFOW_))) return AVIERR_BADPARAM_;
    return AVIERR_OK_;
}

LONG WINAPI AviStreamImpl::FindSample(LONG lPos, LONG lFlags)
{
    tt::SysvScopedLock lk(file_->mutex_);
    if (detached_ || stream_idx_ >= file_->streams_.size() || file_->streams_[stream_idx_].deleted)
        return -1;
    const StreamData &s = file_->streams_[stream_idx_];
    if (s.info.dwLength == 0) return -1;

    int64_t start = (int64_t)s.info.dwStart;
    int64_t end   = start + (int64_t)s.info.dwLength; /* exclusive */

    LONG dir  = lFlags & FIND_DIR_;
    LONG type = lFlags & FIND_TYPE_;
    LONG ret  = lFlags & FIND_RET_;

    if (dir & FIND_FROM_START_) lPos = (LONG)start;

    int64_t pos = (int64_t)lPos;
    if (dir & FIND_NEXT_) {
        if (pos < start) pos = start;
        if (pos >= end) return -1;
    } else {
        /* Default direction is FIND_PREV */
        if (pos >= end) pos = end - 1;
        if (pos < start) return -1;
    }

    if (type == FIND_FORMAT_) {
        if (dir & FIND_NEXT_) return pos == start ? (LONG)start : -1;
        return (LONG)start;
    }

    /* Fixed-size sample streams (e.g. PCM audio): every sample is a keyframe / non-empty */
    if (s.info.dwSampleSize > 0) {
        if (ret == FIND_LENGTH_) return 1;
        if (ret == FIND_SIZE_) return (LONG)s.info.dwSampleSize;
        if (ret == FIND_INDEX_) return (LONG)(pos - start);
        return (LONG)pos;
    }

    /* Variable-size chunk stream (video / VBR audio) */
    auto matches = [&](size_t idx) -> bool {
        if (idx >= s.chunks.size()) return false;
        if (type == FIND_KEY_) return (s.chunks[idx].flags & AVIIF_KEYFRAME_) != 0;
        if (type == FIND_ANY_) return s.chunks[idx].size > 0;
        return true;
    };

    int64_t idx = pos - start;
    if (idx < 0 || (uint64_t)idx >= s.chunks.size()) return -1;

    int64_t found = -1;
    if (dir & FIND_NEXT_) {
        for (int64_t i = idx; (uint64_t)i < s.chunks.size(); i++) {
            if (matches((size_t)i)) { found = i; break; }
        }
    } else {
        for (int64_t i = idx; i >= 0; i--) {
            if (matches((size_t)i)) { found = i; break; }
        }
    }
    if (found < 0) return -1;

    switch (ret) {
    case FIND_LENGTH_: return 1;
    case FIND_SIZE_:   return (LONG)s.chunks[(size_t)found].size;
    case FIND_OFFSET_: return (LONG)s.chunks[(size_t)found].file_offset;
    case FIND_INDEX_:  return (LONG)found;
    case FIND_POS_:
    default:           return (LONG)(start + found);
    }
}

HRESULT WINAPI AviStreamImpl::ReadFormat(LONG lPos, void *lpFormat, LONG *lpcbFormat)
{
    (void)lPos;
    if (!lpcbFormat || !tt_mem_writable(lpcbFormat, sizeof(*lpcbFormat))) return AVIERR_BADPARAM_;
    LONG cap = 0;
    if (!tt_peek_copy(&cap, lpcbFormat, sizeof cap)) return AVIERR_BADPARAM_;

    bool has_fmt = false;
    LONG need = 0;
    AviBuf out;
    bool oom = false;
    {
        tt::SysvScopedLock lk(file_->mutex_);
        if (detached_ || stream_idx_ >= file_->streams_.size() || file_->streams_[stream_idx_].deleted)
            return AVIERR_BADHANDLE_;
        const StreamData &s = file_->streams_[stream_idx_];
        has_fmt = s.has_format;
        if (has_fmt) {
            if (s.format.size() > (size_t)INT32_MAX) oom = true;
            else {
                need = (LONG)s.format.size();
                if (lpFormat && cap > 0 && need > 0) {
                    size_t ncopy = (size_t)(cap < need ? cap : need);
                    if (!out.copy_from(s.format.data(), ncopy)) oom = true;
                }
            }
        }
    }
    if (oom) return AVIERR_MEMORY_;
    if (!has_fmt) {
        LONG zero = 0;
        return tt_poke_copy(lpcbFormat, &zero, sizeof zero) ? AVIERR_NODATA_ : AVIERR_BADPARAM_;
    }
    if (!lpFormat) {
        return tt_poke_copy(lpcbFormat, &need, sizeof need) ? AVIERR_OK_ : AVIERR_BADPARAM_;
    }
    if (!out.empty()) {
        if (!tt_mem_writable(lpFormat, out.size()) || !tt_poke_copy(lpFormat, out.data(), out.size()))
            return AVIERR_BADPARAM_;
    }
    if (!tt_poke_copy(lpcbFormat, &need, sizeof need)) return AVIERR_BADPARAM_;
    return (cap < need) ? AVIERR_BUFFERTOOSMALL_ : AVIERR_OK_;
}

HRESULT WINAPI AviStreamImpl::SetFormat(LONG lPos, void *lpFormat, LONG cbFormat)
{
    (void)lPos;
    if (!lpFormat || cbFormat <= 0) return AVIERR_BADPARAM_;
    if (!tt_mem_readable(lpFormat, (size_t)cbFormat)) return AVIERR_BADPARAM_;
    AviBuf fmt;
    if (!fmt.copy_from(lpFormat, (size_t)cbFormat)) return AVIERR_MEMORY_;

    tt::SysvScopedLock lk(file_->mutex_);
    if (!file_->writable_) return AVIERR_READONLY_;
    if (detached_ || stream_idx_ >= file_->streams_.size() || file_->streams_[stream_idx_].deleted)
        return AVIERR_BADHANDLE_;
    StreamData &s = file_->streams_[stream_idx_];
    s.format = std::move(fmt);
    s.has_format = true;
    s.info.dwFormatChangeCount++;

    if (s.info.fccType == STREAMTYPE_VIDEO && (size_t)cbFormat >= sizeof(BITMAPINFOHEADER_)) {
        BITMAPINFOHEADER_ bih;
        memcpy(&bih, s.format.data(), sizeof bih);
        if (s.info.rcFrame.right == 0 && bih.biWidth > 0) s.info.rcFrame.right = bih.biWidth;
        if (s.info.rcFrame.bottom == 0 && bih.biHeight != 0 && bih.biHeight != INT32_MIN)
            s.info.rcFrame.bottom = bih.biHeight < 0 ? -bih.biHeight : bih.biHeight;
    } else if (s.info.fccType == STREAMTYPE_AUDIO && (size_t)cbFormat >= 16) {
        WORD tag   = rd_le16(s.format.data() + 0);
        WORD align = rd_le16(s.format.data() + 12);
        if (tag == 1 && align > 0 && s.info.dwSampleSize == 0)
            s.info.dwSampleSize = align;
    }

    file_->dirty_ = true;
    file_->recompute_file_info_locked();
    return AVIERR_OK_;
}

HRESULT WINAPI AviStreamImpl::Read(LONG lStart, LONG lSamples, void *lpBuffer, LONG cbBuffer, LONG *plBytes, LONG *plSamples)
{
    if ((plBytes && !tt_mem_writable(plBytes, sizeof(*plBytes))) ||
        (plSamples && !tt_mem_writable(plSamples, sizeof(*plSamples))))
        return AVIERR_BADPARAM_;
    if (lpBuffer && cbBuffer < 0) {
        if (plBytes) *plBytes = 0;
        if (plSamples) *plSamples = 0;
        return AVIERR_BADSIZE_;
    }

    HRESULT hr = AVIERR_OK_;
    LONG out_bytes = 0, out_samples = 0;
    bool write_counts = false;
    std::unique_ptr<uint8_t[]> buf;
    size_t buf_len = 0;
    struct FileExtent { uint64_t off; size_t len; };
    struct ScopedFd { int fd = -1; ~ScopedFd() { if (fd >= 0) close(fd); } };
    FileExtent single_ext{};
    std::unique_ptr<FileExtent[]> multi_exts;
    size_t n_exts = 0;
    size_t stream_total = 0;
    ScopedFd stream_fd;
    {
        tt::SysvScopedLock lk(file_->mutex_);
        if (detached_ || stream_idx_ >= file_->streams_.size() || file_->streams_[stream_idx_].deleted) {
            write_counts = true;
            hr = AVIERR_BADHANDLE_;
        } else {
            const StreamData &s = file_->streams_[stream_idx_];
            int64_t start = (int64_t)s.info.dwStart;
            int64_t end   = start + (int64_t)s.info.dwLength;
            if ((int64_t)lStart < start) {
                hr = AVIERR_BADPARAM_;
            } else if ((int64_t)lStart >= end) {
                write_counts = true;
                hr = lpBuffer ? AVIERR_FILEREAD_ : AVIERR_ERROR_;
            } else {
                write_counts = true;
                uint64_t rel_sample = (uint64_t)((int64_t)lStart - start);
                uint64_t avail_samples = (uint64_t)(end - (int64_t)lStart);

                if (s.info.dwSampleSize == 0) {
                    /* Variable-size chunk stream: 1 chunk = 1 sample */
                    if (rel_sample >= s.chunks.size()) {
                        hr = AVIERR_FILEREAD_;
                    } else if (lSamples == 0) {
                        hr = AVIERR_OK_;
                    } else if (lSamples < 0 && lSamples != AVISTREAMREAD_CONVENIENT_) {
                        hr = AVIERR_BADPARAM_;
                    } else {
                        const SampleChunk &c = s.chunks[(size_t)rel_sample];
                        if (c.size > (DWORD)INT32_MAX) {
                            hr = AVIERR_MEMORY_;
                        } else if (!lpBuffer) {
                            out_bytes = (LONG)c.size;
                            out_samples = 1;
                            hr = AVIERR_OK_;
                        } else if ((uint32_t)cbBuffer < c.size) {
                            out_bytes = (LONG)c.size;
                            hr = AVIERR_BUFFERTOOSMALL_;
                        } else {
                            if (c.size > 0) {
                                if (c.from_file) {
                                    int dup_fd = (file_->fd_ >= 0) ? fcntl(file_->fd_, F_DUPFD_CLOEXEC, 0) : -1;
                                    if (dup_fd < 0) {
                                        hr = AVIERR_FILEREAD_;
                                    } else {
                                        single_ext = { c.file_offset, c.size };
                                        n_exts = 1;
                                        stream_total = c.size;
                                        stream_fd.fd = dup_fd;
                                    }
                                } else {
                                    buf.reset(new (std::nothrow) uint8_t[c.size]);
                                    if (!buf) {
                                        hr = AVIERR_MEMORY_;
                                    } else if (c.mem_data.size() < c.size) {
                                        hr = AVIERR_INTERNAL_;
                                    } else {
                                        buf_len = c.size;
                                        memcpy(buf.get(), c.mem_data.data(), c.size);
                                    }
                                }
                            }
                            if (hr == AVIERR_OK_) {
                                out_bytes = (LONG)c.size;
                                out_samples = 1;
                            }
                        }
                    }
                } else {
                    /* Fixed-size sample stream (e.g. PCM audio) */
                    uint64_t ss = (uint64_t)s.info.dwSampleSize;
                    if (rel_sample > UINT64_MAX / ss) {
                        hr = AVIERR_NODATA_;
                    } else {
                        uint64_t req_samples = 0;
                        if (lSamples == AVISTREAMREAD_CONVENIENT_) {
                            if (!lpBuffer) req_samples = std::min<uint64_t>(avail_samples, 65536ULL / ss ? 65536ULL / ss : 1ULL);
                            else req_samples = std::min<uint64_t>(avail_samples, (uint64_t)cbBuffer / ss);
                        } else if (lSamples < 0) {
                            hr = AVIERR_BADPARAM_;
                        } else {
                            req_samples = std::min<uint64_t>((uint64_t)lSamples, avail_samples);
                        }

                        if (hr == AVIERR_OK_ && req_samples > 0) {
                            if (lpBuffer) {
                                uint64_t fit = (uint64_t)cbBuffer / ss;
                                if (fit == 0) {
                                    out_bytes = (LONG)ss;
                                    hr = AVIERR_BUFFERTOOSMALL_;
                                } else if (req_samples > fit) {
                                    req_samples = fit;
                                }
                            }
                            if (hr == AVIERR_OK_) {
                                if (req_samples > (uint64_t)INT32_MAX / ss)
                                    req_samples = (uint64_t)INT32_MAX / ss;
                                uint64_t want_bytes = req_samples * ss;
                                if (!lpBuffer) {
                                    out_bytes = (LONG)want_bytes;
                                    out_samples = (LONG)req_samples;
                                } else {
                                    uint64_t target_byte = rel_sample * ss;
                                    bool all_file = true;
                                    size_t n_touch = 0;
                                    uint64_t cur_byte = 0, total_avail = 0;
                                    for (const auto &c : s.chunks) {
                                        uint64_t cend = cur_byte + (uint64_t)c.size;
                                        if (cend > target_byte && total_avail < want_bytes) {
                                            uint64_t off_in_chunk = (target_byte > cur_byte) ? (target_byte - cur_byte) : 0;
                                            uint64_t take = std::min<uint64_t>((uint64_t)c.size - off_in_chunk, want_bytes - total_avail);
                                            if (take > 0) {
                                                if (!c.from_file) all_file = false;
                                                n_touch++;
                                                total_avail += take;
                                            }
                                        }
                                        cur_byte = cend;
                                        if (total_avail >= want_bytes) break;
                                    }
                                    uint64_t got_samples = total_avail / ss;
                                    uint64_t emit_bytes = got_samples * ss;
                                    if (all_file && emit_bytes > 0 && n_touch > 0) {
                                        int dup_fd = (file_->fd_ >= 0) ? fcntl(file_->fd_, F_DUPFD_CLOEXEC, 0) : -1;
                                        if (dup_fd < 0) {
                                            hr = AVIERR_FILEREAD_;
                                        } else {
                                            stream_fd.fd = dup_fd;
                                        }
                                        FileExtent *ep = &single_ext;
                                        if (hr == AVIERR_OK_ && n_touch > 1) {
                                            multi_exts.reset(new (std::nothrow) FileExtent[n_touch]);
                                            if (!multi_exts) hr = AVIERR_MEMORY_;
                                            else ep = multi_exts.get();
                                        }
                                        if (hr == AVIERR_OK_) {
                                            cur_byte = 0;
                                            uint64_t rem = emit_bytes;
                                            size_t ei = 0;
                                            for (const auto &c : s.chunks) {
                                                uint64_t cend = cur_byte + (uint64_t)c.size;
                                                if (cend > target_byte && rem > 0) {
                                                    uint64_t off_in_chunk = (target_byte > cur_byte) ? (target_byte - cur_byte) : 0;
                                                    uint64_t take = std::min<uint64_t>((uint64_t)c.size - off_in_chunk, rem);
                                                    if (take > 0) {
                                                        ep[ei++] = { c.file_offset + off_in_chunk, (size_t)take };
                                                        rem -= take;
                                                    }
                                                }
                                                cur_byte = cend;
                                                if (rem == 0) break;
                                            }
                                            n_exts = ei;
                                            stream_total = (size_t)emit_bytes;
                                            out_bytes = (LONG)emit_bytes;
                                            out_samples = (LONG)got_samples;
                                        }
                                    } else if (emit_bytes > 0) {
                                        buf.reset(new (std::nothrow) uint8_t[(size_t)emit_bytes]);
                                        if (!buf) {
                                            hr = AVIERR_MEMORY_;
                                        } else {
                                            cur_byte = 0;
                                            uint64_t copied = 0;
                                            for (const auto &c : s.chunks) {
                                                uint64_t cend = cur_byte + (uint64_t)c.size;
                                                if (cend > target_byte && copied < emit_bytes) {
                                                    uint64_t off_in_chunk = (target_byte > cur_byte) ? (target_byte - cur_byte) : 0;
                                                    uint64_t take = std::min<uint64_t>((uint64_t)c.size - off_in_chunk, emit_bytes - copied);
                                                    if (take > 0) {
                                                        if (c.from_file) {
                                                            if (!tt_pread_all(file_->fd_, buf.get() + copied, (size_t)take, c.file_offset + off_in_chunk)) {
                                                                hr = AVIERR_FILEREAD_;
                                                                break;
                                                            }
                                                        } else {
                                                            if (off_in_chunk + take > c.mem_data.size()) {
                                                                hr = AVIERR_INTERNAL_;
                                                                break;
                                                            }
                                                            memcpy(buf.get() + copied, c.mem_data.data() + off_in_chunk, (size_t)take);
                                                        }
                                                        copied += take;
                                                    }
                                                }
                                                cur_byte = cend;
                                                if (copied >= emit_bytes) break;
                                            }
                                            if (hr == AVIERR_OK_) {
                                                buf_len = (size_t)copied;
                                                out_bytes = (LONG)emit_bytes;
                                                out_samples = (LONG)got_samples;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (hr == AVIERR_OK_ && lpBuffer && stream_total > 0) {
        if (!tt_mem_writable(lpBuffer, stream_total)) {
            if (plBytes) *plBytes = 0;
            if (plSamples) *plSamples = 0;
            return AVIERR_BADPARAM_;
        }
        size_t csz = std::min<size_t>(stream_total, 65536u);
        std::unique_ptr<uint8_t[]> chunk(new (std::nothrow) uint8_t[csz]);
        if (!chunk) {
            hr = AVIERR_MEMORY_;
            out_bytes = 0;
            out_samples = 0;
        } else {
            const FileExtent *exts = (n_exts == 1 && !multi_exts) ? &single_ext : multi_exts.get();
            size_t dst_off = 0;
            for (size_t i = 0; i < n_exts && hr == AVIERR_OK_; i++) {
                uint64_t foff = exts[i].off;
                size_t rem = exts[i].len;
                while (rem > 0) {
                    size_t take = std::min<size_t>(rem, csz);
                    if (!tt_pread_all(stream_fd.fd, chunk.get(), take, foff)) {
                        hr = AVIERR_FILEREAD_;
                        out_bytes = 0;
                        out_samples = 0;
                        break;
                    }
                    if (!tt_poke_copy((uint8_t *)lpBuffer + dst_off, chunk.get(), take)) {
                        if (plBytes) *plBytes = 0;
                        if (plSamples) *plSamples = 0;
                        return AVIERR_BADPARAM_;
                    }
                    foff += take;
                    dst_off += take;
                    rem -= take;
                }
            }
        }
    } else if (hr == AVIERR_OK_ && lpBuffer && buf && buf_len > 0) {
        if (!tt_mem_writable(lpBuffer, buf_len) || !tt_poke_copy(lpBuffer, buf.get(), buf_len)) {
            if (plBytes) *plBytes = 0;
            if (plSamples) *plSamples = 0;
            return AVIERR_BADPARAM_;
        }
    }
    if (write_counts) {
        if (plBytes) *plBytes = out_bytes;
        if (plSamples) *plSamples = out_samples;
    }
    return hr;
}

HRESULT WINAPI AviStreamImpl::Write(LONG lStart, LONG lSamples, void *lpBuffer, LONG cbBuffer, DWORD dwFlags, LONG *plSampWritten, LONG *plBytesWritten)
{
    if ((plSampWritten && !tt_mem_writable(plSampWritten, sizeof(*plSampWritten))) ||
        (plBytesWritten && !tt_mem_writable(plBytesWritten, sizeof(*plBytesWritten))))
        return AVIERR_BADPARAM_;
    if (plSampWritten) *plSampWritten = 0;
    if (plBytesWritten) *plBytesWritten = 0;
    if (cbBuffer < 0 || (cbBuffer > 0 && !lpBuffer)) return AVIERR_BADPARAM_;

    AviBuf data;
    if (cbBuffer > 0) {
        if (!tt_mem_readable(lpBuffer, (size_t)cbBuffer)) return AVIERR_BADPARAM_;
        if (!data.copy_from(lpBuffer, (size_t)cbBuffer)) return AVIERR_MEMORY_;
    }

    LONG samples_written = lSamples;
    {
        tt::SysvScopedLock lk(file_->mutex_);
        if (!file_->writable_) return AVIERR_READONLY_;
        if (detached_ || stream_idx_ >= file_->streams_.size() || file_->streams_[stream_idx_].deleted)
            return AVIERR_BADHANDLE_;
        StreamData &s = file_->streams_[stream_idx_];
        if (!s.has_format) return AVIERR_BADFORMAT_;

        if (s.info.dwSampleSize > 0) {
            if ((uint32_t)cbBuffer % s.info.dwSampleSize != 0) return AVIERR_BADSIZE_;
            samples_written = (LONG)((uint32_t)cbBuffer / s.info.dwSampleSize);
        } else {
            if (samples_written <= 0) samples_written = 1;
        }

        DWORD ckid = 0;
        if (s.info.fccType == STREAMTYPE_AUDIO) {
            ckid = make_avi_ckid((int)stream_idx_, 'w', 'b');
        } else if (s.info.fccType == STREAMTYPE_VIDEO) {
            bool uncompressed = true;
            if (s.format.size() >= sizeof(BITMAPINFOHEADER_)) {
                BITMAPINFOHEADER_ bih;
                memcpy(&bih, s.format.data(), sizeof bih);
                uncompressed = (bih.biCompression == BI_RGB_);
            }
            ckid = make_avi_ckid((int)stream_idx_, 'd', uncompressed ? 'b' : 'c');
        } else {
            ckid = make_avi_ckid((int)stream_idx_, 'd', 'c');
        }

        (void)lStart; /* Sequential append matching Windows AVIFile write semantics */
        SampleChunk sc;
        sc.size = (uint32_t)cbBuffer;
        sc.ckid = ckid;
        sc.flags = dwFlags;
        sc.write_seq = file_->next_write_seq_++;
        sc.from_file = false;
        if (cbBuffer > 0) {
            sc.mem_data = std::move(data);
        }

        if (!tt::try_vec_grow(s.chunks, s.chunks.size() + 1u)) return AVIERR_MEMORY_;
        s.chunks.push_back(std::move(sc));
        s.total_bytes += (uint64_t)cbBuffer;
        if (s.info.dwSampleSize > 0) {
            uint64_t total_s = s.total_bytes / (uint64_t)s.info.dwSampleSize;
            s.info.dwLength = total_s > UINT32_MAX ? UINT32_MAX : (DWORD)total_s;
        } else {
            s.info.dwLength = (DWORD)s.chunks.size();
        }
        if ((DWORD)cbBuffer > s.info.dwSuggestedBufferSize) s.info.dwSuggestedBufferSize = (DWORD)cbBuffer;
        file_->dirty_ = true;
        file_->recompute_file_info_locked();
    }

    if (plSampWritten) *plSampWritten = samples_written;
    if (plBytesWritten) *plBytesWritten = cbBuffer;
    return AVIERR_OK_;
}

HRESULT WINAPI AviStreamImpl::Delete(LONG lStart, LONG lSamples)
{
    (void)lStart; (void)lSamples;
    return AVIERR_UNSUPPORTED_;
}

HRESULT WINAPI AviStreamImpl::ReadData(DWORD fcc, void *lp, LONG *lpcb)
{
    if (!lpcb || !tt_mem_writable(lpcb, sizeof(*lpcb))) return AVIERR_BADPARAM_;
    LONG cap = 0;
    if (!tt_peek_copy(&cap, lpcb, sizeof cap)) return AVIERR_BADPARAM_;

    bool found = false;
    bool oom = false;
    LONG need = 0;
    AviBuf out;
    {
        tt::SysvScopedLock lk(file_->mutex_);
        if (detached_ || stream_idx_ >= file_->streams_.size() || file_->streams_[stream_idx_].deleted)
            return AVIERR_BADHANDLE_;
        const StreamData &s = file_->streams_[stream_idx_];

        const AviBuf *src = nullptr;
        if (fcc == FCC_STRD && !s.strd.empty()) {
            src = &s.strd;
        } else {
            for (const auto &ec : s.extra) {
                if (ec.fcc == fcc) { src = &ec.data; break; }
            }
        }
        if (src) {
            found = true;
            if (src->size() > (size_t)INT32_MAX) oom = true;
            else {
                need = (LONG)src->size();
                if (lp && cap >= need && need > 0) {
                    if (!out.copy_from(src->data(), (size_t)need)) oom = true;
                }
            }
        }
    }
    if (oom) return AVIERR_MEMORY_;
    if (!found) {
        LONG zero = 0;
        return tt_poke_copy(lpcb, &zero, sizeof zero) ? AVIERR_NODATA_ : AVIERR_BADPARAM_;
    }
    if (!lp) {
        return tt_poke_copy(lpcb, &need, sizeof need) ? AVIERR_OK_ : AVIERR_BADPARAM_;
    }
    if (cap < need) {
        return tt_poke_copy(lpcb, &need, sizeof need) ? AVIERR_BUFFERTOOSMALL_ : AVIERR_BADPARAM_;
    }
    if (need > 0) {
        if (!tt_mem_writable(lp, (size_t)need) || !tt_poke_copy(lp, out.data(), (size_t)need))
            return AVIERR_BADPARAM_;
    }
    if (!tt_poke_copy(lpcb, &need, sizeof need)) return AVIERR_BADPARAM_;
    return AVIERR_OK_;
}

HRESULT WINAPI AviStreamImpl::WriteData(DWORD fcc, void *lp, LONG cb)
{
    if (cb < 0 || (cb > 0 && !lp)) return AVIERR_BADPARAM_;
    AviBuf data;
    if (cb > 0) {
        if (!tt_mem_readable(lp, (size_t)cb)) return AVIERR_BADPARAM_;
        if (!data.copy_from(lp, (size_t)cb)) return AVIERR_MEMORY_;
    }

    tt::SysvScopedLock lk(file_->mutex_);
    if (!file_->writable_) return AVIERR_READONLY_;
    if (detached_ || stream_idx_ >= file_->streams_.size() || file_->streams_[stream_idx_].deleted)
        return AVIERR_BADHANDLE_;
    StreamData &s = file_->streams_[stream_idx_];

    if (fcc == FCC_STRD) {
        s.strd = std::move(data);
        file_->dirty_ = true;
        return AVIERR_OK_;
    }
    for (auto &ec : s.extra) {
        if (ec.fcc == fcc) {
            ec.data = std::move(data);
            file_->dirty_ = true;
            return AVIERR_OK_;
        }
    }
    if (!tt::try_vec_grow(s.extra, s.extra.size() + 1u)) return AVIERR_MEMORY_;
    ExtraChunk ec;
    ec.fcc = fcc;
    ec.data = std::move(data);
    s.extra.push_back(std::move(ec));
    file_->dirty_ = true;
    return AVIERR_OK_;
}

HRESULT WINAPI AviStreamImpl::SetInfo(AVISTREAMINFOW_ *lpInfo, LONG cbInfo)
{
    if (cbInfo < (LONG)sizeof(AVISTREAMINFOW_)) return AVIERR_BADSIZE_;
    if (!lpInfo || !tt_mem_readable(lpInfo, sizeof(*lpInfo))) return AVIERR_BADPARAM_;
    AVISTREAMINFOW_ in_info{};
    if (!tt_peek_copy(&in_info, lpInfo, sizeof in_info)) return AVIERR_BADPARAM_;

    tt::SysvScopedLock lk(file_->mutex_);
    if (!file_->writable_) return AVIERR_READONLY_;
    if (detached_ || stream_idx_ >= file_->streams_.size() || file_->streams_[stream_idx_].deleted)
        return AVIERR_BADHANDLE_;
    StreamData &s = file_->streams_[stream_idx_];
    s.info.dwFlags   = in_info.dwFlags;
    s.info.wPriority = in_info.wPriority;
    s.info.wLanguage = in_info.wLanguage;
    s.info.dwScale   = in_info.dwScale;
    s.info.dwRate    = in_info.dwRate;
    s.info.dwStart   = in_info.dwStart;
    s.info.dwQuality = in_info.dwQuality;
    s.info.rcFrame   = in_info.rcFrame;
    copy_wide_fixed(s.info.szName, 64, in_info.szName);
    s.info.dwEditCount++;
    file_->dirty_ = true;
    file_->recompute_file_info_locked();
    return AVIERR_OK_;
}

/* ================================================================== Memory / Clipboard Stream */

class MemoryStreamImpl final : public IAVIStream_ {
    LONG refs_ = 1;
    pthread_mutex_t mutex_ = PTHREAD_MUTEX_INITIALIZER;
    AVISTREAMINFOW_ info_{};
    AviBuf format_;
    AviBuf payload_;

public:
    MemoryStreamImpl(const AVISTREAMINFOW_ &info, AviBuf fmt, AviBuf data)
        : info_(info), format_(std::move(fmt)), payload_(std::move(data))
    {
        __atomic_add_fetch(&g_live_objects, 1, __ATOMIC_RELAXED);
    }
    ~MemoryStreamImpl()
    {
        pthread_mutex_destroy(&mutex_);
        __atomic_sub_fetch(&g_live_objects, 1, __ATOMIC_RELAXED);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IAVIStream_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IAVIStream_ *>(this), static_cast<IAVIStream_ *>(this));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI Create(LONG_PTR, LONG_PTR) override { return AVIERR_UNSUPPORTED_; }
    HRESULT WINAPI Info(AVISTREAMINFOW_ *psi, LONG lSize) override
    {
        if (!psi || !tt_mem_writable(psi, sizeof(AVISTREAMINFOW_))) return AVIERR_BADPARAM_;
        if (lSize < 0) return AVIERR_BADSIZE_;
        if ((size_t)lSize < sizeof(AVISTREAMINFOW_)) return AVIERR_BUFFERTOOSMALL_;
        AVISTREAMINFOW_ out{};
        {
            tt::SysvScopedLock lk(mutex_);
            out = info_;
        }
        if (!tt_poke_copy(psi, &out, sizeof(AVISTREAMINFOW_))) return AVIERR_BADPARAM_;
        return AVIERR_OK_;
    }
    LONG WINAPI FindSample(LONG lPos, LONG lFlags) override
    {
        tt::SysvScopedLock lk(mutex_);
        if (info_.dwLength == 0) return -1;
        int64_t start = (int64_t)info_.dwStart;
        int64_t end = start + (int64_t)info_.dwLength;
        int64_t pos = (lFlags & FIND_FROM_START_) ? start : (int64_t)lPos;
        if (lFlags & FIND_NEXT_) {
            if (pos < start) pos = start;
            if (pos >= end) return -1;
        } else {
            if (pos >= end) pos = end - 1;
            if (pos < start) return -1;
        }
        return (LONG)pos;
    }
    HRESULT WINAPI ReadFormat(LONG, void *lpFormat, LONG *lpcbFormat) override
    {
        if (!lpcbFormat || !tt_mem_writable(lpcbFormat, sizeof(*lpcbFormat))) return AVIERR_BADPARAM_;
        LONG cap = 0;
        if (!tt_peek_copy(&cap, lpcbFormat, sizeof cap)) return AVIERR_BADPARAM_;
        LONG need = 0;
        bool oom = false;
        AviBuf out;
        {
            tt::SysvScopedLock lk(mutex_);
            if (format_.size() > (size_t)INT32_MAX) oom = true;
            else {
                need = (LONG)format_.size();
                if (lpFormat && cap >= need && need > 0) {
                    if (!out.copy_from(format_.data(), (size_t)need)) oom = true;
                }
            }
        }
        if (oom) return AVIERR_MEMORY_;
        if (!lpFormat) return tt_poke_copy(lpcbFormat, &need, sizeof need) ? AVIERR_OK_ : AVIERR_BADPARAM_;
        if (cap < need) return tt_poke_copy(lpcbFormat, &need, sizeof need) ? AVIERR_BUFFERTOOSMALL_ : AVIERR_BADPARAM_;
        if (need > 0) {
            if (!tt_mem_writable(lpFormat, (size_t)need) || !tt_poke_copy(lpFormat, out.data(), (size_t)need))
                return AVIERR_BADPARAM_;
        }
        if (!tt_poke_copy(lpcbFormat, &need, sizeof need)) return AVIERR_BADPARAM_;
        return AVIERR_OK_;
    }
    HRESULT WINAPI SetFormat(LONG, void *, LONG) override { return AVIERR_READONLY_; }
    HRESULT WINAPI Read(LONG lStart, LONG lSamples, void *lpBuffer, LONG cbBuffer, LONG *plBytes, LONG *plSamples) override
    {
        if ((plBytes && !tt_mem_writable(plBytes, sizeof(*plBytes))) ||
            (plSamples && !tt_mem_writable(plSamples, sizeof(*plSamples))))
            return AVIERR_BADPARAM_;
        if (plBytes) *plBytes = 0;
        if (plSamples) *plSamples = 0;
        if (lpBuffer && cbBuffer < 0) return AVIERR_BADSIZE_;
        if (lSamples < 0 && lSamples != AVISTREAMREAD_CONVENIENT_) return AVIERR_BADPARAM_;

        HRESULT hr = AVIERR_OK_;
        LONG out_bytes = 0, out_samples = 0;
        AviBuf buf;
        {
            tt::SysvScopedLock lk(mutex_);
            int64_t start = (int64_t)info_.dwStart;
            int64_t end = start + (int64_t)info_.dwLength;
            if ((int64_t)lStart < start || (int64_t)lStart >= end) {
                hr = AVIERR_FILEREAD_;
            } else if (lSamples == 0) {
                hr = AVIERR_OK_;
            } else if (info_.dwSampleSize == 0) {
                if (payload_.size() > (size_t)INT32_MAX) {
                    hr = AVIERR_MEMORY_;
                } else {
                    LONG sz = (LONG)payload_.size();
                    if (!lpBuffer) {
                        out_bytes = sz;
                        out_samples = 1;
                    } else if (cbBuffer < sz) {
                        out_bytes = sz;
                        hr = AVIERR_BUFFERTOOSMALL_;
                    } else {
                        if (sz > 0 && !buf.copy_from(payload_.data(), (size_t)sz)) hr = AVIERR_MEMORY_;
                        if (hr == AVIERR_OK_) {
                            out_bytes = sz;
                            out_samples = 1;
                        }
                    }
                }
            } else {
                uint64_t ss = info_.dwSampleSize;
                uint64_t rel = (uint64_t)((int64_t)lStart - start);
                if (rel > UINT64_MAX / ss) {
                    hr = AVIERR_NODATA_;
                } else {
                    uint64_t byte_off = rel * ss;
                    if (byte_off >= payload_.size()) {
                        hr = AVIERR_NODATA_;
                    } else {
                        uint64_t avail_by_len = (uint64_t)info_.dwLength - rel;
                        uint64_t avail_by_buf = (payload_.size() - byte_off) / ss;
                        uint64_t avail = std::min(avail_by_len, avail_by_buf);
                        uint64_t req = (lSamples == AVISTREAMREAD_CONVENIENT_) ? avail : std::min<uint64_t>((uint64_t)lSamples, avail);
                        if (req > 0) {
                            if (lpBuffer) {
                                uint64_t fit = (uint64_t)cbBuffer / ss;
                                if (fit == 0) { out_bytes = (LONG)ss; hr = AVIERR_BUFFERTOOSMALL_; }
                                else if (req > fit) req = fit;
                            }
                            if (hr == AVIERR_OK_) {
                                if (req > (uint64_t)INT32_MAX / ss) req = (uint64_t)INT32_MAX / ss;
                                uint64_t bytes = req * ss;
                                if (lpBuffer && bytes > 0 && !buf.copy_from(payload_.data() + byte_off, (size_t)bytes))
                                    hr = AVIERR_MEMORY_;
                                if (hr == AVIERR_OK_) {
                                    out_bytes = (LONG)bytes;
                                    out_samples = (LONG)req;
                                }
                            }
                        }
                    }
                }
            }
        }
        if (hr == AVIERR_OK_ && lpBuffer && !buf.empty()) {
            if (!tt_mem_writable(lpBuffer, buf.size()) || !tt_poke_copy(lpBuffer, buf.data(), buf.size()))
                return AVIERR_BADPARAM_;
        }
        if (plBytes && !tt_poke_copy(plBytes, &out_bytes, sizeof out_bytes)) return AVIERR_BADPARAM_;
        if (plSamples && !tt_poke_copy(plSamples, &out_samples, sizeof out_samples)) return AVIERR_BADPARAM_;
        return hr;
    }
    HRESULT WINAPI Write(LONG, LONG, void *, LONG, DWORD, LONG *, LONG *) override { return AVIERR_READONLY_; }
    HRESULT WINAPI Delete(LONG, LONG) override { return AVIERR_READONLY_; }
    HRESULT WINAPI ReadData(DWORD, void *, LONG *lpcb) override
    {
        if (lpcb) {
            if (!tt_mem_writable(lpcb, sizeof(*lpcb))) return AVIERR_BADPARAM_;
            *lpcb = 0;
        }
        return AVIERR_NODATA_;
    }
    HRESULT WINAPI WriteData(DWORD, void *, LONG) override { return AVIERR_READONLY_; }
    HRESULT WINAPI SetInfo(AVISTREAMINFOW_ *, LONG) override { return AVIERR_READONLY_; }
};

/* ================================================================== TmpFileImpl (AVIMakeFileFromStreams) */

static HRESULT avi_stream_info_guest(IAVIStream_ *pavi, AVISTREAMINFOW_ *out)
{
    auto *si = (AVISTREAMINFOW_ *)tt_heap_alloc(sizeof(AVISTREAMINFOW_), true);
    if (!si) return AVIERR_MEMORY_;
    HRESULT hr;
    {
        tt::UnwindUndo su(si, tt_heap_free);
        tt::AppCall app;
        hr = pavi->Info(si, sizeof *si);
    }
    if (hr == AVIERR_OK_) *out = *si;
    tt_heap_free(si);
    return hr;
}

class TmpFileImpl final : public IAVIFile_ {
    LONG refs_ = 1;
    pthread_mutex_t mutex_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<tt::ComBox<IAVIStream_>> streams_;

public:
    explicit TmpFileImpl(std::vector<tt::ComBox<IAVIStream_>> streams) : streams_(std::move(streams))
    {
        __atomic_add_fetch(&g_live_objects, 1, __ATOMIC_RELAXED);
    }

    ~TmpFileImpl()
    {
        pthread_mutex_destroy(&mutex_);
        __atomic_sub_fetch(&g_live_objects, 1, __ATOMIC_RELAXED);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<TmpFileImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        while (!self->streams_.empty()) {
            tt::ComBox<IAVIStream_> s = std::move(self->streams_.back());
            self->streams_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
        }
        retry.end();
        delete self;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IAVIFile_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IAVIFile_ *>(this), static_cast<IAVIFile_ *>(this));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI Info(AVIFILEINFOW_ *pfi, LONG lSize) override
    {
        if (!pfi || !tt_mem_writable(pfi, sizeof(AVIFILEINFOW_))) return AVIERR_BADPARAM_;
        if (lSize < 0) return AVIERR_BADSIZE_;
        if ((size_t)lSize < sizeof(AVIFILEINFOW_)) return AVIERR_BUFFERTOOSMALL_;
        tt::SelfPin<TmpFileImpl> self_pin(this);

        /* streams_ is immutable after construction until ~TmpFileImpl; iterate off-lock */
        AVIFILEINFOW_ fi{};
        fi.dwCaps = AVIFILECAPS_CANREAD_;
        fi.dwStreams = (DWORD)streams_.size();
        const char *ft = "Composite AVI File";
        copy_ascii_to_wide_fixed(fi.szFileType, 64, ft, strlen(ft));

        bool have_video = false, have_any = false;
        for (const auto &sb : streams_) {
            IAVIStream_ *s = sb.get();
            if (!s) continue;
            AVISTREAMINFOW_ si{};
            if (avi_stream_info_guest(s, &si) == AVIERR_OK_) {
                if (si.dwSuggestedBufferSize > fi.dwSuggestedBufferSize)
                    fi.dwSuggestedBufferSize = si.dwSuggestedBufferSize;
                if (si.fccType == STREAMTYPE_VIDEO && !have_video) {
                    have_video = true;
                    fi.dwScale  = si.dwScale ? si.dwScale : 1;
                    fi.dwRate   = si.dwRate ? si.dwRate : 30;
                    fi.dwLength = si.dwLength;
                    if (si.rcFrame.right > si.rcFrame.left) fi.dwWidth = (DWORD)((uint32_t)si.rcFrame.right - (uint32_t)si.rcFrame.left);
                    if (si.rcFrame.bottom > si.rcFrame.top) fi.dwHeight = (DWORD)((uint32_t)si.rcFrame.bottom - (uint32_t)si.rcFrame.top);
                } else if (!have_any && !have_video) {
                    have_any = true;
                    fi.dwScale  = si.dwScale ? si.dwScale : 1;
                    fi.dwRate   = si.dwRate ? si.dwRate : 1;
                    fi.dwLength = si.dwLength;
                }
            }
        }

        size_t copy = std::min((size_t)lSize, sizeof fi);
        return (copy == 0 || tt_poke_copy_ms(pfi, &fi, copy, nullptr)) ? AVIERR_OK_ : AVIERR_BADPARAM_;
    }

    HRESULT WINAPI __attribute__((noinline)) GetStream(IAVIStream_ **ppStream, DWORD fccType, LONG lParam) override
    {
        if (!ppStream || !tt_poke_zero(ppStream, sizeof(*ppStream))) return AVIERR_BADPARAM_;
        if (lParam < 0) return AVIERR_NODATA_;
        tt::SelfPin<TmpFileImpl> self_pin(this);

        /* streams_ is immutable after construction until ~TmpFileImpl; iterate off-lock */
        LONG seen = 0;
        IAVIStream_ *found = nullptr;
        for (const auto &sb : streams_) {
            IAVIStream_ *s = sb.get();
            if (!s) continue;
            bool match = (fccType == STREAMTYPE_ANY);
            if (!match) {
                AVISTREAMINFOW_ si{};
                if (avi_stream_info_guest(s, &si) == AVIERR_OK_ && si.fccType == fccType) match = true;
            }
            if (match) {
                if (seen == lParam) {
                    if (tt::com_addref_safe(s)) found = s;
                    break;
                }
                seen++;
            }
        }
        if (!found) return AVIERR_NODATA_;
        if (!tt_poke_copy_ms(ppStream, &found, sizeof(found), nullptr)) {
            tt::com_release_safe(found);
            return AVIERR_BADPARAM_;
        }
        return AVIERR_OK_;
    }

    HRESULT WINAPI CreateStream(IAVIStream_ **, AVISTREAMINFOW_ *) override { return AVIERR_READONLY_; }
    HRESULT WINAPI WriteData(DWORD, void *, LONG) override { return AVIERR_READONLY_; }
    HRESULT WINAPI ReadData(DWORD, void *, LONG *lpcb) override
    {
        if (lpcb) {
            if (!tt_mem_writable(lpcb, sizeof(*lpcb))) return AVIERR_BADPARAM_;
            *lpcb = 0;
        }
        return AVIERR_NODATA_;
    }
    HRESULT WINAPI EndRecord() override { return AVIERR_READONLY_; }
    HRESULT WINAPI DeleteStream(DWORD, LONG) override { return AVIERR_READONLY_; }
};

/* ================================================================== Pass-through CompressedStream */

class CompressedStreamImpl final : public IAVIStream_ {
    struct StreamingTearOff : public IAVIStreaming_ {
        CompressedStreamImpl *parent_;
        explicit StreamingTearOff(CompressedStreamImpl *p) : parent_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return parent_->QueryInterface(iid, out); }
        ULONG   WINAPI AddRef() override { return parent_->AddRef(); }
        ULONG   WINAPI Release() override { return parent_->Release(); }
        HRESULT WINAPI Begin(LONG, LONG, LONG) override { return AVIERR_OK_; }
        HRESULT WINAPI End() override { return AVIERR_OK_; }
    };

    struct StreamBox {
        LONG refs = 1;
        IAVIStream_ *stream;
        explicit StreamBox(IAVIStream_ *s) : stream(s) {}
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        void unpin()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) TT_COM_COLD({
                IAVIStream_ *p = stream;
                delete this;
                tt::com_release_safe(p);
            });
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mutex_ = PTHREAD_MUTEX_INITIALIZER;
    StreamBox *src_ = nullptr;
    StreamingTearOff streaming_{ this };

    StreamBox *pin_src()
    {
        tt::SysvScopedLock lk(mutex_);
        if (src_) src_->pin();
        return src_;
    }

public:
    explicit CompressedStreamImpl(IAVIStream_ *src)
    {
        if (src) {
            { tt::AppCall app; src->AddRef(); }
            src_ = new (std::nothrow) StreamBox(src);
            if (!src_) { tt::AppCall app; src->Release(); }
        }
        __atomic_add_fetch(&g_live_objects, 1, __ATOMIC_RELAXED);
    }
    ~CompressedStreamImpl()
    {
        pthread_mutex_destroy(&mutex_);
        __atomic_sub_fetch(&g_live_objects, 1, __ATOMIC_RELAXED);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IAVIStream_) { AddRef(); return tt_com_qi_publish_ref(out, static_cast<IAVIStream_ *>(this), static_cast<IAVIStream_ *>(this)); }
        if (g == IID_IAVIStreaming_) { AddRef(); return tt_com_qi_publish_ref(out, static_cast<IAVIStreaming_ *>(&streaming_), static_cast<IAVIStream_ *>(this)); }
        return E_NOINTERFACE;
    }
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector)) destroy_cold(uintptr_t self_p, uintptr_t)
    {
        if (!self_p) return 0;
        auto *self = reinterpret_cast<CompressedStreamImpl *>(self_p);
        StreamBox *s = nullptr;
        { tt::SysvScopedLock lk(self->mutex_); s = self->src_; self->src_ = nullptr; }
        delete self;
        if (s) s->unpin();
        return 0;
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) (void)TT_COLD_CALL(destroy_cold, this, 0);
        return (ULONG)r;
    }
    HRESULT WINAPI Create(LONG_PTR lParam1, LONG_PTR lParam2) override
    {
        IAVIStream_ *ns = (IAVIStream_ *)(uintptr_t)lParam1;
        const AVICOMPRESSOPTIONS_ *opts = (const AVICOMPRESSOPTIONS_ *)(uintptr_t)lParam2;
        if (!ns) return AVIERR_BADPARAM_;
        if (!tt_probe_com_iface(ns, 9, true)) return AVIERR_BADHANDLE_;
        if (opts) {
            AVICOMPRESSOPTIONS_ opt{};
            if (!tt_peek_copy(&opt, opts, sizeof opt)) return AVIERR_BADPARAM_;
            if (opt.fccHandler != 0 && opt.fccHandler != COMPTYPE_DIB &&
                opt.fccHandler != make_fourcc('N', 'O', 'N', 'E'))
                return AVIERR_NOCOMPRESSOR_;
        }
        tt::SelfPin<CompressedStreamImpl> self_pin(this);
        { tt::AppCall app; ns->AddRef(); }
        StreamBox *nb = new (std::nothrow) StreamBox(ns);
        if (!nb) { { tt::AppCall app; ns->Release(); } return AVIERR_MEMORY_; }
        StreamBox *old = nullptr;
        { tt::SysvScopedLock lk(mutex_); old = src_; src_ = nb; }
        if (old) old->unpin();
        return AVIERR_OK_;
    }
    HRESULT WINAPI Info(AVISTREAMINFOW_ *psi, LONG lSize) override
    {
        StreamBox *b = pin_src();
        if (!b) return AVIERR_BADHANDLE_;
        tt::UnwindUndo b_undo(b, [](void *p) { static_cast<StreamBox *>(p)->unpin(); });
        HRESULT hr;
        { tt::AppCall app; hr = b->stream->Info(psi, lSize); }
        b_undo.end();
        b->unpin();
        return hr;
    }
    LONG WINAPI FindSample(LONG lPos, LONG lFlags) override
    {
        StreamBox *b = pin_src();
        if (!b) return -1;
        tt::UnwindUndo b_undo(b, [](void *p) { static_cast<StreamBox *>(p)->unpin(); });
        LONG r;
        { tt::AppCall app; r = b->stream->FindSample(lPos, lFlags); }
        b_undo.end();
        b->unpin();
        return r;
    }
    HRESULT WINAPI ReadFormat(LONG lPos, void *lpFormat, LONG *lpcbFormat) override
    {
        StreamBox *b = pin_src();
        if (!b) return AVIERR_BADHANDLE_;
        tt::UnwindUndo b_undo(b, [](void *p) { static_cast<StreamBox *>(p)->unpin(); });
        HRESULT hr;
        { tt::AppCall app; hr = b->stream->ReadFormat(lPos, lpFormat, lpcbFormat); }
        b_undo.end();
        b->unpin();
        return hr;
    }
    HRESULT WINAPI SetFormat(LONG lPos, void *lpFormat, LONG cbFormat) override
    {
        StreamBox *b = pin_src();
        if (!b) return AVIERR_BADHANDLE_;
        tt::UnwindUndo b_undo(b, [](void *p) { static_cast<StreamBox *>(p)->unpin(); });
        HRESULT hr;
        { tt::AppCall app; hr = b->stream->SetFormat(lPos, lpFormat, cbFormat); }
        b_undo.end();
        b->unpin();
        return hr;
    }
    HRESULT WINAPI Read(LONG lStart, LONG lSamples, void *lpBuffer, LONG cbBuffer, LONG *plBytes, LONG *plSamples) override
    {
        StreamBox *b = pin_src();
        if (!b) return AVIERR_BADHANDLE_;
        tt::UnwindUndo b_undo(b, [](void *p) { static_cast<StreamBox *>(p)->unpin(); });
        HRESULT hr;
        { tt::AppCall app; hr = b->stream->Read(lStart, lSamples, lpBuffer, cbBuffer, plBytes, plSamples); }
        b_undo.end();
        b->unpin();
        return hr;
    }
    HRESULT WINAPI Write(LONG lStart, LONG lSamples, void *lpBuffer, LONG cbBuffer, DWORD dwFlags, LONG *plSampWritten, LONG *plBytesWritten) override
    {
        StreamBox *b = pin_src();
        if (!b) return AVIERR_BADHANDLE_;
        if (!tt_probe_com_iface(b->stream, 10, true)) { b->unpin(); return AVIERR_BADHANDLE_; }
        tt::UnwindUndo b_undo(b, [](void *p) { static_cast<StreamBox *>(p)->unpin(); });
        HRESULT hr;
        { tt::AppCall app; hr = b->stream->Write(lStart, lSamples, lpBuffer, cbBuffer, dwFlags, plSampWritten, plBytesWritten); }
        b_undo.end();
        b->unpin();
        return hr;
    }
    HRESULT WINAPI Delete(LONG lStart, LONG lSamples) override
    {
        StreamBox *b = pin_src();
        if (!b) return AVIERR_BADHANDLE_;
        if (!tt_probe_com_iface(b->stream, 11, true)) { b->unpin(); return AVIERR_BADHANDLE_; }
        tt::UnwindUndo b_undo(b, [](void *p) { static_cast<StreamBox *>(p)->unpin(); });
        HRESULT hr;
        { tt::AppCall app; hr = b->stream->Delete(lStart, lSamples); }
        b_undo.end();
        b->unpin();
        return hr;
    }
    HRESULT WINAPI ReadData(DWORD fcc, void *lp, LONG *lpcb) override
    {
        StreamBox *b = pin_src();
        if (!b) return AVIERR_BADHANDLE_;
        if (!tt_probe_com_iface(b->stream, 12, true)) { b->unpin(); return AVIERR_BADHANDLE_; }
        tt::UnwindUndo b_undo(b, [](void *p) { static_cast<StreamBox *>(p)->unpin(); });
        HRESULT hr;
        { tt::AppCall app; hr = b->stream->ReadData(fcc, lp, lpcb); }
        b_undo.end();
        b->unpin();
        return hr;
    }
    HRESULT WINAPI WriteData(DWORD fcc, void *lp, LONG cb) override
    {
        StreamBox *b = pin_src();
        if (!b) return AVIERR_BADHANDLE_;
        if (!tt_probe_com_iface(b->stream, 13, true)) { b->unpin(); return AVIERR_BADHANDLE_; }
        tt::UnwindUndo b_undo(b, [](void *p) { static_cast<StreamBox *>(p)->unpin(); });
        HRESULT hr;
        { tt::AppCall app; hr = b->stream->WriteData(fcc, lp, cb); }
        b_undo.end();
        b->unpin();
        return hr;
    }
    HRESULT WINAPI SetInfo(AVISTREAMINFOW_ *lpInfo, LONG cbInfo) override
    {
        StreamBox *b = pin_src();
        if (!b) return AVIERR_BADHANDLE_;
        if (!tt_probe_com_iface(b->stream, 14, true)) { b->unpin(); return AVIERR_BADHANDLE_; }
        tt::UnwindUndo b_undo(b, [](void *p) { static_cast<StreamBox *>(p)->unpin(); });
        HRESULT hr;
        { tt::AppCall app; hr = b->stream->SetInfo(lpInfo, cbInfo); }
        b_undo.end();
        b->unpin();
        return hr;
    }
};

/* ================================================================== EditableStreamImpl */

struct EditSeg {
    tt::ComBoxNode<IAVIStream_> *src = nullptr;
    LONG                         src_start = 0;
    LONG                         length = 0;
};

/* Fallible POD vector for EditSeg: returns false on OOM instead of aborting under -fno-exceptions. */
struct EditSegVec {
    EditSeg *p_ = nullptr;
    size_t n_ = 0, cap_ = 0;
    EditSegVec() = default;
    ~EditSegVec() { free(p_); }
    EditSegVec(const EditSegVec &) = delete;
    EditSegVec &operator=(const EditSegVec &) = delete;
    EditSegVec(EditSegVec &&o) noexcept : p_(o.p_), n_(o.n_), cap_(o.cap_) { o.p_ = nullptr; o.n_ = o.cap_ = 0; }
    EditSegVec &operator=(EditSegVec &&o) noexcept
    {
        if (this != &o) { free(p_); p_ = o.p_; n_ = o.n_; cap_ = o.cap_; o.p_ = nullptr; o.n_ = o.cap_ = 0; }
        return *this;
    }
    void swap(EditSegVec &o) noexcept { std::swap(p_, o.p_); std::swap(n_, o.n_); std::swap(cap_, o.cap_); }
    void clear() noexcept { n_ = 0; }
    void truncate(size_t n) noexcept { if (n < n_) n_ = n; }
    size_t size() const noexcept { return n_; }
    bool empty() const noexcept { return n_ == 0; }
    EditSeg *begin() noexcept { return p_; }
    EditSeg *end() noexcept { return p_ + n_; }
    const EditSeg *begin() const noexcept { return p_; }
    const EditSeg *end() const noexcept { return p_ + n_; }
    EditSeg &operator[](size_t i) noexcept { return p_[i]; }
    const EditSeg &operator[](size_t i) const noexcept { return p_[i]; }
    EditSeg &back() noexcept { return p_[n_ - 1]; }
    const EditSeg &back() const noexcept { return p_[n_ - 1]; }
    bool reserve(size_t want)
    {
        if (want <= cap_) return true;
        size_t c = cap_ ? cap_ : 8u;
        while (c < want) {
            if (c > SIZE_MAX / 2u) { c = want; break; }
            c *= 2u;
        }
        size_t bytes = 0;
        if (!tt::checked_mul(c, sizeof(EditSeg), &bytes)) {
            c = want;
            if (!tt::checked_mul(c, sizeof(EditSeg), &bytes)) return false;
        }
        EditSeg *q = (EditSeg *)realloc(p_, bytes);
        if (!q && c > want) {
            c = want;
            if (!tt::checked_mul(c, sizeof(EditSeg), &bytes)) return false;
            q = (EditSeg *)realloc(p_, bytes);
        }
        if (!q) return false;
        p_ = q; cap_ = c;
        return true;
    }
    bool push_back(const EditSeg &s)
    {
        if (n_ == cap_ && !reserve(n_ + 1)) return false;
        p_[n_++] = s;
        return true;
    }
    bool append(const EditSegVec &o)
    {
        if (!o.n_) return true;
        size_t need = 0;
        if (!tt::checked_add(n_, o.n_, &need) || !reserve(need)) return false;
        memcpy(p_ + n_, o.p_, o.n_ * sizeof(EditSeg));
        n_ = need;
        return true;
    }
    bool copy_from(const EditSegVec &o)
    {
        n_ = 0;
        return append(o);
    }
};

class EditableStreamImpl final : public IAVIStream_ {
    struct EditTearOff : public IAVIEditStream_ {
        EditableStreamImpl *parent_;
        explicit EditTearOff(EditableStreamImpl *p) : parent_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return parent_->QueryInterface(iid, out); }
        ULONG   WINAPI AddRef() override { return parent_->AddRef(); }
        ULONG   WINAPI Release() override { return parent_->Release(); }
        HRESULT WINAPI Cut(LONG *plStart, LONG *plLength, IAVIStream_ **ppResult) override { return parent_->edit_cut(plStart, plLength, ppResult); }
        HRESULT WINAPI Copy(LONG *plStart, LONG *plLength, IAVIStream_ **ppResult) override { return parent_->edit_copy(plStart, plLength, ppResult); }
        HRESULT WINAPI Paste(LONG *plPos, LONG *plLength, IAVIStream_ *pstream, LONG lStart, LONG lEnd) override { return parent_->edit_paste(plPos, plLength, pstream, lStart, lEnd); }
        HRESULT WINAPI Clone(IAVIStream_ **ppResult) override { return parent_->edit_clone(ppResult); }
        HRESULT WINAPI SetInfo(AVISTREAMINFOW_ *lpInfo, LONG cbInfo) override { return parent_->SetInfo(lpInfo, cbInfo); }
    };

    struct StreamingTearOff : public IAVIStreaming_ {
        EditableStreamImpl *parent_;
        explicit StreamingTearOff(EditableStreamImpl *p) : parent_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return parent_->QueryInterface(iid, out); }
        ULONG   WINAPI AddRef() override { return parent_->AddRef(); }
        ULONG   WINAPI Release() override { return parent_->Release(); }
        HRESULT WINAPI Begin(LONG, LONG, LONG) override { return AVIERR_OK_; }
        HRESULT WINAPI End() override { return AVIERR_OK_; }
    };

    LONG refs_ = 1;
    pthread_mutex_t mutex_ = PTHREAD_MUTEX_INITIALIZER;
    AVISTREAMINFOW_ info_{};
    EditSegVec segs_;
    uint64_t edit_gen_ = 0;
    EditTearOff edit_{ this };
    StreamingTearOff streaming_{ this };

    static inline void *g_editable_vtable = nullptr;

    static EditableStreamImpl *as_editable(IAVIStream_ *p)
    {
        if (!p || !tt_mem_readable(p, sizeof(void *))) return nullptr;
        void *vt = __atomic_load_n(&g_editable_vtable, __ATOMIC_ACQUIRE);
        return (vt && *(void *const *)p == vt) ? static_cast<EditableStreamImpl *>(p) : nullptr;
    }

    static void unpin_box(void *p)
    {
        static_cast<tt::ComBoxNode<IAVIStream_> *>(p)->unpin();
    }

    static void release_segs(EditSegVec &v)
    {
        tt::CallRefs refs;
        for (size_t i = v.size(); i--; )
            if (v[i].src) refs.hold(v[i].src, unpin_box);
        v.clear();
    }

    static void coalesce_segs(EditSegVec &v, EditSegVec &to_release)
    {
        if (v.size() < 2) return;
        size_t w = 0;
        for (size_t i = 0; i < v.size(); i++) {
            EditSeg s = v[i];
            if (s.length <= 0) {
                if (s.src && !to_release.push_back(s)) { v[w++] = s; }
                continue;
            }
            if (w > 0 &&
                (v[w - 1].src == s.src || (v[w - 1].src && s.src && v[w - 1].src->ptr == s.src->ptr)) &&
                (int64_t)v[w - 1].src_start + (int64_t)v[w - 1].length == (int64_t)s.src_start &&
                (int64_t)v[w - 1].length + (int64_t)s.length <= (int64_t)INT32_MAX) {
                if (!s.src || to_release.push_back(s)) {
                    v[w - 1].length += s.length;
                } else {
                    v[w++] = s;
                }
            } else {
                v[w++] = s;
            }
        }
        v.truncate(w);
    }

    /* Extract a refcounted slice [rel_start, rel_start + rel_len) from segs_ (caller holds mutex_) */
    bool slice_locked(int64_t rel_start, int64_t rel_len, EditSegVec &out) const
    {
        out.clear();
        int64_t cur = 0;
        int64_t end = rel_start + rel_len;
        size_t need = 0;
        for (const auto &s : segs_) {
            int64_t send = cur + s.length;
            if (send > rel_start && cur < end) {
                if (std::min(send, end) > std::max(cur, rel_start)) need++;
            }
            cur = send;
            if (cur >= end) break;
        }
        if (!out.reserve(need)) return false;
        cur = 0;
        for (const auto &s : segs_) {
            int64_t send = cur + s.length;
            if (send > rel_start && cur < end) {
                int64_t lo = std::max(cur, rel_start);
                int64_t hi = std::min(send, end);
                if (hi > lo) {
                    EditSeg ns;
                    ns.src = s.src;
                    if (ns.src) ns.src->pin();
                    ns.src_start = (LONG)(s.src_start + (lo - cur));
                    ns.length = (LONG)(hi - lo);
                    (void)out.push_back(ns);
                }
            }
            cur = send;
            if (cur >= end) break;
        }
        return true;
    }

    HRESULT edit_copy(LONG *plStart, LONG *plLength, IAVIStream_ **ppResult);
    HRESULT edit_cut(LONG *plStart, LONG *plLength, IAVIStream_ **ppResult);
    HRESULT edit_paste(LONG *plPos, LONG *plLength, IAVIStream_ *pstream, LONG lStart, LONG lLength);
    HRESULT edit_clone(IAVIStream_ **ppResult);

public:
    EditableStreamImpl()
    {
        void *vt = *(void *const *)this;
        __atomic_store_n(&g_editable_vtable, vt, __ATOMIC_RELEASE);
        __atomic_add_fetch(&g_live_objects, 1, __ATOMIC_RELAXED);
    }

    ~EditableStreamImpl()
    {
        pthread_mutex_destroy(&mutex_);
        __atomic_sub_fetch(&g_live_objects, 1, __ATOMIC_RELAXED);
    }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<EditableStreamImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        while (!self->segs_.empty()) {
            tt::ComBoxNode<IAVIStream_> *src = self->segs_.back().src;
            self->segs_.truncate(self->segs_.size() - 1);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (src) src->unpin();
        }
        retry.end();
        delete self;
    }

    HRESULT init_from_source(IAVIStream_ *src)
    {
        if (!src) return AVIERR_OK_;
        if (EditableStreamImpl *other = as_editable(src)) {
            AVISTREAMINFOW_ si{};
            EditSegVec leaf_segs;
            {
                tt::SysvScopedLock lk(other->mutex_);
                if (other->info_.dwLength > (DWORD)INT32_MAX) return AVIERR_BADPARAM_;
                si = other->info_;
                if (!leaf_segs.copy_from(other->segs_)) return AVIERR_MEMORY_;
                for (auto &s : leaf_segs) if (s.src) s.src->pin();
            }
            EditSegVec old_segs;
            {
                tt::SysvScopedLock lk(mutex_);
                old_segs.swap(segs_);
                info_ = si;
                info_.dwEditCount = 0;
                segs_ = std::move(leaf_segs);
                edit_gen_++;
            }
            release_segs(old_segs);
            return AVIERR_OK_;
        }
        if (!tt_probe_com_slots(src, { 4 })) return AVIERR_BADHANDLE_;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        AVISTREAMINFOW_ si{};
        HRESULT hr = avi_stream_info_guest(src, &si);
        if (hr != AVIERR_OK_) return hr;
        if (si.dwLength > (DWORD)INT32_MAX) return AVIERR_BADPARAM_;
        tt::ComBoxNode<IAVIStream_> *box = nullptr;
        if (si.dwLength > 0) {
            box = tt::ComBoxNode<IAVIStream_>::retain(src);
            if (!box) return AVIERR_MEMORY_;
        }
        EditSegVec new_segs;
        if (box && !new_segs.push_back({ box, (LONG)si.dwStart, (LONG)si.dwLength })) {
            box->unpin();
            return AVIERR_MEMORY_;
        }
        EditSegVec old_segs;
        {
            tt::SysvScopedLock lk(mutex_);
            old_segs.swap(segs_);
            info_ = si;
            info_.dwEditCount = 0;
            segs_ = std::move(new_segs);
            edit_gen_++;
        }
        release_segs(old_segs);
        return AVIERR_OK_;
    }

    void init_from_slice(const AVISTREAMINFOW_ &base_info, EditSegVec &&slice, LONG new_len)
    {
        EditSegVec old_segs;
        {
            tt::SysvScopedLock lk(mutex_);
            old_segs.swap(segs_);
            info_ = base_info;
            info_.dwStart = 0;
            info_.dwLength = (DWORD)new_len;
            info_.dwEditCount = 0;
            segs_ = std::move(slice);
            edit_gen_++;
        }
        release_segs(old_segs);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IAVIStream_) { AddRef(); return tt_com_qi_publish_ref(out, static_cast<IAVIStream_ *>(this), static_cast<IAVIStream_ *>(this)); }
        if (g == IID_IAVIEditStream_) { AddRef(); return tt_com_qi_publish_ref(out, static_cast<IAVIEditStream_ *>(&edit_), static_cast<IAVIStream_ *>(this)); }
        if (g == IID_IAVIStreaming_) { AddRef(); return tt_com_qi_publish_ref(out, static_cast<IAVIStreaming_ *>(&streaming_), static_cast<IAVIStream_ *>(this)); }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI Create(LONG_PTR, LONG_PTR) override { return AVIERR_OK_; }
    HRESULT WINAPI Info(AVISTREAMINFOW_ *psi, LONG lSize) override
    {
        if (!psi || !tt_mem_writable(psi, sizeof(AVISTREAMINFOW_))) return AVIERR_BADPARAM_;
        if (lSize < 0) return AVIERR_BADSIZE_;
        if ((size_t)lSize < sizeof(AVISTREAMINFOW_)) return AVIERR_BUFFERTOOSMALL_;
        AVISTREAMINFOW_ out{};
        {
            tt::SysvScopedLock lk(mutex_);
            out = info_;
        }
        if (!tt_poke_copy(psi, &out, sizeof(AVISTREAMINFOW_))) return AVIERR_BADPARAM_;
        return AVIERR_OK_;
    }

    LONG WINAPI FindSample(LONG lPos, LONG lFlags) override
    {
        /* Snapshot segments & info under lock, call source FindSample outside lock */
        AVISTREAMINFOW_ info_copy{};
        EditSegVec snap;
        {
            tt::SysvScopedLock lk(mutex_);
            info_copy = info_;
            if (!snap.copy_from(segs_)) return -1;
            for (auto &s : snap) if (s.src) s.src->pin();
        }
        tt::CallRefs refs;
        for (size_t i = snap.size(); i--; )
            if (snap[i].src) refs.hold(snap[i].src, unpin_box);
        LONG result = -1;
        if (info_copy.dwLength > 0 && !snap.empty()) {
            int64_t start = (int64_t)info_copy.dwStart;
            int64_t end   = start + (int64_t)info_copy.dwLength;
            LONG dir  = lFlags & FIND_DIR_;
            LONG type = lFlags & FIND_TYPE_;
            int64_t pos = (dir & FIND_FROM_START_) ? start : (int64_t)lPos;
            if (dir & FIND_NEXT_) {
                if (pos < start) pos = start;
                if (pos < end) {
                    int64_t rel = pos - start;
                    int64_t cur = 0;
                    for (const auto &s : snap) {
                        int64_t send = cur + s.length;
                        if (send > rel) {
                            int64_t off = std::max<int64_t>(0, rel - cur);
                            if (s.src && tt_probe_com_slots(s.src->ptr, { 5 })) {
                                LONG sub = -1;
                                { tt::AppCall app; sub = s.src->ptr->FindSample((LONG)(s.src_start + off), (lFlags & ~FIND_RET_) | FIND_NEXT_); }
                                if (sub >= s.src_start && sub < s.src_start + s.length) {
                                    result = (LONG)(start + cur + (sub - s.src_start));
                                    break;
                                }
                            }
                        }
                        cur = send;
                    }
                }
            } else {
                if (pos >= end) pos = end - 1;
                if (pos >= start) {
                    int64_t rel = pos - start;
                    int64_t cur = (int64_t)info_copy.dwLength;
                    for (size_t i = snap.size(); i > 0; i--) {
                        const auto &s = snap[i - 1];
                        int64_t sstart = cur - s.length;
                        if (sstart <= rel) {
                            int64_t off = std::min<int64_t>(s.length - 1, rel - sstart);
                            if (s.src && tt_probe_com_slots(s.src->ptr, { 5 })) {
                                LONG sub = -1;
                                { tt::AppCall app; sub = s.src->ptr->FindSample((LONG)(s.src_start + off), (lFlags & ~FIND_RET_) | FIND_PREV_); }
                                if (sub >= s.src_start && sub < s.src_start + s.length) {
                                    result = (LONG)(start + sstart + (sub - s.src_start));
                                    break;
                                }
                            }
                            if (type == FIND_FORMAT_) {
                                result = (LONG)(start + sstart);
                                break;
                            }
                        }
                        cur = sstart;
                    }
                }
            }
        }
        return result;
    }

    HRESULT WINAPI ReadFormat(LONG lPos, void *lpFormat, LONG *lpcbFormat) override
    {
        if (!lpcbFormat || !tt_mem_writable(lpcbFormat, sizeof(*lpcbFormat))) return AVIERR_BADPARAM_;
        tt::ComBoxNode<IAVIStream_> *target = nullptr;
        LONG target_pos = 0;
        bool empty = false;
        {
            tt::SysvScopedLock lk(mutex_);
            if (segs_.empty()) {
                empty = true;
            } else {
                int64_t rel = (int64_t)lPos - (int64_t)info_.dwStart;
                if (rel < 0) rel = 0;
                int64_t cur = 0;
                for (const auto &s : segs_) {
                    if (rel < cur + s.length) {
                        target = s.src;
                        target_pos = (LONG)(s.src_start + (rel - cur));
                        break;
                    }
                    cur += s.length;
                }
                if (!target) {
                    target = segs_.back().src;
                    target_pos = segs_.back().src_start;
                }
                if (target) target->pin();
            }
        }
        tt::CallRefs refs;
        if (target) refs.hold(target, unpin_box);
        if (empty) { *lpcbFormat = 0; return AVIERR_NODATA_; }
        if (!target) return AVIERR_NODATA_;
        if (!tt_probe_com_slots(target->ptr, { 6 })) return AVIERR_BADHANDLE_;
        HRESULT hr = AVIERR_OK_;
        { tt::AppCall app; hr = target->ptr->ReadFormat(target_pos, lpFormat, lpcbFormat); }
        return hr;
    }

    HRESULT WINAPI SetFormat(LONG, void *, LONG) override { return AVIERR_UNSUPPORTED_; }

    HRESULT WINAPI Read(LONG lStart, LONG lSamples, void *lpBuffer, LONG cbBuffer, LONG *plBytes, LONG *plSamples) override
    {
        if (plBytes) {
            if (!tt_mem_writable(plBytes, sizeof(*plBytes))) return AVIERR_BADPARAM_;
            *plBytes = 0;
        }
        if (plSamples) {
            if (!tt_mem_writable(plSamples, sizeof(*plSamples))) return AVIERR_BADPARAM_;
            *plSamples = 0;
        }
        if (lpBuffer && cbBuffer < 0) return AVIERR_BADSIZE_;

        AVISTREAMINFOW_ info_copy{};
        EditSegVec slice;
        int64_t req = 0;
        {
            tt::SysvScopedLock lk(mutex_);
            info_copy = info_;
            int64_t start = (int64_t)info_.dwStart;
            int64_t end   = start + (int64_t)info_.dwLength;
            if ((int64_t)lStart < start || (int64_t)lStart >= end) return AVIERR_BADPARAM_;
            int64_t rel = (int64_t)lStart - start;
            int64_t avail = end - (int64_t)lStart;
            if (lSamples == 0) return AVIERR_OK_;
            if (lSamples < 0 && lSamples != AVISTREAMREAD_CONVENIENT_) return AVIERR_BADPARAM_;

            if (info_.dwSampleSize == 0) {
                req = 1;
            } else {
                if (lSamples == AVISTREAMREAD_CONVENIENT_) {
                    req = lpBuffer ? std::min<int64_t>(avail, cbBuffer / (int64_t)info_.dwSampleSize) : avail;
                } else {
                    req = std::min<int64_t>(lSamples, avail);
                }
                if (lpBuffer) {
                    int64_t fit = cbBuffer / (int64_t)info_.dwSampleSize;
                    if (req > 0 && fit == 0) {
                        return AVIERR_BUFFERTOOSMALL_;
                    }
                    if (req > fit) req = fit;
                }
            }
            if (req <= 0) return AVIERR_OK_;
            if (!slice_locked(rel, req, slice)) return AVIERR_MEMORY_;
        }

        tt::CallRefs refs;
        for (size_t i = slice.size(); i--; )
            if (slice[i].src) refs.hold(slice[i].src, unpin_box);
        if (slice.empty()) return AVIERR_NODATA_;

        /* Call source streams OUTSIDE mutex_ */
        struct EditReadStage { LONG got_b, got_s; };
        auto *rs = (EditReadStage *)tt_heap_alloc(sizeof(EditReadStage), true);
        if (!rs) return AVIERR_MEMORY_;
        refs.hold(rs, tt_heap_free);
        HRESULT hr = AVIERR_OK_;
        LONG total_bytes = 0, total_samples = 0;
        uint8_t *dst = (uint8_t *)lpBuffer;
        LONG rem_buf = cbBuffer;

        for (const auto &seg : slice) {
            if (!seg.src || !tt_probe_com_slots(seg.src->ptr, { 8 })) {
                hr = AVIERR_BADHANDLE_;
                break;
            }
            rs->got_b = 0;
            rs->got_s = 0;
            {
                tt::AppCall app;
                hr = seg.src->ptr->Read(seg.src_start, seg.length, dst ? dst + total_bytes : nullptr,
                                        dst ? rem_buf : 0, &rs->got_b, &rs->got_s);
            }
            if (hr != AVIERR_OK_) {
                break;
            }
            LONG got_b = rs->got_b, got_s = rs->got_s;
            if (got_b < 0 || got_s < 0 || (dst && got_b > rem_buf) ||
                total_bytes > INT32_MAX - got_b || total_samples > INT32_MAX - got_s) {
                hr = AVIERR_INTERNAL_;
                total_samples = 0;
                break;
            }
            total_bytes += got_b;
            total_samples += got_s;
            if (dst) rem_buf -= got_b;
            if (info_copy.dwSampleSize == 0) break;
        }

        if (hr == AVIERR_OK_ || total_samples > 0) {
            if (plBytes && !tt_poke_copy_ms(plBytes, &total_bytes, sizeof(total_bytes), nullptr)) return AVIERR_BADPARAM_;
            if (plSamples && !tt_poke_copy_ms(plSamples, &total_samples, sizeof(total_samples), nullptr)) return AVIERR_BADPARAM_;
            return total_samples > 0 ? AVIERR_OK_ : hr;
        }
        return hr;
    }

    HRESULT WINAPI Write(LONG, LONG, void *, LONG, DWORD, LONG *, LONG *) override { return AVIERR_UNSUPPORTED_; }
    HRESULT WINAPI Delete(LONG lStart, LONG lSamples) override
    {
        LONG s = lStart, l = lSamples;
        return edit_cut(&s, &l, nullptr);
    }
    HRESULT WINAPI ReadData(DWORD fcc, void *lp, LONG *lpcb) override
    {
        tt::ComBoxNode<IAVIStream_> *first = nullptr;
        {
            tt::SysvScopedLock lk(mutex_);
            if (!segs_.empty()) { first = segs_[0].src; if (first) first->pin(); }
        }
        tt::CallRefs refs;
        if (first) refs.hold(first, unpin_box);
        if (!first) {
            if (lpcb) {
                if (!tt_mem_writable(lpcb, sizeof(*lpcb))) return AVIERR_BADPARAM_;
                *lpcb = 0;
            }
            return AVIERR_NODATA_;
        }
        if (!tt_probe_com_slots(first->ptr, { 11 })) return AVIERR_BADHANDLE_;
        HRESULT hr = AVIERR_OK_;
        { tt::AppCall app; hr = first->ptr->ReadData(fcc, lp, lpcb); }
        return hr;
    }
    HRESULT WINAPI WriteData(DWORD, void *, LONG) override { return AVIERR_UNSUPPORTED_; }
    HRESULT WINAPI SetInfo(AVISTREAMINFOW_ *lpInfo, LONG cbInfo) override
    {
        if (cbInfo < (LONG)sizeof(AVISTREAMINFOW_)) return AVIERR_BADSIZE_;
        if (!lpInfo || !tt_mem_readable(lpInfo, sizeof(*lpInfo))) return AVIERR_BADPARAM_;
        AVISTREAMINFOW_ in_info{};
        if (!tt_peek_copy(&in_info, lpInfo, sizeof in_info)) return AVIERR_BADPARAM_;
        tt::SysvScopedLock lk(mutex_);
        info_.dwFlags   = in_info.dwFlags;
        info_.wPriority = in_info.wPriority;
        info_.wLanguage = in_info.wLanguage;
        info_.dwScale   = in_info.dwScale;
        info_.dwRate    = in_info.dwRate;
        info_.dwStart   = in_info.dwStart;
        info_.dwQuality = in_info.dwQuality;
        info_.rcFrame   = in_info.rcFrame;
        copy_wide_fixed(info_.szName, 64, in_info.szName);
        info_.dwEditCount++;
        return AVIERR_OK_;
    }
};

HRESULT EditableStreamImpl::edit_copy(LONG *plStart, LONG *plLength, IAVIStream_ **ppResult)
{
    if (!plStart || !plLength || !ppResult ||
        !tt_mem_writable(plStart, sizeof(*plStart)) ||
        !tt_mem_writable(plLength, sizeof(*plLength)) ||
        !tt_mem_writable(ppResult, sizeof(*ppResult)))
        return AVIERR_BADPARAM_;
    *ppResult = nullptr;
    LONG in_start = *plStart, in_len = *plLength;

    AVISTREAMINFOW_ base_info{};
    EditSegVec slice;
    LONG actual_start = 0, actual_len = 0;

    {
        tt::SysvScopedLock lk(mutex_);
        int64_t start = (int64_t)info_.dwStart;
        int64_t end   = start + (int64_t)info_.dwLength;
        int64_t req_s = in_start;
        int64_t req_l = in_len;
        bool to_end = (req_l < 0);
        if (req_s < start) {
            if (!to_end) req_l -= (start - req_s);
            req_s = start;
        }
        if (req_s >= end) return AVIERR_BADPARAM_;
        if (to_end || req_s + req_l > end) req_l = end - req_s;
        if (req_l <= 0 || req_l > INT32_MAX) return AVIERR_BADPARAM_;

        base_info = info_;
        if (!slice_locked(req_s - start, req_l, slice)) return AVIERR_MEMORY_;
        actual_start = (LONG)req_s;
        actual_len   = (LONG)req_l;
    }

    EditableStreamImpl *res = new (std::nothrow) EditableStreamImpl();
    if (!res) {
        release_segs(slice);
        return AVIERR_MEMORY_;
    }
    res->init_from_slice(base_info, std::move(slice), actual_len);
    *plStart  = actual_start;
    *plLength = actual_len;
    *ppResult = res;
    return AVIERR_OK_;
}

HRESULT EditableStreamImpl::edit_cut(LONG *plStart, LONG *plLength, IAVIStream_ **ppResult)
{
    if (!plStart || !plLength ||
        !tt_mem_writable(plStart, sizeof(*plStart)) ||
        !tt_mem_writable(plLength, sizeof(*plLength)) ||
        (ppResult && !tt_mem_writable(ppResult, sizeof(*ppResult))))
        return AVIERR_BADPARAM_;
    if (ppResult) *ppResult = nullptr;
    LONG in_start = *plStart, in_len = *plLength;

    AVISTREAMINFOW_ base_info{};
    EditSegVec cut_slice;
    EditSegVec to_release;
    LONG actual_start = 0, actual_len = 0;
    HRESULT lock_err = AVIERR_OK_;

    /* A contiguous cut can split at most 2 boundary segments; pre-retain fresh boxes off-lock
     * so the replaced segment's ComBoxNode drops to 0 and calls Release() off-lock (tests/mfwriter.c C3)
     * without ever invoking guest AddRef/Release while holding mutex_. */
    struct SplitSlot {
        tt::ComBoxNode<IAVIStream_> *orig = nullptr;
        tt::ComBoxNode<IAVIStream_> *fresh = nullptr;
    };
    SplitSlot splits[2];
    size_t n_splits = 0;
    uint64_t snap_gen = 0;

    for (int attempt = 0; attempt < 4; attempt++) {
        bool need_retry = false;
        tt::ComBoxNode<IAVIStream_> *want_pin[2] = { nullptr, nullptr };
        size_t n_want = 0;
        {
            tt::SysvScopedLock lk(mutex_);
            int64_t start = (int64_t)info_.dwStart;
            int64_t end   = start + (int64_t)info_.dwLength;
            int64_t req_s = in_start;
            int64_t req_l = in_len;
            bool to_end = (req_l < 0);
            if (req_s < start) {
                if (!to_end) req_l -= (start - req_s);
                req_s = start;
            }
            if (req_s >= end) { lock_err = AVIERR_BADPARAM_; break; }
            if (to_end || req_s + req_l > end) req_l = end - req_s;
            if (req_l <= 0 || req_l > INT32_MAX) { lock_err = AVIERR_BADPARAM_; break; }

            int64_t rel_s = req_s - start;
            int64_t rel_e = rel_s + req_l;

            if (attempt < 3) {
                int64_t cur = 0;
                for (const auto &s : segs_) {
                    int64_t send = cur + s.length;
                    if (send > rel_s && cur < rel_e && s.src) {
                        if (cur < rel_s && n_want < 2) want_pin[n_want++] = s.src;
                        if (send > rel_e && n_want < 2) want_pin[n_want++] = s.src;
                    }
                    cur = send;
                }
                if (n_want > 0 && (n_splits != n_want || snap_gen != edit_gen_)) {
                    for (size_t i = 0; i < n_want; i++) want_pin[i]->pin();
                    snap_gen = edit_gen_;
                    need_retry = true;
                }
            }

            if (!need_retry) {
                base_info = info_;
                if (ppResult && !slice_locked(rel_s, req_l, cut_slice)) { lock_err = AVIERR_MEMORY_; break; }

                EditSegVec kept;
                size_t kept_cap = 0;
                if (!tt::checked_add(segs_.size(), (size_t)2u, &kept_cap) || !kept.reserve(kept_cap) ||
                    !to_release.reserve(segs_.size())) {
                    lock_err = AVIERR_MEMORY_;
                    break;
                }
                size_t si = 0;
                int64_t cur = 0;
                for (const auto &s : segs_) {
                    int64_t send = cur + s.length;
                    if (send <= rel_s || cur >= rel_e) {
                        (void)kept.push_back(s);
                    } else {
                        if (cur < rel_s) {
                            tt::ComBoxNode<IAVIStream_> *b = (si < n_splits && splits[si].orig == s.src)
                                ? splits[si++].fresh : s.src;
                            if (b == s.src && b) b->pin();
                            (void)kept.push_back({ b, s.src_start, (LONG)(rel_s - cur) });
                        }
                        if (send > rel_e) {
                            tt::ComBoxNode<IAVIStream_> *b = (si < n_splits && splits[si].orig == s.src)
                                ? splits[si++].fresh : s.src;
                            if (b == s.src && b) b->pin();
                            (void)kept.push_back({ b, (LONG)(s.src_start + (rel_e - cur)), (LONG)(send - rel_e) });
                        }
                        (void)to_release.push_back(s);
                    }
                    cur = send;
                }
                for (size_t k = 0; k < si; k++) splits[k].fresh = nullptr;
                segs_.swap(kept);
                coalesce_segs(segs_, to_release);
                info_.dwLength -= (DWORD)req_l;
                info_.dwEditCount++;
                edit_gen_++;
                actual_start = (LONG)req_s;
                actual_len   = (LONG)req_l;
                break;
            }
        }
        if (need_retry) {
            tt::CallRefs refs;
            for (size_t i = 0; i < n_want; i++) refs.hold(want_pin[i], unpin_box);
            for (size_t i = 0; i < n_splits; i++) {
                if (splits[i].fresh) { refs.hold(splits[i].fresh, unpin_box); splits[i].fresh = nullptr; }
            }
            n_splits = 0;
            for (size_t i = 0; i < n_want; i++) {
                tt::ComBoxNode<IAVIStream_> *nb = tt::ComBoxNode<IAVIStream_>::retain(want_pin[i]->ptr);
                if (!nb) return AVIERR_MEMORY_;
                refs.hold(nb, unpin_box);
                splits[n_splits++] = { want_pin[i], nb };
            }
            for (size_t i = 0; i < n_splits; i++) refs.give(splits[i].fresh);
        }
    }

    /* Hold cut_slice in outer CallRefs so any unwind during unused split / to_release unpins it */
    tt::CallRefs cut_refs;
    for (size_t i = cut_slice.size(); i--; )
        if (cut_slice[i].src) cut_refs.hold(cut_slice[i].src, unpin_box);
    {
        tt::CallRefs rel_refs;
        for (size_t i = to_release.size(); i--; )
            if (to_release[i].src) rel_refs.hold(to_release[i].src, unpin_box);
        for (size_t i = 0; i < n_splits; i++)
            if (splits[i].fresh) rel_refs.hold(splits[i].fresh, unpin_box);
        to_release.clear();
    }
    if (lock_err != AVIERR_OK_) return lock_err;

    if (ppResult) {
        EditableStreamImpl *res = new (std::nothrow) EditableStreamImpl();
        if (!res) return AVIERR_MEMORY_;
        for (size_t i = 0; i < cut_slice.size(); i++)
            if (cut_slice[i].src) cut_refs.give(cut_slice[i].src);
        res->init_from_slice(base_info, std::move(cut_slice), actual_len);
        *ppResult = res;
    }
    *plStart  = actual_start;
    *plLength = actual_len;
    return AVIERR_OK_;
}

HRESULT EditableStreamImpl::edit_paste(LONG *plPos, LONG *plLength, IAVIStream_ *pstream, LONG lStart, LONG lLength)
{
    if (!pstream) return AVIERR_BADHANDLE_;
    if (!plPos || !tt_mem_writable(plPos, sizeof(*plPos)) ||
        (plLength && !tt_mem_writable(plLength, sizeof(*plLength))))
        return AVIERR_BADPARAM_;
    tt::CallRefs self_refs;
    AddRef();
    self_refs.hold(this);
    LONG in_pos = *plPos;

    AVISTREAMINFOW_ src_info{};
    EditSegVec ins;
    int64_t paste_len = 0;
    EditableStreamImpl *other = as_editable(pstream);
    bool self_paste = (other == this);

    if (!self_paste) {
        if (other) {
            /* Flatten leaf segments from another EditableStreamImpl under other->mutex_ (never nested with this->mutex_) */
            {
                tt::SysvScopedLock olk(other->mutex_);
                src_info = other->info_;
                int64_t s_start = (int64_t)src_info.dwStart;
                int64_t s_end   = s_start + (int64_t)src_info.dwLength;
                if ((int64_t)lStart < s_start || (int64_t)lStart >= s_end) return AVIERR_BADPARAM_;
                paste_len = (lLength < 0) ? (s_end - (int64_t)lStart) : std::min<int64_t>(lLength, s_end - (int64_t)lStart);
                if (paste_len <= 0 || paste_len > INT32_MAX) return AVIERR_BADPARAM_;
                if (!other->slice_locked((int64_t)lStart - s_start, paste_len, ins)) return AVIERR_MEMORY_;
                if (ins.empty()) return AVIERR_BADPARAM_;
            }
        } else {
            /* External / file stream: query Info() & retain ComBoxNode outside mutex_ */
            if (!tt_probe_com_slots(pstream, { 4 })) return AVIERR_BADHANDLE_;
            HRESULT hr = avi_stream_info_guest(pstream, &src_info);
            if (hr != AVIERR_OK_) return hr;
            int64_t s_start = (int64_t)src_info.dwStart;
            int64_t s_end   = s_start + (int64_t)src_info.dwLength;
            if ((int64_t)lStart < s_start || (int64_t)lStart >= s_end) return AVIERR_BADPARAM_;
            paste_len = (lLength < 0) ? (s_end - (int64_t)lStart) : std::min<int64_t>(lLength, s_end - (int64_t)lStart);
            if (paste_len <= 0 || paste_len > INT32_MAX) return AVIERR_BADPARAM_;
            tt::ComBoxNode<IAVIStream_> *box = tt::ComBoxNode<IAVIStream_>::retain(pstream);
            if (!box) return AVIERR_MEMORY_;
            if (!ins.push_back({ box, lStart, (LONG)paste_len })) { box->unpin(); return AVIERR_MEMORY_; }
        }
    }

    EditSegVec to_release;
    LONG out_pos = 0;
    HRESULT lock_err = AVIERR_OK_;

    {
        tt::SysvScopedLock lk(mutex_);
        if (self_paste) {
            /* Compute self-paste bounds & slice atomically under mutex_ (zero TOCTOU) */
            src_info = info_;
            int64_t s_start = (int64_t)info_.dwStart;
            int64_t s_end   = s_start + (int64_t)info_.dwLength;
            if ((int64_t)lStart < s_start || (int64_t)lStart >= s_end) return AVIERR_BADPARAM_;
            paste_len = (lLength < 0) ? (s_end - (int64_t)lStart) : std::min<int64_t>(lLength, s_end - (int64_t)lStart);
            if (paste_len <= 0 || paste_len > INT32_MAX) return AVIERR_BADPARAM_;
            if (!slice_locked((int64_t)lStart - s_start, paste_len, ins)) return AVIERR_MEMORY_;
            if (ins.empty()) return AVIERR_BADPARAM_;
            int64_t actual = 0;
            for (const auto &e : ins) actual += e.length;
            paste_len = actual;
        }
        if (info_.fccType == 0) {
            info_ = src_info;
            info_.dwStart = (in_pos < 0) ? 0 : (DWORD)in_pos;
            info_.dwLength = 0;
        } else if (info_.fccType != src_info.fccType) {
            lock_err = AVIERR_UNSUPPORTED_;
        }

        if (lock_err == AVIERR_OK_) {
            int64_t start = (int64_t)info_.dwStart;
            int64_t end   = start + (int64_t)info_.dwLength;
            int64_t pos   = (in_pos < 0) ? end : (int64_t)in_pos;
            size_t next_cap = 0, tmp_cap = 0;
            EditSegVec next;
            if (pos < start || pos > end) {
                lock_err = AVIERR_BADPARAM_;
            } else if ((uint64_t)info_.dwLength + (uint64_t)paste_len > (uint64_t)INT32_MAX) {
                lock_err = AVIERR_MEMORY_;
            } else if (!tt::checked_add(segs_.size(), ins.size(), &tmp_cap) ||
                       !tt::checked_add(tmp_cap, (size_t)2u, &next_cap) ||
                       !next.reserve(next_cap) || !to_release.reserve(4u)) {
                lock_err = AVIERR_MEMORY_;
            } else {
                int64_t rel = pos - start;
                int64_t cur = 0;
                bool inserted = false;
                for (const auto &s : segs_) {
                    int64_t send = cur + s.length;
                    if (!inserted && rel <= cur) {
                        (void)next.append(ins);
                        inserted = true;
                    }
                    if (!inserted && rel > cur && rel < send) {
                        EditSeg left = { s.src, s.src_start, (LONG)(rel - cur) };
                        EditSeg right = { s.src, (LONG)(s.src_start + (rel - cur)), (LONG)(send - rel) };
                        if (left.src) left.src->pin();
                        if (right.src) right.src->pin();
                        (void)next.push_back(left);
                        (void)next.append(ins);
                        (void)next.push_back(right);
                        (void)to_release.push_back(s);
                        inserted = true;
                    } else {
                        (void)next.push_back(s);
                    }
                    cur = send;
                }
                if (!inserted) (void)next.append(ins);
                segs_.swap(next);
                coalesce_segs(segs_, to_release);
                info_.dwLength += (DWORD)paste_len;
                info_.dwEditCount++;
                edit_gen_++;
                out_pos = (LONG)pos;
            }
        }
    }

    if (lock_err != AVIERR_OK_) {
        release_segs(ins);
        return lock_err;
    }
    release_segs(to_release);
    if (!tt_poke(plPos, out_pos)) return AVIERR_BADPARAM_;
    if (plLength && !tt_poke(plLength, (LONG)paste_len)) return AVIERR_BADPARAM_;
    return AVIERR_OK_;
}

HRESULT EditableStreamImpl::edit_clone(IAVIStream_ **ppResult)
{
    if (!ppResult || !tt_mem_writable(ppResult, sizeof(*ppResult))) return AVIERR_BADPARAM_;
    *ppResult = nullptr;

    AVISTREAMINFOW_ base_info{};
    EditSegVec dup;
    LONG len = 0;
    {
        tt::SysvScopedLock lk(mutex_);
        base_info = info_;
        len = (LONG)info_.dwLength;
        if (!dup.copy_from(segs_)) return AVIERR_MEMORY_;
        for (auto &s : dup) if (s.src) s.src->pin();
    }

    EditableStreamImpl *res = new (std::nothrow) EditableStreamImpl();
    if (!res) {
        release_segs(dup);
        return AVIERR_MEMORY_;
    }
    res->init_from_slice(base_info, std::move(dup), len);
    res->info_.dwStart = base_info.dwStart;
    *ppResult = res;
    return AVIERR_OK_;
}

/* ================================================================== DIB & RLE8/RLE4 decoders + FFmpeg */

static bool decode_rle8(const uint8_t *src, size_t src_len, int32_t w, int32_t h,
                        std::unique_ptr<uint8_t[]> &dst, size_t &dst_len, uint32_t dst_stride)
{
    dst.reset();
    dst_len = 0;
    size_t total = 0;
    if ((src_len > 0 && !src) || w <= 0 || h <= 0 || dst_stride < (uint32_t)w ||
        !tt::checked_mul((size_t)dst_stride, (size_t)h, &total) ||
        !tt::can_alloc_hw(total))
        return false;
    dst.reset(new (std::nothrow) uint8_t[total]());
    if (!dst) return false;
    dst_len = total;
    const uint32_t uw = (uint32_t)w, uh = (uint32_t)h;
    size_t p = 0;
    uint32_t x = 0, y = 0;
    while (src_len - p >= 2) {
        uint8_t b0 = src[p++];
        uint8_t b1 = src[p++];
        if (b0 > 0) {
            uint8_t *row = dst.get() + (size_t)y * (size_t)dst_stride;
            for (uint32_t i = 0; i < b0 && x < uw; i++, x++) row[x] = b1;
        } else {
            if (b1 == 0) { /* EOL */
                x = 0;
                y++;
                if (y >= uh) return true;
            } else if (b1 == 1) { /* EOB */
                return true;
            } else if (b1 == 2) { /* Delta */
                if (src_len - p < 2) return false;
                uint32_t dx = src[p++];
                uint32_t dy = src[p++];
                x = (dx <= uw - x) ? (x + dx) : uw;
                if (dy >= uh - y) return true;
                y += dy;
            } else { /* Absolute mode: b1 literal bytes, padded to word boundary */
                size_t count = b1;
                if (count > src_len - p) return false;
                uint8_t *row = dst.get() + (size_t)y * (size_t)dst_stride;
                for (size_t i = 0; i < count && x < uw; i++, x++) row[x] = src[p + i];
                p += count;
                if ((count & 1) && p < src_len) p++;
            }
        }
    }
    return true;
}

static bool decode_rle4(const uint8_t *src, size_t src_len, int32_t w, int32_t h,
                        std::unique_ptr<uint8_t[]> &dst_idx8, size_t &dst_len, uint32_t dst_stride)
{
    /* Decode to 8-bit palette indices (1 byte/pixel) for clean uniform conversion */
    dst_idx8.reset();
    dst_len = 0;
    size_t total = 0;
    if ((src_len > 0 && !src) || w <= 0 || h <= 0 || dst_stride < (uint32_t)w ||
        !tt::checked_mul((size_t)dst_stride, (size_t)h, &total) ||
        !tt::can_alloc_hw(total))
        return false;
    dst_idx8.reset(new (std::nothrow) uint8_t[total]());
    if (!dst_idx8) return false;
    dst_len = total;
    const uint32_t uw = (uint32_t)w, uh = (uint32_t)h;
    size_t p = 0;
    uint32_t x = 0, y = 0;
    while (src_len - p >= 2) {
        uint8_t b0 = src[p++];
        uint8_t b1 = src[p++];
        if (b0 > 0) {
            uint8_t *row = dst_idx8.get() + (size_t)y * (size_t)dst_stride;
            uint8_t hi = (uint8_t)(b1 >> 4), lo = (uint8_t)(b1 & 0x0F);
            for (uint32_t i = 0; i < b0 && x < uw; i++, x++) row[x] = (i & 1) ? lo : hi;
        } else {
            if (b1 == 0) {
                x = 0;
                y++;
                if (y >= uh) return true;
            } else if (b1 == 1) {
                return true;
            } else if (b1 == 2) {
                if (src_len - p < 2) return false;
                uint32_t dx = src[p++];
                uint32_t dy = src[p++];
                x = (dx <= uw - x) ? (x + dx) : uw;
                if (dy >= uh - y) return true;
                y += dy;
            } else {
                size_t count = b1;
                size_t bytes = (count + 1) / 2;
                if (bytes > src_len - p) return false;
                uint8_t *row = dst_idx8.get() + (size_t)y * (size_t)dst_stride;
                for (size_t i = 0; i < count && x < uw; i++, x++) {
                    uint8_t byte = src[p + (i / 2)];
                    row[x] = (i & 1) ? (uint8_t)(byte & 0x0F) : (uint8_t)(byte >> 4);
                }
                p += bytes;
                if ((bytes & 1) && p < src_len) p++;
            }
        }
    }
    return true;
}

#ifdef TT_HAVE_FFMPEG
struct AviAvFns {
    decltype(&::avcodec_find_decoder) avcodec_find_decoder;
    decltype(&::avcodec_alloc_context3) avcodec_alloc_context3;
    decltype(&::avcodec_open2) avcodec_open2;
    decltype(&::avcodec_send_packet) avcodec_send_packet;
    decltype(&::avcodec_receive_frame) avcodec_receive_frame;
    decltype(&::avcodec_flush_buffers) avcodec_flush_buffers;
    decltype(&::avcodec_free_context) avcodec_free_context;
    decltype(&::av_packet_alloc) av_packet_alloc;
    decltype(&::av_packet_free) av_packet_free;
    decltype(&::av_packet_unref) av_packet_unref;
    decltype(&::av_packet_new_side_data) av_packet_new_side_data;
    decltype(&::av_frame_alloc) av_frame_alloc;
    decltype(&::av_frame_free) av_frame_free;
    decltype(&::av_frame_unref) av_frame_unref;
    decltype(&::av_frame_move_ref) av_frame_move_ref;
    decltype(&::av_mallocz) av_mallocz;
    decltype(&::av_free) av_free;
    decltype(&::sws_getContext) sws_getContext;
    decltype(&::sws_scale) sws_scale;
    decltype(&::sws_freeContext) sws_freeContext;
    bool loaded;
};

static AviAvFns g_avi_av{};
static pthread_once_t g_avi_av_once = PTHREAD_ONCE_INIT;

static void init_avi_av()
{
    void *const *libs = tt_av_libs(TT_AV_NLIBS);
    if (!libs) return;
#define LSYM(idx, name) g_avi_av.name = (decltype(g_avi_av.name))dlsym(libs[idx], #name)
    LSYM(TT_AVC, avcodec_find_decoder);
    LSYM(TT_AVC, avcodec_alloc_context3);
    LSYM(TT_AVC, avcodec_open2);
    LSYM(TT_AVC, avcodec_send_packet);
    LSYM(TT_AVC, avcodec_receive_frame);
    LSYM(TT_AVC, avcodec_flush_buffers);
    LSYM(TT_AVC, avcodec_free_context);
    LSYM(TT_AVC, av_packet_alloc);
    LSYM(TT_AVC, av_packet_free);
    LSYM(TT_AVC, av_packet_unref);
    LSYM(TT_AVC, av_packet_new_side_data);
    LSYM(TT_AVU, av_frame_alloc);
    LSYM(TT_AVU, av_frame_free);
    LSYM(TT_AVU, av_frame_unref);
    LSYM(TT_AVU, av_frame_move_ref);
    LSYM(TT_AVU, av_mallocz);
    LSYM(TT_AVU, av_free);
    LSYM(TT_SWS, sws_getContext);
    LSYM(TT_SWS, sws_scale);
    LSYM(TT_SWS, sws_freeContext);
#undef LSYM
    g_avi_av.loaded = g_avi_av.avcodec_find_decoder && g_avi_av.avcodec_alloc_context3 &&
        g_avi_av.avcodec_open2 && g_avi_av.avcodec_send_packet && g_avi_av.avcodec_receive_frame &&
        g_avi_av.avcodec_flush_buffers && g_avi_av.avcodec_free_context &&
        g_avi_av.av_packet_alloc && g_avi_av.av_packet_free && g_avi_av.av_packet_unref && g_avi_av.av_packet_new_side_data &&
        g_avi_av.av_frame_alloc && g_avi_av.av_frame_free && g_avi_av.av_frame_unref &&
        g_avi_av.av_frame_move_ref &&
        g_avi_av.sws_getContext && g_avi_av.sws_scale && g_avi_av.sws_freeContext;
}

static bool ensure_avi_av()
{
    pthread_once(&g_avi_av_once, init_avi_av);
    return g_avi_av.loaded;
}

static AVCodecID fourcc_to_avcodec(DWORD fcc)
{
    /* Uppercase ASCII letters for case-insensitive FourCC matching */
    auto up = [](uint8_t c) -> uint8_t { return (c >= 'a' && c <= 'z') ? (uint8_t)(c - 32) : c; };
    DWORD u = (DWORD)up((uint8_t)(fcc & 0xFF)) |
              ((DWORD)up((uint8_t)((fcc >> 8) & 0xFF)) << 8) |
              ((DWORD)up((uint8_t)((fcc >> 16) & 0xFF)) << 16) |
              ((DWORD)up((uint8_t)((fcc >> 24) & 0xFF)) << 24);
    switch (u) {
    case make_fourcc('M','J','P','G'):
    case make_fourcc('J','P','E','G'): return AV_CODEC_ID_MJPEG;
    case make_fourcc('C','V','I','D'): return AV_CODEC_ID_CINEPAK;
    case make_fourcc('M','S','V','C'):
    case make_fourcc('C','R','A','M'):
    case make_fourcc('W','H','A','M'): return AV_CODEC_ID_MSVIDEO1;
    case make_fourcc('M','R','L','E'):
    case make_fourcc('R','L','E',' '): return AV_CODEC_ID_MSRLE;
    case make_fourcc('X','V','I','D'):
    case make_fourcc('D','I','V','X'):
    case make_fourcc('D','X','5','0'):
    case make_fourcc('F','M','P','4'):
    case make_fourcc('M','P','4','V'): return AV_CODEC_ID_MPEG4;
    case make_fourcc('D','I','V','3'):
    case make_fourcc('M','P','4','3'): return AV_CODEC_ID_MSMPEG4V3;
    case make_fourcc('M','P','4','2'): return AV_CODEC_ID_MSMPEG4V2;
    case make_fourcc('H','2','6','4'):
    case make_fourcc('A','V','C','1'):
    case make_fourcc('X','2','6','4'): return AV_CODEC_ID_H264;
    case make_fourcc('I','V','3','1'):
    case make_fourcc('I','V','3','2'): return AV_CODEC_ID_INDEO3;
    case make_fourcc('I','V','4','1'): return AV_CODEC_ID_INDEO4;
    case make_fourcc('I','V','5','0'): return AV_CODEC_ID_INDEO5;
    case make_fourcc('V','P','8','0'): return AV_CODEC_ID_VP8;
    case make_fourcc('V','P','9','0'): return AV_CODEC_ID_VP9;
    case make_fourcc('H','F','Y','U'): return AV_CODEC_ID_HUFFYUV;
    case make_fourcc('Z','M','B','V'): return AV_CODEC_ID_ZMBV;
    case make_fourcc('T','S','C','C'): return AV_CODEC_ID_TSCC;
    case make_fourcc('W','M','V','1'): return AV_CODEC_ID_WMV1;
    case make_fourcc('W','M','V','2'): return AV_CODEC_ID_WMV2;
    case make_fourcc('W','M','V','3'): return AV_CODEC_ID_WMV3;
    case make_fourcc('I','4','2','0'):
    case make_fourcc('I','Y','U','V'):
    case make_fourcc('Y','V','1','2'):
    case make_fourcc('Y','U','Y','2'):
    case make_fourcc('U','Y','V','Y'): return AV_CODEC_ID_RAWVIDEO;
    default: return AV_CODEC_ID_NONE;
    }
}
#endif

/* ================================================================== AviGetFrameImpl */

class AviGetFrameImpl final : public IGetFrame_ {
    LONG refs_ = 1;
    pthread_mutex_t mutex_ = PTHREAD_MUTEX_INITIALIZER;
    IAVIStream_ *stream_ = nullptr;

    AviBuf src_fmt_;
    BITMAPINFOHEADER_    src_bih_{};
    BITMAPINFOHEADER_    dst_bih_{};
    uint32_t             dst_stride_ = 0;
    uint32_t             dst_img_size_ = 0;
    std::vector<RGBQUAD_> palette_;

    uint8_t             *out_dib_ = nullptr; /* tt_heap_alloc [BITMAPINFOHEADER_ + optional palette + pixel bits] */
    size_t               out_dib_sz_ = 0;
    uint64_t             fmt_gen_ = 0;
    LONG cached_pos_ = -1;
    bool cached_valid_ = false;
    bool format_ready_ = false;

#ifdef TT_HAVE_FFMPEG
    AVCodecContext *av_ctx_ = nullptr;
    AVFrame        *av_frame_ = nullptr;
    AVFrame        *av_tmp_frame_ = nullptr;
    AVPacket       *av_pkt_ = nullptr;
    SwsContext     *sws_ = nullptr;
    int             sws_w_ = 0, sws_h_ = 0, sws_fmt_ = -1;
    int             sws_dw_ = 0, sws_dh_ = 0, sws_dpix_ = -1;
    LONG            last_ff_pos_ = -1;
    void close_ffmpeg()
    {
        if (g_avi_av.loaded) {
            if (sws_) { g_avi_av.sws_freeContext(sws_); sws_ = nullptr; }
            if (av_frame_) { g_avi_av.av_frame_free(&av_frame_); }
            if (av_tmp_frame_) { g_avi_av.av_frame_free(&av_tmp_frame_); }
            if (av_pkt_) { g_avi_av.av_packet_free(&av_pkt_); }
            if (av_ctx_) { g_avi_av.avcodec_free_context(&av_ctx_); }
        }
        sws_w_ = sws_h_ = sws_dw_ = sws_dh_ = 0;
        sws_fmt_ = sws_dpix_ = -1;
        last_ff_pos_ = -1;
    }
    bool open_ffmpeg_locked();
    bool decode_ffmpeg_packets_locked(LONG feed_from, LONG target_pos, bool need_flush,
                                      std::vector<AviBuf> &pkts);
#endif

    void convert_rgb_to_dst(const uint8_t *src_bits, size_t src_len, uint16_t src_bpp,
                            int32_t sw, int32_t sh_signed, uint32_t src_stride,
                            uint8_t *dst_bits) const;

public:
    explicit AviGetFrameImpl(IAVIStream_ *st) : stream_(st)
    {
        if (stream_) { tt::AppCall app; stream_->AddRef(); }
        __atomic_add_fetch(&g_live_objects, 1, __ATOMIC_RELAXED);
    }

    ~AviGetFrameImpl()
    {
#ifdef TT_HAVE_FFMPEG
        close_ffmpeg();
#endif
        if (out_dib_) { tt_heap_free(out_dib_); out_dib_ = nullptr; out_dib_sz_ = 0; }
        pthread_mutex_destroy(&mutex_);
        __atomic_sub_fetch(&g_live_objects, 1, __ATOMIC_RELAXED);
    }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<AviGetFrameImpl *>(p);
        if (!self || tt_unwind_ending) return;
        if (IAVIStream_ *s = self->stream_) {
            tt::UnwindUndo retry(self, destroy);
            self->stream_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(s);
            retry.end();
        }
        delete self;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IGetFrame_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IGetFrame_ *>(this), static_cast<IGetFrame_ *>(this));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI SetFormat(BITMAPINFOHEADER_ *lpbi, void *lpBits, int x, int y, int dx, int dy) override;
    void   *WINAPI GetFrame(LONG lPos) override;
    HRESULT WINAPI Begin(LONG lStart, LONG lEnd, LONG lRate) override { (void)lStart; (void)lEnd; (void)lRate; return AVIERR_OK_; }
    HRESULT WINAPI End() override { return AVIERR_OK_; }
};

#ifdef TT_HAVE_FFMPEG
bool AviGetFrameImpl::open_ffmpeg_locked()
{
    close_ffmpeg();
    if (!ensure_avi_av()) return false;
    AVCodecID cid = fourcc_to_avcodec(src_bih_.biCompression);
    if (cid == AV_CODEC_ID_NONE) return false;
    const AVCodec *dec = g_avi_av.avcodec_find_decoder(cid);
    if (!dec) return false;
    av_ctx_ = g_avi_av.avcodec_alloc_context3(dec);
    if (!av_ctx_) return false;
    av_ctx_->width  = src_bih_.biWidth;
    av_ctx_->height = src_bih_.biHeight < 0 ? -src_bih_.biHeight : src_bih_.biHeight;
    av_ctx_->codec_tag = src_bih_.biCompression;
    av_ctx_->bits_per_coded_sample = src_bih_.biBitCount;
    if (src_fmt_.size() > sizeof(BITMAPINFOHEADER_)) {
        size_t extra = src_fmt_.size() - sizeof(BITMAPINFOHEADER_);
        if (extra <= (size_t)(INT_MAX - AV_INPUT_BUFFER_PADDING_SIZE) && g_avi_av.av_mallocz) {
            av_ctx_->extradata = (uint8_t *)g_avi_av.av_mallocz(extra + AV_INPUT_BUFFER_PADDING_SIZE);
            if (av_ctx_->extradata) {
                memcpy(av_ctx_->extradata, src_fmt_.data() + sizeof(BITMAPINFOHEADER_), extra);
                av_ctx_->extradata_size = (int)extra;
            }
        }
    }
    if (g_avi_av.avcodec_open2(av_ctx_, dec, nullptr) < 0) {
        close_ffmpeg();
        return false;
    }
    av_frame_     = g_avi_av.av_frame_alloc();
    av_tmp_frame_ = g_avi_av.av_frame_alloc();
    av_pkt_       = g_avi_av.av_packet_alloc();
    if (!av_frame_ || !av_tmp_frame_ || !av_pkt_) {
        close_ffmpeg();
        return false;
    }
    return true;
}

bool AviGetFrameImpl::decode_ffmpeg_packets_locked(LONG feed_from, LONG target_pos, bool need_flush,
                                                   std::vector<AviBuf> &pkts)
{
    if (!av_ctx_ && !open_ffmpeg_locked()) return false;
    if (need_flush) g_avi_av.avcodec_flush_buffers(av_ctx_);

    bool got_target = false;
    g_avi_av.av_frame_unref(av_frame_);
    for (size_t i = 0; i < pkts.size(); i++) {
        int64_t cur = (int64_t)feed_from + (int64_t)i;
        AviBuf &pkt = pkts[i];
        size_t payload_sz = pkt.size() > AV_INPUT_BUFFER_PADDING_SIZE ? pkt.size() - AV_INPUT_BUFFER_PADDING_SIZE : 0;

        g_avi_av.av_packet_unref(av_pkt_);
        av_pkt_->data = pkt.data();
        av_pkt_->size = (int)payload_sz;
        av_pkt_->pts = cur;
        av_pkt_->dts = cur;
        if (!palette_.empty()) tt_av_packet_palette(g_avi_av, av_pkt_, palette_.data(), palette_.size());

        int sr = g_avi_av.avcodec_send_packet(av_ctx_, av_pkt_);
        av_pkt_->data = nullptr;
        av_pkt_->size = 0;
        if (sr >= 0) {
            while (g_avi_av.avcodec_receive_frame(av_ctx_, av_tmp_frame_) == 0) {
                if (cur == (int64_t)target_pos || av_tmp_frame_->pts == (int64_t)target_pos) {
                    g_avi_av.av_frame_unref(av_frame_);
                    g_avi_av.av_frame_move_ref(av_frame_, av_tmp_frame_);
                    got_target = true;
                } else {
                    g_avi_av.av_frame_unref(av_tmp_frame_);
                }
            }
        }
    }
    if (!got_target) return false;
    if (av_frame_->width <= 0 || av_frame_->height <= 0 ||
        av_frame_->format < 0 || !av_frame_->data[0])
        return false;
    last_ff_pos_ = target_pos;

    if (dst_bih_.biBitCount != 24 && dst_bih_.biBitCount != 32) return false;
    AVPixelFormat dst_pix = (dst_bih_.biBitCount == 32) ? AV_PIX_FMT_BGRA : AV_PIX_FMT_BGR24;
    int32_t dw = dst_bih_.biWidth;
    int32_t dh = dst_bih_.biHeight < 0 ? -dst_bih_.biHeight : dst_bih_.biHeight;
    if (!sws_ || sws_w_ != av_frame_->width || sws_h_ != av_frame_->height || sws_fmt_ != av_frame_->format ||
        sws_dw_ != dw || sws_dh_ != dh || sws_dpix_ != (int)dst_pix) {
        if (sws_) g_avi_av.sws_freeContext(sws_);
        sws_ = g_avi_av.sws_getContext(av_frame_->width, av_frame_->height, (AVPixelFormat)av_frame_->format,
                                       dw, dh, dst_pix, SWS_BILINEAR, nullptr, nullptr, nullptr);
        if (!sws_) return false;
        sws_w_ = av_frame_->width;
        sws_h_ = av_frame_->height;
        sws_fmt_ = av_frame_->format;
        sws_dw_ = dw;
        sws_dh_ = dh;
        sws_dpix_ = (int)dst_pix;
    }

    size_t pal_bytes = (dst_bih_.biBitCount == 8) ? (palette_.size() * sizeof(RGBQUAD_)) : 0;
    uint8_t *dst_bits = out_dib_ + sizeof(BITMAPINFOHEADER_) + pal_bytes;
    uint8_t *dst_planes[4] = {};
    int dst_lines[4] = {};
    if (dst_bih_.biHeight > 0) {
        dst_planes[0] = dst_bits + (size_t)(dh - 1) * (size_t)dst_stride_;
        dst_lines[0]  = -(int)dst_stride_;
    } else {
        dst_planes[0] = dst_bits;
        dst_lines[0]  = (int)dst_stride_;
    }
    g_avi_av.sws_scale(sws_, av_frame_->data, av_frame_->linesize, 0, av_frame_->height, dst_planes, dst_lines);
    return true;
}
#endif

void AviGetFrameImpl::convert_rgb_to_dst(const uint8_t *src_bits, size_t src_len, uint16_t src_bpp,
                                         int32_t sw, int32_t sh_signed, uint32_t src_stride,
                                         uint8_t *dst_bits) const
{
    int32_t sh = sh_signed < 0 ? -sh_signed : sh_signed;
    int32_t dw = dst_bih_.biWidth;
    int32_t dh = dst_bih_.biHeight < 0 ? -dst_bih_.biHeight : dst_bih_.biHeight;
    bool src_bottom_up = sh_signed > 0;
    bool dst_bottom_up = dst_bih_.biHeight > 0;
    uint16_t dst_bpp = dst_bih_.biBitCount;

    memset(dst_bits, 0, dst_img_size_);
    int32_t copy_w = std::min(sw, dw);
    int32_t copy_h = std::min(sh, dh);

    for (int32_t y = 0; y < copy_h; y++) {
        /* Logical top-down row y */
        int32_t sy = src_bottom_up ? (sh - 1 - y) : y;
        int32_t dy = dst_bottom_up ? (dh - 1 - y) : y;
        uint64_t src_row_off = (uint64_t)(uint32_t)sy * (uint64_t)src_stride;
        if (src_row_off >= src_len) continue;
        size_t avail = src_len - (size_t)src_row_off;
        const uint8_t *srow = src_bits + src_row_off;
        uint8_t *drow = dst_bits + (size_t)(uint32_t)dy * (size_t)dst_stride_;

        if (src_bpp == dst_bpp && sw == dw && avail >= src_stride) {
            memcpy(drow, srow, std::min(src_stride, dst_stride_));
            continue;
        }

        for (int32_t x = 0; x < copy_w; x++) {
            uint8_t b = 0, g = 0, r = 0, a = 0xFF;
            if (src_bpp == 24) {
                size_t o = (size_t)x * 3;
                if (o + 3 <= avail) { b = srow[o]; g = srow[o + 1]; r = srow[o + 2]; }
            } else if (src_bpp == 32) {
                size_t o = (size_t)x * 4;
                if (o + 4 <= avail) { b = srow[o]; g = srow[o + 1]; r = srow[o + 2]; a = srow[o + 3]; }
            } else if (src_bpp == 16) {
                size_t o = (size_t)x * 2;
                if (o + 2 <= avail) {
                    uint16_t p = rd_le16(srow + o);
                    b = (uint8_t)(((p & 0x1F) * 255) / 31);
                    g = (uint8_t)((((p >> 5) & 0x1F) * 255) / 31);
                    r = (uint8_t)((((p >> 10) & 0x1F) * 255) / 31);
                }
            } else if (src_bpp == 8) {
                if ((size_t)x < avail) {
                    uint8_t idx = srow[x];
                    if (idx < palette_.size()) {
                        b = palette_[idx].rgbBlue;
                        g = palette_[idx].rgbGreen;
                        r = palette_[idx].rgbRed;
                    } else {
                        b = g = r = idx;
                    }
                }
            }

            if (dst_bpp == 24) {
                drow[x * 3 + 0] = b;
                drow[x * 3 + 1] = g;
                drow[x * 3 + 2] = r;
            } else if (dst_bpp == 32) {
                drow[x * 4 + 0] = b;
                drow[x * 4 + 1] = g;
                drow[x * 4 + 2] = r;
                drow[x * 4 + 3] = a;
            } else if (dst_bpp == 16) {
                uint16_t p = (uint16_t)(((r >> 3) << 10) | ((g >> 3) << 5) | (b >> 3));
                wr_le16(drow + x * 2, p);
            } else if (dst_bpp == 8) {
                drow[x] = (src_bpp == 8 && (size_t)x < avail) ? srow[x] : (uint8_t)((r * 30 + g * 59 + b * 11) / 100);
            }
        }
    }
}

HRESULT WINAPI AviGetFrameImpl::SetFormat(BITMAPINFOHEADER_ *lpbi, void *lpBits, int x, int y, int dx, int dy)
{
    (void)lpBits; (void)x; (void)y; (void)dx; (void)dy;
    /* stream_ is immutable after construction until ~AviGetFrameImpl */
    IAVIStream_ *st = stream_;
    if (!st) return AVIERR_BADHANDLE_;
    tt::CallRefs self_refs;
    AddRef();
    self_refs.hold(this);

    /* Read stream info & native format outside mutex_ */
    struct SetFmtStage { AVISTREAMINFOW_ si; LONG fmt_sz; };
    auto *stage = (SetFmtStage *)tt_heap_alloc(sizeof(SetFmtStage), true);
    if (!stage) return AVIERR_MEMORY_;
    self_refs.hold(stage, tt_heap_free);
    HRESULT hr;
    { tt::AppCall app; hr = st->Info(&stage->si, sizeof stage->si); }
    if (hr != AVIERR_OK_ || stage->si.fccType != STREAMTYPE_VIDEO)
        return AVIERR_UNSUPPORTED_;

    { tt::AppCall app; hr = st->ReadFormat((LONG)stage->si.dwStart, nullptr, &stage->fmt_sz); }
    if (hr != AVIERR_OK_ || stage->fmt_sz < (LONG)sizeof(BITMAPINFOHEADER_))
        return AVIERR_BADFORMAT_;
    const LONG alloc_sz = stage->fmt_sz;
    uint8_t *fmt_raw = (uint8_t *)tt_heap_alloc((size_t)alloc_sz, false);
    if (!fmt_raw) return AVIERR_MEMORY_;
    self_refs.hold(fmt_raw, tt_heap_free);
    { tt::AppCall app; hr = st->ReadFormat((LONG)stage->si.dwStart, fmt_raw, &stage->fmt_sz); }
    const LONG fmt_sz = stage->fmt_sz;
    if (hr != AVIERR_OK_ || fmt_sz < (LONG)sizeof(BITMAPINFOHEADER_) || fmt_sz > alloc_sz)
        return hr != AVIERR_OK_ ? hr : AVIERR_BADFORMAT_;
    AviBuf fmt;
    if (!fmt.copy_from(fmt_raw, (size_t)fmt_sz)) return AVIERR_MEMORY_;
    self_refs.undo(fmt_raw);
    self_refs.undo(stage);

    BITMAPINFOHEADER_ sbih{};
    memcpy(&sbih, fmt.data(), sizeof sbih);
    if (sbih.biWidth <= 0 || sbih.biHeight == 0 || sbih.biHeight == INT32_MIN)
        return AVIERR_BADFORMAT_;
    int32_t sh = sbih.biHeight < 0 ? -sbih.biHeight : sbih.biHeight;
    uint32_t src_st_chk = 0, src_sz_chk = 0;
    if (sbih.biBitCount > 0 && sbih.biBitCount <= 32 &&
        !dib_image_bytes(sbih.biWidth, sh, sbih.biBitCount, &src_st_chk, &src_sz_chk))
        return AVIERR_BADFORMAT_;

    /* Extract color table if present */
    std::vector<RGBQUAD_> pal;
    if (sbih.biBitCount <= 8) {
        uint32_t ncolors = sbih.biClrUsed ? sbih.biClrUsed : (1u << sbih.biBitCount);
        if (ncolors > 256) ncolors = 256;
        size_t hdr_sz = sbih.biSize >= sizeof(BITMAPINFOHEADER_) ? (size_t)sbih.biSize : sizeof(BITMAPINFOHEADER_);
        if (hdr_sz < fmt.size()) {
            size_t avail_pal = (fmt.size() - hdr_sz) / sizeof(RGBQUAD_);
            size_t take = std::min((size_t)ncolors, avail_pal);
            pal.resize(take);
            if (take > 0) memcpy(pal.data(), fmt.data() + hdr_sz, take * sizeof(RGBQUAD_));
        }
    }

    /* Determine target output DIB format */
    BITMAPINFOHEADER_ dbih{};
    dbih.biSize = sizeof(BITMAPINFOHEADER_);
    dbih.biPlanes = 1;
    dbih.biCompression = BI_RGB_;

    if (lpbi == nullptr) {
        dbih.biWidth = sbih.biWidth;
        dbih.biHeight = sbih.biHeight;
        if (sbih.biCompression == BI_RGB_ &&
            (sbih.biBitCount == 8 || sbih.biBitCount == 16 || sbih.biBitCount == 24 || sbih.biBitCount == 32)) {
            dbih.biBitCount = sbih.biBitCount;
        } else if ((sbih.biCompression == BI_RLE8_ || sbih.biCompression == BI_RLE4_) && !pal.empty()) {
            dbih.biBitCount = 8;
        } else {
            dbih.biBitCount = 24;
            dbih.biHeight = sh;
        }
    } else if ((uintptr_t)lpbi == AVIGETFRAMEF_BESTDISPLAYFMT_) {
        dbih.biWidth = sbih.biWidth;
        dbih.biHeight = sh;
        dbih.biBitCount = (sbih.biCompression == BI_RGB_ && sbih.biBitCount == 32) ? 32 : 24;
    } else {
        BITMAPINFOHEADER_ req{};
        if (!tt_peek_copy(&req, lpbi, sizeof req)) return AVIERR_BADFORMAT_;
        if (req.biSize < sizeof(BITMAPINFOHEADER_)) return AVIERR_BADFORMAT_;
        if (req.biCompression != BI_RGB_) return AVIERR_UNSUPPORTED_;
        dbih.biWidth  = req.biWidth ? req.biWidth : sbih.biWidth;
        dbih.biHeight = req.biHeight ? req.biHeight : sh;
        dbih.biBitCount = req.biBitCount ? req.biBitCount : 24;
        if (dbih.biBitCount != 8 && dbih.biBitCount != 16 && dbih.biBitCount != 24 && dbih.biBitCount != 32)
            return AVIERR_UNSUPPORTED_;
    }

    uint32_t dstride = 0, dsize = 0;
    if (!dib_image_bytes(dbih.biWidth, dbih.biHeight, dbih.biBitCount, &dstride, &dsize))
        return AVIERR_BADFORMAT_;
    dbih.biSizeImage = dsize;

    /* Verify codec support for compressed formats */
    bool native_ok = (sbih.biCompression == BI_RGB_ &&
                      (sbih.biBitCount == 8 || sbih.biBitCount == 16 || sbih.biBitCount == 24 || sbih.biBitCount == 32)) ||
                     sbih.biCompression == BI_RLE8_ || sbih.biCompression == BI_RLE4_;
    if (!native_ok) {
        if (dbih.biBitCount != 24 && dbih.biBitCount != 32)
            return AVIERR_UNSUPPORTED_;
#ifdef TT_HAVE_FFMPEG
        if (!ensure_avi_av() || fourcc_to_avcodec(sbih.biCompression) == AV_CODEC_ID_NONE)
            return AVIERR_NOCOMPRESSOR_;
#else
        return AVIERR_NOCOMPRESSOR_;
#endif
    }

    if (dbih.biBitCount == 8 && pal.empty()) {
        if (!tt::try_vec_grow(pal, 256u)) return AVIERR_MEMORY_;
        pal.resize(256u);
        for (int i = 0; i < 256; i++) {
            pal[(size_t)i] = { (BYTE)i, (BYTE)i, (BYTE)i, 0 };
        }
    }

    tt::SysvScopedLock lk(mutex_);
    src_fmt_ = std::move(fmt);
    src_bih_ = sbih;
    dst_bih_ = dbih;
    dst_stride_ = dstride;
    dst_img_size_ = dsize;
    palette_ = std::move(pal);
    dst_bih_.biClrUsed = (dbih.biBitCount == 8) ? (DWORD)palette_.size() : 0;

    size_t pal_bytes = (dst_bih_.biBitCount == 8) ? (palette_.size() * sizeof(RGBQUAD_)) : 0;
    size_t need_dib = sizeof(BITMAPINFOHEADER_) + pal_bytes + (size_t)dst_img_size_;
    if (!out_dib_ || out_dib_sz_ < need_dib) {
        uint8_t *nb = (uint8_t *)tt_heap_alloc(need_dib, true);
        if (!nb) {
            format_ready_ = false;
            return AVIERR_MEMORY_;
        }
        if (out_dib_) tt_heap_free(out_dib_);
        out_dib_ = nb;
        out_dib_sz_ = need_dib;
    }
    memcpy(out_dib_, &dst_bih_, sizeof(BITMAPINFOHEADER_));
    if (pal_bytes > 0) memcpy(out_dib_ + sizeof(BITMAPINFOHEADER_), palette_.data(), pal_bytes);

    cached_valid_ = false;
    cached_pos_ = -1;
    format_ready_ = true;
    fmt_gen_++;
#ifdef TT_HAVE_FFMPEG
    close_ffmpeg();
#endif
    return AVIERR_OK_;
}

void *WINAPI AviGetFrameImpl::GetFrame(LONG lPos)
{
    /* stream_ is immutable after construction until ~AviGetFrameImpl */
    IAVIStream_ *st = stream_;
    if (!st) return nullptr;
    {
        tt::SysvScopedLock lk(mutex_);
        if (!format_ready_ || !out_dib_) return nullptr;
        if (cached_valid_ && cached_pos_ == lPos) return out_dib_;
    }
    tt::CallRefs self_refs;
    AddRef();
    self_refs.hold(this);

    struct GetFrameStage { AVISTREAMINFOW_ si; LONG bytes; LONG read_b; };
    auto *stage = (GetFrameStage *)tt_heap_alloc(sizeof(GetFrameStage), true);
    if (!stage) return nullptr;
    self_refs.hold(stage, tt_heap_free);
    HRESULT ihr;
    { tt::AppCall app; ihr = st->Info(&stage->si, sizeof stage->si); }
    if (ihr != AVIERR_OK_ ||
        (int64_t)lPos < (int64_t)stage->si.dwStart || (int64_t)lPos >= (int64_t)stage->si.dwStart + (int64_t)stage->si.dwLength)
        return nullptr;

    DWORD comp = 0;
    uint64_t gen = 0;
    {
        tt::SysvScopedLock lk(mutex_);
        if (!format_ready_ || !out_dib_) return nullptr;
        comp = src_bih_.biCompression;
        gen = fmt_gen_;
    }

    if (comp == BI_RGB_ || comp == BI_RLE8_ || comp == BI_RLE4_) {
        stage->bytes = 0;
        HRESULT rhr;
        { tt::AppCall app; rhr = st->Read(lPos, 1, nullptr, 0, &stage->bytes, nullptr); }
        LONG bytes = stage->bytes;
        if (rhr != AVIERR_OK_ || bytes < 0)
            return nullptr;
        uint8_t *pkt_raw = bytes > 0 ? (uint8_t *)tt_heap_alloc((size_t)bytes, false) : nullptr;
        if (bytes > 0 && !pkt_raw) return nullptr;
        if (pkt_raw) self_refs.hold(pkt_raw, tt_heap_free);
        LONG read_b = 0;
        if (bytes > 0) {
            stage->read_b = 0;
            { tt::AppCall app; rhr = st->Read(lPos, 1, pkt_raw, bytes, &stage->read_b, nullptr); }
            read_b = stage->read_b;
            if (rhr != AVIERR_OK_ || read_b < 0 || read_b > bytes)
                return nullptr;
        }
        AviBuf pkt;
        if (read_b > 0 && !pkt.copy_from(pkt_raw, (size_t)read_b)) return nullptr;
        if (pkt_raw) self_refs.undo(pkt_raw);
        self_refs.undo(stage);

        tt::SysvScopedLock lk(mutex_);
        if (!format_ready_ || !out_dib_ || fmt_gen_ != gen) return nullptr;
        size_t pal_bytes = (dst_bih_.biBitCount == 8) ? (palette_.size() * sizeof(RGBQUAD_)) : 0;
        uint8_t *dst_bits = out_dib_ + sizeof(BITMAPINFOHEADER_) + pal_bytes;

        /* 0-byte drop frame in AVI keeps previous frame if cached */
        if (pkt.empty() && cached_valid_) {
            cached_pos_ = lPos;
            return out_dib_;
        }

        int32_t sw = src_bih_.biWidth;
        int32_t sh = src_bih_.biHeight < 0 ? -src_bih_.biHeight : src_bih_.biHeight;

        if (comp == BI_RGB_) {
            uint32_t sstride = 0;
            if (!dib_stride(sw, src_bih_.biBitCount, &sstride)) return nullptr;
            convert_rgb_to_dst(pkt.data(), pkt.size(), src_bih_.biBitCount, sw, src_bih_.biHeight, sstride, dst_bits);
        } else {
            uint32_t idx_stride = 0;
            if (!dib_stride(sw, 8, &idx_stride)) return nullptr;
            std::unique_ptr<uint8_t[]> decoded;
            size_t decoded_len = 0;
            bool ok = (comp == BI_RLE8_)
                ? decode_rle8(pkt.data(), pkt.size(), sw, sh, decoded, decoded_len, idx_stride)
                : decode_rle4(pkt.data(), pkt.size(), sw, sh, decoded, decoded_len, idx_stride);
            if (!ok) return nullptr;
            convert_rgb_to_dst(decoded.get(), decoded_len, 8, sw, sh /* RLE is bottom-up */, idx_stride, dst_bits);
        }
        cached_pos_ = lPos;
        cached_valid_ = true;
        return out_dib_;
    }

#ifdef TT_HAVE_FFMPEG
    {
        LONG last_pos = -1;
        {
            tt::SysvScopedLock lk(mutex_);
            last_pos = last_ff_pos_;
        }
        bool need_flush = !(last_pos >= 0 && lPos == last_pos + 1);
        LONG feed_from = lPos;
        if (need_flush) {
            LONG kf;
            { tt::AppCall app; kf = st->FindSample(lPos, FIND_PREV_ | FIND_KEY_); }
            feed_from = (kf >= 0 && kf <= lPos) ? kf : lPos;
            if (lPos - feed_from > 300) feed_from = lPos;
        }
        /* Pre-read all required packets OUTSIDE mutex_ with SEH unwind cleanup */
        auto *pkts = new (std::nothrow) std::vector<AviBuf>();
        if (!pkts) return nullptr;
        self_refs.hold(pkts, [](void *p) { delete static_cast<std::vector<AviBuf> *>(p); });
        size_t need_pkts = (size_t)((int64_t)lPos - (int64_t)feed_from + 1);
        if (!tt::try_vec_grow(*pkts, need_pkts)) return nullptr;
        bool read_ok = true;
        for (int64_t cur = feed_from; cur <= (int64_t)lPos; cur++) {
            stage->bytes = 0;
            HRESULT rhr;
            { tt::AppCall app; rhr = st->Read((LONG)cur, 1, nullptr, 0, &stage->bytes, nullptr); }
            LONG bytes = stage->bytes;
            if (rhr != AVIERR_OK_ || bytes < 0 || (size_t)bytes > (size_t)(INT_MAX - AV_INPUT_BUFFER_PADDING_SIZE)) {
                read_ok = false;
                break;
            }
            AviBuf pkt;
            if (bytes > 0) {
                uint8_t *tmp_buf = (uint8_t *)tt_heap_alloc((size_t)bytes, false);
                if (!tmp_buf) { read_ok = false; break; }
                self_refs.hold(tmp_buf, tt_heap_free);
                stage->read_b = 0;
                { tt::AppCall app; rhr = st->Read((LONG)cur, 1, tmp_buf, bytes, &stage->read_b, nullptr); }
                LONG read_b = stage->read_b;
                if (rhr != AVIERR_OK_ || read_b < 0 || read_b > bytes) {
                    self_refs.undo(tmp_buf);
                    read_ok = false;
                    break;
                }
                if (!pkt.alloc((size_t)read_b + AV_INPUT_BUFFER_PADDING_SIZE)) {
                    self_refs.undo(tmp_buf);
                    read_ok = false;
                    break;
                }
                if (read_b > 0) memcpy(pkt.data(), tmp_buf, (size_t)read_b);
                memset(pkt.data() + (size_t)read_b, 0, AV_INPUT_BUFFER_PADDING_SIZE);
                self_refs.undo(tmp_buf);
            } else {
                if (!pkt.alloc(AV_INPUT_BUFFER_PADDING_SIZE)) { read_ok = false; break; }
                memset(pkt.data(), 0, AV_INPUT_BUFFER_PADDING_SIZE);
            }
            if (!tt::try_vec_grow(*pkts, pkts->size() + 1)) { read_ok = false; break; }
            pkts->push_back(std::move(pkt));
        }
        if (!read_ok) return nullptr;

        tt::SysvScopedLock lk(mutex_);
        if (!format_ready_ || !out_dib_ || fmt_gen_ != gen) return nullptr;
        if (!decode_ffmpeg_packets_locked(feed_from, lPos, need_flush, *pkts)) return nullptr;
        cached_pos_ = lPos;
        cached_valid_ = true;
        return out_dib_;
    }
#else
    return nullptr;
#endif
}

/* ================================================================== COM ClassFactory & servers */

static HRESULT create_avi_file_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (outer && !tt_probe_com_iface(outer, 3, true)) return E_INVALIDARG;
    if (outer && !(*piid == IID_IUnknown)) return E_NOINTERFACE;
    AviFileImpl *f = new (std::nothrow) AviFileImpl(false, outer);
    if (!f) return E_OUTOFMEMORY;
    if (outer) {
        *out = f->inner_unknown();
        return S_OK;
    }
    HRESULT hr = f->QueryInterface(*piid, out);
    f->Release();
    return hr;
}

static HRESULT create_wav_file_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (outer && !tt_probe_com_iface(outer, 3, true)) return E_INVALIDARG;
    if (outer && !(*piid == IID_IUnknown)) return E_NOINTERFACE;
    AviFileImpl *f = new (std::nothrow) AviFileImpl(true, outer);
    if (!f) return E_OUTOFMEMORY;
    if (outer) {
        *out = f->inner_unknown();
        return S_OK;
    }
    HRESULT hr = f->QueryInterface(*piid, out);
    f->Release();
    return hr;
}

static HRESULT create_compressed_stream(const GUID &iid, void **out)
{
    CompressedStreamImpl *s = new (std::nothrow) CompressedStreamImpl(nullptr);
    if (!s) return E_OUTOFMEMORY;
    HRESULT hr = s->QueryInterface(iid, out);
    s->Release();
    return hr;
}

class AviClassFactory final : public IClassFactory_ {
    LONG refs_ = 1;
    GUID clsid_;
public:
    explicit AviClassFactory(const GUID &clsid) : clsid_(clsid)
    {
        __atomic_add_fetch(&g_live_objects, 1, __ATOMIC_RELAXED);
    }
    ~AviClassFactory()
    {
        __atomic_sub_fetch(&g_live_objects, 1, __ATOMIC_RELAXED);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IClassFactory) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IClassFactory_ *>(this), static_cast<IClassFactory_ *>(this));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *pUnkOuter, const GUID &riid, void **ppvObject) override
    {
        if (!ppvObject) return E_POINTER;
        *ppvObject = nullptr;
        if (clsid_ == CLSID_AVIFile_) return create_avi_file_agg(pUnkOuter, riid, ppvObject);
        if (clsid_ == CLSID_WAVFile_) return create_wav_file_agg(pUnkOuter, riid, ppvObject);
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        if (clsid_ == CLSID_ICMStream_ || clsid_ == CLSID_ACMStream_) return create_compressed_stream(riid, ppvObject);
        return REGDB_E_CLASSNOTREG;
    }
    HRESULT WINAPI LockServer(BOOL fLock) override
    {
        if (fLock) __atomic_add_fetch(&g_server_locks, 1, __ATOMIC_RELAXED);
        else __atomic_sub_fetch(&g_server_locks, 1, __ATOMIC_RELAXED);
        return S_OK;
    }
};

/* ================================================================== Kernel32 Global* helper for clipboard */

struct KernelGlobalApi {
    void  *(WINAPI *GlobalLock)(HANDLE);
    BOOL   (WINAPI *GlobalUnlock)(HANDLE);
    SIZE_T (WINAPI *GlobalSize)(HANDLE);
    HANDLE (WINAPI *GlobalFree)(HANDLE);
};
static KernelGlobalApi g_kglobal{};
static pthread_once_t g_kglobal_once = PTHREAD_ONCE_INIT;

static void init_kglobal()
{
    g_kglobal.GlobalLock   = tt_GlobalLock;
    g_kglobal.GlobalUnlock = tt_GlobalUnlock;
    g_kglobal.GlobalSize   = tt_GlobalSize;
    g_kglobal.GlobalFree   = tt_GlobalFree;
}

} // namespace tt_avifil_com
using namespace tt_avifil_com;

/* ================================================================== Data exports */

static const GUID exp_CLSID_AVISimpleUnMarshal = CLSID_AVISimpleUnMarshal_;
static const GUID exp_IID_IAVIEditStream       = IID_IAVIEditStream_;
static const GUID exp_IID_IAVIFile             = IID_IAVIFile_;
static const GUID exp_IID_IAVIStream           = IID_IAVIStream_;
static const GUID exp_IID_IGetFrame            = IID_IGetFrame_;

/* ================================================================== COM server exports */

static HRESULT WINAPI tt_avifil32_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    void *z = nullptr;
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv)) || !tt_probe_poke_copy(ppv, &z, sizeof z)) return E_POINTER;
    GUID clsid, iid;
    if (!rclsid || !riid || !tt_probe_read_guid(rclsid, &clsid) || !tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    if (!(clsid == CLSID_AVIFile_ || clsid == CLSID_WAVFile_ ||
          clsid == CLSID_ICMStream_ || clsid == CLSID_ACMStream_))
        return REGDB_E_CLASSNOTREG;
    AviClassFactory *cf = new (std::nothrow) AviClassFactory(clsid);
    if (!cf) return E_OUTOFMEMORY;
    HRESULT hr = cf->QueryInterface(iid, ppv);
    cf->Release();
    return hr;
}

static HRESULT WINAPI tt_avifil32_DllCanUnloadNow(void)
{
    LONG locks = __atomic_load_n(&g_server_locks, __ATOMIC_RELAXED);
    LONG objs  = __atomic_load_n(&g_live_objects, __ATOMIC_RELAXED);
    return (locks <= 0 && objs <= 0) ? S_OK : S_FALSE;
}

static HRESULT WINAPI tt_avifil32_DllRegisterServer(void) { return S_OK; }
static HRESULT WINAPI tt_avifil32_DllUnregisterServer(void) { return S_OK; }

/* ================================================================== Lifecycle exports */

static thread_local LONG tl_avifile_ole_inits = 0;

#define AVI_CACHED_API(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
static void WINAPI tt_AVIFileInit(void)
{
    LONG prev = __atomic_fetch_add(&g_init_count, 1, __ATOMIC_ACQ_REL);
    typedef HRESULT (WINAPI *ole_init_fn)(void *);
    ole_init_fn fn = (ole_init_fn)AVI_CACHED_API("ole32", "OleInitialize");
    if (fn && fn(nullptr) >= 0) {
        tl_avifile_ole_inits++;
    }
    if (prev == 0) tt_set_last_error(0);
}

static void WINAPI tt_AVIFileExit(void)
{
    LONG cur = __atomic_load_n(&g_init_count, __ATOMIC_ACQUIRE);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(&g_init_count, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            break;
    }
    if (tl_avifile_ole_inits > 0) {
        tl_avifile_ole_inits--;
        typedef void (WINAPI *ole_uninit_fn)(void);
        ole_uninit_fn fn = (ole_uninit_fn)AVI_CACHED_API("ole32", "OleUninitialize");
        if (fn) fn();
    }
}

/* ================================================================== File API exports */

static bool avi_com_initialized(void)
{
    if (__atomic_load_n(&g_init_count, __ATOMIC_ACQUIRE) > 0) return true;
    typedef HRESULT (WINAPI *cgat_t)(int *, int *);
    auto fn = (cgat_t)AVI_CACHED_API("ole32", "CoGetApartmentType");
    if (!fn) return true;
    int apt = 0, qual = 0;
    return fn(&apt, &qual) != (HRESULT)0x800401f0u;
}

static HRESULT WINAPI tt_AVIFileOpenW(IAVIFile_ **ppfile, const WCHAR *szFile, UINT uMode, GUID *lpHandler)
{
    IAVIFile_ *z = nullptr;
    if (!ppfile || !tt_mem_writable(ppfile, sizeof(*ppfile)) || !tt_probe_poke_copy(ppfile, &z, sizeof z)) return AVIERR_BADPARAM_;
    bool has_handler = false;
    GUID handler = {};
    if (lpHandler) {
        if (!tt_probe_read_guid(lpHandler, &handler) || !(handler == CLSID_AVIFile_ || handler == CLSID_WAVFile_)) {
            tt_set_last_error(0x36b7u);
            return REGDB_E_CLASSNOTREG_;
        }
        has_handler = true;
    }
    std::u16string fname;
    bool oom = false;
    if (!szFile || !tt_peek_guest_wstr(szFile, fname, false, &oom) || fname.empty()) return oom ? AVIERR_MEMORY_ : AVIERR_BADPARAM_;

    bool wav_mode = false;
    const WCHAR *wname = reinterpret_cast<const WCHAR *>(fname.c_str());
    if (has_handler) {
        if (handler == CLSID_WAVFile_) wav_mode = true;
    } else if ((uMode & OF_CREATE_) && has_wav_extension(wname)) {
        wav_mode = true;
    }

    AviFileImpl *f = new (std::nothrow) AviFileImpl(wav_mode);
    if (!f) return AVIERR_MEMORY_;
    HRESULT hr = f->open_file(wname, uMode);
    if (hr != AVIERR_OK_) {
        f->Release();
        return hr;
    }
    IAVIFile_ *out_f = f;
    if (!tt_probe_poke_copy(ppfile, &out_f, sizeof out_f)) {
        f->Release();
        return AVIERR_BADPARAM_;
    }
    return AVIERR_OK_;
}

static HRESULT WINAPI tt_AVIFileOpenA(IAVIFile_ **ppfile, const char *szFile, UINT uMode, GUID *lpHandler)
{
    IAVIFile_ *z = nullptr;
    if (!ppfile || !tt_mem_writable(ppfile, sizeof(*ppfile)) || !tt_probe_poke_copy(ppfile, &z, sizeof z)) return AVIERR_BADPARAM_;
    GUID handler = {};
    if (lpHandler) {
        if (!tt_probe_read_guid(lpHandler, &handler) || !(handler == CLSID_AVIFile_ || handler == CLSID_WAVFile_)) {
            tt_set_last_error(0x36b7u);
            return REGDB_E_CLASSNOTREG_;
        }
    }
    std::string fname;
    bool oom = false;
    if (!szFile || !tt_peek_guest_astr(szFile, fname, false, &oom) || fname.empty()) return oom ? AVIERR_MEMORY_ : AVIERR_BADPARAM_;
    WCHAR *w = tt_acp2w(fname.c_str(), -1);
    if (!w) return AVIERR_MEMORY_;
    HRESULT hr = tt_AVIFileOpenW(ppfile, w, uMode, lpHandler ? &handler : nullptr);
    free(w);
    return hr;
}

static inline bool avi_vtable_ok(const void *obj, size_t min_slots = 3)
{
    return tt_probe_com_iface(obj, min_slots, true);
}

static ULONG WINAPI tt_AVIFileAddRef(IAVIFile_ *pfile)
{
    if (!avi_vtable_ok(pfile, 3)) return 0;
    tt::AppCall app;
    return pfile->AddRef();
}

static ULONG WINAPI tt_AVIFileRelease(IAVIFile_ *pfile)
{
    if (!avi_vtable_ok(pfile, 3)) return 0;
    tt::AppCall app;
    return pfile->Release();
}

static HRESULT WINAPI tt_AVIFileInfoW(IAVIFile_ *pfile, AVIFILEINFOW_ *pfi, LONG lSize)
{
    if (!avi_vtable_ok(pfile, 4)) return AVIERR_BADHANDLE_;
    tt::AppCall app;
    return pfile->Info(pfi, lSize);
}

static HRESULT WINAPI tt_AVIFileInfoA(IAVIFile_ *pfile, AVIFILEINFOA_ *pfi, LONG lSize)
{
    if (lSize < (LONG)sizeof(AVIFILEINFOA_)) return AVIERR_BADSIZE_;
    if (!avi_vtable_ok(pfile, 4)) return AVIERR_BADHANDLE_;
    if (!pfi || !tt_mem_writable(pfi, sizeof(*pfi))) return AVIERR_BADPARAM_;
    auto *w = (AVIFILEINFOW_ *)tt_heap_alloc(sizeof(AVIFILEINFOW_), true);
    if (!w) return AVIERR_MEMORY_;
    HRESULT hr;
    {
        tt::UnwindUndo wu(w, tt_heap_free);
        tt::AppCall app;
        hr = pfile->Info(w, sizeof *w);
    }
    AVIFILEINFOA_ a{};
    if (hr == AVIERR_OK_) file_info_w_to_a(*w, a);
    tt_heap_free(w);
    if (hr != AVIERR_OK_) return hr;
    if (!tt_poke_copy(pfi, &a, sizeof a)) return AVIERR_BADPARAM_;
    return AVIERR_OK_;
}

static HRESULT WINAPI tt_AVIFileGetStream(IAVIFile_ *pfile, IAVIStream_ **ppavi, DWORD fccType, LONG lParam)
{
    if (ppavi) {
        if (!tt_mem_writable(ppavi, sizeof(*ppavi))) return AVIERR_BADPARAM_;
        *ppavi = nullptr;
    }
    if (!avi_vtable_ok(pfile, 5)) return AVIERR_BADHANDLE_;
    tt::AppCall app;
    return pfile->GetStream(ppavi, fccType, lParam);
}

static HRESULT WINAPI tt_AVIFileCreateStreamW(IAVIFile_ *pfile, IAVIStream_ **ppavi, AVISTREAMINFOW_ *psi)
{
    if (ppavi) {
        if (!tt_mem_writable(ppavi, sizeof(*ppavi))) return AVIERR_BADPARAM_;
        *ppavi = nullptr;
    }
    if (!avi_vtable_ok(pfile, 6)) return AVIERR_BADHANDLE_;
    tt::AppCall app;
    return pfile->CreateStream(ppavi, psi);
}

static HRESULT WINAPI tt_AVIFileCreateStreamA(IAVIFile_ *pfile, IAVIStream_ **ppavi, AVISTREAMINFOA_ *psi)
{
    if (ppavi) {
        if (!tt_mem_writable(ppavi, sizeof(*ppavi))) return AVIERR_BADPARAM_;
        *ppavi = nullptr;
    }
    if (!avi_vtable_ok(pfile, 6)) return AVIERR_BADHANDLE_;
    AVISTREAMINFOA_ in_a{};
    if (!psi || !tt_peek_copy(&in_a, psi, sizeof in_a)) return AVIERR_BADPARAM_;
    auto *w = (AVISTREAMINFOW_ *)tt_heap_alloc(sizeof(AVISTREAMINFOW_), true);
    if (!w) return AVIERR_MEMORY_;
    stream_info_a_to_w(in_a, *w);
    HRESULT hr;
    {
        tt::UnwindUndo wu(w, tt_heap_free);
        tt::AppCall app;
        hr = pfile->CreateStream(ppavi, w);
    }
    tt_heap_free(w);
    return hr;
}

static HRESULT WINAPI tt_AVIFileWriteData(IAVIFile_ *pfile, DWORD ckid, void *lpData, LONG cbData)
{
    if (!avi_vtable_ok(pfile, 7)) return AVIERR_BADHANDLE_;
    tt::AppCall app;
    return pfile->WriteData(ckid, lpData, cbData);
}

static HRESULT WINAPI tt_AVIFileReadData(IAVIFile_ *pfile, DWORD ckid, void *lpData, LONG *lpcbData)
{
    if (!avi_vtable_ok(pfile, 8)) return AVIERR_BADHANDLE_;
    tt::AppCall app;
    return pfile->ReadData(ckid, lpData, lpcbData);
}

static HRESULT WINAPI tt_AVIFileEndRecord(IAVIFile_ *pfile)
{
    if (!avi_vtable_ok(pfile, 9)) return AVIERR_BADHANDLE_;
    tt::AppCall app;
    return pfile->EndRecord();
}

static HRESULT WINAPI tt_AVIMakeFileFromStreams(IAVIFile_ **ppfile, int nStreams, IAVIStream_ **ppStreams)
{
    if (!ppfile || !tt_mem_writable(ppfile, sizeof(*ppfile)) ||
        nStreams < 0 || (nStreams > 0 && !ppStreams))
        return AVIERR_BADPARAM_;
    *ppfile = nullptr;
    if (nStreams > 0 && !tt_probe_read_array(ppStreams, (size_t)nStreams, sizeof(IAVIStream_ *)))
        return AVIERR_BADPARAM_;
    IAVIStream_ **raw = nStreams > 0 ? (IAVIStream_ **)calloc((size_t)nStreams, sizeof(IAVIStream_ *)) : nullptr;
    if (nStreams > 0 && !raw) return AVIERR_MEMORY_;
    tt::UnwindUndo raw_u(raw, free);
    auto free_raw = [&]() { raw_u.end(); free(raw); raw = nullptr; };
    if (nStreams > 0 && !tt_peek_copy(raw, ppStreams, (size_t)nStreams * sizeof(IAVIStream_ *))) {
        free_raw();
        return AVIERR_BADPARAM_;
    }
    for (int i = 0; i < nStreams; i++) {
        if (!avi_vtable_ok(raw[(size_t)i], 5)) { free_raw(); return AVIERR_BADHANDLE_; }
    }
    tt::BoxVec<tt::ComBox<IAVIStream_>> vec;
    if (!vec.v || !tt::try_vec_grow(*vec.v, (size_t)nStreams)) { free_raw(); return AVIERR_MEMORY_; }
    for (int i = 0; i < nStreams; i++) {
        tt::ComBox<IAVIStream_> b = tt::ComBox<IAVIStream_>::retain(raw[(size_t)i]);
        if (!b) { free_raw(); return AVIERR_MEMORY_; }
        vec.v->push_back(std::move(b));
    }
    free_raw();
    TmpFileImpl *tf = new (std::nothrow) TmpFileImpl(std::move(*vec.v));
    if (!tf) return AVIERR_MEMORY_;
    if (!tt_poke(ppfile, static_cast<IAVIFile_ *>(tf))) {
        tf->Release();
        return AVIERR_BADPARAM_;
    }
    return AVIERR_OK_;
}

static const char g_avi_filter_spec[] =
    "All Multimedia Files\0*.avi;*.wav\0"
    "Video for Windows (*.avi)\0*.avi\0"
    "Waveform Audio (*.wav)\0*.wav\0"
    "All Files (*.*)\0*.*\0";

static HRESULT WINAPI tt_AVIBuildFilterW(WCHAR *szFilter, LONG cbFilter, BOOL fSaving)
{
    (void)fSaving;
    if (!szFilter) return AVIERR_BADPARAM_;
    if (cbFilter < 0) return AVIERR_BADSIZE_;
    tt_set_last_error(0);
    if (cbFilter == 0) return AVIERR_OK_;

    /* g_avi_filter_spec already ends with \0 plus C-string NUL = double NUL */
    size_t needed = sizeof(g_avi_filter_spec);
    if ((size_t)cbFilter < needed) {
        if (tt_mem_writable(szFilter, sizeof(WCHAR))) szFilter[0] = 0;
        if (cbFilter >= 2 && tt_mem_writable(szFilter, 2 * sizeof(WCHAR))) szFilter[1] = 0;
        return AVIERR_BUFFERTOOSMALL_;
    }
    if (!tt_mem_writable(szFilter, needed * sizeof(WCHAR))) return AVIERR_BUFFERTOOSMALL_;
    for (size_t i = 0; i < needed; i++) szFilter[i] = (WCHAR)(unsigned char)g_avi_filter_spec[i];
    return AVIERR_OK_;
}

static HRESULT WINAPI tt_AVIBuildFilterA(char *szFilter, LONG cbFilter, BOOL fSaving)
{
    (void)fSaving;
    if (!szFilter) return AVIERR_BADPARAM_;
    if (cbFilter < 0) return AVIERR_BADSIZE_;
    tt_set_last_error(0);
    if (cbFilter == 0) return AVIERR_OK_;
    size_t needed = sizeof(g_avi_filter_spec);
    if ((size_t)cbFilter < needed) {
        (void)tt_poke_zero(szFilter, cbFilter >= 2 ? 2u : 1u);
        return AVIERR_BUFFERTOOSMALL_;
    }
    if (!tt_poke_copy(szFilter, g_avi_filter_spec, needed)) return AVIERR_BUFFERTOOSMALL_;
    return AVIERR_OK_;
}

/* ================================================================== Clipboard exports */

static HRESULT WINAPI tt_AVIClearClipboard(void)
{
    if (__atomic_load_n(&g_init_count, __ATOMIC_ACQUIRE) == 0) {
        tt_set_last_error(0);
        return E_FAIL;
    }
    ClipFileBox *old = nullptr;
    {
        tt::SysvScopedLock lk(g_clip_mutex);
        old = g_clip_file;
        g_clip_file = nullptr;
    }
    if (old) old->unpin();
    return AVIERR_OK_;
}

static HRESULT WINAPI tt_AVIPutFileOnClipboard(IAVIFile_ *pfile)
{
    if (!pfile) {
        ClipFileBox *old = nullptr;
        {
            tt::SysvScopedLock lk(g_clip_mutex);
            old = g_clip_file;
            g_clip_file = nullptr;
        }
        if (old) old->unpin();
        return AVIERR_OK_;
    }
    if (!avi_vtable_ok(pfile, 3)) return AVIERR_BADHANDLE_;
    { tt::AppCall app; pfile->AddRef(); }
    ClipFileBox *nb = new (std::nothrow) ClipFileBox(pfile);
    if (!nb) { { tt::AppCall app; pfile->Release(); } return AVIERR_MEMORY_; }
    ClipFileBox *old = nullptr;
    {
        tt::SysvScopedLock lk(g_clip_mutex);
        old = g_clip_file;
        g_clip_file = nb;
    }
    if (old) old->unpin();
    return AVIERR_OK_;
}

static HRESULT WINAPI tt_AVIGetFromClipboard(IAVIFile_ **ppfile)
{
    if (!ppfile || !tt_mem_writable(ppfile, sizeof(*ppfile))) return E_POINTER;
    *ppfile = nullptr;
    ClipFileBox *box = nullptr;
    {
        tt::SysvScopedLock lk(g_clip_mutex);
        if (!g_clip_file) return AVIERR_NODATA_;
        box = g_clip_file;
        box->pin();
    }
    tt::UnwindUndo box_undo(box, [](void *p) { static_cast<ClipFileBox *>(p)->unpin(); });
    if (!tt::com_addref_safe(box->file)) {
        box_undo.end();
        box->unpin();
        return AVIERR_BADHANDLE_;
    }
    IAVIFile_ *f = box->file;
    box_undo.end();
    box->unpin();
    if (!tt_poke(ppfile, f)) {
        tt::com_release_safe(f);
        return E_POINTER;
    }
    return AVIERR_OK_;
}

static HRESULT WINAPI tt_AVIMakeStreamFromClipboard(UINT cfFormat, HANDLE hGlobal, IAVIStream_ **ppstream)
{
    if (cfFormat != CF_DIB_ && cfFormat != CF_WAVE_) return AVIERR_UNSUPPORTED_;
    if (!ppstream || !tt_mem_writable(ppstream, sizeof(*ppstream))) return AVIERR_BADPARAM_;
    *ppstream = nullptr;
    if (!hGlobal) return AVIERR_BADHANDLE_;
    pthread_once(&g_kglobal_once, init_kglobal);
    if (!g_kglobal.GlobalLock || !g_kglobal.GlobalUnlock || !g_kglobal.GlobalSize) return AVIERR_INTERNAL_;

    SIZE_T gsz = g_kglobal.GlobalSize(hGlobal);
    if (gsz == 0) return AVIERR_BADFORMAT_;
    const uint8_t *ptr = (const uint8_t *)g_kglobal.GlobalLock(hGlobal);
    if (!ptr) return AVIERR_BADHANDLE_;

    HRESULT hr = AVIERR_UNSUPPORTED_;
    if (cfFormat == CF_DIB_) {
        if (gsz >= sizeof(BITMAPINFOHEADER_)) {
            BITMAPINFOHEADER_ bih{};
            memcpy(&bih, ptr, sizeof bih);
            size_t hdr_sz = bih.biSize;
            uint32_t pal_entries = (bih.biBitCount <= 8) ? (bih.biClrUsed ? bih.biClrUsed : (1u << bih.biBitCount)) : 0;
            if (pal_entries > 256) pal_entries = 256;
            uint64_t fmt_sz = (uint64_t)hdr_sz + (uint64_t)pal_entries * sizeof(RGBQUAD_);
            if (hdr_sz >= sizeof(BITMAPINFOHEADER_) && fmt_sz <= gsz && fmt_sz <= (uint64_t)INT32_MAX &&
                gsz - (size_t)fmt_sz <= (size_t)INT32_MAX &&
                bih.biWidth > 0 && bih.biHeight != 0 && bih.biHeight != INT32_MIN) {
                AviBuf fmt, bits;
                if (!fmt.copy_from(ptr, (size_t)fmt_sz) ||
                    !bits.copy_from(ptr + (size_t)fmt_sz, (size_t)gsz - (size_t)fmt_sz)) {
                    hr = AVIERR_MEMORY_;
                } else {
                    AVISTREAMINFOW_ si{};
                    si.fccType = STREAMTYPE_VIDEO;
                    si.fccHandler = COMPTYPE_DIB;
                    si.dwScale = 1;
                    si.dwRate = 1;
                    si.dwLength = 1;
                    si.dwSuggestedBufferSize = (DWORD)bits.size();
                    si.rcFrame.right = bih.biWidth;
                    si.rcFrame.bottom = bih.biHeight < 0 ? -bih.biHeight : bih.biHeight;
                    MemoryStreamImpl *ms = new (std::nothrow) MemoryStreamImpl(si, std::move(fmt), std::move(bits));
                    if (ms) { *ppstream = ms; hr = AVIERR_OK_; }
                    else hr = AVIERR_MEMORY_;
                }
            } else {
                hr = AVIERR_BADFORMAT_;
            }
        } else {
            hr = AVIERR_BADFORMAT_;
        }
    } else if (cfFormat == CF_WAVE_) {
        if (gsz >= 12 && rd_le32(ptr) == FCC_RIFF && rd_le32(ptr + 8) == FCC_WAVE && rd_le32(ptr + 4) >= 4) {
            uint64_t end = std::min<uint64_t>((uint64_t)gsz, 8ULL + (uint64_t)rd_le32(ptr + 4));
            AviBuf fmt, data;
            bool oom = false;
            uint64_t pos = 12;
            while (pos <= end && end - pos >= 8) {
                DWORD fcc = rd_le32(ptr + pos);
                DWORD sz  = rd_le32(ptr + pos + 4);
                if ((uint64_t)sz > end - (pos + 8)) break;
                if (fcc == FCC_FMT && sz >= 16 && sz <= (DWORD)INT32_MAX) {
                    if (!fmt.copy_from(ptr + pos + 8, sz)) { oom = true; break; }
                } else if (fcc == FCC_DATA) {
                    if (!data.copy_from(ptr + pos + 8, sz)) { oom = true; break; }
                }
                uint64_t step = 8ULL + (uint64_t)sz + ((uint64_t)sz & 1ULL);
                if (step > end - pos) break;
                pos += step;
            }
            if (oom) {
                hr = AVIERR_MEMORY_;
            } else if (fmt.size() >= 16) {
                DWORD srate = rd_le32(fmt.data() + 4);
                WORD align  = rd_le16(fmt.data() + 12);
                AVISTREAMINFOW_ si{};
                si.fccType = STREAMTYPE_AUDIO;
                si.dwScale = 1;
                si.dwRate  = srate ? srate : 1;
                si.dwSampleSize = align ? align : 1;
                si.dwLength = (DWORD)(data.size() / si.dwSampleSize);
                si.dwSuggestedBufferSize = (DWORD)data.size();
                MemoryStreamImpl *ms = new (std::nothrow) MemoryStreamImpl(si, std::move(fmt), std::move(data));
                if (ms) { *ppstream = ms; hr = AVIERR_OK_; }
                else hr = AVIERR_MEMORY_;
            } else {
                hr = AVIERR_BADFORMAT_;
            }
        } else {
            hr = AVIERR_BADFORMAT_;
        }
    }

    g_kglobal.GlobalUnlock(hGlobal);
    return hr;
}

/* ================================================================== Stream API exports */

static ULONG WINAPI tt_AVIStreamAddRef(IAVIStream_ *pavi)
{
    if (!avi_vtable_ok(pavi, 3)) return 0;
    tt::AppCall app;
    return pavi->AddRef();
}

static ULONG WINAPI tt_AVIStreamRelease(IAVIStream_ *pavi)
{
    if (!avi_vtable_ok(pavi, 3)) return 0;
    tt::AppCall app;
    return pavi->Release();
}

static HRESULT WINAPI tt_AVIStreamInfoW(IAVIStream_ *pavi, AVISTREAMINFOW_ *psi, LONG lSize)
{
    if (!avi_vtable_ok(pavi, 5)) return AVIERR_BADHANDLE_;
    tt::AppCall app;
    return pavi->Info(psi, lSize);
}

static HRESULT WINAPI tt_AVIStreamInfoA(IAVIStream_ *pavi, AVISTREAMINFOA_ *psi, LONG lSize)
{
    if (!avi_vtable_ok(pavi, 5)) return AVIERR_BADHANDLE_;
    if (!psi || !tt_mem_writable(psi, sizeof(*psi))) return AVIERR_BADPARAM_;
    if (lSize < 0) return AVIERR_BADSIZE_;
    if ((size_t)lSize < sizeof(AVISTREAMINFOA_)) return AVIERR_BUFFERTOOSMALL_;
    AVISTREAMINFOW_ w{};
    HRESULT hr = avi_stream_info_guest(pavi, &w);
    if (hr != AVIERR_OK_) return hr;
    AVISTREAMINFOA_ a{};
    stream_info_w_to_a(w, a);
    if (!tt_poke_copy(psi, &a, sizeof a)) return AVIERR_BADPARAM_;
    return AVIERR_OK_;
}

static LONG WINAPI tt_AVIStreamStart(IAVIStream_ *pavi)
{
    if (!avi_vtable_ok(pavi, 5)) return -1;
    AVISTREAMINFOW_ si{};
    if (avi_stream_info_guest(pavi, &si) != AVIERR_OK_) return -1;
    return (LONG)si.dwStart;
}

static LONG WINAPI tt_AVIStreamLength(IAVIStream_ *pavi)
{
    if (!avi_vtable_ok(pavi, 5)) return -1;
    AVISTREAMINFOW_ si{};
    if (avi_stream_info_guest(pavi, &si) != AVIERR_OK_) return -1;
    return (LONG)si.dwLength;
}

static LONG WINAPI tt_AVIStreamSampleToTime(IAVIStream_ *pavi, LONG lSample)
{
    if (!avi_vtable_ok(pavi, 5)) return -1;
    AVISTREAMINFOW_ si{};
    if (avi_stream_info_guest(pavi, &si) != AVIERR_OK_ || si.dwRate == 0) return -1;
    if (si.dwScale == 0 || lSample == 0) return 0;
    int64_t end = (int64_t)si.dwStart + (int64_t)si.dwLength;
    if (si.dwLength > 0 && (int64_t)lSample > end)
        lSample = (LONG)std::min<int64_t>(end, (int64_t)INT32_MAX);

    bool neg = (lSample < 0);
    uint64_t mag = neg ? (uint64_t)(-(int64_t)lSample) : (uint64_t)lSample;
    bool round_up = (si.dwRate / si.dwScale >= 1000);
    uint64_t scale_ms = (uint64_t)si.dwScale * 1000ULL;
    uint64_t ms = muldiv_u64(mag, scale_ms, (uint64_t)si.dwRate, !neg && round_up);
    if (neg) {
        return ms >= (uint64_t)INT32_MAX + 1ULL ? INT32_MIN : -(LONG)ms;
    }
    return ms > (uint64_t)INT32_MAX ? INT32_MAX : (LONG)ms;
}

static LONG WINAPI tt_AVIStreamTimeToSample(IAVIStream_ *pavi, LONG lTime)
{
    if (!avi_vtable_ok(pavi, 5) || lTime < 0) return -1;
    AVISTREAMINFOW_ si{};
    if (avi_stream_info_guest(pavi, &si) != AVIERR_OK_ || si.dwScale == 0) return -1;
    if (lTime == 0 || si.dwRate == 0) return 0;

    uint64_t den = (uint64_t)si.dwScale * 1000ULL;
    bool round_up = (si.dwRate / si.dwScale >= 1000);
    uint64_t sample = muldiv_u64((uint64_t)si.dwRate, (uint64_t)lTime, den, round_up);
    return sample > (uint64_t)INT32_MAX ? INT32_MAX : (LONG)sample;
}

static HRESULT avi_qi_guest(IAVIStream_ *pavi, const GUID &iid, void **out)
{
    *out = nullptr;
    struct QiStage { GUID iid; void *res; };
    auto *qs = (QiStage *)tt_heap_alloc(sizeof(QiStage), true);
    if (!qs) return E_OUTOFMEMORY;
    qs->iid = iid;
    HRESULT qhr;
    {
        tt::UnwindUndo qs_undo(qs, tt_heap_free);
        tt::AppCall app;
        qhr = pavi->QueryInterface(qs->iid, &qs->res);
    }
    *out = qs->res;
    tt_heap_free(qs);
    return qhr;
}

static HRESULT WINAPI tt_AVIStreamBeginStreaming(IAVIStream_ *pavi, LONG lStart, LONG lEnd, LONG lRate)
{
    if (!avi_vtable_ok(pavi, 3)) return AVIERR_BADHANDLE_;
    IAVIStreaming_ *s = nullptr;
    HRESULT qhr = avi_qi_guest(pavi, IID_IAVIStreaming_, (void **)&s);
    if (qhr != S_OK || !s) return AVIERR_OK_;
    tt::CallRefs refs;
    refs.hold(s, [](void *p) { tt::com_release_safe(static_cast<IAVIStreaming_ *>(p)); });
    if (!avi_vtable_ok(s, 4)) return AVIERR_OK_;
    HRESULT hr;
    { tt::AppCall app; hr = s->Begin(lStart, lEnd, lRate); }
    return hr;
}

static HRESULT WINAPI tt_AVIStreamEndStreaming(IAVIStream_ *pavi)
{
    if (!avi_vtable_ok(pavi, 3)) return AVIERR_BADHANDLE_;
    IAVIStreaming_ *s = nullptr;
    HRESULT qhr = avi_qi_guest(pavi, IID_IAVIStreaming_, (void **)&s);
    if (qhr != S_OK || !s) return AVIERR_OK_;
    tt::CallRefs refs;
    refs.hold(s, [](void *p) { tt::com_release_safe(static_cast<IAVIStreaming_ *>(p)); });
    if (!avi_vtable_ok(s, 5)) return AVIERR_OK_;
    HRESULT hr;
    { tt::AppCall app; hr = s->End(); }
    return hr;
}

static HRESULT WINAPI tt_AVIStreamRead(IAVIStream_ *pavi, LONG lStart, LONG lSamples, void *lpBuffer, LONG cbBuffer, LONG *plBytes, LONG *plSamples)
{
    if (!avi_vtable_ok(pavi, 9)) return AVIERR_BADHANDLE_;
    tt::AppCall app;
    return pavi->Read(lStart, lSamples, lpBuffer, cbBuffer, plBytes, plSamples);
}

static HRESULT WINAPI tt_AVIStreamWrite(IAVIStream_ *pavi, LONG lStart, LONG lSamples, void *lpBuffer, LONG cbBuffer, DWORD dwFlags, LONG *plSampWritten, LONG *plBytesWritten)
{
    if (!avi_vtable_ok(pavi, 10)) return AVIERR_BADHANDLE_;
    tt::AppCall app;
    return pavi->Write(lStart, lSamples, lpBuffer, cbBuffer, dwFlags, plSampWritten, plBytesWritten);
}

static HRESULT WINAPI tt_AVIStreamReadFormat(IAVIStream_ *pavi, LONG lPos, void *lpFormat, LONG *lpcbFormat)
{
    if (!avi_vtable_ok(pavi, 7)) return AVIERR_BADHANDLE_;
    tt::AppCall app;
    return pavi->ReadFormat(lPos, lpFormat, lpcbFormat);
}

static HRESULT WINAPI tt_AVIStreamSetFormat(IAVIStream_ *pavi, LONG lPos, void *lpFormat, LONG cbFormat)
{
    if (!avi_vtable_ok(pavi, 8)) return AVIERR_BADHANDLE_;
    tt::AppCall app;
    return pavi->SetFormat(lPos, lpFormat, cbFormat);
}

static HRESULT WINAPI tt_AVIStreamReadData(IAVIStream_ *pavi, DWORD fcc, void *lp, LONG *lpcb)
{
    if (!avi_vtable_ok(pavi, 12)) return AVIERR_BADHANDLE_;
    tt::AppCall app;
    return pavi->ReadData(fcc, lp, lpcb);
}

static HRESULT WINAPI tt_AVIStreamWriteData(IAVIStream_ *pavi, DWORD fcc, void *lp, LONG cb)
{
    if (!avi_vtable_ok(pavi, 13)) return AVIERR_BADHANDLE_;
    tt::AppCall app;
    return pavi->WriteData(fcc, lp, cb);
}

static LONG WINAPI tt_AVIStreamFindSample(IAVIStream_ *pavi, LONG lPos, LONG lFlags)
{
    if (!avi_vtable_ok(pavi, 6)) return -1;
    tt::AppCall app;
    return pavi->FindSample(lPos, lFlags);
}

static HRESULT WINAPI tt_AVIStreamOpenFromFileW(IAVIStream_ **ppavi, const WCHAR *szFile, DWORD fccType, LONG lParam, UINT mode, GUID *pclsidHandler)
{
    if (!ppavi) return AVIERR_BADPARAM_;
    if (!avi_com_initialized()) return (HRESULT)0x800401f0u; /* CO_E_NOTINITIALIZED */
    if (!tt_mem_writable(ppavi, sizeof(*ppavi))) return AVIERR_BADPARAM_;
    *ppavi = nullptr;
    std::u16string wfile;
    bool woom = false;
    if (!szFile || !tt_peek_guest_wstr(szFile, wfile, false, &woom))
        return woom ? AVIERR_MEMORY_ : AVIERR_BADPARAM_;
    IAVIFile_ *file = nullptr;
    HRESULT hr = tt_AVIFileOpenW(&file, (const WCHAR *)wfile.c_str(), mode, pclsidHandler);
    if (hr != AVIERR_OK_) return hr;
    hr = file->GetStream(ppavi, fccType, lParam);
    file->Release();
    return hr;
}

static HRESULT WINAPI tt_AVIStreamOpenFromFileA(IAVIStream_ **ppavi, const char *szFile, DWORD fccType, LONG lParam, UINT mode, GUID *pclsidHandler)
{
    if (!szFile) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return REGDB_E_CLASSNOTREG_;
    }
    if (!ppavi) return AVIERR_BADPARAM_;
    if (!avi_com_initialized()) return (HRESULT)0x800401f0u; /* CO_E_NOTINITIALIZED */
    if (!tt_mem_writable(ppavi, sizeof(*ppavi))) return AVIERR_BADPARAM_;
    std::string sfile;
    bool oom = false;
    if (!tt_peek_guest_astr(szFile, sfile, false, &oom)) return oom ? AVIERR_MEMORY_ : AVIERR_BADPARAM_;
    *ppavi = nullptr;
    if (sfile.size() > (size_t)INT_MAX) return AVIERR_MEMORY_;
    WCHAR *w = tt_acp2w(sfile.data(), (int)sfile.size());
    std::string().swap(sfile);
    if (!w) return AVIERR_MEMORY_;
    tt::UnwindUndo w_undo(w, free);
    HRESULT hr = tt_AVIStreamOpenFromFileW(ppavi, w, fccType, lParam, mode, pclsidHandler);
    w_undo.end();
    free(w);
    return hr;
}

static HRESULT WINAPI tt_AVIStreamCreate(IAVIStream_ **ppavi, LONG lParam1, LONG lParam2, GUID *pclsidHandler)
{
    if (pclsidHandler && !avi_clsid_is_known_stream(pclsidHandler)) {
        tt_set_last_error(0x36b7u);
        return REGDB_E_CLASSNOTREG_;
    }
    if (!ppavi) return !pclsidHandler ? REGDB_E_CLASSNOTREG_ : AVIERR_BADPARAM_;
    if (!tt_mem_writable(ppavi, sizeof(*ppavi))) return AVIERR_BADPARAM_;
    *ppavi = nullptr;
    if (!pclsidHandler) {
        EditableStreamImpl *es = new (std::nothrow) EditableStreamImpl();
        if (!es) return AVIERR_MEMORY_;
        *ppavi = es;
        return AVIERR_OK_;
    }
    CompressedStreamImpl *cs = new (std::nothrow) CompressedStreamImpl(nullptr);
    if (!cs) return AVIERR_MEMORY_;
    tt::CallRefs refs;
    refs.hold(cs);
    HRESULT hr = cs->Create((LONG_PTR)lParam1, (LONG_PTR)lParam2);
    if (hr != AVIERR_OK_) return hr;
    if (!tt_poke(ppavi, static_cast<IAVIStream_ *>(cs))) return AVIERR_BADPARAM_;
    refs.give(cs);
    return AVIERR_OK_;
}

static HRESULT WINAPI tt_AVIMakeCompressedStream(IAVIStream_ **ppsCompressed, IAVIStream_ *ppsSource, AVICOMPRESSOPTIONS_ *lpOptions, GUID *pclsidHandler)
{
    if (!ppsCompressed || !tt_mem_writable(ppsCompressed, sizeof(*ppsCompressed))) return AVIERR_BADPARAM_;
    *ppsCompressed = nullptr;
    if (pclsidHandler && !avi_clsid_is_known_stream(pclsidHandler)) {
        tt_set_last_error(0x36b7u);
        return REGDB_E_CLASSNOTREG_;
    }
    if (!avi_vtable_ok(ppsSource, 9)) return AVIERR_BADHANDLE_;
    if (lpOptions) {
        AVICOMPRESSOPTIONS_ opt{};
        if (!tt_peek_copy(&opt, lpOptions, sizeof opt)) return AVIERR_BADPARAM_;
        if (opt.fccHandler != 0 && opt.fccHandler != COMPTYPE_DIB &&
            opt.fccHandler != make_fourcc('N', 'O', 'N', 'E'))
            return AVIERR_NOCOMPRESSOR_;
    }
    CompressedStreamImpl *cs = new (std::nothrow) CompressedStreamImpl(ppsSource);
    if (!cs) return AVIERR_MEMORY_;
    if (!tt_poke(ppsCompressed, static_cast<IAVIStream_ *>(cs))) {
        cs->Release();
        return AVIERR_BADPARAM_;
    }
    return AVIERR_OK_;
}

/* ================================================================== Save API exports */

static INT_PTR WINAPI tt_AVISaveOptions(HANDLE hwnd, UINT uFlags, int nStreams, IAVIStream_ **ppavi, AVICOMPRESSOPTIONS_ **plpOptions)
{
    (void)uFlags;
    if (hwnd) {
        typedef BOOL (WINAPI *is_win_fn)(HANDLE);
        is_win_fn is_win = (is_win_fn)AVI_CACHED_API("user32", "IsWindow");
        if (is_win && !is_win(hwnd)) {
            tt_set_last_error(1400u /* ERROR_INVALID_WINDOW_HANDLE */);
            return FALSE;
        }
    }
    if (nStreams <= 0 || !ppavi || !plpOptions) return FALSE;
    if (!tt_probe_read_array(ppavi, (size_t)nStreams, sizeof(IAVIStream_ *)) ||
        !tt_probe_read_array(plpOptions, (size_t)nStreams, sizeof(AVICOMPRESSOPTIONS_ *)))
        return FALSE;
    tt::CallRefs opt_refs;
    auto *s_snap = (IAVIStream_ **)calloc((size_t)nStreams, sizeof(IAVIStream_ *));
    auto *o_snap = (AVICOMPRESSOPTIONS_ **)calloc((size_t)nStreams, sizeof(AVICOMPRESSOPTIONS_ *));
    if (!s_snap || !o_snap) { free(s_snap); free(o_snap); return FALSE; }
    opt_refs.hold(s_snap, free);
    opt_refs.hold(o_snap, free);
    if (!tt_peek_copy(s_snap, ppavi, (size_t)nStreams * sizeof(IAVIStream_ *)) ||
        !tt_peek_copy(o_snap, plpOptions, (size_t)nStreams * sizeof(AVICOMPRESSOPTIONS_ *)))
        return FALSE;
    for (int i = 0; i < nStreams; i++) {
        if (o_snap[i]) {
            AVICOMPRESSOPTIONS_ opt{};
            if (!tt_mem_writable(o_snap[i], sizeof(opt)) || !tt_peek_copy(&opt, o_snap[i], sizeof(opt)))
                return FALSE;
            AVISTREAMINFOW_ si{};
            HRESULT ihr = avi_vtable_ok(s_snap[i], 5) ? avi_stream_info_guest(s_snap[i], &si) : AVIERR_BADHANDLE_;
            if (ihr == AVIERR_OK_) {
                opt.fccType = si.fccType;
                if (opt.fccHandler == 0 && si.fccType == STREAMTYPE_VIDEO)
                    opt.fccHandler = COMPTYPE_DIB;
                if (!tt_poke_copy(o_snap[i], &opt, sizeof(opt))) return FALSE;
            }
        }
    }
    /* Non-interactive headless runtime: accept uncompressed/current options */
    return TRUE;
}

static HRESULT WINAPI tt_AVISaveOptionsFree(int nStreams, AVICOMPRESSOPTIONS_ **plpOptions)
{
    if (nStreams < 0 || (nStreams > 0 && !plpOptions)) return AVIERR_BADPARAM_;
    if (nStreams > 0 && !tt_probe_read_array(plpOptions, (size_t)nStreams, sizeof(AVICOMPRESSOPTIONS_ *)))
        return AVIERR_BADPARAM_;
    pthread_once(&g_kglobal_once, init_kglobal);
    for (int i = 0; i < nStreams; i++) {
        AVICOMPRESSOPTIONS_ *op = nullptr;
        if (!tt_peek_copy(&op, plpOptions + i, sizeof op)) return AVIERR_BADPARAM_;
        if (!op) continue;
        AVICOMPRESSOPTIONS_ opt{};
        if (!tt_mem_writable(op, sizeof opt) || !tt_peek_copy(&opt, op, sizeof opt)) return AVIERR_BADPARAM_;
        if (opt.lpFormat) {
            if (g_kglobal.GlobalFree) g_kglobal.GlobalFree((HANDLE)opt.lpFormat);
            else tt_heap_free(opt.lpFormat);
            opt.lpFormat = nullptr;
            opt.cbFormat = 0;
        }
        if (opt.lpParms) {
            if (g_kglobal.GlobalFree) g_kglobal.GlobalFree((HANDLE)opt.lpParms);
            else tt_heap_free(opt.lpParms);
            opt.lpParms = nullptr;
            opt.cbParms = 0;
        }
        if (!tt_poke_copy(op, &opt, sizeof opt)) return AVIERR_BADPARAM_;
    }
    return AVIERR_OK_;
}

static HRESULT avi_save_vw_core(const WCHAR *szFile, GUID *pclsidHandler, AVISAVECALLBACK_ lpfnCallback,
                                int nStreams, IAVIStream_ *const *in_streams, AVICOMPRESSOPTIONS_ *const *in_opts)
{
    for (int i = 0; i < nStreams; i++) {
        if (!avi_vtable_ok(in_streams[i], 9)) return AVIERR_BADHANDLE_;
    }

    IAVIFile_ *out_file = nullptr;
    HRESULT hr = tt_AVIFileOpenW(&out_file, szFile, OF_CREATE_ | OF_WRITE_, pclsidHandler);
    if (hr != AVIERR_OK_) return hr;

    tt::CallRefs save_refs;
    save_refs.hold(out_file);

    auto *src_streams = (IAVIStream_ **)calloc((size_t)nStreams, sizeof(IAVIStream_ *));
    auto *dst_streams = (IAVIStream_ **)calloc((size_t)nStreams, sizeof(IAVIStream_ *));
    if (!src_streams || !dst_streams) { free(src_streams); free(dst_streams); return AVIERR_MEMORY_; }
    save_refs.hold(src_streams, free);
    save_refs.hold(dst_streams, free);
    size_t infos_bytes = 0;
    if (!tt::checked_mul((size_t)nStreams, sizeof(AVISTREAMINFOW_), &infos_bytes)) return AVIERR_MEMORY_;
    AVISTREAMINFOW_ *infos = (AVISTREAMINFOW_ *)tt_heap_alloc(infos_bytes, true);
    if (!infos) return AVIERR_MEMORY_;
    save_refs.hold(infos, [](void *p) { tt_heap_free(p); });
    struct SaveScalars { LONG fmt_sz, got_fmt_sz, need, got_b, got_s; };
    auto *sc = (SaveScalars *)tt_heap_alloc(sizeof(SaveScalars), true);
    if (!sc) return AVIERR_MEMORY_;
    save_refs.hold(sc, [](void *p) { tt_heap_free(p); });

    for (int i = 0; i < nStreams && hr == AVIERR_OK_; i++) {
        AVICOMPRESSOPTIONS_ opt_snap{};
        bool has_opt = false;
        if (in_opts && in_opts[i]) {
            if (!tt_peek_copy(&opt_snap, in_opts[i], sizeof opt_snap)) { hr = AVIERR_BADPARAM_; break; }
            has_opt = true;
        }
        if (has_opt && opt_snap.fccHandler != 0) {
            hr = tt_AVIMakeCompressedStream(&src_streams[i], in_streams[i], &opt_snap, nullptr);
        } else {
            { tt::AppCall app; in_streams[i]->AddRef(); }
            src_streams[i] = in_streams[i];
        }
        if (hr != AVIERR_OK_) break;
        save_refs.hold(src_streams[i], [](void *p) { tt::AppCall app; static_cast<IAVIStream_ *>(p)->Release(); });

        { tt::AppCall app; hr = src_streams[i]->Info(&infos[i], sizeof(AVISTREAMINFOW_)); }
        if (hr != AVIERR_OK_) break;

        sc->fmt_sz = 0;
        { tt::AppCall app; hr = src_streams[i]->ReadFormat((LONG)infos[i].dwStart, nullptr, &sc->fmt_sz); }
        LONG fmt_sz = sc->fmt_sz;
        if (hr != AVIERR_OK_ || fmt_sz <= 0) {
            hr = AVIERR_BADFORMAT_;
            break;
        }
        uint8_t *fmt = (uint8_t *)tt_heap_alloc((size_t)fmt_sz, false);
        if (!fmt) {
            hr = AVIERR_MEMORY_;
            break;
        }
        tt::UnwindUndo fmt_undo(fmt, [](void *p) { tt_heap_free(p); });
        sc->got_fmt_sz = fmt_sz;
        { tt::AppCall app; hr = src_streams[i]->ReadFormat((LONG)infos[i].dwStart, fmt, &sc->got_fmt_sz); }
        LONG got_fmt_sz = sc->got_fmt_sz;
        if (hr != AVIERR_OK_) {
            fmt_undo.end();
            tt_heap_free(fmt);
            break;
        }
        if (got_fmt_sz <= 0 || (size_t)got_fmt_sz > (size_t)fmt_sz) {
            fmt_undo.end();
            tt_heap_free(fmt);
            hr = AVIERR_BADFORMAT_;
            break;
        }

        AVISTREAMINFOW_ out_si = infos[i];
        out_si.dwStart = 0;
        out_si.dwLength = 0;
        hr = out_file->CreateStream(&dst_streams[i], &out_si);
        if (hr != AVIERR_OK_) {
            fmt_undo.end();
            tt_heap_free(fmt);
            break;
        }
        save_refs.hold(dst_streams[i]);

        hr = dst_streams[i]->SetFormat(0, fmt, got_fmt_sz);
        fmt_undo.end();
        tt_heap_free(fmt);
    }

    uint8_t *buf = nullptr;
    size_t buf_cap = 0;
    auto ensure_buf = [&](size_t need) -> bool {
        if (need <= buf_cap) return true;
        uint8_t *nb = (uint8_t *)tt_heap_alloc(need, false);
        if (!nb) return false;
        if (buf) save_refs.undo(buf);
        buf = nb;
        buf_cap = need;
        save_refs.hold(buf, [](void *p) { tt_heap_free(p); });
        return true;
    };
    for (int i = 0; i < nStreams && hr == AVIERR_OK_; i++) {
        const AVISTREAMINFOW_ &si = infos[i];
        int64_t pos = (int64_t)si.dwStart;
        int64_t end = pos + (int64_t)si.dwLength;
        int64_t out_pos = 0;

        if (si.dwSampleSize == 0) {
            for (; pos < end && hr == AVIERR_OK_; pos++, out_pos++) {
                sc->need = 0;
                { tt::AppCall app; hr = src_streams[i]->Read((LONG)pos, 1, nullptr, 0, &sc->need, nullptr); }
                LONG need = sc->need;
                if (hr != AVIERR_OK_) break;
                if (need < 0) { hr = AVIERR_BADFORMAT_; break; }
                if (need > 0 && !ensure_buf((size_t)need)) { hr = AVIERR_MEMORY_; break; }
                sc->got_b = 0; sc->got_s = 0;
                { tt::AppCall app; hr = src_streams[i]->Read((LONG)pos, 1, need ? buf : nullptr, need, &sc->got_b, &sc->got_s); }
                LONG got_b = sc->got_b;
                if (hr != AVIERR_OK_) break;
                if (got_b < 0 || got_b > need) { hr = AVIERR_INTERNAL_; break; }
                LONG kpos;
                { tt::AppCall app; kpos = src_streams[i]->FindSample((LONG)pos, FIND_PREV_ | FIND_KEY_); }
                DWORD flags = (kpos == (LONG)pos) ? AVIIF_KEYFRAME_ : 0;
                hr = dst_streams[i]->Write((LONG)out_pos, 1, got_b ? buf : nullptr, got_b, flags, nullptr, nullptr);
                if (hr == AVIERR_OK_ && lpfnCallback && si.dwLength > 0) {
                    int pct = (int)(((uint64_t)(out_pos + 1) * 100ULL) / si.dwLength);
                    BOOL abort_save;
                    { tt::AppCall app; abort_save = lpfnCallback(pct); }
                    if (abort_save) hr = AVIERR_USERABORT_;
                }
            }
        } else {
            int64_t chunk_samples = (int64_t)std::max<uint32_t>(1u, 65536u / si.dwSampleSize);
            while (pos < end && hr == AVIERR_OK_) {
                int64_t take = std::min(chunk_samples, end - pos);
                uint64_t need = (uint64_t)take * (uint64_t)si.dwSampleSize;
                if (need > (uint64_t)INT32_MAX || !ensure_buf((size_t)need)) { hr = AVIERR_MEMORY_; break; }
                sc->got_b = 0; sc->got_s = 0;
                { tt::AppCall app; hr = src_streams[i]->Read((LONG)pos, (LONG)take, buf, (LONG)need, &sc->got_b, &sc->got_s); }
                LONG got_b = sc->got_b, got_s = sc->got_s;
                if (hr != AVIERR_OK_ || got_s <= 0) break;
                if (got_b < 0 || (uint64_t)got_b > need || got_s > take) { hr = AVIERR_INTERNAL_; break; }
                hr = dst_streams[i]->Write((LONG)out_pos, got_s, buf, got_b, AVIIF_KEYFRAME_, nullptr, nullptr);
                pos += got_s;
                out_pos += got_s;
                if (hr == AVIERR_OK_ && lpfnCallback && si.dwLength > 0) {
                    int pct = (int)(((uint64_t)out_pos * 100ULL) / si.dwLength);
                    BOOL abort_save;
                    { tt::AppCall app; abort_save = lpfnCallback(pct); }
                    if (abort_save) hr = AVIERR_USERABORT_;
                }
            }
        }
    }

    return hr;
}

static HRESULT WINAPI tt_AVISaveVW(const WCHAR *szFile, GUID *pclsidHandler, AVISAVECALLBACK_ lpfnCallback,
                                   int nStreams, IAVIStream_ **ppavi, AVICOMPRESSOPTIONS_ **plpOptions)
{
    if (nStreams < 0 || (size_t)nStreams > AVI_RIFF_MAX_STREAMS)
        return AVIERR_INTERNAL_;
    if (pclsidHandler && !avi_clsid_is_known_file(pclsidHandler)) {
        tt_set_last_error(0x36b7u);
        return REGDB_E_CLASSNOTREG_;
    }
    std::u16string fsnap;
    bool oom = false;
    if (!szFile || !tt_peek_guest_wstr(szFile, fsnap, false, &oom))
        return oom ? AVIERR_MEMORY_ : AVIERR_BADPARAM_;
    if (fsnap.empty() || nStreams <= 0 || !ppavi)
        return AVIERR_BADPARAM_;
    if (!tt_probe_read_array(ppavi, (size_t)nStreams, sizeof(IAVIStream_ *)))
        return AVIERR_BADPARAM_;
    if (plpOptions && !tt_probe_read_array(plpOptions, (size_t)nStreams, sizeof(AVICOMPRESSOPTIONS_ *)))
        return AVIERR_BADPARAM_;
    if (lpfnCallback && !tt_code_callable((const void *)lpfnCallback))
        return AVIERR_BADPARAM_;
    size_t fchars = 0, fbytes = 0;
    if (!tt::checked_add(fsnap.size(), (size_t)1u, &fchars) ||
        !tt::checked_mul(fchars, sizeof(WCHAR), &fbytes))
        return AVIERR_MEMORY_;
    tt::CallRefs snap_refs;
    auto *wfile = (WCHAR *)malloc(fbytes);
    if (!wfile) return AVIERR_MEMORY_;
    memcpy(wfile, fsnap.c_str(), fbytes);
    std::u16string().swap(fsnap);
    snap_refs.hold(wfile, free);
    auto *in_streams = (IAVIStream_ **)calloc((size_t)nStreams, sizeof(IAVIStream_ *));
    if (!in_streams) return AVIERR_MEMORY_;
    snap_refs.hold(in_streams, free);
    if (!tt_peek_copy(in_streams, ppavi, (size_t)nStreams * sizeof(IAVIStream_ *)))
        return AVIERR_BADPARAM_;
    AVICOMPRESSOPTIONS_ **in_opts = nullptr;
    if (plpOptions) {
        in_opts = (AVICOMPRESSOPTIONS_ **)calloc((size_t)nStreams, sizeof(AVICOMPRESSOPTIONS_ *));
        if (!in_opts) return AVIERR_MEMORY_;
        snap_refs.hold(in_opts, free);
        if (!tt_peek_copy(in_opts, plpOptions, (size_t)nStreams * sizeof(AVICOMPRESSOPTIONS_ *)))
            return AVIERR_BADPARAM_;
    }
    return avi_save_vw_core(wfile, pclsidHandler, lpfnCallback, nStreams, in_streams, in_opts);
}

static HRESULT WINAPI tt_AVISaveVA(const char *szFile, GUID *pclsidHandler, AVISAVECALLBACK_ lpfnCallback,
                                   int nStreams, IAVIStream_ **ppavi, AVICOMPRESSOPTIONS_ **plpOptions)
{
    if (nStreams < 0 || (size_t)nStreams > AVI_RIFF_MAX_STREAMS)
        return AVIERR_INTERNAL_;
    if (pclsidHandler && !avi_clsid_is_known_file(pclsidHandler)) {
        tt_set_last_error(0x36b7u);
        return REGDB_E_CLASSNOTREG_;
    }
    if (!szFile) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return REGDB_E_CLASSNOTREG_;
    }
    std::string sfile;
    bool oom = false;
    if (!tt_peek_guest_astr(szFile, sfile, false, &oom)) return oom ? AVIERR_MEMORY_ : AVIERR_BADPARAM_;
    if (sfile.empty()) return AVIERR_BADPARAM_;
    if (sfile.size() > (size_t)INT_MAX) return AVIERR_MEMORY_;
    WCHAR *w = tt_acp2w(sfile.data(), (int)sfile.size());
    std::string().swap(sfile);
    if (!w) return AVIERR_MEMORY_;
    tt::UnwindUndo w_undo(w, free);
    HRESULT hr = tt_AVISaveVW(w, pclsidHandler, lpfnCallback, nStreams, ppavi, plpOptions);
    w_undo.end();
    free(w);
    return hr;
}

static HRESULT CDECL tt_AVISaveW(const WCHAR *szFile, GUID *pclsidHandler, AVISAVECALLBACK_ lpfnCallback,
                                 int nStreams, IAVIStream_ *pavi, AVICOMPRESSOPTIONS_ *lpOptions, ...)
{
    if (nStreams < 0 || (size_t)nStreams > AVI_RIFF_MAX_STREAMS)
        return AVIERR_INTERNAL_;
    std::u16string fsnap;
    bool oom = false;
    if (!szFile || !tt_peek_guest_wstr(szFile, fsnap, false, &oom))
        return oom ? AVIERR_MEMORY_ : AVIERR_BADPARAM_;
    if (fsnap.empty() || nStreams <= 0)
        return AVIERR_BADPARAM_;
    if (pclsidHandler && !avi_clsid_is_known_file(pclsidHandler)) {
        tt_set_last_error(0x36b7u);
        return REGDB_E_CLASSNOTREG_;
    }
    if (lpfnCallback && !tt_code_callable((const void *)lpfnCallback))
        return AVIERR_BADPARAM_;
    size_t fchars = 0, fbytes = 0;
    if (!tt::checked_add(fsnap.size(), (size_t)1u, &fchars) ||
        !tt::checked_mul(fchars, sizeof(WCHAR), &fbytes))
        return AVIERR_MEMORY_;
    tt::CallRefs va_refs;
    auto *wfile = (WCHAR *)malloc(fbytes);
    if (!wfile) return AVIERR_MEMORY_;
    memcpy(wfile, fsnap.c_str(), fbytes);
    std::u16string().swap(fsnap);
    va_refs.hold(wfile, free);
    auto *streams = (IAVIStream_ **)calloc((size_t)nStreams, sizeof(IAVIStream_ *));
    auto *opts = (AVICOMPRESSOPTIONS_ **)calloc((size_t)nStreams, sizeof(AVICOMPRESSOPTIONS_ *));
    if (!streams || !opts) { free(streams); free(opts); return AVIERR_MEMORY_; }
    va_refs.hold(streams, free);
    va_refs.hold(opts, free);
    streams[0] = pavi;
    opts[0] = lpOptions;
    tt_va_list ap;
    tt_va_start(ap, lpOptions);
    for (int i = 1; i < nStreams; i++) {
        streams[(size_t)i] = __builtin_va_arg(ap, IAVIStream_ *);
        opts[(size_t)i]    = __builtin_va_arg(ap, AVICOMPRESSOPTIONS_ *);
    }
    tt_va_end(ap);
    return avi_save_vw_core(wfile, pclsidHandler, lpfnCallback, nStreams, streams, opts);
}

static HRESULT CDECL tt_AVISaveA(const char *szFile, GUID *pclsidHandler, AVISAVECALLBACK_ lpfnCallback,
                                 int nStreams, IAVIStream_ *pavi, AVICOMPRESSOPTIONS_ *lpOptions, ...)
{
    if (nStreams < 0 || (size_t)nStreams > AVI_RIFF_MAX_STREAMS)
        return AVIERR_INTERNAL_;
    std::string fsnap;
    bool oom = false;
    if (!szFile || !tt_peek_guest_astr(szFile, fsnap, false, &oom))
        return oom ? AVIERR_MEMORY_ : AVIERR_BADPARAM_;
    if (fsnap.empty() || nStreams <= 0)
        return AVIERR_BADPARAM_;
    if (fsnap.size() > (size_t)INT_MAX) return AVIERR_MEMORY_;
    if (pclsidHandler && !avi_clsid_is_known_file(pclsidHandler)) {
        tt_set_last_error(0x36b7u);
        return REGDB_E_CLASSNOTREG_;
    }
    if (lpfnCallback && !tt_code_callable((const void *)lpfnCallback))
        return AVIERR_BADPARAM_;
    tt::CallRefs va_refs;
    auto *streams = (IAVIStream_ **)calloc((size_t)nStreams, sizeof(IAVIStream_ *));
    auto *opts = (AVICOMPRESSOPTIONS_ **)calloc((size_t)nStreams, sizeof(AVICOMPRESSOPTIONS_ *));
    if (!streams || !opts) { free(streams); free(opts); return AVIERR_MEMORY_; }
    va_refs.hold(streams, free);
    va_refs.hold(opts, free);
    streams[0] = pavi;
    opts[0] = lpOptions;
    tt_va_list ap;
    tt_va_start(ap, lpOptions);
    for (int i = 1; i < nStreams; i++) {
        streams[(size_t)i] = __builtin_va_arg(ap, IAVIStream_ *);
        opts[(size_t)i]    = __builtin_va_arg(ap, AVICOMPRESSOPTIONS_ *);
    }
    tt_va_end(ap);
    WCHAR *w = tt_acp2w(fsnap.data(), (int)fsnap.size());
    std::string().swap(fsnap);
    if (!w) return AVIERR_MEMORY_;
    va_refs.hold(w, free);
    return avi_save_vw_core(w, pclsidHandler, lpfnCallback, nStreams, streams, opts);
}

/* ================================================================== IGetFrame API exports */

static IGetFrame_ *WINAPI tt_AVIStreamGetFrameOpen(IAVIStream_ *pavi, BITMAPINFOHEADER_ *lpbiWanted)
{
    if (!avi_vtable_ok(pavi, 9)) return nullptr;
    AviGetFrameImpl *gf = new (std::nothrow) AviGetFrameImpl(pavi);
    if (!gf) return nullptr;
    tt::CallRefs refs;
    refs.hold(gf);
    if (gf->SetFormat(lpbiWanted, nullptr, 0, 0, -1, -1) != AVIERR_OK_) return nullptr;
    refs.give(gf);
    return gf;
}

static void *WINAPI tt_AVIStreamGetFrame(IGetFrame_ *pg, LONG lPos)
{
    if (!avi_vtable_ok(pg, 4)) return nullptr;
    tt::AppCall app;
    return pg->GetFrame(lPos);
}

static HRESULT WINAPI tt_AVIStreamGetFrameClose(IGetFrame_ *pg)
{
    if (!pg) return AVIERR_OK_;
    if (!avi_vtable_ok(pg, 3)) return AVIERR_BADHANDLE_;
    { tt::AppCall app; pg->Release(); }
    return AVIERR_OK_;
}

/* ================================================================== EditableStream API exports */

static HRESULT WINAPI tt_CreateEditableStream(IAVIStream_ **ppsEditable, IAVIStream_ *psSource)
{
    IAVIStream_ *z = nullptr;
    if (!ppsEditable || !tt_mem_writable(ppsEditable, sizeof(*ppsEditable)) || !tt_probe_poke_copy(ppsEditable, &z, sizeof z)) return AVIERR_BADPARAM_;
    if (psSource && !tt_probe_com_slots(psSource, { 4 })) return AVIERR_BADHANDLE_;
    EditableStreamImpl *es = new (std::nothrow) EditableStreamImpl();
    if (!es) return AVIERR_MEMORY_;
    tt::CallRefs refs;
    refs.hold(es);
    HRESULT hr = es->init_from_source(psSource);
    if (hr != AVIERR_OK_) return hr;
    IAVIStream_ *out_es = es;
    if (!tt_probe_poke_copy(ppsEditable, &out_es, sizeof out_es)) return AVIERR_BADPARAM_;
    refs.give(es);
    return AVIERR_OK_;
}

static void release_edit_iface(void *p)
{
    tt::com_release_safe(static_cast<IAVIEditStream_ *>(p));
}

static HRESULT WINAPI tt_EditStreamClone(IAVIStream_ *pavi, IAVIStream_ **ppResult)
{
    if (!avi_vtable_ok(pavi, 3)) return AVIERR_BADHANDLE_;
    if (!ppResult) return AVIERR_BADPARAM_;
    IAVIEditStream_ *ed = nullptr;
    HRESULT qhr = avi_qi_guest(pavi, IID_IAVIEditStream_, (void **)&ed);
    if (qhr != S_OK || !ed) return AVIERR_UNSUPPORTED_;
    tt::CallRefs refs;
    refs.hold(ed, release_edit_iface);
    if (!avi_vtable_ok(ed, 7)) return AVIERR_UNSUPPORTED_;
    HRESULT hr;
    { tt::AppCall app; hr = ed->Clone(ppResult); }
    return hr;
}

static HRESULT WINAPI tt_EditStreamCopy(IAVIStream_ *pavi, LONG *plStart, LONG *plLength, IAVIStream_ **ppResult)
{
    if (!avi_vtable_ok(pavi, 3)) return AVIERR_BADHANDLE_;
    if (!plStart || !plLength || !ppResult) return AVIERR_BADPARAM_;
    IAVIEditStream_ *ed = nullptr;
    HRESULT qhr = avi_qi_guest(pavi, IID_IAVIEditStream_, (void **)&ed);
    if (qhr != S_OK || !ed) return AVIERR_UNSUPPORTED_;
    tt::CallRefs refs;
    refs.hold(ed, release_edit_iface);
    if (!avi_vtable_ok(ed, 5)) return AVIERR_UNSUPPORTED_;
    HRESULT hr;
    { tt::AppCall app; hr = ed->Copy(plStart, plLength, ppResult); }
    return hr;
}

static HRESULT WINAPI tt_EditStreamCut(IAVIStream_ *pavi, LONG *plStart, LONG *plLength, IAVIStream_ **ppResult)
{
    if (!avi_vtable_ok(pavi, 3)) return AVIERR_BADHANDLE_;
    if (!plStart || !plLength) return AVIERR_BADPARAM_;
    IAVIEditStream_ *ed = nullptr;
    HRESULT qhr = avi_qi_guest(pavi, IID_IAVIEditStream_, (void **)&ed);
    if (qhr != S_OK || !ed) return AVIERR_UNSUPPORTED_;
    tt::CallRefs refs;
    refs.hold(ed, release_edit_iface);
    if (!avi_vtable_ok(ed, 4)) return AVIERR_UNSUPPORTED_;
    HRESULT hr;
    { tt::AppCall app; hr = ed->Cut(plStart, plLength, ppResult); }
    return hr;
}

static HRESULT WINAPI tt_EditStreamPaste(IAVIStream_ *pavi, LONG *plPos, LONG *plLength, IAVIStream_ *pstream, LONG lStart, LONG lEnd)
{
    if (!avi_vtable_ok(pavi, 3)) return AVIERR_BADHANDLE_;
    if (pstream && !avi_vtable_ok(pstream, 9)) return AVIERR_BADHANDLE_;
    if (!plPos) return AVIERR_BADPARAM_;
    IAVIEditStream_ *ed = nullptr;
    HRESULT qhr = avi_qi_guest(pavi, IID_IAVIEditStream_, (void **)&ed);
    if (qhr != S_OK || !ed) return AVIERR_UNSUPPORTED_;
    tt::CallRefs refs;
    refs.hold(ed, release_edit_iface);
    if (!avi_vtable_ok(ed, 6)) return AVIERR_UNSUPPORTED_;
    HRESULT hr;
    { tt::AppCall app; hr = ed->Paste(plPos, plLength, pstream, lStart, lEnd); }
    return hr;
}

static HRESULT WINAPI tt_EditStreamSetInfoW(IAVIStream_ *pavi, AVISTREAMINFOW_ *lpInfo, LONG cbInfo)
{
    if (!avi_vtable_ok(pavi, 14)) return AVIERR_BADHANDLE_;
    if (cbInfo < (LONG)sizeof(AVISTREAMINFOW_)) return AVIERR_BADSIZE_;
    if (!lpInfo || !tt_mem_readable(lpInfo, sizeof(*lpInfo))) return AVIERR_BADPARAM_;
    IAVIEditStream_ *ed = nullptr;
    HRESULT qhr = avi_qi_guest(pavi, IID_IAVIEditStream_, (void **)&ed);
    if (qhr == S_OK && ed) {
        tt::CallRefs refs;
        refs.hold(ed, release_edit_iface);
        if (avi_vtable_ok(ed, 8)) {
            HRESULT hr;
            { tt::AppCall app; hr = ed->SetInfo(lpInfo, cbInfo); }
            return hr;
        }
    }
    tt::AppCall app;
    return pavi->SetInfo(lpInfo, cbInfo);
}

static HRESULT WINAPI tt_EditStreamSetInfoA(IAVIStream_ *pavi, AVISTREAMINFOA_ *lpInfo, LONG cbInfo)
{
    if (cbInfo < (LONG)sizeof(AVISTREAMINFOA_)) return AVIERR_BADSIZE_;
    if (!avi_vtable_ok(pavi, 14)) return AVIERR_BADHANDLE_;
    AVISTREAMINFOA_ in_a{};
    if (!lpInfo || !tt_peek_copy(&in_a, lpInfo, sizeof in_a)) return AVIERR_BADPARAM_;
    auto *w = (AVISTREAMINFOW_ *)tt_heap_alloc(sizeof(AVISTREAMINFOW_), true);
    if (!w) return AVIERR_MEMORY_;
    stream_info_a_to_w(in_a, *w);
    HRESULT hr;
    {
        tt::UnwindUndo wu(w, tt_heap_free);
        hr = tt_EditStreamSetInfoW(pavi, w, sizeof *w);
    }
    tt_heap_free(w);
    return hr;
}

static HRESULT WINAPI tt_EditStreamSetNameW(IAVIStream_ *pavi, const WCHAR *lpszName)
{
    if (!avi_vtable_ok(pavi, 14)) return AVIERR_BADHANDLE_;
    size_t nlen = 0;
    if (!lpszName || !tt_peek_len(lpszName, &nlen)) return AVIERR_BADPARAM_;
    WCHAR name_snap[64] = {};
    size_t copy_n = nlen < 63 ? nlen : 63;
    if (copy_n > 0 && !tt_peek_copy(name_snap, lpszName, copy_n * sizeof(WCHAR))) return AVIERR_BADPARAM_;
    name_snap[copy_n] = 0;
    auto *si = (AVISTREAMINFOW_ *)tt_heap_alloc(sizeof(AVISTREAMINFOW_), true);
    if (!si) return AVIERR_MEMORY_;
    HRESULT hr;
    {
        tt::UnwindUndo su(si, tt_heap_free);
        { tt::AppCall app; hr = pavi->Info(si, sizeof *si); }
        if (hr == AVIERR_OK_) {
            copy_wide_fixed(si->szName, 64, name_snap);
            hr = tt_EditStreamSetInfoW(pavi, si, sizeof *si);
        }
    }
    tt_heap_free(si);
    return hr;
}

static HRESULT WINAPI tt_EditStreamSetNameA(IAVIStream_ *pavi, const char *lpszName)
{
    if (!avi_vtable_ok(pavi, 14)) return AVIERR_BADHANDLE_;
    std::string s;
    bool oom = false;
    if (!lpszName || !tt_peek_guest_astr(lpszName, s, false, &oom))
        return oom ? AVIERR_MEMORY_ : AVIERR_BADPARAM_;
    WCHAR *w = tt_acp2w(s.c_str(), -1);
    if (!w) return AVIERR_MEMORY_;
    tt::UnwindUndo w_undo(w, free);
    HRESULT hr = tt_EditStreamSetNameW(pavi, w);
    w_undo.end();
    free(w);
    return hr;
}

/* ================================================================== COM & Export registration */

TT_COM_CLASS_AGG(AVIFile, CLSID_AVIFile_, create_avi_file_agg)
TT_COM_CLASS_AGG(WAVFile, CLSID_WAVFile_, create_wav_file_agg)
TT_COM_CLASS(ICMStream, CLSID_ICMStream_, create_compressed_stream)
TT_COM_CLASS(ACMStream, CLSID_ACMStream_, create_compressed_stream)

TT_EXPORTS("avifil32", avifil32,
    { "AVIBuildFilter", (void *)tt_AVIBuildFilterA },
    TT_X(AVIBuildFilterA),
    TT_X(AVIBuildFilterW),
    TT_X(AVIClearClipboard),
    TT_X(AVIFileAddRef),
    { "AVIFileCreateStream", (void *)tt_AVIFileCreateStreamA },
    TT_X(AVIFileCreateStreamA),
    TT_X(AVIFileCreateStreamW),
    TT_X(AVIFileEndRecord),
    TT_X(AVIFileExit),
    TT_X(AVIFileGetStream),
    { "AVIFileInfo", (void *)tt_AVIFileInfoA },
    TT_X(AVIFileInfoA),
    TT_X(AVIFileInfoW),
    TT_X(AVIFileInit),
    { "AVIFileOpen", (void *)tt_AVIFileOpenA },
    TT_X(AVIFileOpenA),
    TT_X(AVIFileOpenW),
    TT_X(AVIFileReadData),
    TT_X(AVIFileRelease),
    TT_X(AVIFileWriteData),
    TT_X(AVIGetFromClipboard),
    TT_X(AVIMakeCompressedStream),
    TT_X(AVIMakeFileFromStreams),
    TT_X(AVIMakeStreamFromClipboard),
    TT_X(AVIPutFileOnClipboard),
    { "AVISave", (void *)tt_AVISaveA },
    TT_X(AVISaveA),
    TT_X(AVISaveOptions),
    TT_X(AVISaveOptionsFree),
    { "AVISaveV", (void *)tt_AVISaveVA },
    TT_X(AVISaveVA),
    TT_X(AVISaveVW),
    TT_X(AVISaveW),
    TT_X(AVIStreamAddRef),
    TT_X(AVIStreamBeginStreaming),
    TT_X(AVIStreamCreate),
    TT_X(AVIStreamEndStreaming),
    TT_X(AVIStreamFindSample),
    TT_X(AVIStreamGetFrame),
    TT_X(AVIStreamGetFrameClose),
    TT_X(AVIStreamGetFrameOpen),
    { "AVIStreamInfo", (void *)tt_AVIStreamInfoA },
    TT_X(AVIStreamInfoA),
    TT_X(AVIStreamInfoW),
    TT_X(AVIStreamLength),
    { "AVIStreamOpenFromFile", (void *)tt_AVIStreamOpenFromFileA },
    TT_X(AVIStreamOpenFromFileA),
    TT_X(AVIStreamOpenFromFileW),
    TT_X(AVIStreamRead),
    TT_X(AVIStreamReadData),
    TT_X(AVIStreamReadFormat),
    TT_X(AVIStreamRelease),
    TT_X(AVIStreamSampleToTime),
    TT_X(AVIStreamSetFormat),
    TT_X(AVIStreamStart),
    TT_X(AVIStreamTimeToSample),
    TT_X(AVIStreamWrite),
    TT_X(AVIStreamWriteData),
#ifdef __x86_64__
    { "CLSID_AVISimpleUnMarshal", (void *)&exp_CLSID_AVISimpleUnMarshal },
#endif
    TT_X(CreateEditableStream),
    { "DllCanUnloadNow", (void *)tt_avifil32_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_avifil32_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_avifil32_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_avifil32_DllUnregisterServer },
    TT_X(EditStreamClone),
    TT_X(EditStreamCopy),
    TT_X(EditStreamCut),
    TT_X(EditStreamPaste),
    { "EditStreamSetInfo", (void *)tt_EditStreamSetInfoA },
    TT_X(EditStreamSetInfoA),
    TT_X(EditStreamSetInfoW),
    { "EditStreamSetName", (void *)tt_EditStreamSetNameA },
    TT_X(EditStreamSetNameA),
    TT_X(EditStreamSetNameW)
#ifdef __x86_64__
    , { "IID_IAVIEditStream", (void *)&exp_IID_IAVIEditStream },
    { "IID_IAVIFile", (void *)&exp_IID_IAVIFile },
    { "IID_IAVIStream", (void *)&exp_IID_IAVIStream },
    { "IID_IGetFrame", (void *)&exp_IID_IGetFrame }
#endif
)

#ifndef __x86_64__
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
static tt_export avifil32_guid_exp[5];
static tt_export_table avifil32_guid_tab = { "avifil32", avifil32_guid_exp, 5, NULL };
__attribute__((constructor)) static void avifil32_guid_data_init(void)
{
    auto *g = static_cast<GUID *>(tt_low_data_alloc(5 * sizeof(GUID), alignof(GUID)));
    if (!g) return;
    g[0] = exp_CLSID_AVISimpleUnMarshal;
    g[1] = exp_IID_IAVIEditStream;
    g[2] = exp_IID_IAVIFile;
    g[3] = exp_IID_IAVIStream;
    g[4] = exp_IID_IGetFrame;
    avifil32_guid_exp[0] = { "CLSID_AVISimpleUnMarshal", (void *)&g[0] };
    avifil32_guid_exp[1] = { "IID_IAVIEditStream",       (void *)&g[1] };
    avifil32_guid_exp[2] = { "IID_IAVIFile",             (void *)&g[2] };
    avifil32_guid_exp[3] = { "IID_IAVIStream",           (void *)&g[3] };
    avifil32_guid_exp[4] = { "IID_IGetFrame",            (void *)&g[4] };
    tt_register_exports(&avifil32_guid_tab);
}
#endif
