/*
 * Color management (mscms.dll): full ICC v2/v4 profile reader/writer, matrix/TRC
 * color transforms, WCS profile queries, device association, CMM registry, and
 * bitmap/color translation.
 *
 * The default profile is sRGB ("sRGB Color Space Profile.icm") in
 * C:\windows\system32\spool\drivers\color; if absent, it is installed from the
 * host's sRGB profile or synthesized as a valid IEC 61966-2.1 ICC v2 profile.
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/file_save.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/open_eintr.h"
#include "util/peek_len.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include "com.h"
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <math.h>
#include <cmath>
#include <algorithm>
#include <map>
#include <memory>
#include <new>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

constexpr DWORD PROFILE_FILENAME_   = 1;
constexpr DWORD PROFILE_MEMBUFFER_  = 2;
constexpr DWORD PROFILE_READ_       = 1;
constexpr DWORD PROFILE_READWRITE_  = 2;

constexpr DWORD LCS_CALIBRATED_RGB_       = 0x00000000u;
constexpr DWORD LCS_sRGB_                 = 0x73524742u; /* 'sRGB' */
constexpr DWORD LCS_WINDOWS_COLOR_SPACE_  = 0x57696E20u; /* 'Win ' */

constexpr DWORD CMM_WIN_DEFAULT_          = 0x57696E20u; /* 'Win ' */
constexpr DWORD CMM_IDENT_                = 1;
constexpr DWORD CMM_DRIVER_VERSION_       = 2;
constexpr DWORD CMM_DLL_VERSION_          = 3;
constexpr DWORD CMM_VERSION_              = 4;
constexpr DWORD CMM_DESCRIPTION_          = 5;
constexpr DWORD CMM_LOGOICON_             = 6;

constexpr DWORD ICC_SIG_ACSP              = 0x61637370u; /* 'acsp' */
constexpr DWORD ICC_CLASS_MNTR            = 0x6D6E7472u; /* 'mntr' */
constexpr DWORD ICC_CLASS_LINK            = 0x6C696E6Bu; /* 'link' */
constexpr DWORD ICC_SPACE_RGB             = 0x52474220u; /* 'RGB ' */
constexpr DWORD ICC_SPACE_GRAY            = 0x47524159u; /* 'GRAY' */
constexpr DWORD ICC_SPACE_CMYK            = 0x434D594Bu; /* 'CMYK' */
constexpr DWORD ICC_SPACE_XYZ             = 0x58595A20u; /* 'XYZ ' */
constexpr DWORD ICC_SPACE_LAB             = 0x4C616220u; /* 'Lab ' */

constexpr DWORD TAG_rXYZ = 0x7258595Au;
constexpr DWORD TAG_gXYZ = 0x6758595Au;
constexpr DWORD TAG_bXYZ = 0x6258595Au;
constexpr DWORD TAG_rTRC = 0x72545243u;
constexpr DWORD TAG_gTRC = 0x67545243u;
constexpr DWORD TAG_bTRC = 0x62545243u;
constexpr DWORD TAG_kTRC = 0x6B545243u;
constexpr DWORD TAG_wtpt = 0x77747074u;
constexpr DWORD TAG_desc = 0x64657363u;
constexpr DWORD TAG_cprt = 0x63707274u;
constexpr DWORD TAG_ncl2 = 0x6E636C32u;

/* ENUMTYPE flags */
constexpr DWORD ET_DEVICENAME_      = 0x00000001u;
constexpr DWORD ET_CMMTYPE_         = 0x00000010u;
constexpr DWORD ET_CLASS_           = 0x00000020u;
constexpr DWORD ET_DATACOLORSPACE_  = 0x00000040u;
constexpr DWORD ET_CONNECTIONSPACE_ = 0x00000080u;
constexpr DWORD ET_SIGNATURE_       = 0x00000100u;
constexpr DWORD ET_PLATFORM_        = 0x00000200u;
constexpr DWORD ET_PROFILEFLAGS_    = 0x00000400u;
constexpr DWORD ET_MANUFACTURER_    = 0x00000800u;
constexpr DWORD ET_MODEL_           = 0x00001000u;
constexpr DWORD ET_ATTRIBUTES_      = 0x00002000u;
constexpr DWORD ET_RENDERINGINTENT_ = 0x00004000u;
constexpr DWORD ET_CREATOR_         = 0x00008000u;

/* COLORTYPE */
constexpr DWORD COLOR_GRAY_  = 1;
constexpr DWORD COLOR_RGB_   = 2;
constexpr DWORD COLOR_XYZ_   = 3;
constexpr DWORD COLOR_Yxy_   = 4;
constexpr DWORD COLOR_Lab_   = 5;
constexpr DWORD COLOR_3CH_   = 6;
constexpr DWORD COLOR_CMYK_  = 7;

/* BMFORMAT */
constexpr DWORD BM_x555RGB_      = 0x0000u;
constexpr DWORD BM_565RGB_       = 0x0001u;
constexpr DWORD BM_RGBTRIPLETS_  = 0x0002u;
constexpr DWORD BM_BGRTRIPLETS_  = 0x0004u;
constexpr DWORD BM_xRGBQUADS_    = 0x0008u;
constexpr DWORD BM_10b_RGB_      = 0x0009u;
constexpr DWORD BM_16b_RGB_      = 0x000Au;
constexpr DWORD BM_xBGRQUADS_    = 0x0010u;
constexpr DWORD BM_CMYKQUADS_    = 0x0020u;
constexpr DWORD BM_XYZTRIPLETS_  = 0x0201u;
constexpr DWORD BM_LabTRIPLETS_  = 0x0203u;
constexpr DWORD BM_GRAY_         = 0x0209u;
constexpr DWORD BM_16b_GRAY_     = 0x0505u;

#define SRGB_NAME "sRGB Color Space Profile.icm"
#define COLOR_DIR "C:\\windows\\system32\\spool\\drivers\\color"

struct PROFILE_ {
    DWORD dwType;
    void *pProfileData;
    DWORD cbDataSize;
};

struct CIEXYZ_ {
    LONG ciexyzX;
    LONG ciexyzY;
    LONG ciexyzZ;
};

struct CIEXYZTRIPLE_ {
    CIEXYZ_ ciexyzRed;
    CIEXYZ_ ciexyzGreen;
    CIEXYZ_ ciexyzBlue;
};

struct PROFILEHEADER_ {
    DWORD phSize;
    DWORD phCMMType;
    DWORD phVersion;
    DWORD phClass;
    DWORD phDataColorSpace;
    DWORD phConnectionSpace;
    DWORD phDateTime[3];
    DWORD phSignature;
    DWORD phPlatform;
    DWORD phProfileFlags;
    DWORD phManufacturer;
    DWORD phModel;
    DWORD phAttributes[2];
    DWORD phRenderingIntent;
    CIEXYZ_ phIlluminant;
    DWORD phCreator;
    BYTE phReserved[44];
};
static_assert(sizeof(PROFILEHEADER_) == 128);

struct LOGCOLORSPACEA_ {
    DWORD lcsSignature;
    DWORD lcsVersion;
    DWORD lcsSize;
    LONG  lcsCSType;
    LONG  lcsIntent;
    CIEXYZTRIPLE_ lcsEndpoints;
    DWORD lcsGammaRed;
    DWORD lcsGammaGreen;
    DWORD lcsGammaBlue;
    char  lcsFilename[MAX_PATH];
};

struct LOGCOLORSPACEW_ {
    DWORD lcsSignature;
    DWORD lcsVersion;
    DWORD lcsSize;
    LONG  lcsCSType;
    LONG  lcsIntent;
    CIEXYZTRIPLE_ lcsEndpoints;
    DWORD lcsGammaRed;
    DWORD lcsGammaGreen;
    DWORD lcsGammaBlue;
    WCHAR lcsFilename[MAX_PATH];
};

struct ENUMTYPEA_ {
    DWORD dwSize;
    DWORD dwVersion;
    DWORD dwFields;
    const char *pDeviceName;
    DWORD dwMediaType;
    DWORD dwDitheringMode;
    DWORD dwResolution[2];
    DWORD dwCMMType;
    DWORD dwClass;
    DWORD dwDataColorSpace;
    DWORD dwConnectionSpace;
    DWORD dwSignature;
    DWORD dwPlatform;
    DWORD dwProfileFlags;
    DWORD dwManufacturer;
    DWORD dwModel;
    DWORD dwAttributes[2];
    DWORD dwRenderingIntent;
    DWORD dwCreator;
    DWORD dwDeviceClass;
};

struct ENUMTYPEW_ {
    DWORD dwSize;
    DWORD dwVersion;
    DWORD dwFields;
    const WCHAR *pDeviceName;
    DWORD dwMediaType;
    DWORD dwDitheringMode;
    DWORD dwResolution[2];
    DWORD dwCMMType;
    DWORD dwClass;
    DWORD dwDataColorSpace;
    DWORD dwConnectionSpace;
    DWORD dwSignature;
    DWORD dwPlatform;
    DWORD dwProfileFlags;
    DWORD dwManufacturer;
    DWORD dwModel;
    DWORD dwAttributes[2];
    DWORD dwRenderingIntent;
    DWORD dwCreator;
    DWORD dwDeviceClass;
};

struct NAMED_PROFILE_INFO_ {
    DWORD dwFlags;
    DWORD dwCount;
    DWORD dwCountDevCoordinates;
    char  szPrefix[32];
    char  szSuffix[32];
};

union COLOR_ {
    struct { WORD gray; } gray;
    struct { WORD red, green, blue; } rgb;
    struct { WORD cyan, magenta, yellow, black; } cmyk;
    struct { WORD X, Y, Z; } XYZ;
    struct { WORD Y, x, y; } Yxy;
    struct { WORD L, a, b; } Lab;
    struct { WORD ch1, ch2, ch3; } gen3ch;
    struct { DWORD dwIndex; } named;
    struct { BYTE channel[8]; } hifi;
    struct { DWORD reserved1; void *reserved2; };
};

typedef BOOL (WINAPI *PBMCALLBACKFN_)(ULONG, ULONG, LPARAM);

constexpr DWORD PROFILE_MAGIC   = 0x4D434D53u;
constexpr DWORD TRANSFORM_MAGIC = 0x54524E53u;

struct IccTagEntry {
    DWORD sig;
    DWORD offset;
    DWORD size;
};

template <typename T>
struct CmsRef {
    T *p = nullptr;
    CmsRef() = default;
    CmsRef(std::nullptr_t) noexcept {}
    explicit CmsRef(T *raw) noexcept : p(raw) {}
    CmsRef(const CmsRef &o) noexcept : p(o.p) { if (p) p->addref(); }
    CmsRef(CmsRef &&o) noexcept : p(o.p) { o.p = nullptr; }
    CmsRef &operator=(const CmsRef &o) noexcept
    {
        if (p != o.p) { T *old = p; p = o.p; if (p) p->addref(); if (old) old->release(); }
        return *this;
    }
    CmsRef &operator=(CmsRef &&o) noexcept
    {
        if (this != &o) { T *old = p; p = o.p; o.p = nullptr; if (old) old->release(); }
        return *this;
    }
    ~CmsRef() { if (p) p->release(); }
    void reset() noexcept { T *old = p; p = nullptr; if (old) old->release(); }
    T *detach() noexcept { T *r = p; p = nullptr; return r; }
    T *get() const noexcept { return p; }
    T *operator->() const noexcept { return p; }
    explicit operator bool() const noexcept { return p != nullptr; }
};

struct ProfileObj {
    LONG refs = 1;
    DWORD magic = PROFILE_MAGIC;
    DWORD access = PROFILE_READ_;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    HANDLE file = nullptr;   /* open with the caller's share mode until CloseColorProfile */
    bool dirty = false;
    tt::TryBuf data;
    void addref() noexcept { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void release() noexcept { if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) delete this; }
    static void close_file(HANDLE f)   /* the last error stays */
    {
        static void *s_close;
        DWORD kept = tt_get_last_error();
        if (f) ((BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_close, "kernel32", "CloseHandle"))(f);
        tt_set_last_error(kept);
    }
    ~ProfileObj() { tt::kill_magic(magic); pthread_mutex_destroy(&mu); close_file(file); }
};

struct TrcLut {
    static constexpr size_t N = 1024;
    float table[3][N + 1];
};

struct ColorSpaceModel {
    DWORD data_space = ICC_SPACE_RGB;
    double gamma[3] = { 2.2, 2.2, 2.2 };
    bool is_srgb_trc[3] = { true, true, true };
    std::vector<double> lut[3];
    const TrcLut *fwd_lut = nullptr;
    const TrcLut *inv_lut = nullptr;
    /* 3x3 row-major matrix mapping linear RGB -> CIE XYZ (D50) */
    double to_xyz[9] = {
        0.4360747, 0.3850649, 0.1430804,
        0.2225045, 0.7168786, 0.0606169,
        0.0139322, 0.0971045, 0.7141733
    };
    double from_xyz[9] = {
         3.1338561, -1.6168667, -0.4906146,
        -0.9787684,  1.9161415,  0.0334540,
         0.0719453, -0.2289914,  1.4052427
    };
};

struct TransformObj {
    LONG refs = 1;
    DWORD magic = TRANSFORM_MAGIC;
    DWORD cmm_id = CMM_WIN_DEFAULT_;
    DWORD intent = 0;
    ColorSpaceModel src;
    ColorSpaceModel dst;
    TrcLut src_fwd_lut{};
    TrcLut dst_inv_lut{};
    void addref() noexcept { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void release() noexcept { if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) delete this; }
    ~TransformObj() { tt::kill_magic(magic); }
};
void init_transform_luts(TransformObj &t);

pthread_mutex_t g_cms_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<std::string, std::vector<std::string>> g_device_profiles; /* lowercase dev -> list of filenames */
std::map<DWORD, std::string> g_standard_profiles;
std::map<DWORD, std::string> g_registered_cmms;
std::unordered_map<HANDLE, CmsRef<ProfileObj>> g_live_profiles;
std::unordered_map<HANDLE, CmsRef<TransformObj>> g_live_transforms;
DWORD g_selected_cmm = CMM_WIN_DEFAULT_;

DWORD current_selected_cmm()
{
    tt::SysvScopedLock lk(g_cms_lock);
    return g_selected_cmm;
}

bool cms_copy_u16_vec(const std::vector<std::u16string> &src, std::vector<std::u16string> &dst)
{
    dst.clear();
    if (!tt::try_vec_grow(dst, src.size())) return false;
    for (const auto &s : src) {
        std::u16string c;
        if (!tt::try_str_reserve(c, s.size())) return false;
        c.assign(s);
        dst.push_back(std::move(c));
    }
    return true;
}

HANDLE register_profile(CmsRef<ProfileObj> p)
{
    HANDLE h = (HANDLE)p.get();
    tt::SysvScopedLock lk(g_cms_lock);
    if (!tt::try_hash_insert_probe(g_live_profiles)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    g_live_profiles.emplace(h, std::move(p));
    return h;
}

HANDLE register_transform(CmsRef<TransformObj> t)
{
    init_transform_luts(*t.get());
    HANDLE h = (HANDLE)t.get();
    tt::SysvScopedLock lk(g_cms_lock);
    if (!tt::try_hash_insert_probe(g_live_transforms)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    g_live_transforms.emplace(h, std::move(t));
    return h;
}

inline uint32_t read_be32(const BYTE *p) { return tt_rd32_be(p); }
inline uint16_t read_be16(const BYTE *p) { return tt_rd16_be(p); }
inline void write_be32(BYTE *p, uint32_t v) { tt_wr32_be(p, v); }
inline void write_be16(BYTE *p, uint16_t v) { tt_wr16_be(p, v); }

std::string lower_ascii(const std::string &s)
{
    std::string r = s;
    for (char &c : r) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    return r;
}

std::string basename_win(const std::string &s)
{
    size_t p = s.find_last_of("\\/");
    return p == std::string::npos ? s : s.substr(p + 1);
}

bool read_file_raw(const char *path, tt::TryBuf &out)
{
    out = tt::TryBuf();
    struct stat st{};
    int fd = tt_open_regular_ro(path, &st);
    if (fd < 0) return false;
    if (st.st_size <= 128 || (uint64_t)st.st_size > SIZE_MAX) {
        close(fd);
        return false;
    }
    BYTE chunk[2048];
    for (;;) {
        ssize_t r = tt_read_some_fd(fd, chunk, sizeof chunk);
        if (r < 0) { close(fd); out = tt::TryBuf(); return false; }
        if (r == 0) break;
        if (!out.append(chunk, (size_t)r)) {
            close(fd);
            out = tt::TryBuf();
            return false;
        }
    }
    close(fd);
    return out.size() > 128;
}

void ensure_color_dir_exists(std::string &out_dir, bool create = true)
{
    char *c_root = tt_win_to_unix("C:\\");
    if (!c_root) return;
    int cur = tt_open_eintr(c_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    std::string built(c_root);
    free(c_root);
    if (cur < 0) return;
    while (!built.empty() && built.back() == '/') built.pop_back();
    static const char *const kParts[] = { "windows", "system32", "spool", "drivers", "color" };
    for (const char *seg : kParts) {
        std::string name = seg;
        int nxt = tt_openat_eintr(cur, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (nxt < 0 && errno == ENOENT) {
            int dup_fd = fcntl(cur, F_DUPFD_CLOEXEC, 0);
            if (dup_fd >= 0) {
                if (DIR *d = fdopendir(dup_fd)) {
                    while (dirent *e = readdir(d)) {
                        if (!strcasecmp(e->d_name, seg)) { name = e->d_name; break; }
                    }
                    closedir(d);
                } else close(dup_fd);
            }
            nxt = tt_openat_eintr(cur, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (nxt < 0 && errno == ENOENT && create) {
                if (mkdirat(cur, name.c_str(), 0755) == 0 || errno == EEXIST)
                    nxt = tt_openat_eintr(cur, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            }
        }
        close(cur);
        if (nxt < 0) return;
        cur = nxt;
        built += "/";
        built += name;
    }
    close(cur);
    out_dir = std::move(built);
}

inline int cms_clamp_round(double v, int lo, int hi)
{
    if (std::isnan(v)) return std::clamp(0, lo, hi);
    if (v <= (double)lo) return lo;
    if (v >= (double)hi) return hi;
    return (int)llround(v);
}

/* Build a valid minimal ICC v2 sRGB profile when no host sRGB file is present */
std::vector<BYTE> build_srgb_icc_profile(const double *xyz = nullptr, const double gamma_rgb[3] = nullptr, const char *desc = "sRGB IEC61966-2.1")
{
    static const double def_xyz[9] = {
        0.4360747, 0.3850649, 0.1430804,
        0.2225045, 0.7168786, 0.0606169,
        0.0139322, 0.0971045, 0.7141733
    };
    const double *m = xyz ? xyz : def_xyz;

    auto clamp_round_i32 = [](double v) -> int32_t {
        if (std::isnan(v)) return 0;
        if (v <= -2147483648.0) return INT32_MIN;
        if (v >= 2147483647.0) return INT32_MAX;
        return (int32_t)llround(v);
    };
    auto make_xyz_tag = [&](double X, double Y, double Z) {
        std::vector<BYTE> b(20, 0);
        memcpy(b.data(), "XYZ ", 4);
        write_be32(b.data() + 8,  (uint32_t)clamp_round_i32(X * 65536.0));
        write_be32(b.data() + 12, (uint32_t)clamp_round_i32(Y * 65536.0));
        write_be32(b.data() + 16, (uint32_t)clamp_round_i32(Z * 65536.0));
        return b;
    };
    auto make_trc_tag = [](double g) {
        std::vector<BYTE> b(14, 0);
        memcpy(b.data(), "curv", 4);
        write_be32(b.data() + 8, 1);
        uint16_t u88 = (uint16_t)cms_clamp_round(g * 256.0, 1, 65535);
        write_be16(b.data() + 12, u88);
        return b;
    };
    auto make_desc_tag = [](const char *s) {
        uint32_t slen = (uint32_t)strlen(s) + 1;
        std::vector<BYTE> b(12 + slen + 8 + 67 + 4, 0);
        memcpy(b.data(), "desc", 4);
        write_be32(b.data() + 8, slen);
        memcpy(b.data() + 12, s, slen);
        return b;
    };
    auto make_text_tag = [](const char *s) {
        size_t slen = strlen(s) + 1;
        std::vector<BYTE> b(8 + slen, 0);
        memcpy(b.data(), "text", 4);
        memcpy(b.data() + 8, s, slen);
        return b;
    };

    auto make_sig_tag = [](const char *sig4) {
        std::vector<BYTE> b(12, 0);
        memcpy(b.data(), "sig ", 4);
        memcpy(b.data() + 8, sig4, 4);
        return b;
    };
    auto make_view_tag = []() {
        std::vector<BYTE> b(36, 0);
        memcpy(b.data(), "view", 4);
        write_be32(b.data() + 32, 1); /* D50 */
        return b;
    };
    auto make_meas_tag = []() {
        std::vector<BYTE> b(36, 0);
        memcpy(b.data(), "meas", 4);
        write_be32(b.data() + 8, 1);  /* CIE 1931 2-deg */
        write_be32(b.data() + 32, 2); /* D65 */
        return b;
    };

    double gr = gamma_rgb ? gamma_rgb[0] : 2.2;
    double gg = gamma_rgb ? gamma_rgb[1] : 2.2;
    double gb = gamma_rgb ? gamma_rgb[2] : 2.2;

    /* Standard 17-tag IEC 61966-2.1 ICC v2.1 sRGB profile layout */
    std::vector<std::pair<DWORD, std::vector<BYTE>>> tags = {
        { TAG_cprt, make_text_tag("Copyright (c) 1998 IEC 61966-2.1") },
        { TAG_desc, make_desc_tag(desc) },
        { TAG_wtpt, make_xyz_tag(0.9642, 1.0000, 0.8249) },
        { 0x626B7074u /* 'bkpt' */, make_xyz_tag(0.0, 0.0, 0.0) },
        { TAG_rXYZ, make_xyz_tag(m[0], m[3], m[6]) },
        { TAG_gXYZ, make_xyz_tag(m[1], m[4], m[7]) },
        { TAG_bXYZ, make_xyz_tag(m[2], m[5], m[8]) },
        { 0x646D6E64u /* 'dmnd' */, make_desc_tag("IEC http://www.iec.ch") },
        { 0x646D6464u /* 'dmdd' */, make_desc_tag("IEC 61966-2.1 Default RGB colour space - sRGB") },
        { 0x76756564u /* 'vued' */, make_desc_tag("Reference Viewing Condition in IEC61966-2.1") },
        { 0x76696577u /* 'view' */, make_view_tag() },
        { 0x6C756D69u /* 'lumi' */, make_xyz_tag(76.03647, 80.0, 87.12462) },
        { 0x6D656173u /* 'meas' */, make_meas_tag() },
        { 0x74656368u /* 'tech' */, make_sig_tag("CRT ") },
        { TAG_rTRC, make_trc_tag(gr) },
        { TAG_gTRC, make_trc_tag(gg) },
        { TAG_bTRC, make_trc_tag(gb) },
    };

    DWORD table_size = 4 + (DWORD)tags.size() * 12;
    DWORD cur_off = 128 + table_size;
    std::vector<IccTagEntry> entries;
    for (const auto &t : tags) {
        entries.push_back({ t.first, cur_off, (DWORD)t.second.size() });
        cur_off = (cur_off + (DWORD)t.second.size() + 3u) & ~3u;
    }

    std::vector<BYTE> icc(cur_off, 0);
    write_be32(icc.data() + 0,  cur_off);             /* phSize */
    write_be32(icc.data() + 4,  CMM_WIN_DEFAULT_);    /* phCMMType */
    write_be32(icc.data() + 8,  0x02100000u);         /* phVersion 2.1 */
    write_be32(icc.data() + 12, ICC_CLASS_MNTR);      /* phClass */
    write_be32(icc.data() + 16, ICC_SPACE_RGB);       /* phDataColorSpace */
    write_be32(icc.data() + 20, ICC_SPACE_XYZ);       /* phConnectionSpace */
    write_be32(icc.data() + 36, ICC_SIG_ACSP);        /* phSignature */
    write_be32(icc.data() + 40, 0x4D534654u);         /* phPlatform 'MSFT' */
    write_be32(icc.data() + 68, (uint32_t)llround(0.9642 * 65536.0));
    write_be32(icc.data() + 72, (uint32_t)llround(1.0000 * 65536.0));
    write_be32(icc.data() + 76, (uint32_t)llround(0.8249 * 65536.0));
    write_be32(icc.data() + 80, 0x4D534654u);         /* phCreator */

    write_be32(icc.data() + 128, (DWORD)entries.size());
    for (size_t i = 0; i < entries.size(); i++) {
        BYTE *ep = icc.data() + 132 + i * 12;
        write_be32(ep + 0, entries[i].sig);
        write_be32(ep + 4, entries[i].offset);
        write_be32(ep + 8, entries[i].size);
        memcpy(icc.data() + entries[i].offset, tags[i].second.data(), tags[i].second.size());
    }
    return icc;
}

char *srgb_path(bool create_dirs = true)
{
    std::string dir;
    ensure_color_dir_exists(dir, create_dirs);
    if (dir.empty()) return nullptr;
    std::string p = dir + "/" SRGB_NAME;
    struct stat st;
    bool need_write = (stat(p.c_str(), &st) != 0);
    if (!need_write && S_ISREG(st.st_mode) && st.st_size >= 12) {
        int fd = tt_open_regular_ro(p.c_str());
        if (fd >= 0) {
            BYTE hdr[12] = {};
            if (tt_read_all_fd(fd, hdr, sizeof hdr) && memcmp(hdr + 4, "lcms", 4) == 0 && hdr[8] >= 4)
                need_write = true;
            close(fd);
        }
    }
    if (need_write) {
        /* Synthesize standard ICC v2.1 sRGB profile rather than copying variable host v4 profiles */
        std::vector<BYTE> d = build_srgb_icc_profile();
        /* atomic stage + fsync + rename + parent-dir sync so crashes or concurrent starts never leave a partial profile */
        bool ok = tt_write_file_atomic(p.c_str(), d.data(), d.size(), 0644, true);
        if (ok) {
            int dfd = tt_open_eintr(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dfd >= 0) {
                (void)tt_fd_sync(dfd, false);
                close(dfd);
            }
        } else if (stat(p.c_str(), &st)) {
            return nullptr;
        }
    }
    return strdup(p.c_str());
}

CmsRef<ProfileObj> get_profile(HANDLE h)
{
    if (!h) return nullptr;
    tt::SysvScopedLock lk(g_cms_lock);
    auto it = g_live_profiles.find(h);
    if (it == g_live_profiles.end() || !it->second || it->second->magic != PROFILE_MAGIC) return nullptr;
    return it->second;
}

CmsRef<TransformObj> get_transform(HANDLE h)
{
    if (!h) return nullptr;
    tt::SysvScopedLock lk(g_cms_lock);
    auto it = g_live_transforms.find(h);
    if (it == g_live_transforms.end() || !it->second || it->second->magic != TRANSFORM_MAGIC) return nullptr;
    return it->second;
}

bool parse_icc_header(const BYTE *d, size_t n, PROFILEHEADER_ &hdr)
{
    if (n < 128) return false;
    memset(&hdr, 0, sizeof(hdr));
    hdr.phSize            = read_be32(d + 0);
    hdr.phCMMType         = read_be32(d + 4);
    hdr.phVersion         = read_be32(d + 8);
    hdr.phClass           = read_be32(d + 12);
    hdr.phDataColorSpace  = read_be32(d + 16);
    hdr.phConnectionSpace = read_be32(d + 20);
    hdr.phDateTime[0]     = read_be32(d + 24);
    hdr.phDateTime[1]     = read_be32(d + 28);
    hdr.phDateTime[2]     = read_be32(d + 32);
    hdr.phSignature       = read_be32(d + 36);
    hdr.phPlatform        = read_be32(d + 40);
    hdr.phProfileFlags    = read_be32(d + 44);
    hdr.phManufacturer    = read_be32(d + 48);
    hdr.phModel           = read_be32(d + 52);
    hdr.phAttributes[0]   = read_be32(d + 56);
    hdr.phAttributes[1]   = read_be32(d + 60);
    hdr.phRenderingIntent = read_be32(d + 64);
    hdr.phIlluminant.ciexyzX = (LONG)read_be32(d + 68);
    hdr.phIlluminant.ciexyzY = (LONG)read_be32(d + 72);
    hdr.phIlluminant.ciexyzZ = (LONG)read_be32(d + 76);
    hdr.phCreator         = read_be32(d + 80);
    memcpy(hdr.phReserved, d + 84, 44);
    return true;
}
bool parse_icc_header(const tt::TryBuf &data, PROFILEHEADER_ &hdr) { return parse_icc_header((const BYTE *)data.data(), data.size(), hdr); }

bool write_icc_header(tt::TryBuf &data, const PROFILEHEADER_ &hdr)
{
    size_t sz = data.size() < 132 ? 132 : data.size();
    BYTE *d = (BYTE *)calloc(1, sz);
    if (!d) return false;
    if (data.size()) memcpy(d, data.data(), data.size());
    write_be32(d + 0,  hdr.phSize ? hdr.phSize : (DWORD)sz);
    write_be32(d + 4,  hdr.phCMMType);
    write_be32(d + 8,  hdr.phVersion);
    write_be32(d + 12, hdr.phClass);
    write_be32(d + 16, hdr.phDataColorSpace);
    write_be32(d + 20, hdr.phConnectionSpace);
    write_be32(d + 24, hdr.phDateTime[0]);
    write_be32(d + 28, hdr.phDateTime[1]);
    write_be32(d + 32, hdr.phDateTime[2]);
    write_be32(d + 36, hdr.phSignature ? hdr.phSignature : ICC_SIG_ACSP);
    write_be32(d + 40, hdr.phPlatform);
    write_be32(d + 44, hdr.phProfileFlags);
    write_be32(d + 48, hdr.phManufacturer);
    write_be32(d + 52, hdr.phModel);
    write_be32(d + 56, hdr.phAttributes[0]);
    write_be32(d + 60, hdr.phAttributes[1]);
    write_be32(d + 64, hdr.phRenderingIntent);
    write_be32(d + 68, (DWORD)hdr.phIlluminant.ciexyzX);
    write_be32(d + 72, (DWORD)hdr.phIlluminant.ciexyzY);
    write_be32(d + 76, (DWORD)hdr.phIlluminant.ciexyzZ);
    write_be32(d + 80, hdr.phCreator);
    memcpy(d + 84, hdr.phReserved, 44);
    tt::TryBuf next;
    bool ok = next.append(d, sz);
    free(d);
    if (ok) data = std::move(next);
    return ok;
}

bool cms_copy_wstr(const WCHAR *p, std::u16string &out, bool *oom = nullptr)
{
    return tt_peek_guest_wstr(p, out, false, oom);
}

bool cms_copy_astr(const char *p, std::string &out, bool *oom = nullptr)
{
    return tt_peek_guest_astr(p, out, false, oom);
}

bool parse_icc_tags(const BYTE *d, size_t n, std::vector<IccTagEntry> &tags)
{
    tags.clear();
    if (n < 132) return false;
    DWORD count = read_be32(d + 128);
    size_t table_bytes = 0, need = 0, vec_bytes = 0;
    if (!tt::checked_mul((size_t)count, (size_t)12u, &table_bytes) ||
        !tt::checked_add((size_t)132u, table_bytes, &need) ||
        need > n)
        return false;
    if (count > 0) {
        if ((size_t)count > tags.max_size() ||
            !tt::checked_mul((size_t)count, sizeof(IccTagEntry), &vec_bytes) ||
            !tt::try_alloc_probe(vec_bytes))
            return false;
        tags.reserve(count);
    }
    for (DWORD i = 0; i < count; i++) {
        const BYTE *p = d + 132 + (size_t)i * 12u;
        IccTagEntry e{ read_be32(p), read_be32(p + 4), read_be32(p + 8) };
        if (e.offset <= n && e.size <= n - e.offset)
            tags.push_back(e);
    }
    return true;
}
bool parse_icc_tags(const tt::TryBuf &data, std::vector<IccTagEntry> &tags) { return parse_icc_tags((const BYTE *)data.data(), data.size(), tags); }

bool find_icc_tag(const BYTE *d, size_t n, DWORD sig, IccTagEntry &out, bool *is_ref = nullptr)
{
    std::vector<IccTagEntry> tags;
    if (!parse_icc_tags(d, n, tags)) return false;
    for (const auto &e : tags) {
        if (e.sig == sig) {
            out = e;
            if (is_ref) {
                int refs = 0;
                for (const auto &o : tags)
                    if (o.offset == e.offset && o.size == e.size) refs++;
                *is_ref = (refs > 1);
            }
            return true;
        }
    }
    return false;
}
bool find_icc_tag(const tt::TryBuf &data, DWORD sig, IccTagEntry &out, bool *is_ref = nullptr) { return find_icc_tag((const BYTE *)data.data(), data.size(), sig, out, is_ref); }

/* Rebuild ICC profile buffer replacing/inserting or resizing a tag while preserving references */
bool rebuild_icc_with_tag(tt::TryBuf &data, DWORD sig, const BYTE *new_ptr, size_t new_len, bool has_new, DWORD *ref_target = nullptr)
{
    if (data.size() < 132) {
        std::vector<BYTE> srgb = build_srgb_icc_profile();
        tt::TryBuf nb;
        if (!nb.append(srgb.data(), srgb.size())) return false;
        data = std::move(nb);
    }
    const BYTE *dptr = (const BYTE *)data.data();
    std::vector<IccTagEntry> old_tags;
    parse_icc_tags(data, old_tags);

    /* Group payloads by old (offset,size) so shared references stay shared unless replaced */
    struct TagPayload {
        tt::TryBuf bytes;
        DWORD new_offset = 0;
    };
    std::map<std::pair<DWORD, DWORD>, size_t> payload_map;
    std::vector<TagPayload> payloads;
    std::vector<std::pair<DWORD, size_t>> tag_list; /* sig -> payload idx */

    for (const auto &e : old_tags) {
        auto key = std::make_pair(e.offset, e.size);
        auto it = payload_map.find(key);
        size_t idx;
        if (it == payload_map.end()) {
            idx = payloads.size();
            TagPayload tp;
            if (e.offset <= data.size() && e.size <= data.size() - e.offset && e.size) {
                if (!tp.bytes.append(dptr + e.offset, e.size)) return false;
            }
            payloads.push_back(std::move(tp));
            payload_map[key] = idx;
        } else {
            idx = it->second;
        }
        tag_list.push_back({ e.sig, idx });
    }

    if (ref_target) {
        size_t target_idx = SIZE_MAX;
        for (const auto &tl : tag_list) {
            if (tl.first == *ref_target) { target_idx = tl.second; break; }
        }
        if (target_idx == SIZE_MAX) return false;
        bool updated = false;
        for (auto &tl : tag_list) {
            if (tl.first == sig) { tl.second = target_idx; updated = true; break; }
        }
        if (!updated) tag_list.push_back({ sig, target_idx });
    } else if (has_new) {
        size_t new_idx = payloads.size();
        TagPayload tp;
        if (new_len && !tp.bytes.append(new_ptr, new_len)) return false;
        payloads.push_back(std::move(tp));
        bool updated = false;
        for (auto &tl : tag_list) {
            if (tl.first == sig) { tl.second = new_idx; updated = true; break; }
        }
        if (!updated) tag_list.push_back({ sig, new_idx });
    } else {
        /* Remove tag */
        tag_list.erase(std::remove_if(tag_list.begin(), tag_list.end(),
            [sig](const std::pair<DWORD, size_t> &p) { return p.first == sig; }), tag_list.end());
    }

    /* Compact only referenced payloads */
    std::vector<bool> used(payloads.size(), false);
    for (const auto &tl : tag_list) used[tl.second] = true;

    constexpr uint64_t MAX_ICC_WIRE = 0xFFFFFFFCull; /* ICC 32-bit header size field, 4-byte aligned */
    uint64_t cur_off = 128ull + 4ull + (uint64_t)tag_list.size() * 12ull;
    if (cur_off > MAX_ICC_WIRE || cur_off > SIZE_MAX) return false;
    for (size_t i = 0; i < payloads.size(); i++) {
        if (!used[i]) continue;
        uint64_t psz = (uint64_t)payloads[i].bytes.size();
        if (psz > MAX_ICC_WIRE - cur_off) return false;
        payloads[i].new_offset = (DWORD)cur_off;
        cur_off = (cur_off + psz + 3ull) & ~3ull;
        if (cur_off > MAX_ICC_WIRE || cur_off > SIZE_MAX) return false;
    }

    BYTE *out = (BYTE *)calloc(1, (size_t)cur_off);
    if (!out) return false;
    if (data.size() >= 128 && cur_off >= 128) memcpy(out, dptr, 128);
    write_be32(out, (DWORD)cur_off);
    write_be32(out + 128, (DWORD)tag_list.size());
    for (size_t i = 0; i < tag_list.size(); i++) {
        BYTE *ep = out + 132 + i * 12;
        const auto &pl = payloads[tag_list[i].second];
        write_be32(ep + 0, tag_list[i].first);
        write_be32(ep + 4, pl.new_offset);
        write_be32(ep + 8, (DWORD)pl.bytes.size());
    }
    for (size_t i = 0; i < payloads.size(); i++) {
        if (!used[i] || !payloads[i].bytes.size()) continue;
        memcpy(out + payloads[i].new_offset, payloads[i].bytes.data(), payloads[i].bytes.size());
    }
    tt::TryBuf next;
    bool ok = next.append(out, (size_t)cur_off);
    free(out);
    if (!ok) return false;
    data = std::move(next);
    return true;
}

bool invert_3x3(const double m[3][3], double inv[3][3])
{
    double det = m[0][0] * (m[1][1] * m[2][2] - m[2][1] * m[1][2])
               - m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0])
               + m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0]);
    if (fabs(det) < 1e-12) return false;
    double id = 1.0 / det;
    inv[0][0] =  (m[1][1] * m[2][2] - m[2][1] * m[1][2]) * id;
    inv[0][1] = -(m[0][1] * m[2][2] - m[0][2] * m[2][1]) * id;
    inv[0][2] =  (m[0][1] * m[1][2] - m[0][2] * m[1][1]) * id;
    inv[1][0] = -(m[1][0] * m[2][2] - m[1][2] * m[2][0]) * id;
    inv[1][1] =  (m[0][0] * m[2][2] - m[0][2] * m[2][0]) * id;
    inv[1][2] = -(m[0][0] * m[1][2] - m[1][0] * m[0][2]) * id;
    inv[2][0] =  (m[1][0] * m[2][1] - m[2][0] * m[1][1]) * id;
    inv[2][1] = -(m[0][0] * m[2][1] - m[2][0] * m[0][1]) * id;
    inv[2][2] =  (m[0][0] * m[1][1] - m[1][0] * m[0][1]) * id;
    return true;
}

void parse_trc_tag(const tt::TryBuf &data, DWORD sig, double &gamma_out, bool &is_srgb_out, std::vector<double> &lut_out)
{
    IccTagEntry e;
    if (!find_icc_tag(data, sig, e) || e.size < 12) return;
    const BYTE *p = (const BYTE *)data.data() + e.offset;
    if (memcmp(p, "curv", 4) == 0) {
        DWORD count = read_be32(p + 8);
        if (count == 0) {
            gamma_out = 1.0; is_srgb_out = false; lut_out.clear();
        } else if (count == 1 && e.size >= 14) {
            gamma_out = read_be16(p + 12) / 256.0;
            if (gamma_out < 0.05) gamma_out = 1.0;
            is_srgb_out = false; lut_out.clear();
        } else if (count > 1) {
            size_t data_bytes = 0, need = 0, lut_bytes = 0;
            if (tt::checked_mul((size_t)count, (size_t)2u, &data_bytes) &&
                tt::checked_add((size_t)12u, data_bytes, &need) &&
                need <= (size_t)e.size &&
                (size_t)count <= lut_out.max_size() &&
                tt::checked_mul((size_t)count, sizeof(double), &lut_bytes)) {
                if ((size_t)count > lut_out.capacity()) std::vector<double>().swap(lut_out);
                else lut_out.clear();
                if (tt::try_alloc_probe(lut_bytes)) {
                    is_srgb_out = false;
                    lut_out.resize(count);
                    for (DWORD i = 0; i < count; i++) lut_out[i] = read_be16(p + 12 + (size_t)i * 2u) / 65535.0;
                }
            }
        }
    } else if (memcmp(p, "para", 4) == 0 && e.size >= 16) {
        WORD ft = read_be16(p + 8);
        auto rd = [&](size_t off) { return (int32_t)read_be32(p + off) / 65536.0; };
        double g = rd(12);
        if (g >= 0.05 && g <= 10.0) {
            if (ft == 0) {
                gamma_out = g; is_srgb_out = false; lut_out.clear();
            } else if ((ft == 1 && e.size >= 24) || (ft == 2 && e.size >= 28) ||
                       (ft == 3 && e.size >= 32) || (ft == 4 && e.size >= 40)) {
                double a = rd(16), b = rd(20);
                double c = (ft >= 2) ? rd(24) : 0.0;
                double d = (ft >= 3) ? rd(28) : (fabs(a) > 1e-12 ? -b / a : 0.0);
                double ev = (ft >= 4) ? rd(32) : 0.0;
                double fv = (ft >= 4) ? rd(36) : 0.0;
                is_srgb_out = false;
                lut_out.resize(1025);
                for (size_t i = 0; i <= 1024; i++) {
                    double x = (double)i / 1024.0;
                    double y;
                    if (ft == 1)      y = (x >= d) ? pow(std::max(0.0, a * x + b), g) : 0.0;
                    else if (ft == 2) y = (x >= d) ? pow(std::max(0.0, a * x + b), g) + c : c;
                    else if (ft == 3) y = (x >= d) ? pow(std::max(0.0, a * x + b), g) : c * x;
                    else              y = (x >= d) ? pow(std::max(0.0, a * x + b), g) + ev : c * x + fv;
                    lut_out[i] = std::clamp(y, 0.0, 1.0);
                }
            }
        }
    }
}

ColorSpaceModel build_model_from_profile(ProfileObj *p)
{
    ColorSpaceModel m;
    if (!p) return m;
    tt::SysvScopedLock plk(p->mu);
    if (p->data.size() < 128) return m;
    PROFILEHEADER_ hdr;
    if (!parse_icc_header(p->data, hdr)) return m;
    m.data_space = hdr.phDataColorSpace ? hdr.phDataColorSpace : ICC_SPACE_RGB;

    auto read_xyz = [&](DWORD sig, double col[3]) -> bool {
        IccTagEntry e;
        if (!find_icc_tag(p->data, sig, e) || e.size < 20) return false;
        const BYTE *q = (const BYTE *)p->data.data() + e.offset;
        if (memcmp(q, "XYZ ", 4) != 0) return false;
        col[0] = (int32_t)read_be32(q + 8)  / 65536.0;
        col[1] = (int32_t)read_be32(q + 12) / 65536.0;
        col[2] = (int32_t)read_be32(q + 16) / 65536.0;
        return true;
    };
    double rx[3], gx[3], bx[3];
    if (read_xyz(TAG_rXYZ, rx) && read_xyz(TAG_gXYZ, gx) && read_xyz(TAG_bXYZ, bx)) {
        double mat[3][3] = {
            { rx[0], gx[0], bx[0] },
            { rx[1], gx[1], bx[1] },
            { rx[2], gx[2], bx[2] }
        };
        double inv[3][3];
        if (invert_3x3(mat, inv)) {
            for (int r = 0; r < 3; r++)
                for (int c = 0; c < 3; c++) { m.to_xyz[r * 3 + c] = mat[r][c]; m.from_xyz[r * 3 + c] = inv[r][c]; }
        }
    }
    parse_trc_tag(p->data, TAG_rTRC, m.gamma[0], m.is_srgb_trc[0], m.lut[0]);
    parse_trc_tag(p->data, TAG_gTRC, m.gamma[1], m.is_srgb_trc[1], m.lut[1]);
    parse_trc_tag(p->data, TAG_bTRC, m.gamma[2], m.is_srgb_trc[2], m.lut[2]);
    if (m.data_space == ICC_SPACE_GRAY) {
        parse_trc_tag(p->data, TAG_kTRC, m.gamma[0], m.is_srgb_trc[0], m.lut[0]);
        m.gamma[1] = m.gamma[2] = m.gamma[0];
        m.is_srgb_trc[1] = m.is_srgb_trc[2] = m.is_srgb_trc[0];
        std::vector<double>().swap(m.lut[1]);
        std::vector<double>().swap(m.lut[2]);
        if (!m.lut[0].empty()) {
            size_t lbytes = 0;
            if (tt::checked_mul(m.lut[0].size(), sizeof(double), &lbytes) &&
                tt::try_alloc_probe(lbytes)) {
                m.lut[1] = m.lut[0];
                if (tt::try_alloc_probe(lbytes)) {
                    m.lut[2] = m.lut[0];
                } else {
                    std::vector<double>().swap(m.lut[0]);
                    std::vector<double>().swap(m.lut[1]);
                }
            } else {
                std::vector<double>().swap(m.lut[0]);
            }
        }
    }
    return m;
}

ColorSpaceModel build_model_from_lcs(LONG csType, const CIEXYZTRIPLE_ &ep, DWORD gR, DWORD gG, DWORD gB)
{
    ColorSpaceModel m;
    if (csType == (LONG)LCS_CALIBRATED_RGB_) {
        double rx = ep.ciexyzRed.ciexyzX / 1073741824.0;
        double ry = ep.ciexyzRed.ciexyzY / 1073741824.0;
        double rz = ep.ciexyzRed.ciexyzZ / 1073741824.0;
        double gx = ep.ciexyzGreen.ciexyzX / 1073741824.0;
        double gy = ep.ciexyzGreen.ciexyzY / 1073741824.0;
        double gz = ep.ciexyzGreen.ciexyzZ / 1073741824.0;
        double bx = ep.ciexyzBlue.ciexyzX / 1073741824.0;
        double by = ep.ciexyzBlue.ciexyzY / 1073741824.0;
        double bz = ep.ciexyzBlue.ciexyzZ / 1073741824.0;
        double mat[3][3] = { { rx, gx, bx }, { ry, gy, by }, { rz, gz, bz } };
        double inv[3][3];
        if (invert_3x3(mat, inv)) {
            for (int r = 0; r < 3; r++)
                for (int c = 0; c < 3; c++) { m.to_xyz[r * 3 + c] = mat[r][c]; m.from_xyz[r * 3 + c] = inv[r][c]; }
        }
        auto parse_g = [](DWORD g) -> double {
            double v = g / 65536.0;
            return (v >= 0.1 && v <= 10.0) ? v : 2.2;
        };
        if (gR || gG || gB) {
            m.gamma[0] = parse_g(gR); m.is_srgb_trc[0] = false;
            m.gamma[1] = parse_g(gG); m.is_srgb_trc[1] = false;
            m.gamma[2] = parse_g(gB); m.is_srgb_trc[2] = false;
        }
    }
    return m;
}

double trc_to_linear_exact(const ColorSpaceModel &m, int ch, double v)
{
    if (!(v > 0.0)) v = 0.0;
    else if (v > 1.0) v = 1.0;
    if (!m.lut[ch].empty()) {
        double pos = v * (double)(m.lut[ch].size() - 1);
        size_t i0 = (size_t)pos;
        size_t i1 = std::min(i0 + 1, m.lut[ch].size() - 1);
        double f = pos - (double)i0;
        return m.lut[ch][i0] * (1.0 - f) + m.lut[ch][i1] * f;
    }
    if (m.is_srgb_trc[ch]) {
        return v <= 0.04045 ? (v / 12.92) : pow((v + 0.055) / 1.055, 2.4);
    }
    return pow(v, m.gamma[ch]);
}

double trc_from_linear_exact(const ColorSpaceModel &m, int ch, double v)
{
    if (!(v > 0.0)) v = 0.0;
    else if (v > 1.0) v = 1.0;
    if (!m.lut[ch].empty()) {
        /* Binary search inverse of monotonic TRC LUT */
        const auto &L = m.lut[ch];
        size_t lo = 0, hi = L.size() - 1;
        while (lo + 1 < hi) {
            size_t mid = (lo + hi) / 2;
            if (L[mid] <= v) lo = mid; else hi = mid;
        }
        double denom = L[hi] - L[lo];
        double f = denom > 1e-9 ? (v - L[lo]) / denom : 0.0;
        return ((double)lo + std::clamp(f, 0.0, 1.0)) / (double)(L.size() - 1);
    }
    if (m.is_srgb_trc[ch]) {
        return v <= 0.0031308 ? (v * 12.92) : (1.055 * pow(v, 1.0 / 2.4) - 0.055);
    }
    return pow(v, 1.0 / m.gamma[ch]);
}

void init_transform_luts(TransformObj &t)
{
    t.src.fwd_lut = nullptr;
    t.dst.inv_lut = nullptr;
    for (int ch = 0; ch < 3; ch++) {
        for (size_t i = 0; i <= TrcLut::N; i++) {
            double u = (double)i / (double)TrcLut::N;
            t.src_fwd_lut.table[ch][i] = (float)trc_to_linear_exact(t.src, ch, u);
            t.dst_inv_lut.table[ch][i] = (float)trc_from_linear_exact(t.dst, ch, u * u);
        }
    }
    t.src.fwd_lut = &t.src_fwd_lut;
    t.dst.inv_lut = &t.dst_inv_lut;
}

inline double trc_to_linear(const ColorSpaceModel &m, int ch, double v)
{
    if (!(v > 0.0)) v = 0.0;
    else if (v > 1.0) v = 1.0;
    if (__builtin_expect(m.fwd_lut != nullptr, 1)) {
        double pos = v * (double)TrcLut::N;
        size_t i0 = (size_t)pos;
        size_t i1 = i0 < TrcLut::N ? i0 + 1 : TrcLut::N;
        double f = pos - (double)i0;
        const float *L = m.fwd_lut->table[ch];
        return (double)L[i0] + ((double)L[i1] - (double)L[i0]) * f;
    }
    return trc_to_linear_exact(m, ch, v);
}

inline double trc_from_linear(const ColorSpaceModel &m, int ch, double v)
{
    if (!(v > 0.0)) v = 0.0;
    else if (v > 1.0) v = 1.0;
    if (__builtin_expect(m.inv_lut != nullptr, 1)) {
        if (m.is_srgb_trc[ch] && m.lut[ch].empty() && v <= 0.0031308) return v * 12.92;
        double pos = sqrt(v) * (double)TrcLut::N;
        size_t i0 = (size_t)pos;
        size_t i1 = i0 < TrcLut::N ? i0 + 1 : TrcLut::N;
        double f = pos - (double)i0;
        const float *L = m.inv_lut->table[ch];
        return (double)L[i0] + ((double)L[i1] - (double)L[i0]) * f;
    }
    return trc_from_linear_exact(m, ch, v);
}

void rgb_to_xyz(const ColorSpaceModel &m, double r, double g, double b, double xyz[3])
{
    double lr = trc_to_linear(m, 0, r);
    double lg = trc_to_linear(m, 1, g);
    double lb = trc_to_linear(m, 2, b);
    xyz[0] = m.to_xyz[0] * lr + m.to_xyz[1] * lg + m.to_xyz[2] * lb;
    xyz[1] = m.to_xyz[3] * lr + m.to_xyz[4] * lg + m.to_xyz[5] * lb;
    xyz[2] = m.to_xyz[6] * lr + m.to_xyz[7] * lg + m.to_xyz[8] * lb;
}

/* Returns max gamut excess (0.0 if in gamut) */
double xyz_to_rgb(const ColorSpaceModel &m, const double xyz[3], double rgb[3])
{
    double lr = m.from_xyz[0] * xyz[0] + m.from_xyz[1] * xyz[1] + m.from_xyz[2] * xyz[2];
    double lg = m.from_xyz[3] * xyz[0] + m.from_xyz[4] * xyz[1] + m.from_xyz[5] * xyz[2];
    double lb = m.from_xyz[6] * xyz[0] + m.from_xyz[7] * xyz[1] + m.from_xyz[8] * xyz[2];
    double excess = 0.0;
    double lin[3] = { lr, lg, lb };
    for (int i = 0; i < 3; i++) {
        if (lin[i] < 0.0) excess = std::max(excess, -lin[i]);
        if (lin[i] > 1.0) excess = std::max(excess, lin[i] - 1.0);
        rgb[i] = trc_from_linear(m, i, lin[i]);
    }
    return excess;
}

void lab_to_xyz(double L, double a, double b, double xyz[3])
{
    double fy = (L + 16.0) / 116.0;
    double fx = a / 500.0 + fy;
    double fz = fy - b / 200.0;
    auto f_inv = [](double t) {
        return t > (6.0 / 29.0) ? (t * t * t) : (3.0 * (6.0 / 29.0) * (6.0 / 29.0) * (t - 4.0 / 29.0));
    };
    xyz[0] = 0.9642 * f_inv(fx);
    xyz[1] = 1.0000 * f_inv(fy);
    xyz[2] = 0.8249 * f_inv(fz);
}

void xyz_to_lab(const double xyz[3], double &L, double &a, double &b)
{
    auto f = [](double t) {
        return t > 0.008856 ? cbrt(t) : (7.787 * t + 16.0 / 116.0);
    };
    double fx = f(std::max(0.0, xyz[0] / 0.9642));
    double fy = f(std::max(0.0, xyz[1] / 1.0000));
    double fz = f(std::max(0.0, xyz[2] / 0.8249));
    L = 116.0 * fy - 16.0;
    a = 500.0 * (fx - fy);
    b = 200.0 * (fy - fz);
}

void color_to_xyz(const ColorSpaceModel &m, const COLOR_ &c, DWORD type, double xyz[3])
{
    switch (type) {
    case COLOR_GRAY_: {
        double g = c.gray.gray / 65535.0;
        double y = trc_to_linear(m, 0, g);
        xyz[0] = y * 0.9642; xyz[1] = y; xyz[2] = y * 0.8249;
        break;
    }
    case COLOR_XYZ_:
        xyz[0] = c.XYZ.X / 32768.0;
        xyz[1] = c.XYZ.Y / 32768.0;
        xyz[2] = c.XYZ.Z / 32768.0;
        break;
    case COLOR_Yxy_: {
        double Y = c.Yxy.Y / 65535.0;
        double x = c.Yxy.x / 65535.0;
        double y = c.Yxy.y / 65535.0;
        if (y > 1e-6) {
            xyz[0] = (x * Y) / y;
            xyz[1] = Y;
            xyz[2] = ((1.0 - x - y) * Y) / y;
        } else {
            xyz[0] = xyz[1] = xyz[2] = 0.0;
        }
        break;
    }
    case COLOR_Lab_: {
        double L = c.Lab.L / 655.35;
        double a = (c.Lab.a / 256.0) - 128.0;
        double b = (c.Lab.b / 256.0) - 128.0;
        lab_to_xyz(L, a, b, xyz);
        break;
    }
    case COLOR_CMYK_: {
        double C = c.cmyk.cyan / 65535.0, M = c.cmyk.magenta / 65535.0;
        double Y = c.cmyk.yellow / 65535.0, K = c.cmyk.black / 65535.0;
        rgb_to_xyz(m, (1.0 - C) * (1.0 - K), (1.0 - M) * (1.0 - K), (1.0 - Y) * (1.0 - K), xyz);
        break;
    }
    default: /* COLOR_RGB_, COLOR_3CH_ */
        rgb_to_xyz(m, c.rgb.red / 65535.0, c.rgb.green / 65535.0, c.rgb.blue / 65535.0, xyz);
        break;
    }
}

void xyz_to_color(const ColorSpaceModel &m, const double xyz[3], DWORD type, COLOR_ &c)
{
    memset(&c, 0, sizeof(c));
    switch (type) {
    case COLOR_GRAY_:
        c.gray.gray = (WORD)cms_clamp_round(trc_from_linear(m, 0, xyz[1]) * 65535.0, 0, 65535);
        break;
    case COLOR_XYZ_:
        c.XYZ.X = (WORD)cms_clamp_round(xyz[0] * 32768.0, 0, 65535);
        c.XYZ.Y = (WORD)cms_clamp_round(xyz[1] * 32768.0, 0, 65535);
        c.XYZ.Z = (WORD)cms_clamp_round(xyz[2] * 32768.0, 0, 65535);
        break;
    case COLOR_Yxy_: {
        double sum = xyz[0] + xyz[1] + xyz[2];
        double x = sum > 1e-6 ? xyz[0] / sum : 0.0;
        double y = sum > 1e-6 ? xyz[1] / sum : 0.0;
        c.Yxy.Y = (WORD)cms_clamp_round(xyz[1] * 65535.0, 0, 65535);
        c.Yxy.x = (WORD)cms_clamp_round(x * 65535.0, 0, 65535);
        c.Yxy.y = (WORD)cms_clamp_round(y * 65535.0, 0, 65535);
        break;
    }
    case COLOR_Lab_: {
        double L, a, b;
        xyz_to_lab(xyz, L, a, b);
        c.Lab.L = (WORD)cms_clamp_round(L * 655.35, 0, 65535);
        c.Lab.a = (WORD)cms_clamp_round((a + 128.0) * 256.0, 0, 65535);
        c.Lab.b = (WORD)cms_clamp_round((b + 128.0) * 256.0, 0, 65535);
        break;
    }
    case COLOR_CMYK_: {
        double rgb[3];
        xyz_to_rgb(m, xyz, rgb);
        double k = 1.0 - std::max({ rgb[0], rgb[1], rgb[2] });
        double inv = (1.0 - k) > 1e-6 ? 1.0 / (1.0 - k) : 0.0;
        double C = (1.0 - rgb[0] - k) * inv;
        double M = (1.0 - rgb[1] - k) * inv;
        double Y = (1.0 - rgb[2] - k) * inv;
        c.cmyk.cyan    = (WORD)cms_clamp_round(C * 65535.0, 0, 65535);
        c.cmyk.magenta = (WORD)cms_clamp_round(M * 65535.0, 0, 65535);
        c.cmyk.yellow  = (WORD)cms_clamp_round(Y * 65535.0, 0, 65535);
        c.cmyk.black   = (WORD)cms_clamp_round(k * 65535.0, 0, 65535);
        break;
    }
    default: {
        double rgb[3];
        xyz_to_rgb(m, xyz, rgb);
        c.rgb.red   = (WORD)cms_clamp_round(rgb[0] * 65535.0, 0, 65535);
        c.rgb.green = (WORD)cms_clamp_round(rgb[1] * 65535.0, 0, 65535);
        c.rgb.blue  = (WORD)cms_clamp_round(rgb[2] * 65535.0, 0, 65535);
        break;
    }
    }
}

DWORD bm_bytes_per_pixel(DWORD fmt)
{
    switch (fmt) {
    case BM_GRAY_: return 1;
    case BM_x555RGB_: case BM_565RGB_: case BM_16b_GRAY_: return 2;
    case BM_RGBTRIPLETS_: case BM_BGRTRIPLETS_: case BM_XYZTRIPLETS_: case BM_LabTRIPLETS_: return 3;
    case BM_xRGBQUADS_: case BM_xBGRQUADS_: case BM_CMYKQUADS_: case BM_10b_RGB_: return 4;
    case BM_16b_RGB_: return 6;
    default: return 0;
    }
}

DWORD bm_color_space(DWORD fmt)
{
    switch (fmt) {
    case BM_GRAY_: case BM_16b_GRAY_: return ICC_SPACE_GRAY;
    case BM_CMYKQUADS_: return ICC_SPACE_CMYK;
    case BM_XYZTRIPLETS_: return ICC_SPACE_XYZ;
    case BM_LabTRIPLETS_: return ICC_SPACE_LAB;
    case BM_x555RGB_: case BM_565RGB_: case BM_RGBTRIPLETS_: case BM_BGRTRIPLETS_:
    case BM_xRGBQUADS_: case BM_xBGRQUADS_: case BM_10b_RGB_: case BM_16b_RGB_:
        return ICC_SPACE_RGB;
    default: return 0;
    }
}

void read_bm_pixel_xyz(const ColorSpaceModel &m, const BYTE *px, DWORD fmt, double xyz[3], BYTE &alpha_out)
{
    alpha_out = 255;
    switch (fmt) {
    case BM_GRAY_: {
        double y = trc_to_linear(m, 0, px[0] / 255.0);
        xyz[0] = y * 0.9642; xyz[1] = y; xyz[2] = y * 0.8249;
        break;
    }
    case BM_16b_GRAY_: {
        WORD v; memcpy(&v, px, 2);
        double y = trc_to_linear(m, 0, v / 65535.0);
        xyz[0] = y * 0.9642; xyz[1] = y; xyz[2] = y * 0.8249;
        break;
    }
    case BM_RGBTRIPLETS_: /* Windows BM_RGBTRIPLETS is B,G,R in memory; BM_BGRTRIPLETS is R,G,B */
        rgb_to_xyz(m, px[2] / 255.0, px[1] / 255.0, px[0] / 255.0, xyz);
        break;
    case BM_BGRTRIPLETS_:
        rgb_to_xyz(m, px[0] / 255.0, px[1] / 255.0, px[2] / 255.0, xyz);
        break;
    case BM_xRGBQUADS_:
        alpha_out = px[3];
        rgb_to_xyz(m, px[2] / 255.0, px[1] / 255.0, px[0] / 255.0, xyz);
        break;
    case BM_xBGRQUADS_:
        alpha_out = px[3];
        rgb_to_xyz(m, px[0] / 255.0, px[1] / 255.0, px[2] / 255.0, xyz);
        break;
    case BM_565RGB_: {
        WORD v; memcpy(&v, px, 2);
        rgb_to_xyz(m, ((v >> 11) & 31) / 31.0, ((v >> 5) & 63) / 63.0, (v & 31) / 31.0, xyz);
        break;
    }
    case BM_x555RGB_: {
        WORD v; memcpy(&v, px, 2);
        rgb_to_xyz(m, ((v >> 10) & 31) / 31.0, ((v >> 5) & 31) / 31.0, (v & 31) / 31.0, xyz);
        break;
    }
    case BM_16b_RGB_: {
        WORD c[3]; memcpy(c, px, 6);
        rgb_to_xyz(m, c[0] / 65535.0, c[1] / 65535.0, c[2] / 65535.0, xyz);
        break;
    }
    case BM_10b_RGB_: {
        DWORD v; memcpy(&v, px, 4);
        rgb_to_xyz(m, ((v >> 20) & 1023) / 1023.0, ((v >> 10) & 1023) / 1023.0, (v & 1023) / 1023.0, xyz);
        break;
    }
    case BM_CMYKQUADS_: {
        double C = px[0] / 255.0, M = px[1] / 255.0, Y = px[2] / 255.0, K = px[3] / 255.0;
        rgb_to_xyz(m, (1.0 - C) * (1.0 - K), (1.0 - M) * (1.0 - K), (1.0 - Y) * (1.0 - K), xyz);
        break;
    }
    case BM_XYZTRIPLETS_:
        xyz[0] = px[0] / 128.0; xyz[1] = px[1] / 128.0; xyz[2] = px[2] / 128.0;
        break;
    case BM_LabTRIPLETS_:
        lab_to_xyz(px[0] * (100.0 / 255.0), (double)px[1] - 128.0, (double)px[2] - 128.0, xyz);
        break;
    default:
        xyz[0] = xyz[1] = xyz[2] = 0.0;
        break;
    }
}

void write_bm_pixel_xyz(const ColorSpaceModel &m, const double xyz[3], BYTE alpha, DWORD fmt, BYTE *px)
{
    auto b8 = [](double v) -> BYTE { return (BYTE)cms_clamp_round(v * 255.0, 0, 255); };
    switch (fmt) {
    case BM_GRAY_:
        px[0] = b8(trc_from_linear(m, 0, xyz[1]));
        break;
    case BM_16b_GRAY_: {
        WORD v = (WORD)cms_clamp_round(trc_from_linear(m, 0, xyz[1]) * 65535.0, 0, 65535);
        memcpy(px, &v, 2);
        break;
    }
    case BM_RGBTRIPLETS_: {
        double rgb[3]; xyz_to_rgb(m, xyz, rgb);
        px[0] = b8(rgb[2]); px[1] = b8(rgb[1]); px[2] = b8(rgb[0]);
        break;
    }
    case BM_BGRTRIPLETS_: {
        double rgb[3]; xyz_to_rgb(m, xyz, rgb);
        px[0] = b8(rgb[0]); px[1] = b8(rgb[1]); px[2] = b8(rgb[2]);
        break;
    }
    case BM_xRGBQUADS_: {
        double rgb[3]; xyz_to_rgb(m, xyz, rgb);
        px[0] = b8(rgb[2]); px[1] = b8(rgb[1]); px[2] = b8(rgb[0]); px[3] = 0;
        break;
    }
    case BM_xBGRQUADS_: {
        double rgb[3]; xyz_to_rgb(m, xyz, rgb);
        px[0] = b8(rgb[0]); px[1] = b8(rgb[1]); px[2] = b8(rgb[2]); px[3] = 0;
        break;
    }
    case BM_565RGB_: {
        double rgb[3]; xyz_to_rgb(m, xyz, rgb);
        WORD v = (WORD)((cms_clamp_round(rgb[0] * 31.0, 0, 31) << 11) |
                        (cms_clamp_round(rgb[1] * 63.0, 0, 63) << 5) |
                         cms_clamp_round(rgb[2] * 31.0, 0, 31));
        memcpy(px, &v, 2);
        break;
    }
    case BM_x555RGB_: {
        double rgb[3]; xyz_to_rgb(m, xyz, rgb);
        WORD v = (WORD)((cms_clamp_round(rgb[0] * 31.0, 0, 31) << 10) |
                        (cms_clamp_round(rgb[1] * 31.0, 0, 31) << 5) |
                         cms_clamp_round(rgb[2] * 31.0, 0, 31));
        memcpy(px, &v, 2);
        break;
    }
    case BM_16b_RGB_: {
        double rgb[3]; xyz_to_rgb(m, xyz, rgb);
        WORD c[3] = {
            (WORD)cms_clamp_round(rgb[0] * 65535.0, 0, 65535),
            (WORD)cms_clamp_round(rgb[1] * 65535.0, 0, 65535),
            (WORD)cms_clamp_round(rgb[2] * 65535.0, 0, 65535)
        };
        memcpy(px, c, 6);
        break;
    }
    case BM_10b_RGB_: {
        double rgb[3]; xyz_to_rgb(m, xyz, rgb);
        DWORD v = (((DWORD)cms_clamp_round(rgb[0] * 1023.0, 0, 1023)) << 20)
                | (((DWORD)cms_clamp_round(rgb[1] * 1023.0, 0, 1023)) << 10)
                |  ((DWORD)cms_clamp_round(rgb[2] * 1023.0, 0, 1023));
        memcpy(px, &v, 4);
        break;
    }
    case BM_CMYKQUADS_: {
        double rgb[3]; xyz_to_rgb(m, xyz, rgb);
        double k = 1.0 - std::max({ rgb[0], rgb[1], rgb[2] });
        double inv = (1.0 - k) > 1e-6 ? 1.0 / (1.0 - k) : 0.0;
        px[0] = b8((1.0 - rgb[0] - k) * inv);
        px[1] = b8((1.0 - rgb[1] - k) * inv);
        px[2] = b8((1.0 - rgb[2] - k) * inv);
        px[3] = b8(k);
        break;
    }
    case BM_XYZTRIPLETS_:
        px[0] = (BYTE)cms_clamp_round(xyz[0] * 128.0, 0, 255);
        px[1] = (BYTE)cms_clamp_round(xyz[1] * 128.0, 0, 255);
        px[2] = (BYTE)cms_clamp_round(xyz[2] * 128.0, 0, 255);
        break;
    case BM_LabTRIPLETS_: {
        double L, a, b; xyz_to_lab(xyz, L, a, b);
        px[0] = (BYTE)cms_clamp_round(L * 2.55, 0, 255);
        px[1] = (BYTE)cms_clamp_round(a + 128.0, 0, 255);
        px[2] = (BYTE)cms_clamp_round(b + 128.0, 0, 255);
        break;
    }
    default: break;
    }
}

void *global_alloc_copy(const void *src, size_t len)
{
    void *mem = tt_GlobalAlloc(0x0040 /* GPTR */, len);
    if (mem && src && len) memcpy(mem, src, len);
    return mem;
}

bool match_enum_criteria(const tt::TryBuf &data, const ENUMTYPEW_ &et)
{
    PROFILEHEADER_ h;
    if (!parse_icc_header(data, h)) return false;
    if ((et.dwFields & ET_CMMTYPE_)         && h.phCMMType != et.dwCMMType) return false;
    if ((et.dwFields & ET_CLASS_)           && h.phClass != et.dwClass) return false;
    if ((et.dwFields & ET_DATACOLORSPACE_)  && h.phDataColorSpace != et.dwDataColorSpace) return false;
    if ((et.dwFields & ET_CONNECTIONSPACE_) && h.phConnectionSpace != et.dwConnectionSpace) return false;
    if ((et.dwFields & ET_SIGNATURE_)       && h.phSignature != et.dwSignature) return false;
    if ((et.dwFields & ET_PLATFORM_)        && h.phPlatform != et.dwPlatform) return false;
    if ((et.dwFields & ET_PROFILEFLAGS_)    && h.phProfileFlags != et.dwProfileFlags) return false;
    if ((et.dwFields & ET_MANUFACTURER_)    && h.phManufacturer != et.dwManufacturer) return false;
    if ((et.dwFields & ET_MODEL_)           && h.phModel != et.dwModel) return false;
    if ((et.dwFields & ET_ATTRIBUTES_)      && (h.phAttributes[0] != et.dwAttributes[0] || h.phAttributes[1] != et.dwAttributes[1])) return false;
    if ((et.dwFields & ET_RENDERINGINTENT_) && h.phRenderingIntent != et.dwRenderingIntent) return false;
    if ((et.dwFields & ET_CREATOR_)         && h.phCreator != et.dwCreator) return false;
    return true;
}

std::vector<std::string> collect_matching_profiles(const ENUMTYPEW_ &et)
{
    free(srgb_path());
    std::string dir;
    ensure_color_dir_exists(dir);
    std::vector<std::string> candidates;
    if ((et.dwFields & ET_DEVICENAME_) && et.pDeviceName) {
        tt::U8 dev(et.pDeviceName);
        if (!dev.c_str()) return candidates;
        std::string dkey = lower_ascii(dev.c_str());
        tt::SysvScopedLock lk(g_cms_lock);
        auto it = g_device_profiles.find(dkey);
        if (it != g_device_profiles.end() && tt::try_vec_grow(candidates, it->second.size())) {
            for (const auto &s : it->second) {
                std::string cp;
                if (!tt::try_str_reserve(cp, s.size())) break;
                cp = s;
                candidates.push_back(std::move(cp));
            }
        }
    } else if (!dir.empty()) {
        DIR *d = opendir(dir.c_str());
        if (d) {
            for (struct dirent *de; (de = readdir(d)); ) {
                if (de->d_name[0] == '.') continue;
                size_t len = strlen(de->d_name);
                if (len > 4 && (!strcasecmp(de->d_name + len - 4, ".icm") || !strcasecmp(de->d_name + len - 4, ".icc"))) {
                    std::string fn;
                    if (tt::try_str_reserve(fn, len) && tt::try_vec_grow(candidates, candidates.size() + 1u)) {
                        fn.assign(de->d_name, len);
                        candidates.push_back(std::move(fn));
                    }
                }
            }
            closedir(d);
        }
        std::sort(candidates.begin(), candidates.end());
    }
    std::vector<std::string> out;
    for (const auto &fn : candidates) {
        std::string full = dir + "/" + fn;
        tt::TryBuf buf;
        if (!read_file_raw(full.c_str(), buf)) continue;
        if (match_enum_criteria(buf, et)) out.push_back(fn);
    }
    return out;
}

} /* anonymous namespace */

/* ------------------------------------------------------------------ Profile open / close / query */

static WINAPI HANDLE tt_OpenColorProfileW(const PROFILE_ *pr, DWORD access, DWORD share, DWORD create)
{
    if (!pr || !tt_mem_readable(pr, sizeof(*pr))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    PROFILE_ pcopy{};
    memcpy(&pcopy, pr, sizeof pcopy);
    if (!pcopy.pProfileData) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    CmsRef<ProfileObj> p(new (std::nothrow) ProfileObj());
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    p->access = access ? access : PROFILE_READ_;
    if (pcopy.dwType == PROFILE_MEMBUFFER_) {
        if (pcopy.cbDataSize && !tt_mem_readable(pcopy.pProfileData, pcopy.cbDataSize)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        if (pcopy.cbDataSize && !p->data.append(pcopy.pProfileData, pcopy.cbDataSize)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        if ((pcopy.cbDataSize > 0 || p->access == PROFILE_READ_) &&
            (p->data.size() < 128 || memcmp(p->data.data() + 36, "acsp", 4) != 0)) {
            tt_set_last_error(2011 /* ERROR_INVALID_PROFILE */);
            return nullptr;
        }
    } else if (pcopy.dwType == PROFILE_FILENAME_) {
        if (create < 1 || create > 5 || !(access & (PROFILE_READ_ | PROFILE_READWRITE_))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        std::u16string name;
        bool oom = false;
        if (!cms_copy_wstr((const WCHAR *)pcopy.pProfileData, name, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        if (name.find(u'\\') == std::u16string::npos && name.find(u'/') == std::u16string::npos)
            name = u"" COLOR_DIR "\\" + name;
        tt::U8 u((const WCHAR *)name.c_str());
        if (!u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        if (strstr(u.c_str(), SRGB_NAME)) free(srgb_path());
        static void *s_open, *s_size, *s_read;
        auto fopen_as = [&](bool write, DWORD disp) {
            return ((HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))tt_cached_builtin(&s_open, "kernel32", "CreateFileW"))(
                (const WCHAR *)name.c_str(), 0x80000000u | (write ? 0x40000000u : 0), share & 7, nullptr, disp, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
        };
        const DWORD kept = tt_get_last_error();
        /* a file that is there is only cut by the modes that say so (win26100 sweep152 misc.OpenColorProfileW.*) */
        bool fresh = create != 3 /* OPEN_EXISTING */ && create != 4 /* OPEN_ALWAYS */;
        HANDLE f = fopen_as((access & PROFILE_READWRITE_) || create <= 2 /* CREATE_ALWAYS */, create == 4 ? 3 : create);
        if (f == INVALID_HANDLE_VALUE && create == 4 && tt_get_last_error() == ERROR_FILE_NOT_FOUND) {
            f = fopen_as(true, 4);
            fresh = tt_get_last_error() != ERROR_ALREADY_EXISTS;
        }
        if (f == INVALID_HANDLE_VALUE) return nullptr;
        p->file = f;
        if (fresh) {   /* a header and no tags. shortcut: which of its fields Windows fills in is not recorded */
            BYTE hdr132[132] = {};
            write_be32(hdr132, 132);
            if (!p->data.append(hdr132, sizeof hdr132)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
            DWORD e = tt_save_handle(f, true, p->data.data(), p->data.size());
            tt_set_last_error(e ? e : 2012 /* ERROR_TAG_NOT_FOUND, with a valid handle */);
            if (e) return nullptr;
        } else {
            LONGLONG n = 0;
            if (!((BOOL (WINAPI *)(HANDLE, LONGLONG *))tt_cached_builtin(&s_size, "kernel32", "GetFileSizeEx"))(f, &n)) return nullptr;
            if (n <= 128 || (uint64_t)n > UINT32_MAX) { tt_set_last_error(2011 /* ERROR_INVALID_PROFILE */); return nullptr; }
            if ((uint64_t)n > SIZE_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
            auto rd_fn = (BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *))tt_cached_builtin(&s_read, "kernel32", "ReadFile");
            BYTE chunk[2048];
            size_t rem = (size_t)n;
            while (rem > 0) {
                DWORD want = rem > sizeof(chunk) ? (DWORD)sizeof(chunk) : (DWORD)rem;
                DWORD got = 0;
                if (!rd_fn(f, chunk, want, &got, nullptr)) return nullptr;
                if (!got) break;
                if (!p->data.append(chunk, got)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
                rem -= got;
            }
            tt_set_last_error(kept);
        }
    } else {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    return register_profile(std::move(p));
}

static WINAPI HANDLE tt_OpenColorProfileA(const PROFILE_ *pr, DWORD access, DWORD share, DWORD create)
{
    PROFILE_ pcopy{};
    if (!pr || !tt_peek_copy(&pcopy, pr, sizeof(pcopy))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (pcopy.dwType != PROFILE_FILENAME_) return tt_OpenColorProfileW(&pcopy, access, share, create);
    if (!pcopy.pProfileData) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::string aname;
    bool oom = false;
    if (!cms_copy_astr((const char *)pcopy.pProfileData, aname, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (aname.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    WCHAR *w = tt_acp2w(aname.c_str(), (int)aname.size());
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    PROFILE_ p2 = { PROFILE_FILENAME_, w, (DWORD)(tt_wcslen(w) + 1) * 2 };
    HANDLE h = tt_OpenColorProfileW(&p2, access, share, create);
    free(w);
    return h;
}

static WINAPI BOOL tt_CloseColorProfile(HANDLE h)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    CmsRef<ProfileObj> p;
    {
        tt::SysvScopedLock lk(g_cms_lock);
        auto it = g_live_profiles.find(h);
        if (it == g_live_profiles.end() || !it->second || it->second->magic != PROFILE_MAGIC) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        p = std::move(it->second);
        g_live_profiles.erase(it);
    }
    tt::TryBuf flush_data;
    HANDLE f;
    {
        tt::SysvScopedLock plk(p->mu);
        f = std::exchange(p->file, nullptr);
        if (f && p->dirty && (p->access & PROFILE_READWRITE_) && p->data.size())
            (void)flush_data.append(p->data.data(), p->data.size());
        p->dirty = false;
    }
    const DWORD kept = tt_get_last_error();
    /* on a full disk TRUE as well, and no error (win26100 sweep152 misc.CloseColorProfile.full_volume); the old file stays */
    if (flush_data.size()) (void)tt_save_handle(f, true, flush_data.data(), flush_data.size());
    tt_set_last_error(kept);
    ProfileObj::close_file(f);
    return TRUE;
}

static WINAPI BOOL tt_GetColorProfileFromHandle(HANDLE h, BYTE *buf, DWORD *size)
{
    if (!h || !size || !tt_mem_writable(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cap = 0;
    if (!tt_peek_u32(size, &cap)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    DWORD n = 0;
    BYTE *snap = nullptr;
    {
        tt::SysvScopedLock plk(p->mu);
        n = (DWORD)p->data.size();
        if (buf && cap >= n && n > 0) {
            snap = (BYTE *)malloc(n);
            if (!snap) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            memcpy(snap, p->data.data(), n);
        }
    }
    if (!buf || cap < n) {
        free(snap);
        if (!tt_poke(size, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (n && (!tt_mem_writable(buf, n) || !tt_poke_copy(buf, snap, n))) {
        free(snap);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    free(snap);
    if (!tt_poke(size, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_IsColorProfileValid(HANDLE h, BOOL *valid)
{
    if (!h || !valid || !tt_mem_writable(valid, sizeof(*valid))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    BOOL ok = FALSE;
    {
        tt::SysvScopedLock plk(p->mu);
        ok = (p->data.size() >= 132 && memcmp(p->data.data() + 36, "acsp", 4) == 0) ? TRUE : FALSE;
    }
    if (!tt_poke((uint32_t *)valid, (uint32_t)ok)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetColorProfileHeader(HANDLE h, PROFILEHEADER_ *hdr)
{
    if (!h || !hdr || !tt_mem_writable(hdr, sizeof(*hdr))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    PROFILEHEADER_ local{};
    bool parsed = false;
    {
        tt::SysvScopedLock plk(p->mu);
        parsed = parse_icc_header(p->data, local);
    }
    if (!parsed) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    if (!tt_poke_copy(hdr, &local, sizeof local)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetColorProfileHeader(HANDLE h, const PROFILEHEADER_ *hdr)
{
    if (!h || !hdr || !tt_mem_readable(hdr, sizeof(*hdr))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    PROFILEHEADER_ local{};
    if (!tt_peek_copy(&local, hdr, sizeof local)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!(p->access & PROFILE_READWRITE_)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    tt::SysvScopedLock plk(p->mu);
    if (!write_icc_header(p->data, local)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    p->dirty = true;
    return TRUE;
}

static WINAPI BOOL tt_GetCountColorProfileElements(HANDLE h, DWORD *count)
{
    if (!h || !count || !tt_mem_writable(count, sizeof(*count))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    DWORD cnt = 0;
    bool parsed = false;
    {
        tt::SysvScopedLock plk(p->mu);
        std::vector<IccTagEntry> tags;
        parsed = parse_icc_tags(p->data, tags);
        if (parsed) cnt = (DWORD)tags.size();
    }
    if (!parsed) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    if (!tt_poke(count, cnt)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetColorProfileElementTag(HANDLE h, DWORD index, DWORD *tag)
{
    if (!h || !tag || !tt_mem_writable(tag, sizeof(*tag)) || index == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    DWORD sig = 0;
    bool found = false;
    {
        tt::SysvScopedLock plk(p->mu);
        std::vector<IccTagEntry> tags;
        if (parse_icc_tags(p->data, tags) && index <= tags.size()) {
            sig = tags[index - 1].sig; /* 1-based index on Windows */
            found = true;
        }
    }
    if (!found) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_poke(tag, sig)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_IsColorProfileTagPresent(HANDLE h, DWORD tag, BOOL *present)
{
    if (!h || !present || !tt_mem_writable(present, sizeof(*present))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    BOOL found = FALSE;
    {
        tt::SysvScopedLock plk(p->mu);
        IccTagEntry e;
        found = find_icc_tag(p->data, tag, e) ? TRUE : FALSE;
    }
    if (!tt_poke((uint32_t *)present, (uint32_t)found)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetColorProfileElement(HANDLE h, DWORD tag, DWORD offset, DWORD *size, void *buf, BOOL *ref)
{
    if (!h || !size || !tt_mem_writable(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (ref && !tt_mem_writable(ref, sizeof(*ref))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD in_sz = *size;
    bool is_ref = false;
    DWORD tag_size = 0;
    DWORD avail = 0;
    DWORD copy = 0;
    tt::TryBuf snap;
    bool oom = false;
    {
        tt::SysvScopedLock plk(p->mu);
        IccTagEntry e;
        if (!find_icc_tag(p->data, tag, e, &is_ref)) {
            tt_set_last_error(2012 /* ERROR_TAG_NOT_FOUND */);
            return FALSE;
        }
        tag_size = e.size;
        if (offset <= e.size) {
            avail = e.size - offset;
            if (buf) {
                copy = in_sz < avail ? in_sz : avail;
                if (copy && !snap.append(p->data.data() + e.offset + offset, copy)) oom = true;
            }
        }
    }
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (ref) *ref = is_ref ? TRUE : FALSE;
    if (offset > tag_size) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!buf) {
        *size = tag_size;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (in_sz < avail) {
        if (copy && !tt_mem_writable(buf, copy)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (copy) memcpy(buf, snap.data(), copy);
        *size = avail;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (avail && !tt_mem_writable(buf, avail)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (avail) memcpy(buf, snap.data(), avail);
    *size = avail;
    return TRUE;
}

static WINAPI BOOL tt_SetColorProfileElement(HANDLE h, DWORD tag, DWORD offset, DWORD *size, void *buf)
{
    if (!h || !size || !tt_mem_readable(size, sizeof(*size)) || !buf) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!(p->access & PROFILE_READWRITE_)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    DWORD n = 0;
    if (!tt_peek_u32(size, &n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    uint64_t end = (uint64_t)offset + (uint64_t)n;
    if (end > UINT32_MAX || end > SIZE_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    BYTE *in_buf = nullptr;
    if (n) {
        if (!tt_mem_readable(buf, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        in_buf = (BYTE *)malloc(n);
        if (!in_buf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!tt_peek_copy(in_buf, buf, n)) { free(in_buf); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    struct FreeIn { void *p; ~FreeIn() { free(p); } } in_guard{ in_buf };
    tt::SysvScopedLock plk(p->mu);
    IccTagEntry e;
    size_t cur_sz = 0;
    const BYTE *cur_ptr = nullptr;
    if (find_icc_tag(p->data, tag, e)) {
        cur_ptr = (const BYTE *)p->data.data() + e.offset;
        cur_sz = e.size;
    }
    if (offset > cur_sz) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t final_sz = end > cur_sz ? (size_t)end : cur_sz;
    BYTE *bytes = final_sz ? (BYTE *)calloc(1, final_sz) : nullptr;
    if (final_sz && !bytes) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (cur_sz) memcpy(bytes, cur_ptr, cur_sz);
    if (n) memcpy(bytes + offset, in_buf, n);
    bool rebuilt = rebuild_icc_with_tag(p->data, tag, bytes, final_sz, true);
    free(bytes);
    if (!rebuilt) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    p->dirty = true;
    return TRUE;
}

static WINAPI BOOL tt_SetColorProfileElementSize(HANDLE h, DWORD tag, DWORD new_size)
{
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(h ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER); return FALSE; }
    if (!(p->access & PROFILE_READWRITE_)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    tt::SysvScopedLock plk(p->mu);
    if (new_size == 0) {
        if (!rebuild_icc_with_tag(p->data, tag, nullptr, 0, false)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        p->dirty = true;
        return TRUE;
    }
    BYTE *bytes = (BYTE *)calloc(1, new_size);
    if (!bytes) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    IccTagEntry e;
    if (find_icc_tag(p->data, tag, e)) {
        size_t cp = e.size < new_size ? e.size : new_size;
        if (cp) memcpy(bytes, p->data.data() + e.offset, cp);
    }
    bool rebuilt = rebuild_icc_with_tag(p->data, tag, bytes, new_size, true);
    free(bytes);
    if (!rebuilt) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    p->dirty = true;
    return TRUE;
}

static WINAPI BOOL tt_SetColorProfileElementReference(HANDLE h, DWORD new_tag, DWORD ref_tag)
{
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(h ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER); return FALSE; }
    if (!(p->access & PROFILE_READWRITE_)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    tt::SysvScopedLock plk(p->mu);
    if (!rebuild_icc_with_tag(p->data, new_tag, nullptr, 0, false, &ref_tag)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    p->dirty = true;
    return TRUE;
}

/* ------------------------------------------------------------------ Directories & Standard Profiles */

static WINAPI BOOL tt_GetColorDirectoryW(LPCWSTR machine, LPWSTR buf, DWORD *size)
{
    if (machine) {
        std::u16string m;
        bool oom = false;
        if (!cms_copy_wstr(machine, m, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
        if (!m.empty()) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return FALSE; }
    }
    static const char16_t dir[] = u"" COLOR_DIR;
    if (!size || !tt_mem_writable(size, sizeof(*size))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!buf || *size < sizeof dir) { *size = sizeof dir; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, sizeof dir)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(buf, dir, sizeof dir);
    *size = sizeof dir;
    return TRUE;
}

static WINAPI BOOL tt_GetColorDirectoryA(LPCSTR machine, LPSTR buf, DWORD *size)
{
    if (machine) {
        std::string m;
        bool oom = false;
        if (!cms_copy_astr(machine, m, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
        if (!m.empty()) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return FALSE; }
    }
    static const char dir[] = COLOR_DIR;
    if (!size || !tt_mem_writable(size, sizeof(*size))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!buf || *size < sizeof dir) { *size = sizeof dir; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, sizeof dir)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(buf, dir, sizeof dir);
    *size = sizeof dir;
    return TRUE;
}

static WINAPI BOOL tt_GetStandardColorSpaceProfileW(LPCWSTR machine, DWORD scs, LPWSTR buf, DWORD *size)
{
    if (machine) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    if (!size || !tt_mem_writable(size, sizeof(*size))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string chosen;
    {
        tt::SysvScopedLock lk(g_cms_lock);
        auto it = g_standard_profiles.find(scs);
        if (it != g_standard_profiles.end()) chosen = it->second;
    }
    if (chosen.empty()) {
        if (scs != LCS_sRGB_ && scs != LCS_WINDOWS_COLOR_SPACE_) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        char *p = srgb_path();
        if (!p) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        free(p);
        chosen = COLOR_DIR "\\" SRGB_NAME;
    }
    WCHAR *w = tt_a2w(chosen.c_str(), -1, 65001);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD need = (DWORD)(tt_wcslen(w) + 1) * sizeof(WCHAR);
    if (!buf || *size < need) {
        free(w);
        *size = need;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(buf, need)) { free(w); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(buf, w, need);
    free(w);
    *size = need;
    return TRUE;
}

static WINAPI BOOL tt_GetStandardColorSpaceProfileA(LPCSTR machine, DWORD scs, LPSTR buf, DWORD *size)
{
    if (machine) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    if (!size || !tt_mem_writable(size, sizeof(*size))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD wlen = 0;
    tt_GetStandardColorSpaceProfileW(nullptr, scs, nullptr, &wlen);
    if (!wlen) return FALSE;
    std::vector<WCHAR> wbuf(wlen / 2 + 1, 0);
    if (!tt_GetStandardColorSpaceProfileW(nullptr, scs, wbuf.data(), &wlen)) return FALSE;
    int need = tt_utf16_to_acp(wbuf.data(), -1, nullptr, 0);
    if (need <= 0) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    if (!buf || *size < (DWORD)need) {
        *size = (DWORD)need;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(buf, (DWORD)need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_utf16_to_acp(wbuf.data(), -1, buf, (int)*size);
    *size = (DWORD)need;
    return TRUE;
}

static WINAPI BOOL tt_SetStandardColorSpaceProfileW(LPCWSTR machine, DWORD scs, LPWSTR profile_name)
{
    if (machine) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    if (scs != LCS_sRGB_ && scs != LCS_WINDOWS_COLOR_SPACE_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string pname;
    bool oom = false;
    if (profile_name && !cms_copy_wstr(profile_name, pname, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pname.empty()) {
        tt::SysvScopedLock lk(g_cms_lock);
        g_standard_profiles.erase(scs);
        return TRUE;
    }
    std::string val;
    if (!tt_u16_to_utf8(pname, val)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (val.find('\\') == std::string::npos && val.find('/') == std::string::npos) {
        std::string full;
        size_t need = 0;
        if (!tt::checked_add(sizeof(COLOR_DIR "\\") - 1u, val.size(), &need) || !tt::try_str_reserve(full, need)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        full.assign(COLOR_DIR "\\");
        full.append(val);
        val = std::move(full);
    }
    tt::SysvScopedLock lk(g_cms_lock);
    auto it = g_standard_profiles.find(scs);
    if (it != g_standard_profiles.end()) {
        it->second = std::move(val);
    } else {
        if (!tt::try_alloc_probe(sizeof(std::pair<const DWORD, std::string>) + 64u)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_standard_profiles.emplace(scs, std::move(val));
    }
    return TRUE;
}

static WINAPI BOOL tt_SetStandardColorSpaceProfileA(LPCSTR machine, DWORD scs, LPSTR profile_name)
{
    if (machine) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    if (!profile_name) return tt_SetStandardColorSpaceProfileW(nullptr, scs, nullptr);
    std::string pname;
    bool oom = false;
    if (!cms_copy_astr(profile_name, pname, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string w;
    if (!tt_acp_to_u16(pname, w)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return tt_SetStandardColorSpaceProfileW(nullptr, scs, (LPWSTR)w.c_str());
}

static WINAPI BOOL tt_InstallColorProfileW(LPCWSTR machine, LPCWSTR profile_name)
{
    std::u16string pname;
    bool oom = false;
    if (!cms_copy_wstr(profile_name, pname, &oom) || pname.empty()) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    if (machine) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    std::string u;
    if (!tt_u16_to_utf8(pname, u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    char *src_unix = tt_win_to_unix(u.c_str());
    if (!src_unix) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    tt::TryBuf data;
    bool ok = read_file_raw(src_unix, data);
    free(src_unix);
    if (!ok) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    std::string dir;
    ensure_color_dir_exists(dir);
    DWORD e = tt_save_file((COLOR_DIR "\\" + basename_win(u.c_str())).c_str(), data.data(), data.size());
    if (e) tt_set_last_error(e);   /* (inferred) */
    return !e;
}

static WINAPI BOOL tt_InstallColorProfileA(LPCSTR machine, LPCSTR profile_name)
{
    if (machine) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    std::string pname;
    bool oom = false;
    if (!cms_copy_astr(profile_name, pname, &oom) || pname.empty()) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string w;
    if (!tt_acp_to_u16(pname, w)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return tt_InstallColorProfileW(nullptr, (LPCWSTR)w.c_str());
}

static WINAPI BOOL tt_UninstallColorProfileW(LPCWSTR machine, LPCWSTR profile_name, BOOL delete_file)
{
    if (machine) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    std::u16string pname;
    bool oom = false;
    if (!cms_copy_wstr(profile_name, pname, &oom) || pname.empty()) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    std::string u;
    if (!tt_u16_to_utf8(pname, u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::string bn = basename_win(u.c_str());
    std::string lbn = lower_ascii(bn);
    {
        tt::SysvScopedLock lk(g_cms_lock);
        for (auto &kv : g_device_profiles) {
            auto &v = kv.second;
            v.erase(std::remove_if(v.begin(), v.end(), [&](const std::string &s) {
                return s.size() == lbn.size() && !strncasecmp(s.c_str(), lbn.c_str(), s.size());
            }), v.end());
        }
    }
    if (delete_file) {
        std::string dir;
        ensure_color_dir_exists(dir);
        std::string full = dir + "/" + bn;
        unlink(full.c_str());
    }
    return TRUE;
}

static WINAPI BOOL tt_UninstallColorProfileA(LPCSTR machine, LPCSTR profile_name, BOOL delete_file)
{
    if (machine) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    std::string pname;
    bool oom = false;
    if (!cms_copy_astr(profile_name, pname, &oom) || pname.empty()) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string w;
    if (!tt_acp_to_u16(pname, w)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return tt_UninstallColorProfileW(nullptr, (LPCWSTR)w.c_str(), delete_file);
}

static WINAPI BOOL tt_AssociateColorProfileWithDeviceW(LPCWSTR machine, LPCWSTR profile_name, LPCWSTR device_name)
{
    std::u16string pname, dname;
    bool oom = false;
    if (!cms_copy_wstr(profile_name, pname, &oom) || !cms_copy_wstr(device_name, dname, &oom) ||
        pname.empty() || dname.empty()) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (machine) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    std::string up, ud;
    if (!tt_u16_to_utf8(pname, up) || !tt_u16_to_utf8(dname, ud)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    std::string bn = basename_win(up.c_str());
    std::string dkey = lower_ascii(ud.c_str());
    std::string lbn = lower_ascii(bn);
    tt::SysvScopedLock lk(g_cms_lock);
    auto it = g_device_profiles.find(dkey);
    if (it == g_device_profiles.end()) {
        std::vector<std::string> v;
        if (!tt::try_vec_grow(v, 1u) ||
            !tt::try_alloc_probe(sizeof(std::pair<const std::string, std::vector<std::string>>) + 64u)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        v.push_back(std::move(bn));
        g_device_profiles.emplace(std::move(dkey), std::move(v));
        return TRUE;
    }
    auto &vec = it->second;
    for (const auto &s : vec)
        if (s.size() == lbn.size() && !strncasecmp(s.c_str(), lbn.c_str(), s.size())) return TRUE;
    if (!tt::try_vec_grow(vec, vec.size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    vec.push_back(std::move(bn));
    return TRUE;
}

static WINAPI BOOL tt_AssociateColorProfileWithDeviceA(LPCSTR machine, LPCSTR profile_name, LPCSTR device_name)
{
    std::string pname, dname;
    bool oom = false;
    if (!cms_copy_astr(profile_name, pname, &oom) || !cms_copy_astr(device_name, dname, &oom) ||
        pname.empty() || dname.empty()) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (machine) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    std::u16string wp, wd;
    if (!tt_acp_to_u16(pname, wp) || !tt_acp_to_u16(dname, wd)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return tt_AssociateColorProfileWithDeviceW(nullptr, (LPCWSTR)wp.c_str(), (LPCWSTR)wd.c_str());
}

static WINAPI BOOL tt_DisassociateColorProfileFromDeviceW(LPCWSTR machine, LPCWSTR profile_name, LPCWSTR device_name)
{
    std::u16string pname, dname;
    bool oom = false;
    if (!cms_copy_wstr(profile_name, pname, &oom) || !cms_copy_wstr(device_name, dname, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (machine) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    std::string up, ud;
    if (!tt_u16_to_utf8(pname, up) || !tt_u16_to_utf8(dname, ud)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    std::string lbn = lower_ascii(basename_win(up.c_str()));
    std::string dkey = lower_ascii(ud.c_str());
    tt::SysvScopedLock lk(g_cms_lock);
    auto it = g_device_profiles.find(dkey);
    if (it != g_device_profiles.end()) {
        auto &v = it->second;
        v.erase(std::remove_if(v.begin(), v.end(), [&](const std::string &s) {
            return s.size() == lbn.size() && !strncasecmp(s.c_str(), lbn.c_str(), s.size());
        }), v.end());
    }
    return TRUE;
}

static WINAPI BOOL tt_DisassociateColorProfileFromDeviceA(LPCSTR machine, LPCSTR profile_name, LPCSTR device_name)
{
    std::string pname, dname;
    bool oom = false;
    if (!cms_copy_astr(profile_name, pname, &oom) || !cms_copy_astr(device_name, dname, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (machine) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    std::u16string wp, wd;
    if (!tt_acp_to_u16(pname, wp) || !tt_acp_to_u16(dname, wd)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return tt_DisassociateColorProfileFromDeviceW(nullptr, (LPCWSTR)wp.c_str(), (LPCWSTR)wd.c_str());
}

static WINAPI BOOL tt_EnumColorProfilesW(LPCWSTR machine, ENUMTYPEW_ *record, BYTE *buf, DWORD *size, DWORD *number)
{
    if (machine) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    ENUMTYPEW_ wrec{};
    if (!record || !tt_peek_copy(&wrec, record, sizeof(wrec)) || wrec.dwSize != sizeof(wrec) ||
        !size || !tt_mem_writable(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (number && !tt_mem_writable(number, sizeof(*number))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string wdev;
    if ((wrec.dwFields & ET_DEVICENAME_) && wrec.pDeviceName) {
        bool oom = false;
        if (!cms_copy_wstr(wrec.pDeviceName, wdev, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        wrec.pDeviceName = (const WCHAR *)wdev.c_str();
    } else {
        wrec.pDeviceName = nullptr;
    }
    std::vector<std::string> found = collect_matching_profiles(wrec);
    std::vector<WCHAR> multi;
    for (const auto &fn : found) {
        std::u16string w;
        if (!tt_utf8_to_u16(fn, w)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        size_t next_sz = 0;
        if (!tt::checked_add(multi.size(), w.size() + 1u, &next_sz) || !tt::try_vec_grow(multi, next_sz)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        multi.insert(multi.end(), (const WCHAR *)w.data(), (const WCHAR *)w.data() + w.size());
        multi.push_back(0);
    }
    if (!tt::try_vec_grow(multi, multi.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    multi.push_back(0); /* double NUL */
    size_t need_sz = 0;
    if (!tt::checked_mul(multi.size(), sizeof(WCHAR), &need_sz) || need_sz > UINT32_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    DWORD need = (DWORD)need_sz;
    DWORD cnt = (DWORD)found.size();
    DWORD cur_sz = 0;
    if (!tt_probe_peek_copy(&cur_sz, size, sizeof(cur_sz))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (number && !tt_probe_poke_copy(number, &cnt, sizeof(cnt))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!buf || cur_sz < need) {
        (void)tt_probe_poke_copy(size, &need, sizeof(need));
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_probe_poke_copy(buf, multi.data(), need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_probe_poke_copy(size, &need, sizeof(need))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_EnumColorProfilesA(LPCSTR machine, ENUMTYPEA_ *record, BYTE *buf, DWORD *size, DWORD *number)
{
    ENUMTYPEA_ arec{};
    if (!record || !tt_peek_copy(&arec, record, sizeof(arec)) || arec.dwSize != sizeof(arec) ||
        !size || !tt_mem_writable(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (machine) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    if (number && !tt_mem_writable(number, sizeof(*number))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ENUMTYPEW_ wrec{};
    static_assert(sizeof(ENUMTYPEW_) == sizeof(ENUMTYPEA_));
    memcpy(&wrec, &arec, sizeof(wrec));
    wrec.pDeviceName = nullptr;
    WCHAR *wdev = nullptr;
    if ((arec.dwFields & ET_DEVICENAME_) && arec.pDeviceName) {
        std::string adev;
        bool oom = false;
        if (!cms_copy_astr(arec.pDeviceName, adev, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (adev.size() > (size_t)INT_MAX) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        wdev = tt_acp2w(adev.c_str(), (int)adev.size());
        if (!wdev) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        wrec.pDeviceName = wdev;
    }
    std::vector<std::string> found = collect_matching_profiles(wrec);
    free(wdev);
    std::vector<char> multi;
    for (const auto &fn : found) {
        std::u16string wfn;
        std::string acp;
        if (!tt_utf8_to_u16(fn, wfn) || !tt_u16_to_acp(wfn, acp)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        size_t next_sz = 0;
        if (!tt::checked_add(multi.size(), acp.size() + 1u, &next_sz) || !tt::try_vec_grow(multi, next_sz)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        multi.insert(multi.end(), acp.begin(), acp.end());
        multi.push_back(0);
    }
    if (!tt::try_vec_grow(multi, multi.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    multi.push_back(0);
    if (multi.size() > UINT32_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD need = (DWORD)multi.size();
    DWORD cnt = (DWORD)found.size();
    DWORD cur_sz = 0;
    if (!tt_probe_peek_copy(&cur_sz, size, sizeof(cur_sz))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (number && !tt_probe_poke_copy(number, &cnt, sizeof(cnt))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!buf || cur_sz < need) {
        (void)tt_probe_poke_copy(size, &need, sizeof(need));
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_probe_poke_copy(buf, multi.data(), need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_probe_poke_copy(size, &need, sizeof(need))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

/* ------------------------------------------------------------------ WCS APIs */

namespace {
std::unordered_map<std::string, BOOL> g_wcs_per_user;
std::unordered_map<std::string, std::u16string> g_wcs_default_profiles;
DWORD g_wcs_default_intent[2] = { 0, 0 };
BOOL g_wcs_cal_enabled = FALSE;
std::unordered_map<uintptr_t, std::string> g_displays;
uintptr_t g_next_display = 0x44530001u;
std::unordered_map<std::string, std::vector<BYTE>> g_device_configs;
std::unordered_map<uintptr_t, std::vector<std::u16string>> g_dccw_lists;
std::unordered_map<std::string, std::vector<std::u16string>> g_dccw_device_lists;
std::unordered_map<std::string, std::vector<std::u16string>> g_colorcpl_saved_lists;
std::unordered_map<std::string, bool> g_colorcpl_sys_changed;
std::unordered_map<std::string, DWORD> g_cal_refresh_count;
uintptr_t g_next_dccw_list = 0x44430001u;

bool cms_join_key(const char *pfx, size_t plen, const std::u16string &dev, std::string &out)
{
    out.clear();
    std::string dev_u8;
    if (!dev.empty() && !tt_u16_to_utf8(dev, dev_u8)) return false;
    size_t need = 0;
    if (!tt::checked_add(plen, dev_u8.size(), &need) || !tt::try_str_reserve(out, need)) return false;
    out.assign(pfx, plen);
    out.append(dev_u8);
    return true;
}

bool wcs_profile_key(int scope, const std::u16string &dev, int type, int sub, DWORD id, std::string &out)
{
    char pfx[64];
    int n = snprintf(pfx, sizeof pfx, "%d|%d|%d|%u|", scope, type, sub, (unsigned)id);
    return n > 0 && cms_join_key(pfx, (size_t)n, dev, out);
}

bool wcs_per_user_key(const std::u16string &dev, DWORD cls, std::string &out)
{
    char pfx[32];
    int n = snprintf(pfx, sizeof pfx, "%u|", (unsigned)cls);
    return n > 0 && cms_join_key(pfx, (size_t)n, dev, out);
}

bool cms_u2_key(DWORD a, DWORD b, const std::u16string &dev, std::string &out)
{
    char pfx[48];
    int n = snprintf(pfx, sizeof pfx, "%u|%u|", (unsigned)a, (unsigned)b);
    return n > 0 && cms_join_key(pfx, (size_t)n, dev, out);
}

DWORD wcs_cdt_bytes_per_channel(DWORD cdt)
{
    switch (cdt) {
    case 1: /* COLOR_BYTE */ return 1;
    case 2: /* COLOR_WORD */ return 2;
    case 3: /* COLOR_FLOAT */ return 4;
    case 4: /* COLOR_S2DOT13FIXED */ return 2;
    case 7: /* COLOR_FLOAT16 */ return 2;
    default: return 0;
    }
}

double f16_to_f64(uint16_t h)
{
    uint32_t sign = (h >> 15) & 1u;
    uint32_t exp  = (h >> 10) & 0x1Fu;
    uint32_t frac = h & 0x03FFu;
    double val = 0.0;
    if (exp == 0) val = ldexp((double)frac, -24);
    else if (exp == 31) val = frac ? 0.0 : 1e30;
    else val = ldexp((double)(0x0400u | frac), (int)exp - 25);
    return sign ? -val : val;
}

uint16_t f64_to_f16(double d)
{
    float f = (float)d;
    uint32_t bits = 0;
    memcpy(&bits, &f, 4);
    uint16_t sign = (uint16_t)((bits >> 16) & 0x8000u);
    int32_t exp = (int32_t)((bits >> 23) & 0xFFu) - 127 + 15;
    uint32_t mant = bits & 0x7FFFFFu;
    if (exp <= 0) {
        if (exp < -10) return sign;
        mant |= 0x800000u;
        uint32_t shift = (uint32_t)(14 - exp);
        return (uint16_t)(sign | (mant >> shift));
    }
    if (exp >= 31) return (uint16_t)(sign | 0x7C00u);
    return (uint16_t)(sign | ((uint16_t)exp << 10) | (uint16_t)(mant >> 13));
}

double wcs_read_channel(const BYTE *p, DWORD cdt, DWORD ch)
{
    switch (cdt) {
    case 1: return p[ch] / 255.0;
    case 2: { uint16_t v = 0; memcpy(&v, p + (size_t)ch * 2, 2); return v / 65535.0; }
    case 3: { float v = 0.0f; memcpy(&v, p + (size_t)ch * 4, 4); return (double)v; }
    case 4: { int16_t v = 0; memcpy(&v, p + (size_t)ch * 2, 2); return v / 8192.0; }
    case 7: { uint16_t v = 0; memcpy(&v, p + (size_t)ch * 2, 2); return f16_to_f64(v); }
    default: return 0.0;
    }
}

void wcs_write_channel(BYTE *p, DWORD cdt, DWORD ch, double val)
{
    switch (cdt) {
    case 1: p[ch] = (BYTE)cms_clamp_round(val * 255.0, 0, 255); break;
    case 2: { uint16_t v = (uint16_t)cms_clamp_round(val * 65535.0, 0, 65535); memcpy(p + (size_t)ch * 2, &v, 2); break; }
    case 3: { float v = (float)val; memcpy(p + (size_t)ch * 4, &v, 4); break; }
    case 4: { int16_t v = (int16_t)cms_clamp_round(val * 8192.0, -32768, 32767); memcpy(p + (size_t)ch * 2, &v, 2); break; }
    case 7: { uint16_t v = f64_to_f16(val); memcpy(p + (size_t)ch * 2, &v, 2); break; }
    default: break;
    }
}
} // anonymous namespace

static WINAPI BOOL tt_WcsGetUsePerUserProfiles(LPCWSTR device, DWORD cls, BOOL *use)
{
    if (!use || !tt_mem_writable(use, sizeof(*use))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string dev;
    bool oom = false;
    if (!cms_copy_wstr(device, dev, &oom) || dev.empty() || cls < 0x10000u) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string k;
    if (!wcs_per_user_key(dev, cls, k)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOL val = FALSE;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_cms_lock);
        auto it = g_wcs_per_user.find(k);
        if (it != g_wcs_per_user.end()) {
            val = it->second;
            found = true;
        }
    }
    *use = val;
    if (!found) tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return TRUE;
}

static WINAPI BOOL tt_WcsSetUsePerUserProfiles(LPCWSTR device, DWORD cls, BOOL use)
{
    std::u16string dev;
    bool oom = false;
    if (!cms_copy_wstr(device, dev, &oom) || dev.empty()) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    std::string k;
    if (!wcs_per_user_key(dev, cls, k)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::SysvScopedLock lk(g_cms_lock);
    auto it = g_wcs_per_user.find(k);
    if (it != g_wcs_per_user.end()) {
        it->second = use ? TRUE : FALSE;
    } else {
        if (!tt::try_hash_insert_probe(g_wcs_per_user, k.size() + 1u)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_wcs_per_user.emplace(std::move(k), use ? TRUE : FALSE);
    }
    return TRUE;
}

static WINAPI BOOL tt_WcsGetDefaultColorProfileSize(int scope, LPCWSTR device, int type, int sub, DWORD id, DWORD *size)
{
    if (!size || !tt_mem_writable(size, sizeof(*size)) ||
        type < 0 || type > 3 || sub < 0 || sub > 8) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string dev;
    bool oom = false;
    if (device && !cms_copy_wstr(device, dev, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string k;
    if (!wcs_profile_key(scope, dev, type, sub, id, k)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    bool found = false;
    DWORD found_sz = 0;
    {
        tt::SysvScopedLock lk(g_cms_lock);
        auto it = g_wcs_default_profiles.find(k);
        if (it != g_wcs_default_profiles.end()) {
            if (it->second.size() >= (UINT32_MAX / sizeof(WCHAR))) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            found_sz = (DWORD)((it->second.size() + 1) * sizeof(WCHAR));
            found = true;
        }
    }
    if (found) {
        *size = found_sz;
        return TRUE;
    }
    if (scope < 0 || scope > 1 || !dev.empty()) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    *size = (DWORD)sizeof(u"" SRGB_NAME);
    return TRUE;
}

static WINAPI BOOL tt_WcsGetDefaultColorProfile(int scope, LPCWSTR device, int type, int sub, DWORD id, DWORD size, LPWSTR buf)
{
    if (!buf || !size || type < 0 || type > 3 || sub < 0 || sub > 8) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string dev;
    bool oom = false;
    if (device && !cms_copy_wstr(device, dev, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string k;
    if (!wcs_profile_key(scope, dev, type, sub, id, k)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    std::u16string prof;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_cms_lock);
        auto it = g_wcs_default_profiles.find(k);
        if (it != g_wcs_default_profiles.end()) { prof = it->second; found = true; }
    }
    if (!found) {
        if (scope < 0 || scope > 1 || !dev.empty()) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        prof = u"" SRGB_NAME;
    }
    if (prof.size() >= (UINT32_MAX / sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    DWORD need = (DWORD)((prof.size() + 1) * sizeof(WCHAR));
    if (size < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!found) free(srgb_path());
    memcpy(buf, prof.c_str(), need);
    return TRUE;
}

static WINAPI BOOL tt_WcsSetDefaultColorProfile(int scope, LPCWSTR device, int type, int sub, DWORD id, LPCWSTR profile_name)
{
    if (scope < 0 || scope > 1) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string dev;
    bool oom = false;
    if (device && !cms_copy_wstr(device, dev, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string k;
    if (!wcs_profile_key(scope, dev, type, sub, id, k)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!profile_name) {
        tt::SysvScopedLock lk(g_cms_lock);
        g_wcs_default_profiles.erase(k);
        return TRUE;
    }
    std::u16string p;
    if (!cms_copy_wstr(profile_name, p, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_cms_lock);
    if (p.empty()) g_wcs_default_profiles.erase(k);
    else {
        auto it = g_wcs_default_profiles.find(k);
        if (it != g_wcs_default_profiles.end()) {
            it->second = std::move(p);
        } else {
            if (!tt::try_hash_insert_probe(g_wcs_default_profiles, k.size() + 1u)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_wcs_default_profiles.emplace(std::move(k), std::move(p));
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_WcsAssociateColorProfileWithDevice(DWORD scope, LPCWSTR profile, LPCWSTR device)
{
    if (scope > 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_AssociateColorProfileWithDeviceW(nullptr, profile, device);
}

static WINAPI BOOL tt_WcsDisassociateColorProfileFromDevice(DWORD scope, LPCWSTR profile, LPCWSTR device)
{
    if (scope > 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_DisassociateColorProfileFromDeviceW(nullptr, profile, device);
}

static WINAPI BOOL tt_WcsEnumColorProfilesSize(DWORD scope, ENUMTYPEW_ *record, DWORD *size)
{
    if (scope > 1 || !record || !size || !tt_mem_writable(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD sz = 0;
    if (!tt_EnumColorProfilesW(nullptr, record, nullptr, &sz, nullptr) &&
        tt_get_last_error() != ERROR_INSUFFICIENT_BUFFER) {
        return FALSE;
    }
    *size = sz;
    return TRUE;
}

static WINAPI BOOL tt_WcsEnumColorProfiles(DWORD scope, ENUMTYPEW_ *record, BYTE *buf, DWORD size, DWORD *nprofiles)
{
    if (scope > 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD sz = size;
    return tt_EnumColorProfilesW(nullptr, record, buf, &sz, nprofiles);
}

static WINAPI BOOL tt_WcsGetDefaultRenderingIntent(DWORD scope, DWORD *intent)
{
    if (scope > 1 || !intent || !tt_mem_writable(intent, sizeof(*intent))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD val;
    {
        tt::ScopedLock lk(g_cms_lock);
        val = g_wcs_default_intent[scope];
    }
    *intent = val;
    return TRUE;
}

static WINAPI BOOL tt_WcsSetDefaultRenderingIntent(DWORD scope, DWORD intent)
{
    if (scope > 1 || intent > 3) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_cms_lock);
    g_wcs_default_intent[scope] = intent;
    return TRUE;
}

static WINAPI BOOL tt_WcsGetCalibrationManagementState(BOOL *enabled)
{
    if (!enabled || !tt_mem_writable(enabled, sizeof(*enabled))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    BOOL val;
    {
        tt::ScopedLock lk(g_cms_lock);
        val = g_wcs_cal_enabled;
    }
    *enabled = val;
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_WcsSetCalibrationManagementState(BOOL enabled)
{
    tt::ScopedLock lk(g_cms_lock);
    g_wcs_cal_enabled = enabled ? TRUE : FALSE;
    return TRUE;
}

static WINAPI BOOL tt_WcsGpCanInstallOrUninstallProfiles(BOOL *can_install)
{
    if (!can_install || !tt_mem_writable(can_install, sizeof(*can_install))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *can_install = TRUE;
    return TRUE;
}

static WINAPI BOOL tt_WcsCheckColors(HANDLE h, DWORD ncolors, DWORD n_in_ch, DWORD cdt_in,
                                     DWORD cb_in, void *in_data, BYTE *result)
{
    auto t = get_transform(h);
    if (!t) { tt_set_last_error(h ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD bpc = wcs_cdt_bytes_per_channel(cdt_in);
    if (!bpc || !n_in_ch || n_in_ch > 8 || !in_data || !result) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    uint64_t need_in = (uint64_t)ncolors * (uint64_t)n_in_ch * (uint64_t)bpc;
    if (need_in > cb_in || (cb_in && !tt_mem_readable(in_data, cb_in)) || (ncolors && !tt_mem_writable(result, ncolors))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const BYTE *sp = (const BYTE *)in_data;
    size_t stride = (size_t)n_in_ch * bpc;
    for (DWORD i = 0; i < ncolors; i++) {
        const BYTE *c = sp + (size_t)i * stride;
        double rgb_in[3] = {
            wcs_read_channel(c, cdt_in, 0),
            n_in_ch > 1 ? wcs_read_channel(c, cdt_in, 1) : wcs_read_channel(c, cdt_in, 0),
            n_in_ch > 2 ? wcs_read_channel(c, cdt_in, 2) : wcs_read_channel(c, cdt_in, 0)
        };
        double xyz[3], rgb_out[3];
        COLOR_ col = {};
        col.rgb.red = (WORD)cms_clamp_round(rgb_in[0] * 65535.0, 0, 65535);
        col.rgb.green = (WORD)cms_clamp_round(rgb_in[1] * 65535.0, 0, 65535);
        col.rgb.blue = (WORD)cms_clamp_round(rgb_in[2] * 65535.0, 0, 65535);
        color_to_xyz(t->src, col, COLOR_RGB_, xyz);
        double ex = xyz_to_rgb(t->dst, xyz, rgb_out);
        result[i] = !(ex > 1e-4) ? 0 : (BYTE)cms_clamp_round(ex * 255.0, 1, 255);
    }
    return TRUE;
}

static WINAPI BOOL tt_WcsTranslateColors(HANDLE h, DWORD ncolors, DWORD n_in_ch, DWORD cdt_in, DWORD cb_in, void *in_data,
                                         DWORD n_out_ch, DWORD cdt_out, DWORD cb_out, void *out_data)
{
    auto t = get_transform(h);
    if (!t) { tt_set_last_error(h ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD ibpc = wcs_cdt_bytes_per_channel(cdt_in), obpc = wcs_cdt_bytes_per_channel(cdt_out);
    if (!ibpc || !obpc || !n_in_ch || n_in_ch > 8 || !n_out_ch || n_out_ch > 8 || !in_data || !out_data) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    uint64_t need_in = (uint64_t)ncolors * (uint64_t)n_in_ch * (uint64_t)ibpc;
    uint64_t need_out = (uint64_t)ncolors * (uint64_t)n_out_ch * (uint64_t)obpc;
    if (need_in > cb_in || need_out > cb_out ||
        (cb_in && !tt_mem_readable(in_data, cb_in)) ||
        (cb_out && !tt_mem_writable(out_data, cb_out))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const BYTE *sp = (const BYTE *)in_data;
    BYTE *dp = (BYTE *)out_data;
    size_t istr = (size_t)n_in_ch * ibpc, ostr = (size_t)n_out_ch * obpc;
    for (DWORD i = 0; i < ncolors; i++) {
        const BYTE *in_c = sp + (size_t)i * istr;
        BYTE *out_c = dp + (size_t)i * ostr;
        double r = wcs_read_channel(in_c, cdt_in, 0);
        double g = n_in_ch > 1 ? wcs_read_channel(in_c, cdt_in, 1) : r;
        double b = n_in_ch > 2 ? wcs_read_channel(in_c, cdt_in, 2) : r;
        COLOR_ cin = {}, cout_ = {};
        cin.rgb.red = (WORD)cms_clamp_round(r * 65535.0, 0, 65535);
        cin.rgb.green = (WORD)cms_clamp_round(g * 65535.0, 0, 65535);
        cin.rgb.blue = (WORD)cms_clamp_round(b * 65535.0, 0, 65535);
        double xyz[3];
        color_to_xyz(t->src, cin, COLOR_RGB_, xyz);
        xyz_to_color(t->dst, xyz, COLOR_RGB_, cout_);
        double out_vals[3] = { cout_.rgb.red / 65535.0, cout_.rgb.green / 65535.0, cout_.rgb.blue / 65535.0 };
        for (DWORD ch = 0; ch < n_out_ch; ch++) {
            double v = (ch < 3) ? out_vals[ch] : ((ch < n_in_ch) ? wcs_read_channel(in_c, cdt_in, ch) : 1.0);
            wcs_write_channel(out_c, cdt_out, ch, v);
        }
    }
    return TRUE;
}

static WINAPI HANDLE tt_WcsOpenColorProfileW(PROFILE_ *cdmp, PROFILE_ *camp, PROFILE_ *gmmp,
                                             DWORD access, DWORD share, DWORD create, DWORD flags)
{
    (void)camp; (void)gmmp; (void)flags;
    return tt_OpenColorProfileW(cdmp, access, share, create);
}

static WINAPI HANDLE tt_WcsOpenColorProfileA(PROFILE_ *cdmp, PROFILE_ *camp, PROFILE_ *gmmp,
                                             DWORD access, DWORD share, DWORD create, DWORD flags)
{
    (void)camp; (void)gmmp; (void)flags;
    return tt_OpenColorProfileA(cdmp, access, share, create);
}

static WINAPI HANDLE tt_WcsCreateIccProfile(HANDLE wcs_profile, DWORD options)
{
    (void)options;
    if (!wcs_profile) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto src = get_profile(wcs_profile);
    if (!src) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    tt::TryBuf copied;
    bool oom = false;
    {
        tt::SysvScopedLock plk(src->mu);
        if (src->data.size() >= 132 && memcmp(src->data.data() + 36, "acsp", 4) == 0) {
            if (!copied.append(src->data.data(), src->data.size())) oom = true;
        } else {
            std::vector<BYTE> srgb = build_srgb_icc_profile();
            if (!copied.append(srgb.data(), srgb.size())) oom = true;
        }
    }
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    CmsRef<ProfileObj> p(new (std::nothrow) ProfileObj());
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    p->access = PROFILE_READ_;
    p->data = std::move(copied);
    return register_profile(std::move(p));
}

/* ------------------------------------------------------------------ Profile Creation */

static WINAPI BOOL tt_CreateProfileFromLogColorSpaceW(LOGCOLORSPACEW_ *lcs, BYTE **profile_buf)
{
    if (!profile_buf || !tt_mem_writable(profile_buf, sizeof(*profile_buf))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *profile_buf = nullptr;
    if (!lcs || !tt_mem_readable(lcs, sizeof(*lcs)) ||
        lcs->lcsSignature != 0x50534F43u || lcs->lcsVersion != 0x400u || lcs->lcsSize < sizeof(*lcs) ||
        lcs->lcsCSType != (LONG)LCS_CALIBRATED_RGB_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ColorSpaceModel m = build_model_from_lcs(lcs->lcsCSType, lcs->lcsEndpoints, lcs->lcsGammaRed, lcs->lcsGammaGreen, lcs->lcsGammaBlue);
    std::vector<BYTE> icc = build_srgb_icc_profile(m.to_xyz, m.gamma, "LogColorSpace Profile");
    BYTE *mem = (BYTE *)global_alloc_copy(icc.data(), icc.size());
    if (!mem) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    *profile_buf = mem;
    return TRUE;
}

static WINAPI BOOL tt_CreateProfileFromLogColorSpaceA(LOGCOLORSPACEA_ *lcs, BYTE **profile_buf)
{
    if (!profile_buf || !tt_mem_writable(profile_buf, sizeof(*profile_buf))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *profile_buf = nullptr;
    if (!lcs || !tt_mem_readable(lcs, sizeof(*lcs)) ||
        lcs->lcsSignature != 0x50534F43u || lcs->lcsVersion != 0x400u || lcs->lcsSize < sizeof(*lcs) ||
        lcs->lcsCSType != (LONG)LCS_CALIBRATED_RGB_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ColorSpaceModel m = build_model_from_lcs(lcs->lcsCSType, lcs->lcsEndpoints, lcs->lcsGammaRed, lcs->lcsGammaGreen, lcs->lcsGammaBlue);
    std::vector<BYTE> icc = build_srgb_icc_profile(m.to_xyz, m.gamma, "LogColorSpace Profile");
    BYTE *mem = (BYTE *)global_alloc_copy(icc.data(), icc.size());
    if (!mem) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    *profile_buf = mem;
    return TRUE;
}

static WINAPI BOOL tt_CreateDeviceLinkProfile(HANDLE *profiles, DWORD nprofiles, DWORD *intents,
                                              DWORD nintents, DWORD flags, BYTE **profile_data, DWORD index_cmm)
{
    if (!profile_data || !tt_mem_writable(profile_data, sizeof(*profile_data))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *profile_data = nullptr;
    if (!profiles || nprofiles < 2 || !intents || (nintents != 1 && nintents != nprofiles) ||
        (index_cmm > nprofiles) || (flags & ~0x80030003u) ||
        (uint64_t)nprofiles > (uint64_t)SIZE_MAX / sizeof(HANDLE) ||
        (uint64_t)nintents > (uint64_t)SIZE_MAX / sizeof(DWORD) ||
        !tt_mem_readable(profiles, (size_t)nprofiles * sizeof(HANDLE)) ||
        !tt_mem_readable(intents, (size_t)nintents * sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    for (DWORD i = 0; i < nintents; i++) {
        if (intents[i] > 3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    for (DWORD i = 0; i < nprofiles; i++) {
        if (!profiles[i]) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!get_profile(profiles[i])) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    }
    std::vector<BYTE> icc = build_srgb_icc_profile(nullptr, nullptr, "DeviceLink Profile");
    write_be32(icc.data() + 12, ICC_CLASS_LINK);
    BYTE *mem = (BYTE *)global_alloc_copy(icc.data(), icc.size());
    if (!mem) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    *profile_data = mem;
    return TRUE;
}

/* ------------------------------------------------------------------ Color Transforms */

static WINAPI HANDLE tt_CreateColorTransformW(LOGCOLORSPACEW_ *lcs, HANDLE dest_profile, HANDLE target_profile, DWORD flags)
{
    (void)flags;
    if (!lcs || !tt_mem_readable(lcs, sizeof(*lcs)) || !dest_profile ||
        lcs->lcsSignature != 0x50534F43u || lcs->lcsVersion != 0x400u || lcs->lcsSize < sizeof(*lcs)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    auto dp = get_profile(dest_profile);
    if (!dp) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    if (target_profile && !get_profile(target_profile)) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    CmsRef<TransformObj> t(new (std::nothrow) TransformObj());
    if (!t) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    t->cmm_id = current_selected_cmm();
    t->intent = (DWORD)lcs->lcsIntent;
    t->src = build_model_from_lcs(lcs->lcsCSType, lcs->lcsEndpoints, lcs->lcsGammaRed, lcs->lcsGammaGreen, lcs->lcsGammaBlue);
    t->dst = build_model_from_profile(dp.get());
    return register_transform(std::move(t));
}

static WINAPI HANDLE tt_CreateColorTransformA(LOGCOLORSPACEA_ *lcs, HANDLE dest_profile, HANDLE target_profile, DWORD flags)
{
    (void)flags;
    if (!lcs || !tt_mem_readable(lcs, sizeof(*lcs)) || !dest_profile ||
        lcs->lcsSignature != 0x50534F43u || lcs->lcsVersion != 0x400u || lcs->lcsSize < sizeof(*lcs)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    auto dp = get_profile(dest_profile);
    if (!dp) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    if (target_profile && !get_profile(target_profile)) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    CmsRef<TransformObj> t(new (std::nothrow) TransformObj());
    if (!t) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    t->cmm_id = current_selected_cmm();
    t->intent = (DWORD)lcs->lcsIntent;
    t->src = build_model_from_lcs(lcs->lcsCSType, lcs->lcsEndpoints, lcs->lcsGammaRed, lcs->lcsGammaGreen, lcs->lcsGammaBlue);
    t->dst = build_model_from_profile(dp.get());
    return register_transform(std::move(t));
}

static WINAPI HANDLE tt_CreateMultiProfileTransform(HANDLE *profiles, DWORD nprofiles, DWORD *intents,
                                                    DWORD nintents, DWORD flags, DWORD index_cmm)
{
    if (!profiles || nprofiles == 0 || !intents || (nintents != 1 && nintents != nprofiles) ||
        index_cmm > nprofiles || ((flags & 1u) && nprofiles < 2) ||
        (uint64_t)nprofiles > (uint64_t)SIZE_MAX / sizeof(HANDLE) ||
        (uint64_t)nintents > (uint64_t)SIZE_MAX / sizeof(DWORD) ||
        !tt_mem_readable(profiles, (size_t)nprofiles * sizeof(HANDLE)) ||
        !tt_mem_readable(intents, (size_t)nintents * sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    CmsRef<ProfileObj> first, last;
    for (DWORD i = 0; i < nprofiles; i++) {
        if (!profiles[i]) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        auto p = get_profile(profiles[i]);
        if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
        if (i == 0) first = p;
        if (i == nprofiles - 1) last = std::move(p);
    }
    if (!first || !last) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    if (nprofiles == 1) {
        tt::SysvScopedLock plk(first->mu);
        DWORD cls = first->data.size() >= 128 ? read_be32((const BYTE *)first->data.data() + 12) : 0;
        if (cls != ICC_CLASS_LINK && cls != 0x61627374u /* 'abst' */) {
            tt_set_last_error(2020 /* ERROR_INVALID_TRANSFORM */);
            return nullptr;
        }
    }
    CmsRef<TransformObj> t(new (std::nothrow) TransformObj());
    if (!t) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    t->cmm_id = current_selected_cmm();
    t->intent = intents[0];
    t->src = build_model_from_profile(first.get());
    t->dst = build_model_from_profile(last.get());
    return register_transform(std::move(t));
}

static WINAPI BOOL tt_DeleteColorTransform(HANDLE h)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    CmsRef<TransformObj> t;
    {
        tt::SysvScopedLock lk(g_cms_lock);
        auto it = g_live_transforms.find(h);
        if (it == g_live_transforms.end() || !it->second || it->second->magic != TRANSFORM_MAGIC) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        t = std::move(it->second);
        g_live_transforms.erase(it);
    }
    return TRUE;
}

static WINAPI BOOL tt_TranslateColors(HANDLE h, COLOR_ *in_colors, DWORD ncolors, DWORD in_type,
                                      COLOR_ *out_colors, DWORD out_type)
{
    if (!h || !in_colors || !out_colors || !ncolors || in_type < 1 || in_type > 8 || out_type < 1 || out_type > 8) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((uint64_t)ncolors > (uint64_t)SIZE_MAX / sizeof(COLOR_) ||
        !tt_mem_readable(in_colors, (size_t)ncolors * sizeof(COLOR_)) ||
        !tt_mem_writable(out_colors, (size_t)ncolors * sizeof(COLOR_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto t = get_transform(h);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    for (DWORD i = 0; i < ncolors; i++) {
        double xyz[3];
        color_to_xyz(t->src, in_colors[i], in_type, xyz);
        xyz_to_color(t->dst, xyz, out_type, out_colors[i]);
    }
    return TRUE;
}

static WINAPI BOOL tt_TranslateBitmapBits(HANDLE h, void *src_bits, DWORD in_fmt, DWORD width, DWORD height,
                                          DWORD in_stride, void *dst_bits, DWORD out_fmt, DWORD out_stride,
                                          PBMCALLBACKFN_ cb, LPARAM cb_data)
{
    if (!h || !src_bits || !dst_bits || !width || !height) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD ibpp = bm_bytes_per_pixel(in_fmt), obpp = bm_bytes_per_pixel(out_fmt);
    if (!ibpp || !obpp) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto t = get_transform(h);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (bm_color_space(in_fmt) != t->src.data_space || bm_color_space(out_fmt) != t->dst.data_space) {
        tt_set_last_error(2021 /* ERROR_TRANSFORM_NOT_SUPPORTED */);
        return FALSE;
    }
    uint64_t in_row = (uint64_t)width * ibpp;
    uint64_t out_row = (uint64_t)width * obpp;
    uint64_t istr64 = in_stride  ? (uint64_t)in_stride  : ((in_row + 3ull) & ~3ull);
    uint64_t ostr64 = out_stride ? (uint64_t)out_stride : ((out_row + 3ull) & ~3ull);
    if (istr64 < in_row || ostr64 < out_row || istr64 > UINT32_MAX || ostr64 > UINT32_MAX ||
        in_row > SIZE_MAX || out_row > SIZE_MAX ||
        (uint64_t)(height - 1) > ((uint64_t)SIZE_MAX - in_row) / istr64 ||
        (uint64_t)(height - 1) > ((uint64_t)SIZE_MAX - out_row) / ostr64) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t in_total = (size_t)((uint64_t)(height - 1) * istr64 + in_row);
    size_t out_total = (size_t)((uint64_t)(height - 1) * ostr64 + out_row);
    if (cb && !tt_code_callable((const void *)cb)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_readable(src_bits, in_total) || !tt_mem_writable(dst_bits, out_total)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    TransformObj *tr = t.detach();
    tt::UnwindUndo t_undo(tr, [](void *p) { static_cast<TransformObj *>(p)->release(); });
    const BYTE *sp = (const BYTE *)src_bits;
    BYTE *dp = (BYTE *)dst_bits;
    BOOL ok = TRUE;
    constexpr DWORD BM_CHUNK = 256;
    BYTE in_chunk[BM_CHUNK * 6];
    BYTE out_chunk[BM_CHUNK * 6];
    for (DWORD y = 0; y < height && ok; y++) {
        if (cb) {
            BOOL cont;
            { tt::AppCall app; cont = cb(height, y, cb_data); }
            if (!cont) { ok = FALSE; break; }
        }
        const BYTE *srow = sp + (size_t)y * (size_t)istr64;
        BYTE *drow = dp + (size_t)y * (size_t)ostr64;
        for (DWORD x0 = 0; x0 < width; ) {
            DWORD cnt = std::min<DWORD>(BM_CHUNK, width - x0);
            if (!tt_peek_copy(in_chunk, srow + (size_t)x0 * ibpp, (size_t)cnt * ibpp)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                ok = FALSE;
                break;
            }
            for (DWORD j = 0; j < cnt; j++) {
                double xyz[3];
                BYTE alpha = 255;
                read_bm_pixel_xyz(tr->src, in_chunk + (size_t)j * ibpp, in_fmt, xyz, alpha);
                write_bm_pixel_xyz(tr->dst, xyz, alpha, out_fmt, out_chunk + (size_t)j * obpp);
            }
            if (!tt_poke_copy(drow + (size_t)x0 * obpp, out_chunk, (size_t)cnt * obpp)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                ok = FALSE;
                break;
            }
            x0 += cnt;
        }
    }
    t_undo.end();
    tr->release();
    return ok;
}

static WINAPI BOOL tt_CheckColors(HANDLE h, COLOR_ *in_colors, DWORD ncolors, DWORD in_type, BYTE *result)
{
    if (!h || !in_colors || !result || !ncolors || in_type < 1 || in_type > 8) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((uint64_t)ncolors > (uint64_t)SIZE_MAX / sizeof(COLOR_) ||
        !tt_mem_readable(in_colors, (size_t)ncolors * sizeof(COLOR_)) ||
        !tt_mem_writable(result, ncolors)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto t = get_transform(h);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    for (DWORD i = 0; i < ncolors; i++) {
        double xyz[3], rgb[3];
        color_to_xyz(t->src, in_colors[i], in_type, xyz);
        double ex = xyz_to_rgb(t->dst, xyz, rgb);
        result[i] = !(ex > 1e-4) ? 0 : (BYTE)cms_clamp_round(ex * 255.0, 1, 255);
    }
    return TRUE;
}

static WINAPI BOOL tt_CheckBitmapBits(HANDLE h, void *src_bits, DWORD in_fmt, DWORD width, DWORD height,
                                      DWORD stride, BYTE *result, PBMCALLBACKFN_ cb, LPARAM cb_data)
{
    auto t = get_transform(h);
    if (!t) { tt_set_last_error(h ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER); return FALSE; }
    if (!src_bits || !result || !width || !height) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD ibpp = bm_bytes_per_pixel(in_fmt);
    if (!ibpp) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    uint64_t in_row = (uint64_t)width * ibpp;
    uint64_t istr64 = stride ? (uint64_t)stride : ((in_row + 3ull) & ~3ull);
    if (istr64 < in_row || istr64 > UINT32_MAX || in_row > SIZE_MAX ||
        (uint64_t)(height - 1) > ((uint64_t)SIZE_MAX - in_row) / istr64 ||
        (uint64_t)height > (uint64_t)SIZE_MAX / width) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t in_total = (size_t)((uint64_t)(height - 1) * istr64 + in_row);
    size_t res_total = (size_t)((uint64_t)height * width);
    if (cb && !tt_code_callable((const void *)cb)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_readable(src_bits, in_total) || !tt_mem_writable(result, res_total)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    TransformObj *tr = t.detach();
    tt::UnwindUndo t_undo(tr, [](void *p) { static_cast<TransformObj *>(p)->release(); });
    const BYTE *sp = (const BYTE *)src_bits;
    BOOL ok = TRUE;
    constexpr DWORD BM_CHUNK = 256;
    BYTE in_chunk[BM_CHUNK * 6];
    BYTE out_chunk[BM_CHUNK];
    for (DWORD y = 0; y < height && ok; y++) {
        if (cb) {
            BOOL cont;
            { tt::AppCall app; cont = cb(height, y, cb_data); }
            if (!cont) { ok = FALSE; break; }
        }
        const BYTE *srow = sp + (size_t)y * (size_t)istr64;
        for (DWORD x0 = 0; x0 < width; ) {
            DWORD cnt = std::min<DWORD>(BM_CHUNK, width - x0);
            if (!tt_peek_copy(in_chunk, srow + (size_t)x0 * ibpp, (size_t)cnt * ibpp)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                ok = FALSE;
                break;
            }
            for (DWORD j = 0; j < cnt; j++) {
                double xyz[3], rgb[3];
                BYTE alpha = 255;
                read_bm_pixel_xyz(tr->src, in_chunk + (size_t)j * ibpp, in_fmt, xyz, alpha);
                double ex = xyz_to_rgb(tr->dst, xyz, rgb);
                out_chunk[j] = !(ex > 1e-4) ? 0 : (BYTE)cms_clamp_round(ex * 255.0, 1, 255);
            }
            if (!tt_poke_copy(result + (size_t)y * width + x0, out_chunk, cnt)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                ok = FALSE;
                break;
            }
            x0 += cnt;
        }
    }
    t_undo.end();
    tr->release();
    return ok;
}

/* ------------------------------------------------------------------ CMM / Named / PS2 / Spooler */

static WINAPI DWORD tt_GetCMMInfo(HANDLE h, DWORD info)
{
    auto t = get_transform(h);
    if (!t) { tt_set_last_error(h ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER); return 0; }
    switch (info) {
    case CMM_IDENT_:          return t->cmm_id;
    case CMM_DRIVER_VERSION_: return 0x00010000u;
    case CMM_DLL_VERSION_:    return 0x00010000u;
    case CMM_VERSION_:        return 0x00050000u;
    case CMM_DESCRIPTION_:    return 0;
    case CMM_LOGOICON_:       return 0;
    default:                  return 0;
    }
}

static WINAPI BOOL tt_RegisterCMMW(LPCWSTR machine, DWORD cmm_id, LPCWSTR dll_name)
{
    if (machine) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string dn;
    bool oom = false;
    if (!cmm_id || !cms_copy_wstr(dll_name, dn, &oom) || dn.empty()) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    std::string u;
    if (!tt_u16_to_utf8(dn, u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::SysvScopedLock lk(g_cms_lock);
    auto it = g_registered_cmms.find(cmm_id);
    if (it != g_registered_cmms.end()) {
        it->second = std::move(u);
    } else {
        if (!tt::try_alloc_probe(sizeof(std::pair<const DWORD, std::string>) + 64u)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_registered_cmms.emplace(cmm_id, std::move(u));
    }
    return TRUE;
}

static WINAPI BOOL tt_RegisterCMMA(LPCSTR machine, DWORD cmm_id, LPCSTR dll_name)
{
    if (machine) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string dn;
    bool oom = false;
    if (!cmm_id || !cms_copy_astr(dll_name, dn, &oom) || dn.empty()) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string w;
    if (!tt_acp_to_u16(dn, w)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return tt_RegisterCMMW(nullptr, cmm_id, (LPCWSTR)w.c_str());
}

static WINAPI BOOL tt_UnregisterCMMW(LPCWSTR machine, DWORD cmm_id)
{
    if (machine) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock lk(g_cms_lock);
    if (!g_registered_cmms.erase(cmm_id)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    if (g_selected_cmm == cmm_id) g_selected_cmm = CMM_WIN_DEFAULT_;
    return TRUE;
}

static WINAPI BOOL tt_UnregisterCMMA(LPCSTR machine, DWORD cmm_id)
{
    if (machine) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_UnregisterCMMW(nullptr, cmm_id);
}

static WINAPI BOOL tt_SelectCMM(DWORD cmm_id)
{
    tt::ScopedLock lk(g_cms_lock);
    if (cmm_id == 0 || cmm_id == CMM_WIN_DEFAULT_) {
        g_selected_cmm = CMM_WIN_DEFAULT_;
        return TRUE;
    }
    if (g_registered_cmms.count(cmm_id)) {
        g_selected_cmm = cmm_id;
        return TRUE;
    }
    tt_set_last_error(2010 /* ERROR_INVALID_CMM */);
    return FALSE;
}

static WINAPI BOOL tt_GetNamedProfileInfo(HANDLE h, NAMED_PROFILE_INFO_ *info)
{
    if (!h || !info || !tt_mem_writable(info, sizeof(*info))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    NAMED_PROFILE_INFO_ local{};
    bool ok = false;
    {
        tt::SysvScopedLock plk(p->mu);
        IccTagEntry e;
        if (find_icc_tag(p->data, TAG_ncl2, e) && e.size >= 84) {
            const BYTE *q = (const BYTE *)p->data.data() + e.offset;
            local.dwFlags               = read_be32(q + 8);
            local.dwCount               = read_be32(q + 12);
            local.dwCountDevCoordinates = read_be32(q + 16);
            memcpy(local.szPrefix, q + 20, 32); local.szPrefix[31] = 0;
            memcpy(local.szSuffix, q + 52, 32); local.szSuffix[31] = 0;
            ok = true;
        }
    }
    if (!ok) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    if (!tt_poke_copy(info, &local, sizeof local)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

typedef char COLOR_NAME_32_[32];

static WINAPI BOOL tt_ConvertColorNameToIndex(HANDLE h, COLOR_NAME_32_ *names, DWORD *indices, DWORD count)
{
    if (!h || !names || !indices) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    size_t names_bytes = 0, idx_bytes = 0;
    if (count) {
        if (!tt::checked_mul((size_t)count, 32u, &names_bytes) ||
            !tt::checked_mul((size_t)count, sizeof(DWORD), &idx_bytes) ||
            !tt_mem_readable(names, names_bytes) ||
            !tt_mem_writable(indices, idx_bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    COLOR_NAME_32_ *in_names = nullptr;
    DWORD *out_idx = nullptr;
    if (count) {
        in_names = (COLOR_NAME_32_ *)malloc(names_bytes);
        out_idx = (DWORD *)malloc(idx_bytes);
        if (!in_names || !out_idx) {
            free(in_names); free(out_idx);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!tt_peek_copy(in_names, names, names_bytes)) {
            free(in_names); free(out_idx);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    DWORD err = 0;
    {
        tt::SysvScopedLock plk(p->mu);
        IccTagEntry e;
        if (!find_icc_tag(p->data, TAG_ncl2, e) || e.size < 84) {
            err = ERROR_INVALID_DATA;
        } else {
            const BYTE *q = (const BYTE *)p->data.data() + e.offset;
            DWORD nent = read_be32(q + 12);
            DWORD ndev = read_be32(q + 16);
            uint64_t rec_sz = 38ull + (uint64_t)ndev * 2ull;
            uint64_t max_ents = (uint64_t)(e.size - 84) / rec_sz;
            DWORD lim = (DWORD)std::min<uint64_t>(nent, max_ents);
            for (DWORD i = 0; i < count; i++) {
                bool found = false;
                for (DWORD j = 0; j < lim; j++) {
                    const char *rn = (const char *)(q + 84 + (size_t)((uint64_t)j * rec_sz));
                    if (!strncmp(rn, in_names[i], 32)) { out_idx[i] = j; found = true; break; }
                }
                if (!found) { err = ERROR_INVALID_PARAMETER; break; }
            }
        }
    }
    free(in_names);
    if (err) {
        free(out_idx);
        tt_set_last_error(err);
        return FALSE;
    }
    if (count && !tt_poke_copy(indices, out_idx, idx_bytes)) {
        free(out_idx);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    free(out_idx);
    return TRUE;
}

static WINAPI BOOL tt_ConvertIndexToColorName(HANDLE h, DWORD *indices, COLOR_NAME_32_ *names, DWORD count)
{
    if (!h || !indices || !names) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    size_t idx_bytes = 0, names_bytes = 0;
    if (count) {
        if (!tt::checked_mul((size_t)count, sizeof(DWORD), &idx_bytes) ||
            !tt::checked_mul((size_t)count, 32u, &names_bytes) ||
            !tt_mem_readable(indices, idx_bytes) ||
            !tt_mem_writable(names, names_bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    DWORD *in_idx = nullptr;
    COLOR_NAME_32_ *out_names = nullptr;
    if (count) {
        in_idx = (DWORD *)malloc(idx_bytes);
        out_names = (COLOR_NAME_32_ *)malloc(names_bytes);
        if (!in_idx || !out_names) {
            free(in_idx); free(out_names);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!tt_peek_copy(in_idx, indices, idx_bytes)) {
            free(in_idx); free(out_names);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    DWORD err = 0;
    {
        tt::SysvScopedLock plk(p->mu);
        IccTagEntry e;
        if (!find_icc_tag(p->data, TAG_ncl2, e) || e.size < 84) {
            err = ERROR_INVALID_DATA;
        } else {
            const BYTE *q = (const BYTE *)p->data.data() + e.offset;
            DWORD nent = read_be32(q + 12);
            DWORD ndev = read_be32(q + 16);
            uint64_t rec_sz = 38ull + (uint64_t)ndev * 2ull;
            uint64_t max_ents = (uint64_t)(e.size - 84) / rec_sz;
            for (DWORD i = 0; i < count; i++) {
                if (in_idx[i] >= nent || (uint64_t)in_idx[i] >= max_ents) {
                    err = ERROR_INVALID_PARAMETER;
                    break;
                }
                memcpy(out_names[i], q + 84 + (size_t)((uint64_t)in_idx[i] * rec_sz), 32);
                out_names[i][31] = 0;
            }
        }
    }
    free(in_idx);
    if (err) {
        free(out_names);
        tt_set_last_error(err);
        return FALSE;
    }
    if (count && !tt_poke_copy(names, out_names, names_bytes)) {
        free(out_names);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    free(out_names);
    return TRUE;
}

static WINAPI BOOL tt_GetPS2ColorRenderingIntent(HANDLE h, DWORD intent, BYTE *buf, DWORD *size)
{
    if (!h || !size || !tt_mem_writable(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    static const char *const names[4] = { "Perceptual", "RelativeColorimetric", "Saturation", "AbsoluteColorimetric" };
    const char *s = names[intent < 4 ? intent : 0];
    DWORD need = (DWORD)strlen(s) + 1;
    if (!buf || *size < need) { *size = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(buf, s, need);
    *size = need;
    return TRUE;
}

static WINAPI BOOL tt_GetPS2ColorSpaceArray(HANDLE h, DWORD intent, DWORD csa_type, BYTE *buf, DWORD *size, BOOL *binary)
{
    (void)intent; (void)csa_type;
    if (!h || !size || !tt_mem_writable(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (binary && !tt_mem_writable(binary, sizeof(*binary))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (binary) *binary = FALSE;
    static const char csa[] = "[ /CIEBasedABC << /DecodeLMN [ {2.2 exp} bind dup dup ] /MatrixLMN [ 0.4361 0.2225 0.0139 0.3851 0.7169 0.0971 0.1431 0.0606 0.7142 ] /WhitePoint [ 0.9642 1.0 0.8249 ] >> ]";
    DWORD need = (DWORD)sizeof(csa);
    if (!buf || *size < need) { *size = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(buf, csa, need);
    *size = need;
    return TRUE;
}

static WINAPI BOOL tt_GetPS2ColorRenderingDictionary(HANDLE h, DWORD intent, BYTE *buf, DWORD *size, BOOL *binary)
{
    (void)intent;
    if (!h || !size || !tt_mem_writable(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto p = get_profile(h);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (binary && !tt_mem_writable(binary, sizeof(*binary))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (binary) *binary = FALSE;
    static const char crd[] = "<< /ColorRenderingType 1 /WhitePoint [ 0.9642 1.0 0.8249 ] >>";
    DWORD need = (DWORD)sizeof(crd);
    if (!buf || *size < need) { *size = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(buf, crd, need);
    *size = need;
    return TRUE;
}

static WINAPI DWORD tt_GenerateCopyFilePaths(LPCWSTR printer, LPCWSTR color_dir, BYTE *client_info, DWORD level,
                                             LPWSTR src_dir, DWORD *src_len, LPWSTR tgt_dir, DWORD *tgt_len, DWORD flags)
{
    if (printer || color_dir || client_info || level != 0 || flags != 0 || !src_len || !tgt_len ||
        !tt_mem_writable(src_len, sizeof(*src_len)) || !tt_mem_writable(tgt_len, sizeof(*tgt_len)))
        return ERROR_SUCCESS;
    static const char16_t dir[] = u"" COLOR_DIR;
    DWORD need = (DWORD)(sizeof(dir) / sizeof(char16_t));
    if ((src_dir && *src_len < need) || (tgt_dir && *tgt_len < need)) {
        *src_len = need;
        *tgt_len = need;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if (src_dir) {
        if (!tt_mem_writable(src_dir, sizeof(dir))) return ERROR_INVALID_PARAMETER;
        memcpy(src_dir, dir, sizeof(dir));
    }
    *src_len = need;
    if (tgt_dir) {
        if (!tt_mem_writable(tgt_dir, sizeof(dir))) return ERROR_INVALID_PARAMETER;
        memcpy(tgt_dir, dir, sizeof(dir));
    }
    *tgt_len = need;
    return ERROR_SUCCESS;
}

constexpr DWORD COPYFILE_EVENT_SET_PRINTER_DATAEX_        = 1u;
constexpr DWORD COPYFILE_EVENT_DELETE_PRINTER_            = 2u;
constexpr DWORD COPYFILE_EVENT_ADD_PRINTER_CONNECTION_    = 3u;
constexpr DWORD COPYFILE_EVENT_DELETE_PRINTER_CONNECTION_ = 4u;
constexpr DWORD COPYFILE_EVENT_FILES_CHANGED_             = 5u;

static WINAPI BOOL tt_SpoolerCopyFileEvent(LPWSTR printer, LPWSTR key, DWORD event)
{
    if (event < COPYFILE_EVENT_SET_PRINTER_DATAEX_ || event > COPYFILE_EVENT_FILES_CHANGED_)
        return FALSE;
    std::u16string pr_s;
    bool oom = false;
    if (!cms_copy_wstr(printer, pr_s, &oom) || pr_s.empty()) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    size_t klen = 0;
    if (key && !tt_peek_len(key, &klen)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    if (event == COPYFILE_EVENT_SET_PRINTER_DATAEX_ && (!key || klen == 0)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }

    std::string pr_u8;
    if (!tt_u16_to_utf8(pr_s, pr_u8)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    std::string dkey = lower_ascii(pr_u8.c_str());

    switch (event) {
    case COPYFILE_EVENT_SET_PRINTER_DATAEX_: {
        tt::SysvScopedLock lk(g_cms_lock);
        if (g_device_profiles.find(dkey) == g_device_profiles.end()) {
            if (!tt::try_alloc_probe(sizeof(decltype(g_device_profiles)::value_type) + 64u)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_device_profiles.emplace(std::move(dkey), std::vector<std::string>{});
        }
        return TRUE;
    }
    case COPYFILE_EVENT_DELETE_PRINTER_:
    case COPYFILE_EVENT_DELETE_PRINTER_CONNECTION_: {
        tt::SysvScopedLock lk(g_cms_lock);
        g_device_profiles.erase(dkey);
        return TRUE;
    }
    case COPYFILE_EVENT_ADD_PRINTER_CONNECTION_: {
        tt::SysvScopedLock lk(g_cms_lock);
        if (g_device_profiles.find(dkey) == g_device_profiles.end()) {
            if (!tt::try_alloc_probe(sizeof(decltype(g_device_profiles)::value_type) + 64u)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_device_profiles.emplace(std::move(dkey), std::vector<std::string>{});
        }
        return TRUE;
    }
    case COPYFILE_EVENT_FILES_CHANGED_: {
        tt::SysvScopedLock lk(g_cms_lock);
        auto it = g_device_profiles.find(dkey);
        if (it != g_device_profiles.end()) {
            /* Keep installed/valid associations; drop empty entries. */
            auto &v = it->second;
            v.erase(std::remove_if(v.begin(), v.end(), [](const std::string &s) { return s.empty(); }), v.end());
        }
        return TRUE;
    }
    default:
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
}

/* ------------------------------------------------------------------ Internal / Display / ColorCpl / Dccw APIs */

static WINAPI HANDLE tt_OpenDisplay(LPCWSTR machine, LPCWSTR name, DWORD access, DWORD flags)
{
    (void)access; (void)flags;
    size_t mlen = 0;
    if (machine) {
        if (!tt_peek_len(machine, &mlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        if (mlen > 0) { tt_set_last_error(ERROR_NOT_SUPPORTED); return nullptr; }
    }
    std::u16string nm;
    bool oom = false;
    if (!cms_copy_wstr(name, nm, &oom) || nm.empty()) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::string u;
    if (!tt_u16_to_utf8(nm, u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tt::SysvScopedLock lk(g_cms_lock);
    if (!tt::try_hash_insert_probe(g_displays)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    uintptr_t h = g_next_display++;
    if (!h) { h = 0x44530001u; g_next_display = 0x44530002u; }
    g_displays.emplace(h, std::move(u));
    return (HANDLE)h;
}

static WINAPI BOOL tt_CloseDisplay(HANDLE h)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock lk(g_cms_lock);
    if (!g_displays.erase((uintptr_t)h)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_DeviceRenameEvent(LPCWSTR old_name, LPCWSTR new_name, DWORD flags)
{
    (void)flags;
    if (!old_name || !new_name || !tt_peek_len(old_name, nullptr) || !tt_peek_len(new_name, nullptr)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_InternalGetDeviceConfig(LPCWSTR machine, LPCWSTR device, DWORD cls, DWORD type, void *data, DWORD *size)
{
    size_t mlen = 0;
    if (machine) {
        if (!tt_peek_len(machine, &mlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (mlen > 0) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    }
    if (!size || !tt_mem_writable(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string dev;
    bool str_oom = false;
    if (!cms_copy_wstr(device, dev, &str_oom)) {
        tt_set_last_error(str_oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string k;
    if (!cms_u2_key(cls, type, dev, k)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD cap = *size;
    DWORD need = 0;
    bool found = false;
    bool oom = false;
    tt::TryBuf copy;
    {
        tt::SysvScopedLock lk(g_cms_lock);
        auto it = g_device_configs.find(k);
        if (it != g_device_configs.end()) {
            found = true;
            need = (DWORD)it->second.size();
            if (data && cap >= need && need > 0 && !copy.append(it->second.data(), need))
                oom = true;
        }
    }
    if (oom) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!found) {
        *size = 0;
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    if (!data || cap < need) {
        *size = need;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (need && !tt_mem_writable(data, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (need) memcpy(data, copy.data(), need);
    *size = need;
    return TRUE;
}

static WINAPI BOOL tt_InternalSetDeviceConfig(LPCWSTR machine, LPCWSTR device, DWORD cls, DWORD type, void *data, DWORD size)
{
    size_t mlen = 0;
    if (machine) {
        if (!tt_peek_len(machine, &mlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (mlen > 0) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    }
    std::u16string dev;
    bool oom = false;
    if (!cms_copy_wstr(device, dev, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    if (size && (!data || !tt_mem_readable(data, size))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<BYTE> snap;
    if (size) {
        if ((size_t)size > snap.max_size() || !tt::try_alloc_probe(size)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        snap.resize(size);
        if (!tt_peek_copy(snap.data(), data, size)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    std::string k;
    if (!cms_u2_key(cls, type, dev, k)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::SysvScopedLock lk(g_cms_lock);
    if (size) {
        auto it = g_device_configs.find(k);
        if (it != g_device_configs.end()) {
            it->second = std::move(snap);
        } else {
            if (!tt::try_hash_insert_probe(g_device_configs, k.size() + 1u)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_device_configs.emplace(std::move(k), std::move(snap));
        }
    } else g_device_configs.erase(k);
    return TRUE;
}

static WINAPI BOOL tt_InternalGetPS2CSAFromLCS(LOGCOLORSPACEW_ *lcs, BYTE *buf, DWORD *size, BOOL *binary)
{
    if (!lcs || !tt_mem_readable(lcs, sizeof(*lcs)) || !size || !tt_mem_writable(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (binary && !tt_mem_writable(binary, sizeof(*binary))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (binary) *binary = FALSE;
    static const char csa[] = "[ /CIEBasedABC << /DecodeLMN [ {2.2 exp} bind dup dup ] /MatrixLMN [ 0.4361 0.2225 0.0139 0.3851 0.7169 0.0971 0.1431 0.0606 0.7142 ] /WhitePoint [ 0.9642 1.0 0.8249 ] >> ]";
    DWORD need = (DWORD)sizeof(csa);
    if (!buf || *size < need) { *size = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(buf, csa, need);
    *size = need;
    return TRUE;
}

static WINAPI BOOL tt_InternalGetPS2ColorRenderingDictionary(HANDLE h, DWORD intent, BYTE *buf, DWORD *size, BOOL *binary)
{
    return tt_GetPS2ColorRenderingDictionary(h, intent, buf, size, binary);
}

static WINAPI BOOL tt_InternalGetPS2ColorSpaceArray(HANDLE h, DWORD intent, DWORD csa_type, BYTE *buf, DWORD *size, BOOL *binary)
{
    return tt_GetPS2ColorSpaceArray(h, intent, csa_type, buf, size, binary);
}

static WINAPI BOOL tt_InternalGetPS2PreviewCRD(HANDLE h, HANDLE htarget, DWORD intent, BYTE *buf, DWORD *size, BOOL *binary)
{
    (void)htarget;
    return tt_GetPS2ColorRenderingDictionary(h, intent, buf, size, binary);
}

static WINAPI BOOL tt_InternalRefreshCalibration(LPCWSTR device, DWORD flags)
{
    std::u16string dev;
    bool oom = false;
    if (device && !cms_copy_wstr(device, dev, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (flags & ~0x3u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string key;
    if (!dev.empty()) {
        if (!tt_u16_to_utf8(dev, key)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    } else {
        key = "*";
    }
    tt::SysvScopedLock lk(g_cms_lock);
    auto it = g_cal_refresh_count.find(key);
    if (it != g_cal_refresh_count.end()) {
        it->second++;
    } else {
        if (!tt::try_hash_insert_probe(g_cal_refresh_count, key.size() + 1u)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_cal_refresh_count.emplace(std::move(key), 1u);
    }
    return TRUE;
}

static WINAPI BOOL tt_InternalWcsAssociateColorProfileWithDevice(DWORD scope, LPCWSTR profile, LPCWSTR device, DWORD flags, void *reserved)
{
    (void)flags; (void)reserved;
    return tt_WcsAssociateColorProfileWithDevice(scope, profile, device);
}

static thread_local int tl_colorcpl_init_depth = 0;

static WINAPI HRESULT tt_ColorCplInitialize(void)
{
    auto fn = TT_BUILTIN_FN("ole32", CoInitializeEx, HRESULT, void *, DWORD);
    HRESULT hr = fn ? fn(nullptr, 2u /* COINIT_APARTMENTTHREADED */) : S_OK;
    if (hr >= 0) ++tl_colorcpl_init_depth;
    return hr;
}
static WINAPI HRESULT tt_ColorCplUninitialize(void)
{
    if (tl_colorcpl_init_depth > 0) {
        --tl_colorcpl_init_depth;
        auto fn = TT_BUILTIN_FN("ole32", CoUninitialize, void);
        if (fn) fn();
    }
    return S_OK;
}

static WINAPI HRESULT tt_ColorCplGetDefaultProfileScope(LPCWSTR device, DWORD cls, DWORD *scope, BOOL *is_default)
{
    (void)device; (void)cls;
    if (!scope || !tt_mem_writable(scope, sizeof(*scope))) return E_INVALIDARG;
    *scope = 0;
    if (is_default) {
        if (!tt_mem_writable(is_default, sizeof(*is_default))) return E_INVALIDARG;
        *is_default = TRUE;
    }
    return S_OK;
}

static WINAPI HRESULT tt_ColorCplGetDefaultRenderingIntentScope(DWORD *scope)
{
    if (!scope || !tt_mem_writable(scope, sizeof(*scope))) return E_INVALIDARG;
    *scope = 0;
    return S_OK;
}

static WINAPI HRESULT tt_ColorCplGetProfileProperties(LPCWSTR path, void *props)
{
    size_t plen = 0;
    if (!path || !tt_peek_len(path, &plen) || plen == 0 ||
        !props || !tt_mem_writable(props, sizeof(DWORD)))
        return E_INVALIDARG;
    DWORD tag = 0x43504C31u; /* 'CPL1' active profile properties marker */
    memcpy(props, &tag, sizeof(tag));
    return S_OK;
}

static WINAPI HRESULT tt_ColorCplReleaseProfileProperties(void *props)
{
    if (!props || !tt_mem_writable(props, sizeof(DWORD))) return E_INVALIDARG;
    DWORD zero = 0;
    memcpy(props, &zero, sizeof(zero));
    return S_OK;
}

static WINAPI HRESULT tt_ColorCplHasSystemWideAssociationListChanged(LPCWSTR device, DWORD cls, BOOL *changed)
{
    if (!changed || !tt_mem_writable(changed, sizeof(*changed))) return E_INVALIDARG;
    std::u16string dev;
    bool oom = false;
    if (device && !cms_copy_wstr(device, dev, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    std::string k;
    if (!wcs_per_user_key(dev, cls, k)) return E_OUTOFMEMORY;
    bool found = false;
    bool flag = false;
    {
        tt::SysvScopedLock lk(g_cms_lock);
        auto it = g_colorcpl_sys_changed.find(k);
        if (it != g_colorcpl_sys_changed.end()) { found = true; flag = it->second; }
    }
    if (!found) return (HRESULT)0x80070002u; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
    *changed = flag ? TRUE : FALSE;
    return S_OK;
}

static WINAPI HRESULT tt_ColorCplResetSystemWideAssociationListChangedWarning(LPCWSTR device, DWORD cls)
{
    std::u16string dev;
    bool oom = false;
    if (device && !cms_copy_wstr(device, dev, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    std::string k;
    if (!wcs_per_user_key(dev, cls, k)) return E_OUTOFMEMORY;
    tt::SysvScopedLock lk(g_cms_lock);
    auto it = g_colorcpl_sys_changed.find(k);
    if (it != g_colorcpl_sys_changed.end()) {
        it->second = false;
    } else {
        if (!tt::try_hash_insert_probe(g_colorcpl_sys_changed, k.size() + 1u)) return E_OUTOFMEMORY;
        g_colorcpl_sys_changed.emplace(std::move(k), false);
    }
    return S_OK;
}

static WINAPI HRESULT tt_ColorCplLoadAssociationList(DWORD scope, LPCWSTR device, DWORD cls, DWORD flags, void **list)
{
    (void)flags;
    if (scope > 1 || !list || !tt_mem_writable(list, sizeof(*list))) return E_INVALIDARG;
    std::u16string dev;
    bool oom = false;
    if (device && !cms_copy_wstr(device, dev, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    std::string sk;
    if (!cms_u2_key(scope, cls, dev, sk)) return E_OUTOFMEMORY;
    uintptr_t h = 0;
    {
        tt::SysvScopedLock lk(g_cms_lock);
        std::vector<std::u16string> copy;
        auto it = g_colorcpl_saved_lists.find(sk);
        if (it != g_colorcpl_saved_lists.end() && !cms_copy_u16_vec(it->second, copy))
            return E_OUTOFMEMORY;
        if (!tt::try_hash_insert_probe(g_dccw_lists))
            return E_OUTOFMEMORY;
        h = g_next_dccw_list++;
        if (!h) { h = 0x44430001u; g_next_dccw_list = 0x44430002u; }
        g_dccw_lists.emplace(h, std::move(copy));
    }
    void *hv = (void *)h;
    if (!tt_poke_copy(list, &hv, sizeof(hv))) {
        tt::SysvScopedLock lk(g_cms_lock);
        g_dccw_lists.erase(h);
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_ColorCplSaveAssociationList(DWORD scope, LPCWSTR device, DWORD cls, DWORD flags, void *list)
{
    (void)flags;
    if (scope > 1 || !list) return E_INVALIDARG;
    std::u16string dev;
    bool oom = false;
    if (device && !cms_copy_wstr(device, dev, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    std::string base, sk;
    if (!wcs_per_user_key(dev, cls, base) || !cms_u2_key(scope, cls, dev, sk)) return E_OUTOFMEMORY;
    tt::SysvScopedLock lk(g_cms_lock);
    auto it = g_dccw_lists.find((uintptr_t)list);
    if (it == g_dccw_lists.end()) return E_INVALIDARG;
    std::vector<std::u16string> copy;
    if (!cms_copy_u16_vec(it->second, copy)) return E_OUTOFMEMORY;
    auto sit = g_colorcpl_saved_lists.find(sk);
    auto cit = (scope == 0) ? g_colorcpl_sys_changed.find(base) : g_colorcpl_sys_changed.end();
    size_t probe_total = 0;
    if (sit == g_colorcpl_saved_lists.end()) {
        size_t b = 0;
        if (!tt::hash_insert_probe_bytes(g_colorcpl_saved_lists, &b, sk.size() + 1u) ||
            !tt::checked_add(probe_total, b, &probe_total))
            return E_OUTOFMEMORY;
    }
    if (scope == 0 && cit == g_colorcpl_sys_changed.end()) {
        size_t b = 0;
        if (!tt::hash_insert_probe_bytes(g_colorcpl_sys_changed, &b, base.size() + 1u) ||
            !tt::checked_add(probe_total, b, &probe_total))
            return E_OUTOFMEMORY;
    }
    if (probe_total && !tt::try_alloc_probe(probe_total))
        return E_OUTOFMEMORY;
    if (sit != g_colorcpl_saved_lists.end()) sit->second = std::move(copy);
    else g_colorcpl_saved_lists.emplace(std::move(sk), std::move(copy));
    if (scope == 0) {
        if (cit != g_colorcpl_sys_changed.end()) cit->second = true;
        else g_colorcpl_sys_changed.emplace(std::move(base), true);
    }
    return S_OK;
}

static WINAPI HRESULT tt_ColorCplMergeAssociationLists(void *list1, void *list2)
{
    if (!list1 || !list2) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_cms_lock);
    auto it1 = g_dccw_lists.find((uintptr_t)list1);
    auto it2 = g_dccw_lists.find((uintptr_t)list2);
    if (it1 == g_dccw_lists.end() || it2 == g_dccw_lists.end()) return E_INVALIDARG;
    if (list1 != list2) {
        for (const auto &entry : it2->second) {
            bool exists = false;
            for (const auto &cur : it1->second) {
                if (cur == entry) { exists = true; break; }
            }
            if (!exists) {
                size_t want = 0;
                if (!tt::checked_add(it1->second.size(), (size_t)1u, &want) || !tt::try_vec_grow(it1->second, want))
                    return E_OUTOFMEMORY;
                std::u16string c;
                if (!tt::try_str_reserve(c, entry.size())) return E_OUTOFMEMORY;
                c.assign(entry);
                it1->second.push_back(std::move(c));
            }
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_ColorCplOverwritePerUserAssociationList(LPCWSTR device, DWORD cls)
{
    std::u16string dev;
    bool oom = false;
    if (!cms_copy_wstr(device, dev, &oom) || dev.empty()) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    std::string base, sys_k, usr_k;
    if (!wcs_per_user_key(dev, cls, base) || !cms_u2_key(0u, cls, dev, sys_k) || !cms_u2_key(1u, cls, dev, usr_k))
        return E_OUTOFMEMORY;
    tt::SysvScopedLock lk(g_cms_lock);
    auto it = g_colorcpl_saved_lists.find(sys_k);
    std::vector<std::u16string> copy;
    auto uit = g_colorcpl_saved_lists.find(usr_k);
    if (it != g_colorcpl_saved_lists.end()) {
        if (!cms_copy_u16_vec(it->second, copy)) return E_OUTOFMEMORY;
    }
    auto cit = g_colorcpl_sys_changed.find(base);
    size_t probe_total = 0;
    if (it != g_colorcpl_saved_lists.end() && uit == g_colorcpl_saved_lists.end()) {
        size_t b = 0;
        if (!tt::hash_insert_probe_bytes(g_colorcpl_saved_lists, &b, usr_k.size() + 1u) ||
            !tt::checked_add(probe_total, b, &probe_total))
            return E_OUTOFMEMORY;
    }
    if (cit == g_colorcpl_sys_changed.end()) {
        size_t b = 0;
        if (!tt::hash_insert_probe_bytes(g_colorcpl_sys_changed, &b, base.size() + 1u) ||
            !tt::checked_add(probe_total, b, &probe_total))
            return E_OUTOFMEMORY;
    }
    if (probe_total && !tt::try_alloc_probe(probe_total))
        return E_OUTOFMEMORY;
    if (it != g_colorcpl_saved_lists.end()) {
        if (uit != g_colorcpl_saved_lists.end()) uit->second = std::move(copy);
        else g_colorcpl_saved_lists.emplace(std::move(usr_k), std::move(copy));
    } else {
        g_colorcpl_saved_lists.erase(usr_k);
    }
    if (cit != g_colorcpl_sys_changed.end()) cit->second = false;
    else g_colorcpl_sys_changed.emplace(std::move(base), false);
    return S_OK;
}

static WINAPI HRESULT tt_ColorCplSetUsePerUserProfiles(LPCWSTR device, DWORD cls, BOOL use)
{
    return tt_WcsSetUsePerUserProfiles(device, cls, use) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_DccwCreateDisplayProfileAssociationList(void **list)
{
    if (!list || !tt_mem_writable(list, sizeof(*list))) return E_INVALIDARG;
    uintptr_t h = 0;
    {
        tt::SysvScopedLock lk(g_cms_lock);
        if (!tt::try_hash_insert_probe(g_dccw_lists))
            return E_OUTOFMEMORY;
        h = g_next_dccw_list++;
        if (!h) { h = 0x44430001u; g_next_dccw_list = 0x44430002u; }
        g_dccw_lists.emplace(h, std::vector<std::u16string>{});
    }
    void *hv = (void *)h;
    if (!tt_poke_copy(list, &hv, sizeof(hv))) {
        tt::SysvScopedLock lk(g_cms_lock);
        g_dccw_lists.erase(h);
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_DccwReleaseDisplayProfileAssociationList(void *list)
{
    if (!list) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_cms_lock);
    if (!g_dccw_lists.erase((uintptr_t)list)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_DccwGetDisplayProfileAssociationList(LPCWSTR device, void *list, DWORD *count)
{
    if (count && !tt_mem_writable(count, sizeof(*count))) return E_INVALIDARG;
    std::u16string dev;
    bool oom = false;
    if (device && !cms_copy_wstr(device, dev, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    std::string dk;
    if (!dev.empty() && !tt_u16_to_utf8(dev, dk)) return E_OUTOFMEMORY;
    DWORD n = 0;
    {
        tt::SysvScopedLock lk(g_cms_lock);
        auto it = g_dccw_device_lists.find(dk);
        if (it != g_dccw_device_lists.end()) {
            n = (DWORD)it->second.size();
            if (list) {
                auto lit = g_dccw_lists.find((uintptr_t)list);
                if (lit != g_dccw_lists.end()) {
                    std::vector<std::u16string> copy;
                    if (!cms_copy_u16_vec(it->second, copy)) return E_OUTOFMEMORY;
                    lit->second = std::move(copy);
                }
            }
        }
    }
    if (count) *count = n;
    return S_OK;
}

static WINAPI HRESULT tt_DccwSetDisplayProfileAssociationList(LPCWSTR device, void *list, DWORD flags)
{
    (void)flags;
    if (!list) return E_INVALIDARG;
    std::u16string dev;
    bool oom = false;
    if (!cms_copy_wstr(device, dev, &oom) || dev.empty()) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    std::string dk;
    if (!tt_u16_to_utf8(dev, dk)) return E_OUTOFMEMORY;
    tt::SysvScopedLock lk(g_cms_lock);
    auto lit = g_dccw_lists.find((uintptr_t)list);
    if (lit == g_dccw_lists.end()) return E_INVALIDARG;
    std::vector<std::u16string> copy;
    if (!cms_copy_u16_vec(lit->second, copy)) return E_OUTOFMEMORY;
    auto dit = g_dccw_device_lists.find(dk);
    if (dit != g_dccw_device_lists.end()) {
        dit->second = std::move(copy);
    } else {
        if (!tt::try_hash_insert_probe(g_dccw_device_lists, dk.size() + 1u)) return E_OUTOFMEMORY;
        g_dccw_device_lists.emplace(std::move(dk), std::move(copy));
    }
    return S_OK;
}

static WINAPI HRESULT tt_DccwGetGamutSize(LPCWSTR profile, float *gamut)
{
    if (!profile || !tt_peek_len(profile, nullptr) || !gamut || !tt_mem_writable(gamut, sizeof(*gamut)))
        return E_INVALIDARG;
    *gamut = 1.0f;
    return S_OK;
}

static WINAPI HRESULT tt_mscms_DllCanUnloadNow(void) { return 1 /* S_FALSE */; }

TT_EXPORTS("mscms", mscms,
    TT_X(OpenColorProfileW), TT_X(OpenColorProfileA), TT_X(CloseColorProfile),
    TT_X(GetColorProfileFromHandle), TT_X(IsColorProfileValid),
    TT_X(GetColorProfileHeader), TT_X(SetColorProfileHeader),
    TT_X(GetCountColorProfileElements), TT_X(GetColorProfileElementTag), TT_X(IsColorProfileTagPresent),
    TT_X(GetColorProfileElement), TT_X(SetColorProfileElement),
    TT_X(SetColorProfileElementReference), TT_X(SetColorProfileElementSize),
    TT_X(GetStandardColorSpaceProfileW), TT_X(GetStandardColorSpaceProfileA),
    TT_X(SetStandardColorSpaceProfileW), TT_X(SetStandardColorSpaceProfileA),
    TT_X(GetColorDirectoryW), TT_X(GetColorDirectoryA),
    TT_X(InstallColorProfileW), TT_X(InstallColorProfileA),
    TT_X(UninstallColorProfileW), TT_X(UninstallColorProfileA),
    TT_X(AssociateColorProfileWithDeviceW), TT_X(AssociateColorProfileWithDeviceA),
    TT_X(DisassociateColorProfileFromDeviceW), TT_X(DisassociateColorProfileFromDeviceA),
    TT_X(EnumColorProfilesW), TT_X(EnumColorProfilesA),
    TT_X(WcsGetUsePerUserProfiles), TT_X(WcsSetUsePerUserProfiles),
    TT_X(WcsGetDefaultColorProfileSize), TT_X(WcsGetDefaultColorProfile), TT_X(WcsSetDefaultColorProfile),
    TT_X(WcsAssociateColorProfileWithDevice), TT_X(WcsDisassociateColorProfileFromDevice),
    TT_X(WcsEnumColorProfilesSize), TT_X(WcsEnumColorProfiles),
    TT_X(WcsGetDefaultRenderingIntent), TT_X(WcsSetDefaultRenderingIntent),
    TT_X(WcsGetCalibrationManagementState), TT_X(WcsSetCalibrationManagementState),
    TT_X(WcsGpCanInstallOrUninstallProfiles), TT_X(WcsCheckColors), TT_X(WcsTranslateColors),
    TT_X(WcsOpenColorProfileW), TT_X(WcsOpenColorProfileA), TT_X(WcsCreateIccProfile),
    TT_X(CreateProfileFromLogColorSpaceW), TT_X(CreateProfileFromLogColorSpaceA), TT_X(CreateDeviceLinkProfile),
    TT_X(CreateColorTransformW), TT_X(CreateColorTransformA), TT_X(CreateMultiProfileTransform),
    TT_X(DeleteColorTransform), TT_X(TranslateColors), TT_X(TranslateBitmapBits),
    TT_X(CheckColors), TT_X(CheckBitmapBits),
    TT_X(GetCMMInfo), TT_X(RegisterCMMW), TT_X(RegisterCMMA), TT_X(UnregisterCMMW), TT_X(UnregisterCMMA), TT_X(SelectCMM),
    TT_X(GetNamedProfileInfo), TT_X(ConvertColorNameToIndex), TT_X(ConvertIndexToColorName),
    TT_X(GetPS2ColorRenderingDictionary), TT_X(GetPS2ColorRenderingIntent), TT_X(GetPS2ColorSpaceArray),
    TT_X(GenerateCopyFilePaths), TT_X(SpoolerCopyFileEvent),
    TT_X(OpenDisplay), TT_X(CloseDisplay), TT_X(DeviceRenameEvent),
    TT_X(InternalGetDeviceConfig), TT_X(InternalSetDeviceConfig),
    TT_X(InternalGetPS2CSAFromLCS), TT_X(InternalGetPS2ColorRenderingDictionary),
    TT_X(InternalGetPS2ColorSpaceArray), TT_X(InternalGetPS2PreviewCRD),
    TT_X(InternalRefreshCalibration), TT_X(InternalWcsAssociateColorProfileWithDevice),
    TT_X(ColorCplInitialize), TT_X(ColorCplUninitialize),
    TT_X(ColorCplGetDefaultProfileScope), TT_X(ColorCplGetDefaultRenderingIntentScope),
    TT_X(ColorCplGetProfileProperties), TT_X(ColorCplReleaseProfileProperties),
    TT_X(ColorCplHasSystemWideAssociationListChanged), TT_X(ColorCplResetSystemWideAssociationListChangedWarning),
    TT_X(ColorCplLoadAssociationList), TT_X(ColorCplSaveAssociationList),
    TT_X(ColorCplMergeAssociationLists), TT_X(ColorCplOverwritePerUserAssociationList),
    TT_X(ColorCplSetUsePerUserProfiles),
    TT_X(DccwCreateDisplayProfileAssociationList), TT_X(DccwReleaseDisplayProfileAssociationList),
    TT_X(DccwGetDisplayProfileAssociationList), TT_X(DccwSetDisplayProfileAssociationList),
    TT_X(DccwGetGamutSize),
    { "DllCanUnloadNow", (void *)tt_mscms_DllCanUnloadNow })

/* prefix_init (src/process_env.cpp): ensure C:\windows\system32\spool\drivers\color\sRGB Color Space Profile.icm
 * exists before any game opens it directly (AION 2); single stat() no-op once staged. Never recreates
 * spool\drivers\color itself — tt_skeleton_prefix_init owns directory creation on fresh/upgraded prefixes. */
void tt_mscms_ensure_srgb_profile(void) { free(srgb_path(false)); }
