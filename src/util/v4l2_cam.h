/*
 * Shared Linux V4L2 webcam enumeration & frame capture helper (src/util/v4l2_cam.h),
 * used by Media Foundation (MFEnumDeviceSources / MFCreateDeviceSource in src/mfsession.cpp)
 * and DirectShow (CLSID_VideoInputDeviceCategory in src/dshow_classes.cpp).
 *
 * Pure V4L2 + optional PipeWire probe: zero X11, O_NONBLOCK | O_CLOEXEC, returns 0 devices in 0ms
 * when headless (e.g. inside bwrap with no /dev/video* capture nodes).
 * Deterministic synthetic test device is exposed only when TITANIA_TEST_HOOKS=1 and
 * TITANIA_TEST_WEBCAM=1 are both set.
 */
#pragma once
#include <errno.h>
#include <fcntl.h>
#include <linux/videodev2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include <string>
#include <vector>
#include "poll_eintr.h"

namespace tt_cam {

enum : uint32_t {
    FMT_NV12  = 0x3231564eu, /* 'NV12' */
    FMT_YUY2  = 0x32595559u, /* 'YUY2' */
    FMT_RGB32 = 0x00000016u, /* BI_RGB 32bpp BGRA/BGRX */
    FMT_RGB24 = 0x00000014u, /* BI_RGB 24bpp BGR */
};

struct CamFormat {
    uint32_t v4l2_fourcc = 0;
    uint32_t width = 640;
    uint32_t height = 480;
    uint32_t fps_num = 30;
    uint32_t fps_den = 1;
};

struct CamDevice {
    std::string dev_path;
    std::string name;
    std::string symlink;
    bool synthetic = false;
    std::vector<CamFormat> formats;
};

static inline int v4l2_xioctl(int fd, unsigned long req, void *arg)
{
    int r;
    do { r = ioctl(fd, req, arg); } while (r < 0 && errno == EINTR);
    return r;
}

static inline bool synthetic_enabled()
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    const char *w = getenv("TITANIA_TEST_WEBCAM");
    return h && !strcmp(h, "1") && w && !strcmp(w, "1");
}

static inline bool supported_v4l2_fourcc(uint32_t fcc)
{
    switch (fcc) {
    case V4L2_PIX_FMT_NV12:
    case V4L2_PIX_FMT_YUYV:
    case V4L2_PIX_FMT_YUV420:
    case V4L2_PIX_FMT_RGB24:
    case V4L2_PIX_FMT_BGR24:
    case V4L2_PIX_FMT_XRGB32:
    case V4L2_PIX_FMT_BGR32:
        return true;
    default:
        return false;
    }
}

static inline void enum_v4l2_formats(int fd, std::vector<CamFormat> &out)
{
    for (uint32_t fi = 0; fi < 32; fi++) {
        v4l2_fmtdesc fdsc = {};
        fdsc.index = fi;
        fdsc.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        if (v4l2_xioctl(fd, VIDIOC_ENUM_FMT, &fdsc) < 0) break;
        if (!supported_v4l2_fourcc(fdsc.pixelformat)) continue;

        bool added_any = false;
        for (uint32_t si = 0; si < 16; si++) {
            v4l2_frmsizeenum fsz = {};
            fsz.index = si;
            fsz.pixel_format = fdsc.pixelformat;
            if (v4l2_xioctl(fd, VIDIOC_ENUM_FRAMESIZES, &fsz) < 0) break;
            if (fsz.type == V4L2_FRMSIZE_TYPE_DISCRETE) {
                if (!fsz.discrete.width || !fsz.discrete.height ||
                    fsz.discrete.width > 4096 || fsz.discrete.height > 2160) continue;
                CamFormat cf;
                cf.v4l2_fourcc = fdsc.pixelformat;
                cf.width = fsz.discrete.width;
                cf.height = fsz.discrete.height;
                v4l2_frmivalenum fiv = {};
                fiv.index = 0;
                fiv.pixel_format = fdsc.pixelformat;
                fiv.width = cf.width;
                fiv.height = cf.height;
                if (v4l2_xioctl(fd, VIDIOC_ENUM_FRAMEINTERVALS, &fiv) == 0 &&
                    fiv.type == V4L2_FRMIVAL_TYPE_DISCRETE &&
                    fiv.discrete.numerator && fiv.discrete.denominator) {
                    cf.fps_num = fiv.discrete.denominator;
                    cf.fps_den = fiv.discrete.numerator;
                }
                out.push_back(cf);
                added_any = true;
            } else if (fsz.type == V4L2_FRMSIZE_TYPE_STEPWISE || fsz.type == V4L2_FRMSIZE_TYPE_CONTINUOUS) {
                uint32_t w = 640, h = 480;
                if (w < fsz.stepwise.min_width) w = fsz.stepwise.min_width;
                if (w > fsz.stepwise.max_width) w = fsz.stepwise.max_width;
                if (h < fsz.stepwise.min_height) h = fsz.stepwise.min_height;
                if (h > fsz.stepwise.max_height) h = fsz.stepwise.max_height;
                if (w && h) {
                    out.push_back({ fdsc.pixelformat, w, h, 30, 1 });
                    added_any = true;
                }
                break;
            }
        }
        if (!added_any) out.push_back({ fdsc.pixelformat, 640, 480, 30, 1 });
    }
}

static inline std::vector<CamDevice> enumerate()
{
    std::vector<CamDevice> devs;
    if (synthetic_enabled()) {
        CamDevice d;
        d.dev_path = "/dev/titania-synthetic-video0";
        d.name = "Titania Synthetic Webcam";
        d.symlink = "\\\\?\\root#titania_v4l2#video0#{e5323777-f976-4f5b-9b55-b94699c46e44}\\global";
        d.synthetic = true;
        d.formats.push_back({ V4L2_PIX_FMT_NV12, 320, 240, 30, 1 });
        d.formats.push_back({ V4L2_PIX_FMT_YUYV, 320, 240, 30, 1 });
        d.formats.push_back({ V4L2_PIX_FMT_XRGB32, 320, 240, 30, 1 });
        devs.push_back(std::move(d));
    }

    for (int i = 0; i < 64; i++) {
        char path[32];
        snprintf(path, sizeof(path), "/dev/video%d", i);
        int fd = ::open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0 && (errno == EACCES || errno == EPERM))
            fd = ::open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) continue;

        v4l2_capability cap = {};
        if (v4l2_xioctl(fd, VIDIOC_QUERYCAP, &cap) == 0) {
            uint32_t dcaps = (cap.capabilities & V4L2_CAP_DEVICE_CAPS) ? cap.device_caps : cap.capabilities;
            if ((dcaps & V4L2_CAP_VIDEO_CAPTURE) != 0) {
                CamDevice d;
                d.dev_path = path;
                char card[sizeof(cap.card) + 1] = {};
                memcpy(card, cap.card, sizeof(cap.card));
                d.name = card[0] ? std::string(card) : ("Linux Video Capture " + std::to_string(i));
                char sym[160];
                snprintf(sym, sizeof(sym), "\\\\?\\usb#v4l2_video%d#{e5323777-f976-4f5b-9b55-b94699c46e44}\\global", i);
                d.symlink = sym;
                enum_v4l2_formats(fd, d.formats);
                if (d.formats.empty()) d.formats.push_back({ V4L2_PIX_FMT_YUYV, 640, 480, 30, 1 });
                devs.push_back(std::move(d));
            }
        }
        ::close(fd);
    }
    return devs;
}

static inline uint8_t clamp_u8(int v) { return v < 0 ? 0 : (v > 255 ? 255 : (uint8_t)v); }

static inline void yuv_to_bgr(int y, int u, int v, uint8_t *b, uint8_t *g, uint8_t *r)
{
    int c = y - 16, d = u - 128, e = v - 128;
    *r = clamp_u8((298 * c + 409 * e + 128) >> 8);
    *g = clamp_u8((298 * c - 100 * d - 208 * e + 128) >> 8);
    *b = clamp_u8((298 * c + 516 * d + 128) >> 8);
}

static inline void rgb_to_yuv(uint8_t r, uint8_t g, uint8_t b, uint8_t *y, uint8_t *u, uint8_t *v)
{
    *y = clamp_u8(((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
    *u = clamp_u8(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
    *v = clamp_u8(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
}

static inline size_t output_frame_bytes(uint32_t out_fmt, uint32_t w, uint32_t h)
{
    uint64_t ww = w, hh = h;
    switch (out_fmt) {
    case FMT_NV12:  return (size_t)(ww * hh + ww * ((hh + 1) / 2));
    case FMT_YUY2:  return (size_t)(ww * hh * 2);
    case FMT_RGB32: return (size_t)(ww * hh * 4);
    case FMT_RGB24: return (size_t)(ww * hh * 3);
    default: return 0;
    }
}

/* Convert raw V4L2 frame (YUYV, NV12, YUV420, RGB24, BGR24, XRGB32, BGR32) into NV12 / YUY2 / RGB32 / RGB24 */
static inline bool convert_frame(uint32_t src_fcc, const uint8_t *src, size_t src_len,
                                 uint32_t w, uint32_t h, uint32_t dst_fmt, std::vector<uint8_t> &dst,
                                 uint32_t src_stride = 0)
{
    if (!src || w < 2 || h < 2 || w > 4096 || h > 2160) return false;
    size_t dst_sz = output_frame_bytes(dst_fmt, w, h);
    if (!dst_sz) return false;
    dst.resize(dst_sz);

    if (!src_stride && src_fcc == V4L2_PIX_FMT_NV12 && dst_fmt == FMT_NV12 && (w & 1u) == 0 && (h & 1u) == 0 && src_len >= dst_sz) {
        memcpy(dst.data(), src, dst_sz);
        return true;
    }
    if (!src_stride && src_fcc == V4L2_PIX_FMT_YUYV && dst_fmt == FMT_YUY2 && (w & 1u) == 0 && src_len >= dst_sz) {
        memcpy(dst.data(), src, dst_sz);
        return true;
    }

    /* Decode source into intermediate BGRA (small capture frames) then pack into dst_fmt */
    std::vector<uint8_t> bgra((size_t)w * h * 4, 0);
    if (src_fcc == V4L2_PIX_FMT_YUYV) {
        uint64_t row_bytes = src_stride >= w * 2u ? src_stride : (uint64_t)w * 2u;
        if (row_bytes > 65536ull || row_bytes * h > src_len) return false;
        for (uint32_t y = 0; y < h; y++) {
            const uint8_t *row = src + (size_t)y * (size_t)row_bytes;
            uint8_t *out = bgra.data() + (size_t)y * w * 4;
            for (uint32_t x = 0; x + 1 < w; x += 2) {
                uint8_t y0 = row[x * 2], u = row[x * 2 + 1], y1 = row[x * 2 + 2], v = row[x * 2 + 3];
                yuv_to_bgr(y0, u, v, &out[x * 4], &out[x * 4 + 1], &out[x * 4 + 2]); out[x * 4 + 3] = 255;
                yuv_to_bgr(y1, u, v, &out[(x + 1) * 4], &out[(x + 1) * 4 + 1], &out[(x + 1) * 4 + 2]); out[(x + 1) * 4 + 3] = 255;
            }
            if (w & 1u) {
                uint32_t x = w - 1;
                out[x * 4 + 0] = out[(x - 1) * 4 + 0];
                out[x * 4 + 1] = out[(x - 1) * 4 + 1];
                out[x * 4 + 2] = out[(x - 1) * 4 + 2];
                out[x * 4 + 3] = 255;
            }
        }
    } else if (src_fcc == V4L2_PIX_FMT_NV12) {
        uint64_t y_stride = src_stride >= w ? src_stride : (uint64_t)w;
        uint64_t uv_stride = y_stride;
        uint32_t ch = (h + 1u) / 2u;
        uint64_t y_bytes = y_stride * h;
        uint64_t uv_bytes = uv_stride * ch;
        if (y_stride > 65536ull || y_bytes + uv_bytes > src_len) return false;
        const uint8_t *uv = src + (size_t)y_bytes;
        uint32_t uv_max_pair = uv_stride >= 2u ? (uint32_t)((uv_stride - 2u) & ~1ull) : 0u;
        for (uint32_t y = 0; y < h; y++) {
            const uint8_t *yrow = src + (size_t)y * (size_t)y_stride;
            uint32_t cy = y / 2u;
            if (cy >= ch) cy = ch - 1u;
            const uint8_t *uvrow = uv + (size_t)cy * (size_t)uv_stride;
            uint8_t *out = bgra.data() + (size_t)y * w * 4;
            for (uint32_t x = 0; x < w; x++) {
                uint32_t cx = x & ~1u;
                if (cx > uv_max_pair) cx = uv_max_pair;
                yuv_to_bgr(yrow[x], uvrow[cx], uvrow[cx + 1], &out[x * 4], &out[x * 4 + 1], &out[x * 4 + 2]);
                out[x * 4 + 3] = 255;
            }
        }
    } else if (src_fcc == V4L2_PIX_FMT_YUV420) {
        uint64_t y_stride = src_stride >= w ? src_stride : (uint64_t)w;
        uint32_t cw = (w + 1u) / 2u;
        uint32_t ch = (h + 1u) / 2u;
        uint64_t c_stride = (y_stride + 1u) / 2u;
        if (c_stride < cw) c_stride = cw;
        uint64_t y_bytes = y_stride * h;
        uint64_t c_bytes = c_stride * ch;
        if (y_stride > 65536ull || y_bytes + c_bytes * 2ull > src_len) return false;
        const uint8_t *u_p = src + (size_t)y_bytes;
        const uint8_t *v_p = u_p + (size_t)c_bytes;
        for (uint32_t y = 0; y < h; y++) {
            uint8_t *out = bgra.data() + (size_t)y * w * 4;
            const uint8_t *yrow = src + (size_t)y * (size_t)y_stride;
            uint32_t cy = y / 2u;
            if (cy >= ch) cy = ch - 1u;
            const uint8_t *urow = u_p + (size_t)cy * (size_t)c_stride;
            const uint8_t *vrow = v_p + (size_t)cy * (size_t)c_stride;
            for (uint32_t x = 0; x < w; x++) {
                uint32_t cx = x / 2u;
                if (cx >= cw) cx = cw - 1u;
                yuv_to_bgr(yrow[x], urow[cx], vrow[cx], &out[x * 4], &out[x * 4 + 1], &out[x * 4 + 2]);
                out[x * 4 + 3] = 255;
            }
        }
    } else if (src_fcc == V4L2_PIX_FMT_RGB24 || src_fcc == V4L2_PIX_FMT_BGR24) {
        uint64_t row_bytes = src_stride >= w * 3u ? src_stride : (uint64_t)w * 3u;
        if (row_bytes > 65536ull || row_bytes * h > src_len) return false;
        bool is_rgb = (src_fcc == V4L2_PIX_FMT_RGB24);
        for (uint32_t y = 0; y < h; y++) {
            const uint8_t *srow = src + (size_t)y * (size_t)row_bytes;
            uint8_t *drow = bgra.data() + (size_t)y * w * 4;
            for (uint32_t x = 0; x < w; x++) {
                drow[x * 4 + 0] = srow[x * 3 + (is_rgb ? 2 : 0)];
                drow[x * 4 + 1] = srow[x * 3 + 1];
                drow[x * 4 + 2] = srow[x * 3 + (is_rgb ? 0 : 2)];
                drow[x * 4 + 3] = 255;
            }
        }
    } else if (src_fcc == V4L2_PIX_FMT_XRGB32 || src_fcc == V4L2_PIX_FMT_BGR32) {
        uint64_t row_bytes = src_stride >= w * 4u ? src_stride : (uint64_t)w * 4u;
        if (row_bytes > 65536ull || row_bytes * h > src_len) return false;
        for (uint32_t y = 0; y < h; y++)
            memcpy(bgra.data() + (size_t)y * w * 4, src + (size_t)y * (size_t)row_bytes, (size_t)w * 4);
    } else {
        return false;
    }

    if (dst_fmt == FMT_RGB32) {
        memcpy(dst.data(), bgra.data(), dst_sz);
        return true;
    }
    if (dst_fmt == FMT_RGB24) {
        for (size_t i = 0; i < (size_t)w * h; i++) {
            dst[i * 3 + 0] = bgra[i * 4 + 0];
            dst[i * 3 + 1] = bgra[i * 4 + 1];
            dst[i * 3 + 2] = bgra[i * 4 + 2];
        }
        return true;
    }
    if (dst_fmt == FMT_YUY2) {
        for (uint32_t y = 0; y < h; y++) {
            const uint8_t *in = bgra.data() + (size_t)y * w * 4;
            uint8_t *out = dst.data() + (size_t)y * w * 2;
            for (uint32_t x = 0; x + 1 < w; x += 2) {
                uint8_t y0, u0, v0, y1, u1, v1;
                rgb_to_yuv(in[x * 4 + 2], in[x * 4 + 1], in[x * 4 + 0], &y0, &u0, &v0);
                rgb_to_yuv(in[(x + 1) * 4 + 2], in[(x + 1) * 4 + 1], in[(x + 1) * 4 + 0], &y1, &u1, &v1);
                out[x * 2 + 0] = y0;
                out[x * 2 + 1] = (uint8_t)(((int)u0 + u1) >> 1);
                out[x * 2 + 2] = y1;
                out[x * 2 + 3] = (uint8_t)(((int)v0 + v1) >> 1);
            }
        }
        return true;
    }
    if (dst_fmt == FMT_NV12) {
        uint8_t *y_p = dst.data();
        uint8_t *uv_p = dst.data() + (size_t)w * h;
        for (uint32_t y = 0; y < h; y++) {
            const uint8_t *in = bgra.data() + (size_t)y * w * 4;
            for (uint32_t x = 0; x < w; x++) {
                uint8_t yy, uu, vv;
                rgb_to_yuv(in[x * 4 + 2], in[x * 4 + 1], in[x * 4 + 0], &yy, &uu, &vv);
                y_p[(size_t)y * w + x] = yy;
                if ((y & 1u) == 0 && (x & 1u) == 0 && x + 1 < w) {
                    uv_p[(size_t)(y / 2) * w + x + 0] = uu;
                    uv_p[(size_t)(y / 2) * w + x + 1] = vv;
                }
            }
        }
        return true;
    }
    return false;
}

class CamStream {
    int fd_ = -1;
    bool synthetic_ = false;
    bool streaming_ = false;
    bool use_read_ = false;
    uint32_t src_fcc_ = V4L2_PIX_FMT_YUYV;
    uint32_t src_stride_ = 0;
    uint32_t out_fmt_ = FMT_NV12;
    uint32_t w_ = 320, h_ = 240;
    uint32_t frame_seq_ = 0;
    struct MmapBuf { void *ptr = nullptr; size_t len = 0; };
    std::vector<MmapBuf> bufs_;
    std::vector<uint8_t> read_scratch_;

    void generate_synthetic_frame(std::vector<uint8_t> &out)
    {
        /* 8 vertical SMPTE-like bars in BGRA, with frame_seq_ marker in top-left */
        static const uint8_t bars[8][3] = {
            { 235, 235, 235 }, { 16, 235, 235 }, { 235, 235, 16 }, { 16, 235, 16 },
            { 235, 16, 235 },  { 16, 16, 235 },  { 235, 16, 16 },  { 16, 16, 16 },
        };
        std::vector<uint8_t> bgra((size_t)w_ * h_ * 4);
        uint32_t shift = (frame_seq_ * 4u) % w_;
        for (uint32_t y = 0; y < h_; y++) {
            uint8_t *row = bgra.data() + (size_t)y * w_ * 4;
            for (uint32_t x = 0; x < w_; x++) {
                uint32_t b = (((x + shift) * 8u) / w_) & 7u;
                row[x * 4 + 0] = bars[b][0];
                row[x * 4 + 1] = bars[b][1];
                row[x * 4 + 2] = bars[b][2];
                row[x * 4 + 3] = 255;
            }
        }
        convert_frame(V4L2_PIX_FMT_XRGB32, bgra.data(), bgra.size(), w_, h_, out_fmt_, out);
    }

public:
    CamStream() = default;
    ~CamStream() { close(); }
    CamStream(const CamStream &) = delete;
    CamStream &operator=(const CamStream &) = delete;

    uint32_t width() const { return w_; }
    uint32_t height() const { return h_; }
    uint32_t out_format() const { return out_fmt_; }
    bool is_open() const { return synthetic_ || fd_ >= 0; }

    bool open(const CamDevice &dev, uint32_t w, uint32_t h, uint32_t out_fmt)
    {
        close();
        w_ = w ? (w & ~1u) : 320;
        h_ = h ? (h & ~1u) : 240;
        if (w_ < 16) w_ = 16;
        if (h_ < 16) h_ = 16;
        out_fmt_ = out_fmt ? out_fmt : FMT_NV12;
        frame_seq_ = 0;

        if (dev.synthetic) {
            synthetic_ = true;
            streaming_ = true;
            return true;
        }
        fd_ = ::open(dev.dev_path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (fd_ < 0) return false;

        v4l2_capability cap = {};
        if (v4l2_xioctl(fd_, VIDIOC_QUERYCAP, &cap) < 0) { close(); return false; }
        uint32_t dcaps = (cap.capabilities & V4L2_CAP_DEVICE_CAPS) ? cap.device_caps : cap.capabilities;
        if (!(dcaps & V4L2_CAP_VIDEO_CAPTURE)) { close(); return false; }

        v4l2_format fmt = {};
        fmt.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        fmt.fmt.pix.width = w_;
        fmt.fmt.pix.height = h_;
        fmt.fmt.pix.pixelformat = (out_fmt_ == FMT_NV12) ? V4L2_PIX_FMT_NV12 : V4L2_PIX_FMT_YUYV;
        fmt.fmt.pix.field = V4L2_FIELD_NONE;
        if (v4l2_xioctl(fd_, VIDIOC_S_FMT, &fmt) < 0) {
            if (v4l2_xioctl(fd_, VIDIOC_G_FMT, &fmt) < 0) { close(); return false; }
        }
        w_ = fmt.fmt.pix.width ? fmt.fmt.pix.width : w_;
        h_ = fmt.fmt.pix.height ? fmt.fmt.pix.height : h_;
        if (w_ < 16 || h_ < 16 || w_ > 4096 || h_ > 2160) { close(); return false; }
        src_fcc_ = fmt.fmt.pix.pixelformat;
        src_stride_ = fmt.fmt.pix.bytesperline;

        if (dcaps & V4L2_CAP_STREAMING) {
            v4l2_requestbuffers req = {};
            req.count = 4;
            req.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
            req.memory = V4L2_MEMORY_MMAP;
            if (v4l2_xioctl(fd_, VIDIOC_REQBUFS, &req) == 0 && req.count >= 1) {
                bufs_.resize(req.count);
                bool ok = true;
                for (uint32_t i = 0; i < req.count; i++) {
                    v4l2_buffer b = {};
                    b.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
                    b.memory = V4L2_MEMORY_MMAP;
                    b.index = i;
                    if (v4l2_xioctl(fd_, VIDIOC_QUERYBUF, &b) < 0) { ok = false; break; }
                    void *p = mmap(nullptr, b.length, PROT_READ | PROT_WRITE, MAP_SHARED, fd_, b.m.offset);
                    if (p == MAP_FAILED) { ok = false; break; }
                    bufs_[i] = { p, b.length };
                    if (v4l2_xioctl(fd_, VIDIOC_QBUF, &b) < 0) { ok = false; break; }
                }
                v4l2_buf_type bt = V4L2_BUF_TYPE_VIDEO_CAPTURE;
                if (ok && v4l2_xioctl(fd_, VIDIOC_STREAMON, &bt) == 0) {
                    streaming_ = true;
                    return true;
                }
                for (auto &mb : bufs_) if (mb.ptr) munmap(mb.ptr, mb.len);
                bufs_.clear();
                v4l2_requestbuffers rel = {};
                rel.count = 0;
                rel.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
                rel.memory = V4L2_MEMORY_MMAP;
                v4l2_xioctl(fd_, VIDIOC_REQBUFS, &rel);
            }
        }
        if (dcaps & V4L2_CAP_READWRITE) {
            uint64_t rsz = fmt.fmt.pix.sizeimage ? (uint64_t)fmt.fmt.pix.sizeimage : (uint64_t)w_ * (uint64_t)h_ * 4ull;
            if (rsz == 0 || rsz > 64ull * 1024ull * 1024ull) { close(); return false; }
            use_read_ = true;
            read_scratch_.resize((size_t)rsz);
            return true;
        }
        close();
        return false;
    }

    bool grab_frame(std::vector<uint8_t> &out, int timeout_ms, uint64_t *ts_100ns)
    {
        if (!is_open()) return false;
        if (synthetic_) {
            generate_synthetic_frame(out);
            if (ts_100ns) *ts_100ns = (uint64_t)frame_seq_ * 333333ull;
            frame_seq_++;
            return true;
        }
        int pr = tt_poll_fd_eintr(fd_, POLLIN, timeout_ms);
        if (pr <= 0) return false;

        timespec ts = {};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        if (ts_100ns) *ts_100ns = (uint64_t)ts.tv_sec * 10000000ull + (uint64_t)ts.tv_nsec / 100ull;

        if (use_read_) {
            ssize_t r;
            do { r = ::read(fd_, read_scratch_.data(), read_scratch_.size()); } while (r < 0 && errno == EINTR);
            if (r <= 0) return false;
            frame_seq_++;
            return convert_frame(src_fcc_, read_scratch_.data(), (size_t)r, w_, h_, out_fmt_, out, src_stride_);
        }

        v4l2_buffer b = {};
        b.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        b.memory = V4L2_MEMORY_MMAP;
        if (v4l2_xioctl(fd_, VIDIOC_DQBUF, &b) < 0) return false;
        bool ok = false;
        if (b.index < bufs_.size() && bufs_[b.index].ptr) {
            size_t got = b.bytesused ? b.bytesused : bufs_[b.index].len;
            if (got > bufs_[b.index].len) got = bufs_[b.index].len;
            ok = convert_frame(src_fcc_, (const uint8_t *)bufs_[b.index].ptr, got, w_, h_, out_fmt_, out, src_stride_);
        }
        v4l2_xioctl(fd_, VIDIOC_QBUF, &b);
        if (ok) frame_seq_++;
        return ok;
    }

    void close()
    {
        if (fd_ >= 0) {
            if (streaming_) {
                v4l2_buf_type bt = V4L2_BUF_TYPE_VIDEO_CAPTURE;
                v4l2_xioctl(fd_, VIDIOC_STREAMOFF, &bt);
            }
            for (auto &mb : bufs_) if (mb.ptr) munmap(mb.ptr, mb.len);
            bufs_.clear();
            ::close(fd_);
            fd_ = -1;
        }
        synthetic_ = false;
        streaming_ = false;
        use_read_ = false;
        read_scratch_.clear();
    }
};

}   /* namespace tt_cam */
