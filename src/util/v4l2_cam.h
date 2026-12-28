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
#include <memory>
#include <new>
#include <string>
#include <utility>
#include <vector>
#include "poll_eintr.h"
#include "try_alloc.h"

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

static inline int v4l2_open_eintr(const char *path, int flags)
{
    int fd;
    do { fd = ::open(path, flags); } while (fd < 0 && errno == EINTR);
    return fd;
}

template <typename T>
static inline bool try_vec_resize_exact(std::vector<T> &v, size_t n)
{
    if (n > v.max_size()) return false;
    if (n > v.capacity()) {
        size_t bytes = 0;
        if (__builtin_mul_overflow(n, sizeof(T), &bytes)) return false;
        std::vector<T>().swap(v);
        if (!tt::try_alloc_probe(bytes)) return false;
        v.reserve(n);
    }
    v.resize(n);
    return true;
}

template <typename T, typename U>
static inline bool try_vec_push(std::vector<T> &v, U &&val)
{
    if (v.size() == v.capacity()) {
        size_t cap = v.capacity();
        size_t min_cap = v.size() + 1u;
        if (min_cap > v.max_size()) return false;
        size_t grow = cap ? (cap <= v.max_size() / 2u ? cap * 2u : min_cap) : 8u;
        if (grow < min_cap) grow = min_cap;
        auto try_res = [&](size_t want) -> bool {
            size_t bytes = 0;
            if (__builtin_mul_overflow(want, sizeof(T), &bytes) || !tt::try_alloc_probe(bytes)) return false;
            v.reserve(want);
            return true;
        };
        if (!try_res(grow) && (grow == min_cap || !try_res(min_cap))) return false;
    }
    v.push_back(std::forward<U>(val));
    return true;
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
                if (!fsz.discrete.width || !fsz.discrete.height) continue;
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
                if (!try_vec_push(out, cf)) return;
                added_any = true;
            } else if (fsz.type == V4L2_FRMSIZE_TYPE_STEPWISE || fsz.type == V4L2_FRMSIZE_TYPE_CONTINUOUS) {
                uint32_t w = 640, h = 480;
                if (w < fsz.stepwise.min_width) w = fsz.stepwise.min_width;
                if (w > fsz.stepwise.max_width) w = fsz.stepwise.max_width;
                if (h < fsz.stepwise.min_height) h = fsz.stepwise.min_height;
                if (h > fsz.stepwise.max_height) h = fsz.stepwise.max_height;
                if (w && h) {
                    if (!try_vec_push(out, CamFormat{ fdsc.pixelformat, w, h, 30, 1 })) return;
                    added_any = true;
                }
                break;
            }
        }
        if (!added_any && !try_vec_push(out, CamFormat{ fdsc.pixelformat, 640, 480, 30, 1 })) return;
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
        int fd = v4l2_open_eintr(path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0 && (errno == EACCES || errno == EPERM))
            fd = v4l2_open_eintr(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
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
    size_t px = 0, sz = 0;
    if (!w || !h || __builtin_mul_overflow((size_t)w, (size_t)h, &px)) return 0;
    switch (out_fmt) {
    case FMT_NV12: {
        size_t ch = (size_t)h / 2u + ((size_t)h & 1u);
        size_t uv = 0;
        if (__builtin_mul_overflow((size_t)w, ch, &uv) || __builtin_add_overflow(px, uv, &sz)) return 0;
        return sz;
    }
    case FMT_YUY2:  return __builtin_mul_overflow(px, (size_t)2u, &sz) ? 0 : sz;
    case FMT_RGB32: return __builtin_mul_overflow(px, (size_t)4u, &sz) ? 0 : sz;
    case FMT_RGB24: return __builtin_mul_overflow(px, (size_t)3u, &sz) ? 0 : sz;
    default: return 0;
    }
}

/* Convert raw V4L2 frame (YUYV, NV12, YUV420, RGB24, BGR24, XRGB32, BGR32) into NV12 / YUY2 / RGB32 / RGB24 */
static inline bool convert_frame(uint32_t src_fcc, const uint8_t *src, size_t src_len,
                                 uint32_t w, uint32_t h, uint32_t dst_fmt, std::vector<uint8_t> &dst,
                                 uint32_t src_stride = 0)
{
    if (!src || w < 2 || h < 2) return false;
    size_t dst_sz = output_frame_bytes(dst_fmt, w, h);
    if (!dst_sz) return false;

    if (!src_stride && src_fcc == V4L2_PIX_FMT_NV12 && dst_fmt == FMT_NV12 && (w & 1u) == 0 && (h & 1u) == 0 && src_len >= dst_sz) {
        if (!try_vec_resize_exact(dst, dst_sz)) return false;
        memcpy(dst.data(), src, dst_sz);
        return true;
    }
    if (!src_stride && src_fcc == V4L2_PIX_FMT_YUYV && dst_fmt == FMT_YUY2 && (w & 1u) == 0 && src_len >= dst_sz) {
        if (!try_vec_resize_exact(dst, dst_sz)) return false;
        memcpy(dst.data(), src, dst_sz);
        return true;
    }

    size_t bgra_sz = output_frame_bytes(FMT_RGB32, w, h);
    if (!bgra_sz) return false;
    size_t bgra_row = (size_t)w * 4u;

    /* Validate source bounds before allocating intermediate and destination buffers */
    size_t row_bytes = 0, y_stride = 0, y_bytes = 0, c_stride = 0, c_bytes = 0;
    size_t cw = (size_t)w / 2u + ((size_t)w & 1u);
    size_t ch = (size_t)h / 2u + ((size_t)h & 1u);
    if (src_fcc == V4L2_PIX_FMT_YUYV) {
        size_t min_row = 0, need_src = 0;
        if (__builtin_mul_overflow((size_t)w, (size_t)2u, &min_row)) return false;
        row_bytes = (size_t)src_stride >= min_row ? (size_t)src_stride : min_row;
        if (__builtin_mul_overflow(row_bytes, (size_t)h, &need_src) || need_src > src_len) return false;
    } else if (src_fcc == V4L2_PIX_FMT_NV12) {
        y_stride = (size_t)src_stride >= (size_t)w ? (size_t)src_stride : (size_t)w;
        size_t uv_bytes = 0, need_src = 0;
        if (__builtin_mul_overflow(y_stride, (size_t)h, &y_bytes) ||
            __builtin_mul_overflow(y_stride, ch, &uv_bytes) ||
            __builtin_add_overflow(y_bytes, uv_bytes, &need_src) ||
            need_src > src_len) return false;
    } else if (src_fcc == V4L2_PIX_FMT_YUV420) {
        y_stride = (size_t)src_stride >= (size_t)w ? (size_t)src_stride : (size_t)w;
        c_stride = y_stride / 2u + (y_stride & 1u);
        if (c_stride < cw) c_stride = cw;
        size_t c2_bytes = 0, need_src = 0;
        if (__builtin_mul_overflow(y_stride, (size_t)h, &y_bytes) ||
            __builtin_mul_overflow(c_stride, ch, &c_bytes) ||
            __builtin_mul_overflow(c_bytes, (size_t)2u, &c2_bytes) ||
            __builtin_add_overflow(y_bytes, c2_bytes, &need_src) ||
            need_src > src_len) return false;
    } else if (src_fcc == V4L2_PIX_FMT_RGB24 || src_fcc == V4L2_PIX_FMT_BGR24) {
        size_t min_row = 0, need_src = 0;
        if (__builtin_mul_overflow((size_t)w, (size_t)3u, &min_row)) return false;
        row_bytes = (size_t)src_stride >= min_row ? (size_t)src_stride : min_row;
        if (__builtin_mul_overflow(row_bytes, (size_t)h, &need_src) || need_src > src_len) return false;
    } else if (src_fcc == V4L2_PIX_FMT_XRGB32 || src_fcc == V4L2_PIX_FMT_BGR32) {
        size_t need_src = 0;
        row_bytes = (size_t)src_stride >= bgra_row ? (size_t)src_stride : bgra_row;
        if (__builtin_mul_overflow(row_bytes, (size_t)h, &need_src) || need_src > src_len) return false;
    } else {
        return false;
    }

    std::unique_ptr<uint8_t[]> bgra(new (std::nothrow) uint8_t[bgra_sz]());
    if (!bgra) return false;
    if (!try_vec_resize_exact(dst, dst_sz)) return false;

    if (src_fcc == V4L2_PIX_FMT_YUYV) {
        for (uint32_t y = 0; y < h; y++) {
            const uint8_t *row = src + (size_t)y * row_bytes;
            uint8_t *out = bgra.get() + (size_t)y * bgra_row;
            for (uint32_t x = 0; x + 1 < w; x += 2) {
                size_t x2 = (size_t)x * 2u, x4 = (size_t)x * 4u;
                uint8_t y0 = row[x2], u = row[x2 + 1], y1 = row[x2 + 2], v = row[x2 + 3];
                yuv_to_bgr(y0, u, v, &out[x4], &out[x4 + 1], &out[x4 + 2]); out[x4 + 3] = 255;
                yuv_to_bgr(y1, u, v, &out[x4 + 4], &out[x4 + 5], &out[x4 + 6]); out[x4 + 7] = 255;
            }
            if (w & 1u) {
                size_t x4 = (size_t)(w - 1u) * 4u;
                if (w > 1u) {
                    out[x4 + 0] = out[x4 - 4];
                    out[x4 + 1] = out[x4 - 3];
                    out[x4 + 2] = out[x4 - 2];
                } else {
                    yuv_to_bgr(row[0], 128, 128, &out[x4], &out[x4 + 1], &out[x4 + 2]);
                }
                out[x4 + 3] = 255;
            }
        }
    } else if (src_fcc == V4L2_PIX_FMT_NV12) {
        const uint8_t *uv = src + y_bytes;
        size_t uv_max_pair = y_stride >= 2u ? ((y_stride - 2u) & ~(size_t)1u) : 0u;
        for (uint32_t y = 0; y < h; y++) {
            const uint8_t *yrow = src + (size_t)y * y_stride;
            size_t cy = (size_t)y / 2u;
            if (cy >= ch) cy = ch - 1u;
            const uint8_t *uvrow = uv + cy * y_stride;
            uint8_t *out = bgra.get() + (size_t)y * bgra_row;
            for (uint32_t x = 0; x < w; x++) {
                size_t cx = (size_t)x & ~(size_t)1u;
                if (cx > uv_max_pair) cx = uv_max_pair;
                size_t x4 = (size_t)x * 4u;
                yuv_to_bgr(yrow[x], uvrow[cx], uvrow[cx + 1], &out[x4], &out[x4 + 1], &out[x4 + 2]);
                out[x4 + 3] = 255;
            }
        }
    } else if (src_fcc == V4L2_PIX_FMT_YUV420) {
        const uint8_t *u_p = src + y_bytes;
        const uint8_t *v_p = u_p + c_bytes;
        for (uint32_t y = 0; y < h; y++) {
            uint8_t *out = bgra.get() + (size_t)y * bgra_row;
            const uint8_t *yrow = src + (size_t)y * y_stride;
            size_t cy = (size_t)y / 2u;
            if (cy >= ch) cy = ch - 1u;
            const uint8_t *urow = u_p + cy * c_stride;
            const uint8_t *vrow = v_p + cy * c_stride;
            for (uint32_t x = 0; x < w; x++) {
                size_t cx = (size_t)x / 2u;
                if (cx >= cw) cx = cw - 1u;
                size_t x4 = (size_t)x * 4u;
                yuv_to_bgr(yrow[x], urow[cx], vrow[cx], &out[x4], &out[x4 + 1], &out[x4 + 2]);
                out[x4 + 3] = 255;
            }
        }
    } else if (src_fcc == V4L2_PIX_FMT_RGB24 || src_fcc == V4L2_PIX_FMT_BGR24) {
        bool is_rgb = (src_fcc == V4L2_PIX_FMT_RGB24);
        for (uint32_t y = 0; y < h; y++) {
            const uint8_t *srow = src + (size_t)y * row_bytes;
            uint8_t *drow = bgra.get() + (size_t)y * bgra_row;
            for (uint32_t x = 0; x < w; x++) {
                size_t x3 = (size_t)x * 3u, x4 = (size_t)x * 4u;
                drow[x4 + 0] = srow[x3 + (is_rgb ? 2 : 0)];
                drow[x4 + 1] = srow[x3 + 1];
                drow[x4 + 2] = srow[x3 + (is_rgb ? 0 : 2)];
                drow[x4 + 3] = 255;
            }
        }
    } else if (src_fcc == V4L2_PIX_FMT_XRGB32) {
        for (uint32_t y = 0; y < h; y++) {
            const uint8_t *srow = src + (size_t)y * row_bytes;
            uint8_t *drow = bgra.get() + (size_t)y * bgra_row;
            for (uint32_t x = 0; x < w; x++) {
                size_t x4 = (size_t)x * 4u;
                drow[x4 + 0] = srow[x4 + 3];
                drow[x4 + 1] = srow[x4 + 2];
                drow[x4 + 2] = srow[x4 + 1];
                drow[x4 + 3] = 255;
            }
        }
    } else if (src_fcc == V4L2_PIX_FMT_BGR32) {
        for (uint32_t y = 0; y < h; y++)
            memcpy(bgra.get() + (size_t)y * bgra_row, src + (size_t)y * row_bytes, bgra_row);
    }

    if (dst_fmt == FMT_RGB32) {
        memcpy(dst.data(), bgra.get(), dst_sz);
        return true;
    }
    if (dst_fmt == FMT_RGB24) {
        size_t px = (size_t)w * (size_t)h;
        for (size_t i = 0; i < px; i++) {
            dst[i * 3 + 0] = bgra[i * 4 + 0];
            dst[i * 3 + 1] = bgra[i * 4 + 1];
            dst[i * 3 + 2] = bgra[i * 4 + 2];
        }
        return true;
    }
    if (dst_fmt == FMT_YUY2) {
        size_t yuy2_row = (size_t)w * 2u;
        for (uint32_t y = 0; y < h; y++) {
            const uint8_t *in = bgra.get() + (size_t)y * bgra_row;
            uint8_t *out = dst.data() + (size_t)y * yuy2_row;
            for (uint32_t x = 0; x + 1 < w; x += 2) {
                size_t x4 = (size_t)x * 4u, x2 = (size_t)x * 2u;
                uint8_t y0, u0, v0, y1, u1, v1;
                rgb_to_yuv(in[x4 + 2], in[x4 + 1], in[x4 + 0], &y0, &u0, &v0);
                rgb_to_yuv(in[x4 + 6], in[x4 + 5], in[x4 + 4], &y1, &u1, &v1);
                out[x2 + 0] = y0;
                out[x2 + 1] = (uint8_t)(((int)u0 + u1) >> 1);
                out[x2 + 2] = y1;
                out[x2 + 3] = (uint8_t)(((int)v0 + v1) >> 1);
            }
        }
        return true;
    }
    if (dst_fmt == FMT_NV12) {
        uint8_t *y_p = dst.data();
        uint8_t *uv_p = dst.data() + (size_t)w * (size_t)h;
        for (uint32_t y = 0; y < h; y++) {
            const uint8_t *in = bgra.get() + (size_t)y * bgra_row;
            for (uint32_t x = 0; x < w; x++) {
                size_t x4 = (size_t)x * 4u;
                uint8_t yy, uu, vv;
                rgb_to_yuv(in[x4 + 2], in[x4 + 1], in[x4 + 0], &yy, &uu, &vv);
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

    bool generate_synthetic_frame(std::vector<uint8_t> &out)
    {
        /* 8 vertical SMPTE-like bars in BGRA, with frame_seq_ marker in top-left */
        static const uint8_t bars[8][3] = {
            { 235, 235, 235 }, { 16, 235, 235 }, { 235, 235, 16 }, { 16, 235, 16 },
            { 235, 16, 235 },  { 16, 16, 235 },  { 235, 16, 16 },  { 16, 16, 16 },
        };
        size_t bgra_sz = output_frame_bytes(FMT_RGB32, w_, h_);
        if (!bgra_sz) return false;
        std::unique_ptr<uint8_t[]> bgra(new (std::nothrow) uint8_t[bgra_sz]);
        if (!bgra) return false;
        size_t bgra_row = (size_t)w_ * 4u;
        uint32_t shift = (frame_seq_ * 4u) % w_;
        for (uint32_t y = 0; y < h_; y++) {
            uint8_t *row = bgra.get() + (size_t)y * bgra_row;
            for (uint32_t x = 0; x < w_; x++) {
                uint32_t b = (uint32_t)((((uint64_t)x + shift) * 8ull) / w_) & 7u;
                size_t x4 = (size_t)x * 4u;
                row[x4 + 0] = bars[b][0];
                row[x4 + 1] = bars[b][1];
                row[x4 + 2] = bars[b][2];
                row[x4 + 3] = 255;
            }
        }
        return convert_frame(V4L2_PIX_FMT_BGR32, bgra.get(), bgra_sz, w_, h_, out_fmt_, out);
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
        fd_ = v4l2_open_eintr(dev.dev_path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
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
        if (w_ < 16 || h_ < 16 || !output_frame_bytes(FMT_RGB32, w_, h_)) { close(); return false; }
        src_fcc_ = fmt.fmt.pix.pixelformat;
        src_stride_ = fmt.fmt.pix.bytesperline;

        if (dcaps & V4L2_CAP_STREAMING) {
            v4l2_requestbuffers req = {};
            req.count = 4;
            req.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
            req.memory = V4L2_MEMORY_MMAP;
            if (v4l2_xioctl(fd_, VIDIOC_REQBUFS, &req) == 0 && req.count >= 1) {
                bool ok = try_vec_resize_exact(bufs_, req.count);
                for (uint32_t i = 0; ok && i < req.count; i++) {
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
            size_t rsz = fmt.fmt.pix.sizeimage ? (size_t)fmt.fmt.pix.sizeimage : output_frame_bytes(FMT_RGB32, w_, h_);
            if (!rsz || !try_vec_resize_exact(read_scratch_, rsz)) { close(); return false; }
            use_read_ = true;
            return true;
        }
        close();
        return false;
    }

    bool grab_frame(std::vector<uint8_t> &out, int timeout_ms, uint64_t *ts_100ns)
    {
        if (!is_open()) return false;
        if (synthetic_) {
            if (!generate_synthetic_frame(out)) return false;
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
