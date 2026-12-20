/*
 * Overflow-safe 64-bit DIB row stride and image byte-size helpers.
 */
#ifndef TT_UTIL_DIB_H
#define TT_UTIL_DIB_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

/* DWORD-aligned DIB row stride: ((uint64_t)w * bpp + 31) / 32 * 4.
 * Returns false on invalid bpp or 64-bit arithmetic overflow. */
static inline bool tt_dib_stride(uint64_t w, uint32_t bpp, uint64_t *out_stride)
{
    if (!bpp || !out_stride) return false;
    if (w > (UINT64_MAX - 31u) / bpp) return false;
    *out_stride = ((w * (uint64_t)bpp + 31u) / 32u) * 4u;
    return true;
}

/* Overflow-safe stride * height byte count bounded by max_bytes (and SIZE_MAX). */
static inline bool tt_dib_bytes(uint64_t stride, uint64_t h, uint64_t *out_size, uint64_t max_bytes)
{
    if (!out_size) return false;
    if (max_bytes > (uint64_t)SIZE_MAX) max_bytes = (uint64_t)SIZE_MAX;
    if (stride > max_bytes) return false;
    if (h && stride > max_bytes / h) return false;
    *out_size = stride * h;
    return true;
}

/* Combined DWORD-aligned DIB row stride and total byte-size check. */
static inline bool tt_dib_size(uint64_t w, uint64_t h, uint32_t bpp,
                               uint64_t *out_stride, uint64_t *out_size,
                               uint64_t max_bytes)
{
    uint64_t stride = 0, total = 0;
    if (!tt_dib_stride(w, bpp, &stride)) return false;
    if (!tt_dib_bytes(stride, h, &total, max_bytes)) return false;
    if (out_stride) *out_stride = stride;
    if (out_size) *out_size = total;
    return true;
}

#endif
