/*
 * Memory of the program handed to code that reads whole SIMD vectors (FFmpeg's sws_scale reads up to 60 bytes
 * behind the last pixel): a buffer that ends right before an unmapped page would fault.
 */
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

/* one AVX-512 register, the widest load that starts inside the data; FFmpeg's AV_INPUT_BUFFER_PADDING_SIZE is the same */
static constexpr size_t TT_OVERREAD = 64;

/* `p` itself when TT_OVERREAD bytes behind its `n` bytes are on the last byte's page, else a padded copy in `keep` */
static inline const uint8_t *tt_overread_guard(const uint8_t *p, size_t n, std::vector<uint8_t> &keep)
{
    if (__builtin_expect((((uintptr_t)p + n - 1) & 4095) < 4096 - TT_OVERREAD, 1)) return p;
    keep.resize(n + TT_OVERREAD);
    if (n) memcpy(keep.data(), p, n);
    return keep.data();
}
