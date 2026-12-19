/*
 * Shared internal unaligned-safe little-endian and big-endian integer readers/writers.
 * Uses memcpy so arbitrary guest/wire pointer alignments are 100% UB-free.
 */
#ifndef TT_ENDIAN_H
#define TT_ENDIAN_H

#include <stdint.h>
#include <string.h>

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "src/util/endian.h assumes a little-endian host"
#endif

static inline uint16_t tt_rd16_le(const void *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static inline uint32_t tt_rd32_le(const void *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline uint64_t tt_rd64_le(const void *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static inline void tt_wr16_le(void *p, uint16_t v) { memcpy(p, &v, 2); }
static inline void tt_wr32_le(void *p, uint32_t v) { memcpy(p, &v, 4); }
static inline void tt_wr64_le(void *p, uint64_t v) { memcpy(p, &v, 8); }

static inline uint16_t tt_rd16_be(const void *p) { uint16_t v; memcpy(&v, p, 2); return __builtin_bswap16(v); }
static inline uint32_t tt_rd32_be(const void *p) { uint32_t v; memcpy(&v, p, 4); return __builtin_bswap32(v); }
static inline uint64_t tt_rd64_be(const void *p) { uint64_t v; memcpy(&v, p, 8); return __builtin_bswap64(v); }

static inline void tt_wr16_be(void *p, uint16_t v) { v = __builtin_bswap16(v); memcpy(p, &v, 2); }
static inline void tt_wr32_be(void *p, uint32_t v) { v = __builtin_bswap32(v); memcpy(p, &v, 4); }
static inline void tt_wr64_be(void *p, uint64_t v) { v = __builtin_bswap64(v); memcpy(p, &v, 8); }

#endif
