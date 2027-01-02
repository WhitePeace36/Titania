/*
 * ntdll_rtl_ext.cpp: ntdll user-mode RTL & kernel helper exports:
 *   - Compression: RtlGetCompressionWorkSpaceSize, RtlCompressBuffer, RtlDecompressBuffer, RtlDecompressFragment (LZNT1 + XPRESS + XPRESS_HUFF)
 *   - ALPC: AlpcGetHeaderSize, AlpcGetMessageAttribute, AlpcInitializeMessageAttribute
 *   - Handle tables: RtlInitializeHandleTable, RtlDestroyHandleTable, RtlAllocateHandle, RtlFreeHandle, RtlIsValidHandle, RtlIsValidIndexHandle
 *   - Registry helpers: RtlCheckRegistryKey, RtlCreateRegistryKey, RtlDeleteRegistryValue, RtlWriteRegistryValue,
 *                       RtlQueryRegistryValues, RtlQueryRegistryValuesEx, RtlpNt{Create,Open,MakeTemporary,EnumerateSub,QueryValue,SetValue}Key
 *   - Time & Timezones: RtlLocalTimeToSystemTime, RtlSystemTimeToLocalTime, RtlTimeToElapsedTimeFields,
 *                       RtlQueryTimeZoneInformation, RtlQueryDynamicTimeZoneInformation, RtlSetTimeZoneInformation
 *   - Extended Context: RtlCopyContext, RtlCopyExtendedContext, RtlGetExtendedContextLength{,2},
 *                       RtlInitializeExtendedContext{,2}, RtlLocateExtendedFeature{,2}, RtlLocateLegacyContext,
 *                       RtlGetExtendedFeaturesMask, RtlSetExtendedFeaturesMask
 *   - Wow64: RtlWow64EnableFsRedirection{,Ex}, RtlWow64GetCpuAreaInfo, RtlWow64GetCurrentCpuArea,
 *            RtlWow64GetCurrentMachine, RtlWow64IsWowGuestMachineSupported
 *   - Path & PE: RtlIsNameLegalDOS8Dot3, RtlDosSearchPath_U, RtlGetLongestNtPathLength, RtlAddressInSectionTable
 *   - Process / Thread / Misc: NtAlertMultipleThreadByThreadId, Rtl{Acquire,Release}PebLock, Rtl{Push,Pop,Get}Frame,
 *                              Rtl{Create,Free}UserStack, Rtl{Initialize,Retrieve,Reset}NtUserPfn,
 *                              Rtl{Get,Set}CurrentTransaction, RtlConvertDeviceFamilyInfoToString,
 *                              RtlQueryPackageIdentity, RtlGetNtProductType, RtlGetProductInfo, RtlGetNtGlobalFlags,
 *                              RtlAssert, RtlCopyMemoryNonTemporal, RtlNtStatusToDosErrorNoTeb, RtlIsEcCode, WinSqm*
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/rwlock.h"
#include "util/pe_view.h"
#include "util/win_id.h"
#include "util/unwind_undo.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "nt_internal.h"
#include "stack_room.h"
#include "nls.h"
#include "codepage.h"
#include "timezones.h"
#include "cab.h"
#include <algorithm>
#include <cpuid.h>
#include <new>
#include <sys/sysinfo.h>

#define TT_NOSP __attribute__((no_stack_protector))

/* Out-of-line WINAPI fault-safe probe & copy entry points for src/util/guest_copy.h & guest_probe.h
 * (keeps tt_peek_table entries in non-COMDAT .text and avoids BB0 XMM6-15 spills & stack canaries in WINAPI callers). */
static inline __attribute__((always_inline)) bool poke_copy_raw_impl(void *dst, const void *src, size_t n, size_t *done)
{
    size_t rem = n;
    int ok = 1;
    if (n)
        __asm__ volatile(
            "cld\n\t"
            "1: rep movsb\n\t"
            "movl $1, %0\n\t"
            "jmp 3f\n\t"
            "2: xorl %0, %0\n\t"
            "3:\n\t"
            ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long 2b - .\n.popsection\n"
            : "=&r"(ok), "+S"(src), "+D"(dst), "+c"(rem)
            :
            : "memory", "cc");
    if (done) *done = n - rem;
    return ok != 0;
}
extern "C" WINAPI __attribute__((no_stack_protector)) bool tt_poke_copy_raw_ms(void *dst, const void *src, size_t n, size_t *done)
{
    return poke_copy_raw_impl(dst, src, n, done);
}
extern "C" WINAPI __attribute__((no_stack_protector)) bool tt_poke_copy_ms(void *dst, const void *src, size_t n, size_t *done)
{
    if (!done && n > 4096u - ((uintptr_t)dst & 4095u) && !tt_mem_writable(dst, n)) return false;
    return poke_copy_raw_impl(dst, src, n, done);
}
extern "C" WINAPI __attribute__((no_stack_protector)) bool tt_poke_zero_ms(void *dst, size_t n, size_t *done)
{
    if (!done && n && !tt_mem_writable(dst, n)) return false;
    alignas(64) static const uint8_t zeros[4096] = {};
    size_t at = 0, part = 0;
    bool ok = true;
    for (; ok && at < n; at += part) ok = poke_copy_raw_impl((uint8_t *)dst + at, zeros, n - at < sizeof zeros ? n - at : sizeof zeros, &part);
    if (done) *done = at;
    return ok;
}
extern "C" WINAPI __attribute__((no_stack_protector)) bool tt_peek_copy_ms(void *dst, const void *src, size_t n, size_t *done)
{
    if (n) {
        *(volatile uint8_t *)dst = 0;
        *((volatile uint8_t *)dst + n - 1) = 0;
    }
    return poke_copy_raw_impl(dst, src, n, done);
}
extern "C" WINAPI __attribute__((noinline, cold, no_stack_protector)) bool tt_copy_guest_backwards_ms(void *dst, const void *src, size_t n)
{
    uint8_t tmp[4096];
    for (size_t rem = n; rem; ) {
        size_t c = rem < sizeof tmp ? rem : sizeof tmp;
        rem -= c;
        if (!tt_peek_copy_ms(tmp, (const uint8_t *)src + rem, c, nullptr) ||
            !poke_copy_raw_impl((uint8_t *)dst + rem, tmp, c, nullptr))
            return false;
    }
    return true;
}
WINAPI __attribute__((no_stack_protector)) bool tt_probe_peek_copy(void *dst, const void *src, size_t n) { return tt_peek_copy_ms(dst, src, n, nullptr); }
WINAPI __attribute__((no_stack_protector)) bool tt_probe_poke_copy(void *dst, const void *src, size_t n) { return tt_poke_copy_ms(dst, src, n, nullptr); }
static inline __attribute__((always_inline)) bool peek_iunk_slot(const void *p, size_t slot, void **fn_out)
{
    uintptr_t oa = (uintptr_t)p;
    if (!oa || oa + sizeof(void *) - 1u < oa) return false;
    void *vtbl = nullptr;
    if (!tt_probe_peek_copy(&vtbl, p, sizeof(void *)) || !vtbl) return false;
    uintptr_t va = (uintptr_t)vtbl;
    constexpr size_t vbytes = 3u * sizeof(void *);
    if (va + vbytes - 1u < va || !tt_mem_readable(vtbl, vbytes)) return false;
    void *fn = nullptr;
    if (!tt_probe_peek_copy(&fn, static_cast<const uint8_t *>(vtbl) + slot * sizeof(void *), sizeof(void *))) return false;
    if (!tt_code_callable(fn)) return false;
    *fn_out = fn;
    return true;
}
extern "C" WINAPI __attribute__((no_stack_protector)) void tt_com_release_safe_ms(void *p)
{
    void *rel = nullptr;
    if (!peek_iunk_slot(p, 2u, &rel)) return;
    tt::AppCall app;
    reinterpret_cast<ULONG (WINAPI *)(void *)>(rel)(p);
}
extern "C" WINAPI __attribute__((no_stack_protector)) bool tt_com_addref_safe_ms(void *p)
{
    void *ar = nullptr;
    if (!peek_iunk_slot(p, 1u, &ar)) return false;
    tt::AppCall app;
    reinterpret_cast<ULONG (WINAPI *)(void *)>(ar)(p);
    return true;
}
extern "C" WINAPI bool tt_can_alloc_hw_slow_ms(size_t bytes) noexcept
{
    struct sysinfo si;
    if (!sysinfo(&si) && si.mem_unit) {
        uint64_t units = 0, total_mem = 0;
        if (!__builtin_add_overflow((uint64_t)si.totalram, (uint64_t)si.totalswap, &units) &&
            !__builtin_mul_overflow(units, (uint64_t)si.mem_unit, &total_mem) &&
            total_mem && (uint64_t)bytes > total_mem)
            return false;
    }
    return true;
}
extern "C" WINAPI __attribute__((no_stack_protector)) bool tt_try_alloc_probe_ms(size_t bytes) noexcept
{
    if (bytes > (size_t)PTRDIFF_MAX) return false;
    if (bytes >= (16u << 20) && !tt_can_alloc_hw_slow_ms(bytes)) return false;
    void *p = malloc(bytes ? bytes : 1);
    __asm__ volatile("" : "+r"(p) :: "memory");
    if (!p) return false;
    free(p);
    return true;
}
extern "C" WINAPI __attribute__((no_stack_protector)) bool tt_try_buf_reserve_ms(char **p, size_t *cap, size_t need) noexcept
{
    if (need <= *cap) return true;
    if (need > (size_t)PTRDIFF_MAX || (need >= (16u << 20) && !tt_can_alloc_hw_slow_ms(need))) return false;
    size_t c = need;
    if (*cap && *cap <= SIZE_MAX - *cap / 2) {
        size_t grown = *cap + *cap / 2;
        if (grown > c && grown <= (size_t)PTRDIFF_MAX && (grown < (16u << 20) || tt_can_alloc_hw_slow_ms(grown))) c = grown;
    }
    char *q = (char *)realloc(*p, c);
    if (!q && c > need) q = (char *)realloc(*p, c = need);
    if (!q) return false;
    *p = q;
    *cap = c;
    return true;
}
WINAPI __attribute__((no_stack_protector)) bool tt_probe_out_ptr_ms(void **ppv)
{
    uintptr_t a = (uintptr_t)ppv;
    if (!a || a + sizeof(void *) - 1 < a) return false;
    return tt_poke<false>(ppv, (void *)nullptr);
}
WINAPI __attribute__((no_stack_protector)) bool tt_probe_read_guid_ms(const void *p, void *out)
{
    uintptr_t a = (uintptr_t)p;
    if (!a || a + 15u < a) return false;
    int64_t lo = 0, hi = 0;
    if (!tt_peek_i64((const void *)a, &lo) || !tt_peek_i64((const void *)(a + 8u), &hi)) return false;
    if (out) {
        memcpy(out, &lo, 8);
        memcpy((char *)out + 8, &hi, 8);
    }
    return true;
}
static __attribute__((noinline, no_stack_protector)) WINAPI bool tt_probe_com_iface_slots_ms(const void *vtbl, size_t min_slots)
{
    const uint8_t *base = static_cast<const uint8_t *>(vtbl);
    for (size_t i = 0; i < min_slots; i++) {
        void *fn = nullptr;
        if (!tt_peek_ptr(base + i * sizeof(void *), &fn)) return false;
        if (!tt_code_callable(fn)) return false;
    }
    return true;
}
WINAPI __attribute__((no_stack_protector)) bool tt_probe_com_iface_ms(const void *obj, size_t min_slots, bool check_slots_nonnull)
{
    uintptr_t oa = (uintptr_t)obj;
    if (!oa || oa + sizeof(void *) - 1 < oa) return false;
    void *vtbl = nullptr;
    if (!tt_peek_ptr(obj, &vtbl) || !vtbl) return false;
    size_t vbytes = 0;
    if (!tt::checked_mul(min_slots, sizeof(void *), &vbytes)) return false;
    if (!tt_mem_readable(vtbl, vbytes)) return false;
    if (check_slots_nonnull) return tt_probe_com_iface_slots_ms(vtbl, min_slots);
    return true;
}
#include <atomic>
#include <memory>
#include <map>
#include <string>
#include <vector>

BOOL tt_processor_feature(DWORD f);   /* kernel32_sysinfo.cpp */
namespace {

constexpr NTSTATUS ST_BUFFER_ALL_ZEROS        = (NTSTATUS)0x00000117;
constexpr NTSTATUS ST_SUCCESS                 = 0;
constexpr NTSTATUS ST_BUFFER_OVERFLOW         = (NTSTATUS)0x80000005;
constexpr NTSTATUS ST_NO_MORE_ENTRIES         = (NTSTATUS)0x8000001A;
constexpr NTSTATUS ST_UNSUCCESSFUL            = (NTSTATUS)0xC0000001;
constexpr NTSTATUS ST_NOT_IMPLEMENTED         = (NTSTATUS)0xC0000002;
constexpr NTSTATUS ST_ACCESS_VIOLATION        = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE          = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_CID             = (NTSTATUS)0xC000000B;
constexpr NTSTATUS ST_INVALID_PARAMETER       = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY               = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_ACCESS_DENIED           = (NTSTATUS)0xC0000022;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL        = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_OBJECT_NAME_NOT_FOUND   = (NTSTATUS)0xC0000034;
constexpr NTSTATUS ST_OBJECT_PATH_SYNTAX_BAD  = (NTSTATUS)0xC000003B;
constexpr NTSTATUS ST_DATA_OVERRUN            = (NTSTATUS)0xC000003C;
constexpr NTSTATUS ST_PRIVILEGE_NOT_HELD      = (NTSTATUS)0xC0000061;
constexpr NTSTATUS ST_NOT_SUPPORTED           = (NTSTATUS)0xC00000BB;
constexpr NTSTATUS ST_INVALID_USER_BUFFER     = (NTSTATUS)0xC00000E8;
constexpr NTSTATUS ST_NOT_FOUND               = (NTSTATUS)0xC0000225;
constexpr NTSTATUS ST_BAD_COMPRESSION_BUFFER  = (NTSTATUS)0xC0000242;
constexpr NTSTATUS ST_UNSUPPORTED_COMPRESSION = (NTSTATUS)0xC000025F;

#ifdef __x86_64__
constexpr size_t TEB_ACTIVE_FRAME_OFF = 0x17C0;
#else
constexpr size_t TEB_ACTIVE_FRAME_OFF = 0x0FB0;
#endif

struct STRING_ { USHORT Length, MaximumLength; TT_PAD64(pad) char *Buffer; };
struct OA_ { ULONG Length; TT_PAD64(p0) HANDLE RootDirectory; UNICODE_STRING *ObjectName; ULONG Attributes; TT_PAD64(p1) void *SD, *SQOS; };

#define LOOKUP_API(var, dll, name, ...) \
    static void *var##_slot; \
    using var##_fn_t = __VA_ARGS__; \
    var##_fn_t var = (var##_fn_t)tt_cached_builtin(&var##_slot, dll, #name)

/* ================================================================== LZNT1 & XPRESS compression */

constexpr USHORT COMP_FMT_MASK         = 0x00FF;
constexpr USHORT COMP_FMT_NONE         = 0x0000;
constexpr USHORT COMP_FMT_DEFAULT      = 0x0001;
constexpr USHORT COMP_FMT_LZNT1        = 0x0002;
constexpr USHORT COMP_FMT_XPRESS       = 0x0003;
constexpr USHORT COMP_FMT_XPRESS_HUFF  = 0x0004;

static ULONG lznt1_disp_bits(ULONG pos)
{
    ULONG bits = 4;
    while (bits < 12 && (1u << bits) < pos) bits++;
    return bits;
}

static ULONG lznt1_compress_chunk(const BYTE *src, ULONG src_len, BYTE *dst, ULONG dst_cap, bool max_effort)
{
    ULONG sp = 0, dp = 0;
    while (sp < src_len) {
        if (dp >= dst_cap) return ~0u;
        ULONG flag_pos = dp++;
        BYTE flags = 0;
        for (int bit = 0; bit < 8 && sp < src_len; bit++) {
            ULONG dbits = lznt1_disp_bits(sp);
            ULONG lbits = 16u - dbits;
            ULONG max_len = (1u << lbits) + 2u;
            ULONG max_disp = 1u << dbits;
            ULONG best_len = 0, best_disp = 0;
            if (sp > 0 && src_len - sp >= 3) {
                ULONG limit = sp < max_disp ? sp : max_disp;
                ULONG rem = src_len - sp;
                if (max_len > rem) max_len = rem;
                ULONG scan_limit = max_effort ? limit : (limit < 256u ? limit : 256u);
                for (ULONG d = 1; d <= scan_limit; d++) {
                    if (src[sp - d] == src[sp] && src[sp - d + 1] == src[sp + 1] && src[sp - d + 2] == src[sp + 2]) {
                        ULONG l = 3;
                        while (l < max_len && src[sp - d + l] == src[sp + l]) l++;
                        if (l > best_len) {
                            best_len = l;
                            best_disp = d;
                            if (l == max_len) break;
                        }
                    }
                }
            }
            if (best_len >= 3) {
                if (dp + 2 > dst_cap) return ~0u;
                WORD token = (WORD)(((best_disp - 1u) << lbits) | (best_len - 3u));
                dst[dp++] = (BYTE)(token & 0xFF);
                dst[dp++] = (BYTE)(token >> 8);
                flags |= (BYTE)(1u << bit);
                sp += best_len;
            } else {
                if (dp + 1 > dst_cap) return ~0u;
                dst[dp++] = src[sp++];
            }
        }
        dst[flag_pos] = flags;
    }
    return dp;
}

static NTSTATUS lznt1_compress(const BYTE *src, ULONG src_size, BYTE *dst, ULONG dst_size,
                               ULONG *final_size, bool max_effort)
{
    ULONG sp = 0, dp = 0;
    std::unique_ptr<BYTE[]> tmp;
    if (src_size) {
        tmp.reset(new (std::nothrow) BYTE[4096]);
        if (!tmp) return ST_NO_MEMORY;
    }
    while (sp < src_size) {
        ULONG block = (src_size - sp) > 4096u ? 4096u : (src_size - sp);
        ULONG comp_len = lznt1_compress_chunk(src + sp, block, tmp.get(), block, max_effort);
        if (comp_len != ~0u && comp_len < block) {
            if (dst_size - dp < 2u || dst_size - dp - 2u < comp_len) return ST_BUFFER_TOO_SMALL;
            WORD hdr = (WORD)(0xB000u | (comp_len - 1u));
            memcpy(dst + dp, &hdr, 2);
            memcpy(dst + dp + 2, tmp.get(), comp_len);
            dp += 2u + comp_len;
        } else {
            if (dst_size - dp < 2u || dst_size - dp - 2u < block) return ST_BUFFER_TOO_SMALL;
            WORD hdr = (WORD)(0x3000u | (block - 1u));
            memcpy(dst + dp, &hdr, 2);
            memcpy(dst + dp + 2, src + sp, block);
            dp += 2u + block;
        }
        sp += block;
    }
    if (final_size) *final_size = dp;
    return ST_SUCCESS;
}

/* strict: a chunk that does not fit the output is corrupt (RtlDecompressBuffer); fragments stop at the end */
static BYTE *lznt1_decompress_chunk(BYTE *dst, ULONG dst_size, const BYTE *src, ULONG src_size, bool strict)
{
    const BYTE *sc = src, *se = src + src_size;
    BYTE *dc = dst, *de = dst + dst_size;
    while (sc < se && dc < de) {
        WORD flags = (WORD)(0x8000u | *sc++);
        while ((flags & 0xFF00u) && sc < se) {
            if (flags & 1u) {
                if (sc + 2 > se) return nullptr;
                WORD code = 0;
                memcpy(&code, sc, 2);
                sc += 2;
                ULONG dbits = lznt1_disp_bits((ULONG)(dc - dst));
                ULONG lbits = 16u - dbits;
                ULONG clen = (code & ((1u << lbits) - 1u)) + 3u;
                ULONG cdisp = (code >> lbits) + 1u;
                if ((ULONG)(dc - dst) < cdisp) return nullptr;
                while (clen--) {
                    if (dc >= de) return strict ? nullptr : dc;
                    *dc = *(dc - cdisp);
                    dc++;
                }
            } else {
                if (dc >= de) return strict ? nullptr : dc;
                *dc++ = *sc++;
            }
            flags >>= 1;
        }
    }
    return strict && sc < se ? nullptr : dc;
}

static NTSTATUS lznt1_decompress(BYTE *dst, ULONG dst_size, const BYTE *src, ULONG src_size,
                                 ULONG offset, ULONG *final_size, bool is_fragment)
{
    const BYTE *sc = src, *se = src + src_size;
    BYTE *dc = dst, *de = dst + dst_size;
    if (src_size == 0) return ST_BAD_COMPRESSION_BUFFER;
    if (sc + 2 > se) return ST_BAD_COMPRESSION_BUFFER;

    while (offset >= 0x1000u && sc + 2 <= se) {
        WORD hdr = 0;
        memcpy(&hdr, sc, 2);
        sc += 2;
        if (!hdr) goto done;
        ULONG csz = (hdr & 0xFFFu) + 1u;
        if ((size_t)(se - sc) < csz) return ST_BAD_COMPRESSION_BUFFER;
        sc += csz;
        offset -= 0x1000u;
    }

    if (offset && sc + 2 <= se) {
        WORD hdr = 0;
        memcpy(&hdr, sc, 2);
        sc += 2;
        if (!hdr) goto done;
        ULONG csz = (hdr & 0xFFFu) + 1u;
        if ((size_t)(se - sc) < csz) return ST_BAD_COMPRESSION_BUFFER;
        if (is_fragment && !(hdr & 0x8000u) && csz != 0x1000u) return ST_BAD_COMPRESSION_BUFFER;
        if (dc >= de) goto done;
        if (hdr & 0x8000u) {
            std::unique_ptr<BYTE[]> tmp(new (std::nothrow) BYTE[4096]);
            if (!tmp) return ST_NO_MEMORY;
            BYTE *end = lznt1_decompress_chunk(tmp.get(), 4096, sc, csz, false);
            if (!end) return ST_BAD_COMPRESSION_BUFFER;
            ULONG got = (ULONG)(end - tmp.get());
            if (got >= offset) {
                ULONG cp = (got - offset) < (ULONG)(de - dc) ? (got - offset) : (ULONG)(de - dc);
                if (cp) { memcpy(dc, tmp.get() + offset, cp); dc += cp; }
            } else {
                ULONG z = (0x1000u - offset) < (ULONG)(de - dc) ? (0x1000u - offset) : (ULONG)(de - dc);
                if (z) { memset(dc, 0, z); dc += z; }
            }
        } else {
            if (csz >= offset) {
                ULONG cp = (csz - offset) < (ULONG)(de - dc) ? (csz - offset) : (ULONG)(de - dc);
                if (cp) { memcpy(dc, sc + offset, cp); dc += cp; }
            } else {
                ULONG z = (0x1000u - offset) < (ULONG)(de - dc) ? (0x1000u - offset) : (ULONG)(de - dc);
                if (z) { memset(dc, 0, z); dc += z; }
            }
        }
        sc += csz;
    }

    while (sc + 2 <= se) {
        WORD hdr = 0;
        memcpy(&hdr, sc, 2);
        sc += 2;
        /* Win11 26100: 0x0000 terminates the stream only after at least one chunk; as the first header it falls
         * through as a 1-byte stored chunk (so 2-byte {0,0} still fails with STATUS_BAD_COMPRESSION_BUFFER,
         * while {0,0,x,...} decodes 1 byte and stops). */
        if (!hdr && sc > src + 2) goto done;
        ULONG csz = (hdr & 0xFFFu) + 1u;
        if ((size_t)(se - sc) < csz) return ST_BAD_COMPRESSION_BUFFER;
        if (is_fragment && !(hdr & 0x8000u) && csz != 0x1000u) return ST_BAD_COMPRESSION_BUFFER;
        ULONG pad = ((ULONG)(dc - dst) + offset) & 0xFFFu;
        if (pad) {
            ULONG fill = 0x1000u - pad;
            ULONG rem = (ULONG)(de - dc);
            ULONG z = fill < rem ? fill : rem;
            if (z) { memset(dc, 0, z); dc += z; }
        }
        /* a compressed chunk that does not fit is corrupt; a stored one is cut at the end of the buffer and the
         * call succeeds with what fit (Win11 26100). A 0-byte output buffer succeeds once chunk framing is valid. */
        if (dc >= de) {
            if (!is_fragment && dst_size > 0 && (hdr & 0x8000u)) return ST_BAD_COMPRESSION_BUFFER;
            goto done;
        }
        if (hdr & 0x8000u) {
            dc = lznt1_decompress_chunk(dc, (ULONG)(de - dc), sc, csz, !is_fragment);
            if (!dc) return ST_BAD_COMPRESSION_BUFFER;
        } else {
            ULONG cp = csz < (ULONG)(de - dc) ? csz : (ULONG)(de - dc);
            memcpy(dc, sc, cp);
            dc += cp;
            /* A stored chunk shorter than 4 KiB is the final chunk; ignore trailing bytes (Win11 26100). */
            if (cp < csz || csz < 0x1000u) goto done;
        }
        sc += csz;
    }
done:
    if (final_size) *final_size = (ULONG)(dc - dst);
    return ST_SUCCESS;
}

/* ================================================================== ALPC */

struct ALPC_MESSAGE_ATTRIBUTES_ { ULONG AllocatedAttributes; ULONG ValidAttributes; };
struct ALPC_SECURITY_ATTR_       { ULONG Flags; TT_PAD64(p0) void *QoS; HANDLE ContextHandle; };
struct ALPC_VIEW_ATTR_           { ULONG Flags; TT_PAD64(p0) HANDLE SectionHandle; void *ViewBase; SIZE_T ViewSize; };
struct ALPC_CONTEXT_ATTR_        { void *PortContext; void *MessageContext; ULONG Sequence; ULONG MessageId; ULONG CallbackId; TT_PAD64(p0) };
struct ALPC_HANDLE_ATTR_         { ULONG Flags; TT_PAD64(p0) HANDLE Handle; ULONG ObjectType; ULONG DesiredAccess; };
struct ALPC_TOKEN_ATTR_          { alignas(8) ULONGLONG TokenId; alignas(8) ULONGLONG AuthenticationId; alignas(8) ULONGLONG ModifiedId; };
struct ALPC_DIRECT_ATTR_         { HANDLE Event; };
struct ALPC_WORK_ON_BEHALF_ATTR_ { alignas(8) ULONGLONG Ticket; };
static_assert(sizeof(ALPC_MESSAGE_ATTRIBUTES_) == 8, "ALPC_MESSAGE_ATTRIBUTES ABI");
static_assert(sizeof(ALPC_SECURITY_ATTR_) == (TT_64 ? 24 : 12), "ALPC_SECURITY_ATTR ABI");
static_assert(sizeof(ALPC_VIEW_ATTR_) == (TT_64 ? 32 : 16), "ALPC_VIEW_ATTR ABI");
static_assert(sizeof(ALPC_CONTEXT_ATTR_) == (TT_64 ? 32 : 20), "ALPC_CONTEXT_ATTR ABI");
static_assert(sizeof(ALPC_HANDLE_ATTR_) == (TT_64 ? 24 : 16), "ALPC_HANDLE_ATTR ABI");
static_assert(sizeof(ALPC_TOKEN_ATTR_) == 24, "ALPC_TOKEN_ATTR ABI");
static_assert(sizeof(ALPC_DIRECT_ATTR_) == (TT_64 ? 8 : 4), "ALPC_DIRECT_ATTR ABI");
static_assert(sizeof(ALPC_WORK_ON_BEHALF_ATTR_) == 8, "ALPC_WORK_ON_BEHALF_ATTR ABI");

constexpr ULONG ALPC_MSG_SEC_ATTR   = 0x80000000u;
constexpr ULONG ALPC_MSG_VIEW_ATTR  = 0x40000000u;
constexpr ULONG ALPC_MSG_CTX_ATTR   = 0x20000000u;
constexpr ULONG ALPC_MSG_HDL_ATTR   = 0x10000000u;
constexpr ULONG ALPC_MSG_TOK_ATTR   = 0x08000000u;
constexpr ULONG ALPC_MSG_DIR_ATTR   = 0x04000000u;
constexpr ULONG ALPC_MSG_WOB_ATTR   = 0x02000000u;
constexpr ULONG ALPC_MSG_ALL_ATTRS  = 0xFE000000u;

/* ================================================================== Handle Table */

struct RTL_HANDLE_ { RTL_HANDLE_ *Next; };
struct RTL_HANDLE_TABLE_ {
    ULONG MaxHandleCount;
    ULONG HandleSize;
    ULONG Unused[2];
    void *NextFree;
    void *FirstHandle;
    void *ReservedMemory;
    void *MaxHandle;
};
static_assert(sizeof(RTL_HANDLE_TABLE_) == (TT_64 ? 48 : 32), "RTL_HANDLE_TABLE ABI");

/* ================================================================== Extended Context */

struct CONTEXT_CHUNK_ { LONG Offset; ULONG Length; };
struct CONTEXT_EX_ {
    CONTEXT_CHUNK_ All;
    CONTEXT_CHUNK_ Legacy;
    CONTEXT_CHUNK_ XState;
#ifdef __x86_64__
    alignas(8) ULONG64 align;
#endif
};
static_assert(sizeof(CONTEXT_EX_) == (TT_64 ? 32 : 24), "CONTEXT_EX ABI");
struct XSTATE_FEATURE_ { ULONG Offset; ULONG Size; };
struct XSTATE_CONFIGURATION_ {
    alignas(8) ULONG64 EnabledFeatures;
    alignas(8) ULONG64 EnabledVolatileFeatures;
    ULONG Size;
    ULONG ControlFlags;
    XSTATE_FEATURE_ Features[64];
    alignas(8) ULONG64 EnabledSupervisorFeatures;
    alignas(8) ULONG64 AlignedFeatures;
    ULONG AllFeatureSize;
    ULONG AllFeatures[64];
    alignas(8) ULONG64 EnabledUserVisibleSupervisorFeatures;
};
static_assert(offsetof(XSTATE_CONFIGURATION_, EnabledUserVisibleSupervisorFeatures) == 816, "XSTATE_CONFIGURATION.EnabledUserVisibleSupervisorFeatures offset");
static_assert(sizeof(XSTATE_CONFIGURATION_) == 824, "XSTATE_CONFIGURATION ABI");
struct XSAVE_AREA_HEADER_ {
    alignas(8) ULONG64 Mask;
    alignas(8) ULONG64 CompactionMask;
    alignas(8) ULONG64 Reserved[6];
};
static_assert(sizeof(XSAVE_AREA_HEADER_) == 64, "XSAVE_AREA_HEADER ABI");

enum { TT_XS_AVX512 = 4, TT_XS_XGETBV1 = 8 };
struct host_xstate_info {
    uint32_t off[8];    /* standard XSAVE offsets from CPUID 0xD.n EBX (n = 2, 5, 6, 7) */
    uint32_t sz[8];     /* component sizes from CPUID 0xD.n EAX (n = 2, 5, 6, 7) */
    uint64_t aligned;   /* bit i set if CPUID 0xD.i ECX bit 1 is set (64-byte aligned in compacted XSAVE) */
    uint64_t mask;      /* extended bits beyond x87/SSE: 0, 0x4, 0x64 (i386 AVX-512), or 0xE4 (x64 AVX-512) */
    uint32_t std_xs;    /* standard XSTATE length after 512B FXSAVE */
    uint32_t cmp_xs;    /* compacted XSTATE length after 512B FXSAVE */
};
static host_xstate_info g_xs_host;

static WINAPI ULONG xstate_feature_offset(const XSTATE_CONFIGURATION_ *cfg, ULONG64 comp_mask, ULONG feature_id)
{
    if (feature_id < 2 || feature_id >= 64) return 0xFFFFFFFFu;
    if (comp_mask & (1ull << 63)) {
        if (!(comp_mask & (1ull << feature_id))) return 0xFFFFFFFFu;
        uint64_t off = sizeof(XSAVE_AREA_HEADER_);
        for (ULONG j = 2; j < feature_id; j++) {
            if (comp_mask & (1ull << j)) {
                if (cfg->AlignedFeatures & (1ull << j)) off = (off + 63ull) & ~63ull;
                ULONG fsz = cfg->AllFeatures[j] ? cfg->AllFeatures[j] : cfg->Features[j].Size;
                off += fsz;
                if (off > 0x7FFFFFFFull) return 0xFFFFFFFFu;
            }
        }
        if (cfg->AlignedFeatures & (1ull << feature_id)) off = (off + 63ull) & ~63ull;
        return off > 0x7FFFFFFFull ? 0xFFFFFFFFu : (ULONG)off;
    }
    if (cfg->Features[feature_id].Offset < 512u) return 0xFFFFFFFFu;
    return cfg->Features[feature_id].Offset - 512u;
}

static XSTATE_CONFIGURATION_ g_default_xstate_cfg;
static uint8_t g_default_xstate_ready;
static pthread_once_t g_default_xstate_once = PTHREAD_ONCE_INIT;

static void init_default_xstate_config_once(void)
{
    uint8_t fl = tt_xstate_flags();
    XSTATE_CONFIGURATION_ c = {};
    c.EnabledFeatures = 0x3ull | ((fl & TT_XS_AVX) ? g_xs_host.mask : 0ull);
    c.EnabledVolatileFeatures = c.EnabledFeatures;
    c.Features[0] = { 0, 160 };
    c.Features[1] = { 160, 256 };
    c.Features[2] = { 576, 256 };
    c.AllFeatures[0] = 160; c.AllFeatures[1] = 256; c.AllFeatures[2] = 256;
    if (fl & TT_XS_AVX512) {
        for (unsigned i : { 5u, 6u, 7u }) {
            if (!(g_xs_host.mask & (1ull << i))) continue;
            c.Features[i] = { g_xs_host.off[i], g_xs_host.sz[i] };
            c.AllFeatures[i] = g_xs_host.sz[i];
        }
        c.AlignedFeatures = g_xs_host.aligned;
    }
    unsigned a = 0, b = 0, cx = 0, d = 0;
    if (__get_cpuid_count(0xd, 1, &a, &b, &cx, &d)) c.ControlFlags = (a & 1) | (a & 2);   /* OptimizedSave (XSAVEOPT), CompactionEnabled (XSAVEC) */
    c.Size = 512u + ((fl & TT_XS_AVX) ? ((fl & TT_XS_COMPACT) ? g_xs_host.cmp_xs : g_xs_host.std_xs) : (64u + 256u));
    c.AllFeatureSize = c.Size;
    g_default_xstate_cfg = c;
    __atomic_store_n(&g_default_xstate_ready, 1, __ATOMIC_RELEASE);
}

static WINAPI __attribute__((noinline, cold)) const XSTATE_CONFIGURATION_ *default_xstate_config_slow(void)
{
    pthread_once(&g_default_xstate_once, init_default_xstate_config_once);
    return &g_default_xstate_cfg;
}

static WINAPI __attribute__((noinline)) const XSTATE_CONFIGURATION_ *default_xstate_config(void)
{
    if (__builtin_expect(__atomic_load_n(&g_default_xstate_ready, __ATOMIC_ACQUIRE) != 0, 1))
        return &g_default_xstate_cfg;
    return default_xstate_config_slow();
}

static WINAPI ULONG xstate_total_size(const XSTATE_CONFIGURATION_ *cfg, ULONG64 mask)
{
    ULONG sz = (ULONG)sizeof(XSAVE_AREA_HEADER_);
    mask &= cfg->EnabledFeatures & ~3ull;
    if (cfg->ControlFlags & 2u) {
        for (int i = 2; i < 64; i++) {
            if (mask & (1ull << i)) {
                if (cfg->AlignedFeatures & (1ull << i)) sz = (sz + 63u) & ~63u;
                ULONG fsz = cfg->AllFeatures[i] ? cfg->AllFeatures[i] : cfg->Features[i].Size;
                sz += fsz;
            }
        }
        return sz;
    }
    for (int i = 2; i < 64; i++) {
        if (mask & (1ull << i)) {
            if (cfg->Features[i].Offset >= 512) {
                ULONG end = (cfg->Features[i].Offset - 512u) + cfg->Features[i].Size;
                if (end > sz) sz = end;
            }
        }
    }
    return sz;
}

/* ================================================================== Registry helpers */

struct RTL_QUERY_REGISTRY_TABLE_ {
    NTSTATUS (WINAPI *QueryRoutine)(const WCHAR *name, ULONG type, void *data, ULONG len, void *ctx, void *entry_ctx);
    ULONG Flags;
    TT_PAD64(p0)
    const WCHAR *Name;
    void *EntryContext;
    ULONG DefaultType;
    TT_PAD64(p1)
    void *DefaultData;
    ULONG DefaultLength;
    TT_PAD64(p2)
};

constexpr ULONG RTL_REG_ABSOLUTE    = 0;
constexpr ULONG RTL_REG_SERVICES    = 1;
constexpr ULONG RTL_REG_CONTROL     = 2;
constexpr ULONG RTL_REG_WINDOWS_NT  = 3;
constexpr ULONG RTL_REG_DEVICEMAP   = 4;
constexpr ULONG RTL_REG_USER        = 5;
constexpr ULONG RTL_REG_HANDLE      = 0x40000000u;
constexpr ULONG RTL_REG_OPTIONAL    = 0x80000000u;

constexpr ULONG RTL_QREG_SUBKEY     = 0x00000001u;
constexpr ULONG RTL_QREG_TOPKEY     = 0x00000002u;
constexpr ULONG RTL_QREG_REQUIRED   = 0x00000004u;
constexpr ULONG RTL_QREG_NOVALUE    = 0x00000008u;
constexpr ULONG RTL_QREG_NOEXPAND   = 0x00000010u;
constexpr ULONG RTL_QREG_DIRECT     = 0x00000020u;
constexpr ULONG RTL_QREG_DELETE     = 0x00000040u;

static bool probe_guest_wstr(const WCHAR *s, std::u16string &out, NTSTATUS *pst)
{
    tt_probe_str_status st = tt_peek_cstr_u16(s, out, SIZE_MAX, true);
    if (st == TT_PROBE_STR_OK) return true;
    if (pst) *pst = (st == TT_PROBE_STR_OOM) ? ST_NO_MEMORY : ST_ACCESS_VIOLATION;
    return false;
}

static NTSTATUS build_reg_path_snap(ULONG rel, const std::u16string *path_snap, std::u16string &out)
{
    const char16_t *base = nullptr;
    switch (rel & 0xFFu) {
    case RTL_REG_ABSOLUTE:   base = u""; break;
    case RTL_REG_SERVICES:   base = u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\"; break;
    case RTL_REG_CONTROL:    base = u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\"; break;
    case RTL_REG_WINDOWS_NT: base = u"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\"; break;
    case RTL_REG_DEVICEMAP:  base = u"\\Registry\\Machine\\Hardware\\DeviceMap\\"; break;
    case RTL_REG_USER:       base = u""; break;
    default: return ST_INVALID_PARAMETER;
    }
    out = base;
    if (path_snap) {
        size_t base_len = out.size(), total = 0;
        if (!tt::checked_add(base_len, path_snap->size(), &total)) return ST_INVALID_PARAMETER;
        if (!tt::try_str_reserve(out, total)) return ST_NO_MEMORY;
        out.append(*path_snap);
        if ((rel & 0xFFu) == RTL_REG_USER && !out.empty() && out[0] == u'\\')
            out.erase(0, 1);
    }
    if (out.size() > 32767) return ST_INVALID_PARAMETER;
    return ST_SUCCESS;
}

static inline UNICODE_STRING make_ustr(USHORT len, USHORT maxlen, WCHAR *buf)
{
    UNICODE_STRING u = {};
    u.Length = len; u.MaximumLength = maxlen; u.Buffer = buf;
    return u;
}

static NTSTATUS open_reg_rel_snap(ULONG rel, const std::u16string *path_snap, HANDLE *out_handle, bool create, DWORD access)
{
    std::u16string full;
    NTSTATUS st = build_reg_path_snap(rel, path_snap, full);
    if (st) return st;
    UNICODE_STRING us = {};
    us.Length = us.MaximumLength = (USHORT)(full.size() * 2);
    us.Buffer = (WCHAR *)full.c_str();
    OA_ oa = {};
    oa.Length = sizeof(OA_);
    if ((rel & 0xFFu) == RTL_REG_USER)
        oa.RootDirectory = (HANDLE)(ULONG_PTR)0x80000001u; /* HKEY_CURRENT_USER */
    oa.ObjectName = &us;
    oa.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
    if (create)
        return tt_nt_create_key_internal(out_handle, access, &oa, 0, nullptr, 0, nullptr, false, false);
    return tt_nt_open_key_ex_internal(out_handle, access, &oa, 0, false);
}

static NTSTATUS open_reg_rel(ULONG rel, const WCHAR *path, HANDLE *out_handle, bool create, DWORD access)
{
    std::u16string p;
    if (path) {
        NTSTATUS pst = ST_SUCCESS;
        if (!probe_guest_wstr(path, p, &pst)) return pst;
    }
    return open_reg_rel_snap(rel, path ? &p : nullptr, out_handle, create, access);
}

/* ================================================================== Misc state */

static __thread HANDLE g_current_tx = nullptr;

struct NTUSER_PFN_TABLES_ {
    uint64_t procsA[24] = {};     /* 0xC0 bytes each (>0x80 && <0x100), consecutive A/W/workers tables */
    uint64_t procsW[24] = {};
    uint64_t workers[24] = {};
};
struct NTUSER_PFN_STATE_ {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    bool initialized = true;
    NTUSER_PFN_TABLES_ *tables = nullptr;
};
static NTUSER_PFN_STATE_ g_ntuser_pfn;

static NTUSER_PFN_TABLES_ *ensure_ntuser_pfn_tables(void)
{
    NTUSER_PFN_TABLES_ *t = __atomic_load_n(&g_ntuser_pfn.tables, __ATOMIC_ACQUIRE);
    if (t) return t;
    NTUSER_PFN_TABLES_ *fresh = (NTUSER_PFN_TABLES_ *)tt_heap_alloc(sizeof(NTUSER_PFN_TABLES_), true);
    if (!fresh) return nullptr;
    pthread_mutex_lock(&g_ntuser_pfn.lock);
    if (!g_ntuser_pfn.tables) {
        __atomic_store_n(&g_ntuser_pfn.tables, fresh, __ATOMIC_RELEASE);
        t = fresh;
        fresh = nullptr;
    } else {
        t = g_ntuser_pfn.tables;
    }
    pthread_mutex_unlock(&g_ntuser_pfn.lock);
    if (fresh) tt_heap_free(fresh);
    return t;
}

/* WinSqm session tracking */
struct SQM_STATE_ {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    ULONG next_id = 1;
    std::map<ULONG, std::map<DWORD, DWORD>> sessions;
};
static SQM_STATE_ g_sqm;

/* ================================================================== Time helpers */

struct TIME_FIELDS_ { SHORT Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday; };

static WINAPI __attribute__((noinline, cold)) LONGLONG get_tz_bias_100ns_fallback(void)
{
    LOOKUP_API(gtz, "kernel32", GetTimeZoneInformation, DWORD (WINAPI *)(void *));
    if (!gtz) return 0;
    BYTE tzi[172] = {};
    DWORD mode = gtz(tzi);
    LONG bias = 0, std_bias = 0, dst_bias = 0;
    memcpy(&bias, tzi + 0, 4);
    memcpy(&std_bias, tzi + 84, 4);
    memcpy(&dst_bias, tzi + 168, 4);
    LONG total_min = bias + (mode == 2 ? dst_bias : (mode == 1 ? std_bias : 0));
    return (LONGLONG)total_min * 60LL * 10000000LL;
}
static inline __attribute__((always_inline)) LONGLONG get_tz_bias_100ns(void)
{
    if (__builtin_expect(!__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE), 0))
        return get_tz_bias_100ns_fallback();
    return (LONGLONG)tt_ksystem_time((const volatile uint32_t *)(uintptr_t)0x7FFE0020);
}

} // namespace

/* ================================================================== Compression exports */

/* Format (low byte) and engine (high byte) as Windows validates them: 0/1 are invalid, unknown formats
 * unsupported, and only the standard (0) and maximum (0x100) engines exist. */
static NTSTATUS check_comp_format(USHORT format, bool engine)
{
    USHORT fmt = format & COMP_FMT_MASK;
    if (fmt == COMP_FMT_NONE || fmt == COMP_FMT_DEFAULT) return ST_INVALID_PARAMETER;
    if (fmt != COMP_FMT_LZNT1 && fmt != COMP_FMT_XPRESS && fmt != COMP_FMT_XPRESS_HUFF) return ST_UNSUPPORTED_COMPRESSION;
    if (engine && (format & ~(COMP_FMT_MASK | 0x0100u))) return ST_NOT_SUPPORTED;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlGetCompressionWorkSpaceSize(USHORT format, ULONG *compress_ws, ULONG *decompress_ws)
{
    NTSTATUS st = ST_SUCCESS;
    USHORT fmt = format & COMP_FMT_MASK;
    /* Windows 26100 also sizes format 5 (an undocumented engine); its codec is not implemented, so the
     * buffer calls below still report STATUS_UNSUPPORTED_COMPRESSION for it. */
    NTSTATUS fst = fmt == 5 ? (format & ~(COMP_FMT_MASK | 0x0100u) ? ST_NOT_SUPPORTED : ST_SUCCESS) : check_comp_format(format, true);
    if (fst) return fst;
    /* Windows 11 26100's sizes, which follow its coders' pointer-sized state (i386 differs; the maximum LZNT1 engine
     * is the odd small one). Titania's coders keep their state on the heap: callers just allocate these. Rows: LZNT1,
     * XPRESS, XPRESS_HUFF, format 5; columns: compress, decompress. */
#if TT_64
    static constexpr ULONG ws[4][2] = { { 65568, 4096 }, { 61223, 0 }, { 166495, 5161 }, { 33629472, 38488 } };
#else
    static constexpr ULONG ws[4][2] = { { 32784, 4096 }, { 30611, 0 }, { 123575, 5157 }, { 33594776, 37972 } };
#endif
    ULONG cws = ws[fmt - COMP_FMT_LZNT1][0], dws = ws[fmt - COMP_FMT_LZNT1][1];
    if (fmt == COMP_FMT_LZNT1 && (format & 0x0100u)) cws = 4 * sizeof(void *);
    if (compress_ws && !tt_probe_write_val(compress_ws, cws, &st)) return st;
    if (decompress_ws && !tt_probe_write_val(decompress_ws, dws, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlCompressBuffer(USHORT format, BYTE *uncompressed, ULONG uncompressed_size,
    BYTE *compressed, ULONG compressed_size, ULONG chunk_size, ULONG *final_size, void *workspace)
{
    (void)chunk_size;
    (void)workspace;
    NTSTATUS st = check_comp_format(format, true);
    if (st) return st;
    USHORT fmt = format & COMP_FMT_MASK;
    bool max_effort = (format & 0x0100u) != 0;
    if (uncompressed_size && (!uncompressed || !tt_probe_read_range(uncompressed, uncompressed_size, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (compressed_size && (!compressed || !tt_probe_write_range(compressed, compressed_size, &st))) return st ? st : ST_ACCESS_VIOLATION;
    ULONG out_len = 0;
    NTSTATUS ret = ST_SUCCESS;
    if (fmt == COMP_FMT_LZNT1) {
        ret = lznt1_compress(uncompressed, uncompressed_size, compressed, compressed_size, &out_len, max_effort);
        /* LZNT1 tells NTFS a buffer of zeros (including 0-byte input) with STATUS_BUFFER_ALL_ZEROS */
        if (ret == ST_SUCCESS && (!uncompressed_size || std::all_of(uncompressed, uncompressed + uncompressed_size, [](BYTE b) { return b == 0; }))) ret = ST_BUFFER_ALL_ZEROS;
    } else {
        if (fmt == COMP_FMT_XPRESS && uncompressed_size < 2) return ST_BUFFER_TOO_SMALL;
        std::vector<uint8_t> out;
        if (!tt_xca_compress(fmt, uncompressed, uncompressed_size, max_effort, out)) return ST_NO_MEMORY;
        if (out.size() > compressed_size) return ST_BUFFER_TOO_SMALL;
        if (!out.empty() && !tt_poke_copy(compressed, out.data(), out.size())) return ST_ACCESS_VIOLATION;
        out_len = (ULONG)out.size();
    }
    if (final_size && !tt_probe_write_val(final_size, out_len, &st)) return st;
    return ret;
}

static NTSTATUS decompress_impl(USHORT format, BYTE *uncompressed, ULONG uncompressed_size,
    BYTE *compressed, ULONG compressed_size, ULONG offset, ULONG *final_size, bool is_fragment)
{
    NTSTATUS st = check_comp_format(format, false);
    if (st) return st;
    USHORT fmt = format & COMP_FMT_MASK;
    if (compressed_size && (!compressed || !tt_probe_read_range(compressed, compressed_size, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (uncompressed_size && (!uncompressed || !tt_probe_write_range(uncompressed, uncompressed_size, &st))) return st ? st : ST_ACCESS_VIOLATION;
    ULONG out_len = 0;
    NTSTATUS ret = ST_SUCCESS;
    if (fmt == COMP_FMT_LZNT1) {
        ret = lznt1_decompress(uncompressed, uncompressed_size, compressed, compressed_size, offset, &out_len, is_fragment);
    } else {
        /* (no fragments: RtlDecompressFragment takes LZNT1 only) a buffer must fit completely */
        size_t n = 0;
        tt_xca_result r = tt_xca_decompress(fmt, compressed, compressed_size, uncompressed, uncompressed_size, &n);
        if (r != TT_XCA_OK) return ST_BAD_COMPRESSION_BUFFER;
        out_len = (ULONG)n;
        /* Win11 XPRESS_HUFF RtlDecompressBufferEx requires exact UncompressedBufferSize match */
        if (fmt == COMP_FMT_XPRESS_HUFF && out_len != uncompressed_size) return ST_BAD_COMPRESSION_BUFFER;
    }
    if (ret == ST_SUCCESS && final_size && !tt_probe_write_val(final_size, out_len, &st)) return st;
    return ret;
}

static WINAPI NTSTATUS tt_RtlDecompressFragment(USHORT format, BYTE *uncompressed, ULONG uncompressed_size,
    BYTE *compressed, ULONG compressed_size, ULONG offset, ULONG *final_size, void *workspace)
{
    (void)workspace;
    /* only LZNT1 has a fragment decoder; XPRESS and XPRESS_HUFF are unsupported here (Windows 11 26100) */
    if (NTSTATUS st = check_comp_format(format, false)) return st;
    if ((format & COMP_FMT_MASK) != COMP_FMT_LZNT1) return ST_UNSUPPORTED_COMPRESSION;
    return decompress_impl(format, uncompressed, uncompressed_size, compressed, compressed_size, offset, final_size, true);
}

static WINAPI NTSTATUS tt_RtlDecompressBuffer(USHORT format, BYTE *uncompressed, ULONG uncompressed_size,
    BYTE *compressed, ULONG compressed_size, ULONG *final_size)
{
    /* XPRESS_HUFF needs the workspace only RtlDecompressBufferEx takes */
    if ((format & COMP_FMT_MASK) == COMP_FMT_XPRESS_HUFF) return ST_INVALID_USER_BUFFER;
    return decompress_impl(format, uncompressed, uncompressed_size, compressed, compressed_size, 0, final_size, false);
}

static WINAPI NTSTATUS tt_RtlDecompressBufferEx(USHORT format, BYTE *uncompressed, ULONG uncompressed_size,
    BYTE *compressed, ULONG compressed_size, ULONG *final_size, void *workspace)
{
    if ((format & COMP_FMT_MASK) == COMP_FMT_XPRESS_HUFF && !workspace) return ST_INVALID_USER_BUFFER;
    return decompress_impl(format, uncompressed, uncompressed_size, compressed, compressed_size, 0, final_size, false);
}

/* ================================================================== ALPC exports */

static WINAPI SIZE_T tt_AlpcGetHeaderSize(ULONG flags)
{
    static const struct { ULONG attr; SIZE_T sz; } tab[] = {
        { ALPC_MSG_SEC_ATTR,  sizeof(ALPC_SECURITY_ATTR_) },
        { ALPC_MSG_VIEW_ATTR, sizeof(ALPC_VIEW_ATTR_) },
        { ALPC_MSG_CTX_ATTR,  sizeof(ALPC_CONTEXT_ATTR_) },
        { ALPC_MSG_HDL_ATTR,  sizeof(ALPC_HANDLE_ATTR_) },
        { ALPC_MSG_TOK_ATTR,  sizeof(ALPC_TOKEN_ATTR_) },
        { ALPC_MSG_DIR_ATTR,  sizeof(ALPC_DIRECT_ATTR_) },
        { ALPC_MSG_WOB_ATTR,  sizeof(ALPC_WORK_ON_BEHALF_ATTR_) },
    };
    SIZE_T sz = sizeof(ALPC_MESSAGE_ATTRIBUTES_);
    for (const auto &e : tab) if (flags & e.attr) sz += e.sz;
    return sz;
}

static WINAPI TT_NOSP void *tt_AlpcGetMessageAttribute(ALPC_MESSAGE_ATTRIBUTES_ *attrs, ULONG flag)
{
    NTSTATUS st = ST_SUCCESS;
    if (!attrs || !flag || (flag & (flag - 1u))) return nullptr;
    ALPC_MESSAGE_ATTRIBUTES_ a = {};
    if (!tt_probe_read_val(attrs, &a, &st)) return nullptr;
    if ((flag & a.AllocatedAttributes & ALPC_MSG_ALL_ATTRS) != flag) return nullptr;
    SIZE_T off = tt_AlpcGetHeaderSize(a.AllocatedAttributes & ~(flag | (flag - 1u)));
    return (BYTE *)attrs + off;
}

static WINAPI TT_NOSP NTSTATUS tt_AlpcInitializeMessageAttribute(ULONG flags, ALPC_MESSAGE_ATTRIBUTES_ *buf,
    SIZE_T buf_size, SIZE_T *req_size)
{
    NTSTATUS st = ST_SUCCESS;
    if (!req_size) return ST_INVALID_PARAMETER;
    SIZE_T need = tt_AlpcGetHeaderSize(flags);
    if (!tt_probe_write_val(req_size, need, &st)) return st;
    if (buf_size < need) return ST_BUFFER_TOO_SMALL;
    if (buf) {
        if (!tt_probe_write_range(buf, sizeof(ALPC_MESSAGE_ATTRIBUTES_), &st)) return st;
        ALPC_MESSAGE_ATTRIBUTES_ hdr = { flags, 0 };
        if (!tt_poke_copy(buf, &hdr, sizeof(hdr))) return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

/* ================================================================== Handle Table exports */

static WINAPI TT_NOSP void tt_RtlInitializeHandleTable(ULONG max_count, ULONG handle_size, RTL_HANDLE_TABLE_ *tab)
{
    NTSTATUS st = ST_SUCCESS;
    if (!tab || !tt_probe_write_range(tab, sizeof(RTL_HANDLE_TABLE_), &st)) return;
    RTL_HANDLE_TABLE_ init = {};
    init.MaxHandleCount = max_count;
    init.HandleSize = handle_size;
    (void)tt_poke_copy(tab, &init, sizeof(init));
}

static WINAPI NTSTATUS tt_RtlDestroyHandleTable(RTL_HANDLE_TABLE_ *tab)
{
    NTSTATUS st = ST_SUCCESS;
    if (!tab || !tt_probe_write_range(tab, sizeof(RTL_HANDLE_TABLE_), &st)) return st ? st : ST_INVALID_PARAMETER;
    RTL_HANDLE_TABLE_ t = {};
    if (!tt_peek_copy(&t, tab, sizeof(t))) return ST_ACCESS_VIOLATION;
    if (!t.FirstHandle) return ST_SUCCESS;
    void *base = t.FirstHandle;
    SIZE_T sz = 0;
    NTSTATUS ret = tt_nt_free_virtual_memory_internal((HANDLE)(LONG_PTR)-1, &base, &sz, 0x8000 /* MEM_RELEASE */);
    t.FirstHandle = t.ReservedMemory = t.MaxHandle = t.NextFree = nullptr;
    if (!tt_poke_copy(tab, &t, sizeof(t))) return ST_ACCESS_VIOLATION;
    return ret;
}

static WINAPI RTL_HANDLE_ *tt_RtlAllocateHandle(RTL_HANDLE_TABLE_ *tab, ULONG *index)
{
    NTSTATUS st = ST_SUCCESS;
    if (!tab || !tt_probe_write_range(tab, sizeof(RTL_HANDLE_TABLE_), &st)) return nullptr;
    RTL_HANDLE_TABLE_ t = {};
    if (!tt_peek_copy(&t, tab, sizeof(t))) return nullptr;
    const SIZE_T hsz = t.HandleSize;
    if (hsz < sizeof(RTL_HANDLE_) || !t.MaxHandleCount) return nullptr;
    if ((SIZE_T)t.MaxHandleCount > SIZE_MAX / hsz) return nullptr;
    const SIZE_T total_bytes = (SIZE_T)t.MaxHandleCount * hsz;
    if (!t.FirstHandle) {
        void *base = nullptr;
        SIZE_T max_sz = total_bytes;
        if (tt_nt_allocate_virtual_memory_internal((HANDLE)(LONG_PTR)-1, &base, 0, &max_sz, 0x2000 /* MEM_RESERVE */, 0x04 /* PAGE_READWRITE */) != ST_SUCCESS)
            return nullptr;
        t.FirstHandle = base;
        t.ReservedMemory = base;
        t.MaxHandle = (BYTE *)base + total_bytes;
        t.NextFree = nullptr;
        if (!tt_poke_copy(tab, &t, sizeof(t))) {
            SIZE_T fsz = 0;
            tt_nt_free_virtual_memory_internal((HANDLE)(LONG_PTR)-1, &base, &fsz, 0x8000 /* MEM_RELEASE */);
            return nullptr;
        }
    }
    if (!t.NextFree) {
        BYTE *cur_start = (BYTE *)t.ReservedMemory;
        BYTE *max_h = (BYTE *)t.MaxHandle;
        if (cur_start < (BYTE *)t.FirstHandle || cur_start >= max_h || (SIZE_T)(max_h - cur_start) < hsz) return nullptr;
        /* Pages up to already_committed are already committed; commit the next chunk contiguously */
        if ((uintptr_t)cur_start > UINTPTR_MAX - 4095u || (uintptr_t)max_h > UINTPTR_MAX - 4095u) return nullptr;
        uintptr_t already_committed_u = ((uintptr_t)cur_start + 4095u) & ~(uintptr_t)4095u;
        BYTE *already_committed = (BYTE *)already_committed_u;
        SIZE_T commit_step = 4096;
        if (hsz > commit_step) {
            if (hsz > SIZE_MAX - 4095u) return nullptr;
            commit_step = (hsz + 4095u) & ~(SIZE_T)4095u;
        }
        uintptr_t max_commit_rem = ((uintptr_t)max_h + 4095u) & ~(uintptr_t)4095u;
        if (already_committed_u >= max_commit_rem) return nullptr;
        if (commit_step > max_commit_rem - already_committed_u) commit_step = max_commit_rem - already_committed_u;
        void *addr = already_committed;
        SIZE_T commit = commit_step;
        if (tt_nt_allocate_virtual_memory_internal((HANDLE)(LONG_PTR)-1, &addr, 0, &commit, 0x1000 /* MEM_COMMIT */, 0x04) != ST_SUCCESS)
            return nullptr;
        if (commit > UINTPTR_MAX - already_committed_u) return nullptr;
        BYTE *limit = already_committed + commit;
        if (limit > max_h) limit = max_h;
        if (limit <= cur_start || (SIZE_T)(limit - cur_start) < hsz) return nullptr;
        if (!tt_probe_write_range(cur_start, (SIZE_T)(limit - cur_start), &st)) return nullptr;
        BYTE *p = cur_start;
        RTL_HANDLE_ *last = nullptr;
        while ((SIZE_T)(limit - p) >= hsz) {
            RTL_HANDLE_ *h = (RTL_HANDLE_ *)p;
            if (last && !tt_poke(&last->Next, h)) return nullptr;
            last = h;
            p += hsz;
        }
        if (!last || !tt_poke(&last->Next, (RTL_HANDLE_ *)nullptr)) return nullptr;
        t.NextFree = cur_start;
        t.ReservedMemory = p;
    }
    RTL_HANDLE_ *ret = (RTL_HANDLE_ *)t.NextFree;
    if (!ret || (const BYTE *)ret < (const BYTE *)t.FirstHandle || (const BYTE *)ret >= (const BYTE *)t.ReservedMemory)
        return nullptr;
    if ((SIZE_T)((const BYTE *)t.ReservedMemory - (const BYTE *)ret) < hsz) return nullptr;
    if (((uintptr_t)((const BYTE *)ret - (const BYTE *)t.FirstHandle) % hsz) != 0) return nullptr;
    if (!tt_probe_write_range(ret, sizeof(RTL_HANDLE_), &st)) return nullptr;
    RTL_HANDLE_ *next_free = nullptr;
    if (!tt_peek_copy(&next_free, &ret->Next, sizeof(next_free))) return nullptr;
    t.NextFree = next_free;
    /* Sentinel (even, != nullptr and not a valid table pointer) distinguishes freshly allocated
     * handles from freed handles while keeping bit 0 clear until caller marks RTL_HANDLE_ALLOCATED. */
    if (!tt_poke(&ret->Next, (RTL_HANDLE_ *)(uintptr_t)2)) return nullptr;
    if (!tt_poke_copy(tab, &t, sizeof(t))) {
        (void)tt_poke(&ret->Next, next_free);
        return nullptr;
    }
    if (index) {
        ULONG idx = (ULONG)(((const BYTE *)ret - (const BYTE *)t.FirstHandle) / hsz);
        if (tt_probe_write_range(index, sizeof(*index), &st)) (void)tt_poke(index, idx);
    }
    return ret;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlFreeHandle(RTL_HANDLE_TABLE_ *tab, RTL_HANDLE_ *h)
{
    NTSTATUS st = ST_SUCCESS;
    if (!tab || !h || !tt_probe_write_range(tab, sizeof(RTL_HANDLE_TABLE_), &st)) return FALSE;
    RTL_HANDLE_TABLE_ t = {};
    if (!tt_peek_copy(&t, tab, sizeof(t))) return FALSE;
    const SIZE_T hsz = t.HandleSize;
    if (!t.FirstHandle || hsz < sizeof(RTL_HANDLE_)) return FALSE;
    if ((const BYTE *)h < (const BYTE *)t.FirstHandle || (const BYTE *)h >= (const BYTE *)t.ReservedMemory) return FALSE;
    if ((SIZE_T)((const BYTE *)t.ReservedMemory - (const BYTE *)h) < hsz) return FALSE;
    if (((uintptr_t)((const BYTE *)h - (const BYTE *)t.FirstHandle) % hsz) != 0) return FALSE;
    if (!tt_probe_read_range(&h->Next, sizeof(h->Next), &st)) return FALSE;
    RTL_HANDLE_ *nxt = nullptr;
    if (!tt_peek_copy(&nxt, &h->Next, sizeof(nxt))) return FALSE;
    if (((uintptr_t)nxt & 1u) == 0 && nxt != (RTL_HANDLE_ *)(uintptr_t)2) return FALSE; /* already free */
    if (!tt_probe_write_range(h, hsz, &st)) return FALSE;
    if (!tt_poke_zero(h, hsz)) return FALSE;
    if (!tt_poke(&h->Next, (RTL_HANDLE_ *)t.NextFree)) return FALSE;
    if (!tt_poke(&tab->NextFree, (void *)h)) return FALSE;
    return TRUE;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlIsValidHandle(const RTL_HANDLE_TABLE_ *tab, const RTL_HANDLE_ *h)
{
    NTSTATUS st = ST_SUCCESS;
    if (!tab || !h || !tt_probe_read_range(tab, sizeof(RTL_HANDLE_TABLE_), &st)) return FALSE;
    RTL_HANDLE_TABLE_ t = {};
    if (!tt_peek_copy(&t, tab, sizeof(t))) return FALSE;
    const SIZE_T hsz = t.HandleSize;
    if (!t.FirstHandle || hsz < sizeof(RTL_HANDLE_)) return FALSE;
    if ((const BYTE *)h < (const BYTE *)t.FirstHandle || (const BYTE *)h >= (const BYTE *)t.ReservedMemory) return FALSE;
    if ((SIZE_T)((const BYTE *)t.ReservedMemory - (const BYTE *)h) < hsz) return FALSE;
    if (((uintptr_t)((const BYTE *)h - (const BYTE *)t.FirstHandle) % hsz) != 0) return FALSE;
    if (!tt_probe_read_range(&h->Next, sizeof(h->Next), &st)) return FALSE;
    RTL_HANDLE_ *nxt = nullptr;
    if (!tt_peek_copy(&nxt, &h->Next, sizeof(nxt))) return FALSE;
    return ((uintptr_t)nxt & 1u) ? TRUE : FALSE;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlIsValidIndexHandle(const RTL_HANDLE_TABLE_ *tab, ULONG index, RTL_HANDLE_ **valid_h)
{
    NTSTATUS st = ST_SUCCESS;
    if (!tab || !tt_probe_read_range(tab, sizeof(RTL_HANDLE_TABLE_), &st)) return FALSE;
    RTL_HANDLE_TABLE_ t = {};
    if (!tt_peek_copy(&t, tab, sizeof(t))) return FALSE;
    const SIZE_T hsz = t.HandleSize;
    if (!t.FirstHandle || hsz < sizeof(RTL_HANDLE_) || index >= t.MaxHandleCount) return FALSE;
    size_t off = 0;
    if (!tt::checked_mul<size_t>(index, hsz, &off) || (uintptr_t)t.FirstHandle > UINTPTR_MAX - off) return FALSE;
    const BYTE *hb = (const BYTE *)t.FirstHandle + off;
    if (hb >= (const BYTE *)t.ReservedMemory || (SIZE_T)((const BYTE *)t.ReservedMemory - hb) < hsz) return FALSE;
    RTL_HANDLE_ *h = (RTL_HANDLE_ *)hb;
    if (!tt_probe_read_range(&h->Next, sizeof(h->Next), &st)) return FALSE;
    RTL_HANDLE_ *nxt = nullptr;
    if (!tt_peek_copy(&nxt, &h->Next, sizeof(nxt))) return FALSE;
    if (!((uintptr_t)nxt & 1u)) return FALSE;
    if (valid_h && (!tt_probe_write_range(valid_h, sizeof(*valid_h), &st) || !tt_poke(valid_h, h))) return FALSE;
    return TRUE;
}

/* ================================================================== Registry helpers */

static WINAPI NTSTATUS tt_RtlpNtCreateKey(HANDLE *retkey, DWORD access, const OA_ *attr,
    ULONG title_idx, const UNICODE_STRING *cls, ULONG *dispos)
{
    (void)title_idx; (void)cls;
    NTSTATUS st = ST_SUCCESS;
    if (!tt_probe_write_range(retkey, sizeof(HANDLE), &st)) return st;
    if (dispos && !tt_probe_write_range(dispos, sizeof(ULONG), &st)) return st;
    OA_ oa = {};
    std::u16string oname;
    UNICODE_STRING local_us = {};
    if (attr) {
        if (!tt_probe_read_val(attr, &oa, &st)) return st;
        if (oa.ObjectName) {
            if (!tt_probe_unicode_string(oa.ObjectName, oname, &st)) return st;
            local_us.Length = local_us.MaximumLength = (USHORT)(oname.size() * 2);
            local_us.Buffer = const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(oname.c_str()));
            oa.ObjectName = &local_us;
        }
        oa.Attributes &= ~(0x10u | 0x20u); /* OBJ_PERMANENT | OBJ_EXCLUSIVE */
    }
    HANDLE out_h = nullptr;
    ULONG out_disp = 0;
    NTSTATUS ret = tt_nt_create_key_internal(&out_h, access, attr ? &oa : nullptr, 0, nullptr, 0, dispos ? &out_disp : nullptr, false, false);
    if (ret == ST_SUCCESS) {
        tt::Ref hold = out_h ? tt::handle(out_h, TT_OBJ_KEY) : tt::Ref();
        if ((dispos && !tt_poke(dispos, out_disp)) || !tt_poke(retkey, out_h)) {
            if (out_h && hold) tt_handle_close_if(out_h, hold.get());
            return ST_ACCESS_VIOLATION;
        }
    }
    return ret;
}

static WINAPI NTSTATUS tt_RtlpNtOpenKey(HANDLE *retkey, DWORD access, OA_ *attr, ULONG unused)
{
    (void)unused;
    NTSTATUS st = ST_SUCCESS;
    if (attr) {
        if (!tt_probe_write_range(attr, sizeof(OA_), &st)) return st;
        uint32_t a = 0;
        if (!tt_peek_u32(&attr->Attributes, &a) || !tt_poke(&attr->Attributes, (ULONG)(a & ~(0x10u | 0x20u))))
            return ST_ACCESS_VIOLATION;
    }
    LOOKUP_API(fn, "ntdll", NtOpenKey, NTSTATUS (WINAPI *)(HANDLE *, DWORD, const OA_ *));
    return fn ? fn(retkey, access, attr) : ST_NOT_IMPLEMENTED;
}

static WINAPI NTSTATUS tt_RtlpNtMakeTemporaryKey(HANDLE hkey)
{
    LOOKUP_API(fn, "ntdll", NtDeleteKey, NTSTATUS (WINAPI *)(HANDLE));
    return fn ? fn(hkey) : ST_NOT_IMPLEMENTED;
}

static WINAPI NTSTATUS tt_RtlpNtEnumerateSubKey(HANDLE hkey, UNICODE_STRING *out, ULONG index, ULONG unused)
{
    (void)unused;
    NTSTATUS st = ST_SUCCESS;
    if (!out) return ST_INVALID_PARAMETER;
    UNICODE_STRING u = {};
    if (!tt_probe_read_val(out, &u, &st)) return st;
    if (!tt_probe_write_range(out, sizeof(UNICODE_STRING), &st)) return st;
    /* KEY_BASIC_INFORMATION: LastWriteTime(8), TitleIndex(4), NameLength(4), Name[] */
    constexpr ULONG kHdr = 16;
    ULONG buflen = u.MaximumLength ? (kHdr + u.MaximumLength) : 0;
    size_t alloc_len = buflen ? buflen : kHdr;
    std::vector<BYTE> buf;
    if (!tt::try_vec_grow(buf, alloc_len)) return ST_NO_MEMORY;
    buf.resize(alloc_len);
    ULONG res = 0;
    NTSTATUS ret = tt_nt_enumerate_key_internal(hkey, index, 0 /* KeyBasicInformation */, buflen ? buf.data() : nullptr, buflen, &res);
    ULONG name_len = res >= kHdr ? res - kHdr : 0;
    if (ret == ST_BUFFER_OVERFLOW || ret == ST_BUFFER_TOO_SMALL) {
        USHORT nl = (USHORT)name_len;
        if (!tt_poke_copy(&out->Length, &nl, sizeof(nl))) return ST_ACCESS_VIOLATION;
        return ST_BUFFER_OVERFLOW;
    }
    if (ret == ST_SUCCESS) {
        ULONG nlen = 0;
        memcpy(&nlen, buf.data() + 12, 4);
        USHORT nl = (USHORT)nlen;
        if (u.MaximumLength < nlen) {
            if (!tt_poke_copy(&out->Length, &nl, sizeof(nl))) return ST_ACCESS_VIOLATION;
            return ST_BUFFER_OVERFLOW;
        }
        if (nlen && (!u.Buffer || !tt_probe_write_range(u.Buffer, nlen, &st))) return st ? st : ST_ACCESS_VIOLATION;
        if (nlen && !tt_poke_copy(u.Buffer, buf.data() + kHdr, nlen)) return ST_ACCESS_VIOLATION;
        if (!tt_poke_copy(&out->Length, &nl, sizeof(nl))) return ST_ACCESS_VIOLATION;
    }
    return ret;
}

static WINAPI NTSTATUS tt_RtlpNtQueryValueKey(HANDLE hkey, ULONG *result_type, BYTE *dest, DWORD *result_len, void *unused)
{
    (void)unused;
    NTSTATUS st = ST_SUCCESS;
    DWORD cap = 0;
    if (result_len && !tt_probe_read_val(result_len, &cap, &st)) return st;
    /* KEY_VALUE_PARTIAL_INFORMATION: TitleIndex(4), Type(4), DataLength(4), Data[] */
    constexpr ULONG kHdr = 12;
    BYTE sbuf[256] = {};
    BYTE *buf = sbuf;
    BYTE *hbuf = nullptr;
    ULONG buflen = sizeof(sbuf);
    UNICODE_STRING empty = {};
    ULONG res = 0;
    NTSTATUS ret = tt_nt_query_value_key_internal(hkey, &empty, 2 /* KeyValuePartialInformation */, buf, buflen, &res);
    if ((ret == ST_BUFFER_OVERFLOW || ret == ST_BUFFER_TOO_SMALL) && res > buflen && cap > 0) {
        hbuf = (BYTE *)malloc(res);
        if (!hbuf) return ST_NO_MEMORY;
        buf = hbuf;
        buflen = res;
        ret = tt_nt_query_value_key_internal(hkey, &empty, 2 /* KeyValuePartialInformation */, buf, buflen, &res);
    }
    if (ret == ST_SUCCESS || ret == ST_BUFFER_OVERFLOW) {
        ULONG vtype = 0, dlen = 0;
        if (res >= kHdr) {
            memcpy(&vtype, buf + 4, 4);
            memcpy(&dlen, buf + 8, 4);
        }
        if (result_len && !tt_probe_write_val(result_len, dlen, &st)) { free(hbuf); return st; }
        if (result_type && !tt_probe_write_val(result_type, vtype, &st)) { free(hbuf); return st; }
        if (ret == ST_SUCCESS && dlen) {
            if (dlen > cap) {
                ret = ST_BUFFER_OVERFLOW;
            } else {
                if (!dest || !tt_probe_write_range(dest, dlen, &st)) { free(hbuf); return st ? st : ST_ACCESS_VIOLATION; }
                if (!tt_poke_copy(dest, buf + kHdr, dlen)) { free(hbuf); return ST_ACCESS_VIOLATION; }
            }
        }
    }
    free(hbuf);
    return ret;
}

static WINAPI NTSTATUS tt_RtlpNtSetValueKey(HANDLE hkey, ULONG type, const void *data, ULONG count)
{
    UNICODE_STRING empty = {};
    return tt_nt_set_value_key_internal(hkey, &empty, 0, type, data, count, true);
}

static NTSTATUS validate_reg_handle(HANDLE h)
{
    if (!h) return ST_INVALID_HANDLE;
    BYTE tmp[32] = {};
    ULONG res = 0;
    NTSTATUS st = tt_nt_query_key_internal(h, 0 /* KeyBasicInformation */, tmp, sizeof(tmp), &res);
    if (st == ST_SUCCESS || st == ST_BUFFER_OVERFLOW || st == ST_BUFFER_TOO_SMALL) return ST_SUCCESS;
    return ST_INVALID_HANDLE;
}

static WINAPI NTSTATUS tt_RtlCheckRegistryKey(ULONG rel, WCHAR *path)
{
    if (rel & RTL_REG_HANDLE) return validate_reg_handle((HANDLE)path);
    std::u16string p;
    NTSTATUS pst = ST_SUCCESS;
    if (path && !probe_guest_wstr(path, p, &pst)) return pst;
    if (p.size() > 32767u) return ST_INVALID_PARAMETER;
    if (!(rel & 0xFFu) && p.empty()) return ST_OBJECT_PATH_SYNTAX_BAD;
    if ((rel & 0xFFu) <= RTL_REG_USER && p.empty()) return ST_SUCCESS;
    HANDLE hk = nullptr;
    NTSTATUS st = open_reg_rel_snap(rel, path ? &p : nullptr, &hk, false, 0x20019u /* KEY_READ */);
    if (st == ST_SUCCESS) {
        LOOKUP_API(cl, "ntdll", NtClose, NTSTATUS (WINAPI *)(HANDLE));
        if (cl && hk) cl(hk);
    }
    if (st == ST_INVALID_HANDLE) st = ST_OBJECT_NAME_NOT_FOUND;
    return st;
}

static WINAPI NTSTATUS tt_RtlCreateRegistryKey(ULONG rel, WCHAR *path)
{
    if (rel & RTL_REG_HANDLE) return validate_reg_handle((HANDLE)path);
    ULONG base_rel = rel & ~RTL_REG_OPTIONAL;
    std::u16string p;
    NTSTATUS pst = ST_SUCCESS;
    if (path && !probe_guest_wstr(path, p, &pst)) return pst;
    if (p.size() > 32767u) return ST_INVALID_PARAMETER;
    if (!base_rel && p.empty()) return ST_OBJECT_PATH_SYNTAX_BAD;
    if (base_rel <= RTL_REG_USER && p.empty()) return ST_SUCCESS;
    HANDLE hk = nullptr;
    NTSTATUS st = open_reg_rel_snap(base_rel, path ? &p : nullptr, &hk, true, 0xF003Fu /* KEY_ALL_ACCESS */);
    if (st == ST_SUCCESS && hk) {
        LOOKUP_API(cl, "ntdll", NtClose, NTSTATUS (WINAPI *)(HANDLE));
        if (cl) cl(hk);
    }
    return st;
}

static WINAPI NTSTATUS tt_RtlDeleteRegistryValue(ULONG rel, const WCHAR *path, const WCHAR *value_name)
{
    LOOKUP_API(cl, "ntdll", NtClose, NTSTATUS (WINAPI *)(HANDLE));
    std::u16string vname;
    NTSTATUS pst = ST_SUCCESS;
    if (value_name) {
        if (!probe_guest_wstr(value_name, vname, &pst)) return pst;
        if (vname.size() > 32767u) return ST_INVALID_PARAMETER;
    }
    UNICODE_STRING vs = {};
    vs.Length = vs.MaximumLength = (USHORT)(vname.size() * 2);
    vs.Buffer = value_name ? (WCHAR *)vname.c_str() : nullptr;
    if (rel & RTL_REG_HANDLE) return tt_nt_delete_value_key_internal((HANDLE)path, &vs);
    HANDLE hk = nullptr;
    NTSTATUS st = open_reg_rel(rel, path, &hk, false, 0x0002u /* KEY_SET_VALUE */);
    if (st) return st;
    st = tt_nt_delete_value_key_internal(hk, &vs);
    if (cl) cl(hk);
    return st;
}

static WINAPI NTSTATUS tt_RtlWriteRegistryValue(ULONG rel, const WCHAR *path, const WCHAR *name,
    ULONG type, void *data, ULONG len)
{
    LOOKUP_API(cl, "ntdll", NtClose, NTSTATUS (WINAPI *)(HANDLE));
    std::u16string vname;
    NTSTATUS pst = ST_SUCCESS;
    if (name) {
        if (!probe_guest_wstr(name, vname, &pst)) return pst;
        if (vname.size() > 32767u) return ST_INVALID_PARAMETER;
    }
    UNICODE_STRING vs = {};
    vs.Length = vs.MaximumLength = (USHORT)(vname.size() * 2);
    vs.Buffer = name ? (WCHAR *)vname.c_str() : nullptr;
    if (rel & RTL_REG_HANDLE) return tt_nt_set_value_key_internal((HANDLE)path, &vs, 0, type, data, len, true);
    HANDLE hk = nullptr;
    NTSTATUS st = open_reg_rel(rel, path, &hk, false, 0x0002u /* KEY_SET_VALUE */);
    if (st) return st;
    st = tt_nt_set_value_key_internal(hk, &vs, 0, type, data, len, true);
    if (cl) cl(hk);
    return st;
}

static void rtl_reg_close_handle(void *p)
{
    if (!p) return;
    LOOKUP_API(cl, "ntdll", NtClose, NTSTATUS (WINAPI *)(HANDLE));
    if (cl) cl((HANDLE)p);
}

static WINAPI NTSTATUS tt_RtlQueryRegistryValues(ULONG rel, const WCHAR *path,
    RTL_QUERY_REGISTRY_TABLE_ *table, void *ctx, void *env)
{
    NTSTATUS st = ST_SUCCESS;
    if (!table) return ST_INVALID_PARAMETER;
    if (!path && ((rel & RTL_REG_HANDLE) || (rel & 0xFFu) == RTL_REG_ABSOLUTE)) return ST_INVALID_PARAMETER;
    LOOKUP_API(cl,   "ntdll", NtClose, NTSTATUS (WINAPI *)(HANDLE));
    LOOKUP_API(exp,  "ntdll", RtlExpandEnvironmentStrings_U, NTSTATUS (WINAPI *)(void *, const UNICODE_STRING *, UNICODE_STRING *, ULONG *));

    bool owned_top = false;
    HANDLE topkey = nullptr;
    if (rel & RTL_REG_HANDLE) {
        topkey = (HANDLE)path;
    } else {
        DWORD top_acc = 0x20019u /* KEY_READ */;
        for (size_t i = 0; i < 4096u; i++) {
            RTL_QUERY_REGISTRY_TABLE_ qt = {};
            NTSTATUS pst = ST_SUCCESS;
            if (!tt_probe_read_val(&table[i], &qt, &pst)) break;
            if (!qt.QueryRoutine && !qt.Name) break;
            if (qt.Flags & RTL_QREG_DELETE) { top_acc |= 0x0002u /* KEY_SET_VALUE */; break; }
        }
        st = open_reg_rel(rel, path, &topkey, false, top_acc);
        if (st) return st;
        owned_top = true;
    }
    HANDLE h = topkey;

    auto expand_reg_str = [&](const BYTE *src_bytes, ULONG src_len, WCHAR **out_guest_buf, ULONG *out_need) -> NTSTATUS {
        *out_guest_buf = nullptr;
        *out_need = 0;
        if (!exp) return ST_NOT_SUPPORTED;
        if (src_len > 65534u) return ST_BUFFER_OVERFLOW;
        struct exp_hdr_t { UNICODE_STRING src_us, dst_us; ULONG need; };
        size_t hdr_sz = (sizeof(exp_hdr_t) + 7u) & ~(size_t)7u;
        size_t src_cap = src_len ? (size_t)src_len : 2u;
        BYTE *stage = (BYTE *)tt_heap_alloc(hdr_sz + src_cap, true);
        if (!stage) return ST_NO_MEMORY;
        struct GuestFree { void *p; ~GuestFree() { if (p) tt_heap_free(p); } } stage_g{ stage };
        exp_hdr_t *eh = (exp_hdr_t *)stage;
        WCHAR *src_w = (WCHAR *)(stage + hdr_sz);
        if (src_len && !tt_peek_copy(src_w, src_bytes, src_len)) return ST_ACCESS_VIOLATION;
        eh->src_us = make_ustr((USHORT)(src_len >= 2 ? src_len - 2 : src_len), (USHORT)src_len, src_w);
        eh->dst_us = {};
        eh->need = 0;
        NTSTATUS est = exp(env, &eh->src_us, &eh->dst_us, &eh->need);
        if (est != ST_SUCCESS && est != ST_BUFFER_TOO_SMALL) return est;
        ULONG need = eh->need;
        if (need > 65534u) return ST_BUFFER_OVERFLOW;
        size_t out_bytes = need ? (size_t)need : 2u;
        WCHAR *dst_w = (WCHAR *)tt_heap_alloc(out_bytes + 2u, true);
        if (!dst_w) return ST_NO_MEMORY;
        eh->dst_us = make_ustr(0, (USHORT)out_bytes, dst_w);
        eh->need = 0;
        est = exp(env, &eh->src_us, &eh->dst_us, &eh->need);
        if (est != ST_SUCCESS) { tt_heap_free(dst_w); return est; }
        *out_guest_buf = dst_w;
        *out_need = eh->need ? eh->need : need;
        return ST_SUCCESS;
    };

    size_t buf_cap = 256;
    BYTE *buf = (BYTE *)malloc(buf_cap);
    if (!buf) {
        if (owned_top && topkey && cl) cl(topkey);
        return ST_NO_MEMORY;
    }
    tt::UnwindUndo top_undo(owned_top ? (void *)topkey : nullptr, rtl_reg_close_handle);
    tt::UnwindUndo sub_undo(nullptr, rtl_reg_close_handle);
    tt::UnwindUndo buf_undo(buf, free);

    auto ensure_buf = [&](ULONG need_bytes) -> bool {
        if (need_bytes > 0x7FFFFFF0u) return false;
        size_t want = (size_t)need_bytes + 8u;
        if (want <= buf_cap) return true;
        BYTE *nb = (BYTE *)realloc(buf, want);
        if (!nb) return false;
        buf = nb;
        buf_cap = want;
        buf_undo.held(buf);
        return true;
    };

    auto report_val = [&](const BYTE *full_info, const RTL_QUERY_REGISTRY_TABLE_ &q) -> NTSTATUS {
        ULONG type = 0, dlen = 0;
        const BYTE *data = nullptr;
        const BYTE *snap_data = nullptr;
        std::u16string def_w;
        std::vector<WCHAR> def_msz;
        BYTE *msz_raw = nullptr;
        struct MszGuard { BYTE **p; ~MszGuard() { if (*p) tt_heap_free(*p); } } msz_guard{ &msz_raw };
        tt::UnwindUndo msz_undo(nullptr, tt_heap_free);
        if (full_info) {
            /* KEY_VALUE_FULL_INFORMATION: TitleIndex(4), Type(4), DataOffset(4), DataLength(4), NameLength(4), Name[] */
            ULONG doff = 0;
            memcpy(&type, full_info + 4, 4);
            memcpy(&doff, full_info + 8, 4);
            memcpy(&dlen, full_info + 12, 4);
            data = full_info + doff;
            if (type == 7 /* REG_MULTI_SZ */) {
                if (dlen > 0x7FFFFFF0u) return ST_NO_MEMORY;
                BYTE *raw = (BYTE *)tt_heap_alloc((size_t)dlen + 6u, true);
                if (!raw) return ST_NO_MEMORY;
                if (dlen) memcpy(raw, data, dlen);
                size_t msz_len = dlen;
                while (msz_len < 4 || *(const WCHAR *)(raw + msz_len - 4) != 0 ||
                       *(const WCHAR *)(raw + msz_len - 2) != 0) {
                    raw[msz_len++] = 0; raw[msz_len++] = 0;
                }
                msz_raw = raw;
                msz_undo.held(raw);
                data = raw;
                dlen = (ULONG)msz_len;
            }
        } else {
            type = q.DefaultType & 0xFFFFFFu;
            data = (const BYTE *)q.DefaultData;
            dlen = q.DefaultLength;
            if (!data) return ST_DATA_OVERRUN;
            if (!dlen) {
                if (type == 1 || type == 2 || type == 6) {
                    NTSTATUS pst = ST_SUCCESS;
                    if (!probe_guest_wstr((const WCHAR *)data, def_w, &pst)) return pst;
                    size_t bytes = 0;
                    if (!tt::checked_mul(def_w.size() + 1u, sizeof(WCHAR), &bytes) || bytes > UINT32_MAX)
                        return ST_BUFFER_OVERFLOW;
                    dlen = (ULONG)bytes;
                    snap_data = reinterpret_cast<const BYTE *>(def_w.c_str());
                } else if (type == 7) {
                    const WCHAR *w = (const WCHAR *)data;
                    for (;;) {
                        std::u16string seg;
                        NTSTATUS pst = ST_SUCCESS;
                        if (!probe_guest_wstr(w, seg, &pst)) return pst;
                        size_t add_w = seg.size() + 1u, new_w = 0, new_b = 0;
                        if (!tt::checked_add(def_msz.size(), add_w, &new_w) ||
                            !tt::checked_mul(new_w, sizeof(WCHAR), &new_b) || new_b > UINT32_MAX)
                            return ST_BUFFER_OVERFLOW;
                        if (!tt::try_vec_grow(def_msz, new_w)) return ST_NO_MEMORY;
                        size_t old_w = def_msz.size();
                        def_msz.resize(new_w);
                        if (!seg.empty()) memcpy(&def_msz[old_w], seg.data(), seg.size() * sizeof(WCHAR));
                        def_msz[old_w + seg.size()] = 0;
                        if (seg.empty()) break;
                        size_t adv_b = add_w * sizeof(WCHAR);
                        if ((uintptr_t)w > UINTPTR_MAX - adv_b) return ST_ACCESS_VIOLATION;
                        w += add_w;
                    }
                    dlen = (ULONG)(def_msz.size() * sizeof(WCHAR));
                    snap_data = reinterpret_cast<const BYTE *>(def_msz.data());
                }
            } else if (!tt_probe_read_range(data, dlen, &st)) {
                return st;
            }
        }

        if (q.Flags & RTL_QREG_DIRECT) {
            if (q.QueryRoutine) return ST_INVALID_PARAMETER;
            if (!q.EntryContext) return ST_INVALID_PARAMETER;
            if (type == 1 || type == 2 || type == 6 || type == 7) {
                UNICODE_STRING *dst_us = (UNICODE_STRING *)q.EntryContext;
                if (!tt_probe_write_range(dst_us, sizeof(UNICODE_STRING), &st)) return st;
                UNICODE_STRING du = {};
                if (!tt_peek_copy(&du, dst_us, sizeof(du))) return ST_ACCESS_VIOLATION;
                if (type == 7 && !(q.Flags & RTL_QREG_NOEXPAND)) return ST_INVALID_PARAMETER;
                if (type == 2 && !(q.Flags & RTL_QREG_NOEXPAND) && exp) {
                    WCHAR *exp_w = nullptr;
                    ULONG need = 0;
                    NTSTATUS est = expand_reg_str(snap_data ? snap_data : data, dlen, &exp_w, &need);
                    if (est != ST_SUCCESS) return est;
                    if (!du.Buffer) {
                        du.Buffer = exp_w;
                        du.MaximumLength = (USHORT)need;
                        du.Length = (USHORT)(need >= 2 ? need - 2 : need);
                        if (!tt_poke_copy(dst_us, &du, sizeof(du))) { tt_heap_free(exp_w); return ST_ACCESS_VIOLATION; }
                        return ST_SUCCESS;
                    }
                    if (du.MaximumLength < need) { tt_heap_free(exp_w); return ST_BUFFER_TOO_SMALL; }
                    if (need && (!tt_probe_write_range(du.Buffer, need, &st) || !tt_poke_copy(du.Buffer, exp_w, need))) {
                        tt_heap_free(exp_w);
                        return st ? st : ST_ACCESS_VIOLATION;
                    }
                    tt_heap_free(exp_w);
                    USHORT nl = (USHORT)(need >= 2 ? need - 2 : need);
                    if (!tt_poke_copy(&dst_us->Length, &nl, sizeof(nl))) return ST_ACCESS_VIOLATION;
                    return ST_SUCCESS;
                }
                if (dlen > 65534u) return ST_BUFFER_OVERFLOW;
                std::vector<BYTE> src_tmp;
                const BYTE *src_ptr = snap_data ? snap_data : data;
                if (!full_info && !snap_data && dlen) {
                    if (!tt::try_vec_grow(src_tmp, dlen)) return ST_NO_MEMORY;
                    src_tmp.resize(dlen);
                    if (!tt_peek_copy(src_tmp.data(), data, dlen)) return ST_ACCESS_VIOLATION;
                    src_ptr = src_tmp.data();
                }
                if (!du.Buffer) {
                    WCHAR *nb = (WCHAR *)tt_heap_alloc(dlen ? dlen : 2, true);
                    if (!nb) return ST_NO_MEMORY;
                    if (dlen) memcpy(nb, src_ptr, dlen);
                    du.Buffer = nb;
                    du.MaximumLength = (USHORT)dlen;
                    du.Length = (USHORT)(dlen >= 2 ? dlen - 2 : dlen);
                    if (!tt_poke_copy(dst_us, &du, sizeof(du))) { tt_heap_free(nb); return ST_ACCESS_VIOLATION; }
                    return ST_SUCCESS;
                }
                if (du.MaximumLength < dlen) return ST_BUFFER_TOO_SMALL;
                if (dlen && (!tt_probe_write_range(du.Buffer, dlen, &st) || !tt_poke_copy(du.Buffer, src_ptr, dlen)))
                    return st ? st : ST_ACCESS_VIOLATION;
                USHORT nl = (USHORT)(dlen >= 2 ? dlen - 2 : dlen);
                if (!tt_poke_copy(&dst_us->Length, &nl, sizeof(nl))) return ST_ACCESS_VIOLATION;
                return ST_SUCCESS;
            }
            LONG *bin = (LONG *)q.EntryContext;
            if (dlen <= sizeof(ULONG)) {
                if (dlen) {
                    if (!tt_probe_write_range(bin, dlen, &st)) return st;
                    BYTE small_b[4] = {};
                    const BYTE *src_ptr = data;
                    if (!full_info) {
                        if (!tt_peek_copy(small_b, data, dlen)) return ST_ACCESS_VIOLATION;
                        src_ptr = small_b;
                    }
                    if (!tt_poke_copy(bin, src_ptr, dlen)) return ST_ACCESS_VIOLATION;
                }
            } else {
                LONG cap = 0;
                if (!tt_probe_read_range(bin, sizeof(cap), &st) || !tt_peek_copy(&cap, bin, sizeof(cap)))
                    return st ? st : ST_ACCESS_VIOLATION;
                if (cap < 0) {
                    ULONG max_b = (ULONG)(-(int64_t)cap);
                    if (max_b < dlen) return ST_BUFFER_TOO_SMALL;
                    if (!tt_probe_write_range(bin, dlen, &st)) return st;
                    std::vector<BYTE> src_tmp;
                    const BYTE *src_ptr = data;
                    if (!full_info) {
                        if (!tt::try_vec_grow(src_tmp, dlen)) return ST_NO_MEMORY;
                        src_tmp.resize(dlen);
                        if (!tt_peek_copy(src_tmp.data(), data, dlen)) return ST_ACCESS_VIOLATION;
                        src_ptr = src_tmp.data();
                    }
                    if (!tt_poke_copy(bin, src_ptr, dlen)) return ST_ACCESS_VIOLATION;
                } else {
                    if (cap < 8 || (ULONG)cap - 8u < dlen) return ST_BUFFER_TOO_SMALL;
                    if (!tt_probe_write_range(bin, (size_t)8u + dlen, &st)) return st;
                    std::vector<BYTE> src_tmp;
                    const BYTE *src_ptr = data;
                    if (!full_info) {
                        if (!tt::try_vec_grow(src_tmp, dlen)) return ST_NO_MEMORY;
                        src_tmp.resize(dlen);
                        if (!tt_peek_copy(src_tmp.data(), data, dlen)) return ST_ACCESS_VIOLATION;
                        src_ptr = src_tmp.data();
                    }
                    LONG hdr2[2] = { (LONG)dlen, (LONG)type };
                    if (!tt_poke_copy(bin, hdr2, sizeof(hdr2)) || !tt_poke_copy(bin + 2, src_ptr, dlen))
                        return ST_ACCESS_VIOLATION;
                }
            }
            return ST_SUCCESS;
        }
        if (q.QueryRoutine) {
            if (!tt_code_callable((const void *)q.QueryRoutine)) return ST_ACCESS_VIOLATION;
            if ((q.Flags & RTL_QREG_NOEXPAND) || (type != 2 && type != 7)) {
                std::u16string().swap(def_w);
                std::vector<WCHAR>().swap(def_msz);
                void *cb_data = (void *)data;
                BYTE *gcopy = nullptr;
                struct GCopyGuard { BYTE **p; ~GCopyGuard() { if (*p) tt_heap_free(*p); } } gc_guard{ &gcopy };
                tt::UnwindUndo gc_undo(nullptr, tt_heap_free);
                if (full_info && !msz_raw && data) {
                    gcopy = (BYTE *)tt_heap_alloc(dlen ? (size_t)dlen : 4u, true);
                    if (!gcopy) return ST_NO_MEMORY;
                    if (dlen) memcpy(gcopy, data, dlen);
                    gc_undo.held(gcopy);
                    cb_data = gcopy;
                }
                NTSTATUS r;
                { tt::AppCall app; r = q.QueryRoutine(q.Name, type, cb_data, dlen, ctx, q.EntryContext); }
                gc_undo.end();
                return r;
            }
            if (type == 2 && exp) {
                WCHAR *raw = nullptr;
                ULONG need = 0;
                NTSTATUS est = expand_reg_str(snap_data ? snap_data : data, dlen, &raw, &need);
                std::u16string().swap(def_w);
                std::vector<WCHAR>().swap(def_msz);
                if (est != ST_SUCCESS) return est;
                struct RawGuard { WCHAR *p; ~RawGuard() { if (p) tt_heap_free(p); } } rg{ raw };
                tt::UnwindUndo tmp_undo(raw, tt_heap_free);
                NTSTATUS r;
                { tt::AppCall app; r = q.QueryRoutine(q.Name, 1 /* REG_SZ */, raw, need, ctx, q.EntryContext); }
                tmp_undo.end();
                return r;
            }
            std::u16string().swap(def_w);
            std::vector<WCHAR>().swap(def_msz);
            /* REG_MULTI_SZ expanded into individual REG_SZ callbacks (require trailing NUL word) */
            ULONG off = 0;
            while (off + 4 <= dlen) {
                const WCHAR *w = (const WCHAR *)(data + off);
                size_t n = 0;
                while ((off + n * 2 + 2) <= dlen) {
                    uint16_t ch = 0;
                    if (!tt_peek_u16(&w[n], &ch)) return ST_ACCESS_VIOLATION;
                    if (!ch) break;
                    n++;
                }
                ULONG bytes = (ULONG)((n + 1) * 2);
                if (off + bytes + 2 > dlen) break;
                NTSTATUS r;
                { tt::AppCall app; r = q.QueryRoutine(q.Name, 1, (void *)w, bytes, ctx, q.EntryContext); }
                if (r != ST_SUCCESS && r != ST_BUFFER_TOO_SMALL) return r;
                off += bytes;
                if (off + 2 <= dlen) {
                    uint16_t next_ch = 0;
                    if (!tt_peek_u16(data + off, &next_ch)) return ST_ACCESS_VIOLATION;
                    if (next_ch == 0) break;
                }
            }
        }
        return ST_SUCCESS;
    };

    NTSTATUS ret = ST_SUCCESS;
    for (size_t idx = 0;; idx++) {
        RTL_QUERY_REGISTRY_TABLE_ q = {};
        if (!tt_probe_read_val(&table[idx], &q, &st)) { ret = st; break; }
        if (!q.QueryRoutine && !q.Name) break;

        if (q.Flags & (RTL_QREG_SUBKEY | RTL_QREG_TOPKEY)) {
            if (h && h != topkey) { sub_undo.held(nullptr); if (cl) cl(h); h = nullptr; }
            if (q.Flags & RTL_QREG_SUBKEY) {
                h = nullptr;
                if (!q.Name) { ret = ST_INVALID_PARAMETER; break; }
                std::u16string sub;
                NTSTATUS pst = ST_SUCCESS;
                if (!probe_guest_wstr(q.Name, sub, &pst)) { ret = pst; break; }
                if (sub.size() > 32767u) { ret = ST_INVALID_PARAMETER; break; }
                UNICODE_STRING sub_us = make_ustr((USHORT)(sub.size() * 2), (USHORT)(sub.size() * 2), (WCHAR *)sub.c_str());
                OA_ oa = {};
                oa.Length = sizeof(OA_);
                oa.RootDirectory = topkey;
                oa.ObjectName = &sub_us;
                oa.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
                NTSTATUS os = tt_nt_open_key_ex_internal(&h, 0x20019u /* KEY_READ */, &oa, 0, false);
                if (os) { ret = os; break; }
                sub_undo.held(h);
            } else {
                h = topkey;
            }
        }
        if ((q.Flags & RTL_QREG_NOVALUE) && !q.Name) {
            if (q.QueryRoutine) {
                if (!tt_code_callable((const void *)q.QueryRoutine)) { ret = ST_ACCESS_VIOLATION; break; }
                NTSTATUS r;
                { tt::AppCall app; r = q.QueryRoutine(q.Name, 0, nullptr, 0, ctx, q.EntryContext); }
                if (r != ST_SUCCESS && r != ST_BUFFER_TOO_SMALL) { ret = r; break; }
            }
            continue;
        }
        if (!h) {
            if (q.Flags & RTL_QREG_REQUIRED) { ret = ST_OBJECT_NAME_NOT_FOUND; break; }
            continue;
        }
        if ((q.Flags & RTL_QREG_SUBKEY) && !q.QueryRoutine && !(q.Flags & RTL_QREG_DIRECT)) {
            continue;
        }
        if (!q.Name || (q.Flags & RTL_QREG_SUBKEY)) {
            if (q.Flags & RTL_QREG_DIRECT) { ret = ST_INVALID_PARAMETER; break; }
            ULONG count = 0;
            for (ULONG i = 0;;) {
                ULONG need = 0;
                NTSTATUS es = tt_nt_enumerate_value_key_internal(h, i, 1 /* KeyValueFullInformation */, buf, (ULONG)buf_cap, &need);
                if (es == ST_NO_MORE_ENTRIES) break;
                if (es == ST_BUFFER_OVERFLOW || es == ST_BUFFER_TOO_SMALL) {
                    if (!ensure_buf(need)) { ret = ST_NO_MEMORY; goto done; }
                    es = tt_nt_enumerate_value_key_internal(h, i, 1, buf, (ULONG)buf_cap, &need);
                }
                if (es) break;
                count++;
                NTSTATUS rs = report_val(buf, q);
                if (rs != ST_SUCCESS && rs != ST_BUFFER_TOO_SMALL) { ret = rs; goto done; }
                bool deleted = false;
                if (q.Flags & RTL_QREG_DELETE) {
                    ULONG nlen = 0;
                    memcpy(&nlen, buf + 16, 4);
                    UNICODE_STRING vn = make_ustr((USHORT)nlen, (USHORT)nlen, (WCHAR *)(buf + 20));
                    if (tt_nt_delete_value_key_internal(h, &vn) == ST_SUCCESS) deleted = true;
                }
                if (!deleted) i++;
            }
            if (count == 0 && (q.Flags & RTL_QREG_REQUIRED)) { ret = ST_OBJECT_NAME_NOT_FOUND; break; }
        } else {
            NTSTATUS qs = ST_SUCCESS;
            {
                std::u16string vname;
                NTSTATUS pst = ST_SUCCESS;
                if (!probe_guest_wstr(q.Name, vname, &pst)) { ret = pst; break; }
                if (vname.size() > 32767u) { ret = ST_INVALID_PARAMETER; break; }
                UNICODE_STRING vn = make_ustr((USHORT)(vname.size() * 2), (USHORT)(vname.size() * 2), (WCHAR *)vname.c_str());
                ULONG need = 0;
                qs = tt_nt_query_value_key_internal(h, &vn, 1 /* KeyValueFullInformation */, buf, (ULONG)buf_cap, &need);
                if (qs == ST_BUFFER_OVERFLOW || qs == ST_BUFFER_TOO_SMALL) {
                    if (!ensure_buf(need)) { ret = ST_NO_MEMORY; break; }
                    qs = tt_nt_query_value_key_internal(h, &vn, 1, buf, (ULONG)buf_cap, &need);
                }
            }
            if (qs != ST_SUCCESS) {
                ULONG def_type = q.DefaultType & 0xFFFFFFu;
                if (def_type != 0 /* REG_NONE */) {
                    NTSTATUS rs = report_val(nullptr, q);
                    if (rs != ST_SUCCESS && rs != ST_BUFFER_TOO_SMALL) { ret = rs; break; }
                } else if (q.Flags & RTL_QREG_REQUIRED) {
                    ret = ST_OBJECT_NAME_NOT_FOUND;
                    break;
                }
            } else {
                NTSTATUS rs = report_val(buf, q);
                if (rs != ST_SUCCESS && rs != ST_BUFFER_TOO_SMALL) { ret = rs; break; }
                if (q.Flags & RTL_QREG_DELETE) {
                    ULONG nlen = 0;
                    memcpy(&nlen, buf + 16, 4);
                    UNICODE_STRING vn = make_ustr((USHORT)nlen, (USHORT)nlen, (WCHAR *)(buf + 20));
                    tt_nt_delete_value_key_internal(h, &vn);
                }
            }
        }
    }

done:
    buf_undo.end();
    sub_undo.end();
    top_undo.end();
    free(buf);
    if (h && h != topkey && cl) cl(h);
    if (owned_top && topkey && cl) cl(topkey);
    return ret;
}

/* ================================================================== Time & Timezones */

static WINAPI TT_NOSP NTSTATUS tt_RtlLocalTimeToSystemTime(const LONGLONG *local_time, LONGLONG *sys_time)
{
    NTSTATUS st = ST_SUCCESS;
    if (!local_time || !sys_time) return ST_INVALID_PARAMETER;
    LONGLONG lt = 0;
    if (!tt_probe_read_val(local_time, &lt, &st)) return st;
    LONGLONG bias = get_tz_bias_100ns();
    if (!tt_probe_write_val(sys_time, (LONGLONG)(lt + bias), &st)) return st;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlSystemTimeToLocalTime(const LONGLONG *sys_time, LONGLONG *local_time)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sys_time || !local_time) return ST_INVALID_PARAMETER;
    LONGLONG stv = 0;
    if (!tt_probe_read_val(sys_time, &stv, &st)) return st;
    LONGLONG bias = get_tz_bias_100ns();
    if (!tt_probe_write_val(local_time, (LONGLONG)(stv - bias), &st)) return st;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP void tt_RtlTimeToElapsedTimeFields(const LONGLONG *time_in, TIME_FIELDS_ *tf)
{
    NTSTATUS st = ST_SUCCESS;
    if (!time_in || !tf) return;
    LONGLONG v = 0;
    if (!tt_probe_read_val(time_in, &v, &st)) return;
    if (!tt_probe_write_range(tf, sizeof(TIME_FIELDS_), &st)) return;
    TIME_FIELDS_ out = {};
    int64_t secs = v / 10000000LL;
    out.Milliseconds = (SHORT)((v % 10000000LL) / 10000LL);
    out.Day = (SHORT)(secs / 86400LL);
    int64_t rem = secs % 86400LL;
    out.Second = (SHORT)(rem % 60LL);
    rem /= 60LL;
    out.Minute = (SHORT)(rem % 60LL);
    out.Hour = (SHORT)(rem / 60LL);
    (void)tt_poke_copy(tf, &out, sizeof(out));
}

/* ntdll's view of the zone (DYNAMIC_TIME_ZONE_INFORMATION, 432 bytes): kernel32's data, but with the Std/Dlt names as
 * the indirect MUI strings the Time Zones key holds ("@tzres.dll,-NNN"), as Windows' Rtl* return them */
static NTSTATUS rtl_query_dtz(BYTE out[432])
{
    memset(out, 0, 432);
    LOOKUP_API(gdtz, "kernel32", GetDynamicTimeZoneInformation, DWORD (WINAPI *)(void *));
    if (!gdtz) return ST_NOT_IMPLEMENTED;
    if (gdtz(out) == 0xFFFFFFFFu) return ST_UNSUCCESSFUL;
    const WCHAR *key = (const WCHAR *)(out + 172);
    size_t n = 0;
    const tt_tz_zone *z = tt_tz_zones(&n, nullptr);
    for (size_t i = 0; key[0] && i < n; i++) {
        size_t k = 0;
        while (k < 127 && key[k] && key[k] == (WCHAR)z[i].key[k]) k++;
        if (key[k] != (WCHAR)z[i].key[k]) continue;
        auto put = [&](size_t off, int which) {
            char s[32];
            int len = snprintf(s, sizeof s, "@tzres.dll,-%u", tt_tzres_id(i, which));
            WCHAR *d = (WCHAR *)(out + off);
            memset(d, 0, 64);
            if (len > 0 && len < 32)
                for (int c = 0; c <= len; c++) d[c] = (WCHAR)(unsigned char)s[c];
        };
        put(4, TT_TZRES_STD);    /* StandardName */
        put(88, TT_TZRES_DLT);   /* DaylightName */
        break;
    }
    return ST_SUCCESS;
}

NTSTATUS tt_rtl_query_tz_info(void *out, bool dynamic)
{
    BYTE tmp[432];
    NTSTATUS st = rtl_query_dtz(tmp);
    if (st) return st;
    if (!tt_poke_copy(out, tmp, dynamic ? 432 : 172)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlQueryTimeZoneInformation(void *tz)
{
    NTSTATUS st = ST_SUCCESS;
    if (!tz) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(tz, 172, &st)) return st;
    return tt_rtl_query_tz_info(tz, false);
}

static WINAPI NTSTATUS tt_RtlQueryDynamicTimeZoneInformation(void *dtz)
{
    NTSTATUS st = ST_SUCCESS;
    if (!dtz) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(dtz, 432, &st)) return st;
    return tt_rtl_query_tz_info(dtz, true);
}

static WINAPI NTSTATUS tt_RtlSetTimeZoneInformation(const void *tz)
{
    NTSTATUS st = ST_SUCCESS;
    if (!tz) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(tz, 172, &st)) return st;
    return ST_PRIVILEGE_NOT_HELD;
}

/* ================================================================== Extended Context */
/* XState: features 0/1 (x87, SSE) live in the CONTEXT itself, AVX (2: the upper halves of YMM0-15, YMM0-7 in 32-bit
 * code, the same 256-byte area) in the XSTATE behind the CONTEXT_EX that follows the CONTEXT. CONTEXT_XSTATE is
 * supported when the host saves YMM (XCR0), as Windows enables it. With XSAVEC (CPUID 0xD.1 EAX bit 1) Windows uses
 * the compacted format: CompactionMask is bit 63 and the features the buffer holds (offsets of 0-2 are the same). */
constexpr ULONG kXState = CONTEXT_ARCH | 0x40u;
constexpr ULONG kXsMin = sizeof(XSAVE_AREA_HEADER_), kXsAvx = 576 - 512, kXsFull = kXsAvx + 256;
constexpr ULONG64 kCompacted = 1ull << 63;

extern "C" __attribute__((visibility("hidden"))) uint8_t tt_xstate_avx;   /* seh_asm.S reads TT_XS_AVX */
uint8_t tt_xstate_avx;
/* computed once on any thread (cpuid/xgetbv only: also from a signal handler); TT_XS_DONE marks it known */
static WINAPI __attribute__((noinline, cold)) uint8_t xstate_flags_init(void)
{
    unsigned a = 0, b = 0, c = 0, d = 0;
    host_xstate_info hi = {};
    uint8_t f = TT_XS_DONE;
    if (tt_processor_feature(39 /* PF_AVX_INSTRUCTIONS_AVAILABLE: AVX with YMM in XCR0 */)) {
        f |= TT_XS_AVX;
        hi.off[2] = 576; hi.sz[2] = 256;
        hi.mask = 4ull;
        hi.std_xs = 64u + 256u;
        hi.cmp_xs = 64u + 256u;
        if (__get_cpuid_count(0xd, 1, &a, &b, &c, &d)) {
            if (a & 2u) f |= TT_XS_COMPACT;
            if (a & 4u) f |= TT_XS_XGETBV1;
        }
        /* Detect AVX-512 OS-enabled XState components (5=opmask, 6=ZMM_Hi256, 7=Hi16_ZMM on x64). */
        if (__get_cpuid_count(7, 0, &a, &b, &c, &d) && (b & (1u << 16))) {
            uint32_t xlo = 0, xhi = 0;
            __asm__ volatile("xgetbv" : "=a"(xlo), "=d"(xhi) : "c"(0));
            uint64_t xcr0 = ((uint64_t)xhi << 32) | xlo;
            if ((xcr0 & 0xE6ull) == 0xE6ull) {
                bool ok512 = true;
                const unsigned last_bit = TT_64 ? 7u : 6u;
                constexpr uint32_t kMaxBuf = TT_64 ? 2688u : 1664u;
                for (unsigned i = 5u; i <= last_bit; i++) {
                    if (!__get_cpuid_count(0xd, i, &a, &b, &c, &d) || !a || b < 576u || a > kMaxBuf || b > kMaxBuf - a) { ok512 = false; break; }
                    hi.off[i] = b; hi.sz[i] = a;
                    if (c & 2u) hi.aligned |= (1ull << i);
                }
                if (ok512) {
                    f |= TT_XS_AVX512;
                    hi.mask = TT_64 ? 0xE4ull : 0x64ull;
                    uint32_t std_end = 576u + 256u;
                    uint32_t cmp_end = 64u + 256u;
                    for (unsigned i = 5u; i <= last_bit; i++) {
                        if (hi.off[i] + hi.sz[i] > std_end) std_end = hi.off[i] + hi.sz[i];
                        if (hi.aligned & (1ull << i)) cmp_end = (cmp_end + 63u) & ~63u;
                        cmp_end += hi.sz[i];
                    }
                    hi.std_xs = std_end - 512u;
                    hi.cmp_xs = cmp_end;
                }
            }
        }
    }
    g_xs_host = hi;
    __atomic_store_n(&tt_xstate_avx, f, __ATOMIC_RELEASE);
    return f;
}
uint8_t tt_xstate_flags(void)
{
    uint8_t f = __atomic_load_n(&tt_xstate_avx, __ATOMIC_ACQUIRE);
    return __builtin_expect(f, 1) ? f : xstate_flags_init();
}
/* KUSER_SHARED_DATA.XState (kuser.cpp): what Windows' kernel publishes there, read by programs directly */
void tt_xstate_config_to(uint8_t *dst) { memcpy(dst, default_xstate_config(), sizeof(XSTATE_CONFIGURATION_)); }
static ULONG xs_max_len(void)
{
    (void)tt_xstate_flags();
    uint32_t m = g_xs_host.std_xs > g_xs_host.cmp_xs ? g_xs_host.std_xs : g_xs_host.cmp_xs;
    return m > kXsFull ? m : kXsFull;
}

/* the XSTATE of a CONTEXT_XSTATE context (behind its CONTEXT_EX), checked as the kernel checks it: NULL with *st set
 * when its XState is out of range, NULL with success when no CONTEXT_EX follows the CONTEXT (its XSTATE part is left
 * out). shortcut: Windows' kernel likely fails that plain CONTEXT too (STATUS_INVALID_PARAMETER); programs that set the
 * flag on one keep working (wave_810), upgrade if one depends on the error. */
/* Host-stack-safe range/val reader for internal SEH/debug CONTEXTs that sit > tt_probe_user_max() on non-LAA i386.
 * When !allow_host (user-space CONTEXT), enforces strict clamped tt_probe_read_range so crafted XState offsets cannot read host memory. */
static inline bool xs_read_range(const void *p, size_t n, NTSTATUS *st, bool allow_host)
{
    if (!allow_host) return tt_probe_read_range(p, n, st);
    if (!n) return true;
    uintptr_t a = (uintptr_t)p;
    uintptr_t last = a + n - 1;
    if (!a || last < a) { *st = STATUS_ACCESS_VIOLATION; return false; }
    if (a <= tt_probe_user_max()) return tt_probe_read_range(p, n, st);
    if (tt_mem_readable(p, n)) return true;
    *st = STATUS_ACCESS_VIOLATION;
    return false;
}
template <typename T>
static inline bool xs_read_val(const T *p, T *out, NTSTATUS *st, bool allow_host)
{
    if (!xs_read_range(p, sizeof(T), st, allow_host)) return false;
    if (!tt_probe_peek_copy(out, p, sizeof(T))) { *st = STATUS_ACCESS_VIOLATION; return false; }
    return true;
}

static XSAVE_AREA_HEADER_ *ctx_xstate_hdr(const CONTEXT *c, XSAVE_AREA_HEADER_ *h, ULONG *len, NTSTATUS *st, bool allow_host)
{
    const CONTEXT_EX_ *exp = (const CONTEXT_EX_ *)(c + 1);
    CONTEXT_EX_ ex;
    if (!xs_read_val(exp, &ex, st, allow_host)) return nullptr;
    if (ex.Legacy.Offset != -(LONG)sizeof(CONTEXT) || ex.All.Offset != -(LONG)sizeof(CONTEXT)) return nullptr;
    if (ex.XState.Offset < (LONG)sizeof(CONTEXT_EX_) || ex.XState.Length < kXsMin || ex.XState.Length > xs_max_len()) {
        *st = ST_INVALID_PARAMETER;
        return nullptr;
    }
    XSAVE_AREA_HEADER_ *xs = (XSAVE_AREA_HEADER_ *)((BYTE *)exp + ex.XState.Offset);
    if ((uintptr_t)xs < (uintptr_t)exp) { *st = ST_INVALID_PARAMETER; return nullptr; }
    if (!xs_read_val(xs, h, st, allow_host)) return nullptr;
    *len = ex.XState.Length;
    return xs;
}
/* Strict CONTEXT_EX validation for NtRaiseException when CONTEXT_XSTATE (0x40) is set (Win11 W19-58):
 * a plain CONTEXT with 0x40 and no valid CONTEXT_EX behind it returns STATUS_INVALID_PARAMETER (0xC000000D). */
extern "C" NTSTATUS tt_xstate_check_ex(const CONTEXT *c, DWORD flags)
{
    if ((flags & kXState) != kXState) return ST_SUCCESS;
    NTSTATUS st = ST_SUCCESS;
    const CONTEXT_EX_ *exp = (const CONTEXT_EX_ *)(c + 1);
    CONTEXT_EX_ ex;
    if (!tt_probe_read_val(exp, &ex, &st)) return st;
    if (ex.Legacy.Offset != -(LONG)sizeof(CONTEXT) || ex.All.Offset != -(LONG)sizeof(CONTEXT)
        || ex.Legacy.Length == 0 || ex.Legacy.Length > sizeof(CONTEXT)
        || ex.XState.Offset < (LONG)sizeof(CONTEXT_EX_)
        || ex.XState.Length < kXsMin || ex.XState.Length > xs_max_len())
        return ST_INVALID_PARAMETER;
    uint64_t end = (uint64_t)sizeof(CONTEXT) + (uint64_t)(ULONG)ex.XState.Offset + (uint64_t)ex.XState.Length;
    if (end > (uint64_t)ex.All.Length) return ST_INVALID_PARAMETER;
    const XSAVE_AREA_HEADER_ *xs = (const XSAVE_AREA_HEADER_ *)((const BYTE *)exp + ex.XState.Offset);
    if ((uintptr_t)xs < (uintptr_t)exp) return ST_INVALID_PARAMETER;
    XSAVE_AREA_HEADER_ h;
    if (!tt_probe_read_val(xs, &h, &st)) return st;
    return ST_SUCCESS;
}
static XSAVE_AREA_HEADER_ *ctx_xstate(const CONTEXT *c, ULONG *len, NTSTATUS *st, bool allow_host = false)
{
    const CONTEXT_EX_ *exp = (const CONTEXT_EX_ *)(c + 1);
    CONTEXT_EX_ ex;
    if (!xs_read_val(exp, &ex, st, allow_host)) return nullptr;
    if (ex.Legacy.Offset != -(LONG)sizeof(CONTEXT) || ex.All.Offset != -(LONG)sizeof(CONTEXT)) return nullptr;
    if (ex.XState.Offset < (LONG)sizeof(CONTEXT_EX_) || ex.XState.Length < kXsMin || ex.XState.Length > xs_max_len()) {
        *st = ST_INVALID_PARAMETER;
        return nullptr;
    }
    XSAVE_AREA_HEADER_ *xs = (XSAVE_AREA_HEADER_ *)((BYTE *)exp + ex.XState.Offset);
    if ((uintptr_t)xs < (uintptr_t)exp) { *st = ST_INVALID_PARAMETER; return nullptr; }
    if (!xs_read_range(xs, ex.XState.Length, st, allow_host)) return nullptr;
    *len = ex.XState.Length;
    return xs;
}
/* Get{Thread}Context's XSTATE part: the features the caller asks for (CompactionMask when compacted, Mask otherwise)
 * that are not in their initial state. ymmh: the 256 bytes of YMM upper halves, NULL or all zero: initial (as XSAVEOPT
 * reports it). BUFFER_OVERFLOW: the header is written, the area did not fit (ERROR_MORE_DATA). */
NTSTATUS tt_xstate_get(CONTEXT *c, const uint8_t *ymmh)
{
    if (!(tt_xstate_flags() & TT_XS_AVX)) return ST_SUCCESS;
    NTSTATUS st = ST_SUCCESS;
    ULONG len = 0;
    XSAVE_AREA_HEADER_ *xs = ctx_xstate(c, &len, &st);
    if (!xs) return st;
    bool compact = tt_xstate_flags() & TT_XS_COMPACT;
    XSAVE_AREA_HEADER_ h;
    if (!tt_peek_copy(&h, xs, sizeof h)) return ST_ACCESS_VIOLATION;
    ULONG64 want = (compact ? h.CompactionMask : h.Mask) & 4;
    bool used = false;
    for (unsigned i = 0; ymmh && i < 256 && !used; i++) used = ymmh[i] != 0;
    memset(&h, 0, sizeof h);
    h.Mask = used ? want : 0;
    h.CompactionMask = compact ? kCompacted | want : 0;
    if (!tt_probe_write_range(xs, sizeof h, &st) || !tt_poke_copy(xs, &h, sizeof h)) return st ? st : ST_ACCESS_VIOLATION;
    if (!h.Mask) return ST_SUCCESS;
    if (len < kXsFull) return ST_BUFFER_OVERFLOW;
    if (!tt_probe_write_range((BYTE *)xs + kXsAvx, 256, &st) || !tt_poke_copy((BYTE *)xs + kXsAvx, ymmh, 256)) return st ? st : ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
/* Set{Thread}Context / NtContinue's XSTATE part: the YMM upper halves to load into out, or NULL (*st an error, or
 * nothing to load). Only a Mask with AVX loads them (and, compacted, a CompactionMask that holds AVX): a context
 * without the AVX bit leaves the thread's YMM state as it is. */
/* Fault-safe single-pass range+copy for XState (rep movsb via poke_copy_raw_impl: zero vzeroupper). */
static inline bool xs_copy_checked(void *dst, const void *src, size_t n, NTSTATUS *st, bool allow_host)
{
    uintptr_t a = (uintptr_t)src;
    uintptr_t last = a + n - 1;
    if (!a || last < a) { *st = STATUS_ACCESS_VIOLATION; return false; }
    if (a <= tt_probe_user_max()) {
        if (last > tt_probe_user_max()) { *st = STATUS_ACCESS_VIOLATION; return false; }
        if (!poke_copy_raw_impl(dst, src, n, nullptr)) {
            *st = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : STATUS_ACCESS_VIOLATION;
            return false;
        }
        return true;
    }
    if (!allow_host || !tt_mem_readable(src, n) || !poke_copy_raw_impl(dst, src, n, nullptr)) {
        *st = STATUS_ACCESS_VIOLATION;
        return false;
    }
    return true;
}

/* Single-probe XState YMM reader with caller-supplied ContextFlags:
 * 0=None, 1=InitState (covered, Mask&4==0; skips 256B payload copy), 2=Active. */
extern "C" int tt_xstate_ymm_read_flags(const CONTEXT *c, DWORD f, uint8_t *out, NTSTATUS *st)
{
    *st = ST_SUCCESS;
    if ((f & kXState) != kXState || !(tt_xstate_flags() & TT_XS_AVX)) return 0;
    const bool allow_host = (uintptr_t)c > tt_probe_user_max();
    const CONTEXT_EX_ *exp = (const CONTEXT_EX_ *)(c + 1);
    CONTEXT_EX_ ex;
    XSAVE_AREA_HEADER_ h;
    const XSAVE_AREA_HEADER_ *xs = nullptr;
    ULONG len = 0;
    /* Coalesce CONTEXT_EX + aligned XSAVE_AREA_HEADER into a single same-page copy on the fault-frame fast path. */
    constexpr size_t kFastSpan = 88u + sizeof(XSAVE_AREA_HEADER_);
    uintptr_t ea = (uintptr_t)exp;
    if (!allow_host && ea && (ea & 4095u) <= 4096u - kFastSpan && ea + kFastSpan - 1u <= tt_probe_user_max()) {
        alignas(8) uint8_t hdr_buf[kFastSpan];
        if (!poke_copy_raw_impl(hdr_buf, exp, kFastSpan, nullptr)) {
            *st = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : STATUS_ACCESS_VIOLATION;
            return 0;
        }
        memcpy(&ex, hdr_buf, sizeof ex);
        if (ex.Legacy.Offset != -(LONG)sizeof(CONTEXT) || ex.All.Offset != -(LONG)sizeof(CONTEXT)) return 0;
        if (ex.XState.Offset < (LONG)sizeof(CONTEXT_EX_) || ex.XState.Length < kXsMin || ex.XState.Length > xs_max_len()) {
            *st = ST_INVALID_PARAMETER;
            return 0;
        }
        xs = (const XSAVE_AREA_HEADER_ *)((const BYTE *)exp + ex.XState.Offset);
        if ((uintptr_t)xs < ea) { *st = ST_INVALID_PARAMETER; return 0; }
        len = ex.XState.Length;
        if ((size_t)ex.XState.Offset <= 88u) {
            memcpy(&h, hdr_buf + ex.XState.Offset, sizeof h);
        } else if (!xs_copy_checked(&h, xs, sizeof h, st, false)) {
            return 0;
        }
    } else {
        if (!xs_copy_checked(&ex, exp, sizeof ex, st, allow_host)) return 0;
        if (ex.Legacy.Offset != -(LONG)sizeof(CONTEXT) || ex.All.Offset != -(LONG)sizeof(CONTEXT)) return 0;
        if (ex.XState.Offset < (LONG)sizeof(CONTEXT_EX_) || ex.XState.Length < kXsMin || ex.XState.Length > xs_max_len()) {
            *st = ST_INVALID_PARAMETER;
            return 0;
        }
        xs = (const XSAVE_AREA_HEADER_ *)((const BYTE *)exp + ex.XState.Offset);
        if ((uintptr_t)xs < ea) { *st = ST_INVALID_PARAMETER; return 0; }
        len = ex.XState.Length;
        if (!xs_copy_checked(&h, xs, sizeof h, st, allow_host)) return 0;
    }
    if ((h.CompactionMask & kCompacted) && !(h.CompactionMask & 4)) return 0;
    if (!(h.Mask & 4)) return 1;
    if (len < kXsFull) { *st = ST_BUFFER_OVERFLOW; return 0; }
    if (!xs_copy_checked(out, (const BYTE *)xs + kXsAvx, 256, st, allow_host)) return 0;
    return 2;
}
extern "C" int tt_xstate_ymm_read(const CONTEXT *c, uint8_t *out, NTSTATUS *st)
{
    *st = ST_SUCCESS;
    const bool allow_host = (uintptr_t)c > tt_probe_user_max();
    DWORD f;
    if (!xs_copy_checked(&f, &c->ContextFlags, sizeof f, st, allow_host)) return 0;
    return tt_xstate_ymm_read_flags(c, f, out, st);
}
const uint8_t *tt_xstate_ymm_in(const CONTEXT *c, uint8_t *out, NTSTATUS *st)
{
    return tt_xstate_ymm_read(c, out, st) == 2 ? out : nullptr;
}
/* debugger SetThreadContext on a fault CONTEXT_XSTATE: update its YMM upper halves in place */
void tt_xstate_ymm_set(CONTEXT *c, const uint8_t *ymmh)
{
    if (!(tt_xstate_flags() & TT_XS_AVX) || !c || !ymmh) return;
    const bool allow_host = (uintptr_t)c > tt_probe_user_max();
    NTSTATUS st = ST_SUCCESS;
    DWORD f = 0;
    if (!xs_read_val(&c->ContextFlags, &f, &st, allow_host) || (f & kXState) != kXState) return;
    ULONG len = 0;
    XSAVE_AREA_HEADER_ *xs = ctx_xstate(c, &len, &st, allow_host);
    if (!xs || len < kXsFull || !(allow_host ? tt_mem_writable(xs, kXsFull) : tt_probe_write_range(xs, kXsFull, &st))) return;
    XSAVE_AREA_HEADER_ h;
    if (!tt_peek_copy(&h, xs, sizeof h)) return;
    h.Mask |= 4;
    if (h.CompactionMask & kCompacted) h.CompactionMask |= 4;
    if (!tt_poke_copy(xs, &h, sizeof h)) return;
    (void)tt_poke_copy((BYTE *)xs + kXsAvx, ymmh, 256);
}
/* a signal frame's XSAVE image, fx its FXSAVE part (Linux' _fpx_sw_bytes at 464 tell what follows): the AVX area,
 * NULL when the frame has none (or, for reading, AVX is in its initial state). write: marks AVX as present. */
uint8_t *tt_fx_ymmh(uint8_t *fx, bool write)
{
    if (!fx || !(tt_xstate_flags() & TT_XS_AVX)) return nullptr;
    uint32_t magic, size;
    uint64_t feat, bv;
    memcpy(&magic, fx + 464, 4); memcpy(&feat, fx + 472, 8); memcpy(&size, fx + 480, 4);
    if (magic != 0x46505853u /* FP_XSTATE_MAGIC1 */ || !(feat & 4) || size < 512 + kXsFull) return nullptr;
    memcpy(&bv, fx + 512, 8);   /* XSTATE_BV: the features the image holds */
    if (write) { bv |= 4; memcpy(fx + 512, &bv, 8); }
    return (bv & 4) ? fx + 512 + kXsAvx : nullptr;
}
/* a fault's context gets its XSTATE (the signal frame's YMM upper halves, NULL: initial state) at xs, 64-aligned behind
 * the CONTEXT_EX that follows the CONTEXT: CONTEXT_XSTATE, as Windows' kernel gives it to exception handlers */
void tt_xstate_fault(CONTEXT *c, uint8_t *xs, const uint8_t *ymmh)
{
    if (!(tt_xstate_flags() & TT_XS_AVX)) return;
    CONTEXT_EX_ *ex = (CONTEXT_EX_ *)(c + 1);
    XSAVE_AREA_HEADER_ h = {};
    h.Mask = ymmh ? 4 : 0;
    h.CompactionMask = (tt_xstate_flags() & TT_XS_COMPACT) ? kCompacted | 4 : 0;
    memcpy(xs, &h, sizeof h);
    if (ymmh) memcpy(xs + kXsAvx, ymmh, 256);
    ex->Legacy = { -(LONG)sizeof(CONTEXT), (ULONG)sizeof(CONTEXT) };
    ex->XState = { (LONG)(xs - (uint8_t *)ex), kXsFull };
    ex->All = { -(LONG)sizeof(CONTEXT), (ULONG)sizeof(CONTEXT) + (ULONG)ex->XState.Offset + kXsFull };
    c->ContextFlags |= kXState;
}
/* RaiseException & co. (Win11: 0x10004f on x64, 0x1007f under WOW64): the context NtRaiseException hands the dispatcher has
 * its XSTATE too. The raise's entry (seh_asm.S, cxx_throw.cpp) leaves room for the CONTEXT_EX and the XSTATE behind
 * the CONTEXT. The upper halves are taken first thing: host code (glibc's AVX string functions) clears them. */
const uint8_t *tt_xstate_raise_ymmh(uint8_t *buf)
{
    if (!(tt_xstate_flags() & TT_XS_AVX)) return nullptr;
    tt_ymmh_save(buf);
    const uint64_t *p = (const uint64_t *)buf;
    uint64_t nz = 0;
    constexpr unsigned nq = TT_64 ? 32u : 16u;
    for (unsigned i = 0; i < nq; i++) nz |= p[i];
    return nz ? buf : nullptr;
}
void tt_xstate_raise(CONTEXT *c, const uint8_t *ymmh)
{
    tt_xstate_fault(c, (uint8_t *)(((uintptr_t)(c + 1) + sizeof(CONTEXT_EX_) + 63) & ~(uintptr_t)63), ymmh);
}
/* the live upper halves of YMM0-15 (YMM0-7 in 32-bit code); only with TT_XS_AVX. No host code may run between a
 * load and the return to the program: glibc's AVX string functions end with vzeroupper. p: 256 bytes, all written. */
#ifdef __x86_64__
#define TT_YMM_EACH(X) X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) X(9) X(10) X(11) X(12) X(13) X(14) X(15)
#else
#define TT_YMM_EACH(X) X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7)
#endif
#define TT_YMM_SAVE(n) "vextractf128 $1, %%ymm" #n ", " #n "*16(%0)\n"
#define TT_YMM_LOAD(n) "vinsertf128 $1, " #n "*16(%0), %%ymm" #n ", %%ymm" #n "\n"
/* ---- AVX-512 fault-frame & XRSTOR helpers (EXC2-4; zero overhead on non-AVX-512 CPUs) ---- */
extern "C" uint32_t tt_xstate_fault_size(void)
{
    uint8_t fl = tt_xstate_flags();
    if (!(fl & TT_XS_AVX512)) return kXsFull;
    return (fl & TT_XS_COMPACT) ? g_xs_host.cmp_xs : g_xs_host.std_xs;
}
extern "C" void tt_xstate_fault_fx(CONTEXT *c, uint8_t *xs, const uint8_t *fx)
{
    uint8_t fl = tt_xstate_flags();
    if (!(fl & TT_XS_AVX512)) {
        tt_xstate_fault(c, xs, fx ? tt_fx_ymmh((uint8_t *)fx, false) : nullptr);
        return;
    }
    const XSTATE_CONFIGURATION_ *cfg = default_xstate_config();
    CONTEXT_EX_ *ex = (CONTEXT_EX_ *)(c + 1);
    uint32_t xs_len = tt_xstate_fault_size();
    uint64_t comp_mask = (fl & TT_XS_COMPACT) ? (kCompacted | g_xs_host.mask) : 0ull;
    XSAVE_AREA_HEADER_ h = {};
    h.CompactionMask = comp_mask;
    uint32_t magic = 0, fsize = 0;
    uint64_t feat = 0, bv = 0;
    bool have_fx = false;
    if (fx) {
        memcpy(&magic, fx + 464, 4);
        memcpy(&feat, fx + 472, 8);
        memcpy(&fsize, fx + 480, 4);
        if (magic == 0x46505853u /* FP_XSTATE_MAGIC1 */ && fsize >= 576u) {
            memcpy(&bv, fx + 512, 8);
            have_fx = true;
        }
    }
    for (unsigned i : { 2u, 5u, 6u, 7u }) {
        uint64_t bit = 1ull << i;
        if (!(g_xs_host.mask & bit)) continue;
        if (!have_fx || !(feat & bit) || !(bv & bit)) continue;
        if (fsize < g_xs_host.off[i] + g_xs_host.sz[i]) continue;
        ULONG dst_off = xstate_feature_offset(cfg, comp_mask, i);
        if (dst_off != 0xFFFFFFFFu && dst_off + g_xs_host.sz[i] <= xs_len) {
            memcpy(xs + dst_off, fx + g_xs_host.off[i], g_xs_host.sz[i]);
            h.Mask |= bit;
        }
    }
    memcpy(xs, &h, sizeof h);
    ex->Legacy = { -(LONG)sizeof(CONTEXT), (ULONG)sizeof(CONTEXT) };
    ex->XState = { (LONG)(xs - (uint8_t *)ex), xs_len };
    ex->All = { -(LONG)sizeof(CONTEXT), (ULONG)sizeof(CONTEXT) + (ULONG)ex->XState.Offset + xs_len };
    c->ContextFlags |= kXState;
}
extern "C" void tt_xstate_fault_from_live(CONTEXT *c, uint8_t *xs, const uint8_t *xsave_buf, uint64_t rfbm)
{
    uint8_t fl = tt_xstate_flags();
    if (!(fl & TT_XS_AVX512)) {
        tt_xstate_fault(c, xs, xsave_buf);
        return;
    }
    const XSTATE_CONFIGURATION_ *cfg = default_xstate_config();
    CONTEXT_EX_ *ex = (CONTEXT_EX_ *)(c + 1);
    uint32_t xs_len = tt_xstate_fault_size();
    uint64_t comp_mask = (fl & TT_XS_COMPACT) ? (kCompacted | g_xs_host.mask) : 0ull;
    XSAVE_AREA_HEADER_ h = {};
    h.CompactionMask = comp_mask;
    uint64_t bv = 0;
    if (xsave_buf && rfbm) memcpy(&bv, xsave_buf + 512, 8);
    bv &= rfbm & g_xs_host.mask;
    for (unsigned i : { 2u, 5u, 6u, 7u }) {
        uint64_t bit = 1ull << i;
        if (!(bv & bit)) continue;
        ULONG dst_off = xstate_feature_offset(cfg, comp_mask, i);
        if (dst_off != 0xFFFFFFFFu && dst_off + g_xs_host.sz[i] <= xs_len) {
            memcpy(xs + dst_off, xsave_buf + g_xs_host.off[i], g_xs_host.sz[i]);
            h.Mask |= bit;
        }
    }
    memcpy(xs, &h, sizeof h);
    ex->Legacy = { -(LONG)sizeof(CONTEXT), (ULONG)sizeof(CONTEXT) };
    ex->XState = { (LONG)(xs - (uint8_t *)ex), xs_len };
    ex->All = { -(LONG)sizeof(CONTEXT), (ULONG)sizeof(CONTEXT) + (ULONG)ex->XState.Offset + xs_len };
    c->ContextFlags |= kXState;
}
static inline uint64_t xstate_xinuse(void)
{
    uint32_t lo = 0, hi = 0;
    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(1));
    return ((uint64_t)hi << 32) | lo;
}
static inline void xstate_zero_hdr(uint8_t *xsave_buf)
{
    uint64_t *p = (uint64_t *)(xsave_buf + 512);
    for (int k = 0; k < 8; k++) p[k] = 0;
}
extern "C" uint64_t tt_xstate_read_avx512(const CONTEXT *c, uint8_t *xsave_buf, uint64_t live_rfbm, NTSTATUS *st)
{
    *st = ST_SUCCESS;
    if (!(tt_xstate_flags() & TT_XS_AVX512)) return 0;
    const bool allow_host = (uintptr_t)c > tt_probe_user_max();
    DWORD f = 0;
    if (!xs_read_val(&c->ContextFlags, &f, st, allow_host) || (f & kXState) != kXState) return live_rfbm;
    ULONG len = 0;
    XSAVE_AREA_HEADER_ h;
    const XSAVE_AREA_HEADER_ *xs = ctx_xstate_hdr(c, &h, &len, st, allow_host);
    if (!xs) return *st ? 0 : live_rfbm;
    uint64_t covered = (h.CompactionMask & kCompacted) ? (h.CompactionMask & g_xs_host.mask) : g_xs_host.mask;
    if (!covered) return live_rfbm;
    const XSTATE_CONFIGURATION_ *cfg = default_xstate_config();
    uint64_t live_bv = 0;
    if (live_rfbm) memcpy(&live_bv, xsave_buf + 512, 8);
    else xstate_zero_hdr(xsave_buf);
    uint64_t overlay = h.Mask & covered;
    for (unsigned i : { 2u, 5u, 6u, 7u }) {
        uint64_t bit = 1ull << i;
        if (!(overlay & bit)) continue;
        ULONG off = xstate_feature_offset(cfg, h.CompactionMask, i);
        if (off == 0xFFFFFFFFu || off > len || g_xs_host.sz[i] > len - off) {
            *st = ST_BUFFER_OVERFLOW;
            return 0;
        }
        if (!xs_read_range((const uint8_t *)xs + off, g_xs_host.sz[i], st, allow_host)) return 0;
        if (!tt_peek_copy(xsave_buf + g_xs_host.off[i], (const uint8_t *)xs + off, g_xs_host.sz[i])) {
            *st = ST_ACCESS_VIOLATION;
            return 0;
        }
    }
    uint64_t bv = (live_bv & ~covered) | overlay;
    memcpy(xsave_buf + 512, &bv, 8);
    return live_rfbm | covered;
}
/* Single-pass AVX-512 prepare for NtContinue / RtlRestoreContext: inspects ctx's XSTATE header BEFORE any live
 * xsave so full-coverage contexts skip xsave completely, and filters uncovered live state via xgetbv(1) (XINUSE)
 * instead of xsaveopt (xsaveopt's modified-tracking is unsafe on a stack buffer reused after xrstor). */
extern "C" uint64_t tt_xstate_prepare_avx512(const CONTEXT *c, uint8_t *xsave_buf, uint64_t *out_bv, NTSTATUS *st)
{
    *st = ST_SUCCESS;
    *out_bv = 0;
    uint8_t fl = tt_xstate_flags();
    if (!(fl & TT_XS_AVX512)) return 0;
    const bool allow_host = (uintptr_t)c > tt_probe_user_max();
    DWORD f = 0;
    if (!xs_read_val(&c->ContextFlags, &f, st, allow_host)) return 0;
    ULONG len = 0;
    XSAVE_AREA_HEADER_ h = {};
    const XSAVE_AREA_HEADER_ *xs = nullptr;
    uint64_t covered = 0, overlay = 0;
    if ((f & kXState) == kXState) {
        xs = ctx_xstate_hdr(c, &h, &len, st, allow_host);
        if (!xs && *st) return 0;
        if (xs) {
            covered = (h.CompactionMask & kCompacted) ? (h.CompactionMask & g_xs_host.mask) : g_xs_host.mask;
            overlay = h.Mask & covered;
        }
    }
    uint64_t missing = g_xs_host.mask & ~covered;
    uint64_t live_bv = 0;
    bool hdr_zeroed = false;
    if (missing) {
        uint64_t inuse = (fl & TT_XS_XGETBV1) ? (xstate_xinuse() & missing) : missing;
        if (inuse) {
            xstate_zero_hdr(xsave_buf);
            hdr_zeroed = true;
            uint32_t lo = (uint32_t)inuse, hi = (uint32_t)(inuse >> 32);
            __asm__ volatile("xsave (%0)" : : "r"(xsave_buf), "a"(lo), "d"(hi) : "memory");
            memcpy(&live_bv, xsave_buf + 512, 8);
            live_bv &= inuse;
        }
    }
    if (overlay) {
        const XSTATE_CONFIGURATION_ *cfg = default_xstate_config();
        if (!hdr_zeroed) { xstate_zero_hdr(xsave_buf); hdr_zeroed = true; }
        for (unsigned i : { 2u, 5u, 6u, 7u }) {
            uint64_t bit = 1ull << i;
            if (!(overlay & bit)) continue;
            ULONG off = xstate_feature_offset(cfg, h.CompactionMask, i);
            if (off == 0xFFFFFFFFu || off > len || g_xs_host.sz[i] > len - off) {
                *st = ST_BUFFER_OVERFLOW;
                return 0;
            }
            if (!xs_read_range((const uint8_t *)xs + off, g_xs_host.sz[i], st, allow_host)) return 0;
            if (!tt_peek_copy(xsave_buf + g_xs_host.off[i], (const uint8_t *)xs + off, g_xs_host.sz[i])) {
                *st = ST_ACCESS_VIOLATION;
                return 0;
            }
        }
    }
    uint64_t bv = live_bv | overlay;
    if (bv) memcpy(xsave_buf + 512, &bv, 8);
    *out_bv = bv;
    return g_xs_host.mask;
}
extern "C" __attribute__((noinline)) uint64_t tt_xstate_save_live_avx512(uint8_t *xsave_buf)
{
    uint8_t fl = tt_xstate_flags();
    if (!(fl & TT_XS_AVX512)) return 0;
    uint64_t rfbm = g_xs_host.mask;
    xstate_zero_hdr(xsave_buf);
    uint64_t inuse = (fl & TT_XS_XGETBV1) ? (xstate_xinuse() & rfbm) : rfbm;
    if (inuse) {
        uint32_t lo = (uint32_t)inuse, hi = (uint32_t)(inuse >> 32);
        __asm__ volatile("xsave (%0)" : : "r"(xsave_buf), "a"(lo), "d"(hi) : "memory");
    }
    return rfbm;
}
extern "C" __attribute__((noinline)) void tt_xstate_load_avx512(const uint8_t *xsave_buf, uint64_t rfbm, uint64_t bv)
{
    if (!bv) {
        if (tt_xstate_flags() & TT_XS_XGETBV1) {
            uint64_t cur = xstate_xinuse() & rfbm;
            if (!cur) return;
            if (!(cur & ~0x44ull)) { __asm__ volatile("vzeroupper" ::: "memory"); return; }
        }
        alignas(64) static const uint8_t kZeroXs[TT_64 ? 2688 : 1664] = {};
        xsave_buf = kZeroXs;
    }
    uint32_t lo = (uint32_t)rfbm, hi = (uint32_t)(rfbm >> 32);
    __asm__ volatile("xrstor (%0)" : : "r"(xsave_buf), "a"(lo), "d"(hi) : "memory");
}
__attribute__((noinline)) void tt_ymmh_save(uint8_t *p)
{
    __asm__ volatile(TT_YMM_EACH(TT_YMM_SAVE) : : "r"(p) : "memory");
    if (!TT_64) {   /* YMM8-15: none in 32-bit code (bug: left as they were). Not memset: the XMM registers are still the program's */
        uint8_t *hi = p + 128; unsigned n = 32;
        __asm__ volatile("rep stosl" : "+D"(hi), "+c"(n) : "a"(0) : "memory");
    }
}
__attribute__((noinline)) void tt_ymmh_load(const uint8_t *p) { __asm__ volatile(TT_YMM_EACH(TT_YMM_LOAD) : : "r"(p) : "memory"); }

/* the two CONTEXT layouts both architectures' Rtl*ExtendedContext and InitializeContext take (x64 and x86, as
 * Windows: a 64-bit debugger builds a WOW64 thread's). CONTEXT_EX counts 0x20 bytes for both (Windows 11). */
/* ranges: where each part of the CONTEXT starts (the flag that copies it, 0: none), up to its size (RtlCopyContext) */
struct ctx_range { USHORT start, flag; };
static const ctx_range kRangesAmd64[] = {
    { 0x34, 0x8 } /* MxCsr */, { 0x38, 0x1 } /* SegCs */, { 0x3a, 0x4 } /* SegDs-Gs */, { 0x42, 0x1 } /* SegSs, EFlags */,
    { 0x48, 0x10 } /* Dr0-7 */, { 0x78, 0x2 } /* Rax-Rbx */, { 0x98, 0x1 } /* Rsp */, { 0xa0, 0x2 } /* Rbp-R15 */,
    { 0xf8, 0x1 } /* Rip */, { 0x100, 0x8 } /* FltSave: x87, XMM0-15 */, { 0x2a0, 0 }, { 0x4b0, 0x10 } /* last branch */, { 0x4d0, 0 },
};
static const ctx_range kRangesI386[] = {
    { 0x04, 0x10 } /* Dr0-7 */, { 0x1c, 0x8 } /* FloatSave */, { 0x8c, 0x4 } /* SegGs-Ds */, { 0x9c, 0x2 } /* Edi-Eax */,
    { 0xb4, 0x1 } /* Ebp-SegSs */, { 0xcc, 0x20 } /* ExtendedRegisters: x87, XMM0-7 */, { 0x1ec, 0 }, { 0x2cc, 0 },
};
struct ctx_layout { ULONG arch, supported, size, legacy, align, flags_off; const ctx_range *ranges; };
static const ctx_layout kLayouts[] = {
    { 0x00100000u, 0xf800005fu, 0x4d0, 0x4d0, 15, 0x30, kRangesAmd64 },   /* CONTEXT_AMD64: all parts, XSTATE */
    { 0x00010000u, 0xf800007fu, 0x2cc, 0xcc, 3, 0, kRangesI386 },        /* CONTEXT_i386: legacy part ends at ExtendedRegisters */
};
/* the parts flags names, from s to d (both of layout l); d's flags get them */
static bool ctx_copy_ranges(BYTE *d, const BYTE *s, ULONG flags, const ctx_layout *l)
{
    BYTE sbuf[0x4d0];
    if (!tt_peek_copy(sbuf, s, l->size)) return false;
    ULONG start = 0;
    uint32_t df = 0;
    for (const ctx_range *r = l->ranges;; r++) {
        if (r->flag & flags) { if (!start) start = r->start; }
        else if (start) {
            if (!tt_poke_copy(d + start, sbuf + start, r->start - start)) return false;
            start = 0;
        }
        if (r->start == l->size) break;
    }
    if (!tt_peek_u32(d + l->flags_off, &df)) return false;
    df |= flags;
    return tt_poke((ULONG *)(d + l->flags_off), (ULONG)df);
}
constexpr ULONG kCtxExLen = 0x20;
static_assert(sizeof(CONTEXT) == (TT_64 ? 0x4d0 : 0x2cc), "CONTEXT layout");
/* flags' layout, or NULL: no architecture, two of them, or a part that layout has not */
static const ctx_layout *ctx_layout_of(ULONG flags)
{
    for (const ctx_layout &l : kLayouts)
        if ((flags & 0x001F0000u) == l.arch) return (flags & ~(l.supported | l.arch)) ? nullptr : &l;
    return nullptr;
}

static WINAPI TT_NOSP NTSTATUS rtl_get_extended_context_length2_impl(ULONG flags, ULONG *need_out, ULONG64 compaction_mask)
{
    const ctx_layout *l = ctx_layout_of(flags);
    if (!need_out || !l) return ST_INVALID_PARAMETER;
    ULONG need = l->size + kCtxExLen + l->align;   /* room to align the CONTEXT (16, 4) */
    if ((flags & (l->arch | 0x40u)) == (l->arch | 0x40u)) {
        if (!(tt_xstate_flags() & TT_XS_AVX)) return ST_NOT_SUPPORTED;
        need = l->size + kCtxExLen + 63u + xstate_total_size(default_xstate_config(), compaction_mask);
    }
    *need_out = need;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlGetExtendedContextLength2(ULONG flags, ULONG *len, ULONG64 compaction_mask)
{
    NTSTATUS st = ST_SUCCESS;
    ULONG need = 0;
    if (!len) return ST_INVALID_PARAMETER;
    if ((st = rtl_get_extended_context_length2_impl(flags, &need, compaction_mask)) != ST_SUCCESS) return st;
    if (!tt_probe_write_val(len, need, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlGetExtendedContextLength(ULONG flags, ULONG *len)
{
    return tt_RtlGetExtendedContextLength2(flags, len, ~0ull);
}

static WINAPI TT_NOSP NTSTATUS rtl_initialize_extended_context2_impl(void *buf, ULONG flags, CONTEXT_EX_ **ex_out, ULONG64 compaction_mask)
{
    NTSTATUS st = ST_SUCCESS;
    const ctx_layout *l = ctx_layout_of(flags);
    if (!buf || !ex_out || !l) return ST_INVALID_PARAMETER;
    bool xstate = (flags & (l->arch | 0x40u)) == (l->arch | 0x40u);
    if (xstate && !(tt_xstate_flags() & TT_XS_AVX)) return ST_NOT_SUPPORTED;
    BYTE *aligned = (BYTE *)(((uintptr_t)buf + l->align) & ~(uintptr_t)l->align);
    if (!tt_probe_write_range(aligned, l->size + sizeof(CONTEXT_EX_), &st)) return st;
    /* only the flags: the registers stay as the caller left them (Windows) */
    if (!tt_poke((ULONG *)(aligned + l->flags_off), flags)) return ST_ACCESS_VIOLATION;
    CONTEXT_EX_ *ex = (CONTEXT_EX_ *)(aligned + l->size);
    CONTEXT_EX_ ex_val = {};
    ex_val.Legacy.Offset = ex_val.All.Offset = -(LONG)l->size;
    ex_val.Legacy.Length = (flags & 0x20u) ? l->size : l->legacy;
    if (xstate) {
        const XSTATE_CONFIGURATION_ *cfg = default_xstate_config();
        BYTE *xs = (BYTE *)(((uintptr_t)ex + kCtxExLen + 63u) & ~(uintptr_t)63u);
        ULONG xs_len = xstate_total_size(cfg, compaction_mask);
        if (!tt_probe_write_range(xs, xs_len, &st)) return st;
        if (!tt_poke_zero(xs, xs_len)) return ST_ACCESS_VIOLATION;
        if (tt_xstate_flags() & TT_XS_COMPACT) {
            ULONG64 cm = kCompacted | (compaction_mask & cfg->EnabledFeatures);
            if (!tt_poke_copy(&((XSAVE_AREA_HEADER_ *)xs)->CompactionMask, &cm, sizeof(cm))) return ST_ACCESS_VIOLATION;
        }
        ex_val.XState.Offset = (LONG)(xs - (BYTE *)ex);
        ex_val.XState.Length = xs_len;
        ex_val.All.Length = l->size + (ULONG)ex_val.XState.Offset + xs_len;
    } else {
        ex_val.XState.Offset = kCtxExLen + 1;
        ex_val.XState.Length = 0;
        ex_val.All.Length = l->size + kCtxExLen;
    }
    if (!tt_poke_copy(ex, &ex_val, sizeof(ex_val))) return ST_ACCESS_VIOLATION;
    *ex_out = ex;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlInitializeExtendedContext2(void *buf, ULONG flags, CONTEXT_EX_ **out_ex, ULONG64 compaction_mask)
{
    NTSTATUS st = ST_SUCCESS;
    CONTEXT_EX_ *ex = nullptr;
    if (!out_ex) return ST_INVALID_PARAMETER;
    if ((st = rtl_initialize_extended_context2_impl(buf, flags, &ex, compaction_mask)) != ST_SUCCESS) return st;
    if (!tt_probe_write_val(out_ex, ex, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlInitializeExtendedContext(void *buf, ULONG flags, CONTEXT_EX_ **out_ex)
{
    return tt_RtlInitializeExtendedContext2(buf, flags, out_ex, ~0ull);
}

static WINAPI TT_NOSP void *tt_RtlLocateLegacyContext(CONTEXT_EX_ *ex, ULONG *len)
{
    NTSTATUS st = ST_SUCCESS;
    CONTEXT_EX_ e = {};
    if (!ex || !tt_probe_read_range(ex, sizeof(CONTEXT_EX_), &st) || !tt_peek_copy(&e, ex, sizeof(e))) return nullptr;
    if (len && tt_probe_write_range(len, sizeof(*len), &st)) (void)tt_poke(len, e.Legacy.Length);
    return (BYTE *)ex + e.Legacy.Offset;
}

static WINAPI TT_NOSP void *rtl_locate_extended_feature_impl(CONTEXT_EX_ *ex, ULONG feature_id,
    const XSTATE_CONFIGURATION_ *cfg, ULONG *len)
{
    NTSTATUS st = ST_SUCCESS;
    if (!ex || !cfg || feature_id < 2 || feature_id >= 64) return nullptr;
    CONTEXT_EX_ e = {};
    if (!tt_probe_read_range(ex, sizeof(CONTEXT_EX_), &st) || !tt_peek_copy(&e, ex, sizeof(e))) return nullptr;
    if (e.XState.Length < sizeof(XSAVE_AREA_HEADER_)) return nullptr;
    ULONG64 bit = 1ull << feature_id;
    if (!(cfg->EnabledFeatures & bit)) return nullptr;
    XSAVE_AREA_HEADER_ hdr = {};
    BYTE *xs = (BYTE *)ex + e.XState.Offset;
    if (!tt_probe_read_range(xs, sizeof(hdr), &st) || !tt_peek_copy(&hdr, xs, sizeof(hdr))) return nullptr;
    ULONG fsz = (hdr.CompactionMask & kCompacted) && cfg->AllFeatures[feature_id]
        ? cfg->AllFeatures[feature_id] : cfg->Features[feature_id].Size;
    if (len && tt_probe_write_range(len, sizeof(*len), &st)) (void)tt_poke(len, fsz);
    ULONG off = xstate_feature_offset(cfg, hdr.CompactionMask, feature_id);
    if (off == 0xFFFFFFFFu || !fsz || off > e.XState.Length || fsz > e.XState.Length - off) return nullptr;
    return xs + off;
}

static WINAPI void *tt_RtlLocateExtendedFeature2(CONTEXT_EX_ *ex, ULONG feature_id,
    XSTATE_CONFIGURATION_ *cfg, ULONG *len)
{
    NTSTATUS st = ST_SUCCESS;
    XSTATE_CONFIGURATION_ c = {};
    if (!cfg || !tt_probe_read_range(cfg, sizeof(c), &st) || !tt_peek_copy(&c, cfg, sizeof(c))) return nullptr;
    return rtl_locate_extended_feature_impl(ex, feature_id, &c, len);
}

static WINAPI TT_NOSP void *tt_RtlLocateExtendedFeature(CONTEXT_EX_ *ex, ULONG feature_id, ULONG *len)
{
    return rtl_locate_extended_feature_impl(ex, feature_id, default_xstate_config(), len);
}

static WINAPI TT_NOSP void tt_RtlSetExtendedFeaturesMask(CONTEXT_EX_ *ex, ULONG64 mask)
{
    NTSTATUS st = ST_SUCCESS;
    CONTEXT_EX_ e = {};
    if (!ex || !tt_probe_read_range(ex, sizeof(CONTEXT_EX_), &st) || !tt_peek_copy(&e, ex, sizeof(e))) return;
    if (e.XState.Length < sizeof(XSAVE_AREA_HEADER_)) return;
    XSAVE_AREA_HEADER_ *xs = (XSAVE_AREA_HEADER_ *)((BYTE *)ex + e.XState.Offset);
    ULONG64 allowed = default_xstate_config()->EnabledFeatures & ~3ull;
    ULONG64 val = mask & allowed;
    if (tt_probe_write_range(&xs->Mask, sizeof(val), &st)) (void)tt_poke_copy(&xs->Mask, &val, sizeof(val));
}

static WINAPI TT_NOSP ULONG64 tt_RtlGetExtendedFeaturesMask(CONTEXT_EX_ *ex)
{
    NTSTATUS st = ST_SUCCESS;
    CONTEXT_EX_ e = {};
    if (!ex || !tt_probe_read_range(ex, sizeof(CONTEXT_EX_), &st) || !tt_peek_copy(&e, ex, sizeof(e))) return 0;
    if (e.XState.Length < sizeof(XSAVE_AREA_HEADER_)) return 0;
    const XSAVE_AREA_HEADER_ *xs = (const XSAVE_AREA_HEADER_ *)((const BYTE *)ex + e.XState.Offset);
    ULONG64 m = 0;
    if (!tt_probe_read_range(&xs->Mask, sizeof(m), &st) || !tt_peek_copy(&m, &xs->Mask, sizeof(m))) return 0;
    return m & ~3ull;
}

static WINAPI NTSTATUS tt_RtlCopyExtendedContext(CONTEXT_EX_ *dst, ULONG flags, CONTEXT_EX_ *src)
{
    NTSTATUS st = ST_SUCCESS;
    const ctx_layout *l = ctx_layout_of(flags);
    if (!dst || !src || !l) return ST_INVALID_PARAMETER;
    bool xstate = (flags & (l->arch | 0x40u)) == (l->arch | 0x40u);
    if (xstate && !(tt_xstate_flags() & TT_XS_AVX)) return ST_NOT_SUPPORTED;
    /* the CONTEXT right before its CONTEXT_EX (RtlCopyContext's may have none: only the XSTATE part reads them) */
    BYTE *dc = (BYTE *)dst - l->size;
    const BYTE *sc = (const BYTE *)src - l->size;
    if (!tt_probe_write_range(dc, l->size, &st) || !tt_probe_read_range(sc, l->size, &st)) return st;
    if (!ctx_copy_ranges(dc, sc, flags, l)) return ST_ACCESS_VIOLATION;   /* the legacy parts (the XSTATE part: below) */
    if (!xstate) return ST_SUCCESS;
    CONTEXT_EX_ sex = {}, dex = {};
    if (!tt_probe_read_range(src, sizeof(CONTEXT_EX_), &st) || !tt_probe_read_range(dst, sizeof(CONTEXT_EX_), &st)) return st;
    if (!tt_peek_copy(&sex, src, sizeof(sex)) || !tt_peek_copy(&dex, dst, sizeof(dex))) return ST_ACCESS_VIOLATION;
    if (dex.XState.Length < kXsMin) return ST_BUFFER_OVERFLOW;
    /* as Windows: the source's features in the destination's header, the AVX area when both hold it */
    BYTE *dxs = (BYTE *)dst + dex.XState.Offset;
    const BYTE *sxs = (const BYTE *)src + sex.XState.Offset;
    XSAVE_AREA_HEADER_ h = {};
    if (sex.XState.Length >= kXsMin && (!tt_probe_read_range(sxs, sizeof(h), &st) || !tt_peek_copy(&h, sxs, sizeof(h))))
        return st ? st : ST_ACCESS_VIOLATION;
    const XSTATE_CONFIGURATION_ *cfg = default_xstate_config();
    ULONG64 en = cfg->EnabledFeatures;
    XSAVE_AREA_HEADER_ dh_cur = {};
    if (!tt_probe_read_range(dxs, sizeof(dh_cur), &st) || !tt_peek_copy(&dh_cur, dxs, sizeof(dh_cur)))
        return st ? st : ST_ACCESS_VIOLATION;
    XSAVE_AREA_HEADER_ d = {};
    if (tt_xstate_flags() & TT_XS_COMPACT) {
        if (dh_cur.CompactionMask & kCompacted) d.CompactionMask = kCompacted | (dh_cur.CompactionMask & en);
        else if (h.CompactionMask & kCompacted) d.CompactionMask = kCompacted | (h.CompactionMask & en);
    }
    ULONG64 copy_mask = h.Mask & en & ~3ull;
    for (ULONG i = 2; i < 64; i++) {
        ULONG64 bit = 1ull << i;
        if (!(copy_mask & bit)) continue;
        ULONG fsz = cfg->AllFeatures[i] ? cfg->AllFeatures[i] : cfg->Features[i].Size;
        ULONG soff = xstate_feature_offset(cfg, h.CompactionMask, i);
        ULONG doff = xstate_feature_offset(cfg, d.CompactionMask, i);
        if (!fsz || soff == 0xFFFFFFFFu || doff == 0xFFFFFFFFu ||
            soff > sex.XState.Length || fsz > sex.XState.Length - soff ||
            doff > dex.XState.Length || fsz > dex.XState.Length - doff) continue;
        if (!tt_probe_read_range(sxs + soff, fsz, &st) || !tt_probe_write_range(dxs + doff, fsz, &st)) return st;
        BYTE fstack[1024];
        std::unique_ptr<BYTE[]> fheap;
        BYTE *fbuf = fstack;
        if (fsz > sizeof(fstack)) {
            fheap.reset(new (std::nothrow) BYTE[fsz]);
            if (!fheap) return ST_NO_MEMORY;
            fbuf = fheap.get();
        }
        if (!tt_peek_copy(fbuf, sxs + soff, fsz) || !tt_poke_copy(dxs + doff, fbuf, fsz)) return ST_ACCESS_VIOLATION;
        d.Mask |= bit;
    }
    if (!tt_probe_write_range(dxs, sizeof(d), &st) || !tt_poke_copy(dxs, &d, sizeof(d))) return st ? st : ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlCopyContext(CONTEXT *dst, DWORD flags, CONTEXT *src)
{
    NTSTATUS st = ST_SUCCESS;
    if ((flags & 0x40u) && !(tt_xstate_flags() & TT_XS_AVX)) return ST_NOT_SUPPORTED;
    const ctx_layout *l = ctx_layout_of(flags);
    DWORD df, sf;
    if (!dst || !src || !l) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_val((const DWORD *)((BYTE *)dst + l->flags_off), &df, &st) ||
        !tt_probe_read_val((const DWORD *)((BYTE *)src + l->flags_off), &sf, &st)) return st;
    /* both contexts of that layout; the parts both have, the XSTATE one only into a context with room for it */
    if ((df & 0x001F0000u) != l->arch || (sf & 0x001F0000u) != l->arch) return ST_INVALID_PARAMETER;
    DWORD eff = flags & sf;
    if (eff & ~df & 0x40u) return ST_BUFFER_OVERFLOW;
    return tt_RtlCopyExtendedContext((CONTEXT_EX_ *)((BYTE *)dst + l->size), eff, (CONTEXT_EX_ *)((BYTE *)src + l->size));
}
/* kernel32's CopyContext with the XSTATE part (kernel32_ext.cpp) */
NTSTATUS tt_xstate_copy_context(CONTEXT *dst, DWORD flags, CONTEXT *src) { return tt_RtlCopyContext(dst, flags, src); }

/* ---- kernel32's XState layer over these, as kernelbase's (Wine's ntdll exception tests describe Windows') */
static WINAPI BOOL xs_fail(NTSTATUS st)
{
    tt_set_last_error(st == ST_NOT_SUPPORTED ? ERROR_NOT_SUPPORTED : st == ST_BUFFER_OVERFLOW ? ERROR_MORE_DATA : st == ST_ACCESS_VIOLATION ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
    return FALSE;
}
static ULONG64 g_xstate_enabled_features;
static WINAPI __attribute__((noinline, cold)) ULONG64 init_xstate_enabled_features_ms(void)
{
    ULONG64 f = default_xstate_config()->EnabledFeatures;
    __atomic_store_n(&g_xstate_enabled_features, f, __ATOMIC_RELEASE);
    return f;
}
static WINAPI __attribute__((no_stack_protector)) DWORD64 tt_GetEnabledXStateFeatures(void)
{
    ULONG64 f = __atomic_load_n(&g_xstate_enabled_features, __ATOMIC_ACQUIRE);
    return __builtin_expect(f != 0, 1) ? f : init_xstate_enabled_features_ms();
}
static WINAPI __attribute__((no_stack_protector)) ULONG64 tt_RtlGetEnabledExtendedFeatures(ULONG64 mask)
{
    ULONG64 f = __atomic_load_n(&g_xstate_enabled_features, __ATOMIC_ACQUIRE);
    if (__builtin_expect(f == 0, 0)) f = init_xstate_enabled_features_ms();
    return mask & f;
}
/* the buffer: an aligned CONTEXT, its CONTEXT_EX and (CONTEXT_XSTATE) the 64-aligned XSTATE; *len its size */
static WINAPI TT_NOSP BOOL tt_InitializeContext2(void *buf, DWORD flags, CONTEXT **ctx, DWORD *len, ULONG64 mask)
{
    ULONG need = 0;
    uint32_t cap = 0;
    NTSTATUS st = ST_SUCCESS;
    if (!len) return xs_fail(ST_INVALID_PARAMETER);
    if (!tt_probe_write_range(len, sizeof *len, &st) || !tt_peek_u32(len, &cap)) return xs_fail(st ? st : ST_ACCESS_VIOLATION);
    if ((st = rtl_get_extended_context_length2_impl(flags, &need, mask)) != ST_SUCCESS) return xs_fail(st);
    if (!buf || cap < need) {
        if (!tt_poke(len, (DWORD)need)) return xs_fail(ST_ACCESS_VIOLATION);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (ctx && !tt_probe_write_range(ctx, sizeof *ctx, &st)) return xs_fail(st);
    CONTEXT_EX_ *ex = nullptr;
    if ((st = rtl_initialize_extended_context2_impl(buf, flags, &ex, mask)) != ST_SUCCESS) return xs_fail(st);
    if (ctx) {
        CONTEXT_EX_ ex_snap = {};
        if (!tt_peek_copy(&ex_snap, ex, sizeof(ex_snap))) return xs_fail(ST_ACCESS_VIOLATION);
        if (!tt_poke(ctx, (CONTEXT *)((BYTE *)ex + ex_snap.Legacy.Offset))) return xs_fail(ST_ACCESS_VIOLATION);
    }
    if (!tt_poke(len, (DWORD)need)) return xs_fail(ST_ACCESS_VIOLATION);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_InitializeContext(void *buf, DWORD flags, CONTEXT **ctx, DWORD *len) { return tt_InitializeContext2(buf, flags, ctx, len, ~0ull); }
/* feature 0: the x87 part of the FXSAVE image, 1: its XMM registers, 2 and up: the XSTATE (CONTEXT_XSTATE only) */
static WINAPI void *tt_LocateXStateFeature(CONTEXT *c, DWORD feature, DWORD *len)
{
    NTSTATUS st = ST_SUCCESS;
    uint32_t cflags = 0;
    if (!c || !tt_probe_read_range(c, sizeof(*c), &st) || !tt_peek_u32(&c->ContextFlags, &cflags)) return NULL;
    if ((cflags & CONTEXT_ARCH) != CONTEXT_ARCH) return NULL;
    if (feature >= 2)
        return (cflags & kXState) == kXState ? tt_RtlLocateExtendedFeature((CONTEXT_EX_ *)(c + 1), feature, (ULONG *)len) : NULL;
    if (len && !tt_probe_write_range(len, sizeof(*len), &st)) return NULL;
#ifdef __x86_64__
    BYTE *fx = (BYTE *)&c->FltSave;
#else
    BYTE *fx = c->ExtendedRegisters;
#endif
    if (len && !tt_poke(len, (DWORD)(feature ? (TT_64 ? 256 : 128) : 160))) return NULL;
    return feature ? fx + 160 : fx;
}
/* features 0/1 are the floating-point part of the flags (32-bit: the extended registers), the others the XSTATE's
 * Mask; a context without CONTEXT_XSTATE takes none of those */
static WINAPI BOOL tt_SetXStateFeaturesMask(CONTEXT *c, DWORD64 mask)
{
    NTSTATUS st = ST_SUCCESS;
    if (!c) return xs_fail(ST_INVALID_PARAMETER);
    uint32_t cflags = 0;
    if (!tt_probe_write_range(c, sizeof(*c), &st) || !tt_peek_u32(&c->ContextFlags, &cflags)) return xs_fail(st ? st : ST_ACCESS_VIOLATION);
    if ((cflags & CONTEXT_ARCH) != CONTEXT_ARCH) return xs_fail(ST_INVALID_PARAMETER);
    /* i386: XState feature 0 (x87) and 1 (SSE) both live in FXSAVE (CONTEXT_EXTENDED_REGISTERS 0x20), matching Windows */
    if (mask & 3) {
        cflags |= TT_64 ? CONTEXT_ARCH | 0x8u : CONTEXT_ARCH | 0x20u;
        if (!tt_poke(&c->ContextFlags, (DWORD)cflags)) return xs_fail(ST_ACCESS_VIOLATION);
    }
    if ((cflags & kXState) != kXState) return (mask & ~3ull) ? xs_fail(ST_NOT_SUPPORTED) : TRUE;
    tt_RtlSetExtendedFeaturesMask((CONTEXT_EX_ *)(c + 1), mask);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetXStateFeaturesMask(CONTEXT *c, DWORD64 *mask)
{
    NTSTATUS st = ST_SUCCESS;
    if (!c || !mask) return xs_fail(ST_INVALID_PARAMETER);
    uint32_t cflags = 0;
    if (!tt_probe_read_range(c, sizeof(*c), &st) || !tt_probe_write_range(mask, sizeof(*mask), &st) ||
        !tt_peek_u32(&c->ContextFlags, &cflags)) return xs_fail(st ? st : ST_ACCESS_VIOLATION);
    if ((cflags & CONTEXT_ARCH) != CONTEXT_ARCH) return xs_fail(ST_INVALID_PARAMETER);
#ifdef __x86_64__
    DWORD64 out_m = (cflags & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT ? 3 : 0;
#else
    bool has_fp = (cflags & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT;
    bool has_ext = (cflags & CONTEXT_EXTENDED_REGISTERS) == CONTEXT_EXTENDED_REGISTERS;
    DWORD64 out_m = (DWORD64)((has_fp ? 1 : 0) | (has_ext ? 3 : 0));
#endif
    if ((cflags & kXState) == kXState) out_m |= tt_RtlGetExtendedFeaturesMask((CONTEXT_EX_ *)(c + 1));
    if (!tt_poke_copy(mask, &out_m, sizeof(out_m))) return xs_fail(ST_ACCESS_VIOLATION);
    return TRUE;
}
TT_EXPORTS("kernel32", ntdll_rtl_xstate_k32, TT_X(GetEnabledXStateFeatures), TT_X(InitializeContext), TT_X(InitializeContext2),
    TT_X(LocateXStateFeature), TT_X(SetXStateFeaturesMask), TT_X(GetXStateFeaturesMask))

/* ================================================================== Wow64 exports */

/* the switch kernel32's Wow64DisableWow64FsRedirection sets too (bug: a variable of its own, no path followed it);
 * a 64-bit process is not a WOW64 process */
void tt_sync_wow64_fsredir_tls64(DWORD val)
{
#if !TT_64
    /* Write directly to our owned TEB64 companion (TEB32 - 0x2000) rather than dereferencing
     * guest-writable TEB32.GdiBatchCount (+0xF70). */
    if (tt_thread_has_teb()) {
        uint8_t *teb64 = tt_teb() - 0x2000;
        *(uint64_t *)(teb64 + 0x1480 + 8 * 8 /* TEB64.TlsSlots[WOW64_TLS_FILESYSREDIR] */) = (uint64_t)val;
    }
#else
    (void)val;
#endif
}

static WINAPI NTSTATUS tt_RtlWow64EnableFsRedirection(BOOLEAN enable)
{
    if (TT_64) return (NTSTATUS)0xC0000002;   /* STATUS_NOT_IMPLEMENTED */
    tt_wow64_fsredir_off = !enable;
    tt_sync_wow64_fsredir_tls64(tt_wow64_fsredir_off);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlWow64EnableFsRedirectionEx(ULONG disable, ULONG *old_val)
{
    NTSTATUS st = ST_SUCCESS;
    if (TT_64) return (NTSTATUS)0xC0000002;   /* STATUS_NOT_IMPLEMENTED */
    if (!old_val) return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_val(old_val, (ULONG)tt_wow64_fsredir_off, &st)) return st;
    tt_wow64_fsredir_off = disable;
    tt_sync_wow64_fsredir_tls64(tt_wow64_fsredir_off);
    return ST_SUCCESS;
}

static WINAPI USHORT tt_RtlWow64GetCurrentMachine(void)
{
#ifdef __x86_64__
    return 0x8664; /* IMAGE_FILE_MACHINE_AMD64 */
#else
    return 0x014C; /* IMAGE_FILE_MACHINE_I386 */
#endif
}

static WINAPI NTSTATUS tt_RtlWow64IsWowGuestMachineSupported(USHORT machine, BOOLEAN *supported)
{
    NTSTATUS st = ST_SUCCESS;
    if (!supported) return ST_INVALID_PARAMETER;
    extern bool tt_wow64_i386_supported(void);   /* kernel32_ext.cpp: the 32-bit runtime is there */
    BOOLEAN ok = machine == 0x014C /* IMAGE_FILE_MACHINE_I386 */ && tt_wow64_i386_supported();
    if (!tt_probe_write_val(supported, ok, &st)) return st;
    return ST_SUCCESS;
}

struct WOW64_CPURESERVED_ { USHORT Flags; USHORT Machine; };
struct WOW64_CPU_AREA_INFO_ {
    void *Context;
    void *ContextEx;
    void *ContextFlagsLocation;
    WOW64_CPURESERVED_ *CpuReserved;
    ULONG ContextFlag;
    USHORT Machine;
    void *CpuAreaEnd;
};
static_assert(sizeof(WOW64_CPU_AREA_INFO_) == (TT_64 ? 48 : 28), "WOW64_CPU_AREA_INFO ABI");

static WINAPI TT_NOSP NTSTATUS tt_RtlWow64GetCpuAreaInfo(WOW64_CPURESERVED_ *cpu, ULONG reserved, WOW64_CPU_AREA_INFO_ *info)
{
    (void)reserved;
    NTSTATUS st = ST_SUCCESS;
    if (!cpu || !info) return ST_INVALID_PARAMETER;
    WOW64_CPURESERVED_ c = {};
    if (!tt_probe_read_val(cpu, &c, &st)) return st;
    if (!tt_probe_write_range(info, sizeof(WOW64_CPU_AREA_INFO_), &st)) return st;
    ULONG align = 0, ctx_sz = 0, flag_off = 0, cflag = 0;
    if (c.Machine == 0x014C) { align = 4; ctx_sz = 0x2CC; flag_off = 0; cflag = 0x00010040u; }
    else if (c.Machine == 0x8664) { align = 16; ctx_sz = 0x4D0; flag_off = 0x30; cflag = 0x00100000u; }
    else if (c.Machine == 0x01C4) { align = 8; ctx_sz = 0x1A0; flag_off = 0; cflag = 0x00200000u; }
    else if (c.Machine == 0xAA64) { align = 16; ctx_sz = 0x390; flag_off = 0; cflag = 0x00400000u; }
    else return ST_INVALID_PARAMETER;
    auto align_up = [](uintptr_t p, ULONG a) -> void * { return (void *)((p + a - 1u) & ~(uintptr_t)(a - 1u)); };
    WOW64_CPU_AREA_INFO_ out = {};
    out.Context = align_up((uintptr_t)(cpu + 1), align);
    out.ContextEx = align_up((uintptr_t)out.Context + ctx_sz, (ULONG)sizeof(void *));
    out.ContextFlagsLocation = (BYTE *)out.Context + flag_off;
    out.CpuReserved = cpu;
    out.ContextFlag = cflag;
    out.Machine = c.Machine;
    out.CpuAreaEnd = (void **)out.ContextEx + 1;
    if (!tt_poke_copy(info, &out, sizeof(out))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlWow64GetCurrentCpuArea(USHORT *machine, void **ctx, void **ctx_ex)
{
    if (machine && !tt_mem_writable(machine, sizeof(*machine))) return ST_ACCESS_VIOLATION;
    if (ctx && !tt_mem_writable(ctx, sizeof(*ctx))) return ST_ACCESS_VIOLATION;
    if (ctx_ex && !tt_mem_writable(ctx_ex, sizeof(*ctx_ex))) return ST_ACCESS_VIOLATION;
    USHORT z16 = 0;
    if (machine && !tt_poke_copy(machine, &z16, sizeof(z16))) return ST_ACCESS_VIOLATION;
    if (ctx && !tt_poke(ctx, (void *)nullptr)) return ST_ACCESS_VIOLATION;
    if (ctx_ex && !tt_poke(ctx_ex, (void *)nullptr)) return ST_ACCESS_VIOLATION;
    /* Native x64 / standalone i386 threads have no WOW64 CPU area */
    return ST_NOT_SUPPORTED;
}

/* ================================================================== Path & PE exports */

static WINAPI DWORD tt_RtlGetLongestNtPathLength(void)
{
    return 269;   /* MAX_PATH + "\??\UNC\" with its NUL (Win11 26100) */
}

static WINAPI BOOLEAN tt_RtlIsNameLegalDOS8Dot3(const UNICODE_STRING *unicode, STRING_ *oem, BOOLEAN *spaces)
{
    NTSTATUS st = ST_SUCCESS;
    if (!unicode) return FALSE;
    UNICODE_STRING u = {};
    if (!tt_probe_read_val(unicode, &u, &st)) return FALSE;
    LOOKUP_API(u2oem, "ntdll", RtlUpcaseUnicodeStringToCountedOemString, NTSTATUS (WINAPI *)(STRING_ *, const UNICODE_STRING *, BOOLEAN));
    if (!u2oem) return FALSE;
    char local_buf[16] = {};
    STRING_ local_oem = {};
    local_oem.Length = 0; local_oem.MaximumLength = 12; local_oem.Buffer = local_buf;
    STRING_ oem_snap = {};
    if (oem) {
        if (!tt_probe_write_range(oem, sizeof(STRING_), &st)) return FALSE;
        if (u2oem(oem, unicode, FALSE) != ST_SUCCESS) return FALSE;
        if (!tt_peek_copy(&oem_snap, oem, sizeof(oem_snap))) return FALSE;
        if (oem_snap.Length == 0 || oem_snap.Length > 12 || !oem_snap.Buffer) return FALSE;
        if (!tt_peek_copy(local_buf, oem_snap.Buffer, oem_snap.Length)) return FALSE;
        local_oem.Length = oem_snap.Length;
    } else {
        if (tt_rtl_upcase_ustr_to_counted_oem_internal(&local_oem, unicode, FALSE) != ST_SUCCESS) return FALSE;
    }
    if (local_oem.Length == 0 || local_oem.Length > 12) return FALSE;
    char *s = local_buf;
    USHORT n = local_oem.Length;
    /* the name was upcased, but a best fit can still give a lowercase letter ("\u00AE" -> 'r' in 437): the OEM name is
     * uppercase ('R', Win11 26100); a DBCS trail byte stays */
    const cp_table *ot = tt_cp_find(tt_oemcp);
    for (USHORT i = 0; i < n; i++) {
        if (ot && ot->maxchar == 2 && tt_cp_lead(ot, (unsigned char)s[i])) { i++; continue; }
        if (s[i] >= 'a' && s[i] <= 'z') s[i] = (char)(s[i] - 32);
    }
    if (oem && !tt_poke_copy(oem_snap.Buffer, local_buf, n)) return FALSE;
    if (s[0] == '.') {
        if (n == 1 || (n == 2 && s[1] == '.')) {
            if (spaces) tt_probe_write_val(spaces, (BOOLEAN)FALSE, &st);
            return TRUE;
        }
        return FALSE;
    }
    static const char kIllegal[] = "*?<>|\"+=,;[]:/\\\345";
    int dot = -1;
    BOOLEAN has_space = FALSE;
    for (int i = 0; i < (int)n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20) return FALSE;
        if (c == ' ') {
            if (i == 0 || i == (int)n - 1 || s[i + 1] == '.') return FALSE;
            has_space = TRUE;
        } else if (c == '.') {
            if (dot != -1) return FALSE;
            dot = i;
        } else if (strchr(kIllegal, (int)c)) {
            return FALSE;
        }
    }
    if (dot == -1) {
        if (n > 8) return FALSE;
    } else {
        if (dot > 8 || dot == (int)n - 1 || ((int)n - dot - 1) > 3) return FALSE;
    }
    if (spaces) tt_probe_write_val(spaces, has_space, &st);
    return TRUE;
}

static WINAPI ULONG tt_RtlDosSearchPath_U(const WCHAR *paths, const WCHAR *search, const WCHAR *ext,
    ULONG buf_bytes, WCHAR *buffer, WCHAR **file_part)
{
    NTSTATUS st = ST_SUCCESS;
    if (!search) return 0;
    size_t slen = 0;
    if (!tt_safe_wcsnlen(search, SIZE_MAX, &slen)) return 0;
    if (paths) {
        size_t plen = 0;
        if (!tt_safe_wcsnlen(paths, SIZE_MAX, &plen)) return 0;
    }
    if (ext) {
        size_t elen = 0;
        if (!tt_safe_wcsnlen(ext, SIZE_MAX, &elen)) return 0;
    }
    LOOKUP_API(spw, "kernel32", SearchPathW, DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **));
    if (!spw) return 0;
    DWORD wcap = buf_bytes / sizeof(WCHAR);
    if (buffer && wcap && !tt_probe_write_range(buffer, (size_t)wcap * sizeof(WCHAR), &st)) return 0;
    if (file_part && !tt_probe_write_range(file_part, sizeof(WCHAR *), &st)) return 0;
    DWORD saved_err = tt_get_last_error();
    DWORD got = spw(paths, search, ext, wcap, buffer, file_part);
    tt_set_last_error(saved_err);
    return got * sizeof(WCHAR);
}

static WINAPI TT_NOSP void *tt_RtlAddressInSectionTable(const void *nt_hdr, void *base, DWORD rva)
{
    NTSTATUS st = ST_SUCCESS;
    if (!nt_hdr || !base) return nullptr;
    if (!tt_probe_read_range(nt_hdr, 24, &st)) return nullptr;
    BYTE hdr[24] = {};
    if (!tt_peek_copy(hdr, nt_hdr, sizeof(hdr))) return nullptr;
    USHORT nsec = 0, opt_sz = 0;
    memcpy(&nsec, hdr + 6, 2);
    memcpy(&opt_sz, hdr + 20, 2);
    const BYTE *sec = (const BYTE *)nt_hdr + 24 + opt_sz;
    if (nsec && !tt_probe_read_range(sec, (size_t)nsec * 40, &st)) return nullptr;
    for (USHORT i = 0; i < nsec; i++, sec += 40) {
        BYTE sh[40] = {};
        if (!tt_peek_copy(sh, sec, sizeof(sh))) return nullptr;
        DWORD vaddr = 0, rsize = 0, rptr = 0;
        memcpy(&vaddr, sh + 12, 4);
        memcpy(&rsize, sh + 16, 4);
        memcpy(&rptr,  sh + 20, 4);
        if (rva >= vaddr && rva - vaddr < rsize) {
            return (BYTE *)base + rptr + (rva - vaddr);
        }
    }
    return nullptr;
}

/* ================================================================== Process / Thread / Misc exports */

static WINAPI NTSTATUS tt_NtAlertMultipleThreadByThreadId(HANDLE *tids, ULONG count, void *unk1, void *unk2)
{
    (void)unk1; (void)unk2;
    NTSTATUS st = ST_SUCCESS;
    if (!count) return ST_SUCCESS;
    size_t bytes = 0;
    if (!tt::checked_mul<size_t>(count, sizeof(HANDLE), &bytes)) return ST_INVALID_PARAMETER;   /* (a NULL array: the probe's access violation) */
    if (!tt_probe_read_range(tids, bytes, &st)) return st;
    /* Validate all thread IDs first before alerting any (atomic validation like Windows/Wine) */
    std::unique_ptr<HANDLE[]> copy(new (std::nothrow) HANDLE[count]);
    if (!copy) return ST_NO_MEMORY;
    if (!tt_peek_copy(copy.get(), tids, bytes)) return ST_ACCESS_VIOLATION;
    {
        tt::ScopedRdLock rlk(tt_threads_lock);
        for (ULONG i = 0; i < count; i++) {
            HANDLE tid = copy[i];
            pid_t want = tt_linux_id((DWORD)(ULONG_PTR)tid);
            bool found = false;
            for (tt_thread *t = tt_threads; t; t = t->next) {
                if (t->tid == want && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) { found = true; break; }
            }
            if (!found) return ST_INVALID_CID;
        }
    }
    LOOKUP_API(alert1, "ntdll", NtAlertThreadByThreadId, NTSTATUS (WINAPI *)(HANDLE));
    if (!alert1) return ST_NOT_IMPLEMENTED;
    for (ULONG i = 0; i < count; i++) alert1(copy[i]);
    return ST_SUCCESS;
}

extern "C" WINAPI void tt_fast_peb_lock_acquire_ms(void);
extern "C" WINAPI void tt_fast_peb_lock_release_ms(void);
extern "C" BOOLEAN tt_peb_lock_try_acquire(void) { return tt_fast_peb_lock_try(); }
static WINAPI __attribute__((no_stack_protector)) void tt_RtlAcquirePebLock(void) { tt_fast_peb_lock_acquire_ms(); }
static WINAPI __attribute__((no_stack_protector)) void tt_RtlReleasePebLock(void) { tt_fast_peb_lock_release_ms(); }

struct TEB_ACTIVE_FRAME_ { ULONG Flags; TT_PAD64(p0) TEB_ACTIVE_FRAME_ *Previous; const void *Context; };

static WINAPI void tt_RtlPushFrame(TEB_ACTIVE_FRAME_ *frame)
{
    NTSTATUS st = ST_SUCCESS;
    if (!frame || !tt_probe_write_range(frame, sizeof(TEB_ACTIVE_FRAME_), &st)) return;
    tt_thread *t = tt_current();
    if (!t || !t->teb) return;
    TEB_ACTIVE_FRAME_ **slot = (TEB_ACTIVE_FRAME_ **)((BYTE *)t->teb + TEB_ACTIVE_FRAME_OFF);
    if (!tt_poke(&frame->Previous, *slot)) return;
    *slot = frame;
}

static WINAPI void tt_RtlPopFrame(TEB_ACTIVE_FRAME_ *frame)
{
    NTSTATUS st = ST_SUCCESS;
    if (!frame || !tt_probe_read_range(frame, sizeof(TEB_ACTIVE_FRAME_), &st)) return;
    tt_thread *t = tt_current();
    if (!t || !t->teb) return;
    TEB_ACTIVE_FRAME_ **slot = (TEB_ACTIVE_FRAME_ **)((BYTE *)t->teb + TEB_ACTIVE_FRAME_OFF);
    void *prev = nullptr;
    if (!tt_peek_ptr(&frame->Previous, &prev)) return;
    *slot = (TEB_ACTIVE_FRAME_ *)prev;
}

static WINAPI TEB_ACTIVE_FRAME_ *tt_RtlGetFrame(void)
{
    tt_thread *t = tt_current();
    if (!t || !t->teb) return nullptr;
    return *(TEB_ACTIVE_FRAME_ **)((BYTE *)t->teb + TEB_ACTIVE_FRAME_OFF);
}

struct INITIAL_TEB_ {
    void *OldStackBase;
    void *OldStackLimit;
    void *StackBase;
    void *StackLimit;
    void *DeallocationStack;
};

static void main_image_stack_defaults(SIZE_T *def_reserve, SIZE_T *def_commit)
{
    *def_reserve = 0x100000;
    *def_commit  = 0x1000;
    uint8_t *peb = tt_current_peb();
    void *img_raw = nullptr;
    if (!peb || !tt_peek_ptr(peb + PEB_ImageBaseAddress, &img_raw) || !img_raw) return;
    const uint8_t *img = (const uint8_t *)img_raw;
    const uint8_t *nt = tt_pe_probe_nt(img);
    if (!nt || !tt_mem_readable(nt, 24u + 88u)) return;
    const uint8_t *opt = nt + 24;
    uint16_t magic = tt_pe_rd16(opt);
    if (magic == 0x20Bu) {
        uint64_t r = tt_pe_rd64(opt + 72), c = tt_pe_rd64(opt + 80);
        if (r && r <= (uint64_t)SIZE_MAX) *def_reserve = (SIZE_T)r;
        if (c && c <= (uint64_t)SIZE_MAX) *def_commit  = (SIZE_T)c;
    } else if (magic == 0x10Bu) {
        uint32_t r = tt_pe_rd32(opt + 72), c = tt_pe_rd32(opt + 76);
        if (r) *def_reserve = r;
        if (c) *def_commit  = c;
    }
}

static WINAPI NTSTATUS tt_RtlCreateUserStack(SIZE_T commit, SIZE_T reserve, ULONG zero_bits,
    SIZE_T commit_align, SIZE_T reserve_align, INITIAL_TEB_ *stack)
{
    NTSTATUS st = ST_SUCCESS;
    if (!commit_align || !reserve_align || !stack) return ST_INVALID_PARAMETER;
    if ((commit_align & (commit_align - 1u)) != 0 || (reserve_align & (reserve_align - 1u)) != 0)
        return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(stack, sizeof(INITIAL_TEB_), &st)) return st;
    SIZE_T def_res = 0, def_com = 0;
    main_image_stack_defaults(&def_res, &def_com);
    if (!reserve) reserve = def_res;
    if (!commit) commit = def_com;
    if (commit_align < 0x1000u) commit_align = 0x1000u;
    if (reserve_align < 0x10000u) reserve_align = 0x10000u;
    if (reserve > SIZE_MAX - (reserve_align - 1u) || commit > SIZE_MAX - (commit_align - 1u))
        return ST_INVALID_PARAMETER;
    reserve = (reserve + reserve_align - 1u) & ~(reserve_align - 1u);
    commit  = (commit  + commit_align  - 1u) & ~(commit_align  - 1u);
    if (reserve < 0x100000u) reserve = 0x100000u;
    if (reserve < commit) {
        if (commit > SIZE_MAX - (reserve_align - 1u)) return ST_INVALID_PARAMETER;
        reserve = (commit + reserve_align - 1u) & ~(reserve_align - 1u);
    }
    void *base = nullptr;
    if (NTSTATUS ret = tt_vm_stack_alloc(&base, reserve, commit, zero_bits, 0)) return ret;
    INITIAL_TEB_ out = {};
    BYTE *top = (BYTE *)base + reserve;
    BYTE *limit = top - commit;
    out.OldStackBase = nullptr;
    out.OldStackLimit = nullptr;
    out.DeallocationStack = base;
    out.StackBase = top;
    out.StackLimit = limit;
    if (!tt_poke_copy(stack, &out, sizeof out)) {
        void *fbase = base;
        SIZE_T fsz = 0;
        tt_nt_free_virtual_memory_internal((HANDLE)(LONG_PTR)-1, &fbase, &fsz, 0x8000 /* MEM_RELEASE */);
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI void tt_RtlFreeUserStack(void *stack)
{
    if (!stack) return;
    void *base = stack;
    SIZE_T sz = 0;
    tt_nt_free_virtual_memory_internal((HANDLE)(LONG_PTR)-1, &base, &sz, 0x8000 /* MEM_RELEASE */);
}

static WINAPI NTSTATUS tt_RtlInitializeNtUserPfn(const void *procsA, ULONG sizeA,
    const void *procsW, ULONG sizeW, const void *workers, ULONG sizeWkr)
{
    NTSTATUS st = ST_SUCCESS;
    if (sizeA != sizeof(NTUSER_PFN_TABLES_::procsA) || sizeW != sizeof(NTUSER_PFN_TABLES_::procsW) ||
        sizeWkr != sizeof(NTUSER_PFN_TABLES_::workers))
        return ST_INVALID_PARAMETER;
    if (!procsA || !tt_probe_read_range(procsA, sizeA, &st)) return st ? st : ST_ACCESS_VIOLATION;
    if (!procsW || !tt_probe_read_range(procsW, sizeW, &st)) return st ? st : ST_ACCESS_VIOLATION;
    if (!workers || !tt_probe_read_range(workers, sizeWkr, &st)) return st ? st : ST_ACCESS_VIOLATION;
    NTUSER_PFN_TABLES_ *t = ensure_ntuser_pfn_tables();
    if (!t) return ST_NO_MEMORY;
    NTUSER_PFN_TABLES_ snap = {};
    if (!tt_peek_copy(snap.procsA, procsA, sizeA) ||
        !tt_peek_copy(snap.procsW, procsW, sizeW) ||
        !tt_peek_copy(snap.workers, workers, sizeWkr))
        return ST_ACCESS_VIOLATION;
    pthread_mutex_lock(&g_ntuser_pfn.lock);
    if (g_ntuser_pfn.initialized) { pthread_mutex_unlock(&g_ntuser_pfn.lock); return ST_INVALID_PARAMETER; }
    memcpy(t->procsA, snap.procsA, sizeA);
    memcpy(t->procsW, snap.procsW, sizeW);
    memcpy(t->workers, snap.workers, sizeWkr);
    g_ntuser_pfn.initialized = true;
    pthread_mutex_unlock(&g_ntuser_pfn.lock);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlRetrieveNtUserPfn(const void **procsA, const void **procsW, const void **workers)
{
    NTSTATUS st = ST_SUCCESS;
    NTUSER_PFN_TABLES_ *t = ensure_ntuser_pfn_tables();
    if (!t) return ST_NO_MEMORY;
    pthread_mutex_lock(&g_ntuser_pfn.lock);
    if (!g_ntuser_pfn.initialized) { pthread_mutex_unlock(&g_ntuser_pfn.lock); return ST_INVALID_PARAMETER; }
    const void *a = t->procsA, *w = t->procsW, *wk = t->workers;
    pthread_mutex_unlock(&g_ntuser_pfn.lock);
    if (procsA && !tt_probe_write_val(procsA, a, &st)) return st;
    if (procsW && !tt_probe_write_val(procsW, w, &st)) return st;
    if (workers && !tt_probe_write_val(workers, wk, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlResetNtUserPfn(void)
{
    pthread_mutex_lock(&g_ntuser_pfn.lock);
    if (!g_ntuser_pfn.initialized) { pthread_mutex_unlock(&g_ntuser_pfn.lock); return ST_INVALID_PARAMETER; }
    g_ntuser_pfn.initialized = false;
    pthread_mutex_unlock(&g_ntuser_pfn.lock);
    return ST_SUCCESS;
}

static constexpr size_t TEB_CURRENT_TX_OFF = TT_64 ? 0x17B8 : 0x0FAC;
static WINAPI HANDLE tt_RtlGetCurrentTransaction(void)
{
    return tt_thread_has_teb() ? *(HANDLE volatile *)(tt_teb() + TEB_CURRENT_TX_OFF) : g_current_tx;
}
static WINAPI BOOL tt_RtlSetCurrentTransaction(HANDLE tx)
{
    if (tx == (HANDLE)(LONG_PTR)-1) return FALSE;
    if (tt_thread_has_teb()) *(HANDLE volatile *)(tt_teb() + TEB_CURRENT_TX_OFF) = tx;
    else g_current_tx = tx;
    return TRUE;
}

static WINAPI TT_NOSP DWORD tt_RtlConvertDeviceFamilyInfoToString(DWORD *family_sz, DWORD *form_sz, WCHAR *family, WCHAR *form)
{
    NTSTATUS st = ST_SUCCESS;
    if (!family_sz || !form_sz) return (DWORD)ST_INVALID_PARAMETER;
    DWORD fsz = 0, dsz = 0;
    if (!tt_probe_read_val(family_sz, &fsz, &st) || !tt_probe_read_val(form_sz, &dsz, &st)) return (DWORD)st;
    if (!tt_probe_write_range(family_sz, sizeof(DWORD), &st) || !tt_probe_write_range(form_sz, sizeof(DWORD), &st)) return (DWORD)st;
    static const char16_t kDesktop[] = u"Windows.Desktop";
    static const char16_t kUnknown[] = u"Unknown";
    DWORD need_f = sizeof(kDesktop);
    DWORD need_d = sizeof(kUnknown);
    if (fsz < need_f || dsz < need_d) {
        if (!tt_poke(family_sz, need_f) || !tt_poke(form_sz, need_d)) return (DWORD)ST_ACCESS_VIOLATION;
        return (DWORD)ST_BUFFER_TOO_SMALL;
    }
    if (!family || !form) return (DWORD)ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(family, need_f, &st) || !tt_probe_write_range(form, need_d, &st)) return (DWORD)st;
    if (!tt_poke_copy(family, kDesktop, need_f) || !tt_poke_copy(form, kUnknown, need_d)) return (DWORD)ST_ACCESS_VIOLATION;
    if (!tt_poke(family_sz, need_f) || !tt_poke(form_sz, need_d)) return (DWORD)ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlQueryPackageIdentity(HANDLE tok, WCHAR *fullname, SIZE_T *fullname_sz,
    WCHAR *appid, SIZE_T *appid_sz, BOOLEAN *packaged)
{
    (void)tok; (void)fullname; (void)fullname_sz; (void)appid; (void)appid_sz;
    NTSTATUS st = ST_SUCCESS;
    if (packaged && !tt_probe_write_val(packaged, (BOOLEAN)FALSE, &st)) return st;
    return ST_NOT_FOUND; /* Non-MSIX Win32 desktop process has no package identity */
}

static WINAPI BOOLEAN tt_RtlGetNtProductType(DWORD *type)
{
    DWORD pt = 1 /* NtProductWinNt */;
    uint8_t valid = 0;
    uint32_t v = 0;
    if (tt_kuser_page() && tt_peek_u8((const void *)(uintptr_t)0x7FFE0268u, &valid) && valid &&
        tt_peek_u32((const void *)(uintptr_t)0x7FFE0264u, &v))
        pt = v;
    NTSTATUS st = ST_SUCCESS;
    if (!type || !tt_probe_write_val(type, pt, &st)) return FALSE;
    return TRUE;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlGetProductInfo(DWORD maj, DWORD min, DWORD sp_maj, DWORD sp_min, DWORD *out_type)
{
    (void)min; (void)sp_maj; (void)sp_min;
    NTSTATUS st = ST_SUCCESS;
    if (!out_type) return FALSE;
    if (maj < 6) {
        tt_probe_write_val(out_type, (DWORD)0 /* PRODUCT_UNDEFINED */, &st);
        return FALSE;
    }
    if (!tt_probe_write_val(out_type, (DWORD)0x30 /* PRODUCT_PROFESSIONAL */, &st)) return FALSE;
    return TRUE;
}

static WINAPI ULONG tt_RtlGetNtGlobalFlags(void)
{
    uint8_t *peb = tt_current_peb();
    uint32_t v = 0;
    return (peb && tt_peek_u32(peb + PEB_NtGlobalFlag, &v)) ? v : 0;
}

static WINAPI void tt_RtlAssert(void *failed_assertion, void *file_name, ULONG line_number, const char *message)
{
    if (!__builtin_expect(tt_debug, 0)) return;
    auto safe_copy = [](const void *src, char *dst, size_t cap, const char *fallback) {
        if (!src) { snprintf(dst, cap, "%s", fallback); return; }
        size_t n = 0;
        if (!tt_safe_strnlen(src, 1, cap - 1, &n) || (n && !tt_peek_copy(dst, src, n))) { snprintf(dst, cap, "<bad-ptr>"); return; }
        dst[n] = 0;
    };
    char a_buf[128], f_buf[128], m_buf[128];
    safe_copy(failed_assertion, a_buf, sizeof(a_buf), "(null)");
    safe_copy(file_name, f_buf, sizeof(f_buf), "(null)");
    safe_copy(message, m_buf, sizeof(m_buf), "");
    TT_TRACE("RtlAssert: %s at %s:%lu (%s)\n", a_buf, f_buf, (unsigned long)line_number, m_buf);
}

static WINAPI void tt_RtlCopyMemoryNonTemporal(void *dst, const void *src, SIZE_T len)
{
    if (len && dst && src) memmove(dst, src, len);
}

extern "C" WINAPI DWORD tt_ntstatus_to_dos_error_ms(NTSTATUS s);
static WINAPI __attribute__((no_stack_protector)) ULONG tt_RtlNtStatusToDosErrorNoTeb(NTSTATUS status)
{
    return tt_ntstatus_to_dos_error_ms(status);
}

static WINAPI BOOLEAN tt_RtlIsEcCode(ULONG_PTR addr)
{
    (void)addr;
    return FALSE; /* x86_64/i386 process is never ARM64EC */
}

/* ================================================================== WinSqm */

static WINAPI BOOL tt_WinSqmIsOptedIn(void) { return FALSE; }

static WINAPI HANDLE tt_WinSqmStartSession(const void *guid, DWORD session_id, DWORD flags)
{
    (void)guid; (void)session_id; (void)flags;
    pthread_mutex_lock(&g_sqm.lock);
    ULONG id = g_sqm.next_id;
    auto it = g_sqm.sessions.find(id);
    if (it == g_sqm.sessions.end()) {
        if (!tt::try_alloc_probe(sizeof(decltype(g_sqm.sessions)::value_type) + 64u)) {
            pthread_mutex_unlock(&g_sqm.lock);
            return INVALID_HANDLE_VALUE;
        }
        g_sqm.sessions.emplace(id, std::map<DWORD, DWORD>{});
    }
    g_sqm.next_id++;
    pthread_mutex_unlock(&g_sqm.lock);
    return (HANDLE)(ULONG_PTR)id;
}

static WINAPI NTSTATUS tt_WinSqmEndSession(HANDLE session)
{
    if (!session || session == INVALID_HANDLE_VALUE) return ST_INVALID_HANDLE;
    ULONG id = (ULONG)(ULONG_PTR)session;
    pthread_mutex_lock(&g_sqm.lock);
    auto it = g_sqm.sessions.find(id);
    if (it == g_sqm.sessions.end()) { pthread_mutex_unlock(&g_sqm.lock); return ST_INVALID_HANDLE; }
    g_sqm.sessions.erase(it);
    pthread_mutex_unlock(&g_sqm.lock);
    return ST_SUCCESS;
}

static WINAPI void tt_WinSqmSetDWORD(HANDLE session, DWORD dp_id, DWORD val)
{
    if (!session || session == INVALID_HANDLE_VALUE) return;
    ULONG id = (ULONG)(ULONG_PTR)session;
    pthread_mutex_lock(&g_sqm.lock);
    auto it = g_sqm.sessions.find(id);
    if (it != g_sqm.sessions.end()) {
        auto dit = it->second.find(dp_id);
        if (dit != it->second.end()) dit->second = val;
        else if (tt::try_alloc_probe(sizeof(decltype(it->second)::value_type) + 64u)) it->second.emplace(dp_id, val);
    }
    pthread_mutex_unlock(&g_sqm.lock);
}

static WINAPI void tt_WinSqmIncrementDWORD(HANDLE session, DWORD dp_id, DWORD inc)
{
    if (!session || session == INVALID_HANDLE_VALUE) return;
    ULONG id = (ULONG)(ULONG_PTR)session;
    pthread_mutex_lock(&g_sqm.lock);
    auto it = g_sqm.sessions.find(id);
    if (it != g_sqm.sessions.end()) {
        auto dit = it->second.find(dp_id);
        if (dit != it->second.end()) dit->second += inc;
        else if (tt::try_alloc_probe(sizeof(decltype(it->second)::value_type) + 64u)) it->second.emplace(dp_id, inc);
    }
    pthread_mutex_unlock(&g_sqm.lock);
}

static WINAPI void tt_WinSqmSetIfMaxDWORD(HANDLE session, DWORD dp_id, DWORD val)
{
    if (!session || session == INVALID_HANDLE_VALUE) return;
    ULONG id = (ULONG)(ULONG_PTR)session;
    pthread_mutex_lock(&g_sqm.lock);
    auto it = g_sqm.sessions.find(id);
    if (it != g_sqm.sessions.end()) {
        auto dit = it->second.find(dp_id);
        if (dit != it->second.end()) {
            if (val > dit->second) dit->second = val;
        } else if (tt::try_alloc_probe(sizeof(decltype(it->second)::value_type) + 64u)) {
            it->second.emplace(dp_id, val);
        }
    }
    pthread_mutex_unlock(&g_sqm.lock);
}

TT_EXPORTS("ntdll", ntdll_rtl_ext,
    TT_X(RtlGetCompressionWorkSpaceSize), TT_X(RtlCompressBuffer), TT_X(RtlDecompressBufferEx),
    TT_X(RtlDecompressBuffer), TT_X(RtlDecompressFragment),
    TT_X(AlpcGetHeaderSize), TT_X(AlpcGetMessageAttribute), TT_X(AlpcInitializeMessageAttribute),
    TT_X(RtlInitializeHandleTable), TT_X(RtlDestroyHandleTable), TT_X(RtlAllocateHandle),
    TT_X(RtlFreeHandle), TT_X(RtlIsValidHandle), TT_X(RtlIsValidIndexHandle),
    TT_X(RtlpNtCreateKey), TT_X(RtlpNtOpenKey), TT_X(RtlpNtMakeTemporaryKey),
    TT_X(RtlpNtEnumerateSubKey), TT_X(RtlpNtQueryValueKey), TT_X(RtlpNtSetValueKey),
    TT_X(RtlCheckRegistryKey), TT_X(RtlCreateRegistryKey), TT_X(RtlDeleteRegistryValue),
    TT_X(RtlWriteRegistryValue), TT_X(RtlQueryRegistryValues),
    { "RtlQueryRegistryValuesEx", (void *)tt_RtlQueryRegistryValues },
    TT_X(RtlLocalTimeToSystemTime), TT_X(RtlSystemTimeToLocalTime), TT_X(RtlTimeToElapsedTimeFields),
    TT_X(RtlQueryTimeZoneInformation), TT_X(RtlQueryDynamicTimeZoneInformation), TT_X(RtlSetTimeZoneInformation),
    TT_X(RtlGetExtendedContextLength), TT_X(RtlGetExtendedContextLength2),
    TT_X(RtlInitializeExtendedContext), TT_X(RtlInitializeExtendedContext2),
    TT_X(RtlLocateLegacyContext), TT_X(RtlLocateExtendedFeature), TT_X(RtlLocateExtendedFeature2),
    TT_X(RtlSetExtendedFeaturesMask), TT_X(RtlGetExtendedFeaturesMask),
    TT_X(RtlCopyContext), TT_X(RtlCopyExtendedContext), TT_X(RtlGetEnabledExtendedFeatures),
    TT_X(RtlWow64EnableFsRedirection), TT_X(RtlWow64EnableFsRedirectionEx),
    TT_X(RtlWow64GetCurrentMachine), TT_X(RtlWow64IsWowGuestMachineSupported),
    TT_X(RtlWow64GetCpuAreaInfo), TT_X(RtlWow64GetCurrentCpuArea),
    TT_X(RtlGetLongestNtPathLength), TT_X(RtlIsNameLegalDOS8Dot3),
    TT_X(RtlDosSearchPath_U), TT_X(RtlAddressInSectionTable),
    TT_X(NtAlertMultipleThreadByThreadId),
    TT_X(RtlAcquirePebLock), TT_X(RtlReleasePebLock),
    TT_X(RtlPushFrame), TT_X(RtlPopFrame), TT_X(RtlGetFrame),
    TT_X(RtlCreateUserStack), TT_X(RtlFreeUserStack),
    TT_X(RtlInitializeNtUserPfn), TT_X(RtlRetrieveNtUserPfn), TT_X(RtlResetNtUserPfn),
    TT_X(RtlGetCurrentTransaction), TT_X(RtlSetCurrentTransaction),
    TT_X(RtlConvertDeviceFamilyInfoToString), TT_X(RtlQueryPackageIdentity),
    TT_X(RtlGetNtProductType), TT_X(RtlGetProductInfo), TT_X(RtlGetNtGlobalFlags),
    TT_X(RtlAssert), TT_X(RtlCopyMemoryNonTemporal), TT_X(RtlNtStatusToDosErrorNoTeb), TT_X(RtlIsEcCode),
    TT_X(WinSqmIsOptedIn), TT_X(WinSqmStartSession), TT_X(WinSqmEndSession),
    TT_X(WinSqmSetDWORD), TT_X(WinSqmIncrementDWORD), TT_X(WinSqmSetIfMaxDWORD))
TT_EXPORTS("kernelbase", ntdll_rtl_kb, { "CopyMemoryNonTemporal", (void *)tt_RtlCopyMemoryNonTemporal })
