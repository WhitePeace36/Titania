/* kernel32_sysinfo.cpp: system information, versions, computer and user names, processor topology (split from kernel32.cpp) */
#include "kernel32_internal.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/guest_copy.h"
#include "util/handle_rights.h"
#include "util/keep_errno.h"
#include "util/filetime.h"
#include "util/clock_sync.h"
#include "util/cpu_topo.h"
#include "util/endian.h"
#include "util/proc_numbers.h"
#include "util/readlink_str.h"
#include "util/secureboot.h"
#include "util/sysv_lock.h"
#include "util/told_version.h"
#include "util/try_alloc.h"
#include "util/win_id.h"
#include "nt_hook_call.h"
#include "thread_times.h"
#include <limits.h>
#include <memory>
#include <new>
#include <sys/auxv.h>

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static WINAPI TT_NOSP __attribute__((noinline, cold)) void raise_write_av(const void *p)
{
    ULONG_PTR info[2] = { 1, (ULONG_PTR)p };
    tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
}

/* ------------------------------------------------------------------ system information */

typedef struct {
    WORD wProcessorArchitecture, wReserved; DWORD dwPageSize; void *lpMinimumApplicationAddress, *lpMaximumApplicationAddress;
    DWORD_PTR dwActiveProcessorMask; DWORD dwNumberOfProcessors, dwProcessorType, dwAllocationGranularity; WORD wProcessorLevel, wProcessorRevision;
} SYSTEM_INFO;
/* the logical processors Windows reports: the topology fixed at process start (tt_affinity_snapshot), never
 * the calling thread's current affinity (SetThreadAffinityMask and CPU sets narrow that) */
static int topo_count(void);
int tt_ncpus(void) { return topo_count(); }
static void system_info(SYSTEM_INFO *si, bool native)
{
    memset(si, 0, sizeof *si);
    bool x64 = TT_64 || native;   /* a 32-bit process sees an Intel x86 system, GetNativeSystemInfo the real one */
    si->wProcessorArchitecture = x64 ? 9 /* AMD64 */ : 0 /* INTEL */;
    si->dwPageSize = 4096;
    si->lpMinimumApplicationAddress = (void *)0x10000;
    si->lpMaximumApplicationAddress = (void *)tt_max_app_address();
    /* GetNativeSystemInfo in a 32-bit process: the 64-bit system's 0x7FFFFFFEFFFF cut to 32 bits (Windows WOW64) */
    if (native && !TT_64) si->lpMaximumApplicationAddress = (void *)(uintptr_t)0xFFFEFFFFu;
    int n = tt_ncpus();
    int bits = 8 * (int)sizeof(ULONG_PTR);
    si->dwActiveProcessorMask = n >= bits ? ~(ULONG_PTR)0 : ((ULONG_PTR)1 << n) - 1;
    si->dwNumberOfProcessors = (DWORD)(n > bits ? bits : n);
    si->dwProcessorType = x64 ? 8664 : 586;
    si->dwAllocationGranularity = 0x10000;
    /* Level: the family with the extended family; Revision: model (with the extended model) << 8 |
     * stepping (bug: the raw base family and CPUID signature, so a Zen CPU said level 15) */
    unsigned a, b, c, d; __cpuid(1, a, b, c, d);
    unsigned family = (a >> 8) & 0xF, model = (a >> 4) & 0xF;
    if (family == 0xF) family += (a >> 20) & 0xFF;
    if (family >= 6) model |= ((a >> 16) & 0xF) << 4;
    si->wProcessorLevel = (WORD)family; si->wProcessorRevision = (WORD)(model << 8 | (a & 0xF));
}
static SYSTEM_INFO cached_sysinfo[2];
static uint32_t cached_sysinfo_ready[2];
static pthread_mutex_t cached_sysinfo_lock = PTHREAD_MUTEX_INITIALIZER;
static WINAPI __attribute__((noinline, cold)) void system_info_init_ms(SYSTEM_INFO *si, bool native)
{
    int idx = native ? 1 : 0;
    SYSTEM_INFO tmp;
    {
        tt::SysvScopedLock l(cached_sysinfo_lock);
        if (!__atomic_load_n(&cached_sysinfo_ready[idx], __ATOMIC_ACQUIRE)) {
            system_info(&cached_sysinfo[idx], native);
            __atomic_store_n(&cached_sysinfo_ready[idx], 1u, __ATOMIC_RELEASE);
        }
        tmp = cached_sysinfo[idx];
    }
    if (!tt_poke_copy(si, &tmp, sizeof tmp)) raise_write_av(si);
}
static WINAPI __attribute__((no_stack_protector)) void tt_GetSystemInfo(SYSTEM_INFO *si)
{
    if (__builtin_expect(!si, 0)) return;
    if (__builtin_expect(__atomic_load_n(&cached_sysinfo_ready[0], __ATOMIC_ACQUIRE) != 0, 1)) {
        if (__builtin_expect(!tt_poke_copy(si, &cached_sysinfo[0], sizeof *si), 0)) raise_write_av(si);
        return;
    }
    system_info_init_ms(si, false);
}
static WINAPI __attribute__((no_stack_protector)) void tt_GetNativeSystemInfo(SYSTEM_INFO *si)
{
    if (__builtin_expect(!si, 0)) return;
    if (__builtin_expect(__atomic_load_n(&cached_sysinfo_ready[1], __ATOMIC_ACQUIRE) != 0, 1)) {
        if (__builtin_expect(!tt_poke_copy(si, &cached_sysinfo[1], sizeof *si), 0)) raise_write_av(si);
        return;
    }
    system_info_init_ms(si, true);
}
/* the clock advances 15.625 ms per tick by default, reflecting any SetSystemTimeAdjustment update */
extern "C" uint64_t tt_time_adj_packed;
static WINAPI TT_NOSP BOOL tt_GetSystemTimeAdjustment(DWORD *adj, DWORD *incr, BOOL *disabled)
{
    if ((adj && !tt_mem_writable(adj, sizeof *adj)) ||
        (incr && !tt_mem_writable(incr, sizeof *incr)) ||
        (disabled && !tt_mem_writable(disabled, sizeof *disabled))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    uint64_t st = __atomic_load_n(&tt_time_adj_packed, __ATOMIC_ACQUIRE);
    DWORD cur_adj = (DWORD)st;
    DWORD cur_incr = 156250;
    BOOL cur_dis = (BOOL)(st >> 32);
    if ((adj && !tt_poke_copy(adj, &cur_adj, sizeof cur_adj)) ||
        (incr && !tt_poke_copy(incr, &cur_incr, sizeof cur_incr)) ||
        (disabled && !tt_poke_copy(disabled, &cur_dis, sizeof cur_dis))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

/* features that need OS support count only when the OS saves their registers (XCR0), as on
 * Windows: a CPU with AVX under a hypervisor that hides XSAVE reports no AVX */
static uint64_t proc_feature_mask;
__attribute__((noinline)) static uint64_t compute_processor_features(void)
{
    unsigned a = 0, b = 0, c = 0, d = 0; __cpuid(1, a, b, c, d);
    unsigned b7 = 0, c7 = 0, d7 = 0, a7 = 0;
    if (__get_cpuid_max(0, NULL) >= 7) __cpuid_count(7, 0, a7, b7, c7, d7);
    bool osxsave = (c >> 27) & 1;
    uint64_t xcr0 = 0;
    if (osxsave) { unsigned lo, hi; __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0)); xcr0 = ((uint64_t)hi << 32) | lo; }
    bool ymm = (xcr0 & 6) == 6, zmm = ymm && (xcr0 & 0xE0) == 0xE0;
    uint64_t m = 0;
    m |= 1ull << 2;                                        /* PF_COMPARE_EXCHANGE_DOUBLE */
    if ((d >> 23) & 1) m |= 1ull << 3;                     /* MMX */
    if ((d >> 25) & 1) m |= 1ull << 6;                     /* XMMI (SSE) */
    m |= 1ull << 8;                                        /* RDTSC */
    m |= 1ull << 9;                                        /* PAE */
    if ((d >> 26) & 1) m |= (1ull << 10) | (1ull << 11);   /* SSE2, PF_SSE_DAZ_MODE_AVAILABLE */
    m |= 1ull << 12;                                       /* NX */
    if (c & 1) m |= 1ull << 13;                            /* SSE3 */
    if ((c >> 13) & 1) m |= 1ull << 14;                    /* CMPXCHG16B */
    if (osxsave) m |= 1ull << 17;                          /* XSAVE enabled */
#ifdef __x86_64__
    if (((b7 >> 0) & 1) && (getauxval(AT_HWCAP2) & 2u /* HWCAP2_FSGSBASE */))
        m |= 1ull << 22;                                   /* PF_RDWRFSGSBASE_AVAILABLE */
#endif
    m |= 1ull << 23;                                       /* FASTFAIL */
    if ((c >> 30) & 1) m |= 1ull << 28;                    /* RDRAND */
    bool vmx = ((c >> 5) & 1) != 0;
    bool svm = false, npt = false;
    if (__get_cpuid_max(0x80000000u, NULL) >= 0x80000001u) {
        unsigned ea, eb, ec, ed; __cpuid(0x80000001u, ea, eb, ec, ed);
        if ((ed >> 27) & 1) m |= 1ull << 32;               /* RDTSCP */
        if ((ec >> 29) & 1) m |= 1ull << 35;               /* PF_MONITORX_INSTRUCTION_AVAILABLE */
        svm = ((ec >> 2) & 1) != 0;
        if (svm && __get_cpuid_max(0x80000000u, NULL) >= 0x8000000Au) {
            unsigned sa, sb, sc, sd; __cpuid(0x8000000Au, sa, sb, sc, sd);
            npt = (sd & 1u) != 0;
        }
    }
    if ((vmx && ((c >> 20) & 1)) || npt) m |= 1ull << 20;  /* PF_SECOND_LEVEL_ADDRESS_TRANSLATION */
    if (vmx || svm) m |= 1ull << 21;                       /* PF_VIRT_FIRMWARE_ENABLED */
    if ((c7 >> 22) & 1) m |= 1ull << 33;                   /* RDPID */
    if ((c >> 9) & 1) m |= 1ull << 36;                     /* SSSE3 */
    if ((c >> 19) & 1) m |= 1ull << 37;                    /* SSE4_1 */
    if ((c >> 20) & 1) m |= 1ull << 38;                    /* SSE4_2 */
    if (ymm && ((c >> 28) & 1)) m |= 1ull << 39;           /* AVX */
    if (ymm && ((b7 >> 5) & 1)) m |= 1ull << 40;           /* AVX2 */
    if (zmm && ((b7 >> 16) & 1)) m |= 1ull << 41;          /* AVX512F */
    if ((b7 >> 9) & 1) m |= 1ull << 42;                    /* ERMS */
    if ((b7 >> 8) & 1) m |= 1ull << 60;                    /* PF_BMI2_INSTRUCTIONS_AVAILABLE */
    if ((c7 >> 28) & 1) m |= 1ull << 61;                   /* PF_MOVDIR64B_INSTRUCTION_AVAILABLE */
    __atomic_store_n(&proc_feature_mask, m, __ATOMIC_RELEASE);
    return m;
}
static WINAPI __attribute__((noinline, cold)) BOOL processor_feature_slow_ms(DWORD f)
{
    if (tt_kuser_page()) return *(const volatile uint8_t *)((uintptr_t)0x7FFE0274u + f);
    uint64_t m = __atomic_load_n(&proc_feature_mask, __ATOMIC_ACQUIRE);
    if (!m) m = compute_processor_features();
    return (BOOL)((m >> f) & 1);
}
extern "C" WINAPI __attribute__((no_stack_protector)) BOOL tt_processor_feature_ms(DWORD f)
{
    if (f >= 64) return 0;
    if (__builtin_expect(__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE), 1))
        return *(const volatile uint8_t *)((uintptr_t)0x7FFE0274u + f);
    return processor_feature_slow_ms(f);
}
BOOL tt_processor_feature(DWORD f)
{
    if (f >= 64) return 0;
    uint64_t m = __atomic_load_n(&proc_feature_mask, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!m, 0)) m = compute_processor_features();
    return (BOOL)((m >> f) & 1);
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_IsProcessorFeaturePresent(DWORD f) { return tt_processor_feature_ms(f); }

typedef struct { DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId; char szCSDVersion[128]; WORD wSP[2], wSuiteMask; BYTE wProductType, wReserved; } OSVERSIONINFOEXA;
typedef struct { DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId; WCHAR szCSDVersion[128]; WORD wSP[2], wSuiteMask; BYTE wProductType, wReserved; } OSVERSIONINFOEXW;
static WINAPI bool read_peb_version(DWORD *maj, DWORD *min, DWORD *bld, DWORD *plat, USHORT *csd)
{
    uint8_t *peb = tt_current_peb();
    uint32_t pm = 0, pn = 0, pp = 2;
    uint16_t pb = 0, pc = 0;
    if (peb &&
        tt_peek_u32(peb + PEB_OSMajorVersion, &pm) &&
        tt_peek_u32(peb + PEB_OSMinorVersion, &pn) &&
        tt_peek_u16(peb + PEB_OSBuildNumber, &pb) &&
        tt_peek_u16(peb + PEB_OSBuildNumber + 2 /* PEB.OSCSDVersion */, &pc) &&
        tt_peek_u32(peb + PEB_OSPlatformId, &pp)) {
        *maj = pm; *min = pn; *bld = pb; *plat = pp;
        if (csd) *csd = pc;
        return true;
    }
    *maj = TT_WIN_MAJOR; *min = TT_WIN_MINOR; *bld = TT_WIN_BUILD; *plat = 2u;
    if (csd) *csd = 0;
    return false;
}
static WINAPI void read_kuser_version(DWORD *maj, DWORD *min, DWORD *bld)
{
    *maj = TT_WIN_MAJOR; *min = TT_WIN_MINOR; *bld = TT_WIN_BUILD;
    if (tt_kuser_page()) {
        uint32_t km = 0, kn = 0, kb = 0;
        if (tt_peek_u32((const void *)(uintptr_t)0x7FFE026Cu, &km)) *maj = km;
        if (tt_peek_u32((const void *)(uintptr_t)0x7FFE0270u, &kn)) *min = kn;
        if (tt_peek_u32((const void *)(uintptr_t)0x7FFE0260u, &kb)) *bld = kb;
    }
}
static WINAPI WORD live_suite_mask(void)
{
    uint32_t v = 0x100u /* VER_SUITE_SINGLEUSERTS */;
    if (tt_kuser_page() && tt_peek_u32((const void *)(uintptr_t)0x7FFE02D0u, &v)) return (WORD)v;
    return 0x100u;
}
static WINAPI BYTE live_product_type(void)
{
    uint8_t valid = 0;
    uint32_t pt = 1;
    if (tt_kuser_page() && tt_peek_u8((const void *)(uintptr_t)0x7FFE0268u, &valid) && valid &&
        tt_peek_u32((const void *)(uintptr_t)0x7FFE0264u, &pt))
        return (BYTE)pt;
    return 1; /* VER_NT_WORKSTATION */
}
/* the version into a host-local OSVERSIONINFO(EX) of `sz` bytes (base: the non-Ex size): the Ex part only when there
 * is room for it, nothing past the structure. From the live PEB; told overrides major/minor/build. */
template <class V> static WINAPI void fill_version(V *v, DWORD sz, DWORD base, const tt_version3 *told)
{
    memset(v, 0, sz >= sizeof *v ? sizeof *v : base);
    v->dwOSVersionInfoSize = sz;
    DWORD maj = 0, min = 0, bld = 0, plat = 2;
    USHORT csd = 0;
    read_peb_version(&maj, &min, &bld, &plat, &csd);
    v->dwMajorVersion = maj;
    v->dwMinorVersion = min;
    v->dwBuildNumber  = bld;
    v->dwPlatformId   = plat;
    if (sz >= sizeof *v) {
        v->wSP[0] = (WORD)(csd >> 8);
        v->wSP[1] = (WORD)(csd & 0xFFu);
        v->wSuiteMask = live_suite_mask();
        v->wProductType = live_product_type();
    }
    if (told) { v->dwMajorVersion = told->major; v->dwMinorVersion = told->minor; v->dwBuildNumber = told->build; }
}
static inline __attribute__((always_inline)) void zero_dwords(void *p, size_t bytes)
{
    volatile uint32_t *d = (volatile uint32_t *)p;
    for (size_t i = 0; i < bytes / 4; i++) d[i] = 0;
}
static inline __attribute__((always_inline)) bool read_peb_version_fast(
    DWORD *maj, DWORD *min, DWORD *bld, DWORD *plat, USHORT *csd)
{
    uint8_t *teb = tt_teb();
    uint8_t *peb = teb ? *(uint8_t *volatile *)(teb + TEB_Peb) : tt_peb;
    uint32_t pm, pn, pp;
    uint16_t pb, pc;
    if (__builtin_expect(peb != nullptr && peb == tt_peb &&
                         tt_peek_u32(peb + PEB_OSMajorVersion, &pm) &&
                         tt_peek_u32(peb + PEB_OSMinorVersion, &pn) &&
                         tt_peek_u16(peb + PEB_OSBuildNumber, &pb) &&
                         tt_peek_u16(peb + PEB_OSBuildNumber + 2 /* PEB.OSCSDVersion */, &pc) &&
                         tt_peek_u32(peb + PEB_OSPlatformId, &pp), 1)) {
        *maj = pm; *min = pn; *bld = pb; *plat = pp; *csd = pc;
        return true;
    }
    return false;
}
static inline __attribute__((always_inline)) bool read_kuser_version_fast(DWORD *maj, DWORD *min, DWORD *bld)
{
    if (__builtin_expect(__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE), 1)) {
        uint32_t km, kn, kb;
        if (__builtin_expect(tt_peek_u32((const void *)(uintptr_t)0x7FFE026Cu, &km) &&
                             tt_peek_u32((const void *)(uintptr_t)0x7FFE0270u, &kn) &&
                             tt_peek_u32((const void *)(uintptr_t)0x7FFE0260u, &kb), 1)) {
            *maj = km; *min = kn; *bld = kb;
            return true;
        }
    }
    return false;
}
template <class V> static inline __attribute__((always_inline)) bool fill_version_fast(V *v, DWORD sz, DWORD base)
{
    DWORD maj, min, bld, plat;
    USHORT csd;
    if (__builtin_expect(!read_peb_version_fast(&maj, &min, &bld, &plat, &csd), 0)) return false;
    WORD suite = 0x100u;
    BYTE prod = 1;
    if (sz >= sizeof *v) {
        if (__builtin_expect(!__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE), 0)) return false;
        uint32_t sm = 0x100u, pt = 1u;
        uint8_t valid = 0;
        if (!tt_peek_u32((const void *)(uintptr_t)0x7FFE02D0u, &sm)) sm = 0x100u;
        if (!tt_peek_u8((const void *)(uintptr_t)0x7FFE0268u, &valid) || !valid ||
            !tt_peek_u32((const void *)(uintptr_t)0x7FFE0264u, &pt)) pt = 1u;
        suite = (WORD)sm;
        prod = (BYTE)pt;
    }
    zero_dwords(v, sz >= sizeof *v ? sizeof *v : base);
    v->dwOSVersionInfoSize = sz;
    v->dwMajorVersion = maj;
    v->dwMinorVersion = min;
    v->dwBuildNumber  = bld;
    v->dwPlatformId   = plat;
    if (sz >= sizeof *v) {
        v->wSP[0] = (WORD)(csd >> 8);
        v->wSP[1] = (WORD)(csd & 0xFFu);
        v->wSuiteMask = suite;
        v->wProductType = prod;
    }
    return true;
}
static_assert(sizeof(OSVERSIONINFOEXA) % 4 == 0 && offsetof(OSVERSIONINFOEXA, wSP) % 4 == 0, "OSVERSIONINFOEXA dword");
static_assert(sizeof(OSVERSIONINFOEXW) % 4 == 0 && offsetof(OSVERSIONINFOEXW, wSP) % 4 == 0, "OSVERSIONINFOEXW dword");
static WINAPI __attribute__((noinline, cold)) BOOL get_version_ex_a_slow_ms(OSVERSIONINFOEXA *v, DWORD sz, const void *ra)
{
    OSVERSIONINFOEXA local;
    fill_version(&local, sz, offsetof(OSVERSIONINFOEXA, wSP), tt_version_told_to(ra));
    if (!tt_poke_copy(v, &local, sz)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) BOOL get_version_ex_w_slow_ms(OSVERSIONINFOEXW *v, DWORD sz, const void *ra)
{
    OSVERSIONINFOEXW local;
    fill_version(&local, sz, offsetof(OSVERSIONINFOEXW, wSP), tt_version_told_to(ra));
    if (!tt_poke_copy(v, &local, sz)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS rtl_get_version_slow_ms(OSVERSIONINFOEXW *v, DWORD sz, DWORD fill_sz)
{
    OSVERSIONINFOEXW local;
    fill_version(&local, fill_sz, offsetof(OSVERSIONINFOEXW, wSP), nullptr);
    local.dwOSVersionInfoSize = sz;
    if (!tt_poke_copy(v, &local, fill_sz)) return (NTSTATUS)0xC0000005;
    return 0;
}
/* GetVersionEx: only the two sizes of the structure, else ERROR_INSUFFICIENT_BUFFER, as Windows */
static WINAPI TT_NOSP BOOL tt_GetVersionExA(OSVERSIONINFOEXA *v)
{
    if (__builtin_expect(!v, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD sz = 0;
    if (__builtin_expect(!tt_peek_u32(&v->dwOSVersionInfoSize, &sz), 0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD base = offsetof(OSVERSIONINFOEXA, wSP);
    if (__builtin_expect(sz != base && sz != sizeof *v, 0)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (__builtin_expect(!tt_mem_writable(v, sz), 0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    OSVERSIONINFOEXA local;
    if (__builtin_expect(__atomic_load_n(&tt_told_version.major, __ATOMIC_RELAXED) == 0 &&
                         fill_version_fast(&local, sz, base), 1)) {
        if (__builtin_expect(!tt_poke_copy(v, &local, sz), 0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    return get_version_ex_a_slow_ms(v, sz, __builtin_return_address(0));
}
static WINAPI TT_NOSP BOOL tt_GetVersionExW(OSVERSIONINFOEXW *v)
{
    if (__builtin_expect(!v, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD sz = 0;
    if (__builtin_expect(!tt_peek_u32(&v->dwOSVersionInfoSize, &sz), 0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD base = offsetof(OSVERSIONINFOEXW, wSP);
    if (__builtin_expect(sz != base && sz != sizeof *v, 0)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (__builtin_expect(!tt_mem_writable(v, sz), 0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    OSVERSIONINFOEXW local;
    if (__builtin_expect(__atomic_load_n(&tt_told_version.major, __ATOMIC_RELAXED) == 0 &&
                         fill_version_fast(&local, sz, base), 1)) {
        if (__builtin_expect(!tt_poke_copy(v, &local, sz), 0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    return get_version_ex_w_slow_ms(v, sz, __builtin_return_address(0));
}
/* RtlGetVersion: always succeeds and fills the base structure, whatever the size says (as Wine; programs pass a zeroed
 * RTL_OSVERSIONINFOW without its size and ignore the status); the Ex fields only for exactly the Ex size (as
 * Windows/ReactOS), never anything past the Ex structure. The size field keeps what the caller wrote. */
static WINAPI TT_NOSP NTSTATUS tt_RtlGetVersion(OSVERSIONINFOEXW *v)
{
    if (__builtin_expect(!v, 0)) return (NTSTATUS)0xC000000D;
    DWORD sz = 0;
    if (__builtin_expect(!tt_peek_u32(&v->dwOSVersionInfoSize, &sz), 0)) return (NTSTATUS)0xC0000005;
    DWORD base = offsetof(OSVERSIONINFOEXW, wSP);
    DWORD fill_sz = sz == sizeof *v ? sz : base;
    if (__builtin_expect(!tt_mem_writable(v, fill_sz), 0)) return (NTSTATUS)0xC0000005;
    OSVERSIONINFOEXW local;
    if (__builtin_expect(fill_version_fast(&local, fill_sz, base), 1)) {
        local.dwOSVersionInfoSize = sz;
        if (__builtin_expect(!tt_poke_copy(v, &local, fill_sz), 0)) return (NTSTATUS)0xC0000005;
        return 0;
    }
    return rtl_get_version_slow_ms(v, sz, fill_sz);
}
static WINAPI __attribute__((noinline, cold)) DWORD get_version_slow_ms(const void *ra)
{
    DWORD maj = 0, min = 0, bld = 0, plat = 2;
    read_peb_version(&maj, &min, &bld, &plat, nullptr);
    if (const tt_version3 *told = tt_version_told_to(ra)) { maj = told->major; min = told->minor; bld = told->build; }
    DWORD r = (bld << 16) | ((min & 0xFFu) << 8) | (maj & 0xFFu);
    if (plat != 2u) r |= 0x80000000u;
    return r;
}
static WINAPI __attribute__((no_stack_protector)) DWORD tt_GetVersion(void)
{
    if (__builtin_expect(__atomic_load_n(&tt_told_version.major, __ATOMIC_RELAXED) == 0, 1)) {
        uint8_t *teb = tt_teb();
        uint8_t *peb = teb ? *(uint8_t *volatile *)(teb + TEB_Peb) : tt_peb;
        uint32_t maj, min, plat;
        uint16_t bld;
        if (__builtin_expect(peb != nullptr && peb == tt_peb &&
                             tt_peek_u32(peb + PEB_OSMajorVersion, &maj) &&
                             tt_peek_u32(peb + PEB_OSMinorVersion, &min) &&
                             tt_peek_u16(peb + PEB_OSBuildNumber, &bld) &&
                             tt_peek_u32(peb + PEB_OSPlatformId, &plat), 1)) {
            DWORD r = ((DWORD)bld << 16) | ((min & 0xFFu) << 8) | (maj & 0xFFu);
            if (plat != 2u) r |= 0x80000000u;
            return r;
        }
    }
    return get_version_slow_ms(__builtin_return_address(0));
}
/* VerSetConditionMask: three bits of condition per VER_* type bit, in bit order; Windows 10+ also sets bit 63 on
 * every mask it changes (VerifyVersionInfo reads only the condition bits) */
static WINAPI ULONGLONG tt_VerSetConditionMask(ULONGLONG m, DWORD types, BYTE cond)
{
    if (!types || !(cond & 7)) return m;
    for (int i = 0; i < 8; i++) if (types >> i & 1) { m &= ~(7ull << (3 * i)); m |= (ULONGLONG)(cond & 7) << (3 * i); }
    return m | 1ull << 63;
}
/* VerifyVersionInfo against the PEB's version (told: the one GetVersionEx tells the program), no service pack, workstation.
 * Major/minor/service pack form one ordered tuple compared with the condition of its most significant
 * named part, as Windows does; build, platform, product type and suite are compared on their own. */
struct OSVERSIONINFOEXW_ { DWORD size, major, minor, build, platform; WCHAR csd[128]; WORD sp_major, sp_minor, suite; BYTE product, reserved; };
static bool ver_cmp(uint64_t have, uint64_t want, int cond)
{
    switch (cond) { case 1: return have == want; case 2: return have > want; case 3: return have >= want; case 4: return have < want; case 5: return have <= want; }
    return false;
}
/* the comparison: 0 (STATUS_SUCCESS), STATUS_INVALID_PARAMETER (no structure, no types or no conditions) or
 * STATUS_REVISION_MISMATCH */
static WINAPI NTSTATUS verify_version(const OSVERSIONINFOEXW_ *v, DWORD types, ULONGLONG mask, const tt_version3 *told)
{
    if (!v || !types || !mask) return (NTSTATUS)0xC000000D;
    OSVERSIONINFOEXW_ lv = {};
    if (!tt_peek_copy(&lv, v, sizeof lv)) return (NTSTATUS)0xC0000005;
    auto cond = [&](int bit) { return (int)(mask >> (3 * bit) & 7); };
    DWORD pmaj = 0, pmin = 0, pbld = 0, pplat = 2;
    USHORT have_csd = 0;
    read_peb_version(&pmaj, &pmin, &pbld, &pplat, &have_csd);
    const uint64_t have_major = told ? told->major : pmaj;
    const uint64_t have_minor = told ? told->minor : pmin;
    const uint64_t have_build = told ? told->build : pbld;
    const uint64_t have_platform = pplat;
    const uint64_t have_sp_major = (have_csd >> 8) & 0xFFu;
    const uint64_t have_sp_minor = have_csd & 0xFFu;
    const uint64_t have_product = live_product_type();
    bool ok = true;
    /* the tuple: bits 1 (MAJOR), 0 (MINOR), 5 (SERVICEPACKMAJOR), 4 (SERVICEPACKMINOR).
     * While fields match under VER_EQUAL, advance to the next named field's own condition;
     * the first non-VER_EQUAL condition becomes sticky for the rest of the tuple.
     * On Windows, if any lower tuple field is in `types` and `mask` has a non-zero condition
     * for VER_MAJORVERSION, major is also compared first. */
    static const int order[4] = { 1, 0, 5, 4 };
    const bool tuple_any = (types & 0x33u) != 0;
    int op = 0;
    bool decided = false;
    for (int k = 0; k < 4 && ok; k++) {
        int bit = order[k];
        if (!(types >> bit & 1)) {
            if (!(k == 0 && tuple_any && cond(1) != 0)) continue;
        }
        int c = op ? op : cond(bit);
        if (c < 1 || c > 5) { ok = false; break; }
        uint64_t hv = k == 0 ? have_major : k == 1 ? have_minor : k == 2 ? have_sp_major : have_sp_minor;
        uint64_t wv = k == 0 ? lv.major : k == 1 ? lv.minor : k == 2 ? lv.sp_major : lv.sp_minor;
        if (c == 1) {
            if (hv != wv) ok = false;
        } else {
            op = c;
            if (hv != wv) { ok = ver_cmp(hv, wv, op); decided = true; break; }
        }
    }
    if (ok && !decided && (op == 2 || op == 4)) ok = false;
    if (types & 0x4) ok &= ver_cmp(have_build, lv.build, cond(2));
    if (types & 0x8) ok &= ver_cmp(have_platform, lv.platform, cond(3));
    if (types & 0x80) ok &= ver_cmp(have_product, lv.product, cond(7));
    if ((types & 0x40) && lv.suite) {   /* suite: empty mask passes before condition check (Win11 26100); non-empty requires VER_AND/VER_OR */
        const WORD have_suite = live_suite_mask();
        int c = cond(6);
        if (c != 6 && c != 7) return (NTSTATUS)0xC000000D;
        ok &= c == 7 ? (have_suite & lv.suite) != 0 : (have_suite & lv.suite) == lv.suite;
    }
    return ok ? 0 : (NTSTATUS)0xC0000059;
}
static WINAPI BOOL tt_VerifyVersionInfoW(OSVERSIONINFOEXW_ *v, DWORD types, ULONGLONG mask)
{
    if (v && types && !mask) { tt_set_last_error(1150 /* ERROR_OLD_WIN_VERSION */); return FALSE; }
    NTSTATUS st = verify_version(v, types, mask, tt_told_version.major ? &tt_told_version : nullptr);
    if (st) {
        tt_set_last_error(st == (NTSTATUS)0xC0000059 ? 1150 /* ERROR_OLD_WIN_VERSION */
                        : st == (NTSTATUS)0xC0000005 ? ERROR_NOACCESS
                        : 160 /* ERROR_BAD_ARGUMENTS */);
        return FALSE;
    }
    return TRUE;
}
/* RtlVerifyVersionInfo: the same comparison as an NTSTATUS (the .NET Framework's clr.dll and WPF ask it; the missing
 * export returned 0 = success for every version, so a check for a newer Windows passed) */
static WINAPI NTSTATUS tt_RtlVerifyVersionInfo(OSVERSIONINFOEXW_ *v, DWORD types, ULONGLONG mask) { return verify_version(v, types, mask, nullptr); }
static WINAPI __attribute__((noinline, cold)) void rtl_get_nt_version_numbers_slow_ms(DWORD *maj, DWORD *min, DWORD *build)
{
    DWORD v_maj = 0, v_min = 0, v_bld = 0;
    read_kuser_version(&v_maj, &v_min, &v_bld);
    v_bld |= 0xF0000000u;
    if (maj && !tt_mem_writable(maj, sizeof *maj)) { raise_write_av(maj); return; }
    if (min && !tt_mem_writable(min, sizeof *min)) { raise_write_av(min); return; }
    if (build && !tt_mem_writable(build, sizeof *build)) { raise_write_av(build); return; }
    if (maj && !tt_poke_copy(maj, &v_maj, sizeof v_maj)) { raise_write_av(maj); return; }
    if (min && !tt_poke_copy(min, &v_min, sizeof v_min)) { raise_write_av(min); return; }
    if (build && !tt_poke_copy(build, &v_bld, sizeof v_bld)) { raise_write_av(build); return; }
}
static WINAPI TT_NOSP void tt_RtlGetNtVersionNumbers(DWORD *maj, DWORD *min, DWORD *build)
{
    DWORD v_maj, v_min, v_bld;
    if (__builtin_expect(!read_kuser_version_fast(&v_maj, &v_min, &v_bld), 0)) {
        rtl_get_nt_version_numbers_slow_ms(maj, min, build);
        return;
    }
    v_bld |= 0xF0000000u;
    if (maj && !tt_mem_writable(maj, sizeof *maj)) { raise_write_av(maj); return; }
    if (min && !tt_mem_writable(min, sizeof *min)) { raise_write_av(min); return; }
    if (build && !tt_mem_writable(build, sizeof *build)) { raise_write_av(build); return; }
    if (maj && !tt_poke_copy(maj, &v_maj, sizeof v_maj)) { raise_write_av(maj); return; }
    if (min && !tt_poke_copy(min, &v_min, sizeof v_min)) { raise_write_av(min); return; }
    if (build && !tt_poke_copy(build, &v_bld, sizeof v_bld)) { raise_write_av(build); return; }
}
/* RtlGetDeviceFamilyInfoEnum: the version as four 16-bit parts (10.0.26100.xxxx: major/minor/build from live
 * KUSER_SHARED_DATA + UBR), the family DEVICEFAMILYINFOENUM_DESKTOP and the device form DEVICEFAMILYDEVICEFORM_UNKNOWN (a PC
 * whose firmware names no form). NULL outputs are skipped, as on Windows. Chromium's setup and base::win::OSInfo
 * check the family and crash on a missing export. */
static WINAPI __attribute__((noinline, cold)) void rtl_get_device_family_info_slow_ms(ULONGLONG *uap, DWORD *family, DWORD *form)
{
    DWORD v_maj = 0, v_min = 0, v_bld = 0;
    read_kuser_version(&v_maj, &v_min, &v_bld);
    ULONGLONG v_uap = ((ULONGLONG)(v_maj & 0xFFFFu) << 48) | ((ULONGLONG)(v_min & 0xFFFFu) << 32) |
                      ((ULONGLONG)(v_bld & 0xFFFFu) << 16) | (ULONGLONG)TT_WIN_UBR;
    DWORD v_family = 3;   /* DEVICEFAMILYINFOENUM_DESKTOP */
    DWORD v_form = 0;     /* DEVICEFAMILYDEVICEFORM_UNKNOWN */
    if (uap && !tt_mem_writable(uap, sizeof *uap)) { raise_write_av(uap); return; }
    if (family && !tt_mem_writable(family, sizeof *family)) { raise_write_av(family); return; }
    if (form && !tt_mem_writable(form, sizeof *form)) { raise_write_av(form); return; }
    if (uap && !tt_poke_copy(uap, &v_uap, sizeof v_uap)) { raise_write_av(uap); return; }
    if (family && !tt_poke_copy(family, &v_family, sizeof v_family)) { raise_write_av(family); return; }
    if (form && !tt_poke_copy(form, &v_form, sizeof v_form)) { raise_write_av(form); return; }
}
static WINAPI TT_NOSP void tt_RtlGetDeviceFamilyInfoEnum(ULONGLONG *uap, DWORD *family, DWORD *form)
{
    DWORD v_maj, v_min, v_bld;
    if (__builtin_expect(!read_kuser_version_fast(&v_maj, &v_min, &v_bld), 0)) {
        rtl_get_device_family_info_slow_ms(uap, family, form);
        return;
    }
    ULONGLONG v_uap = ((ULONGLONG)(v_maj & 0xFFFFu) << 48) | ((ULONGLONG)(v_min & 0xFFFFu) << 32) |
                      ((ULONGLONG)(v_bld & 0xFFFFu) << 16) | (ULONGLONG)TT_WIN_UBR;
    DWORD v_family = 3;   /* DEVICEFAMILYINFOENUM_DESKTOP */
    DWORD v_form = 0;     /* DEVICEFAMILYDEVICEFORM_UNKNOWN */
    if (uap && !tt_mem_writable(uap, sizeof *uap)) { raise_write_av(uap); return; }
    if (family && !tt_mem_writable(family, sizeof *family)) { raise_write_av(family); return; }
    if (form && !tt_mem_writable(form, sizeof *form)) { raise_write_av(form); return; }
    if (uap && !tt_poke_copy(uap, &v_uap, sizeof v_uap)) { raise_write_av(uap); return; }
    if (family && !tt_poke_copy(family, &v_family, sizeof v_family)) { raise_write_av(family); return; }
    if (form && !tt_poke_copy(form, &v_form, sizeof v_form)) { raise_write_av(form); return; }
}

/* The computer name: the prefix's (HKLM\System\CurrentControlSet\Control\ComputerName\ComputerName, seeded once from
 * the host name, src/fingerprint.cpp), the same in WMI, LookupAccountSid and GetUserNameEx (bug: "TITANIA" here and
 * the live host name there). A workgroup machine: the DNS domain is empty.
 * Too small a buffer: the size with the terminator, ERROR_MORE_DATA (GetComputerNameA/W: ERROR_BUFFER_OVERFLOW). */
static WINAPI BOOL computer_name_ex(int type, LPWSTR b, DWORD *n)
{
    if (type < 0 || type > 7 /* ComputerNamePhysicalDnsFullyQualified */ || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cap = 0;
    if (!tt_peek_u32(n, &cap)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    /* NetBIOS forms (0, 4): the computer name; DNS host name and fully qualified forms (1, 3, 5, 7): the DNS host
     * name (Tcpip\Parameters Hostname, seeded once; was the NetBIOS name); DNS domain forms (2, 6): none */
    std::string name = (type == 2 || type == 6) ? std::string() : (type == 0 || type == 4) ? tt_fp::computer_name() : tt_fp::dns_host_name();
    DWORD len = (DWORD)name.size();
    if (!b || cap < len + 1) {
        DWORD need = len + 1;
        if (!tt_poke_copy(n, &need, sizeof need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(234 /* ERROR_MORE_DATA */);
        return FALSE;
    }
    size_t wbytes = ((size_t)len + 1u) * sizeof(WCHAR);
    if (!tt_mem_writable(b, wbytes) || !tt_mem_writable(n, sizeof *n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    WCHAR sbuf[256];
    tt::TryBuf hbuf;
    WCHAR *dst = sbuf;
    if ((size_t)len + 1u > 256u) {
        if (!hbuf.resize(wbytes)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        dst = (WCHAR *)hbuf.data();
    }
    for (DWORD i = 0; i < len; i++) dst[i] = (WCHAR)(unsigned char)name[i];
    dst[len] = 0;
    if (!tt_poke_copy(b, dst, wbytes) || !tt_poke_copy(n, &len, sizeof len)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI __attribute__((noinline)) BOOL computer_name_a(LPSTR b, DWORD *n)
{
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cap = 0;
    if (!tt_peek_u32(n, &cap)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::string name = tt_fp::computer_name();
    DWORD wn = (DWORD)name.size();
    if (!b || cap < wn + 1) {
        DWORD need = wn + 1;
        if (!tt_poke_copy(n, &need, sizeof need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(111 /* ERROR_BUFFER_OVERFLOW */);
        return FALSE;
    }
    if (!tt_mem_writable(b, (size_t)wn + 1u) || !tt_mem_writable(n, sizeof *n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!tt_poke_copy(b, name.c_str(), (size_t)wn + 1u) || !tt_poke_copy(n, &wn, sizeof wn)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetComputerNameA(LPSTR b, DWORD *n) { return computer_name_a(b, n); }
static WINAPI BOOL tt_GetComputerNameW(LPWSTR b, DWORD *n)
{
    if (computer_name_ex(0, b, n)) return TRUE;
    if (tt_get_last_error() == 234) tt_set_last_error(111 /* ERROR_BUFFER_OVERFLOW */);
    return FALSE;
}
static WINAPI TT_NOSP BOOL tt_GetComputerNameExW(int t, LPWSTR b, DWORD *n)
{
    DWORD cap = 0;
    if (n) (void)tt_peek_u32(n, &cap);
    if (computer_name_ex(t, b, n)) return TRUE;
    WCHAR nul = 0;
    if (b && cap >= 1 && tt_get_last_error() == 234) (void)tt_poke_copy(b, &nul, sizeof nul);
    return FALSE;
}
extern std::string tt_effective_user_name(void);
static WINAPI BOOL tt_GetUserNameA(LPSTR b, DWORD *n)
{
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cap = 0;
    if (!tt_peek_u32(n, &cap)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::string eff = tt_effective_user_name();
    tt::UA u(eff.c_str());   /* the ANSI code page */
    if (!u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD l = (DWORD)strlen(u) + 1;
    if (cap < l) {
        if (!tt_poke_copy(n, &l, sizeof l)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(b, l) || !tt_mem_writable(n, sizeof *n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!tt_poke_copy(b, u.c_str(), l) || !tt_poke_copy(n, &l, sizeof l)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetUserNameW(LPWSTR b, DWORD *n)
{
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cap = 0;
    if (!tt_peek_u32(n, &cap)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::string eff = tt_effective_user_name();
    WCHAR *w = tt_u2w(eff.c_str(), -1);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD l = (DWORD)tt_wcslen(w) + 1;
    if (cap < l) {
        free(w);
        if (!tt_poke_copy(n, &l, sizeof l)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!b) { free(w); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t wbytes = (size_t)l * sizeof(WCHAR);
    if (!tt_mem_writable(b, wbytes) || !tt_mem_writable(n, sizeof *n)) { free(w); tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    bool ok = tt_poke_copy(b, w, wbytes) && tt_poke_copy(n, &l, sizeof l);
    free(w);
    if (!ok) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
/* ------------------------------------------------------------------ processor topology
 * From /sys/devices/system/cpu (cores, packages, caches) and /sys/devices/system/node (NUMA).
 * Online CPUs are numbered 0..n-1 in group 0 (at most one KAFFINITY's worth of bits). Thread pools
 * and schedulers (ConcRT, the Windows thread pool users, engines' job systems) build their worker
 * layout from these records, so the relation filter and the record layouts matter. */
namespace {
struct topo { int n = 0; std::vector<int> ids; tt_cpu_topo *full = nullptr; std::vector<uint64_t> *nodes = nullptr; };   /* ids: Linux CPU of each
                                 index; full: the same CPUs with cores, caches, packages and nodes; nodes: these alone */
}
/* the process' affinity when it started (after PROTON_CPU_TOPOLOGY): what a thread without a Windows
 * affinity runs on, all of it (also CPUs past the 64 (32-bit: 32) a Windows processor group shows) */
static cpu_set_t startup_aff;
static int startup_aff_ok;
static topo *topo_cur;
static topo *topo_build(void);
void tt_affinity_snapshot(void)   /* main(), single-threaded, once the process affinity is final */
{
    if (sched_getaffinity(0, sizeof startup_aff, &startup_aff) || !CPU_COUNT(&startup_aff)) return;
    __atomic_store_n(&startup_aff_ok, 1, __ATOMIC_RELEASE);
    if (topo *nt = topo_build()) __atomic_store_n(&topo_cur, nt, __ATOMIC_RELEASE);   /* a topology from before (environment setup) is left alone */
}
const cpu_set_t *tt_startup_affinity(void) { return __atomic_load_n(&startup_aff_ok, __ATOMIC_ACQUIRE) ? &startup_aff : nullptr; }
template <class T>
struct EmptySingleton {
    static const T *ptr;
    static pthread_once_t once;
    static void init()
    {
        alignas(T) static unsigned char storage[sizeof(T)];
        __atomic_store_n(&ptr, new (storage) T(), __ATOMIC_RELEASE);
    }
    [[gnu::noinline, gnu::cold]] static const T &get()
    {
        const T *p = __atomic_load_n(&ptr, __ATOMIC_ACQUIRE);
        if (!p) {
            pthread_once(&once, init);
            p = __atomic_load_n(&ptr, __ATOMIC_ACQUIRE);
        }
        return *p;
    }
};
template <class T> const T *EmptySingleton<T>::ptr = nullptr;
template <class T> pthread_once_t EmptySingleton<T>::once = PTHREAD_ONCE_INIT;

[[gnu::noinline, gnu::cold]] static WINAPI const topo &get_topo_slow_ms(void)
{
    topo *nt = topo_build();
    if (!nt) return EmptySingleton<topo>::get();
    topo *expected = NULL;
    if (!__atomic_compare_exchange_n(&topo_cur, &expected, nt, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { delete nt; return *expected; }
    return *nt;
}
static inline __attribute__((always_inline)) const topo &get_topo(void)
{
    if (topo *t = __atomic_load_n(&topo_cur, __ATOMIC_ACQUIRE)) return *t;
    return get_topo_slow_ms();
}
static int topo_count(void) { int n = get_topo().n; return n > 0 ? n : 1; }
extern "C" WINAPI TT_NOSP int tt_ncpus_ms(void)
{
    const topo *t = __atomic_load_n(&topo_cur, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!t, 0)) t = &get_topo_slow_ms();
    return t->n > 0 ? t->n : 1;
}
[[gnu::noinline, gnu::cold]] static const std::vector<uint64_t> &get_nodes_slow(topo &t)
{
    tt::KeepErrno ke;
    std::vector<uint64_t> *nv = new (std::nothrow) std::vector<uint64_t>(tt_topo_nodes(tt_fp::host_path(""), t.ids));
    if (!nv) return EmptySingleton<std::vector<uint64_t>>::get();
    std::vector<uint64_t> *expected = NULL;
    if (!__atomic_compare_exchange_n(&t.nodes, &expected, nv, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { delete nv; return *expected; }
    return *nv;
}
static const std::vector<uint64_t> &get_nodes(void)
{
    const topo &ct = get_topo();
    if (!ct.n) return EmptySingleton<std::vector<uint64_t>>::get();
    topo &t = const_cast<topo &>(ct);
    if (auto *v = __atomic_load_n(&t.nodes, __ATOMIC_ACQUIRE)) return *v;
    return get_nodes_slow(t);
}
/* The cores, caches, packages and NUMA nodes of the topology's CPUs, from sysfs (some 1000 files on a 16-thread CPU): built
 * on the first call that reports them (GetLogicalProcessorInformation(Ex)), not at process start. Bug: every process
 * read them twice in main(), about 3000 system calls on its original thread before the program ran (each one a stop
 * when that thread is traced, as the 32-bit EOS Easy Anti-Cheat bootstrapper traces BattleBit Remastered's game) */
[[gnu::noinline, gnu::cold]] static const tt_cpu_topo &get_topo_full_slow(topo &t)
{
    tt::KeepErrno ke;
    tt_cpu_topo *nf = tt_cpu_topo_read(tt_fp::host_path(""), t.ids);
    if (!nf) return EmptySingleton<tt_cpu_topo>::get();
    nf->nodes = get_nodes();
    tt_cpu_topo *expected = NULL;
    if (!__atomic_compare_exchange_n(&t.full, &expected, nf, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { delete nf; return *expected; }
    return *nf;
}
static const tt_cpu_topo &get_topo_full(void)
{
    const topo &ct = get_topo();
    if (!ct.n) return EmptySingleton<tt_cpu_topo>::get();
    topo &t = const_cast<topo &>(ct);
    if (tt_cpu_topo *f = __atomic_load_n(&t.full, __ATOMIC_ACQUIRE)) return *f;
    return get_topo_full_slow(t);
}
/* a NUMA node the *Numa allocation and mapping calls take: one GetLogicalProcessorInformation(Ex) reports (sysfs), or
 * NUMA_NO_PREFERRED_NODE */
WINAPI bool tt_numa_node_ok(DWORD node) { return node == 0xFFFFFFFF || node < get_nodes().size(); }
/* the same nodes for the GetNuma* queries and SystemNumaProcessorMap (bug: they knew one node, the records several) */
static WINAPI __attribute__((noinline, cold)) ULONG numa_highest_slow_ms(void)
{
    size_t n = get_nodes().size();
    return n ? (ULONG)(n - 1) : 0;
}
WINAPI TT_NOSP ULONG tt_numa_highest(void)
{
    if (const topo *t = __atomic_load_n(&topo_cur, __ATOMIC_ACQUIRE)) {
        if (!t->n) return 0;
        if (const auto *v = __atomic_load_n(&t->nodes, __ATOMIC_ACQUIRE)) {
            size_t n = v->size();
            return n ? (ULONG)(n - 1) : 0;
        }
    }
    return numa_highest_slow_ms();
}
ULONGLONG tt_numa_mask(ULONG node) { const auto &ns = get_nodes(); return node < ns.size() ? ns[node] : 1; }   /* node <= tt_numa_highest() */
struct NumaAvailSlot {
    int fd = -1;
    DWORD pid = 0;
    uint64_t ts_ms = 0;
    ULONGLONG bytes = 0;
    bool valid = false;
    bool missing = false;
};
static pthread_mutex_t g_numa_avail_mu = PTHREAD_MUTEX_INITIALIZER;
static std::vector<NumaAvailSlot> g_numa_avail_slots;

static uint64_t numa_avail_mono_ms(void)
{
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

/* a node's free memory; of the only one what GlobalMemoryStatusEx calls available */
ULONGLONG tt_numa_avail(ULONG node)
{
    tt::KeepErrno ke;
    tt_mem mem; tt_mem_snapshot(&mem);
    ULONG highest = tt_numa_highest();
    if (!highest) return mem.avail;
    constexpr uint64_t kNumaAvailTtlMs = 250ULL;
    constexpr uint64_t kNumaMissingTtlMs = 5000ULL;
    uint64_t now = numa_avail_mono_ms();
    DWORD self = tt_self_pid();
    int fd = -1;
    bool can_cache = (node <= highest);
    if (can_cache) {
        tt::SysvScopedLock lk(g_numa_avail_mu);
        if (node < g_numa_avail_slots.size()) {
            const NumaAvailSlot &sl = g_numa_avail_slots[node];
            if (sl.valid && (now - sl.ts_ms) < (sl.missing ? kNumaMissingTtlMs : kNumaAvailTtlMs))
                return std::min(sl.bytes, (ULONGLONG)mem.avail);
            if (sl.fd >= 0 && sl.pid == self) fd = sl.fd;
        }
    }
    const std::string n = std::to_string(node), pre = "Node " + n + " ";
    const std::string key[4] = { pre + "MemFree:", pre + "Active(file):", pre + "Inactive(file):", pre + "SReclaimable:" };
    const std::string_view names[4] = { key[0], key[1], key[2], key[3] };
    bool opened_new = false;
    if (fd < 0) {
        do { fd = open(tt_fp::host_path(("/sys/devices/system/node/node" + n + "/meminfo").c_str()).c_str(), O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
        if (fd >= 0) opened_new = true;
    }
    long long kb[4], sum = 0;
    tt_proc_numbers(fd, names, 4, kb);
    for (long long v : kb) if (v > 0) sum += v;
    ULONGLONG bytes = (ULONGLONG)sum * 1024;
    int close_fd = -1;
    if (can_cache) {
        tt::SysvScopedLock lk(g_numa_avail_mu);
        if (node >= g_numa_avail_slots.size() && tt::try_vec_grow(g_numa_avail_slots, (size_t)node + 1u))
            g_numa_avail_slots.resize((size_t)node + 1u);
        if (node < g_numa_avail_slots.size()) {
            NumaAvailSlot &sl = g_numa_avail_slots[node];
            if (opened_new) {
                if (sl.fd >= 0 && sl.pid == self) close_fd = fd;
                else { sl.fd = fd; sl.pid = self; }
            }
            sl.bytes = bytes;
            sl.ts_ms = now;
            sl.valid = true;
            sl.missing = (fd < 0);
        } else if (opened_new) {
            close_fd = fd;
        }
    } else if (opened_new) {
        close_fd = fd;
    }
    if (close_fd >= 0) close(close_fd);
    return std::min(bytes, (ULONGLONG)mem.avail);
}
/* what Win32_Processor reports: the cores, and the size of all caches of a level together */
unsigned tt_topo_cores(void) { return (unsigned)get_topo_full().cores.size(); }
unsigned tt_topo_cache_kb(int level)
{
    unsigned kb = 0;
    for (auto &c : get_topo_full().caches) if (c.level == level) kb += c.size / 1024;
    return kb;
}
/* Linux CPU -> the program's number for it, below the number of processors it is told also for a CPU it is not told of
 * (more than 64, a thread a library placed itself). Read by GetCurrentProcessorNumber (process_thread.cpp) */
extern "C" { BYTE tt_cpu_index[4096]; }
static topo *topo_build(void)
{
    tt::KeepErrno ke;
    topo *nt = new (std::nothrow) topo();
    if (!nt) return nullptr;
    char buf[1024];
    std::vector<int> ids;
    if (tt_topo_str(tt_fp::host_path("/sys/devices/system/cpu/online"), buf, sizeof buf)) ids = tt_parse_cpulist(buf);
    if (ids.empty()) for (int i = 0; i < get_nprocs(); i++) ids.push_back(i);
    if (ids.empty()) ids.push_back(0);
    {
        cpu_set_t aff; const cpu_set_t *a = tt_startup_affinity();
        if (!a && !sched_getaffinity(0, sizeof aff, &aff)) a = &aff;
        if (a) { std::vector<int> k; for (int c : ids) if (c >= 0 && c < CPU_SETSIZE && CPU_ISSET(c, a)) k.push_back(c); if (!k.empty()) ids.swap(k); }
    }
    if (ids.size() > 8 * sizeof(ULONG_PTR)) ids.resize(8 * sizeof(ULONG_PTR));
    nt->n = (int)ids.size();
    nt->ids = ids;
    if (std::unique_ptr<BYTE[]> index{ new (std::nothrow) BYTE[sizeof tt_cpu_index] }) {
        for (size_t c = 0; c < sizeof tt_cpu_index; c++) index[c] = (BYTE)(c % ids.size());
        for (size_t i = 0; i < ids.size(); i++) if (ids[i] >= 0 && ids[i] < (int)sizeof tt_cpu_index) index[ids[i]] = (BYTE)i;
        memcpy(tt_cpu_index, index.get(), sizeof tt_cpu_index);
    } else {
        for (size_t c = 0; c < sizeof tt_cpu_index; c++) {
            BYTE v = (BYTE)(c % ids.size());
            for (size_t i = 0; i < ids.size(); i++) if (ids[i] == (int)c) { v = (BYTE)i; break; }
            __atomic_store_n(&tt_cpu_index[c], v, __ATOMIC_RELAXED);
        }
    }
    return nt;
}
/* SYSTEM_LOGICAL_PROCESSOR_INFORMATION: { ULONG_PTR mask; DWORD relationship; union (16 bytes, 8-aligned) } */
static WINAPI __attribute__((noinline)) BOOL get_lpi_slow_ms(void *buf, DWORD *len, DWORD cur_len)
{
    const tt_cpu_topo &t = get_topo_full();
    const DWORD esz = TT_64 ? 32 : 24, uoff = 8 + (TT_64 ? 8 : 0);
    size_t count = t.cores.size() + t.packages.size() + t.nodes.size() + t.caches.size();
    DWORD need = (DWORD)(count * esz);
    if (!buf || cur_len < need) {
        if (!tt_poke_copy(len, &need, sizeof need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(buf, need) || !tt_mem_writable(len, sizeof(DWORD))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    tt::TryBuf local;
    if (need && !local.resize(need)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    uint8_t *e = local.bytes();
    auto rec = [&](uint64_t mask, DWORD rel) {
        ULONG_PTR m = (ULONG_PTR)mask;
        memcpy(e, &m, sizeof m);
        tt_wr32_le(e + sizeof(ULONG_PTR), rel);
        uint8_t *u = e + uoff;
        e += esz;
        return u;
    };
    for (size_t i = 0; i < t.cores.size(); i++) { uint8_t *u = rec(t.cores[i], 0); u[0] = t.smt[i] ? 1 : 0; }   /* RelationProcessorCore, Flags LTP_PC_SMT */
    for (auto &c : t.caches) {                                                                               /* RelationCache: CACHE_DESCRIPTOR */
        uint8_t *u = rec(c.mask, 2);
        u[0] = (BYTE)c.level; u[1] = (BYTE)(c.ways > 255 ? 255 : c.ways); tt_wr16_le(u + 2, (WORD)c.line); tt_wr32_le(u + 4, c.size); tt_wr32_le(u + 8, (DWORD)c.type);
    }
    for (auto m : t.packages) rec(m, 3);                                                                     /* RelationProcessorPackage */
    for (size_t i = 0; i < t.nodes.size(); i++) { uint8_t *u = rec(t.nodes[i], 1); tt_wr32_le(u, (DWORD)i); } /* RelationNumaNode */
    if ((need && !tt_poke_copy(buf, local.data(), need)) || !tt_poke_copy(len, &need, sizeof need)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetLogicalProcessorInformation(void *buf, DWORD *len)
{
    DWORD cur_len = 0;
    if (!len || !tt_mem_writable(len, sizeof(DWORD)) || !tt_peek_u32(len, &cur_len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (const topo *ct = __atomic_load_n(&topo_cur, __ATOMIC_ACQUIRE); ct && ct->n) {
        if (const tt_cpu_topo *f = __atomic_load_n(&ct->full, __ATOMIC_ACQUIRE)) {
            const DWORD esz = TT_64 ? 32 : 24;
            DWORD need = (DWORD)((f->cores.size() + f->packages.size() + f->nodes.size() + f->caches.size()) * esz);
            if (!buf || cur_len < need) {
                if (!tt_poke_copy(len, &need, sizeof need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
                tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
                return FALSE;
            }
            if (!tt_mem_writable(buf, need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        }
    }
    return get_lpi_slow_ms(buf, len, cur_len);
}
/* SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX records; GROUP_AFFINITY is { KAFFINITY Mask; WORD Group; WORD Reserved[3]; } */
static WINAPI __attribute__((noinline)) BOOL get_lpi_ex_slow_ms(int rel, void *buf, DWORD *len, DWORD in_len)
{
    const tt_cpu_topo &t = get_topo_full();
    const DWORD ga = TT_64 ? 16 : 12;                          /* sizeof(GROUP_AFFINITY) */
    const DWORD proc_sz = 32 + ga, cache_sz = 40 + ga, group_sz = 32 + (TT_64 ? 48 : 44);
    bool all = rel == 0xFFFF;
    tt::TryBuf out;
    bool oom = false;
    auto add = [&](DWORD r, DWORD size) -> size_t {
        size_t o = out.size();
        if (!out.resize(o + size)) { oom = true; return 0; }
        tt_wr32_le(out.bytes() + o, r); tt_wr32_le(out.bytes() + o + 4, size);
        return o;
    };
    auto put_group_affinity = [&](size_t at, uint64_t mask) { ULONG_PTR m = (ULONG_PTR)mask; memcpy(out.bytes() + at, &m, sizeof m); tt_wr16_le(out.bytes() + at + sizeof(ULONG_PTR), 0); };
    if (all || rel == 0) for (size_t i = 0; !oom && i < t.cores.size(); i++) {             /* RelationProcessorCore: PROCESSOR_RELATIONSHIP */
        size_t o = add(0, proc_sz); if (oom) break;
        out.bytes()[o + 8] = t.smt[i] ? 1 : 0;                                                /* Flags: LTP_PC_SMT */
        out.bytes()[o + 9] = t.eff[i];                                                        /* EfficiencyClass */
        tt_wr16_le(out.bytes() + o + 30, 1);                                                  /* GroupCount */
        put_group_affinity(o + 32, t.cores[i]);
    }
    if (all || rel == 7) for (auto m : t.modules) {                                 /* RelationProcessorModule (Win11: included in RelationAll) */
        if (oom) break;
        size_t o = add(7, proc_sz); if (oom) break;
        tt_wr16_le(out.bytes() + o + 30, 1);
        put_group_affinity(o + 32, m);
    }
    if (all || rel == 1 || rel == 6) for (size_t i = 0; !oom && i < t.nodes.size(); i++) {  /* RelationNumaNode(Ex): NUMA_NODE_RELATIONSHIP */
        size_t o = add((DWORD)(rel == 6 ? 6 : 1), proc_sz); if (oom) break;
        tt_wr32_le(out.bytes() + o + 8, (DWORD)i);
        tt_wr16_le(out.bytes() + o + 30, 1);
        put_group_affinity(o + 32, t.nodes[i]);
    }
    if (all || rel == 2) for (auto &c : t.caches) {                                  /* RelationCache: CACHE_RELATIONSHIP */
        if (oom) break;
        size_t o = add(2, cache_sz); if (oom) break;
        out.bytes()[o + 8] = (BYTE)c.level; out.bytes()[o + 9] = (BYTE)(c.ways > 255 ? 255 : c.ways);
        tt_wr16_le(out.bytes() + o + 10, (WORD)c.line); tt_wr32_le(out.bytes() + o + 12, c.size); tt_wr32_le(out.bytes() + o + 16, (DWORD)c.type);
        tt_wr16_le(out.bytes() + o + 38, 1);
        put_group_affinity(o + 40, c.mask);
    }
    if (all || rel == 3 || rel == 5) for (auto m : t.packages) {                     /* RelationProcessorPackage / -Die */
        if (oom) break;
        size_t o = add((DWORD)(rel == 5 ? 5 : 3), proc_sz); if (oom) break;
        tt_wr16_le(out.bytes() + o + 30, 1);
        put_group_affinity(o + 32, m);
    }
    if (!oom && (all || rel == 4)) {                                                 /* RelationGroup: GROUP_RELATIONSHIP */
        size_t o = add(4, group_sz);
        if (!oom) {
            tt_wr16_le(out.bytes() + o + 8, 1); tt_wr16_le(out.bytes() + o + 10, 1);          /* Maximum/ActiveGroupCount */
            out.bytes()[o + 32] = (BYTE)t.n; out.bytes()[o + 33] = (BYTE)t.n;                 /* Maximum/ActiveProcessorCount */
            ULONG_PTR m = (ULONG_PTR)(t.n >= (int)(8 * sizeof(ULONG_PTR)) ? ~(ULONG_PTR)0 : ((ULONG_PTR)1 << t.n) - 1);
            memcpy(out.bytes() + o + 32 + 40, &m, sizeof m);
        }
    }
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD need = (DWORD)out.size();
    if (!buf || in_len < need) {
        if (!tt_poke_copy(len, &need, sizeof need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(buf, need) || !tt_mem_writable(len, sizeof(DWORD))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if ((need && !tt_poke_copy(buf, out.data(), need)) || !tt_poke_copy(len, &need, sizeof need)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetLogicalProcessorInformationEx(int rel, void *buf, DWORD *len)
{
    DWORD in_len = 0;
    if (!len || !tt_mem_writable(len, sizeof(DWORD)) || !tt_peek_u32(len, &in_len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* Win11 26100 x64 probes (buf, *len) before checking rel, leaving *len untouched on ERROR_NOACCESS. */
    if (TT_64 && in_len > 0 && (!buf || !tt_mem_writable(buf, in_len))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if ((unsigned)rel > 7 && rel != 0xFFFF) {   /* past RelationProcessorModule: ERROR_GEN_FAILURE, an empty length (32-bit: kept) */
        DWORD z = 0;
        if (TT_64) (void)tt_poke_copy(len, &z, sizeof z);
        tt_set_last_error(31 /* ERROR_GEN_FAILURE */);
        return FALSE;
    }
    if (const topo *ct = __atomic_load_n(&topo_cur, __ATOMIC_ACQUIRE); ct && ct->n) {
        if (const tt_cpu_topo *f = __atomic_load_n(&ct->full, __ATOMIC_ACQUIRE)) {
            const DWORD ga = TT_64 ? 16 : 12;
            const DWORD proc_sz = 32 + ga, cache_sz = 40 + ga, group_sz = 32 + (TT_64 ? 48 : 44);
            bool all = rel == 0xFFFF;
            size_t need_sz = 0;
            if (all || rel == 0) need_sz += f->cores.size() * proc_sz;
            if (all || rel == 7) need_sz += f->modules.size() * proc_sz;
            if (all || rel == 1 || rel == 6) need_sz += f->nodes.size() * proc_sz;
            if (all || rel == 2) need_sz += f->caches.size() * cache_sz;
            if (all || rel == 3 || rel == 5) need_sz += f->packages.size() * proc_sz;
            if (all || rel == 4) need_sz += group_sz;
            DWORD need = (DWORD)need_sz;
            if (!buf || in_len < need) {
                if (!tt_poke_copy(len, &need, sizeof need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
                tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
                return FALSE;
            }
            if (!tt_mem_writable(buf, need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        }
    }
    return get_lpi_ex_slow_ms(rel, buf, len, in_len);
}
/* the Linux CPU behind a logical processor index (-1: none) */
int tt_topo_cpu_id(int index) { const topo &t = get_topo(); return index >= 0 && index < t.n ? t.ids[index] : -1; }
static uint64_t g_cached_clk_tck = 0;
static pthread_once_t g_cached_clk_tck_once = PTHREAD_ONCE_INIT;
static __attribute__((noinline, cold)) uint64_t cached_clk_tck_slow(void)
{
    pthread_once(&g_cached_clk_tck_once, [] {
        long v = sysconf(_SC_CLK_TCK);
        __atomic_store_n(&g_cached_clk_tck, v > 0 ? (uint64_t)v : 100ull, __ATOMIC_RELEASE);
    });
    return __atomic_load_n(&g_cached_clk_tck, __ATOMIC_ACQUIRE);
}
static inline uint64_t cached_clk_tck(void)
{
    uint64_t hz = __atomic_load_n(&g_cached_clk_tck, __ATOMIC_ACQUIRE);
    return __builtin_expect(hz != 0, 1) ? hz : cached_clk_tck_slow();
}
void tt_cpu_times_with_ctxt(tt_cpu_time *out, int n, unsigned long long *ctxt_out)
{
    tt::KeepErrno ke;
    memset(out, 0, sizeof *out * (size_t)(n > 0 ? n : 0));
    if (ctxt_out) *ctxt_out = 0;
    alignas(8) static uint64_t stat_kept;
    int fd = tt_proc_kept_fd(&stat_kept, "/proc/stat");
    if (fd < 0) return;
    const topo &t = get_topo();
    uint64_t hz_ = cached_clk_tck();
    auto ft = [hz_](unsigned long long ticks) { return (uint64_t)ticks / hz_ * 10000000ull + (uint64_t)ticks % hz_ * 10000000ull / hz_; };
    char buf[4096];
    size_t have = 0;
    off_t off = 0;
    bool done = false;
    for (bool eof = false; !done && !eof; ) {
        ssize_t r = pread(fd, buf + have, sizeof buf - 2 - have, off);
        if (r < 0 && errno == EINTR) continue;
        if (r > 0) { have += (size_t)r; off += r; }
        else { if (!have) break; buf[have++] = '\n'; eof = true; }
        char *s = buf, *e;
        while (!done && (e = (char *)memchr(s, '\n', (size_t)(buf + have - s)))) {
            *e = '\0';
            /* user nice system idle iowait irq softirq steal (guest time is inside user/nice); old
               kernels lack the later fields */
            if (!strncmp(s, "cpu", 3)) {
                if (isdigit((unsigned char)s[3])) {   /* skip aggregate "cpu  ..." line */
                    int cpu; unsigned long long v[8] = {};
                    if (sscanf(s, "cpu%d %llu %llu %llu %llu %llu %llu %llu %llu", &cpu, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]) >= 5) {
                        for (int i = 0; i < n && i < t.n; i++) {
                            if (t.ids[(size_t)i] != cpu) continue;
                            tt_cpu_time &c = out[i];
                            c.idle = ft(v[3] + v[4]);
                            c.kernel = ft(v[2] + v[5] + v[6] + v[7]) + c.idle;
                            c.user = ft(v[0] + v[1]);
                            c.dpc = ft(v[6]); c.irq = ft(v[5]);
                            break;
                        }
                    }
                }
            } else if (!ctxt_out) {
                done = true;   /* the cpu lines come first; skip the long intr line when ctxt is not needed */
                break;
            } else if (!strncmp(s, "ctxt ", 5)) {
                *ctxt_out = strtoull(s + 5, NULL, 10);
                done = true;
                break;
            }
            s = e + 1;
        }
        if (done) break;
        have = (size_t)(buf + have - s);
        if (have >= sizeof buf - 2) {
            /* Skip rest of an overlong line (e.g. /proc/stat's intr line) without stopping the scan. */
            if (!ctxt_out && strncmp(s, "cpu", 3) != 0) break;
            have = 0;
            while (!eof) {
                ssize_t sr = pread(fd, buf, sizeof buf - 2, off);
                if (sr < 0 && errno == EINTR) continue;
                if (sr <= 0) { eof = true; break; }
                off += sr;
                if (char *nl = (char *)memchr(buf, '\n', (size_t)sr)) {
                    have = (size_t)(buf + sr - (nl + 1));
                    memmove(buf, nl + 1, have);
                    break;
                }
            }
            continue;
        }
        memmove(buf, s, have);
    }
}
void tt_cpu_times(tt_cpu_time *out, int n) { tt_cpu_times_with_ctxt(out, n, nullptr); }
/* GetProcessTimes/GetThreadTimes/GetSystemTimes: single 8-byte tt_poke_copy avoids RW->RO half-FILETIME clobber. */
static inline __attribute__((no_stack_protector)) bool put_ft(FILETIME *f, uint64_t v)
{
    FILETIME ft = { (DWORD)v, (DWORD)(v >> 32) };
    return tt_poke_copy(f, &ft, sizeof ft);
}
static bool put_ft4(FILETIME *c, uint64_t vc, FILETIME *e, uint64_t ve, FILETIME *k, uint64_t vk, FILETIME *u, uint64_t vu)
{
    if (!tt_mem_writable(c, sizeof *c) || !tt_mem_writable(e, sizeof *e) ||
        !tt_mem_writable(k, sizeof *k) || !tt_mem_writable(u, sizeof *u))
        return false;
    return put_ft(c, vc) && put_ft(e, ve) && put_ft(k, vk) && put_ft(u, vu);
}
/* the sum over the process' logical processors, counted as SystemProcessorPerformanceInformation counts
   them (bug: idle left out iowait and kernel irq/softirq/steal, so idle + kernel + user fell short of
   the elapsed CPU time and disagreed with NtQuerySystemInformation) */
static WINAPI BOOL tt_GetSystemTimes(FILETIME *idle, FILETIME *kern, FILETIME *user)
{
    if ((idle && !tt_mem_writable(idle, sizeof *idle)) ||
        (kern && !tt_mem_writable(kern, sizeof *kern)) ||
        (user && !tt_mem_writable(user, sizeof *user))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    int n = tt_ncpus();
    size_t cnt = (size_t)(n > 0 ? n : 1);
    tt_cpu_time stack_c[64];
    std::vector<tt_cpu_time> heap_c;
    tt_cpu_time *buf_c = stack_c;
    if (cnt > 64) {
        if (!tt::try_vec_grow(heap_c, cnt)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        heap_c.resize(cnt);
        buf_c = heap_c.data();
    }
    tt_cpu_times(buf_c, n);
    uint64_t I = 0, K = 0, U = 0;
    for (int i = 0; i < n; i++) { I += buf_c[i].idle; K += buf_c[i].kernel; U += buf_c[i].user; }
    if ((idle && !tt_mem_writable(idle, sizeof *idle)) ||
        (kern && !tt_mem_writable(kern, sizeof *kern)) ||
        (user && !tt_mem_writable(user, sizeof *user))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if ((idle && !put_ft(idle, I)) || (kern && !put_ft(kern, K)) || (user && !put_ft(user, U))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}
static uint64_t tv_100ns(const struct timeval &t) { return (uint64_t)t.tv_sec * 10000000ull + (uint64_t)t.tv_usec * 10; }
/* fields 14 (utime), 15 (stime), 22 (starttime) of a /proc stat file; false when the task is gone */
static bool proc_stat_times(const char *path, uint64_t *utime, uint64_t *stime, uint64_t *start)
{
    tt::KeepErrno ke;
    char buf[1024];
    int fd;
    do { fd = open(path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    ssize_t n;
    do { n = read(fd, buf, sizeof buf - 1); } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) return false;
    buf[n] = 0;
    const char *p = strrchr(buf, ')');   /* the command name may hold spaces */
    if (!p) return false;
    /* after ")": field 3 (state), 4 (ppid), ... 14 (utime), 15 (stime), ... 22 (starttime) */
    unsigned long long v[23] = {};
    p += 2;
    while (*p == ' ') p++;
    if (*p) p++;   /* the state letter */
    for (int f = 4; f <= 22; f++) {
        char *end;
        v[f] = strtoull(p, &end, 10);
        if (end == p) return false;
        p = end;
    }
    uint64_t hz = cached_clk_tck();
    *utime = v[14] * 10000000ull / hz; *stime = v[15] * 10000000ull / hz;
    *start = v[22] * 10000000ull / hz;
    return true;
}
/* a start time in ticks since boot as a FILETIME */
static uint64_t boot_to_filetime(uint64_t since_boot)
{
    return tt_boot_filetime_100ns() + since_boot;
}
static WINAPI BOOL tt_GetProcessTimes(HANDLE h, FILETIME *c, FILETIME *e, FILETIME *k, FILETIME *u)
{
    DWORD pid;
    tt::Ref proc_ref;
    bool is_self = (h == (HANDLE)(LONG_PTR)-1);
    if (is_self) pid = tt_self_pid();
    else {
        DWORD acc; proc_ref = tt_ref_rights(h, TT_OBJ_PROCESS, &acc);
        if (!proc_ref) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (acc && !(acc & 0x1400u /* PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION */)) {
            tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE;
        }
        is_self = tt_process_is_self(proc_ref.get());
        pid = is_self ? tt_self_pid() : (DWORD)proc_ref->u.process.pid;
    }
    if (!c || !e || !k || !u ||
        !tt_mem_writable(c, sizeof *c) || !tt_mem_writable(e, sizeof *e) ||
        !tt_mem_writable(k, sizeof *k) || !tt_mem_writable(u, sizeof *u)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    uint64_t cft = 0, eft = 0, ut = 0, kt = 0, start = 0;
    if (!is_self && proc_ref) {
        extern bool tt_spawn_get_times(tt_object *o, uint64_t *create_ft, uint64_t *exit_ft, uint64_t *kernel_100ns, uint64_t *user_100ns);
        extern void tt_spawn_note_times(const tt_object *o, uint64_t create_ft, uint64_t kernel_100ns, uint64_t user_100ns);
        if (tt_spawn_get_times(proc_ref.get(), &cft, &eft, &kt, &ut)) {
            if (!put_ft4(c, cft, e, eft, k, kt, u, ut)) {
                tt_set_last_error(ERROR_NOACCESS);
                return FALSE;
            }
            return TRUE;
        }
        char path[64]; snprintf(path, sizeof path, "/proc/%u/stat", pid);
        bool alive = proc_stat_times(path, &ut, &kt, &start);
        extern uint64_t tt_proclist_create_time_ft(DWORD pid);
        if (alive) {
            uint64_t live_cft = tt_proclist_create_time_ft(pid);
            if (!live_cft) live_cft = boot_to_filetime(start);
            cft = live_cft;
            tt_spawn_note_times(proc_ref.get(), cft, kt, ut);
        }
        if (!put_ft4(c, cft, e, 0, k, kt, u, ut)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    }
    { tt::KeepErrno ke; struct rusage r; if (!getrusage(RUSAGE_SELF, &r)) { ut = tv_100ns(r.ru_utime); kt = tv_100ns(r.ru_stime); } }
    extern uint64_t tt_proclist_create_time_ft(DWORD pid);
    if (!put_ft4(c, tt_proclist_create_time_ft(pid), e, 0, k, kt, u, ut)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}
/* taken as it ended (bug: its CPU times were 0, or those of a new thread with its id); 0: it runs, 1: ok, -1: fault */
static int ended_thread_times(tt_thread *t, FILETIME *c, FILETIME *e, FILETIME *k, FILETIME *u)
{
    if (!__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return 0;
    const tt_thread_end *end = tt_thread_end_of(t);
    uint64_t ut = end->user, kt = end->kernel, start;
    if (!end->cpu) { char path[80]; snprintf(path, sizeof path, "/proc/self/task/%d/stat", (int)t->tid); proc_stat_times(path, &ut, &kt, &start); }
    if (!put_ft4(c, t->create_time, e, end->exit_ft, k, kt, u, ut)) {
        tt_set_last_error(ERROR_NOACCESS);
        return -1;
    }
    return 1;
}
static WINAPI BOOL tt_GetThreadTimes(HANDLE h, FILETIME *c, FILETIME *e, FILETIME *k, FILETIME *u)
{
    if (!c || !e || !k || !u ||
        !tt_mem_writable(c, sizeof *c) || !tt_mem_writable(e, sizeof *e) ||
        !tt_mem_writable(k, sizeof *k) || !tt_mem_writable(u, sizeof *u)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    DWORD tid;
    bool self = h == (HANDLE)(LONG_PTR)-2;
    tt_thread *thr = self ? tt_current() : nullptr;
    if (self) tid = (DWORD)thr->tid;
    else {
        DWORD acc; tt::Ref o = tt_ref_rights(h, TT_OBJ_THREAD, &acc);
        if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (acc && !(acc & 0x840u /* THREAD_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        if (tt_thread_obj_remote(o.get())) {   /* a child's primary thread: its task in that process */
            extern void tt_rthread_times(tt_object *t, uint64_t ft[4]);   /* spawn.cpp */
            uint64_t ft[4];
            tt_rthread_times(o.get(), ft);
            if (!put_ft4(c, ft[0], e, ft[1], k, ft[2], u, ft[3])) {
                tt_set_last_error(ERROR_NOACCESS);
                return FALSE;
            }
            return TRUE;
        }
        thr = o->u.thread.t;
        if (int er = ended_thread_times(thr, c, e, k, u)) return er > 0;
        tid = (DWORD)__atomic_load_n(&thr->tid, __ATOMIC_ACQUIRE);
        self = thr == tt_current();
    }
    uint64_t ut = 0, kt = 0, start = 0;
    bool alive = false;
    if (tid && !(self && thr && thr->create_time)) { char path[80]; snprintf(path, sizeof path, "/proc/self/task/%u/stat", tid); alive = proc_stat_times(path, &ut, &kt, &start); }
    if (tid && !alive && !self) { if (int er = ended_thread_times(thr, c, e, k, u)) return er > 0; }   /* (it ended just now) */
    if (!tid) {   /* created, not running yet: created now */
        struct timespec b; clock_gettime(CLOCK_BOOTTIME, &b);
        start = (uint64_t)b.tv_sec * 10000000ull + (uint64_t)b.tv_nsec / 100; alive = true;
    }
    if (self) { tt::KeepErrno ke; struct rusage r; if (!getrusage(RUSAGE_THREAD, &r)) { ut = tv_100ns(r.ru_utime); kt = tv_100ns(r.ru_stime); } }
    uint64_t cft = (thr && thr->create_time) ? thr->create_time : (alive ? boot_to_filetime(start) : 0);
    if (!put_ft4(c, cft, e, 0, k, kt, u, ut)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}
typedef struct { ULONGLONG ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount; } IO_COUNTERS;
/* /proc/<pid>/io: read/write system calls and bytes (rchar/wchar count every read and write, as
 * Windows' counters do, not only the ones that reached the disk) */
static __attribute__((noinline)) BOOL get_proc_io_via_nt(void *fn, HANDLE h, IO_COUNTERS *io)
{
    NTSTATUS st = tt_hooked_nt(fn, h, 2 /* ProcessIoCounters */, io, (ULONG)sizeof(IO_COUNTERS), (ULONG *)NULL);
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetProcessIoCounters(HANDLE h, IO_COUNTERS *io)
{
    static void *s_qip;
    if (void *fn = tt_ntdll_hooked(&s_qip, "NtQueryInformationProcess")) return get_proc_io_via_nt(fn, h, io);
    DWORD pid;
    tt::Ref proc_ref;
    bool is_self = (h == (HANDLE)(LONG_PTR)-1);
    if (is_self) pid = tt_self_pid();
    else {
        DWORD acc = 0;
        proc_ref = tt_ref_rights(h, TT_OBJ_PROCESS, &acc);
        if (!proc_ref) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (!tt_rights_any(acc, 0x1400u /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        is_self = tt_process_is_self(proc_ref.get());
        pid = is_self ? tt_self_pid() : (DWORD)proc_ref->u.process.pid;
    }
    if (!io || !tt_mem_writable(io, sizeof *io)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    extern bool tt_spawn_obj_ended(tt_object *o);
    IO_COUNTERS tmp = {};
    if (!is_self && tt_spawn_obj_ended(proc_ref.get())) {
        if (!tt_poke_copy(io, &tmp, sizeof tmp)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    static constexpr std::string_view io_names[] = { "rchar:", "wchar:", "syscr:", "syscw:" };
    long long vals[4];
    bool opened = false;
    {
        tt::KeepErrno ke;
        int fd;
        bool close_fd = false;
        if (is_self) {
            alignas(8) static uint64_t self_io_kept;
            fd = tt_proc_kept_fd(&self_io_kept, "/proc/self/io");
        } else {
            char p[48]; snprintf(p, sizeof p, "/proc/%u/io", (unsigned)pid);
            do { fd = open(p, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
            close_fd = fd >= 0;
        }
        if (fd >= 0) {
            opened = true;
            tt_proc_numbers(fd, io_names, 4, vals);
            if (close_fd) close(fd);
            if (vals[0] >= 0) tmp.ReadTransferCount = (ULONGLONG)vals[0];
            if (vals[1] >= 0) tmp.WriteTransferCount = (ULONGLONG)vals[1];
            if (vals[2] >= 0) tmp.ReadOperationCount = (ULONGLONG)vals[2];
            if (vals[3] >= 0) tmp.WriteOperationCount = (ULONGLONG)vals[3];
        }
    }
    if (!opened) {
        if (!is_self && tt_spawn_obj_ended(proc_ref.get())) {
            if (!tt_poke_copy(io, &tmp, sizeof tmp)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
            return TRUE;
        }
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if (!tt_poke_copy(io, &tmp, sizeof tmp)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
/* FIRMWARE_TYPE: FirmwareTypeBios 1, FirmwareTypeUefi 2 */
static WINAPI TT_NOSP BOOL tt_GetFirmwareType(DWORD *type)
{
    if (!type) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD v = tt_efi_is_uefi() ? 2u : 1u;
    if (!tt_poke_copy(type, &v, sizeof v)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
/* QueryIdleProcessorCycleTime(Ex): each logical processor's idle time (/proc/stat idle + iowait, as
 * SystemProcessorPerformanceInformation counts it) in cycles of the reported clock (~MHz). The length is in bytes:
 * 0 (or no buffer) asks for the size; a buffer too small fails with ERROR_INSUFFICIENT_BUFFER and the size. One
 * processor group: group 0 only. */
static BOOL idle_cycles(ULONG *len, ULONG64 *times)
{
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(len, sizeof *len)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    ULONG cur_len = 0;
    if (!tt_peek_copy(&cur_len, len, sizeof cur_len)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    int n = tt_ncpus();
    ULONG need = (ULONG)n * 8;
    if (!cur_len) {
        if (!tt_poke_copy(len, &need, sizeof need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    if (!times) return TRUE;
    if (cur_len < need) {
        if (!tt_poke_copy(len, &need, sizeof need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(times, need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::vector<tt_cpu_time> c;
    std::vector<uint64_t> out;
    if (!tt::try_vec_grow(c, (size_t)n) || !tt::try_vec_grow(out, (size_t)n)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    c.resize((size_t)n);
    out.resize((size_t)n);
    tt_cpu_times(c.data(), n);
    uint64_t mhz = tt_fp::cpu_mhz(); if (!mhz) mhz = 1000;
    for (int i = 0; i < n; i++) {
        uint64_t idle = c[(size_t)i].idle;   /* 100 ns units: cycles = idle * MHz / 10 */
        out[(size_t)i] = idle / 10 * mhz + idle % 10 * mhz / 10;
    }
    if (!tt_mem_writable(times, need) || !tt_mem_writable(len, sizeof *len) ||
        !tt_poke_copy(times, out.data(), need) || !tt_poke_copy(len, &need, sizeof need)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_QueryIdleProcessorCycleTime(ULONG *len, ULONG64 *times) { return idle_cycles(len, times); }
static WINAPI BOOL tt_QueryIdleProcessorCycleTimeEx(USHORT group, ULONG *len, ULONG64 *times)
{
    if (group) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return idle_cycles(len, times);
}
/* the thread's previous EXECUTION_STATE (NtSetThreadExecutionState keeps it); 0 and ERROR_INVALID_PARAMETER for bad flags */
static WINAPI TT_NOSP DWORD tt_SetThreadExecutionState(DWORD s)
{
    typedef LONG (WINAPI *set_t)(ULONG, ULONG *);
    static void *slot;
    tt::GuestScratch<ULONG> prev;
    if (!prev) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    *prev.get() = 0;
    if (((set_t)tt_cached_builtin(&slot, "ntdll", "NtSetThreadExecutionState"))(s, prev.get())) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return *prev.get();
}

TT_NT_BRIDGE(GetProcessIoCounters)
TT_EXPORTS("kernel32", k32misc_sysinfo, TT_X(QueryIdleProcessorCycleTime), TT_X(QueryIdleProcessorCycleTimeEx), TT_X(GetSystemInfo), TT_X(GetNativeSystemInfo), TT_X(GetSystemTimeAdjustment),
    TT_X(IsProcessorFeaturePresent), TT_X(GetVersionExA), TT_X(GetVersionExW), TT_X(RtlGetVersion), TT_X(GetVersion), TT_X(VerifyVersionInfoW),
    TT_X(RtlVerifyVersionInfo), TT_X(VerSetConditionMask), TT_X(RtlGetNtVersionNumbers), TT_X(RtlGetDeviceFamilyInfoEnum), TT_X(GetComputerNameA),
    TT_X(GetComputerNameW), TT_X(GetComputerNameExW), TT_X(GetUserNameA), TT_X(GetUserNameW), TT_X(GetLogicalProcessorInformation),
    TT_X(GetLogicalProcessorInformationEx), TT_X(GetSystemTimes), TT_X(GetProcessTimes), TT_X(GetThreadTimes), TT_X(SetThreadExecutionState),
    TT_XNT(GetProcessIoCounters), TT_X(GetFirmwareType))
