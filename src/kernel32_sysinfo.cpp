/* kernel32_sysinfo.cpp: system information, versions, computer and user names, processor topology (split from kernel32.cpp) */
#include "kernel32_internal.h"
#include "util/filetime.h"
#include "util/clock_sync.h"
#include "util/endian.h"
#include "util/secureboot.h"
#include "nt_hook_call.h"
#include <limits.h>
#include <sys/auxv.h>
#include <unordered_map>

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
        tt::ScopedLock l(cached_sysinfo_lock);
        if (!__atomic_load_n(&cached_sysinfo_ready[idx], __ATOMIC_ACQUIRE)) {
            system_info(&cached_sysinfo[idx], native);
            __atomic_store_n(&cached_sysinfo_ready[idx], 1u, __ATOMIC_RELEASE);
        }
        tmp = cached_sysinfo[idx];
    }
    *si = tmp;
}
static WINAPI __attribute__((no_stack_protector)) void tt_GetSystemInfo(SYSTEM_INFO *si)
{
    if (__builtin_expect(!si, 0)) return;
    if (__builtin_expect(__atomic_load_n(&cached_sysinfo_ready[0], __ATOMIC_ACQUIRE) != 0, 1)) {
        *si = cached_sysinfo[0];
        return;
    }
    system_info_init_ms(si, false);
}
static WINAPI __attribute__((no_stack_protector)) void tt_GetNativeSystemInfo(SYSTEM_INFO *si)
{
    if (__builtin_expect(!si, 0)) return;
    if (__builtin_expect(__atomic_load_n(&cached_sysinfo_ready[1], __ATOMIC_ACQUIRE) != 0, 1)) {
        *si = cached_sysinfo[1];
        return;
    }
    system_info_init_ms(si, true);
}
/* the clock advances 15.625 ms per tick by default, reflecting any SetSystemTimeAdjustment update */
static WINAPI BOOL tt_GetSystemTimeAdjustment(DWORD *adj, DWORD *incr, BOOL *disabled)
{
    extern void tt_get_system_time_adjustment_state(DWORD *adj, BOOL *disabled);
    DWORD cur_adj = 156250;
    BOOL cur_dis = TRUE;
    tt_get_system_time_adjustment_state(&cur_adj, &cur_dis);
    if (adj) *adj = cur_adj;
    if (incr) *incr = 156250;
    if (disabled) *disabled = cur_dis;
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
    extern bool tt_kuser_page(void);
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
extern uint8_t *tt_current_peb(void);
static uint8_t *live_peb(void)
{
    uint8_t *peb = tt_current_peb();
    return (peb && tt_mem_readable(peb + PEB_OSMajorVersion, 16)) ? peb : nullptr;
}
static WORD live_suite_mask(void)
{
    extern bool tt_kuser_page(void);
    uint32_t v = 0x100u /* VER_SUITE_SINGLEUSERTS */;
    if (tt_kuser_page() && tt_peek_u32((const void *)(uintptr_t)0x7FFE02D0u, &v)) return (WORD)v;
    return 0x100u;
}
static BYTE live_product_type(void)
{
    extern bool tt_kuser_page(void);
    uint8_t valid = 0;
    uint32_t pt = 1;
    if (tt_kuser_page() && tt_peek_u8((const void *)(uintptr_t)0x7FFE0268u, &valid) && valid &&
        tt_peek_u32((const void *)(uintptr_t)0x7FFE0264u, &pt))
        return (BYTE)pt;
    return 1; /* VER_NT_WORKSTATION */
}
/* the version into the OSVERSIONINFO(EX) of `sz` bytes (base: the non-Ex size): the Ex part only when there is room
 * for it, nothing past the structure (bug: memset of dwOSVersionInfoSize bytes, whatever the caller put there).
 * GetVersionEx reads live PEB OS version fields (Win11 parity); RtlGetVersion reads the real OS constants. */
template <class V> static void fill_version(V *v, DWORD sz, DWORD base, bool from_peb)
{
    memset(v, 0, sz >= sizeof *v ? sizeof *v : base);
    v->dwOSVersionInfoSize = sz;
    uint8_t *peb = from_peb ? live_peb() : nullptr;
    if (peb) {
        v->dwMajorVersion = *(volatile ULONG *)(peb + PEB_OSMajorVersion);
        v->dwMinorVersion = *(volatile ULONG *)(peb + PEB_OSMinorVersion);
        v->dwBuildNumber  = *(volatile USHORT *)(peb + PEB_OSBuildNumber);
        v->dwPlatformId   = *(volatile ULONG *)(peb + PEB_OSPlatformId);
        if (sz >= sizeof *v) {
            USHORT csd = *(volatile USHORT *)(peb + PEB_OSBuildNumber + 2 /* PEB.OSCSDVersion */);
            v->wSP[0] = (WORD)(csd >> 8);
            v->wSP[1] = (WORD)(csd & 0xFFu);
            v->wSuiteMask = live_suite_mask();
            v->wProductType = live_product_type();
        }
    } else {
        v->dwMajorVersion = TT_WIN_MAJOR; v->dwMinorVersion = TT_WIN_MINOR; v->dwBuildNumber = TT_WIN_BUILD; v->dwPlatformId = 2;
        if (sz >= sizeof *v) { v->wSuiteMask = live_suite_mask(); v->wProductType = live_product_type(); }
    }
}
/* GetVersionEx: only the two sizes of the structure, else ERROR_INSUFFICIENT_BUFFER, as Windows */
static WINAPI BOOL tt_GetVersionExA(OSVERSIONINFOEXA *v)
{
    if (!v) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD sz = 0;
    if (!tt_peek_u32(&v->dwOSVersionInfoSize, &sz)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD base = offsetof(OSVERSIONINFOEXA, wSP);
    if (sz != base && sz != sizeof *v) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(v, sz)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    fill_version(v, sz, base, true);
    return TRUE;
}
static WINAPI BOOL tt_GetVersionExW(OSVERSIONINFOEXW *v)
{
    if (!v) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD sz = 0;
    if (!tt_peek_u32(&v->dwOSVersionInfoSize, &sz)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD base = offsetof(OSVERSIONINFOEXW, wSP);
    if (sz != base && sz != sizeof *v) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(v, sz)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    fill_version(v, sz, base, true);
    return TRUE;
}
/* RtlGetVersion: always succeeds and fills the base structure, whatever the size says (as Wine; programs pass a zeroed
 * RTL_OSVERSIONINFOW without its size and ignore the status); the Ex fields only for exactly the Ex size (as
 * Windows/ReactOS), never anything past the Ex structure. The size field keeps what the caller wrote. */
static WINAPI NTSTATUS tt_RtlGetVersion(OSVERSIONINFOEXW *v)
{
    if (!v) return (NTSTATUS)0xC000000D;
    DWORD sz = 0;
    if (!tt_peek_u32(&v->dwOSVersionInfoSize, &sz)) return (NTSTATUS)0xC0000005;
    DWORD base = offsetof(OSVERSIONINFOEXW, wSP);
    DWORD fill_sz = sz == sizeof *v ? sz : base;
    if (!tt_mem_writable(v, fill_sz)) return (NTSTATUS)0xC0000005;
    fill_version(v, fill_sz, base, false);
    v->dwOSVersionInfoSize = sz;
    return 0;
}
static WINAPI DWORD tt_GetVersion(void)
{
    uint8_t *peb = live_peb();
    DWORD maj = peb ? *(volatile ULONG *)(peb + PEB_OSMajorVersion) : (DWORD)TT_WIN_MAJOR;
    DWORD min = peb ? *(volatile ULONG *)(peb + PEB_OSMinorVersion) : (DWORD)TT_WIN_MINOR;
    DWORD bld = peb ? *(volatile USHORT *)(peb + PEB_OSBuildNumber) : (DWORD)TT_WIN_BUILD;
    DWORD plat = peb ? *(volatile ULONG *)(peb + PEB_OSPlatformId) : 2u;
    DWORD r = (bld << 16) | ((min & 0xFFu) << 8) | (maj & 0xFFu);
    if (plat != 2u) r |= 0x80000000u;
    return r;
}
/* VerSetConditionMask: three bits of condition per VER_* type bit, in bit order; Windows 10+ also sets bit 63 on
 * every mask it changes (VerifyVersionInfo reads only the condition bits) */
static WINAPI ULONGLONG tt_VerSetConditionMask(ULONGLONG m, DWORD types, BYTE cond)
{
    if (!types || !(cond & 7)) return m;
    for (int i = 0; i < 8; i++) if (types >> i & 1) { m &= ~(7ull << (3 * i)); m |= (ULONGLONG)(cond & 7) << (3 * i); }
    return m | 1ull << 63;
}
/* VerifyVersionInfo against what Titania reports: Windows 10.0.19045, no service pack, workstation.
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
static NTSTATUS verify_version(const OSVERSIONINFOEXW_ *v, DWORD types, ULONGLONG mask)
{
    if (!v || !types || !mask) return (NTSTATUS)0xC000000D;
    if (!tt_mem_readable(v, sizeof *v)) return (NTSTATUS)0xC0000005;
    OSVERSIONINFOEXW_ lv = {};
    memcpy(&lv, v, sizeof lv);
    auto cond = [&](int bit) { return (int)(mask >> (3 * bit) & 7); };
    uint8_t *peb = live_peb();
    const uint64_t have_major = peb ? *(volatile ULONG *)(peb + PEB_OSMajorVersion) : (uint64_t)TT_WIN_MAJOR;
    const uint64_t have_minor = peb ? *(volatile ULONG *)(peb + PEB_OSMinorVersion) : (uint64_t)TT_WIN_MINOR;
    const uint64_t have_build = peb ? *(volatile USHORT *)(peb + PEB_OSBuildNumber) : (uint64_t)TT_WIN_BUILD;
    const uint64_t have_platform = peb ? *(volatile ULONG *)(peb + PEB_OSPlatformId) : 2u;
    const USHORT have_csd = peb ? *(volatile USHORT *)(peb + PEB_OSBuildNumber + 2 /* PEB.OSCSDVersion */) : 0u;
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
    if (types & 0x40) {   /* suite: VER_AND = all named bits present, VER_OR = any (none named: passes); others invalid */
        const WORD have_suite = live_suite_mask();
        int c = cond(6);
        if (c != 6 && c != 7) return (NTSTATUS)0xC000000D;
        ok &= c == 7 ? (!lv.suite || (have_suite & lv.suite) != 0) : (have_suite & lv.suite) == lv.suite;
    }
    return ok ? 0 : (NTSTATUS)0xC0000059;
}
static WINAPI BOOL tt_VerifyVersionInfoW(OSVERSIONINFOEXW_ *v, DWORD types, ULONGLONG mask)
{
    if (v && types && !mask) { tt_set_last_error(1150 /* ERROR_OLD_WIN_VERSION */); return FALSE; }
    NTSTATUS st = verify_version(v, types, mask);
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
static WINAPI NTSTATUS tt_RtlVerifyVersionInfo(OSVERSIONINFOEXW_ *v, DWORD types, ULONGLONG mask) { return verify_version(v, types, mask); }
static WINAPI void tt_RtlGetNtVersionNumbers(DWORD *maj, DWORD *min, DWORD *build) { if (maj) *maj = TT_WIN_MAJOR; if (min) *min = TT_WIN_MINOR; if (build) *build = 0xF0000000 | TT_WIN_BUILD; }
/* RtlGetDeviceFamilyInfoEnum: the version as four 16-bit parts (10.0.19045.3803: the build and UBR of the registry's
 * CurrentVersion key), the family DEVICEFAMILYINFOENUM_DESKTOP and the device form DEVICEFAMILYDEVICEFORM_UNKNOWN (a PC
 * whose firmware names no form). NULL outputs are skipped, as on Windows. Chromium's setup and base::win::OSInfo
 * check the family and crash on a missing export. */
static WINAPI void tt_RtlGetDeviceFamilyInfoEnum(ULONGLONG *uap, DWORD *family, DWORD *form)
{
    if (uap) *uap = (ULONGLONG)TT_WIN_MAJOR << 48 | (ULONGLONG)TT_WIN_MINOR << 32 | (ULONGLONG)TT_WIN_BUILD << 16 | TT_WIN_UBR;
    if (family) *family = 3;   /* DEVICEFAMILYINFOENUM_DESKTOP */
    if (form) *form = 0;       /* DEVICEFAMILYDEVICEFORM_UNKNOWN */
}

/* The computer name: the prefix's (HKLM\System\CurrentControlSet\Control\ComputerName\ComputerName, seeded once from
 * the host name, src/fingerprint.cpp), the same in WMI, LookupAccountSid and GetUserNameEx (bug: "TITANIA" here and
 * the live host name there). A workgroup machine: the DNS domain is empty.
 * Too small a buffer: the size with the terminator, ERROR_MORE_DATA (GetComputerNameA/W: ERROR_BUFFER_OVERFLOW). */
static BOOL computer_name_ex(int type, LPWSTR b, DWORD *n)
{
    if (type < 0 || type > 7 /* ComputerNamePhysicalDnsFullyQualified */ || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* NetBIOS forms (0, 4): the computer name; DNS host name and fully qualified forms (1, 3, 5, 7): the DNS host
     * name (Tcpip\Parameters Hostname, seeded once; was the NetBIOS name); DNS domain forms (2, 6): none */
    std::string name = (type == 2 || type == 6) ? std::string() : (type == 0 || type == 4) ? tt_fp::computer_name() : tt_fp::dns_host_name();
    DWORD len = (DWORD)name.size();
    if (!b || *n < len + 1) { *n = len + 1; tt_set_last_error(234 /* ERROR_MORE_DATA */); return FALSE; }
    for (DWORD i = 0; i < len; i++) b[i] = (WCHAR)(unsigned char)name[i];
    b[len] = 0; *n = len;
    return TRUE;
}
static __attribute__((noinline)) BOOL computer_name_a(LPSTR b, DWORD *n)
{
    WCHAR w[64]; DWORD wn = 64;
    if (!computer_name_ex(0, w, &wn)) return FALSE;   /* the name is ASCII */
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!b || *n < wn + 1) { *n = wn + 1; tt_set_last_error(111 /* ERROR_BUFFER_OVERFLOW */); return FALSE; }
    for (DWORD i = 0; i <= wn; i++) b[i] = (char)w[i];
    *n = wn;
    return TRUE;
}
static WINAPI BOOL tt_GetComputerNameA(LPSTR b, DWORD *n) { return computer_name_a(b, n); }
static WINAPI BOOL tt_GetComputerNameW(LPWSTR b, DWORD *n)
{
    if (computer_name_ex(0, b, n)) return TRUE;
    if (tt_get_last_error() == 234) tt_set_last_error(111 /* ERROR_BUFFER_OVERFLOW */);
    return FALSE;
}
static WINAPI BOOL tt_GetComputerNameExW(int t, LPWSTR b, DWORD *n)
{
    DWORD cap = (n && tt_mem_readable(n, sizeof(DWORD))) ? *n : 0;
    if (computer_name_ex(t, b, n)) return TRUE;
    if (b && cap >= 1 && tt_get_last_error() == 234 && tt_mem_writable(b, sizeof(WCHAR))) b[0] = 0;
    return FALSE;
}
extern std::string tt_effective_user_name(void);
static WINAPI BOOL tt_GetUserNameA(LPSTR b, DWORD *n)
{
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string eff = tt_effective_user_name();
    tt::UA u(eff.c_str());   /* the ANSI code page */
    DWORD l = (DWORD)strlen(u) + 1;
    if (*n < l) { *n = l; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(b, u.c_str(), l); *n = l; return TRUE;
}
static WINAPI BOOL tt_GetUserNameW(LPWSTR b, DWORD *n)
{
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string eff = tt_effective_user_name();
    WCHAR *w = tt_u2w(eff.c_str(), -1); DWORD l = (DWORD)tt_wcslen(w) + 1;
    if (*n < l) { *n = l; free(w); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!b) { free(w); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(b, w, l * 2); *n = l; free(w); return TRUE;
}
/* ------------------------------------------------------------------ processor topology
 * From /sys/devices/system/cpu (cores, packages, caches) and /sys/devices/system/node (NUMA).
 * Online CPUs are numbered 0..n-1 in group 0 (at most one KAFFINITY's worth of bits). Thread pools
 * and schedulers (ConcRT, the Windows thread pool users, engines' job systems) build their worker
 * layout from these records, so the relation filter and the record layouts matter. */
namespace {
struct topo_cache { int level, type; DWORD size, line, ways; uint64_t mask; };
struct topo { int n = 0; std::vector<int> ids; std::vector<uint64_t> cores, modules, packages, nodes; std::vector<bool> smt; std::vector<BYTE> eff;
              std::vector<topo_cache> caches; topo *full = nullptr; };   /* ids: Linux CPU of each index; eff: EfficiencyClass per core;
                                                                       modules: cores sharing an L2 cluster (RelationProcessorModule);
                                                                       full: the same CPUs with cores, caches, packages and nodes */
}
static int read_int_file(const char *path, int def)
{
    FILE *f = fopen(path, "re"); if (!f) return def;
    int v = def; if (fscanf(f, "%d", &v) != 1) v = def;
    fclose(f); return v;
}
static bool read_str_file(const char *path, char *out, size_t n)
{
    FILE *f = fopen(path, "re"); if (!f) return false;
    bool ok = fgets(out, (int)n, f) != NULL;
    fclose(f);
    if (ok) { size_t l = strlen(out); while (l && (out[l - 1] == '\n' || out[l - 1] == ' ')) out[--l] = 0; }
    return ok;
}
/* "0-3,8,10-11" -> ids */
static std::vector<int> parse_cpulist(const char *s)
{
    std::vector<int> r;
    while (*s) {
        char *e; long a = strtol(s, &e, 10); if (e == s) break;
        long z = a; s = e;
        if (*s == '-') { z = strtol(s + 1, &e, 10); s = e; }
        for (long i = a; i <= z && i - a < 4096; i++) r.push_back((int)i);
        if (*s == ',') s++; else if (*s) s++;
    }
    return r;
}
/* the process' affinity when it started (after PROTON_CPU_TOPOLOGY): what a thread without a Windows
 * affinity runs on, all of it (also CPUs past the 64 (32-bit: 32) a Windows processor group shows) */
static cpu_set_t startup_aff;
static int startup_aff_ok;
static topo *topo_cur;
static topo *topo_build(void);
static topo *topo_detail(const std::vector<int> &ids);
void tt_affinity_snapshot(void)   /* main(), single-threaded, once the process affinity is final */
{
    if (sched_getaffinity(0, sizeof startup_aff, &startup_aff) || !CPU_COUNT(&startup_aff)) return;
    __atomic_store_n(&startup_aff_ok, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&topo_cur, topo_build(), __ATOMIC_RELEASE);   /* a topology from before (environment setup) is left alone */
}
const cpu_set_t *tt_startup_affinity(void) { return __atomic_load_n(&startup_aff_ok, __ATOMIC_ACQUIRE) ? &startup_aff : nullptr; }
static const topo &get_topo(void)
{
    if (topo *t = __atomic_load_n(&topo_cur, __ATOMIC_ACQUIRE)) return *t;
    topo *nt = topo_build(), *expected = NULL;
    if (!__atomic_compare_exchange_n(&topo_cur, &expected, nt, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { delete nt; return *expected; }
    return *nt;
}
static int topo_count(void) { return get_topo().n; }
static const topo &get_topo_full(void)
{
    topo &t = const_cast<topo &>(get_topo());
    if (topo *f = __atomic_load_n(&t.full, __ATOMIC_ACQUIRE)) return *f;
    topo *nf = topo_detail(t.ids), *expected = NULL;
    if (!__atomic_compare_exchange_n(&t.full, &expected, nf, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { delete nf; return *expected; }
    return *nf;
}
/* a NUMA node the *Numa allocation and mapping calls take: one GetLogicalProcessorInformation(Ex) reports (sysfs), or
 * NUMA_NO_PREFERRED_NODE. shortcut: the GetNuma* queries still model one node; give them sysfs' nodes when a game needs it */
bool tt_numa_node_ok(DWORD node) { return node == 0xFFFFFFFF || node < get_topo_full().nodes.size(); }
static topo *topo_build(void)
{
    topo *nt = new topo();
    char buf[1024];
    std::vector<int> ids;
    if (read_str_file("/sys/devices/system/cpu/online", buf, sizeof buf)) ids = parse_cpulist(buf);
    if (ids.empty()) for (int i = 0; i < get_nprocs(); i++) ids.push_back(i);
    {
        cpu_set_t aff; const cpu_set_t *a = tt_startup_affinity();
        if (!a && !sched_getaffinity(0, sizeof aff, &aff)) a = &aff;
        if (a) { std::vector<int> k; for (int c : ids) if (c < CPU_SETSIZE && CPU_ISSET(c, a)) k.push_back(c); if (!k.empty()) ids.swap(k); }
    }
    if (ids.size() > 8 * sizeof(ULONG_PTR)) ids.resize(8 * sizeof(ULONG_PTR));
    nt->n = (int)ids.size();
    nt->ids = ids;
    return nt;
}
/* The cores, caches, packages and NUMA nodes of a topology's CPUs, from sysfs (some 1000 files on a 16-thread CPU): built
 * on the first call that reports them (GetLogicalProcessorInformation(Ex)), not at process start. Bug: every process
 * read them twice in main(), about 3000 system calls on its original thread before the program ran (each one a stop
 * when that thread is traced, as the 32-bit EOS Easy Anti-Cheat bootstrapper traces BattleBit Remastered's game) */
static topo *topo_detail(const std::vector<int> &ids)
{
    topo *nt = new topo();
    char buf[1024];
    nt->n = (int)ids.size();
    nt->ids = ids;
    std::vector<long> cap;   /* cpu_capacity (hybrid CPUs: bigger is faster), -1 if unknown */
    auto bit = [](int i) { return (uint64_t)1 << i; };
    auto index_of = [&](int cpu) { for (size_t i = 0; i < ids.size(); i++) if (ids[i] == cpu) return (int)i; return -1; };
    auto mask_of_list = [&](const char *list) { uint64_t m = 0; for (int c : parse_cpulist(list)) { int i = index_of(c); if (i >= 0) m |= bit(i); } return m; };
    std::vector<std::pair<long, uint64_t>> core_keys, pkg_keys;   /* key -> mask */
    for (int i = 0; i < nt->n; i++) {
        char p[160];
        snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/topology/physical_package_id", ids[i]);
        long pkg = read_int_file(p, 0);
        snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/cpu_capacity", ids[i]);
        cap.push_back(read_int_file(p, -1));
        snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/topology/core_id", ids[i]);
        long core = read_int_file(p, i) + pkg * 65536;
        bool found = false;
        for (auto &k : core_keys) if (k.first == core) { k.second |= bit(i); found = true; }
        if (!found) core_keys.push_back({ core, bit(i) });
        found = false;
        for (auto &k : pkg_keys) if (k.first == pkg) { k.second |= bit(i); found = true; }
        if (!found) pkg_keys.push_back({ pkg, bit(i) });
        snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/topology/cluster_cpus_list", ids[i]);
        if (read_str_file(p, buf, sizeof buf)) {   /* Linux 5.16+; else each core is its own module (below) */
            uint64_t m = mask_of_list(buf) | bit(i);
            bool dup = false;
            for (uint64_t x : nt->modules) dup |= x == m;
            if (!dup) nt->modules.push_back(m);
        }
        for (int c = 0; c < 8; c++) {
            char base[160], v[64];
            snprintf(base, sizeof base, "/sys/devices/system/cpu/cpu%d/cache/index%d/", ids[i], c);
            std::string b(base);
            if (!read_str_file((b + "level").c_str(), v, sizeof v)) break;
            topo_cache tc = {};
            tc.level = atoi(v);
            tc.type = read_str_file((b + "type").c_str(), v, sizeof v) ? (!strcmp(v, "Data") ? 2 : !strcmp(v, "Instruction") ? 1 : 0) : 0;
            if (read_str_file((b + "size").c_str(), v, sizeof v)) { tc.size = (DWORD)atoi(v); if (strchr(v, 'K')) tc.size *= 1024; else if (strchr(v, 'M')) tc.size *= 1024 * 1024; }
            tc.line = (DWORD)read_int_file((b + "coherency_line_size").c_str(), 64);
            tc.ways = (DWORD)read_int_file((b + "ways_of_associativity").c_str(), 8);
            char list[1024];
            tc.mask = read_str_file((b + "shared_cpu_list").c_str(), list, sizeof list) ? mask_of_list(list) : bit(i);
            bool dup = false;
            for (auto &x : nt->caches) if (x.level == tc.level && x.type == tc.type && x.mask == tc.mask) dup = true;
            if (!dup) nt->caches.push_back(tc);
        }
    }
    /* EfficiencyClass: the rank of the core's capacity among the distinct capacities (0: slowest).
     * ARM/RISC-V exposes cpu_capacity; x86 Intel hybrid exposes /sys/devices/cpu_core/cpus (P-cores)
     * and /sys/devices/cpu_atom/cpus (E-cores); fallback to cpufreq/cpuinfo_max_freq when a >=20%
     * hybrid spread exists (avoiding false splits on homogeneous favored-core boost bins). */
    bool has_cap = false;
    for (long c : cap) if (c >= 0) { has_cap = true; break; }
    if (!has_cap) {
        char core_buf[1024], atom_buf[1024];
        bool has_core = read_str_file("/sys/devices/cpu_core/cpus", core_buf, sizeof core_buf);
        bool has_atom = read_str_file("/sys/devices/cpu_atom/cpus", atom_buf, sizeof atom_buf);
        if (has_core && has_atom) {
            uint64_t cm = mask_of_list(core_buf), am = mask_of_list(atom_buf);
            for (int i = 0; i < nt->n; i++) {
                if (cm & bit(i)) cap[i] = 2;
                else if (am & bit(i)) cap[i] = 1;
            }
            has_cap = true;
        }
    }
    if (!has_cap) {
        std::vector<long> freq(nt->n, -1);
        long fmin = LONG_MAX, fmax = 0;
        for (int i = 0; i < nt->n; i++) {
            char p[160];
            snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", ids[i]);
            long f = read_int_file(p, -1);
            freq[i] = f;
            if (f > 0) {
                if (f < fmin) fmin = f;
                if (f > fmax) fmax = f;
            }
        }
        if (fmax > 0 && fmin < LONG_MAX && (int64_t)fmax * 5 >= (int64_t)fmin * 6) {
            long mid = fmin + (fmax - fmin) / 2;
            for (int i = 0; i < nt->n; i++)
                if (freq[i] > 0) cap[i] = (freq[i] >= mid) ? 2 : 1;
        }
    }
    std::vector<long> caps;
    for (long c : cap) if (c >= 0) { bool dup = false; for (long x : caps) dup |= x == c; if (!dup) caps.push_back(c); }
    for (auto &k : core_keys) {
        nt->cores.push_back(k.second); nt->smt.push_back(__builtin_popcountll(k.second) > 1);
        long c = cap[__builtin_ctzll(k.second)]; BYTE rank = 0;
        if (c >= 0) for (long x : caps) rank += x < c;
        nt->eff.push_back(rank);
    }
    for (auto &k : pkg_keys) nt->packages.push_back(k.second);
    if (nt->modules.empty()) nt->modules = nt->cores;
    for (int nn = 0; nn < 64; nn++) {
        char p[96]; snprintf(p, sizeof p, "/sys/devices/system/node/node%d/cpulist", nn);
        if (!read_str_file(p, buf, sizeof buf)) continue;
        while ((int)nt->nodes.size() < nn) nt->nodes.push_back(0);
        nt->nodes.push_back(mask_of_list(buf));
    }
    uint64_t all = nt->n >= 64 ? ~0ull : bit(nt->n) - 1;
    if (nt->nodes.empty()) nt->nodes.push_back(all);
    return nt;
}
/* SYSTEM_LOGICAL_PROCESSOR_INFORMATION: { ULONG_PTR mask; DWORD relationship; union (16 bytes, 8-aligned) } */
static WINAPI BOOL tt_GetLogicalProcessorInformation(void *buf, DWORD *len)
{
    if (!len || !tt_mem_writable(len, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const topo &t = get_topo_full();
    const DWORD esz = TT_64 ? 32 : 24, uoff = 8 + (TT_64 ? 8 : 0);
    size_t count = t.cores.size() + t.packages.size() + t.nodes.size() + t.caches.size();
    DWORD need = (DWORD)(count * esz);
    DWORD cur_len = tt_rd32_le(len);
    if (!buf || cur_len < need) { tt_wr32_le(len, need); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    memset(buf, 0, need);
    uint8_t *e = (uint8_t *)buf;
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
    tt_wr32_le(len, need);
    return TRUE;
}
/* SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX records; GROUP_AFFINITY is { KAFFINITY Mask; WORD Group; WORD Reserved[3]; } */
static WINAPI BOOL tt_GetLogicalProcessorInformationEx(int rel, void *buf, DWORD *len)
{
    if (!len || !tt_mem_writable(len, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((unsigned)rel > 7 && rel != 0xFFFF) {   /* past RelationProcessorModule: ERROR_GEN_FAILURE, an empty length (32-bit: kept) */
        if (TT_64) tt_wr32_le(len, 0);
        tt_set_last_error(31 /* ERROR_GEN_FAILURE */);
        return FALSE;
    }
    const topo &t = get_topo_full();
    const DWORD ga = TT_64 ? 16 : 12;                          /* sizeof(GROUP_AFFINITY) */
    const DWORD proc_sz = 32 + ga, cache_sz = 40 + ga, group_sz = 32 + (TT_64 ? 48 : 44);
    bool all = rel == 0xFFFF;
    std::vector<uint8_t> out;
    auto add = [&](DWORD r, DWORD size) { size_t o = out.size(); out.resize(o + size); tt_wr32_le(&out[o], r); tt_wr32_le(&out[o + 4], size); return o; };
    auto put_group_affinity = [&](size_t at, uint64_t mask) { ULONG_PTR m = (ULONG_PTR)mask; memcpy(&out[at], &m, sizeof m); tt_wr16_le(&out[at + sizeof(ULONG_PTR)], 0); };
    if (all || rel == 0) for (size_t i = 0; i < t.cores.size(); i++) {             /* RelationProcessorCore: PROCESSOR_RELATIONSHIP */
        size_t o = add(0, proc_sz);
        out[o + 8] = t.smt[i] ? 1 : 0;                                                /* Flags: LTP_PC_SMT */
        out[o + 9] = t.eff[i];                                                        /* EfficiencyClass */
        tt_wr16_le(&out[o + 30], 1);                                                  /* GroupCount */
        put_group_affinity(o + 32, t.cores[i]);
    }
    if (all || rel == 7) for (auto m : t.modules) {                                 /* RelationProcessorModule (Win11: included in RelationAll) */
        size_t o = add(7, proc_sz);
        tt_wr16_le(&out[o + 30], 1);
        put_group_affinity(o + 32, m);
    }
    if (all || rel == 1 || rel == 6) for (size_t i = 0; i < t.nodes.size(); i++) {  /* RelationNumaNode(Ex): NUMA_NODE_RELATIONSHIP */
        size_t o = add((DWORD)(rel == 6 ? 6 : 1), proc_sz);
        tt_wr32_le(&out[o + 8], (DWORD)i);
        tt_wr16_le(&out[o + 30], 1);
        put_group_affinity(o + 32, t.nodes[i]);
    }
    if (all || rel == 2) for (auto &c : t.caches) {                                  /* RelationCache: CACHE_RELATIONSHIP */
        size_t o = add(2, cache_sz);
        out[o + 8] = (BYTE)c.level; out[o + 9] = (BYTE)(c.ways > 255 ? 255 : c.ways);
        tt_wr16_le(&out[o + 10], (WORD)c.line); tt_wr32_le(&out[o + 12], c.size); tt_wr32_le(&out[o + 16], (DWORD)c.type);
        tt_wr16_le(&out[o + 38], 1);
        put_group_affinity(o + 40, c.mask);
    }
    if (all || rel == 3 || rel == 5) for (auto m : t.packages) {                     /* RelationProcessorPackage / -Die */
        size_t o = add((DWORD)(rel == 5 ? 5 : 3), proc_sz);
        tt_wr16_le(&out[o + 30], 1);
        put_group_affinity(o + 32, m);
    }
    if (all || rel == 4) {                                                           /* RelationGroup: GROUP_RELATIONSHIP */
        size_t o = add(4, group_sz);
        tt_wr16_le(&out[o + 8], 1); tt_wr16_le(&out[o + 10], 1);                      /* Maximum/ActiveGroupCount */
        out[o + 32] = (BYTE)t.n; out[o + 33] = (BYTE)t.n;                             /* Maximum/ActiveProcessorCount */
        ULONG_PTR m = (ULONG_PTR)(t.n >= (int)(8 * sizeof(ULONG_PTR)) ? ~(ULONG_PTR)0 : ((ULONG_PTR)1 << t.n) - 1);
        memcpy(&out[o + 32 + 40], &m, sizeof m);
    }
    DWORD need = (DWORD)out.size();
    DWORD cur_len = tt_rd32_le(len);
    if (!buf || cur_len < need) { tt_wr32_le(len, need); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    memcpy(buf, out.data(), need);
    tt_wr32_le(len, need);
    return TRUE;
}
/* the Linux CPU behind a logical processor index (-1: none) */
int tt_topo_cpu_id(int index) { const topo &t = get_topo(); return index >= 0 && index < t.n ? t.ids[index] : -1; }
static uint64_t cached_clk_tck(void)
{
    static const uint64_t hz = [] { long v = sysconf(_SC_CLK_TCK); return v > 0 ? (uint64_t)v : 100ull; }();
    return hz;
}
void tt_cpu_times_with_ctxt(tt_cpu_time *out, int n, unsigned long long *ctxt_out)
{
    memset(out, 0, sizeof *out * (size_t)(n > 0 ? n : 0));
    if (ctxt_out) *ctxt_out = 0;
    FILE *f = fopen("/proc/stat", "re");
    if (!f) return;
    const topo &t = get_topo();
    uint64_t hz_ = cached_clk_tck();
    auto ft = [hz_](unsigned long long ticks) { return (uint64_t)ticks / hz_ * 10000000ull + (uint64_t)ticks % hz_ * 10000000ull / hz_; };
    char line[512];
    while (fgets(line, sizeof line, f)) {
        /* user nice system idle iowait irq softirq steal (guest time is inside user/nice); old
           kernels lack the later fields */
        if (!strncmp(line, "cpu", 3)) {
            if (!isdigit((unsigned char)line[3])) continue;   /* the aggregate "cpu  ..." line (cpu%d would take its user ticks) */
            int cpu; unsigned long long v[8] = {};
            if (sscanf(line, "cpu%d %llu %llu %llu %llu %llu %llu %llu %llu", &cpu, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]) < 5) continue;
            for (int i = 0; i < n && i < t.n; i++) {
                if (t.ids[(size_t)i] != cpu) continue;
                tt_cpu_time &c = out[i];
                c.idle = ft(v[3] + v[4]);
                c.kernel = ft(v[2] + v[5] + v[6] + v[7]) + c.idle;
                c.user = ft(v[0] + v[1]);
                c.dpc = ft(v[6]); c.irq = ft(v[5]);
                break;
            }
            continue;
        }
        if (!ctxt_out) break;   /* the cpu lines come first; skip the long intr line when ctxt is not needed */
        if (!strncmp(line, "ctxt ", 5)) {
            *ctxt_out = strtoull(line + 5, NULL, 10);
            break;
        }
    }
    fclose(f);
}
void tt_cpu_times(tt_cpu_time *out, int n) { tt_cpu_times_with_ctxt(out, n, nullptr); }
/* the sum over the process' logical processors, counted as SystemProcessorPerformanceInformation counts
   them (bug: idle left out iowait and kernel irq/softirq/steal, so idle + kernel + user fell short of
   the elapsed CPU time and disagreed with NtQuerySystemInformation) */
static WINAPI BOOL tt_GetSystemTimes(FILETIME *idle, FILETIME *kern, FILETIME *user)
{
    int n = tt_ncpus();
    std::vector<tt_cpu_time> c((size_t)(n > 0 ? n : 1));
    tt_cpu_times(c.data(), n);
    uint64_t I = 0, K = 0, U = 0;
    for (int i = 0; i < n; i++) { I += c[(size_t)i].idle; K += c[(size_t)i].kernel; U += c[(size_t)i].user; }
    if (idle) { idle->dwLowDateTime = (DWORD)I; idle->dwHighDateTime = (DWORD)(I >> 32); }
    if (kern) { kern->dwLowDateTime = (DWORD)K; kern->dwHighDateTime = (DWORD)(K >> 32); }
    if (user) { user->dwLowDateTime = (DWORD)U; user->dwHighDateTime = (DWORD)(U >> 32); }
    return TRUE;
}
/* GetProcessTimes/GetThreadTimes: creation time (FILETIME, UTC) from the task's start in /proc, kernel and
 * user time in 100 ns units (getrusage for the calling process/thread, /proc ticks for others). They
 * reported creation time 0 (1601) and all CPU time as user time: 4Classic logs "login screen up
 * 13440522713044 ms after process start". */
static void put_ft(FILETIME *f, uint64_t v) { f->dwLowDateTime = (DWORD)v; f->dwHighDateTime = (DWORD)(v >> 32); }
static uint64_t tv_100ns(const struct timeval &t) { return (uint64_t)t.tv_sec * 10000000ull + (uint64_t)t.tv_usec * 10; }
/* fields 14 (utime), 15 (stime), 22 (starttime) of a /proc stat file; false when the task is gone */
static bool proc_stat_times(const char *path, uint64_t *utime, uint64_t *stime, uint64_t *start)
{
    char buf[1024];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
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
static pthread_mutex_t thread_exit_ft_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uint64_t, uint64_t> thread_exit_ft_map;

static uint64_t finished_thread_exit_ft(const tt_thread *thr, uint64_t cft)
{
    uint64_t key = thr->serial;   /* (not its address and creation time: the next thread can have both, and got the exit time of this one) */
    tt::ScopedLock lk(thread_exit_ft_lock);
    auto it = thread_exit_ft_map.find(key);
    if (it != thread_exit_ft_map.end()) return it->second;
    if (thread_exit_ft_map.size() >= 4096) thread_exit_ft_map.clear();
    /* the clock GetSystemTimeAsFileTime reads (bug: CLOCK_REALTIME is up to a tick ahead of it: ended in the future) */
    uint64_t now = tt_kuser_system_time();
    uint64_t eft = now >= cft ? now : cft;
    thread_exit_ft_map[key] = eft;
    return eft;
}

static WINAPI BOOL tt_GetProcessTimes(HANDLE h, FILETIME *c, FILETIME *e, FILETIME *k, FILETIME *u)
{
    DWORD pid;
    tt::Ref proc_ref;
    bool is_self = (h == (HANDLE)(LONG_PTR)-1);
    if (is_self) pid = (DWORD)getpid();
    else {
        proc_ref = tt::handle(h, TT_OBJ_PROCESS);
        if (!proc_ref) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        DWORD acc = tt_handle_access(h);
        if (acc && !(acc & 0x1400u /* PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION */)) {
            tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE;
        }
        is_self = tt_process_is_self(proc_ref.get());
        pid = is_self ? (DWORD)getpid() : (DWORD)proc_ref->u.process.pid;
    }
    if (!c || !e || !k || !u) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    uint64_t cft = 0, eft = 0, ut = 0, kt = 0, start = 0;
    if (!is_self && proc_ref) {
        extern bool tt_spawn_get_times(tt_object *o, uint64_t *create_ft, uint64_t *exit_ft, uint64_t *kernel_100ns, uint64_t *user_100ns);
        extern void tt_spawn_note_times(const tt_object *o, uint64_t create_ft, uint64_t kernel_100ns, uint64_t user_100ns);
        if (tt_spawn_get_times(proc_ref.get(), &cft, &eft, &kt, &ut)) {
            put_ft(c, cft); put_ft(e, eft); put_ft(k, kt); put_ft(u, ut);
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
        put_ft(c, cft); put_ft(e, 0); put_ft(k, kt); put_ft(u, ut);
        return TRUE;
    }
    char path[64]; snprintf(path, sizeof path, "/proc/%u/stat", pid);
    bool alive = proc_stat_times(path, &ut, &kt, &start);
    if (is_self) { struct rusage r; if (!getrusage(RUSAGE_SELF, &r)) { ut = tv_100ns(r.ru_utime); kt = tv_100ns(r.ru_stime); } }
    extern uint64_t tt_proclist_create_time_ft(DWORD pid);
    put_ft(c, alive ? tt_proclist_create_time_ft(pid) : 0); put_ft(e, 0); put_ft(k, kt); put_ft(u, ut);
    return TRUE;
}
static WINAPI BOOL tt_GetThreadTimes(HANDLE h, FILETIME *c, FILETIME *e, FILETIME *k, FILETIME *u)
{
    if (!c || !e || !k || !u) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD tid;
    bool self = h == (HANDLE)(LONG_PTR)-2;
    tt_thread *thr = self ? tt_current() : nullptr;
    if (self) tid = (DWORD)syscall(SYS_gettid);
    else {
        tt::Ref o = tt::handle(h, TT_OBJ_THREAD);
        if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        DWORD acc = tt_handle_access(h);
        if (acc && !(acc & 0x840u /* THREAD_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        if (tt_thread_obj_remote(o.get())) {   /* a child's primary thread: its task in that process */
            uint64_t cft = 0, eft = 0, ut = 0, kt = 0, start = 0;
            DWORD rtid = tt_rthread_tid(o.get());
            char path[80]; snprintf(path, sizeof path, "/proc/%d/task/%u/stat", (int)o->u.thread.proc->u.process.pid, (unsigned)rtid);
            bool alive = rtid && proc_stat_times(path, &ut, &kt, &start);
            if (alive) {
                cft = boot_to_filetime(start);
            } else if (o->u.thread.proc) {
                extern bool tt_spawn_get_times(tt_object *o, uint64_t *create_ft, uint64_t *exit_ft, uint64_t *kernel_100ns, uint64_t *user_100ns);
                tt_spawn_get_times(o->u.thread.proc, &cft, &eft, &kt, &ut);
            }
            put_ft(c, cft); put_ft(e, eft); put_ft(k, kt); put_ft(u, ut);
            return TRUE;
        }
        thr = o->u.thread.t;
        tid = (DWORD)__atomic_load_n(&thr->tid, __ATOMIC_ACQUIRE);
        if (tid == (DWORD)syscall(SYS_gettid)) self = true;
    }
    uint64_t ut = 0, kt = 0, start = 0;
    bool alive = false;
    if (tid) { char path[80]; snprintf(path, sizeof path, "/proc/self/task/%u/stat", tid); alive = proc_stat_times(path, &ut, &kt, &start); }
    else {   /* created, not running yet: created now */
        struct timespec b; clock_gettime(CLOCK_BOOTTIME, &b);
        start = (uint64_t)b.tv_sec * 10000000ull + (uint64_t)b.tv_nsec / 100; alive = true;
    }
    if (self) { struct rusage r; if (!getrusage(RUSAGE_THREAD, &r)) { ut = tv_100ns(r.ru_utime); kt = tv_100ns(r.ru_stime); } }
    uint64_t cft = (thr && thr->create_time) ? thr->create_time : (alive ? boot_to_filetime(start) : 0);
    uint64_t eft = (!self && thr && __atomic_load_n(&thr->finished, __ATOMIC_ACQUIRE)) ? finished_thread_exit_ft(thr, cft) : 0;
    put_ft(c, cft); put_ft(e, eft); put_ft(k, kt); put_ft(u, ut);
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
    typedef DWORD (WINAPI *gpi_t)(HANDLE);
    static gpi_t gpi = (gpi_t)tt_builtin_lookup("kernel32", "GetProcessId");
    DWORD pid = h == (HANDLE)(LONG_PTR)-1 ? (DWORD)getpid() : gpi(h);
    if (!pid) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!io) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    char p[48]; snprintf(p, sizeof p, "/proc/%u/io", (unsigned)pid);
    FILE *f = fopen(p, "re");
    if (!f) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    memset(io, 0, sizeof *io);
    char line[128]; unsigned long long v;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "rchar: %llu", &v) == 1) io->ReadTransferCount = v;
        else if (sscanf(line, "wchar: %llu", &v) == 1) io->WriteTransferCount = v;
        else if (sscanf(line, "syscr: %llu", &v) == 1) io->ReadOperationCount = v;
        else if (sscanf(line, "syscw: %llu", &v) == 1) io->WriteOperationCount = v;
    }
    fclose(f);
    return TRUE;
}
/* FIRMWARE_TYPE: FirmwareTypeBios 1, FirmwareTypeUefi 2 */
static WINAPI BOOL tt_GetFirmwareType(DWORD *type)
{
    if (!type) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *type = tt_efi_is_uefi() ? 2u : 1u;
    return TRUE;
}
/* QueryIdleProcessorCycleTime(Ex): each logical processor's idle time (/proc/stat idle + iowait, as
 * SystemProcessorPerformanceInformation counts it) in cycles of the reported clock (~MHz). The length is in bytes:
 * 0 (or no buffer) asks for the size; a buffer too small fails with ERROR_INSUFFICIENT_BUFFER and the size. One
 * processor group: group 0 only. */
static BOOL idle_cycles(ULONG *len, ULONG64 *times)
{
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int n = tt_ncpus();
    ULONG need = (ULONG)n * 8;
    if (!*len) { *len = need; return TRUE; }
    if (!times) return TRUE;
    if (*len < need) { *len = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    std::vector<tt_cpu_time> c((size_t)n);
    tt_cpu_times(c.data(), n);
    uint64_t mhz = tt_fp::cpu_mhz(); if (!mhz) mhz = 1000;
    for (int i = 0; i < n; i++) {
        uint64_t idle = c[(size_t)i].idle;   /* 100 ns units: cycles = idle * MHz / 10 */
        times[i] = idle / 10 * mhz + idle % 10 * mhz / 10;
    }
    *len = need;
    return TRUE;
}
static WINAPI BOOL tt_QueryIdleProcessorCycleTime(ULONG *len, ULONG64 *times) { return idle_cycles(len, times); }
static WINAPI BOOL tt_QueryIdleProcessorCycleTimeEx(USHORT group, ULONG *len, ULONG64 *times)
{
    if (group) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return idle_cycles(len, times);
}
/* the thread's previous EXECUTION_STATE (NtSetThreadExecutionState keeps it); 0 and ERROR_INVALID_PARAMETER for bad flags */
static WINAPI DWORD tt_SetThreadExecutionState(DWORD s)
{
    typedef LONG (WINAPI *set_t)(ULONG, ULONG *);
    static void *slot;
    ULONG prev = 0;
    if (((set_t)tt_cached_builtin(&slot, "ntdll", "NtSetThreadExecutionState"))(s, &prev)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return prev;
}

TT_NT_BRIDGE(GetProcessIoCounters)
TT_EXPORTS("kernel32", k32misc_sysinfo, TT_X(QueryIdleProcessorCycleTime), TT_X(QueryIdleProcessorCycleTimeEx), TT_X(GetSystemInfo), TT_X(GetNativeSystemInfo), TT_X(GetSystemTimeAdjustment),
    TT_X(IsProcessorFeaturePresent), TT_X(GetVersionExA), TT_X(GetVersionExW), TT_X(RtlGetVersion), TT_X(GetVersion), TT_X(VerifyVersionInfoW),
    TT_X(RtlVerifyVersionInfo), TT_X(VerSetConditionMask), TT_X(RtlGetNtVersionNumbers), TT_X(RtlGetDeviceFamilyInfoEnum), TT_X(GetComputerNameA),
    TT_X(GetComputerNameW), TT_X(GetComputerNameExW), TT_X(GetUserNameA), TT_X(GetUserNameW), TT_X(GetLogicalProcessorInformation),
    TT_X(GetLogicalProcessorInformationEx), TT_X(GetSystemTimes), TT_X(GetProcessTimes), TT_X(GetThreadTimes), TT_X(SetThreadExecutionState),
    TT_XNT(GetProcessIoCounters), TT_X(GetFirmwareType))
