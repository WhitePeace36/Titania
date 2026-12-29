/* msvcrt_time.cpp: time, time zones, strftime (split from msvcrt.cpp) */
#include "msvcrt_internal.h"
#include "crt_refuse.h"
#include "util/clock_sync.h"
#include "util/filetime.h"
#include "util/muldiv64.h"
#include "util/rwlock.h"
#include "util/time64.h"

/* ------------------------------------------------------------------ time */

/* GetSystemTimeAsFileTime's clock (recorded, 26100, both CRTs: up to a tick behind the exact one, never a second ahead of the
 * page; bug: the time of the kernel's last tick, which the page does not have yet) */
static int64_t page_seconds(void) { uint32_t r; return (int64_t)tt_div64_32(tt_kuser_system_time(), (uint32_t)TT_FT_TICKS_PER_SEC, &r) - TT_FT_EPOCH_SEC; }
static CDECL int64_t tt__time64(int64_t *t) { int64_t v = page_seconds(); if (t) *t = v; return v; }
static CDECL int32_t tt__time32(int32_t *t) { int32_t v = (int32_t)page_seconds(); if (t) *t = v; return v; }
/* clock(): milliseconds (CLOCKS_PER_SEC is 1000) of QueryPerformanceCounter's clock since the CRT started. The
 * UCRT's is QPC since the CRT started, msvcrt.dll's the system time since the process started: both keep
 * counting while the machine is suspended, like QPC and GetTickCount (bug: CLOCK_MONOTONIC, which stops; a
 * program timing with clock() and QPC disagreed by the suspended time after a resume). One function serves
 * both CRTs here; neither follows wall clock changes.
 * The start is taken by the loader right after it maps the program image, a few ms before Windows' CRT DLL init
 * (bug: it was a host constructor's, so Titania's own start-up, seconds on a new prefix, counted as program time;
 * Wine's ucrtbase misc.c test_clock). Without a mapped exe the first call takes it.
 * shortcut: one start for every CRT DLL; a CRT first loaded late by LoadLibrary counts from the exe too, not from its
 * own load (per-DLL starts if a program ever cares).
 * Bug: the start was a plain static written without synchronisation (two first calls from two threads could
 * take different starts). */
static uint64_t crt_clock_start;   /* QPC, 100 ns; 0: not taken yet */
extern "C" void tt_crt_clock_start(void)   /* loader.cpp, once the exe is mapped */
{
    uint64_t q = tt_qpc_fast_100ns();
    __atomic_store_n(&crt_clock_start, q ? q : 1, __ATOMIC_RELEASE);
}
static CDECL int32_t tt_clock(void)
{
    uint64_t now = tt_qpc_fast_100ns(), s = __atomic_load_n(&crt_clock_start, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!s, 0)) {
        uint64_t expect = 0, o = now ? now : 1;
        s = __atomic_compare_exchange_n(&crt_clock_start, &expect, o, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ? o : expect;
    }
    if (now < s) now = s;
    return (int32_t)((now - s) / 10000);
}
/* ---- the time zone, as the Windows CRT keeps it ----
 * Until the first _tzset (or the first conversion that needs it: localtime, mktime, strftime %Z, _ftime)
 * the globals hold the CRT's built-in Pacific defaults, as in msvcrt.dll and the UCRT. _tzset reads TZ
 * from the program's environment, "tzn[+|-]hh[:mm[:ss]][dzn]": the first three characters name standard
 * time, _daylight becomes the first character after the offset (non-zero: summer time by the US rules,
 * 2007's from 2007 on), _dstbias is left as it was. Without TZ it reads GetTimeZoneInformation: the full
 * Windows names ("W. Europe Standard Time"), and local times come from the host's zone database.
 * The globals are 32-bit (Windows long) on both architectures: programs read and write them directly.
 * (bugs: _tzset only called the host's tzset, so a TZ the program set changed nothing; the globals held
 * the host's abbreviations; _timezone and _dstbias were 64-bit longs on x64, so a program's 4-byte store
 * left a stale upper half, and _get_timezone/_get_dstbias wrote 8 bytes into a 4-byte long) */
int32_t tt_crt::crt_timezone = 28800, tt_crt::crt_dstbias = -3600, tt_crt::crt_daylight = 1;
static char crt_tzname0[64] = "PST", crt_tzname1[64] = "PDT"; char *tt_crt::crt_tzname[2] = { crt_tzname0, crt_tzname1 };
static pthread_rwlock_t crt_tz_lock = PTHREAD_RWLOCK_INITIALIZER;
static int crt_tz_ready;          /* _tzset ran once */
static bool crt_tz_env;           /* the zone came from TZ: US rules */
struct crt_systime { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };
typedef struct { LONG Bias; WCHAR StandardName[32]; crt_systime StandardDate; LONG StandardBias; WCHAR DaylightName[32]; crt_systime DaylightDate; LONG DaylightBias; } crt_tzi;
/* the CRT's atol: blanks, a sign, digits; 32-bit arithmetic as on Windows */
static int32_t tz_atol(const char *p)
{
    while (*p == ' ' || (*p >= '\t' && *p <= '\r')) p++;
    bool neg = *p == '-';
    if (*p == '-' || *p == '+') p++;
    uint32_t v = 0;
    for (; *p >= '0' && *p <= '9'; p++) { v = v * 10 + (uint32_t)(*p - '0'); if (v > 0x7fffffffu + neg) { v = 0x7fffffffu + neg; while (p[1] >= '0' && p[1] <= '9') p++; } }
    return (int32_t)(neg ? 0u - v : v);
}
static void tz_name(char *dst, const WCHAR *src)
{
    char *u = tt_w2acp(src, -1);
    size_t l = u ? strlen(u) : 0;
    if (u && l < 63) memcpy(dst, u, l + 1); else dst[0] = 0;   /* WideCharToMultiByte into 63 bytes: too long -> empty */
    free(u);
}
static void tz_read_locked(void)
{
    WCHAR *we = env_dup_for((const WCHAR *)u"TZ", false);   /* the CRT's table, as getenv (order: crt_tz_lock, crt_env_lock) */
    char *e = we ? tt_w2u(we, -1) : nullptr;
    free(we);
    if (e && *e) {
        __atomic_store_n(&crt_tz_env, true, __ATOMIC_RELAXED);
        snprintf(crt_tzname0, sizeof crt_tzname0, "%.3s", e);
        const char *p = e + strnlen(e, 3);            /* Windows steps over 3 characters even past a shorter string's end */
        char minus = *p;
        if (minus == '-') p++;
        uint32_t tz = (uint32_t)tz_atol(p) * 3600u;
        while (*p == '+' || (*p >= '0' && *p <= '9')) p++;
        if (*p == ':') {
            tz += (uint32_t)tz_atol(++p) * 60u;
            while (*p >= '0' && *p <= '9') p++;
            if (*p == ':') {
                tz += (uint32_t)tz_atol(++p);
                while (*p >= '0' && *p <= '9') p++;
            }
        }
        crt_timezone = (int32_t)(minus == '-' ? 0u - tz : tz);
        crt_daylight = (signed char)*p;                 /* the character itself, as the CRT stores it */
        if (*p) snprintf(crt_tzname1, sizeof crt_tzname1, "%.3s", p); else crt_tzname1[0] = 0;
    } else {
        typedef DWORD (WINAPI *gtzi_t)(crt_tzi *);
        static gtzi_t gtzi;
        if (!gtzi) gtzi = (gtzi_t)tt_builtin_lookup("kernel32", "GetTimeZoneInformation");
        crt_tzi z;
        __atomic_store_n(&crt_tz_env, false, __ATOMIC_RELAXED);
        if (gtzi && gtzi(&z) != 0xFFFFFFFF) {
            crt_timezone = z.Bias * 60;
            if (z.StandardDate.wMonth) crt_timezone += z.StandardBias * 60;
            if (z.DaylightDate.wMonth && z.DaylightBias) { crt_daylight = 1; crt_dstbias = (z.DaylightBias - z.StandardBias) * 60; }
            else { crt_daylight = 0; crt_dstbias = 0; }
            tz_name(crt_tzname0, z.StandardName);
            tz_name(crt_tzname1, z.DaylightName);
        }
    }
    free(e);
}
struct tz_snap {
    bool env;
    int32_t timezone, dstbias, daylight;
    char name[64];
};
static tz_snap tz_snapshot(bool need_name = false, bool dst_name = false)
{
    if (__builtin_expect(!__atomic_load_n(&crt_tz_ready, __ATOMIC_ACQUIRE), 0)) {
        const int saved = errno;                             /* reading the zone is not the caller's failure (sweep369 text.*.day._ctime64) */
        tt::ScopedWrLock wl(crt_tz_lock);
        if (!__atomic_load_n(&crt_tz_ready, __ATOMIC_RELAXED)) {
            extern uint32_t tt_zone_changes;   /* kernel32.cpp */
            const uint32_t changes = __atomic_load_n(&tt_zone_changes, __ATOMIC_ACQUIRE);
            tz_read_locked();
            __atomic_store_n(&crt_tz_ready, 1, __ATOMIC_SEQ_CST);
            /* changed meanwhile: the next conversion reads it again (bug: the old names stayed) */
            if (__atomic_load_n(&tt_zone_changes, __ATOMIC_SEQ_CST) != changes && !crt_tz_env) __atomic_store_n(&crt_tz_ready, 0, __ATOMIC_RELEASE);
        }
        errno = saved;
    }
    tt::ScopedRdLock rl(crt_tz_lock);
    tz_snap s;
    s.env = crt_tz_env;
    s.timezone = crt_timezone;
    s.dstbias = crt_dstbias;
    s.daylight = crt_daylight;
    if (need_name) {
        const char *src = crt_tzname[dst_name ? 1 : 0];
        if (src) snprintf(s.name, sizeof s.name, "%s", src);
        else s.name[0] = 0;
    } else s.name[0] = 0;
    return s;
}
/* an explicit _tzset reads the zone but leaves the CRT's "first time" flag alone: the first local conversion
 * after it reads TZ again (bug: it set the flag, so a TZ changed between _tzset and the first localtime
 * was ignored, unlike Windows; Wine's time.c test__tzset followed by test_mktime) */
static CDECL void tt__tzset(void)
{
    tt::ScopedWrLock wl(crt_tz_lock);
    tz_read_locked();
}
static_assert(sizeof(ms_tm) == 36, "MSVC struct tm");
static void tm_from_ms(const ms_tm *m, struct tm *h, bool local, char tz_buf[64])
{
    memset(h, 0, sizeof *h);
    h->tm_sec = m->tm_sec; h->tm_min = m->tm_min; h->tm_hour = m->tm_hour; h->tm_mday = m->tm_mday; h->tm_mon = m->tm_mon;
    h->tm_year = m->tm_year; h->tm_wday = m->tm_wday; h->tm_yday = m->tm_yday; h->tm_isdst = m->tm_isdst;
    if (local) {   /* %Z is _tzname[tm_isdst != 0], %z (UCRT) -(_timezone + _dstbias in summer time) */
        tz_snap s = tz_snapshot(true, m->tm_isdst != 0);
        memcpy(tz_buf, s.name, 64);
        h->tm_zone = tz_buf;
        h->tm_gmtoff = -(long)(s.timezone + (m->tm_isdst > 0 ? s.dstbias : 0));   /* only a positive flag adds the bias (Windows value unverified) */
    } else h->tm_zone = "UTC";
}
/* Times are __time64_t internally. 32-bit Linux has a 32-bit time_t here, so the calendar is
 * computed directly (days from 1970-01-01, proleptic Gregorian) and tt_local_offset only answers "what is
 * the UTC offset and is it summer time". */
static int64_t days_from_civil(int64_t y, int m /* 1-12 */, int d)
{
    return tt_days_from_civil(y, m, d);
}
bool tt_crt::is_leap(int64_t y) { return tt_is_leap_year(y); }
static void gm_breakdown(int64_t t, ms_tm *o)
{
    int64_t days = t / 86400, secs = t % 86400;
    if (secs < 0) { secs += 86400; days--; }
    o->tm_hour = (int)(secs / 3600); o->tm_min = (int)(secs / 60 % 60); o->tm_sec = (int)(secs % 60);
    o->tm_wday = (int)(((days % 7) + 11) % 7);   /* 1970-01-01 was a Thursday */
    int64_t y = 0;
    int m = 0, d = 0;
    tt_civil_from_days(days, &y, &m, &d);
    o->tm_year = (int)(y - 1900); o->tm_mon = m - 1; o->tm_mday = d;
    o->tm_yday = (int)(days - days_from_civil(y, 1, 1));
    o->tm_isdst = 0;
}
/* the host's UTC offset (seconds east) and summer-time flag at UTC time t */
static int host_offset(int64_t t, int *isdst)
{
    bool daylight;
    int off = tt_local_offset(t, &daylight);
    *isdst = daylight;
    return off;
}
/* day of the year (0-based) of the week-th Sunday of mon (week 5: the last) */
static int64_t nth_sunday_yday(int64_t y, int mon, int week)
{
    static const int mdays[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int64_t first = days_from_civil(y, mon, 1);
    int dow = (int)(((first % 7) + 11) % 7);
    int64_t d = first + (7 - dow) % 7 + (int64_t)(week - 1) * 7;
    if (d >= first + mdays[mon - 1] + (mon == 2 && is_leap(y))) d -= 7;
    return d - days_from_civil(y, 1, 1);
}
/* the CRT's _isindst for a TZ zone: tb is local standard time; summer time from 02:00 standard time on
 * the start day until 02:00 summer time (02:00 + _dstbias standard time) on the end day */
static bool tz_us_isindst(const ms_tm *tb, int32_t dstbias)
{
    int64_t y = (int64_t)tb->tm_year + 1900;
    int smon = 3, sweek = 2, emon = 11, eweek = 1;
    if (tb->tm_year < 107) { smon = 4; sweek = tb->tm_year < 87 ? 5 : 1; emon = 10; eweek = 5; }
    int64_t syd = nth_sunday_yday(y, smon, sweek), eyd = nth_sunday_yday(y, emon, eweek);
    int64_t sms = 2 * 3600000LL, ems = 2 * 3600000LL + (int64_t)dstbias * 1000;
    while (ems < 0) { ems += 86400000; eyd--; }
    while (ems >= 86400000) { ems -= 86400000; eyd++; }
    if (tb->tm_yday < syd || tb->tm_yday > eyd) return false;
    if (tb->tm_yday > syd && tb->tm_yday < eyd) return true;
    int64_t ms = 1000LL * (tb->tm_sec + 60 * tb->tm_min + 3600 * tb->tm_hour);
    return tb->tm_yday == syd ? ms >= sms : ms < ems;
}
static bool local_breakdown(int64_t t, ms_tm *o)
{
    if (!__atomic_load_n(&crt_tz_ready, __ATOMIC_ACQUIRE) || __atomic_load_n(&crt_tz_env, __ATOMIC_RELAXED)) if (tz_snap s = tz_snapshot(); s.env) {
        gm_breakdown(t - s.timezone, o);
        if (s.daylight && tz_us_isindst(o, s.dstbias)) { gm_breakdown(t - s.timezone - s.dstbias, o); o->tm_isdst = 1; }
        return true;
    }
    const int saved = errno;
    int dst, off = host_offset(t, &dst);
    errno = saved;
    gm_breakdown(t + off, o);
    o->tm_isdst = dst;
    return true;
}
/* localtime_s (src/msvcrt_extra.cpp): the same conversion as localtime */
extern "C" void tt_crt_local_breakdown(int64_t t, void *out) { local_breakdown(t, (ms_tm *)out); }
/* _ftime's zone fields: minutes west in standard time, and whether t is summer time */
/* _ftime's zone fields: minutes west in standard time (_timezone, so TZ counts), and the summer-time flag,
 * which the Windows CRT takes from GetTimeZoneInformation (the system zone, whatever TZ says: daylight
 * now, with a DST rule and bias), asked again once a minute (bug: TZ's rules were applied) */
static int64_t ftime_dst_cache;                       /* (minute + 1) << 1 | flag */
extern "C" void tt_crt_ftime_zone(int64_t t, int16_t *tz, int16_t *dst)
{
    tz_snap s = tz_snapshot();
    *tz = (int16_t)(s.timezone / 60);
    int64_t key = (t / 60 + 1) << 1, v = __atomic_load_n(&ftime_dst_cache, __ATOMIC_RELAXED);
    if ((v & ~(int64_t)1) != key) {
        typedef DWORD (WINAPI *gtzi_t)(crt_tzi *);
        static gtzi_t gtzi;
        gtzi_t fn = __atomic_load_n(&gtzi, __ATOMIC_ACQUIRE);
        if (!fn) { fn = (gtzi_t)tt_builtin_lookup("kernel32", "GetTimeZoneInformation"); __atomic_store_n(&gtzi, fn, __ATOMIC_RELEASE); }
        crt_tzi z;
        DWORD id = fn ? fn(&z) : 0xFFFFFFFF;
        v = key | (id == 2 /* TIME_ZONE_ID_DAYLIGHT */ && z.DaylightDate.wMonth && z.DaylightBias);
        __atomic_store_n(&ftime_dst_cache, v, __ATOMIC_RELAXED);
    }
    *dst = (int16_t)(v & 1);
}
/* kernel32.cpp: the zone changed. Without a TZ of the program's own the next conversion reads it anew */
void tt_crt_zone_changed(void)
{
    if (!__atomic_load_n(&crt_tz_env, __ATOMIC_RELAXED)) __atomic_store_n(&crt_tz_ready, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&ftime_dst_cache, 0, __ATOMIC_RELAXED);
}
static __thread ms_tm tm_buf;
ms_tm *tt_crt::crt_time_conv(int64_t t, int64_t max, bool local, ms_tm *out)
{
    if (t < 0 || t > max) { errno = EINVAL; return NULL; }
    if (local) local_breakdown(t, out); else gm_breakdown(t, out);
    return out;
}
template <crt_dll D> static int crt_time_conv_s(ms_tm *o, const int64_t *t, int64_t min_t, int64_t max, bool local, bool ucrt_gm = false)
{
    if (!o) return crt_refuse<D>();
    if (!t) { memset(o, 0xFF, sizeof *o); return crt_refuse<D>(); }
    if (*t < min_t || *t > max) { memset(o, 0xFF, sizeof *o); errno = EINVAL; return CRT_EINVAL; }
    if (local) local_breakdown(*t, o);
    else {
        gm_breakdown(*t, o);
        /* Win11 UCRT common_gmtime_s computes tm_wday using C truncating division (*t / 86400 + 4) % 7 */
        if (ucrt_gm && *t < 0) o->tm_wday = (int)((*t / 86400 + 4) % 7);
    }
    return 0;
}
static ms_tm *crt_gmtime_range(int64_t t, int64_t min_t, int64_t max, ms_tm *out, bool ucrt_gm = false)
{
    if (t < min_t || t > max) { errno = EINVAL; return NULL; }
    gm_breakdown(t, out);
    if (ucrt_gm && t < 0) out->tm_wday = (int)((t / 86400 + 4) % 7);
    return out;
}
static const int64_t UCRT_GMTIME_MIN = -43200LL;
static const int64_t MSVCRT_GMTIME64_MAX = 0x793406FFFLL + 46800LL;   /* 32535291599LL: 3001-01-01 20:59:59 UTC */
static const int64_t UCRT_GMTIME64_MAX = 0x793406FFFLL + 1605600LL;
template <crt_dll D> static CDECL ms_tm *localtime64_(const int64_t *t) { if (!t) { crt_refuse<D>(); return NULL; } return crt_time_conv(*t, MAX_TIME64, true, &tm_buf); }
CDECL ms_tm *tt_crt::tt__localtime64(const int64_t *t) { if (!t) { crt_einval(); return NULL; } return crt_time_conv(*t, MAX_TIME64, true, &tm_buf); }
/* gmtime takes times from -43200 (12 hours before 1970) in msvcrt.dll as in the UCRT on Win11 26100 (Wine's msvcrt
 * time.c 186 and 258 expect XP's NULL/EINVAL); msvcrt.dll caps at _MAX__TIME64_T + 46800 (time.c 319-335) */
template <crt_dll D> static CDECL ms_tm *tt__gmtime64(const int64_t *t) { if (!t) { crt_refuse<D>(); return NULL; } return crt_gmtime_range(*t, UCRT_GMTIME_MIN, MSVCRT_GMTIME64_MAX, &tm_buf, true); }
template <crt_dll D> static CDECL int tt__gmtime64_s(ms_tm *o, const int64_t *t) { return crt_time_conv_s<D>(o, t, UCRT_GMTIME_MIN, MSVCRT_GMTIME64_MAX, false, true); }
CDECL ms_tm *tt_crt::tt__localtime32(const int32_t *t) { if (!t) { crt_einval(); return NULL; } return crt_time_conv(*t, MAX_TIME32, true, &tm_buf); }
template <crt_dll D> static CDECL ms_tm *ucrt__gmtime64(const int64_t *t) { if (!t) { crt_refuse<D>(); return NULL; } return crt_gmtime_range(*t, UCRT_GMTIME_MIN, UCRT_GMTIME64_MAX, &tm_buf, true); }
template <crt_dll D> static CDECL int ucrt__gmtime64_s(ms_tm *o, const int64_t *t) { return crt_time_conv_s<D>(o, t, UCRT_GMTIME_MIN, UCRT_GMTIME64_MAX, false, true); }
/* msvcrt.dll's and the UCRT's alike */
static CDECL int tt__gmtime32_s(ms_tm *o, const int32_t *t)
{
    if (!o) return crt_einval();
    if (!t) { memset(o, 0xFF, sizeof *o); return crt_einval(); }
    int64_t v = *t;
    if (v < UCRT_GMTIME_MIN || v > MAX_TIME32) { memset(o, 0xFF, sizeof *o); errno = EINVAL; return CRT_EINVAL; }
    if (v < 0) {
        /* Windows UCRT _gmtime32_s uses C truncating division on negative t in [-43200, -1] */
        o->tm_year = 70; o->tm_mon = 0; o->tm_mday = 1; o->tm_yday = 0; o->tm_wday = 4; o->tm_isdst = 0;
        o->tm_hour = (int)(v / 3600); o->tm_min = (int)((v % 3600) / 60); o->tm_sec = (int)(v % 60);
        return 0;
    }
    gm_breakdown(v, o);
    return 0;
}
/* _gmtime32_s on a static buffer, as the CRT's own (Wine's msvcrt time.c 186: -1 is 1970 with tm_sec < 0) */
static CDECL ms_tm *tt__gmtime32(const int32_t *t) { if (!t) { crt_einval(); return NULL; } return tt__gmtime32_s(&tm_buf, t) ? NULL : &tm_buf; }
/* the fields as a count of seconds from 1970 (any out-of-range field carries over), normalised back */
static int64_t fields_to_utc(const ms_tm *t)
{
    int64_t mon = t->tm_mon, y = (int64_t)t->tm_year + 1900 + mon / 12;
    mon %= 12; if (mon < 0) { mon += 12; y--; }
    return (days_from_civil(y, (int)mon + 1, 1) + t->tm_mday - 1) * 86400 + (int64_t)t->tm_hour * 3600 + (int64_t)t->tm_min * 60 + t->tm_sec;
}
/* mktime: local fields to a time, the caller's struct normalised in place. tm_isdst > 0 says the fields
 * are summer time, 0 standard time, < 0 "find out". Results before 1970 or past max are -1. */
template <crt_dll D> static int64_t crt_mktime(ms_tm *t, int64_t max, bool local)
{
    if (!t) { crt_refuse<D>(); return -1; }
    int64_t f = fields_to_utc(t), r = f;
    tz_snap s = {};
    if (local) s = tz_snapshot();
    if (local && s.env) {   /* the CRT's arithmetic: the fields plus _timezone, plus _dstbias in summer time */
        ms_tm n; gm_breakdown(f, &n);
        r = f + s.timezone;
        if (t->tm_isdst > 0 || (t->tm_isdst < 0 && s.daylight && tz_us_isindst(&n, s.dstbias))) r += s.dstbias;
    } else if (local) {
        /* Evaluate at standard-time UTC (f + _timezone) so the repeated autumn hour picks standard time and
         * the missing spring hour picks daylight time regardless of zone sign, and shift by _dstbias (TIME-18). */
        int dst = 0, off = host_offset(f + s.timezone, &dst);
        int64_t r_std = dst ? f - off - s.dstbias : f - off;
        if (r_std != f + s.timezone) {
            off = host_offset(r_std, &dst);
            r_std = dst ? f - off - s.dstbias : f - off;
        }
        r = r_std;
        if (t->tm_isdst > 0 || (t->tm_isdst < 0 && dst)) r += s.dstbias;
    }
    if (r < 0 || r > max) return -1;
    ms_tm n;
    if (local) local_breakdown(r, &n); else gm_breakdown(r, &n);
    *t = n;
    return r;
}
template <crt_dll D> static CDECL int64_t tt__mktime64(ms_tm *t) { return crt_mktime<D>(t, MAX_TIME64, true); }
static CDECL int32_t tt__mktime32(ms_tm *t) { return (int32_t)crt_mktime<CRT_SHARED>(t, MAX_TIME32, true); }
static CDECL int64_t tt__mkgmtime64(ms_tm *t) { return crt_mktime<CRT_SHARED>(t, MAX_TIME64, false); }
static CDECL int32_t tt__mkgmtime32(ms_tm *t) { return (int32_t)crt_mktime<CRT_SHARED>(t, MAX_TIME32, false); }
/* the UCRT's common_mktime fails out-of-range dates with errno EINVAL, the fields untouched (Win11) */
template <crt_dll D> static CDECL int64_t ucrt__mktime64(ms_tm *t)
{
    int64_t r = crt_mktime<D>(t, UCRT_GMTIME64_MAX, true);
    if (r == -1) errno = EINVAL;
    return r;
}
static CDECL int64_t ucrt__mkgmtime64(ms_tm *t)
{
    if (!t) { crt_einval(); return -1; }
    int64_t r = fields_to_utc(t);
    if (r < UCRT_GMTIME_MIN || r > UCRT_GMTIME64_MAX) { errno = EINVAL; return -1; }
    ms_tm n;
    gm_breakdown(r, &n);
    if (r < 0) n.tm_wday = (int)((r / 86400 + 4) % 7);
    *t = n;
    return r < 0 ? -1 : r;
}
/* strftime with the LC_TIME names and pictures of td (NULL: the current locale's) as UTF-8; c99: the UCRT */
static bool format_time(std::string &out, const char *f, const ms_tm *t, const crt_lc_time_data *td, bool c99, bool own, crt_dll dll = CRT_SHARED, bool narrow = false, bool ucrt = false)
{
    char tz_buf[64];
    struct tm h; if (t) tm_from_ms(t, &h, true, tz_buf);
    return crt_format_time(out, f, t ? &h : nullptr, td, c99, own, dll, narrow, ucrt);
}
/* buffer, size and format: the UCRT calls the invalid-parameter handler (Wine's source; Windows value
 * unverified), msvcrt.dll only sets errno (Wine's msvcrt time test) */
static bool time_args_ok(bool args, bool c99, crt_dll dll = CRT_SHARED)
{
    if (args) return true;
    if (c99) crt_invalid(dll);
    errno = EINVAL;
    return false;
}
static bool is_ascii(const char *s, size_t n) { unsigned char x = 0; for (size_t i = 0; i < n; i++) x |= (unsigned char)s[i]; return x < 0x80; }
/* the narrow forms: format and result in LC_TIME's code page (the engine works in UTF-8) */
extern "C" bool tt_crt_cp_lead(unsigned cp, unsigned char c);
static size_t format_time_cp(char *b, size_t n, const char *f, const ms_tm *t, const crt_lc_time_data *td, bool c99, void *loc, bool own = true, crt_dll dll = CRT_SHARED, bool ucrt = false)
{
    if (b && n) b[0] = 0;
    if (!time_args_ok(b && n && f && (t || dll != CRT_UCRT), c99, dll)) return 0;   /* no tm: also for a text without a conversion, not in wcsftime (sweep368) */
    unsigned cp = crt_time_cp(loc, ucrt);
    std::string out;
    if (cp == 932 || cp == 936 || cp == 949 || cp == 950) {
        /* DBCS locales: keep lead+next byte pairs literal (even when byte 2 is '%', e.g. "\x82%c") */
        for (const char *p = f; *p; ) {
            if (tt_crt_cp_lead(cp, (unsigned char)*p) && p[1]) {
                out.push_back(p[0]);
                out.push_back(p[1]);
                p += 2;
                continue;
            }
            if (*p != '%') {
                out.push_back(*p++);
                continue;
            }
            const char *s = p++;
            if (*p == '#') p++;
            else if (c99 && (*p == 'E' || *p == 'O') && p[1]) p++;
            if (*p) p++;
            std::string tok(s, (size_t)(p - s)), piece;
            if (!format_time(piece, tok.c_str(), t, td, c99, own, dll, true, ucrt)) return 0;
            if (!is_ascii(piece.data(), piece.size())) {
                std::u16string wo((size_t)tt_utf8_to_utf16(piece.data(), (int)piece.size(), nullptr, 0), u'\0');
                if (!wo.empty()) tt_utf8_to_utf16(piece.data(), (int)piece.size(), (WCHAR *)wo.data(), (int)wo.size());
                piece = crt_to_narrow(cp, (const WCHAR *)wo.data(), wo.size());
            }
            out += piece;
        }
        if (out.size() + 1 > n) { errno = ERANGE; return 0; }
        memcpy(b, out.c_str(), out.size() + 1);
        return out.size();
    }
    std::string fu;
    if (cp != 65001 && !is_ascii(f, strlen(f))) {
        std::u16string wf = crt_to_wide(cp, f, strlen(f));
        char *u = tt_w2u((const WCHAR *)wf.c_str(), -1);
        if (u) fu = u;
        free(u);
        f = fu.c_str();
    }
    if (!format_time(out, f, t, td, c99, own, dll, true, ucrt)) return 0;
    if (cp != 65001 && !is_ascii(out.data(), out.size())) {
        std::u16string wo((size_t)tt_utf8_to_utf16(out.data(), (int)out.size(), nullptr, 0), u'\0');
        if (!wo.empty()) tt_utf8_to_utf16(out.data(), (int)out.size(), (WCHAR *)wo.data(), (int)wo.size());
        out = crt_to_narrow(cp, (const WCHAR *)wo.data(), wo.size());
    }
    if (out.size() + 1 > n) { errno = ERANGE; return 0; }
    memcpy(b, out.c_str(), out.size() + 1);
    return out.size();
}
/* cp: the code page of td's narrow strings (65001: the locale's own block; a _Gettnames copy: LC_TIME's) */
static size_t wformat_time(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t, const crt_lc_time_data *td, bool c99, unsigned cp = 65001, bool own = true, crt_dll dll = CRT_SHARED, bool ucrt = false)
{
    if (b && n) memset(b, 0, 2);
    if (!time_args_ok(b && n && f, c99, dll)) return 0;
    std::string fa = crt_to_narrow(cp, f, tt_wcslen(f)), out;
    if (!format_time(out, fa.c_str(), t, td, c99, own, dll, false, ucrt)) return 0;
    std::u16string w = crt_to_wide(cp, out.data(), out.size());
    if (w.size() + 1 > n) { errno = ERANGE; return 0; }
    memcpy(b, w.data(), w.size() * 2);
    memset(b + w.size(), 0, 2);
    return w.size();
}
static CDECL size_t tt_strftime(char *b, size_t n, const char *f, const ms_tm *t) { return format_time_cp(b, n, f, t, nullptr, false, nullptr, true, CRT_MSVCRT); }
static CDECL size_t tt_wcsftime(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t) { return wformat_time(b, n, f, t, nullptr, false, 65001, true, CRT_MSVCRT); }
static CDECL size_t tt__strftime_l(char *b, size_t n, const char *f, const ms_tm *t, void *l) { return format_time_cp(b, n, f, t, crt_time_data(l), false, l); }
static CDECL size_t tt__wcsftime_l(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t, void *l) { return wformat_time(b, n, f, t, crt_time_data(l), false); }
/* the UCRT's: C99 conversions (table "ucrtbase") */
template <crt_dll D> static CDECL size_t ucrt_strftime(char *b, size_t n, const char *f, const ms_tm *t) { return format_time_cp(b, n, f, t, nullptr, true, nullptr, true, D, true); }
template <crt_dll D> static CDECL size_t ucrt_wcsftime(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t) { return wformat_time(b, n, f, t, nullptr, true, 65001, true, D, true); }
static CDECL size_t ucrt__strftime_l(char *b, size_t n, const char *f, const ms_tm *t, void *l) { return format_time_cp(b, n, f, t, crt_time_data(l, true), true, l, true, CRT_SHARED, true); }
static CDECL size_t ucrt__wcsftime_l(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t, void *l) { return wformat_time(b, n, f, t, crt_time_data(l, true), true, 65001, true, CRT_SHARED, true); }
TT_EXPORTS("ucrtbase", ucrt_ato, { "strtoull", (void *)ucrt_strtoull }, { "wcstoull", (void *)ucrt_wcstoull }, { "_wcstoui64", (void *)ucrt_wcstoull },
    { "_strtoul_l", (void *)ucrt_strtoul_l }, { "_strtoull_l", (void *)ucrt_strtoull_l }, { "_strtoui64_l", (void *)ucrt_strtoull_l },
    { "_wcstoul_l", (void *)ucrt_wcstoul_l }, { "_wcstoull_l", (void *)ucrt_wcstoull_l }, { "_wcstoui64_l", (void *)ucrt_wcstoull_l },
    { "strtoumax", (void *)ucrt_strtoull }, { "wcstoumax", (void *)ucrt_wcstoull },
    { "_strtoumax_l", (void *)ucrt_strtoull_l }, { "_wcstoumax_l", (void *)ucrt_wcstoull_l })
TT_EXPORTS("ucrtbase", ucrt_strftime, { "strftime", (void *)ucrt_strftime<CRT_UCRT> }, { "wcsftime", (void *)ucrt_wcsftime<CRT_UCRT> },
    { "_strftime_l", (void *)ucrt__strftime_l }, { "_wcsftime_l", (void *)ucrt__wcsftime_l }, { "strncmp", (void *)ucrt_strncmp },
    { "_localtime64", (void *)localtime64_<CRT_UCRT> }, { "_gmtime64", (void *)ucrt__gmtime64<CRT_UCRT> }, { "_gmtime64_s", (void *)ucrt__gmtime64_s<CRT_UCRT> },
    { "_mktime64", (void *)ucrt__mktime64<CRT_UCRT> }, { "_mkgmtime64", (void *)ucrt__mkgmtime64 },
    { "_o_strftime", (void *)ucrt_strftime<CRT_SHARED> }, { "_o_wcsftime", (void *)ucrt_wcsftime<CRT_SHARED> }, { "_o__localtime64", (void *)localtime64_<CRT_SHARED> },
    { "_o__gmtime64", (void *)ucrt__gmtime64<CRT_SHARED> }, { "_o__gmtime64_s", (void *)ucrt__gmtime64_s<CRT_SHARED> }, { "_o__mktime64", (void *)ucrt__mktime64<CRT_SHARED> })

/* _Strftime/_Wcsftime: the C++ library passes the time names it got from _Gettnames, or a block of its own. The
   UCRT formats in wide characters and reads only the block's wide strings (a caller may leave the narrow ones NULL):
   give the engine a UTF-8 view of them. */
namespace {
struct TimeDataU8 {
    crt_lc_time_data d;
    char fixed[2048];
    std::string arena;   /* instead of fixed for longer strings: std::put_time comes here per value */
    explicit TimeDataU8(const crt_lc_time_data *s)
    {
        memset(&d, 0, sizeof d);
        if (fill(s, fixed, fixed + sizeof fixed)) return;
        size_t total = 0;
        for (int i = 0; i < count; i++) if (const WCHAR *w = wide(s)[i]) total += (tt_wcslen(w) + 1) * 3;
        arena.resize(total);
        fill(s, arena.data(), arena.data() + total);
    }
    /* from the struct, not from its first array: GCC takes an index past that one for undefined */
    static WCHAR *const *wide(const crt_lc_time_data *s) { return (WCHAR *const *)((const char *)s + offsetof(crt_lc_time_data, W_wday_abbr)); }
    bool fill(const crt_lc_time_data *s, char *p, char *end)
    {
        char **dst = (char **)&d; WCHAR *const *src = wide(s);   /* 7+7+12+12+2+3 pointers, same order in both halves */
        for (int i = 0; i < count; i++) {
            const WCHAR *w = src[i];
            if (!w) continue;
            char *q = p;
            while (q < end && *w && *w < 0x80) *q++ = (char)*w++;   /* names are mostly ASCII */
            if (q < end && !*w) *q++ = 0;
            else { int l = tt_utf16_to_utf8(src[i], -1, p, (int)(end - p)); if (l <= 0) return false; q = p + l; }   /* no room */
            q[-1] = 0; dst[i] = p; p = q;
        }
        return true;
    }
    TimeDataU8(const TimeDataU8 &) = delete;
    enum { count = 7 + 7 + 12 + 12 + 2 + 3 };
};
static_assert(offsetof(crt_lc_time_data, ww_caltype) == TimeDataU8::count * sizeof(char *), "narrow strings of __crt_lc_time_data");
static_assert(offsetof(crt_lc_time_data, W_ww_locale_name) - offsetof(crt_lc_time_data, W_wday_abbr) == TimeDataU8::count * sizeof(WCHAR *), "wide strings of __crt_lc_time_data");
struct TimeDataNarrowU8 {
    crt_lc_time_data d;
    std::vector<std::string> owned;
    TimeDataNarrowU8(const crt_lc_time_data *s, unsigned cp)
    {
        memset(&d, 0, sizeof d);
        d.ww_caltype = s->ww_caltype;
        char **dst = (char **)&d;
        char *const *src = (char *const *)s;
        owned.reserve(TimeDataU8::count);
        for (int i = 0; i < TimeDataU8::count; i++) {
            const char *p = src[i];
            if (!p) continue;
            size_t len = strlen(p);
            if (is_ascii(p, len)) { dst[i] = const_cast<char *>(p); continue; }
            std::u16string w = crt_to_wide(cp, p, len);
            owned.emplace_back(crt_to_narrow(65001, (const WCHAR *)w.data(), w.size()));
            dst[i] = owned.back().data();
        }
    }
    TimeDataNarrowU8(const TimeDataNarrowU8 &) = delete;
};
}
/* msvcrt.dll (and msvcr*): the block's narrow strings. A caller's block never counts as the "C" locale's. */
static CDECL size_t tt__Strftime(char *b, size_t n, const char *f, const ms_tm *t, void *lc)
{
    if (b && n) b[0] = 0;
    if (!time_args_ok(b && n && f, false)) return 0;
    std::string out;
    if (!format_time(out, f, t, (const crt_lc_time_data *)lc, true, false)) return 0;
    if (out.size() + 1 > n) { errno = ERANGE; return 0; }
    memcpy(b, out.c_str(), out.size() + 1);
    return out.size();
}
static CDECL size_t tt__Wcsftime(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t, void *lc)
{
    if (!lc || !b || !n || !f) return wformat_time(b, n, f, t, (const crt_lc_time_data *)lc, true, 65001, false);
    unsigned cp = crt_time_cp(nullptr);
    if (cp == 65001) return wformat_time(b, n, f, t, (const crt_lc_time_data *)lc, true, 65001, false);
    TimeDataNarrowU8 td((const crt_lc_time_data *)lc, cp);
    return wformat_time(b, n, f, t, &td.d, true, 65001, false);
}
static CDECL size_t ucrt__Strftime(char *b, size_t n, const char *f, const ms_tm *t, void *lc)
{
    if (!lc) return format_time_cp(b, n, f, t, nullptr, true, nullptr, true, CRT_SHARED, true);
    TimeDataU8 td((const crt_lc_time_data *)lc);
    return format_time_cp(b, n, f, t, &td.d, true, nullptr, false, CRT_SHARED, true);
}
static CDECL size_t ucrt__Wcsftime(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t, void *lc)
{
    if (!lc) return wformat_time(b, n, f, t, nullptr, true, 65001, true, CRT_SHARED, true);
    TimeDataU8 td((const crt_lc_time_data *)lc);
    return wformat_time(b, n, f, t, &td.d, true, 65001, false, CRT_SHARED, true);
}
TT_EXPORTS("ucrtbase", ucrt_Strftime, { "_Strftime", (void *)ucrt__Strftime }, { "_Wcsftime", (void *)ucrt__Wcsftime })

/* msvcrt.dll's names without a size take 32-bit times on x86 (bug: they were the 64-bit functions
 * there, and time(&t32) wrote 8 bytes) */
TT_EXPORTS("msvcrt", crt_time, TT_X(_Strftime), TT_X(_Wcsftime), TT_X(_strftime_l), TT_X(_wcsftime_l), TT_X(_time64), TT_X(_time32),
    { "time", TT_64 ? (void *)tt__time64 : (void *)tt__time32 }, TT_X(clock), { "_localtime64", (void *)localtime64_<CRT_MSVCRT> }, TT_MSVCRT(_gmtime64), TT_MSVCRT(_gmtime64_s),
    TT_X(_localtime32), { "localtime", TT_64 ? (void *)tt__localtime64 : (void *)tt__localtime32 },
    { "gmtime", TT_64 ? (void *)tt__gmtime64<CRT_SHARED> : (void *)tt__gmtime32 }, { "gmtime_s", TT_64 ? (void *)tt__gmtime64_s<CRT_SHARED> : (void *)tt__gmtime32_s },
    TT_X(_gmtime32), TT_X(_gmtime32_s), TT_X(_mktime32), TT_X(_mkgmtime32), TT_X(wcsftime), TT_MSVCRT(_mktime64),
    { "mktime", TT_64 ? (void *)tt__mktime64<CRT_SHARED> : (void *)tt__mktime32 }, TT_X(_mkgmtime64),
    { "_mkgmtime", TT_64 ? (void *)tt__mkgmtime64 : (void *)tt__mkgmtime32 }, TT_X(strftime), TT_X(_tzset))
