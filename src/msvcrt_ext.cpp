/*
 * Additional msvcrt / UCRT exports:
 *   - Floating-point string conversion: _ecvt, _ecvt_s, _fcvt, _fcvt_s, _gcvt, _gcvt_s, $I10_OUTPUT
 *   - Dynamic loading helpers: _loaddll, _unloaddll, _getdllprocaddr
 *   - Heap diagnostics: _heapwalk, _heapadd, _heapset, _get_sbh_threshold, _set_sbh_threshold
 */
#include "msvcrt_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <limits.h>

namespace {

template <class F> F k32(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }

/* ------------------------------------------------------------------ _ecvt / _fcvt / _gcvt */

constexpr size_t EFCVT_TLS_CAP = 1024;

/* infinity and NaN: the CRT takes their names for digits, rounds them at n characters ("1#QNAN" at 2: "1$") and
   pads them with zeros */
int cvt_special(char *buf, size_t bufsz, double number, int n, int *decpt)
{
    const char *name = isinf(number) ? "1#INF" : signbit(number) ? "1#IND" : "1#QNAN";   /* the negative quiet NaN is the indefinite one */
    size_t len = strlen(name), want = n > 0 ? (size_t)n : 0;
    if (want >= bufsz) { buf[0] = 0; tt_crt_invalid_parameter(); errno = ERANGE; return ERANGE; }
    *decpt = 1;
    for (size_t i = 0; i < want; i++) buf[i] = i < len ? name[i] : '0';
    buf[want] = 0;
    if (want && want < len && name[want] >= '5') buf[want - 1]++;
    return 0;
}

int ecvt_impl(char *buf, size_t bufsz, double number, int ndigits, int *decpt, int *sign)
{
    if (!buf || !decpt || !sign || bufsz == 0) {
        tt_crt_invalid_parameter();
        errno = EINVAL;
        return EINVAL;
    }
    /* Windows _ecvt_s requires ndigits < (int)bufsz (leaves room for NUL; bufsz == 1 is valid when ndigits <= 0) */
    int want = ndigits < 0 ? 0 : ndigits;
    if ((size_t)want >= bufsz) {
        buf[0] = 0;
        tt_crt_invalid_parameter();
        errno = ERANGE;
        return ERANGE;
    }
    *sign = signbit(number) ? 1 : 0;
    if (!isfinite(number)) return cvt_special(buf, bufsz, number, want, decpt);
    double mag = fabs(number);
    if (mag == 0.0) {
        *decpt = 0;
        if (want > 0) memset(buf, '0', (size_t)want);
        buf[want] = 0;
        return 0;
    }
    if (want == 0) {
        /* Format at full double precision to avoid double-rounding when deciding whether leading digit >= 5 */
        char ebuf[64];
        int len = snprintf(ebuf, sizeof ebuf, "%.16e", mag);
        if (len <= 0) { buf[0] = 0; errno = EINVAL; return EINVAL; }
        const char *ep = strchr(ebuf, 'e');
        if (!ep) ep = strchr(ebuf, 'E');
        int exp_val = ep ? atoi(ep + 1) : 0;
        *decpt = exp_val + 1 + (ebuf[0] >= '5' ? 1 : 0);
        buf[0] = 0;
        return 0;
    }
    /* limit internal snprintf precision to avoid absurd allocations while preserving exact requested digits */
    int fmt_prec = want > 350 ? 350 : want;
    std::string tmp((size_t)fmt_prec + 32, '\0');
    int len = snprintf(tmp.data(), tmp.size(), "%.*e", fmt_prec - 1, mag);
    if (len < 0) { buf[0] = 0; errno = EINVAL; return EINVAL; }
    tmp.resize((size_t)len);

    size_t epos = tmp.find('e');
    if (epos == std::string::npos) epos = tmp.find('E');
    int exp_val = (epos != std::string::npos) ? atoi(tmp.c_str() + epos + 1) : 0;

    std::string digits;
    digits.reserve((size_t)want + 1);
    for (size_t i = 0; i < (epos == std::string::npos ? tmp.size() : epos); i++) {
        if (tmp[i] >= '0' && tmp[i] <= '9') digits.push_back(tmp[i]);
    }
    while ((int)digits.size() < want) digits.push_back('0');

    *decpt = exp_val + 1;
    memcpy(buf, digits.data(), (size_t)want);
    buf[want] = 0;
    return 0;
}

/* Check whether a positive value formatted as "%.Ne" has mantissa > 5.0 (strictly > 0.5 * 10^(e+1)) */
bool sci_rounds_up_half(const char *ebuf, const char *ep)
{
    if (ebuf[0] > '5') return true;
    if (ebuf[0] < '5') return false;
    for (const char *p = ebuf + 1; p < ep; p++) {
        if (*p >= '1' && *p <= '9') return true;
    }
    return false;
}

int fcvt_impl(char *buf, size_t bufsz, double number, int ndigits, int *decpt, int *sign, bool secure)
{
    if (!buf || !decpt || !sign || bufsz == 0) {
        if (buf && bufsz) buf[0] = 0;
        tt_crt_invalid_parameter();
        errno = EINVAL;
        return EINVAL;
    }
    *sign = signbit(number) ? 1 : 0;
    if (!isfinite(number)) return cvt_special(buf, bufsz, number, ndigits > 1000 ? 1000 : ndigits + 1, decpt);
    double mag = fabs(number);
    if (ndigits < 0) {
        /* Round directly at 10^(-ndigits) without intermediate integer rounding or signed overflow on -INT_MIN */
        if (mag == 0.0) {
            *decpt = 0;
            buf[0] = 0;
            return 0;
        }
        uint64_t cut = (uint64_t)(-(int64_t)ndigits);
        char ebuf[64];
        int elen = snprintf(ebuf, sizeof ebuf, "%.17e", mag);
        if (elen <= 0) { buf[0] = 0; errno = EINVAL; return EINVAL; }
        const char *ep = strchr(ebuf, 'e');
        if (!ep) ep = strchr(ebuf, 'E');
        int e = ep ? atoi(ep + 1) : 0;
        int64_t int_digits = (int64_t)e + 1;
        if (int_digits < (int64_t)cut) {
            *decpt = (int)int_digits;
            buf[0] = 0;
            return 0;
        }
        if (int_digits == (int64_t)cut) {
            if (!sci_rounds_up_half(ebuf, ep ? ep : ebuf + elen)) {
                *decpt = (int)int_digits;
                buf[0] = 0;
                return 0;
            }
            if (bufsz < 2) {
                buf[0] = 0;
                if (secure) { tt_crt_invalid_parameter(); errno = ERANGE; return ERANGE; }
                *decpt = (int)(cut + 1);
                return 0;
            }
            buf[0] = '1';
            buf[1] = 0;
            *decpt = (int)(cut + 1);
            return 0;
        }
        int keep = (int)(int_digits - (int64_t)cut);
        std::string stmp((size_t)keep + 32, '\0');
        int slen = snprintf(stmp.data(), stmp.size(), "%.*e", keep - 1, mag);
        if (slen <= 0) { buf[0] = 0; errno = EINVAL; return EINVAL; }
        stmp.resize((size_t)slen);
        size_t sepos = stmp.find('e');
        if (sepos == std::string::npos) sepos = stmp.find('E');
        int new_e = (sepos != std::string::npos) ? atoi(stmp.c_str() + sepos + 1) : e;
        std::string out;
        out.reserve((size_t)keep + 2);
        for (size_t i = 0; i < (sepos == std::string::npos ? stmp.size() : sepos); i++) {
            if (stmp[i] >= '0' && stmp[i] <= '9') out.push_back(stmp[i]);
        }
        int want_digits = (new_e + 1) - (int)cut;
        while ((int)out.size() < want_digits) out.push_back('0');
        if (out.size() >= bufsz) {
            if (secure) {
                buf[0] = 0;
                tt_crt_invalid_parameter();
                errno = ERANGE;
                return ERANGE;
            }
            memcpy(buf, out.data(), bufsz - 1);
            buf[bufsz - 1] = 0;
            *decpt = new_e + 1;
            return 0;
        }
        memcpy(buf, out.data(), out.size() + 1);
        *decpt = new_e + 1;
        return 0;
    }

    int frac = ndigits > 350 ? 350 : ndigits;
    int need = snprintf(nullptr, 0, "%.*f", frac, mag);
    if (need < 0) { buf[0] = 0; errno = EINVAL; return EINVAL; }
    std::string tmp((size_t)need + 1, '\0');
    snprintf(tmp.data(), tmp.size(), "%.*f", frac, mag);
    tmp.resize((size_t)need);

    size_t dot = tmp.find('.');
    std::string int_part = (dot == std::string::npos) ? tmp : tmp.substr(0, dot);
    std::string frac_part = (dot == std::string::npos) ? std::string() : tmp.substr(dot + 1);

    /* Strip leading zeros in integer part */
    size_t nz = 0;
    while (nz < int_part.size() && int_part[nz] == '0') nz++;
    std::string out;
    int dp = 0;
    if (nz < int_part.size()) {
        std::string sig_int = int_part.substr(nz);
        dp = (int)sig_int.size();
        out = sig_int + frac_part;
    } else {
        /* magnitude < 1.0 */
        size_t fnz = 0;
        while (fnz < frac_part.size() && frac_part[fnz] == '0') fnz++;
        if (fnz < frac_part.size()) {
            dp = -(int)fnz;
            out = frac_part.substr(fnz);
        } else if (mag != 0.0) {   /* rounded away: no digits, the number's own exponent */
            char ebuf[64];
            snprintf(ebuf, sizeof ebuf, "%.17e", mag);
            dp = atoi(strchr(ebuf, 'e') + 1) + 1;
        } else out = frac_part;    /* 0.000 */
    }
    if (out.size() >= bufsz) {
        if (secure) {
            buf[0] = 0;
            tt_crt_invalid_parameter();
            errno = ERANGE;
            return ERANGE;
        }
        memcpy(buf, out.data(), bufsz - 1);
        buf[bufsz - 1] = 0;
        *decpt = dp;
        return 0;
    }
    memcpy(buf, out.data(), out.size() + 1);
    *decpt = dp;
    return 0;
}

} // namespace

static CDECL int tt__ecvt_s(char *buf, size_t size, double number, int ndigits, int *decpt, int *sign)
{
    return ecvt_impl(buf, size, number, ndigits, decpt, sign);
}
static CDECL char *tt__ecvt(double number, int ndigits, int *decpt, int *sign)
{
    static __thread char tls_buf[EFCVT_TLS_CAP];
    if (!decpt || !sign) { tt_crt_invalid_parameter(); errno = EINVAL; return nullptr; }
    int clamped = ndigits;
    if (clamped > (int)EFCVT_TLS_CAP - 2) clamped = (int)EFCVT_TLS_CAP - 2;
    if (ecvt_impl(tls_buf, sizeof tls_buf, number, clamped, decpt, sign) != 0) return nullptr;
    return tls_buf;
}
static CDECL int tt__fcvt_s(char *buf, size_t size, double number, int ndigits, int *decpt, int *sign)
{
    return fcvt_impl(buf, size, number, ndigits, decpt, sign, true);
}
static CDECL char *tt__fcvt(double number, int ndigits, int *decpt, int *sign)
{
    static __thread char tls_buf[EFCVT_TLS_CAP];
    if (!decpt || !sign) { tt_crt_invalid_parameter(); errno = EINVAL; return nullptr; }
    if (fcvt_impl(tls_buf, sizeof tls_buf, number, ndigits, decpt, sign, false) != 0) return nullptr;
    return tls_buf;
}
static CDECL int tt__gcvt_s(char *buf, size_t size, double number, int digits)
{
    if (!buf || size == 0) {
        tt_crt_invalid_parameter();
        errno = EINVAL;
        return EINVAL;
    }
    if (digits < 0 || (size_t)digits >= size) {
        buf[0] = 0;
        tt_crt_invalid_parameter();
        errno = EINVAL;
        return EINVAL;
    }
    int fmt_digits = digits > 350 ? 350 : digits;
    int len = snprintf(nullptr, 0, "%.*g", fmt_digits, number);
    if (len < 0 || (size_t)len >= size) {
        buf[0] = 0;
        tt_crt_invalid_parameter();
        errno = ERANGE;
        return ERANGE;
    }
    snprintf(buf, size, "%.*g", fmt_digits, number);
    /* apply locale decimal point if non-'.' */
    const char *dp = crt_decimal_point(nullptr);
    if (dp && dp[0] && dp[0] != '.') {
        for (char *p = buf; *p; p++) if (*p == '.') { *p = dp[0]; break; }
    }
    return 0;
}
static CDECL char *tt__gcvt(double number, int digits, char *buf)
{
    if (!buf) { tt_crt_invalid_parameter(); errno = EINVAL; return nullptr; }
    if (digits < 0) digits = 0;
    if (digits > 350) digits = 350;
    sprintf(buf, "%.*g", digits, number);
    const char *dp = crt_decimal_point(nullptr);
    if (dp && dp[0] && dp[0] != '.') {
        for (char *p = buf; *p; p++) if (*p == '.') { *p = dp[0]; break; }
    }
    return buf;
}

/* ------------------------------------------------------------------ $I10_OUTPUT */
struct ms_ldouble { unsigned char ld[10]; };
static_assert(sizeof(ms_ldouble) == 10);
struct ms_i10_output_data {
    short pos;
    char sign;
    BYTE len;
    char str[22]; /* up to 21 digits + NUL */
};
static_assert(sizeof(ms_i10_output_data) == 26);

static CDECL int tt_I10_OUTPUT(ms_ldouble ld80, int prec, int flag, ms_i10_output_data *data)
{
    if (!data) { tt_crt_invalid_parameter(); errno = EINVAL; return 0; }
    uint64_t mant = 0;
    uint16_t exp = 0;
    memcpy(&mant, ld80.ld, 8);
    memcpy(&exp, ld80.ld + 8, 2);

    if ((exp & 0x7fffu) == 0x7fffu) {
        if (mant == 0x8000000000000000ull) strcpy(data->str, "1#INF");
        else strcpy(data->str, (mant & 0x4000000000000000ull) ? "1#QNAN" : "1#SNAN");
        data->pos = 1;
        data->sign = (exp & 0x8000u) ? '-' : ' ';
        data->len = (BYTE)strlen(data->str);
        return 0;
    }

    long double ld = 0.0L;
    memcpy(&ld, ld80.ld, 10);
    if (exp & 0x8000u) {
        data->sign = '-';
        ld = -ld;
    } else {
        data->sign = ' ';
    }

    if (ld == 0.0L) {
        data->pos = 0;
        data->len = 1;
        strcpy(data->str, "0");
        return 1;
    }

    char ebuf[64];
    int elen = snprintf(ebuf, sizeof ebuf, "%.21Le", ld);
    if (elen <= 0) {
        data->pos = 0;
        data->len = 1;
        strcpy(data->str, "0");
        return 1;
    }
    const char *eep = strchr(ebuf, 'e');
    if (!eep) eep = strchr(ebuf, 'E');
    int e0 = eep ? atoi(eep + 1) : 0;

    int64_t p64 = prec;
    if (flag & 1) p64 += (int64_t)e0 + 1;
    p64--;
    if (p64 + 1 > 21) {
        prec = 20;
    } else if (p64 == -1) {
        if (sci_rounds_up_half(ebuf, eep ? eep : ebuf + elen)) {
            data->pos = (short)(e0 + 2);
            data->len = 1;
            strcpy(data->str, "1");
        } else {
            data->pos = 0;
            data->len = 1;
            strcpy(data->str, "0");
        }
        return 1;
    } else if (p64 < -1) {
        data->pos = 0;
        data->len = 1;
        strcpy(data->str, "0");
        return 1;
    } else {
        prec = (int)p64;
    }

    char buf[64];
    int n = snprintf(buf, sizeof buf, "%.*Le", prec, ld);
    if (n <= 0) {
        data->pos = 0;
        data->len = 1;
        strcpy(data->str, "0");
        return 1;
    }
    char *ep = strchr(buf, 'e');
    if (!ep) ep = strchr(buf, 'E');
    int e_val = ep ? atoi(ep + 1) : 0;

    char digits[24];
    int dlen = 0;
    for (char *p = buf; p < (ep ? ep : buf + n) && dlen < 21; p++) {
        if (*p >= '0' && *p <= '9') digits[dlen++] = *p;
    }
    int orig_dlen = dlen;
    while (dlen > 1 && digits[dlen - 1] == '0') dlen--;
    digits[dlen] = 0;

    data->pos = (short)(digits[0] != '0' ? (e_val + 1) : 0);
    data->len = (BYTE)dlen;
    memcpy(data->str, digits, (size_t)dlen + 1);
    /* Preserve stripped trailing zero slots after NUL (msvcrt $I10_OUTPUT layout) */
    if (orig_dlen > dlen) {
        int rem = orig_dlen - dlen;
        if (dlen + 1 + rem <= 22)
            memset(data->str + dlen + 1, '0', (size_t)rem);
    }
    return 1;
}

/* ------------------------------------------------------------------ _loaddll / _unloaddll / _getdllprocaddr */
static CDECL intptr_t tt__loaddll(const char *name)
{
    if (!name) return 0;
    WCHAR *w = tt_acp2w(name, -1);
    if (!w) return 0;
    HMODULE h = k32<HMODULE (WINAPI *)(const WCHAR *)>("LoadLibraryW")(w);
    free(w);
    return (intptr_t)h;
}
static CDECL int tt__unloaddll(intptr_t dll)
{
    if (k32<BOOL (WINAPI *)(HMODULE)>("FreeLibrary")((HMODULE)dll)) return 0;
    DWORD err = k32<DWORD (WINAPI *)(void)>("GetLastError")();
    crt_dosmaperr(err);
    return (int)err;
}
static CDECL void *tt__getdllprocaddr(intptr_t dll, const char *name, intptr_t ordinal)
{
    auto gpa = k32<void *(WINAPI *)(HMODULE, const char *)>("GetProcAddress");
    if (name) {
        if (ordinal != -1) return nullptr;
        return gpa((HMODULE)dll, name);
    }
    if (ordinal < 0 || ordinal > 0xFFFF) return nullptr;
    return gpa((HMODULE)dll, (const char *)(uintptr_t)(unsigned short)ordinal);
}

/* ------------------------------------------------------------------ heap diagnostics */
struct ms_heapinfo { int *_pentry; size_t _size; int _useflag; };
struct win_phe {
    void *lpData;
    DWORD cbData;
    BYTE cbOverhead;
    BYTE iRegionIndex;
    WORD wFlags;
    union {
        struct { HANDLE hMem; DWORD dwReserved[3]; } Block;
        struct { DWORD dwCommittedSize, dwUnCommittedSize; void *lpFirstBlock, *lpLastBlock; } Region;
    };
};

static CDECL int tt__heapwalk(ms_heapinfo *next)
{
    if (!next) { tt_crt_invalid_parameter(); errno = EINVAL; return -1 /* _HEAPBADBEGIN */; }
    HANDLE heap = k32<HANDLE (WINAPI *)(void)>("GetProcessHeap")();
    auto hv = k32<BOOL (WINAPI *)(HANDLE, DWORD, const void *)>("HeapValidate");
    auto hw = k32<BOOL (WINAPI *)(HANDLE, win_phe *)>("HeapWalk");
    auto gle = k32<DWORD (WINAPI *)(void)>("GetLastError");

    win_phe phe = {};
    phe.lpData = next->_pentry;
    phe.cbData = (DWORD)next->_size;
    phe.wFlags = (next->_useflag == 1 /* _USEDENTRY */) ? 0x0004 /* PROCESS_HEAP_ENTRY_BUSY */ : 0;

    if (phe.lpData && (phe.wFlags & 0x0004) && hv && !hv(heap, 0, phe.lpData)) {
        crt_dosmaperr(gle ? gle() : 87);
        return -4 /* _HEAPBADNODE */;
    }
    for (;;) {
        if (!hw || !hw(heap, &phe)) {
            DWORD err = gle ? gle() : 259;
            if (err == 259 /* ERROR_NO_MORE_ITEMS */) return -5 /* _HEAPEND */;
            crt_dosmaperr(err);
            return -4 /* _HEAPBADNODE */;
        }
        if (phe.wFlags & (0x0001 /* REGION */ | 0x0002 /* UNCOMMITTED */)) continue;
        next->_pentry = (int *)phe.lpData;
        next->_size = phe.cbData;
        next->_useflag = (phe.wFlags & 0x0004) ? 1 /* _USEDENTRY */ : 0 /* _FREEENTRY */;
        return -2 /* _HEAPOK */;
    }
}
static CDECL int tt__heapset(unsigned value)
{
    (void)value;
    HANDLE heap = k32<HANDLE (WINAPI *)(void)>("GetProcessHeap")();
    auto hl = k32<BOOL (WINAPI *)(HANDLE)>("HeapLock");
    auto hu = k32<BOOL (WINAPI *)(HANDLE)>("HeapUnlock");
    if (hl && !hl(heap)) return -1 /* _HEAPBADBEGIN */;
    ms_heapinfo hi = {};
    int r;
    while ((r = tt__heapwalk(&hi)) == -2 /* _HEAPOK */) {
        /* Validate walked heap entries under HeapLock; never overwrite intrusive free-list metadata */
    }
    if (hu) hu(heap);
    return r == -5 /* _HEAPEND */ ? -2 /* _HEAPOK */ : r;
}
static CDECL int tt__heapadd(void *mem, size_t size)
{
    (void)mem; (void)size;
    errno = 40 /* ENOSYS */;
    return -1;
}
static size_t crt_sbh_threshold;
static CDECL size_t tt__get_sbh_threshold(void) { return __atomic_load_n(&crt_sbh_threshold, __ATOMIC_ACQUIRE); }
static CDECL int tt__set_sbh_threshold(size_t threshold)
{
#ifdef __x86_64__
    (void)threshold;
    return 0;
#else
    if (threshold > 1016) return 0;
    size_t aligned = (threshold + 0xfu) & ~(size_t)0xfu;
    __atomic_store_n(&crt_sbh_threshold, aligned, __ATOMIC_RELEASE);
    return 1;
#endif
}

/* ---- Console _cgets_s / _cgetws_s / _cprintf_s / _cprintf_p_l / __conio_common_vc*scanf / _winput_s / _woutput_s ---- */
static CDECL int tt__cgets_s(char *buf, size_t size, size_t *read_out)
{
    if (!read_out || !buf || size == 0) {
        if (buf && size > 0) buf[0] = 0;
        if (read_out) *read_out = 0;
        tt_crt_invalid_parameter();
        errno = EINVAL;
        return EINVAL;
    }
    *read_out = 0;
    auto pGch = (int (CDECL *)(void))tt_builtin_lookup("msvcrt", "_getche");
    size_t n = 0;
    while (n + 1 < size) {
        int ch = pGch ? pGch() : -1;
        if (ch < 0 || ch == '\r' || ch == '\n') break;
        buf[n++] = (char)ch;
    }
    buf[n] = 0;
    *read_out = n;
    return 0;
}

static CDECL int tt__cgetws_s(WCHAR *buf, size_t size, size_t *read_out)
{
    if (!read_out || !buf || size == 0) {
        if (buf && size > 0) buf[0] = 0;
        if (read_out) *read_out = 0;
        tt_crt_invalid_parameter();
        errno = EINVAL;
        return EINVAL;
    }
    *read_out = 0;
    auto pGch = (int (CDECL *)(void))tt_builtin_lookup("msvcrt", "_getwche");
    size_t n = 0;
    while (n + 1 < size) {
        int ch = pGch ? pGch() : -1;
        if (ch < 0 || ch == '\r' || ch == '\n') break;
        buf[n++] = (WCHAR)ch;
    }
    buf[n] = 0;
    *read_out = n;
    return 0;
}

static CDECL int tt__vcprintf_s_l(const char *fmt, void *loc, void *ap)
{
    auto fn = (int (CDECL *)(uint64_t, const char *, void *, void *))tt_builtin_lookup("ucrtbase", "__conio_common_vcprintf_s");
    return fn ? fn(0, fmt, loc, ap) : -1;
}
static CDECL int tt__vcprintf_s(const char *fmt, void *ap) { return tt__vcprintf_s_l(fmt, nullptr, ap); }
static CDECL int tt__cprintf_s_l(const char *fmt, void *loc, ...)
{
    tt_va_list ap; tt_va_start(ap, loc);
    int r = tt__vcprintf_s_l(fmt, loc, (void *)ap);
    tt_va_end(ap);
    return r;
}
static CDECL int tt__cprintf_s(const char *fmt, ...)
{
    tt_va_list ap; tt_va_start(ap, fmt);
    int r = tt__vcprintf_s_l(fmt, nullptr, (void *)ap);
    tt_va_end(ap);
    return r;
}
static CDECL int tt__vcprintf_p_l(const char *fmt, void *loc, void *ap)
{
    auto fn = (int (CDECL *)(uint64_t, const char *, void *, void *))tt_builtin_lookup("ucrtbase", "__conio_common_vcprintf_p");
    return fn ? fn(0, fmt, loc, ap) : -1;
}
static CDECL int tt__cprintf_p_l(const char *fmt, void *loc, ...)
{
    tt_va_list ap; tt_va_start(ap, loc);
    int r = tt__vcprintf_p_l(fmt, loc, (void *)ap);
    tt_va_end(ap);
    return r;
}

static CDECL int tt__vcwprintf_s_l(const WCHAR *fmt, void *loc, void *ap)
{
    auto fn = (int (CDECL *)(uint64_t, const WCHAR *, void *, void *))tt_builtin_lookup("ucrtbase", "__conio_common_vcwprintf_s");
    return fn ? fn(0, fmt, loc, ap) : -1;
}
static CDECL int tt__vcwprintf_s(const WCHAR *fmt, void *ap) { return tt__vcwprintf_s_l(fmt, nullptr, ap); }
static CDECL int tt__cwprintf_s_l(const WCHAR *fmt, void *loc, ...)
{
    tt_va_list ap; tt_va_start(ap, loc);
    int r = tt__vcwprintf_s_l(fmt, loc, (void *)ap);
    tt_va_end(ap);
    return r;
}
static CDECL int tt__cwprintf_s(const WCHAR *fmt, ...)
{
    tt_va_list ap; tt_va_start(ap, fmt);
    int r = tt__vcwprintf_s_l(fmt, nullptr, (void *)ap);
    tt_va_end(ap);
    return r;
}
static CDECL int tt__vcwprintf_p_l(const WCHAR *fmt, void *loc, void *ap)
{
    auto fn = (int (CDECL *)(uint64_t, const WCHAR *, void *, void *))tt_builtin_lookup("ucrtbase", "__conio_common_vcwprintf_p");
    return fn ? fn(0, fmt, loc, ap) : -1;
}
static CDECL int tt__cwprintf_p_l(const WCHAR *fmt, void *loc, ...)
{
    tt_va_list ap; tt_va_start(ap, loc);
    int r = tt__vcwprintf_p_l(fmt, loc, (void *)ap);
    tt_va_end(ap);
    return r;
}

static CDECL int tt___conio_common_vcscanf(uint64_t opt, const char *fmt, void *loc, void *ap)
{
    if (!fmt) { tt_crt_invalid_parameter(); errno = EINVAL; return -1; }
    char line[1024] = {};
    size_t got = 0;
    tt__cgets_s(line, sizeof line, &got);
    auto fn = (int (CDECL *)(uint64_t, const char *, size_t, const char *, void *, void *))
        tt_builtin_lookup("ucrtbase", "__stdio_common_vsscanf");
    return fn ? fn(opt, line, got, fmt, loc, ap) : -1;
}

static CDECL int tt___conio_common_vcwscanf(uint64_t opt, const WCHAR *fmt, void *loc, void *ap)
{
    if (!fmt) { tt_crt_invalid_parameter(); errno = EINVAL; return -1; }
    WCHAR line[1024] = {};
    size_t got = 0;
    tt__cgetws_s(line, 1024, &got);
    auto fn = (int (CDECL *)(uint64_t, const WCHAR *, size_t, const WCHAR *, void *, void *))
        tt_builtin_lookup("ucrtbase", "__stdio_common_vswscanf");
    return fn ? fn(opt, line, got, fmt, loc, ap) : -1;
}

static CDECL int tt__woutput_s(void *stream, const WCHAR *fmt, void *ap)
{
    auto fn = (int (CDECL *)(void *, const WCHAR *, void *))tt_builtin_lookup("msvcrt", "vfwprintf_s");
    return fn ? fn(stream, fmt, ap) : -1;
}

static CDECL int tt__winput_s(void *stream, const WCHAR *fmt, void *ap)
{
    auto fn = (int (CDECL *)(uint64_t, void *, const WCHAR *, void *, void *))
        tt_builtin_lookup("ucrtbase", "__stdio_common_vfwscanf");
    return fn ? fn(1ull /* _CRT_INTERNAL_SCANF_SECURECRT */, stream, fmt, nullptr, ap) : -1;
}

static CDECL WCHAR *tt_cgetws_fwd(WCHAR *s)
{
    auto fn = (WCHAR *(CDECL *)(WCHAR *))tt_builtin_lookup("msvcrt", "_cgetws");
    return fn ? fn(s) : nullptr;
}

TT_EXPORTS("ucrtbase", ucrt_conio_ext,
    TT_X(__conio_common_vcscanf), TT_X(__conio_common_vcwscanf),
    { "_o___conio_common_vcscanf", (void *)tt___conio_common_vcscanf },
    { "_o___conio_common_vcwscanf", (void *)tt___conio_common_vcwscanf },
    { "_o__cgets_s", (void *)tt__cgets_s },
    { "_o__cgetws", (void *)tt_cgetws_fwd },
    { "_o__cgetws_s", (void *)tt__cgetws_s })

TT_EXPORTS("msvcrt", msvcrt_ext,
    TT_X(_ecvt), TT_X(_ecvt_s), TT_X(_fcvt), TT_X(_fcvt_s), TT_X(_gcvt), TT_X(_gcvt_s),
    { "$I10_OUTPUT", (void *)tt_I10_OUTPUT },
    TT_X(_loaddll), TT_X(_unloaddll), TT_X(_getdllprocaddr),
    TT_X(_heapwalk), TT_X(_heapset), TT_X(_heapadd), TT_X(_get_sbh_threshold), TT_X(_set_sbh_threshold),
    TT_X(_cgets_s), TT_X(_cgetws_s),
    TT_X(_cprintf_p_l), TT_X(_cprintf_s), TT_X(_cprintf_s_l),
    TT_X(_vcprintf_p_l), TT_X(_vcprintf_s), TT_X(_vcprintf_s_l),
    TT_X(_cwprintf_p_l), TT_X(_cwprintf_s), TT_X(_cwprintf_s_l),
    TT_X(_vcwprintf_p_l), TT_X(_vcwprintf_s), TT_X(_vcwprintf_s_l),
    TT_X(_winput_s), TT_X(_woutput_s))
