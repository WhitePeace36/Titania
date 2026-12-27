#ifndef TITANIA_SEQ_FUZZ_COMMON_H
#define TITANIA_SEQ_FUZZ_COMMON_H

/*
 * Shared Deterministic Stateful Sequence Fuzzer Harness (Phase 7.2 / Phase 8 3-Stage)
 * Compiles cleanly with x86_64-w64-mingw32-gcc, i686-w64-mingw32-gcc, and MSVC on Win11 10.0.26100.
 */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

/* ---- Deterministic xorshift64* PRNG ---- */

typedef struct sf_rng_t {
    uint64_t s;
} sf_rng_t;

static inline void sf_rng_seed(sf_rng_t *r, uint64_t seed) {
    uint64_t z = seed + 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    z = z ^ (z >> 31);
    r->s = z ? z : 0x2545F4914F6CDD1DULL;
}

static inline uint64_t sf_rng_u64(sf_rng_t *r) {
    uint64_t x = r->s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static inline uint32_t sf_rng_u32(sf_rng_t *r) {
    return (uint32_t)(sf_rng_u64(r) >> 32);
}

static inline uint32_t sf_rng_range(sf_rng_t *r, uint32_t lo, uint32_t hi) {
    if (hi <= lo) return lo;
    return lo + (sf_rng_u32(r) % (hi - lo + 1u));
}

static inline int sf_rng_pct(sf_rng_t *r, uint32_t pct) {
    return (sf_rng_u32(r) % 100u) < pct;
}

/* ---- Config & CLI parsing ---- */

#ifndef SF_DEFAULT_SEEDS
#define SF_DEFAULT_SEEDS 32u
#endif
#ifndef SF_DEFAULT_STEPS
#define SF_DEFAULT_STEPS 32u
#endif
#ifndef SF_HEAVY_SEEDS
#define SF_HEAVY_SEEDS 220u
#endif

#define SF_STAGE_1   (1u << 0)
#define SF_STAGE_2   (1u << 1)
#define SF_STAGE_3   (1u << 2)
#define SF_STAGE_ALL (SF_STAGE_1 | SF_STAGE_2 | SF_STAGE_3)

typedef struct sf_config_t {
    uint64_t seed_start;
    uint32_t num_seeds;
    uint32_t steps;
    uint32_t stage_mask;
    int      diff_log;
    int      diff_jsonl;
    int      heavy;
    int      verbose;
    int      single_seed;
    DWORD    watchdog_ms;
    char     pool_filter[64];
    /* Runtime telemetry for failure / watchdog reporting */
    const char *cur_pool;
    uint64_t    cur_seed;
    uint32_t    cur_step;
    const char *cur_op;
    uint32_t    failures;
    uint64_t    total_steps;
    uint64_t    total_seeds;
} sf_config_t;

static inline uint32_t sf_parse_stage_mask(const char *s) {
    if (!s || strcmp(s, "all") == 0) return SF_STAGE_ALL;
    uint32_t m = 0;
    int expect_digit = 1;
    for (const char *p = s; *p; p++) {
        if (expect_digit) {
            if (*p == '1')      m |= SF_STAGE_1;
            else if (*p == '2') m |= SF_STAGE_2;
            else if (*p == '3') m |= SF_STAGE_3;
            else return 0;
            expect_digit = 0;
        } else {
            if (*p != ',') return 0;
            expect_digit = 1;
        }
    }
    return expect_digit ? 0 : m;
}

static inline void sf_config_init(sf_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->seed_start  = 1;
    cfg->num_seeds   = SF_DEFAULT_SEEDS;
    cfg->steps       = SF_DEFAULT_STEPS;
    cfg->stage_mask  = SF_STAGE_ALL;
    cfg->watchdog_ms = 60000;
    strcpy(cfg->pool_filter, "all");
}

static inline int sf_parse_args(sf_config_t *cfg, int argc, char **argv) {
    int explicit_seeds = 0;
    int explicit_steps = 0;
    sf_config_init(cfg);

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--seed") == 0 && i + 1 < argc) {
            cfg->seed_start  = strtoull(argv[++i], NULL, 0);
            cfg->num_seeds   = 1;
            cfg->single_seed = 1;
            explicit_seeds   = 1;
        } else if (strcmp(a, "--seed-start") == 0 && i + 1 < argc) {
            cfg->seed_start = strtoull(argv[++i], NULL, 0);
        } else if (strcmp(a, "--seeds") == 0 && i + 1 < argc) {
            cfg->num_seeds = (uint32_t)strtoul(argv[++i], NULL, 0);
            explicit_seeds = 1;
        } else if (strcmp(a, "--steps") == 0 && i + 1 < argc) {
            cfg->steps     = (uint32_t)strtoul(argv[++i], NULL, 0);
            explicit_steps = 1;
        } else if (strcmp(a, "--pool") == 0 && i + 1 < argc) {
            snprintf(cfg->pool_filter, sizeof(cfg->pool_filter), "%s", argv[++i]);
        } else if (strcmp(a, "--stage") == 0 && i + 1 < argc) {
            uint32_t m = sf_parse_stage_mask(argv[++i]);
            if (m == 0) {
                fprintf(stderr, "invalid --stage value: %s (expected 1|2|3|all)\n", argv[i]);
                return -1;
            }
            cfg->stage_mask = m;
        } else if (strcmp(a, "--heavy") == 0) {
            cfg->heavy = 1;
            if (!explicit_seeds) cfg->num_seeds = SF_HEAVY_SEEDS;
            if (!explicit_steps) cfg->steps     = 48;
            cfg->watchdog_ms = 240000;
        } else if (strcmp(a, "--diff-log") == 0) {
            cfg->diff_log = 1;
        } else if (strcmp(a, "--diff-jsonl") == 0) {
            cfg->diff_log   = 1;
            cfg->diff_jsonl = 1;
        } else if (strcmp(a, "--watchdog-ms") == 0 && i + 1 < argc) {
            cfg->watchdog_ms = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(a, "--verbose") == 0 || strcmp(a, "-v") == 0) {
            cfg->verbose = 1;
        } else if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            printf("Usage: %s [--seed N | --seed-start N --seeds K] [--steps M] "
                   "[--pool name|all] [--stage 1|2|3|all] [--heavy] "
                   "[--diff-log | --diff-jsonl] [--watchdog-ms MS] [--verbose]\n", argv[0]);
            return 1;
        }
    }
    if (cfg->num_seeds == 0) cfg->num_seeds = 1;
    if (cfg->steps == 0)     cfg->steps     = 1;
    return 0;
}

static inline int sf_pool_enabled(const sf_config_t *cfg, const char *name) {
    return strcmp(cfg->pool_filter, "all") == 0 || strcmp(cfg->pool_filter, name) == 0;
}

static inline int sf_stage_enabled(const sf_config_t *cfg, uint32_t stage_bit) {
    return (cfg->stage_mask & stage_bit) != 0;
}

/* ---- LastError Sentinel & Deterministic Hashing ---- */

#define SF_GLE_SENTINEL 0x55AA1234UL

static inline void sf_gle_arm(void) {
    SetLastError(SF_GLE_SENTINEL);
}

static inline DWORD sf_gle_read(void) {
    return GetLastError();
}

static inline uint64_t sf_hash_bytes(const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    uint64_t h = 0xCBF29CE484222325ULL;
    if (!b) return h;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)b[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

/* ---- Portable SEH / VEH Exception Capture ---- */

static inline int sf_exc_catchable(DWORD c) {
    return c == EXCEPTION_ACCESS_VIOLATION ||
           c == EXCEPTION_IN_PAGE_ERROR ||
           c == EXCEPTION_DATATYPE_MISALIGNMENT ||
           c == EXCEPTION_INT_DIVIDE_BY_ZERO ||
           c == EXCEPTION_PRIV_INSTRUCTION ||
           c == EXCEPTION_ILLEGAL_INSTRUCTION ||
           c == EXCEPTION_ARRAY_BOUNDS_EXCEEDED ||
           c == EXCEPTION_INT_OVERFLOW ||
           c == 0xC0000008UL || /* STATUS_INVALID_HANDLE */
           c == 0xC000000DUL || /* STATUS_INVALID_PARAMETER */
           c == 0xC0000235UL;   /* STATUS_HANDLE_NOT_CLOSABLE */
}

#if defined(_MSC_VER)
static inline int  sf_veh_begin(void) { return 1; }
static inline void sf_veh_end(void)   {}

#define SF_TRY \
    do { \
        __try {
#define SF_CATCH(code_var) \
        } __except(sf_exc_catchable(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { \
            (code_var) = GetExceptionCode();
#define SF_TRY_END \
        } \
    } while (0)
#else
static __thread jmp_buf * volatile t_sf_try_jmp = NULL;
static __thread volatile DWORD     t_sf_try_code = 0;
static PVOID volatile              g_sf_try_veh = NULL;

#if defined(__GNUC__) || defined(__clang__)
__attribute__((unused))
#endif
static LONG CALLBACK sf_try_veh_proc(EXCEPTION_POINTERS *ep) {
    jmp_buf *jb = t_sf_try_jmp;
    if (jb && ep && ep->ExceptionRecord) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (sf_exc_catchable(c)) {
            t_sf_try_jmp  = NULL;
            t_sf_try_code = c;
            longjmp(*jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static inline int sf_veh_begin(void) {
    if (InterlockedCompareExchangePointer(&g_sf_try_veh, NULL, NULL) != NULL)
        return 1;
    PVOID h = AddVectoredExceptionHandler(1, sf_try_veh_proc);
    if (!h) return 0;
    if (InterlockedCompareExchangePointer(&g_sf_try_veh, h, NULL) != NULL)
        RemoveVectoredExceptionHandler(h);
    return 1;
}

static inline void sf_veh_end(void) {
    PVOID h = InterlockedExchangePointer(&g_sf_try_veh, NULL);
    if (h) RemoveVectoredExceptionHandler(h);
}

#define SF_TRY \
    do { \
        jmp_buf _sf_jb; \
        jmp_buf * volatile _sf_prev = t_sf_try_jmp; \
        sf_veh_begin(); \
        t_sf_try_code = 0; \
        if (setjmp(_sf_jb) == 0) { \
            t_sf_try_jmp = &_sf_jb;
#define SF_CATCH(code_var) \
            t_sf_try_jmp = _sf_prev; \
        } else { \
            t_sf_try_jmp = _sf_prev; \
            (code_var) = t_sf_try_code;
#define SF_TRY_END \
        } \
    } while (0)
#endif

/* ---- Deterministic Stage 3 Binary Blob Mutator ---- */

static inline size_t sf_mutate_blob(sf_rng_t *r, uint8_t *buf, size_t len, size_t cap) {
    static const uint8_t  kBytes[6] = { 0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF };
    static const uint16_t kU16[6]   = { 0x0000u, 0x0001u, 0x7FFFu, 0x8000u, 0xFFFEu, 0xFFFFu };
    static const uint32_t kU32[6]   = { 0u, 1u, 0x0000FFFFu, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFFu };
    if (!buf || cap == 0) return 0;
    if (len > cap) len = cap;
    uint32_t nmut = 1u + (sf_rng_u32(r) % 3u);
    for (uint32_t m = 0; m < nmut; m++) {
        uint32_t op = sf_rng_u32(r) % 7u;
        if (op == 0 && len > 0) {
            /* Bit flip */
            size_t off = (size_t)(sf_rng_u64(r) % len);
            buf[off] ^= (uint8_t)(1u << (sf_rng_u32(r) & 7u));
        } else if (op == 1 && len > 0) {
            /* Boundary byte overwrite */
            size_t off = (size_t)(sf_rng_u64(r) % len);
            buf[off] = kBytes[sf_rng_u32(r) % 6u];
        } else if (op == 2 && len >= 2) {
            /* 16-bit boundary / length-field corruption */
            size_t off = (size_t)(sf_rng_u64(r) % (len - 1));
            uint16_t v = kU16[sf_rng_u32(r) % 6u];
            memcpy(buf + off, &v, sizeof(v));
        } else if (op == 3 && len >= 4) {
            /* 32-bit boundary / length-field corruption */
            size_t off = (size_t)(sf_rng_u64(r) % (len - 3));
            uint32_t v = kU32[sf_rng_u32(r) % 6u];
            memcpy(buf + off, &v, sizeof(v));
        } else if (op == 4 && len > 0) {
            /* Truncation */
            len = (size_t)(sf_rng_u64(r) % len);
        } else if (op == 5 && len < cap) {
            /* Grow with deterministic bytes */
            size_t room = cap - len;
            size_t add = 1 + (size_t)(sf_rng_u64(r) % (room < 64 ? room : 64));
            for (size_t i = 0; i < add; i++)
                buf[len + i] = (uint8_t)(sf_rng_u32(r) & 0xFFu);
            len += add;
        } else if (op == 6 && len >= 2) {
            /* Intra-blob splice */
            size_t src = (size_t)(sf_rng_u64(r) % len);
            size_t dst = (size_t)(sf_rng_u64(r) % len);
            size_t rem = len - (src > dst ? src : dst);
            size_t cnt = 1 + (size_t)(sf_rng_u64(r) % (rem < 16 ? rem : 16));
            memmove(buf + dst, buf + src, cnt);
        }
    }
    return len;
}

/* ---- Normalized Differential Logging (no volatile pointers/PIDs/timestamps) ---- */

static inline void sf_set_ctx(sf_config_t *cfg, const char *pool, uint64_t seed,
                              uint32_t step, const char *op) {
    cfg->cur_pool = pool;
    cfg->cur_seed = seed;
    cfg->cur_step = step;
    cfg->cur_op   = op;
}

static inline void sf_log_step(sf_config_t *cfg, const char *pool, uint64_t seed,
                               uint32_t step, const char *op, int64_t ret,
                               DWORD gle, const char *extra_fmt, ...) {
    cfg->total_steps++;
    if (!cfg->diff_log) return;

    char extra[256];
    extra[0] = '\0';
    if (extra_fmt && extra_fmt[0]) {
        va_list ap;
        va_start(ap, extra_fmt);
        vsnprintf(extra, sizeof(extra), extra_fmt, ap);
        va_end(ap);
    }

    if (cfg->diff_jsonl) {
        printf("{\"pool\":\"%s\",\"seed\":%llu,\"step\":%u,\"op\":\"%s\","
               "\"ret\":%lld,\"gle\":%lu,\"extra\":\"%s\"}\n",
               pool, (unsigned long long)seed, (unsigned)step, op,
               (long long)ret, (unsigned long)gle, extra);
    } else {
        printf("DIFF\t%s\t%llu\t%u\t%s\t%lld\t%lu\t%s\n",
               pool, (unsigned long long)seed, (unsigned)step, op,
               (long long)ret, (unsigned long)gle, extra);
    }
    fflush(stdout);
}

/* ---- Failure Reporting ---- */

static inline void sf_fail(sf_config_t *cfg, const char *pool, uint64_t seed,
                           uint32_t step, const char *op, const char *fmt, ...) {
    cfg->failures++;
    fprintf(stderr, "FAIL [%s seed=%llu step=%u op=%s]: ",
            pool ? pool : "?", (unsigned long long)seed, (unsigned)step,
            op ? op : "?");
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\n");
    fflush(stderr);
}

#define SF_CHECK(cfg, pool, seed, step, op, cond, ...) do { \
    if (!(cond)) { \
        sf_fail((cfg), (pool), (seed), (step), (op), __VA_ARGS__); \
        return 0; \
    } \
} while (0)

#define SF_CHECK_CONT(cfg, pool, seed, step, op, cond, ...) do { \
    if (!(cond)) { \
        sf_fail((cfg), (pool), (seed), (step), (op), __VA_ARGS__); \
    } \
} while (0)

/* ---- Safety Deadlock Watchdog ---- */

static volatile LONG g_sf_watchdog_stop = 0;

static DWORD WINAPI sf_watchdog_proc(LPVOID arg) {
    sf_config_t *cfg = (sf_config_t *)arg;
    DWORD elapsed = 0;
    const DWORD slice = 100;
    while (elapsed < cfg->watchdog_ms) {
        if (InterlockedCompareExchange(&g_sf_watchdog_stop, 0, 0))
            return 0;
        Sleep(slice);
        elapsed += slice;
    }
    if (!InterlockedCompareExchange(&g_sf_watchdog_stop, 0, 0)) {
        fprintf(stderr,
                "WATCHDOG TIMEOUT (%lums) at pool=%s seed=%llu step=%u op=%s\n",
                (unsigned long)cfg->watchdog_ms,
                cfg->cur_pool ? cfg->cur_pool : "?",
                (unsigned long long)cfg->cur_seed,
                (unsigned)cfg->cur_step,
                cfg->cur_op ? cfg->cur_op : "?");
        fflush(stderr);
        ExitProcess(99);
    }
    return 0;
}

static inline HANDLE sf_watchdog_start(sf_config_t *cfg) {
    InterlockedExchange(&g_sf_watchdog_stop, 0);
    return CreateThread(NULL, 0, sf_watchdog_proc, cfg, 0, NULL);
}

static inline void sf_watchdog_stop(HANDLE h) {
    InterlockedExchange(&g_sf_watchdog_stop, 1);
    if (h) {
        WaitForSingleObject(h, 2000);
        CloseHandle(h);
    }
}

/* ---- Portable Temp Directory Helpers ---- */

static inline int sf_make_temp_dir(WCHAR *out, DWORD cap, const WCHAR *tag) {
    WCHAR base[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    if (n == 0 || n >= MAX_PATH) return 0;
    DWORD pid = GetCurrentProcessId();
    static volatile LONG s_seq = 0;
    LONG seq = InterlockedIncrement(&s_seq);
    int w = _snwprintf(out, cap, L"%ls%ls_%lu_%ld", base, tag,
                       (unsigned long)pid, (long)seq);
    if (w <= 0 || (DWORD)w >= cap) return 0;
    if (!CreateDirectoryW(out, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)
        return 0;
    return 1;
}

static inline void sf_rm_tree(const WCHAR *dir) {
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    if (_snwprintf(pat, MAX_PATH, L"%ls\\*", dir) <= 0) return;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            WCHAR sub[MAX_PATH];
            if (_snwprintf(sub, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName) <= 0)
                continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                sf_rm_tree(sub);
            } else {
                SetFileAttributesW(sub, FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(sub);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

#endif /* TITANIA_SEQ_FUZZ_COMMON_H */
