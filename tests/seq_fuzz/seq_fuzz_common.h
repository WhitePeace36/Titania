#ifndef TITANIA_SEQ_FUZZ_COMMON_H
#define TITANIA_SEQ_FUZZ_COMMON_H

/*
 * Shared Deterministic Stateful Sequence Fuzzer Harness (Phase 7.2)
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

typedef struct sf_config_t {
    uint64_t seed_start;
    uint32_t num_seeds;
    uint32_t steps;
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

static inline void sf_config_init(sf_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->seed_start  = 1;
    cfg->num_seeds   = 32;
    cfg->steps       = 32;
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
        } else if (strcmp(a, "--heavy") == 0) {
            cfg->heavy = 1;
            if (!explicit_seeds) cfg->num_seeds = 220;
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
                   "[--pool name|all] [--heavy] [--diff-log | --diff-jsonl] "
                   "[--watchdog-ms MS] [--verbose]\n", argv[0]);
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
