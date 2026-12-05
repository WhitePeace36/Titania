/*
 * Standalone host unit tests for Group 2 shared safe primitives (built and run on both x86-64 and i386
 * with -D_GLIBCXX_ASSERTIONS):
 *   - tt::add_overflow / sub_overflow / mul_overflow / checked_add / checked_sub / checked_mul
 *   - tt::ByteReader (including 32-bit size_t / pointer wraparound edge cases on i386)
 *   - tt::builtin_fn & TT_BUILTIN_FN (concurrent multithreaded lookup)
 *   - tt_write_file_atomic (atomic replace, symlink/dir refusal, mode, empty file, error cleanup)
 *   - tt_safe_strnlen / tt_safe_wcsnlen (real mmap + PROT_NONE guard page, unaligned WCHAR across
 *     page boundary, max cap, NULL, address-space top wrap, exact 1 probe per 4 KiB page)
 *   - tt_nt_timeout_to_rel_ns / tt_nt_timeout_to_ms (NULL, 0, negative, INT64_MIN, overflow saturation,
 *     past/future absolute FILETIME)
 */
#include "titania.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static int g_failures = 0;
#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); g_failures++; } } while (0)

__thread int tt_nosuspend, tt_suspend_pending, tt_ns_blocked;
void tt_nosuspend_leave_slow(void) {}

/* Real process_vm_readv-based tt_mem_readable with call counter to verify 1 syscall per 4 KiB page! */
static unsigned g_probe_calls = 0;
bool tt_mem_readable(const void *p, size_t n)
{
    g_probe_calls++;
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (last < a) return false;
    pid_t pid = getpid();
    for (;;) {
        char b;
        struct iovec l = { &b, 1 }, r = { (void *)a, 1 };
        if (process_vm_readv(pid, &l, 1, &r, 1, 0) != 1) return false;
        uintptr_t next = (a | 4095) + 1;
        if (next == 0 || next > last) return true;
        a = next;
    }
}

/* Mock builtin lookup for testing tt::builtin_fn / TT_BUILTIN_FN under concurrency. */
static unsigned g_lookup_calls = 0;
static WINAPI int mock_add(int a, int b) { return a + b; }
static WINAPI int mock_zero(void) { return 42; }
void *tt_builtin_lookup(const char *dll, const char *fn)
{
    __atomic_add_fetch(&g_lookup_calls, 1, __ATOMIC_RELAXED);
    if (!strcmp(dll, "mock") && !strcmp(fn, "Add")) return (void *)mock_add;
    if (!strcmp(dll, "mock") && !strcmp(fn, "Zero")) return (void *)mock_zero;
    return nullptr;
}

static void test_checked_math()
{
    /* Compile-time constexpr verification */
    constexpr bool c_ok = []() constexpr {
        uint32_t out = 0;
        if (tt::add_overflow(10u, 20u, &out) || out != 30u) return false;
        if (!tt::add_overflow(0xFFFFFFFFu, 1u, &out)) return false;
        if (!tt::checked_mul(100u, 200u, &out) || out != 20000u) return false;
        return true;
    }();
    static_assert(c_ok, "checked math constexpr");

    uint32_t u32 = 99;
    CHECK(!tt::add_overflow(1u, 2u, &u32) && u32 == 3u);
    CHECK(tt::add_overflow(UINT32_MAX, 1u, &u32));

    u32 = 77;
    CHECK(!tt::checked_add(UINT32_MAX, 1u, &u32));
    CHECK(u32 == 77u);   /* checked_add leaves *out unchanged on overflow */

    CHECK(!tt::sub_overflow(10u, 3u, &u32) && u32 == 7u);
    CHECK(tt::sub_overflow(3u, 10u, &u32));
    u32 = 55;
    CHECK(!tt::checked_sub(3u, 10u, &u32) && u32 == 55u);

    size_t sz = 123;
    CHECK(!tt::checked_mul(SIZE_MAX, (size_t)2, &sz) && sz == 123);
    CHECK(tt::checked_mul((size_t)1024, (size_t)4096, &sz) && sz == 4194304u);

    int32_t s32 = 0;
    CHECK(tt::add_overflow(INT32_MAX, 1, &s32));
    CHECK(tt::sub_overflow(INT32_MIN, 1, &s32));
    CHECK(tt::mul_overflow(INT32_MIN, -1, &s32));
    CHECK(tt::checked_sub(10, 25, &s32) && s32 == -15);
}

static void test_byte_reader()
{
    uint8_t raw[18] = {
        0x7F,                                           /* u8 */
        0x34, 0x12,                                     /* u16 = 0x1234 (unaligned!) */
        0x78, 0x56, 0x34, 0x12,                         /* u32 = 0x12345678 */
        0xFE, 0xFF, 0xFF, 0xFF,                         /* i32 = -2 */
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02        /* 7 bytes left */
    };
    tt::ByteReader r(raw, sizeof raw);
    CHECK(r.pos() == 0 && r.size() == sizeof raw && r.remaining() == sizeof raw && !r.eof());

    uint8_t v8 = 0; uint16_t v16 = 0; uint32_t v32 = 0; int32_t vi32 = 0; uint64_t v64 = 0;
    CHECK(r.read_u8(&v8) && v8 == 0x7F && r.pos() == 1);
    CHECK(r.read_u16(&v16) && v16 == 0x1234 && r.pos() == 3);
    CHECK(r.read_u32(&v32) && v32 == 0x12345678u && r.pos() == 7);
    CHECK(r.read_i32(&vi32) && vi32 == -2 && r.pos() == 11);
    CHECK(r.remaining() == 7);

    /* Overflowing huge lengths must fail cleanly without wrapping on both x64 and i386! */
    CHECK(!r.has(SIZE_MAX));
    CHECK(!r.has(SIZE_MAX - 5));
    CHECK(!r.skip(SIZE_MAX));
    CHECK(!r.skip(SIZE_MAX - 10));
    CHECK(r.peek_slice(SIZE_MAX) == nullptr);
    CHECK(r.read_slice(SIZE_MAX) == nullptr);
    uint8_t dst[8] = {};
    CHECK(!r.read_bytes(dst, SIZE_MAX));
    CHECK(!r.read_u64(&v64));   /* only 7 bytes left */
    CHECK(r.pos() == 11);       /* failed reads never advance pos */

    /* peek_slice & sub */
    const uint8_t *pk = r.peek_slice(3);
    CHECK(pk == raw + 11 && r.pos() == 11);
    tt::ByteReader child;
    CHECK(!r.sub(8, &child) && r.pos() == 11);
    CHECK(!r.sub(SIZE_MAX, &child) && r.pos() == 11);
    CHECK(r.sub(4, &child) && r.pos() == 15 && child.size() == 4 && child.remaining() == 4);
    uint32_t cv = 0;
    CHECK(child.read_u32(&cv) && cv == 0x05060708u && child.eof());

    /* 1-arg sub() and align() */
    tt::ByteReader child2 = r.sub(3);
    CHECK(child2.size() == 3 && r.eof() && r.remaining() == 0);
    tt::ByteReader empty_fail = r.sub(1);
    CHECK(empty_fail.size() == 0 && empty_fail.data() == nullptr);

    /* Alignment + u64 */
    uint8_t buf16[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    tt::ByteReader r2(buf16, sizeof buf16);
    CHECK(r2.skip(1) && r2.align(8) && r2.pos() == 8);
    CHECK(r2.read_u64(&v64) && v64 == 0x8877665544332211ull && r2.eof());

    /* Null base safety (unambiguous nullptr construction) */
    tt::ByteReader rnull(nullptr, 100);
    CHECK(rnull.size() == 0 && rnull.eof() && rnull.peek_slice(0) == nullptr && !rnull.read_u8(&v8));
    CHECK(!rnull.read_bytes(nullptr, 1));
    CHECK(rnull.read_bytes(nullptr, 0));
}

static void *builtin_worker(void *)
{
    for (int i = 0; i < 2000; i++) {
        auto add = TT_BUILTIN_FN("mock", Add, int, int, int);
        auto zero = TT_BUILTIN_FN("mock", Zero, int);
        if (!add || add(i, 3) != i + 3) __atomic_add_fetch(&g_failures, 1, __ATOMIC_RELAXED);
        if (!zero || zero() != 42) __atomic_add_fetch(&g_failures, 1, __ATOMIC_RELAXED);
    }
    return nullptr;
}

static void test_builtin_fn()
{
    pthread_t ts[4];
    for (int i = 0; i < 4; i++) CHECK(pthread_create(&ts[i], nullptr, builtin_worker, nullptr) == 0);
    for (int i = 0; i < 4; i++) pthread_join(ts[i], nullptr);
    /* Missing symbol returns nullptr safely */
    auto miss = TT_BUILTIN_FN("mock", NoSuchFn, void, void);
    CHECK(miss == nullptr);
}

static void test_write_file_atomic()
{
    char dir[] = "/tmp/tt-safe-util-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    std::string p = std::string(dir) + "/test.bin";

    /* Create new file with mode 0600 */
    const char *msg1 = "hello atomic world";
    CHECK(tt_write_file_atomic(p.c_str(), msg1, strlen(msg1), 0600, true));
    struct stat st{};
    CHECK(lstat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600);
    CHECK((size_t)st.st_size == strlen(msg1));

    /* Atomic overwrite with empty file (0 bytes) + no-fsync option */
    CHECK(tt_write_file_atomic(p.c_str(), "", 0, 0644, false));
    CHECK(lstat(p.c_str(), &st) == 0 && st.st_size == 0);

    /* Symlink destination must be refused */
    std::string sym = std::string(dir) + "/link";
    CHECK(symlink(p.c_str(), sym.c_str()) == 0);
    errno = 0;
    CHECK(!tt_write_file_atomic(sym.c_str(), "bad", 3, 0644, false));
    CHECK(errno == EPERM);

    /* Directory destination must be refused */
    errno = 0;
    CHECK(!tt_write_file_atomic(dir, "bad", 3, 0644, false));
    CHECK(errno == EISDIR);

    /* Invalid args */
    CHECK(!tt_write_file_atomic(nullptr, "a", 1) && errno == EINVAL);
    CHECK(!tt_write_file_atomic("", "a", 1) && errno == EINVAL);
    CHECK(!tt_write_file_atomic(p.c_str(), nullptr, 5) && errno == EINVAL);

    /* Long filename (> 220 bytes) uses dir + suffix fallback */
    std::string longp = std::string(dir) + "/" + std::string(230, 'a');
    CHECK(tt_write_file_atomic(longp.c_str(), "ok", 2, 0644, false));
    unlink(longp.c_str());

    /* Non-existent directory fails cleanly with ENOENT */
    std::string missing = std::string(dir) + "/no-such-dir/file";
    CHECK(!tt_write_file_atomic(missing.c_str(), "x", 1, 0644, false) && errno == ENOENT);

    unlink(sym.c_str());
    unlink(p.c_str());
    rmdir(dir);
}

static void test_safe_strnlen()
{
    /* Allocate 3 pages: [RW page 0][RW page 1][PROT_NONE guard page 2] */
    uint8_t *mem = (uint8_t *)mmap(nullptr, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mem != MAP_FAILED);
    CHECK(mprotect(mem + 2 * 4096, 4096, PROT_NONE) == 0);

    /* Basic narrow string crossing 2 pages -> exactly 2 probes */
    memset(mem, 'A', 2 * 4096);
    mem[4096 + 17] = 0;
    size_t len = 999;
    g_probe_calls = 0;
    CHECK(tt_safe_strnlen(mem, 1, 10000, &len) && len == 4096 + 17);
    CHECK(g_probe_calls == 2);

    /* Narrow string hitting guard page without NUL -> returns false, no SIGSEGV */
    mem[4096 + 17] = 'B';
    CHECK(!tt_safe_strnlen(mem, 1, 10000, &len));

    /* Narrow string capped at exact readable boundary (8192) -> succeeds without touching guard page */
    CHECK(tt_safe_strnlen(mem, 1, 8192, &len) && len == 8192);

    /* Wide string ending at exact last 2 bytes of page 1 (offset 8190) -> succeeds without touching guard page */
    memset(mem, 'X', 2 * 4096);
    mem[8190] = 0;
    mem[8191] = 0;
    g_probe_calls = 0;
    CHECK(tt_safe_wcsnlen((const WCHAR *)mem, 10000, &len) && len == 4095);
    CHECK(g_probe_calls == 2);

    /* Unaligned WCHAR straddling page 0 -> page 1 boundary (offset 4095) -> works cleanly, 2 probes total */
    memset(mem, 'Y', 2 * 4096);
    mem[4095] = 0;
    mem[4096] = 0;   /* NUL WCHAR split across page 0 and page 1! */
    g_probe_calls = 0;
    CHECK(tt_safe_wcsnlen((const WCHAR *)(mem + 4093), 100, &len) && len == 1);
    CHECK(g_probe_calls == 2);

    /* Unaligned WCHAR straddling page 1 -> guard page 2 (offset 8191) -> returns false, no SIGSEGV */
    CHECK(!tt_safe_wcsnlen((const WCHAR *)(mem + 8191), 10, &len));

    /* Invalid / boundary cases */
    CHECK(!tt_safe_strnlen(nullptr, 1, 10, &len));
    CHECK(!tt_safe_strnlen(nullptr, 1, 0, &len));
    CHECK(!tt_safe_strnlen(mem, 3, 10, &len));
    CHECK(tt_safe_strnlen(mem, 1, 0, &len) && len == 0);
    CHECK(!tt_safe_strnlen((const void *)(uintptr_t)UINTPTR_MAX, 2, 10, &len));   /* address wrap */

    munmap(mem, 3 * 4096);
}

static void test_nt_timeout()
{
    /* NULL -> infinite */
    CHECK(tt_nt_timeout_to_rel_ns(nullptr) == -1);
    CHECK(tt_nt_timeout_to_ms(nullptr) == INFINITE);

    /* Zero -> immediate */
    int64_t zero = 0;
    CHECK(tt_nt_timeout_to_rel_ns(&zero) == 0);
    CHECK(tt_nt_timeout_to_ms(&zero) == 0);

    /* Negative relative timeouts */
    int64_t rel_100ns = -1;
    CHECK(tt_nt_timeout_to_rel_ns(&rel_100ns) == 100);
    CHECK(tt_nt_timeout_to_ms(&rel_100ns) == 1);   /* ceiling rounding */

    int64_t rel_1ms = -10000;
    CHECK(tt_nt_timeout_to_rel_ns(&rel_1ms) == 1000000);
    CHECK(tt_nt_timeout_to_ms(&rel_1ms) == 1);

    int64_t rel_1ms_plus = -10001;
    CHECK(tt_nt_timeout_to_rel_ns(&rel_1ms_plus) == 1000100);
    CHECK(tt_nt_timeout_to_ms(&rel_1ms_plus) == 2);

    /* Exact ms boundary around INFINITE - 1 */
    int64_t max_fin = -static_cast<int64_t>(static_cast<uint64_t>(INFINITE - 1u) * 10000ull);
    CHECK(tt_nt_timeout_to_ms(&max_fin) == INFINITE - 1u);
    int64_t over_fin = max_fin - 1;
    CHECK(tt_nt_timeout_to_ms(&over_fin) == INFINITE);

    /* INT64_MIN (must not UB or overflow negative!) */
    int64_t min_i64 = INT64_MIN;
    CHECK(tt_nt_timeout_to_rel_ns(&min_i64) == INT64_MAX);
    CHECK(tt_nt_timeout_to_ms(&min_i64) == INFINITE);

    /* Past absolute FILETIME clamps safely to 0 (no unsigned underflow!) */
    int64_t past1 = 1;
    CHECK(tt_nt_timeout_to_rel_ns(&past1) == 0);
    CHECK(tt_nt_timeout_to_ms(&past1) == 0);

    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t now_ft = 116444736000000000ull + (uint64_t)ts.tv_sec * 10000000ull + (uint64_t)(ts.tv_nsec / 100);
    int64_t just_past = (int64_t)(now_ft - 5000000ull);   /* 0.5 s ago */
    CHECK(tt_nt_timeout_to_rel_ns(&just_past) == 0);
    CHECK(tt_nt_timeout_to_ms(&just_past) == 0);

    /* Near-future absolute FILETIME (~2 seconds ahead) */
    int64_t future_2s = (int64_t)(now_ft + 20000000ull);
    int64_t rel_ns = tt_nt_timeout_to_rel_ns(&future_2s);
    DWORD rel_ms = tt_nt_timeout_to_ms(&future_2s);
    CHECK(rel_ns > 500000000LL && rel_ns <= 2500000000LL);
    CHECK(rel_ms > 500 && rel_ms <= 2500);

    /* Far-future absolute FILETIME (INT64_MAX) saturates cleanly */
    int64_t far_future = INT64_MAX;
    CHECK(tt_nt_timeout_to_rel_ns(&far_future) == INT64_MAX);
    CHECK(tt_nt_timeout_to_ms(&far_future) == INFINITE);
}

int main()
{
    test_checked_math();
    test_byte_reader();
    test_builtin_fn();
    test_write_file_atomic();
    test_safe_strnlen();
    test_nt_timeout();
    if (g_failures) {
        fprintf(stderr, "SAFE_UTIL_TEST FAILED (%d failures, %zu-bit)\n", g_failures, sizeof(void *) * 8);
        return 1;
    }
    printf("SAFE_UTIL_TEST OK (%zu-bit)\n", sizeof(void *) * 8);
    return 0;
}
