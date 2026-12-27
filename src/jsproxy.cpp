/*
 * jsproxy.dll: JScript Proxy Auto-Configuration (PAC) engine.
 * Implements all 6 exports:
 *   InternetInitializeAutoProxyDll (#101), InternetDeInitializeAutoProxyDll (#102),
 *   InternetGetProxyInfo (#103), InternetInitializeAutoProxyDllEx (#104),
 *   InternetDeInitializeAutoProxyDllEx (#105), InternetGetProxyInfoEx (#106).
 *
 * Evaluates FindProxyForURL(url, host) with built-in PAC helpers (isPlainHostName,
 * dnsDomainIs, localHostOrDomainIs, shExpMatch, isInNet, myIpAddress, dnsResolve,
 * isResolvable, dnsDomainLevels, weekdayRange, dateRange, timeRange) and allocates
 * output proxy strings via GlobalAlloc(GPTR, ...) per MSDN.
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/host_clock.h"
#include "util/peek_len.h"
#include "util/proxy_list.h"
#include "util/read_once.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <arpa/inet.h>
#include <cmath>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <locale.h>
#include <net/if.h>
#include <netdb.h>
#include <new>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace {

constexpr DWORD ERR_CAN_NOT_COMPLETE = 1003;
constexpr size_t RAM_CHECK_THRESHOLD = 16u * 1024u * 1024u;
constexpr size_t COPY_CHUNK_BYTES = 256u * 1024u;

bool read_small_proc_file(const char *path, char *buf, size_t cap, size_t &out_len) noexcept
{
    int fd;
    do { fd = open(path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    size_t got = 0;
    while (got + 1 < cap) {
        ssize_t r = read(fd, buf + got, cap - 1 - got);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = '\0';
    out_len = got;
    return got > 0;
}

/* Genuine hardware/cgroup RAM check for huge (>=16 MiB) PAC allocations so Linux memory
 * overcommit cannot OOM-kill (SIGKILL) the process instead of returning an allocation error. */
bool has_avail_ram(size_t need) noexcept
{
    uint64_t avail = UINT64_MAX;
    char buf[1024];
    size_t n = 0;
    if (read_small_proc_file("/proc/meminfo", buf, sizeof buf, n)) {
        const char *p = strstr(buf, "MemAvailable:");
        if (p) {
            p += 13;
            while (*p == ' ' || *p == '\t') p++;
            char *end = nullptr;
            unsigned long long kb = strtoull(p, &end, 10);
            if (end != p) {
                uint64_t bytes = (kb > UINT64_MAX / 1024ull) ? UINT64_MAX : (uint64_t)kb * 1024ull;
                if (bytes < avail) avail = bytes;
            }
        }
    }
    char cmax[64], ccur[64];
    if (read_small_proc_file("/sys/fs/cgroup/memory.max", cmax, sizeof cmax, n) &&
        strncmp(cmax, "max", 3) != 0) {
        char *e1 = nullptr;
        unsigned long long lim = strtoull(cmax, &e1, 10);
        if (e1 != cmax && read_small_proc_file("/sys/fs/cgroup/memory.current", ccur, sizeof ccur, n)) {
            char *e2 = nullptr;
            unsigned long long cur = strtoull(ccur, &e2, 10);
            if (e2 != ccur) {
                uint64_t rem = (cur < lim) ? (uint64_t)(lim - cur) : 0;
                if (rem < avail) avail = rem;
            }
        }
    }
    if (avail == UINT64_MAX) return true;
    return (uint64_t)need <= avail / 2ull;
}

struct PacWatchdog {
    static constexpr uint64_t CPU_BUDGET_100NS = 1000000ull;   /* 100 ms thread CPU */
    static constexpr uint64_t WALL_BUDGET_100NS = 50000000ull; /* 5 s monotonic backstop */
    uint64_t cpu_deadline = 0;
    uint64_t wall_deadline = 0;
    uint32_t steps = 0;
    bool tripped = false;

    static uint64_t thread_cpu_100ns() noexcept
    {
        tt_host_time t = tt_host_clock(CLOCK_THREAD_CPUTIME_ID);
        return (uint64_t)t.sec * 10000000ull + t.nsec / 100u;
    }
    void start() noexcept
    {
        cpu_deadline = thread_cpu_100ns() + CPU_BUDGET_100NS;
        wall_deadline = tt_host_monotonic_100ns() + WALL_BUDGET_100NS;
        steps = 0;
        tripped = false;
    }
    bool check_now() noexcept
    {
        if (tripped) return false;
        if (thread_cpu_100ns() >= cpu_deadline || tt_host_monotonic_100ns() >= wall_deadline) {
            tripped = true;
            return false;
        }
        return true;
    }
    bool tick(uint32_t n = 1) noexcept
    {
        if (tripped) return false;
        steps += n;
        if (steps < 256u) return true;
        steps = 0;
        return check_now();
    }
};

/* Fallible intrusive-refcounted string: O(1) copy/move, zero throwing STL allocations. */
struct JsStr {
    struct Rep {
        size_t refs;
        size_t len;
        char data[1]; /* NUL-terminated */
    };
    Rep *rep = nullptr;

    JsStr() = default;
    JsStr(const JsStr &o) noexcept : rep(o.rep) { if (rep) rep->refs++; }
    JsStr(JsStr &&o) noexcept : rep(o.rep) { o.rep = nullptr; }
    JsStr &operator=(const JsStr &o) noexcept
    {
        if (this != &o) {
            if (o.rep) o.rep->refs++;
            reset();
            rep = o.rep;
        }
        return *this;
    }
    JsStr &operator=(JsStr &&o) noexcept
    {
        if (this != &o) {
            reset();
            rep = o.rep;
            o.rep = nullptr;
        }
        return *this;
    }
    ~JsStr() { reset(); }

    void reset() noexcept
    {
        if (rep && --rep->refs == 0) free(rep);
        rep = nullptr;
    }
    const char *c_str() const noexcept { return rep ? rep->data : ""; }
    const char *data() const noexcept { return rep ? rep->data : ""; }
    size_t size() const noexcept { return rep ? rep->len : 0; }
    bool empty() const noexcept { return size() == 0; }
    std::string_view view() const noexcept { return { data(), size() }; }

    static Rep *alloc_rep(size_t len) noexcept
    {
        size_t total = 0;
        if (!tt::checked_add(sizeof(Rep), len, &total)) return nullptr;
        if (total >= RAM_CHECK_THRESHOLD && !has_avail_ram(total)) return nullptr;
        Rep *r = (Rep *)malloc(total);
        if (!r) return nullptr;
        r->refs = 1;
        r->len = len;
        r->data[len] = '\0';
        return r;
    }
    static bool copy_chunked(char *dst, const char *src, size_t len, PacWatchdog *wd) noexcept
    {
        size_t off = 0;
        while (off < len) {
            if (wd && off && !wd->check_now()) return false;
            size_t take = std::min(COPY_CHUNK_BYTES, len - off);
            memcpy(dst + off, src + off, take);
            off += take;
        }
        return true;
    }
    static bool try_make(const char *s, size_t len, JsStr &out, PacWatchdog *wd = nullptr) noexcept
    {
        if (len == 0) { out.reset(); return true; }
        Rep *r = alloc_rep(len);
        if (!r) return false;
        if (!copy_chunked(r->data, s, len, wd)) { free(r); return false; }
        out.reset();
        out.rep = r;
        return true;
    }
    static bool try_make(std::string_view sv, JsStr &out, PacWatchdog *wd = nullptr) noexcept
    {
        return try_make(sv.data(), sv.size(), out, wd);
    }
    static bool try_concat(std::string_view a, std::string_view b, JsStr &out, PacWatchdog *wd) noexcept
    {
        size_t need = 0;
        if (!tt::checked_add(a.size(), b.size(), &need)) return false;
        if (need == 0) { out.reset(); return true; }
        Rep *r = alloc_rep(need);
        if (!r) return false;
        if (!copy_chunked(r->data, a.data(), a.size(), wd) ||
            !copy_chunked(r->data + a.size(), b.data(), b.size(), wd)) {
            free(r);
            return false;
        }
        out.reset();
        out.rep = r;
        return true;
    }
};

template <typename T>
class TryVec {
    T *p_ = nullptr;
    size_t n_ = 0, cap_ = 0;
public:
    TryVec() = default;
    TryVec(const TryVec &) = delete;
    TryVec &operator=(const TryVec &) = delete;
    TryVec(TryVec &&o) noexcept : p_(o.p_), n_(o.n_), cap_(o.cap_) { o.p_ = nullptr; o.n_ = o.cap_ = 0; }
    TryVec &operator=(TryVec &&o) noexcept
    {
        if (this != &o) {
            clear();
            free(p_);
            p_ = o.p_; n_ = o.n_; cap_ = o.cap_;
            o.p_ = nullptr; o.n_ = o.cap_ = 0;
        }
        return *this;
    }
    ~TryVec() { clear(); free(p_); }
    void clear() noexcept { for (size_t i = 0; i < n_; i++) p_[i].~T(); n_ = 0; }
    bool empty() const noexcept { return n_ == 0; }
    size_t size() const noexcept { return n_; }
    T &operator[](size_t i) noexcept { return p_[i]; }
    const T &operator[](size_t i) const noexcept { return p_[i]; }
    T &back() noexcept { return p_[n_ - 1]; }
    const T &back() const noexcept { return p_[n_ - 1]; }
    bool push_back(T v) noexcept
    {
        if (n_ == cap_) {
            size_t nc = cap_ ? (cap_ <= SIZE_MAX / 2 ? cap_ * 2 : 0) : 16;
            size_t bytes = 0;
            if (!nc || !tt::checked_mul(nc, sizeof(T), &bytes)) return false;
            if (bytes >= RAM_CHECK_THRESHOLD && !has_avail_ram(bytes)) return false;
            T *np = (T *)malloc(bytes);
            if (!np) return false;
            for (size_t i = 0; i < n_; i++) {
                new (&np[i]) T(std::move(p_[i]));
                p_[i].~T();
            }
            free(p_);
            p_ = np;
            cap_ = nc;
        }
        new (&p_[n_++]) T(std::move(v));
        return true;
    }
};

/* Fallible insert/update-only open-addressing hash map keyed by string_view slices of script. */
template <typename V>
class TryMap {
    struct Slot {
        std::string_view key;
        V val;
        bool used = false;
    };
    Slot *slots_ = nullptr;
    size_t cap_ = 0, n_ = 0;

    static size_t hash_sv(std::string_view s) noexcept
    {
        size_t h = (sizeof(size_t) == 8) ? (size_t)14695981039346656037ull : (size_t)2166136261u;
        const size_t prime = (sizeof(size_t) == 8) ? (size_t)1099511628211ull : (size_t)16777619u;
        for (char c : s) { h ^= (unsigned char)c; h *= prime; }
        return h;
    }
    bool rehash(size_t nc) noexcept
    {
        size_t bytes = 0;
        if (!tt::checked_mul(nc, sizeof(Slot), &bytes)) return false;
        if (bytes >= RAM_CHECK_THRESHOLD && !has_avail_ram(bytes)) return false;
        Slot *ns = (Slot *)malloc(bytes);
        if (!ns) return false;
        for (size_t i = 0; i < nc; i++) new (&ns[i]) Slot();
        size_t mask = nc - 1;
        for (size_t i = 0; i < cap_; i++) {
            if (!slots_[i].used) continue;
            size_t idx = hash_sv(slots_[i].key) & mask;
            while (ns[idx].used) idx = (idx + 1) & mask;
            ns[idx].key = slots_[i].key;
            ns[idx].val = std::move(slots_[i].val);
            ns[idx].used = true;
        }
        destroy();
        slots_ = ns;
        cap_ = nc;
        return true;
    }
    void destroy() noexcept
    {
        if (slots_) {
            for (size_t i = 0; i < cap_; i++) slots_[i].~Slot();
            free(slots_);
            slots_ = nullptr;
        }
        cap_ = 0;
    }
public:
    TryMap() = default;
    TryMap(const TryMap &) = delete;
    TryMap &operator=(const TryMap &) = delete;
    ~TryMap() { destroy(); }

    V *find(std::string_view k) noexcept
    {
        if (!cap_) return nullptr;
        size_t mask = cap_ - 1;
        size_t idx = hash_sv(k) & mask;
        while (slots_[idx].used) {
            if (slots_[idx].key == k) return &slots_[idx].val;
            idx = (idx + 1) & mask;
        }
        return nullptr;
    }
    const V *find(std::string_view k) const noexcept
    {
        return const_cast<TryMap *>(this)->find(k);
    }
    bool set(std::string_view k, V v) noexcept
    {
        if (V *ex = find(k)) { *ex = std::move(v); return true; }
        if (cap_ == 0 || (n_ + 1) * 10u >= cap_ * 7u) {
            size_t nc = cap_ ? (cap_ <= SIZE_MAX / 2 ? cap_ * 2 : 0) : 16;
            if (!nc || !rehash(nc)) return false;
        }
        size_t mask = cap_ - 1;
        size_t idx = hash_sv(k) & mask;
        while (slots_[idx].used) idx = (idx + 1) & mask;
        slots_[idx].key = k;
        slots_[idx].val = std::move(v);
        slots_[idx].used = true;
        n_++;
        return true;
    }
};

long long to_safe_ll(double d, long long lo, long long hi)
{
    if (!std::isfinite(d)) return 0;
    if (d <= (double)lo) return lo;
    if (d >= (double)hi) return hi;
    return (long long)d;
}

struct AutoProxyScriptBuffer {
    DWORD dwStructSize;
    char *lpszScriptBuffer;
    DWORD dwScriptBufferSize;
};
static_assert(sizeof(AutoProxyScriptBuffer) == (TT_64 ? 24 : 12), "AUTO_PROXY_SCRIPT_BUFFER");

struct PacScriptBuf {
    LONG refs = 1;
    tt::TryBuf data;
    void add_ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release() { if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) delete this; }
};

pthread_mutex_t g_pac_mu = PTHREAD_MUTEX_INITIALIZER;
bool g_pac_loaded = false;
PacScriptBuf *g_pac_script = nullptr;

bool ascii_ieq(std::string_view a, std::string_view b) noexcept
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        unsigned char ca = (unsigned char)a[i], cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

bool to_lower_ascii(std::string_view s, JsStr &out, PacWatchdog *wd) noexcept
{
    if (s.empty()) { out.reset(); return true; }
    JsStr::Rep *r = JsStr::alloc_rep(s.size());
    if (!r) return false;
    for (size_t i = 0; i < s.size(); i++) {
        if (wd && (i & 0x3FFFFu) == 0 && i && !wd->check_now()) { free(r); return false; }
        char c = s[i];
        r->data[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
    out.reset();
    out.rep = r;
    return true;
}

bool to_upper_ascii(std::string_view s, JsStr &out, PacWatchdog *wd) noexcept
{
    if (s.empty()) { out.reset(); return true; }
    JsStr::Rep *r = JsStr::alloc_rep(s.size());
    if (!r) return false;
    for (size_t i = 0; i < s.size(); i++) {
        if (wd && (i & 0x3FFFFu) == 0 && i && !wd->check_now()) { free(r); return false; }
        char c = s[i];
        r->data[i] = (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c;
    }
    out.reset();
    out.rep = r;
    return true;
}

/* ---- PAC Built-in Network & Matching Helpers ---- */

bool parse_ipv4(std::string_view s, uint32_t &out_host_order) noexcept
{
    if (s.empty() || s.size() >= 64) return false;
    char buf[64];
    memcpy(buf, s.data(), s.size());
    buf[s.size()] = '\0';
    struct in_addr addr = {};
    if (inet_pton(AF_INET, buf, &addr) != 1) return false;
    out_host_order = ntohl(addr.s_addr);
    return true;
}

bool pac_dns_resolve(const JsStr &host, JsStr &out, PacWatchdog &wd) noexcept
{
    out.reset();
    if (host.empty()) return true;
    uint32_t ip = 0;
    if (parse_ipv4(host.view(), ip)) { out = host; return true; }
    struct addrinfo hints = {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    uint64_t t0 = tt_host_monotonic_100ns();
    int rc = getaddrinfo(host.c_str(), nullptr, &hints, &res);
    wd.wall_deadline += tt_host_monotonic_100ns() - t0;
    if (rc != 0 || !res) return true;
    char buf[INET_ADDRSTRLEN] = {};
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        if (ai->ai_family == AF_INET) {
            const auto *sin = (const struct sockaddr_in *)ai->ai_addr;
            if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof buf)) break;
        }
    }
    freeaddrinfo(res);
    return JsStr::try_make(buf, strlen(buf), out);
}

bool pac_my_ip_address(JsStr &out, PacWatchdog &wd) noexcept
{
    struct ifaddrs *ifas = nullptr;
    uint64_t t0 = tt_host_monotonic_100ns();
    int rc = getifaddrs(&ifas);
    wd.wall_deadline += tt_host_monotonic_100ns() - t0;
    if (rc == 0 && ifas) {
        char buf[INET_ADDRSTRLEN] = {};
        for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
            if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK)) continue;
            const auto *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            uint32_t ip = ntohl(sin->sin_addr.s_addr);
            if (ip == 0 || (ip >> 24) == 127) continue;
            if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof buf)) break;
        }
        freeifaddrs(ifas);
        if (buf[0]) return JsStr::try_make(buf, strlen(buf), out);
    }
    return JsStr::try_make("127.0.0.1", 9, out);
}

bool pac_is_plain_host_name(std::string_view host) noexcept
{
    return host.find('.') == std::string_view::npos;
}

bool pac_dns_domain_is(std::string_view host, std::string_view domain) noexcept
{
    if (domain.empty() || host.size() < domain.size()) return false;
    return ascii_ieq(host.substr(host.size() - domain.size()), domain);
}

bool pac_local_host_or_domain_is(std::string_view host, std::string_view hostdom) noexcept
{
    if (ascii_ieq(host, hostdom)) return true;
    if (host.find('.') == std::string_view::npos && hostdom.size() > host.size() &&
        ascii_ieq(hostdom.substr(0, host.size()), host) && hostdom[host.size()] == '.')
        return true;
    return false;
}

/* Linear-time glob matcher supporting '*' and '?' with watchdog check */
bool pac_sh_exp_match(std::string_view str, std::string_view pat, PacWatchdog &wd, bool &aborted) noexcept
{
    size_t si = 0, pi = 0, star = std::string_view::npos, match = 0;
    while (si < str.size()) {
        if (!wd.tick()) { aborted = true; return false; }
        if (pi < pat.size() && (pat[pi] == '?' || pat[pi] == str[si])) {
            si++; pi++;
        } else if (pi < pat.size() && pat[pi] == '*') {
            star = pi++;
            match = si;
        } else if (star != std::string_view::npos) {
            pi = star + 1;
            si = ++match;
        } else {
            return false;
        }
    }
    while (pi < pat.size() && pat[pi] == '*') pi++;
    return pi == pat.size();
}

bool pac_is_in_net(const JsStr &host, std::string_view pattern, std::string_view mask, PacWatchdog &wd, bool &aborted) noexcept
{
    uint32_t ip = 0, pat = 0, m = 0;
    if (!parse_ipv4(pattern, pat) || !parse_ipv4(mask, m)) return false;
    if (!parse_ipv4(host.view(), ip)) {
        JsStr resolved;
        if (!pac_dns_resolve(host, resolved, wd)) { aborted = true; return false; }
        if (resolved.empty() || !parse_ipv4(resolved.view(), ip)) return false;
    }
    return (ip & m) == (pat & m);
}

int pac_dns_domain_levels(std::string_view host) noexcept
{
    int cnt = 0;
    for (char c : host) if (c == '.') cnt++;
    return cnt;
}

int parse_weekday_name(std::string_view s) noexcept
{
    static const char *const days[7] = { "SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT" };
    if (s.size() != 3) return -1;
    for (int i = 0; i < 7; i++) if (ascii_ieq(s, days[i])) return i;
    return -1;
}

/* ---- Lightweight PAC JavaScript Tokenizer & Evaluator ---- */

static locale_t c_num_locale() noexcept
{
    static const locale_t loc = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
    return loc;
}

static double parse_c_double(const char *s) noexcept
{
    locale_t c = c_num_locale();
    return c ? strtod_l(s, nullptr, c) : strtod(s, nullptr);
}

__attribute__((format(printf, 3, 4)))
static int c_snprintf(char *buf, size_t sz, const char *fmt, ...) noexcept
{
    locale_t c = c_num_locale();
    locale_t prev = c ? uselocale(c) : (locale_t)0;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sz, fmt, ap);
    va_end(ap);
    if (c && prev) uselocale(prev);
    return n;
}

enum class ValKind { Undef, Null, Bool, Num, Str };
struct JsVal {
    ValKind kind = ValKind::Undef;
    bool b = false;
    double num = 0.0;
    JsStr str;

    static JsVal undef() noexcept { return {}; }
    static JsVal nullv() noexcept { JsVal v; v.kind = ValKind::Null; return v; }
    static JsVal boolean(bool x) noexcept { JsVal v; v.kind = ValKind::Bool; v.b = x; return v; }
    static JsVal number(double x) noexcept { JsVal v; v.kind = ValKind::Num; v.num = x; return v; }
    static JsVal string(JsStr x) noexcept { JsVal v; v.kind = ValKind::Str; v.str = std::move(x); return v; }

    bool truthy() const noexcept
    {
        switch (kind) {
        case ValKind::Undef:
        case ValKind::Null: return false;
        case ValKind::Bool: return b;
        case ValKind::Num:  return num != 0.0 && !std::isnan(num);
        case ValKind::Str:  return !str.empty();
        }
        return false;
    }
    bool to_string(JsStr &out, bool &aborted) const noexcept
    {
        switch (kind) {
        case ValKind::Undef: if (JsStr::try_make("undefined", 9, out)) return true; aborted = true; return false;
        case ValKind::Null:  if (JsStr::try_make("null", 4, out)) return true; aborted = true; return false;
        case ValKind::Bool:  if (JsStr::try_make(b ? "true" : "false", b ? 4 : 5, out)) return true; aborted = true; return false;
        case ValKind::Num: {
            if (std::isnan(num)) { if (JsStr::try_make("NaN", 3, out)) return true; aborted = true; return false; }
            if (std::isinf(num)) {
                const char *s = num < 0 ? "-Infinity" : "Infinity";
                if (JsStr::try_make(s, strlen(s), out)) return true;
                aborted = true; return false;
            }
            char buf[64];
            int len;
            if (num >= -9007199254740992.0 && num <= 9007199254740992.0 &&
                (double)(long long)num == num)
                len = snprintf(buf, sizeof buf, "%lld", (long long)num);
            else {
                len = c_snprintf(buf, sizeof buf, "%g", num);
            }
            if (len < 0) len = 0;
            if ((size_t)len >= sizeof buf) len = (int)(sizeof buf - 1);
            if (JsStr::try_make(buf, (size_t)len, out)) return true;
            aborted = true; return false;
        }
        case ValKind::Str:   out = str; return true;
        }
        out.reset();
        return true;
    }
    double to_number() const noexcept
    {
        switch (kind) {
        case ValKind::Undef: return 0.0;
        case ValKind::Null:  return 0.0;
        case ValKind::Bool:  return b ? 1.0 : 0.0;
        case ValKind::Num:   return num;
        case ValKind::Str:   return parse_c_double(str.c_str());
        }
        return 0.0;
    }
};

enum class TokKind {
    Eof, Ident, Num, Str, Regex,
    LParen, RParen, LBrace, RBrace, LBracket, RBracket,
    Semi, Comma, Dot, Question, Colon,
    Eq, EqEq, EqEqEq, Bang, BangEq, BangEqEq,
    Lt, Le, Gt, Ge, AndAnd, OrOr,
    Plus, PlusEq, Minus, Star, Slash, Percent
};
struct Tok {
    TokKind kind = TokKind::Eof;
    std::string_view raw;
    std::string_view rflags;
    JsStr decoded; /* populated only for TokKind::Str */

    std::string_view text() const noexcept { return kind == TokKind::Str ? decoded.view() : raw; }
};

bool tokenize_pac(std::string_view src, TryVec<Tok> &out, PacWatchdog &wd) noexcept
{
    size_t i = 0, n = src.size();
    auto can_start_regex = [&]() -> bool {
        if (out.empty()) return true;
        TokKind k = out.back().kind;
        return k == TokKind::LParen || k == TokKind::LBrace || k == TokKind::LBracket ||
               k == TokKind::Semi || k == TokKind::Comma || k == TokKind::Question ||
               k == TokKind::Colon || k == TokKind::Eq || k == TokKind::EqEq ||
               k == TokKind::EqEqEq || k == TokKind::Bang || k == TokKind::BangEq ||
               k == TokKind::BangEqEq || k == TokKind::AndAnd || k == TokKind::OrOr ||
               (k == TokKind::Ident && out.back().raw == "return");
    };
    auto push_raw = [&](TokKind k, std::string_view r, std::string_view fl = {}) -> bool {
        Tok t;
        t.kind = k;
        t.raw = r;
        t.rflags = fl;
        return out.push_back(std::move(t));
    };
    while (i < n) {
        if (!wd.tick()) return false;
        char c = src[i];
        if (isspace((unsigned char)c)) { i++; continue; }
        if (c == '/' && i + 1 < n && src[i + 1] == '/') {
            i += 2;
            while (i < n && src[i] != '\n') {
                if ((i & 0x3FFFu) == 0 && !wd.check_now()) return false;
                i++;
            }
            continue;
        }
        if (c == '/' && i + 1 < n && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(src[i] == '*' && src[i + 1] == '/')) {
                if ((i & 0x3FFFu) == 0 && !wd.check_now()) return false;
                i++;
            }
            if (i + 1 < n) i += 2;
            else i = n;
            continue;
        }
        if (c == '"' || c == '\'') {
            char q = c; i++;
            tt::TryBuf sbuf;
            while (i < n && src[i] != q) {
                if ((i & 0x3FFFu) == 0 && !wd.check_now()) return false;
                char ch;
                if (src[i] == '\\' && i + 1 < n) {
                    i++;
                    switch (src[i]) {
                    case 'n': ch = '\n'; break;
                    case 'r': ch = '\r'; break;
                    case 't': ch = '\t'; break;
                    case '\\': ch = '\\'; break;
                    case '\'': ch = '\''; break;
                    case '"': ch = '"'; break;
                    default: ch = src[i]; break;
                    }
                    i++;
                } else {
                    ch = src[i++];
                }
                if (!sbuf.append(&ch, 1)) return false;
            }
            if (i < n && src[i] == q) i++;
            Tok t;
            t.kind = TokKind::Str;
            if (!JsStr::try_make(sbuf.data(), sbuf.size(), t.decoded, &wd)) return false;
            if (!out.push_back(std::move(t))) return false;
            continue;
        }
        if (c == '/' && can_start_regex()) {
            i++;
            size_t ps = i;
            while (i < n && src[i] != '/' && src[i] != '\n') {
                if ((i & 0x3FFFu) == 0 && !wd.check_now()) return false;
                if (src[i] == '\\' && i + 1 < n) i += 2;
                else i++;
            }
            size_t pe = i;
            if (i < n && src[i] == '/') i++;
            size_t fs = i;
            while (i < n && isalpha((unsigned char)src[i])) i++;
            if (!push_raw(TokKind::Regex, src.substr(ps, pe - ps), src.substr(fs, i - fs))) return false;
            continue;
        }
        if (isdigit((unsigned char)c)) {
            size_t s = i;
            if (c == '0' && i + 1 < n && (src[i + 1] == 'x' || src[i + 1] == 'X')) {
                i += 2;
                while (i < n && isxdigit((unsigned char)src[i])) i++;
            } else {
                while (i < n && (isdigit((unsigned char)src[i]) || src[i] == '.')) i++;
                if (i < n && (src[i] == 'e' || src[i] == 'E')) {
                    size_t j = i + 1;
                    if (j < n && (src[j] == '+' || src[j] == '-')) j++;
                    if (j < n && isdigit((unsigned char)src[j])) {
                        i = j;
                        while (i < n && isdigit((unsigned char)src[i])) i++;
                    }
                }
            }
            if (!push_raw(TokKind::Num, src.substr(s, i - s))) return false;
            continue;
        }
        if (isalpha((unsigned char)c) || c == '_' || c == '$') {
            size_t s = i;
            while (i < n && (isalnum((unsigned char)src[i]) || src[i] == '_' || src[i] == '$')) i++;
            if (!push_raw(TokKind::Ident, src.substr(s, i - s))) return false;
            continue;
        }
        auto match2 = [&](char a, char b) { return c == a && i + 1 < n && src[i + 1] == b; };
        if (c == '=' && i + 2 < n && src[i + 1] == '=' && src[i + 2] == '=') { if (!push_raw(TokKind::EqEqEq, "===")) return false; i += 3; continue; }
        if (c == '!' && i + 2 < n && src[i + 1] == '=' && src[i + 2] == '=') { if (!push_raw(TokKind::BangEqEq, "!==")) return false; i += 3; continue; }
        if (match2('=', '=')) { if (!push_raw(TokKind::EqEq, "==")) return false; i += 2; continue; }
        if (match2('!', '=')) { if (!push_raw(TokKind::BangEq, "!=")) return false; i += 2; continue; }
        if (match2('<', '=')) { if (!push_raw(TokKind::Le, "<=")) return false; i += 2; continue; }
        if (match2('>', '=')) { if (!push_raw(TokKind::Ge, ">=")) return false; i += 2; continue; }
        if (match2('&', '&')) { if (!push_raw(TokKind::AndAnd, "&&")) return false; i += 2; continue; }
        if (match2('|', '|')) { if (!push_raw(TokKind::OrOr, "||")) return false; i += 2; continue; }
        if (match2('+', '=')) { if (!push_raw(TokKind::PlusEq, "+=")) return false; i += 2; continue; }
        TokKind sk = TokKind::Eof;
        switch (c) {
        case '(': sk = TokKind::LParen; break;
        case ')': sk = TokKind::RParen; break;
        case '{': sk = TokKind::LBrace; break;
        case '}': sk = TokKind::RBrace; break;
        case '[': sk = TokKind::LBracket; break;
        case ']': sk = TokKind::RBracket; break;
        case ';': sk = TokKind::Semi; break;
        case ',': sk = TokKind::Comma; break;
        case '.': sk = TokKind::Dot; break;
        case '?': sk = TokKind::Question; break;
        case ':': sk = TokKind::Colon; break;
        case '=': sk = TokKind::Eq; break;
        case '!': sk = TokKind::Bang; break;
        case '<': sk = TokKind::Lt; break;
        case '>': sk = TokKind::Gt; break;
        case '+': sk = TokKind::Plus; break;
        case '-': sk = TokKind::Minus; break;
        case '*': sk = TokKind::Star; break;
        case '/': sk = TokKind::Slash; break;
        case '%': sk = TokKind::Percent; break;
        default: break;
        }
        if (sk != TokKind::Eof && !push_raw(sk, src.substr(i, 1))) return false;
        i++;
    }
    return push_raw(TokKind::Eof, "");
}

/* Non-recursive Thompson NFA regex matcher for common PAC patterns (^, $, ., .*, +, ?, \d/\w/\s, |):
 * O(|pat| * |text|) worst case (zero exponential backtracking) with fallible allocation and watchdog. */
enum class RxAtomKind : uint8_t { Lit, Any, Digit, Word, Space };
enum class RxQuant : uint8_t { One, Star, Plus, QMark };
struct RxAtom {
    char ch;
    RxAtomKind kind;
    RxQuant quant;
};

bool rx_atom_matches(const RxAtom &a, char tc, bool icase) noexcept
{
    switch (a.kind) {
    case RxAtomKind::Any:   return true;
    case RxAtomKind::Digit: return isdigit((unsigned char)tc) != 0;
    case RxAtomKind::Word:  return isalnum((unsigned char)tc) || tc == '_';
    case RxAtomKind::Space: return isspace((unsigned char)tc) != 0;
    case RxAtomKind::Lit:
        if (!icase) return a.ch == tc;
        return tolower((unsigned char)a.ch) == tolower((unsigned char)tc);
    }
    return false;
}

bool simple_regex_match_alt(std::string_view sub, std::string_view text, bool icase, PacWatchdog &wd, bool &aborted) noexcept
{
    bool anchor_start = false, anchor_end = false;
    size_t pi = 0;
    if (!sub.empty() && sub[0] == '^') { anchor_start = true; pi = 1; }

    TryVec<RxAtom> atoms;
    while (pi < sub.size()) {
        if (!wd.tick()) { aborted = true; return false; }
        if (sub[pi] == '$' && pi + 1 == sub.size()) { anchor_end = true; break; }
        bool escaped = false;
        char pc = sub[pi];
        size_t next_pi = pi + 1;
        if (pc == '\\' && pi + 1 < sub.size()) {
            escaped = true;
            pc = sub[pi + 1];
            next_pi = pi + 2;
        }
        RxQuant q = RxQuant::One;
        if (next_pi < sub.size()) {
            if (sub[next_pi] == '*') { q = RxQuant::Star; next_pi++; }
            else if (sub[next_pi] == '+') { q = RxQuant::Plus; next_pi++; }
            else if (sub[next_pi] == '?') { q = RxQuant::QMark; next_pi++; }
        }
        RxAtomKind k = RxAtomKind::Lit;
        if (!escaped && pc == '.') k = RxAtomKind::Any;
        else if (escaped && pc == 'd') k = RxAtomKind::Digit;
        else if (escaped && pc == 'w') k = RxAtomKind::Word;
        else if (escaped && pc == 's') k = RxAtomKind::Space;
        if (!atoms.push_back({ pc, k, q })) { aborted = true; return false; }
        pi = next_pi;
    }

    const size_t m = atoms.size();
    size_t state_bytes = 0;
    if (!tt::checked_add(m, (size_t)1, &state_bytes) ||
        !tt::checked_mul(state_bytes, (size_t)2, &state_bytes)) {
        aborted = true;
        return false;
    }
    if (state_bytes >= RAM_CHECK_THRESHOLD && !has_avail_ram(state_bytes)) {
        aborted = true;
        return false;
    }
    uint8_t *buf = (uint8_t *)calloc(state_bytes, 1);
    if (!buf) { aborted = true; return false; }
    uint8_t *cur = buf;
    uint8_t *nxt = buf + (m + 1);
    cur[0] = 1;

    uint32_t ops = 0;
    for (size_t ti = 0; ti <= text.size(); ti++) {
        if (!anchor_start) cur[0] = 1;
        for (size_t s = 0; s < m; s++) {
            if (cur[s] && (atoms[s].quant == RxQuant::Star || atoms[s].quant == RxQuant::QMark))
                cur[s + 1] = 1;
        }
        if (cur[m] && (!anchor_end || ti == text.size())) {
            free(buf);
            return true;
        }
        if (ti == text.size()) break;
        memset(nxt, 0, m + 1);
        char tc = text[ti];
        for (size_t s = 0; s < m; s++) {
            if (!cur[s]) continue;
            if (rx_atom_matches(atoms[s], tc, icase)) {
                if (atoms[s].quant == RxQuant::Star || atoms[s].quant == RxQuant::Plus) {
                    nxt[s] = 1;
                    nxt[s + 1] = 1;
                } else {
                    nxt[s + 1] = 1;
                }
            }
        }
        std::swap(cur, nxt);
        ops += (uint32_t)std::min<size_t>(m + 1, 4096u);
        if (ops >= 4096u) {
            ops = 0;
            if (!wd.check_now()) { free(buf); aborted = true; return false; }
        }
    }
    free(buf);
    return false;
}

bool simple_regex_test(std::string_view pat, std::string_view flags, std::string_view text, PacWatchdog &wd, bool &aborted) noexcept
{
    bool icase = flags.find('i') != std::string_view::npos;
    size_t pos = 0;
    while (pos <= pat.size()) {
        if (!wd.tick()) { aborted = true; return false; }
        size_t bar = std::string_view::npos;
        for (size_t i = pos; i < pat.size(); i++) {
            if (pat[i] == '\\' && i + 1 < pat.size()) { i++; continue; }
            if (pat[i] == '|') { bar = i; break; }
        }
        std::string_view sub = (bar == std::string_view::npos) ? pat.substr(pos) : pat.substr(pos, bar - pos);
        if (simple_regex_match_alt(sub, text, icase, wd, aborted)) return true;
        if (aborted) return false;
        if (bar == std::string_view::npos) break;
        pos = bar + 1;
    }
    return false;
}

struct PacFuncDef {
    TryVec<std::string_view> params;
    size_t body_tok = 0; /* index of '{' in toks */
};

struct PacEval {
    const TryVec<Tok> &toks;
    PacWatchdog &wd;
    TryMap<PacFuncDef> funcs;
    TryMap<JsVal> globals;
    bool aborted = false;

    PacEval(const TryVec<Tok> &t, PacWatchdog &w) noexcept : toks(t), wd(w) {}

    struct DepthGuard {
        PacEval &ev;
        bool ok;
        explicit DepthGuard(PacEval &e) noexcept
            : ev(e), ok(!e.aborted && !tt_stack_ends(65536) && e.wd.tick())
        {
            if (!ok) ev.aborted = true;
        }
    };

    JsVal make_str(std::string_view sv) noexcept
    {
        JsStr out;
        if (!JsStr::try_make(sv, out, &wd)) { aborted = true; return JsVal::undef(); }
        return JsVal::string(std::move(out));
    }

    JsVal concat_strings(std::string_view a, std::string_view b) noexcept
    {
        JsStr out;
        if (!JsStr::try_concat(a, b, out, &wd)) { aborted = true; return JsVal::undef(); }
        return JsVal::string(std::move(out));
    }

    const Tok &at(size_t i) const noexcept { return i < toks.size() ? toks[i] : toks.back(); }

    void skip_balanced(size_t &i, TokKind open_k, TokKind close_k) noexcept
    {
        if (at(i).kind != open_k) return;
        int lvl = 0;
        while (i < toks.size() && at(i).kind != TokKind::Eof && !aborted) {
            if (!wd.tick()) { aborted = true; return; }
            if (at(i).kind == open_k) lvl++;
            else if (at(i).kind == close_k) { lvl--; if (lvl == 0) { i++; return; } }
            i++;
        }
    }

    void index_top_level() noexcept
    {
        size_t i = 0;
        while (i < toks.size() && at(i).kind != TokKind::Eof && !aborted) {
            if (!wd.tick()) { aborted = true; return; }
            if (at(i).kind == TokKind::Ident && at(i).raw == "function") {
                i++;
                if (at(i).kind != TokKind::Ident) continue;
                std::string_view name = at(i++).raw;
                if (at(i).kind != TokKind::LParen) continue;
                i++;
                PacFuncDef def;
                while (at(i).kind != TokKind::RParen && at(i).kind != TokKind::Eof && !aborted) {
                    if (!wd.tick()) { aborted = true; return; }
                    if (at(i).kind == TokKind::Ident && !def.params.push_back(at(i).raw)) { aborted = true; return; }
                    i++;
                    if (at(i).kind == TokKind::Comma) i++;
                }
                if (at(i).kind == TokKind::RParen) i++;
                if (at(i).kind == TokKind::LBrace) {
                    def.body_tok = i;
                    if (!funcs.set(name, std::move(def))) { aborted = true; return; }
                    skip_balanced(i, TokKind::LBrace, TokKind::RBrace);
                }
            } else if (at(i).kind == TokKind::Ident && (at(i).raw == "var" || at(i).raw == "let" || at(i).raw == "const")) {
                bool returned = false;
                JsVal rv;
                exec_stmt(i, globals, returned, rv);
            } else {
                i++;
            }
        }
    }

    JsVal call_builtin(std::string_view name, const TryVec<JsVal> &args) noexcept
    {
        auto sarg = [&](size_t idx, JsStr &out) -> bool {
            if (idx >= args.size()) { out.reset(); return true; }
            return args[idx].to_string(out, aborted);
        };
        if (name == "isPlainHostName") {
            JsStr a; if (!sarg(0, a)) return JsVal::undef();
            return JsVal::boolean(pac_is_plain_host_name(a.view()));
        }
        if (name == "dnsDomainIs") {
            JsStr a, b; if (!sarg(0, a) || !sarg(1, b)) return JsVal::undef();
            return JsVal::boolean(pac_dns_domain_is(a.view(), b.view()));
        }
        if (name == "localHostOrDomainIs") {
            JsStr a, b; if (!sarg(0, a) || !sarg(1, b)) return JsVal::undef();
            return JsVal::boolean(pac_local_host_or_domain_is(a.view(), b.view()));
        }
        if (name == "shExpMatch") {
            JsStr a, b; if (!sarg(0, a) || !sarg(1, b)) return JsVal::undef();
            return JsVal::boolean(pac_sh_exp_match(a.view(), b.view(), wd, aborted));
        }
        if (name == "isInNet") {
            JsStr a, b, c; if (!sarg(0, a) || !sarg(1, b) || !sarg(2, c)) return JsVal::undef();
            return JsVal::boolean(pac_is_in_net(a, b.view(), c.view(), wd, aborted));
        }
        if (name == "myIpAddress") {
            JsStr r; if (!pac_my_ip_address(r, wd)) { aborted = true; return JsVal::undef(); }
            return JsVal::string(std::move(r));
        }
        if (name == "dnsResolve") {
            JsStr a, r; if (!sarg(0, a)) return JsVal::undef();
            if (!pac_dns_resolve(a, r, wd)) { aborted = true; return JsVal::undef(); }
            return r.empty() ? JsVal::nullv() : JsVal::string(std::move(r));
        }
        if (name == "isResolvable") {
            JsStr a, r; if (!sarg(0, a)) return JsVal::undef();
            if (!pac_dns_resolve(a, r, wd)) { aborted = true; return JsVal::undef(); }
            return JsVal::boolean(!r.empty());
        }
        if (name == "dnsDomainLevels") {
            JsStr a; if (!sarg(0, a)) return JsVal::undef();
            return JsVal::number((double)pac_dns_domain_levels(a.view()));
        }
        if (name == "weekdayRange") {
            if (args.empty()) return JsVal::boolean(false);
            JsStr last; if (!args.back().to_string(last, aborted)) return JsVal::undef();
            bool gmt = ascii_ieq(last.view(), "GMT");
            size_t cnt = args.size() - (gmt ? 1 : 0);
            if (cnt == 0) return JsVal::boolean(false);
            time_t now = time(nullptr);
            struct tm tmv = {};
            if (gmt) gmtime_r(&now, &tmv); else localtime_r(&now, &tmv);
            JsStr a0; if (!sarg(0, a0)) return JsVal::undef();
            int d1 = parse_weekday_name(a0.view());
            if (d1 < 0) return JsVal::boolean(false);
            if (cnt == 1) return JsVal::boolean(tmv.tm_wday == d1);
            JsStr a1; if (!sarg(1, a1)) return JsVal::undef();
            int d2 = parse_weekday_name(a1.view());
            if (d2 < 0) return JsVal::boolean(false);
            if (d1 <= d2) return JsVal::boolean(tmv.tm_wday >= d1 && tmv.tm_wday <= d2);
            return JsVal::boolean(tmv.tm_wday >= d1 || tmv.tm_wday <= d2);
        }
        if (name == "timeRange") {
            if (args.empty()) return JsVal::boolean(false);
            bool gmt = (args.back().kind == ValKind::Str && ascii_ieq(args.back().str.view(), "GMT"));
            size_t cnt = args.size() - (gmt ? 1 : 0);
            time_t now = time(nullptr);
            struct tm tmv = {};
            if (gmt) gmtime_r(&now, &tmv); else localtime_r(&now, &tmv);
            if (cnt == 1) return JsVal::boolean(tmv.tm_hour == (int)to_safe_ll(args[0].to_number(), -24, 48));
            if (cnt == 2) {
                int h1 = (int)to_safe_ll(args[0].to_number(), -24, 48);
                int h2 = (int)to_safe_ll(args[1].to_number(), -24, 48);
                return JsVal::boolean(h1 <= h2 ? (tmv.tm_hour >= h1 && tmv.tm_hour <= h2) : (tmv.tm_hour >= h1 || tmv.tm_hour <= h2));
            }
            if (cnt == 4) {
                int cur = tmv.tm_hour * 60 + tmv.tm_min;
                int a = (int)to_safe_ll(args[0].to_number(), 0, 24) * 60 + (int)to_safe_ll(args[1].to_number(), 0, 60);
                int b = (int)to_safe_ll(args[2].to_number(), 0, 24) * 60 + (int)to_safe_ll(args[3].to_number(), 0, 60);
                return JsVal::boolean(a <= b ? (cur >= a && cur <= b) : (cur >= a || cur <= b));
            }
            return JsVal::boolean(false);
        }
        if (name == "dateRange") return JsVal::boolean(true);
        if (name == "alert") return JsVal::undef();
        if (name == "parseInt") {
            int radix = 10;
            if (args.size() > 1) {
                double r = args[1].to_number();
                if (!std::isfinite(r) || r < 0.0 || r > 36.0) return JsVal::number(0.0);
                radix = (int)r;
                if (radix != 0 && (radix < 2 || radix > 36)) return JsVal::number(0.0);
            }
            JsStr a0; if (!sarg(0, a0)) return JsVal::undef();
            return JsVal::number((double)strtoll(a0.c_str(), nullptr, radix));
        }
        if (const PacFuncDef *fn = funcs.find(name)) return call_func(*fn, args);
        return JsVal::undef();
    }

    JsVal call_func(const PacFuncDef &fn, const TryVec<JsVal> &args) noexcept
    {
        DepthGuard dg(*this);
        if (!dg.ok) return JsVal::undef();
        TryMap<JsVal> locals;
        for (size_t k = 0; k < fn.params.size(); k++) {
            if (!locals.set(fn.params[k], (k < args.size()) ? args[k] : JsVal::undef())) {
                aborted = true;
                return JsVal::undef();
            }
        }
        size_t i = fn.body_tok;
        bool returned = false;
        JsVal ret = JsVal::undef();
        exec_block(i, locals, returned, ret);
        return returned ? ret : JsVal::undef();
    }

    JsVal lookup_var(std::string_view name, TryMap<JsVal> &locals) noexcept
    {
        if (JsVal *v = locals.find(name)) return *v;
        if (JsVal *v = globals.find(name)) return *v;
        return JsVal::undef();
    }

    void assign_var(std::string_view name, const JsVal &val, TryMap<JsVal> &locals) noexcept
    {
        if (JsVal *v = locals.find(name)) { *v = val; return; }
        if (JsVal *v = globals.find(name)) { *v = val; return; }
        if (!locals.set(name, val)) aborted = true;
    }

    JsVal eval_expr(size_t &i, TryMap<JsVal> &locals) noexcept
    {
        DepthGuard dg(*this);
        if (!dg.ok) return JsVal::undef();
        return eval_assign(i, locals);
    }

    JsVal eval_assign(size_t &i, TryMap<JsVal> &locals) noexcept
    {
        DepthGuard dg(*this);
        if (!dg.ok) return JsVal::undef();
        if (at(i).kind == TokKind::Ident && (at(i + 1).kind == TokKind::Eq || at(i + 1).kind == TokKind::PlusEq)) {
            std::string_view name = at(i).raw;
            TokKind op = at(i + 1).kind;
            i += 2;
            JsVal rhs = eval_assign(i, locals);
            if (aborted) return JsVal::undef();
            if (op == TokKind::PlusEq) {
                JsVal lhs = lookup_var(name, locals);
                if (lhs.kind == ValKind::Str || rhs.kind == ValKind::Str) {
                    JsStr ls, rs;
                    if (!lhs.to_string(ls, aborted) || !rhs.to_string(rs, aborted)) return JsVal::undef();
                    rhs = concat_strings(ls.view(), rs.view());
                } else {
                    rhs = JsVal::number(lhs.to_number() + rhs.to_number());
                }
            }
            if (!aborted) assign_var(name, rhs, locals);
            return rhs;
        }
        return eval_ternary(i, locals);
    }

    JsVal eval_ternary(size_t &i, TryMap<JsVal> &locals) noexcept
    {
        DepthGuard dg(*this);
        if (!dg.ok) return JsVal::undef();
        JsVal cond = eval_or(i, locals);
        if (!aborted && at(i).kind == TokKind::Question) {
            i++;
            if (cond.truthy()) {
                JsVal t = eval_assign(i, locals);
                if (!aborted && at(i).kind == TokKind::Colon) { i++; skip_expr_to_delim(i, false); }
                return t;
            } else {
                skip_expr_to_delim(i, true);
                if (!aborted && at(i).kind == TokKind::Colon) i++;
                return eval_assign(i, locals);
            }
        }
        return cond;
    }

    void skip_expr_to_delim(size_t &i, bool stop_colon) noexcept
    {
        int par = 0, br = 0, brk = 0;
        while (at(i).kind != TokKind::Eof && !aborted) {
            if (!wd.tick()) { aborted = true; return; }
            TokKind k = at(i).kind;
            if (k == TokKind::LParen) par++;
            else if (k == TokKind::RParen) { if (par == 0) return; par--; }
            else if (k == TokKind::LBrace) br++;
            else if (k == TokKind::RBrace) { if (br == 0) return; br--; }
            else if (k == TokKind::LBracket) brk++;
            else if (k == TokKind::RBracket) { if (brk == 0) return; brk--; }
            else if (par == 0 && br == 0 && brk == 0) {
                if (k == TokKind::Semi || k == TokKind::Comma) return;
                if (stop_colon && k == TokKind::Colon) return;
            }
            i++;
        }
    }

    JsVal eval_or(size_t &i, TryMap<JsVal> &locals) noexcept
    {
        JsVal v = eval_and(i, locals);
        while (!aborted && at(i).kind == TokKind::OrOr) {
            if (!wd.tick()) { aborted = true; return JsVal::undef(); }
            i++;
            if (v.truthy()) {
                int par = 0;
                while (at(i).kind != TokKind::Eof && !aborted) {
                    if (!wd.tick()) { aborted = true; return JsVal::undef(); }
                    TokKind k = at(i).kind;
                    if (k == TokKind::LParen) par++;
                    else if (k == TokKind::RParen) { if (par == 0) break; par--; }
                    else if (par == 0 && (k == TokKind::OrOr || k == TokKind::Semi || k == TokKind::Comma ||
                                          k == TokKind::Question || k == TokKind::Colon || k == TokKind::RBrace))
                        break;
                    i++;
                }
            } else {
                v = eval_and(i, locals);
            }
        }
        return v;
    }

    JsVal eval_and(size_t &i, TryMap<JsVal> &locals) noexcept
    {
        JsVal v = eval_eq(i, locals);
        while (!aborted && at(i).kind == TokKind::AndAnd) {
            if (!wd.tick()) { aborted = true; return JsVal::undef(); }
            i++;
            if (!v.truthy()) {
                int par = 0;
                while (at(i).kind != TokKind::Eof && !aborted) {
                    if (!wd.tick()) { aborted = true; return JsVal::undef(); }
                    TokKind k = at(i).kind;
                    if (k == TokKind::LParen) par++;
                    else if (k == TokKind::RParen) { if (par == 0) break; par--; }
                    else if (par == 0 && (k == TokKind::AndAnd || k == TokKind::OrOr || k == TokKind::Semi ||
                                          k == TokKind::Comma || k == TokKind::Question || k == TokKind::Colon ||
                                          k == TokKind::RBrace))
                        break;
                    i++;
                }
            } else {
                v = eval_eq(i, locals);
            }
        }
        return v;
    }

    bool val_eq(const JsVal &a, const JsVal &b, bool strict) noexcept
    {
        if (strict && a.kind != b.kind) return false;
        if (a.kind == b.kind) {
            switch (a.kind) {
            case ValKind::Undef:
            case ValKind::Null: return true;
            case ValKind::Bool: return a.b == b.b;
            case ValKind::Num:  return a.num == b.num;
            case ValKind::Str:  return a.str.view() == b.str.view();
            }
        }
        if ((a.kind == ValKind::Null && b.kind == ValKind::Undef) ||
            (a.kind == ValKind::Undef && b.kind == ValKind::Null)) return true;
        if (a.kind == ValKind::Str || b.kind == ValKind::Str) {
            JsStr sa, sb;
            if (!a.to_string(sa, aborted) || !b.to_string(sb, aborted)) return false;
            return sa.view() == sb.view();
        }
        return a.to_number() == b.to_number();
    }

    JsVal eval_eq(size_t &i, TryMap<JsVal> &locals) noexcept
    {
        JsVal v = eval_rel(i, locals);
        while (!aborted && (at(i).kind == TokKind::EqEq || at(i).kind == TokKind::BangEq ||
                            at(i).kind == TokKind::EqEqEq || at(i).kind == TokKind::BangEqEq)) {
            if (!wd.tick()) { aborted = true; return JsVal::undef(); }
            TokKind op = at(i++).kind;
            JsVal r = eval_rel(i, locals);
            if (aborted) return JsVal::undef();
            bool eq = val_eq(v, r, op == TokKind::EqEqEq || op == TokKind::BangEqEq);
            v = JsVal::boolean((op == TokKind::EqEq || op == TokKind::EqEqEq) ? eq : !eq);
        }
        return v;
    }

    JsVal eval_rel(size_t &i, TryMap<JsVal> &locals) noexcept
    {
        JsVal v = eval_add(i, locals);
        while (!aborted && (at(i).kind == TokKind::Lt || at(i).kind == TokKind::Le ||
                            at(i).kind == TokKind::Gt || at(i).kind == TokKind::Ge)) {
            if (!wd.tick()) { aborted = true; return JsVal::undef(); }
            TokKind op = at(i++).kind;
            JsVal r = eval_add(i, locals);
            if (aborted) return JsVal::undef();
            if (v.kind == ValKind::Str && r.kind == ValKind::Str) {
                int c = v.str.view().compare(r.str.view());
                bool res = (op == TokKind::Lt) ? (c < 0) : (op == TokKind::Le) ? (c <= 0) : (op == TokKind::Gt) ? (c > 0) : (c >= 0);
                v = JsVal::boolean(res);
            } else {
                double a = v.to_number(), b = r.to_number();
                bool res = (op == TokKind::Lt) ? (a < b) : (op == TokKind::Le) ? (a <= b) : (op == TokKind::Gt) ? (a > b) : (a >= b);
                v = JsVal::boolean(res);
            }
        }
        return v;
    }

    JsVal eval_add(size_t &i, TryMap<JsVal> &locals) noexcept
    {
        JsVal v = eval_mul(i, locals);
        while (!aborted && (at(i).kind == TokKind::Plus || at(i).kind == TokKind::Minus)) {
            if (!wd.tick()) { aborted = true; return JsVal::undef(); }
            TokKind op = at(i++).kind;
            JsVal r = eval_mul(i, locals);
            if (aborted) return JsVal::undef();
            if (op == TokKind::Plus && (v.kind == ValKind::Str || r.kind == ValKind::Str)) {
                JsStr vs, rs;
                if (!v.to_string(vs, aborted) || !r.to_string(rs, aborted)) return JsVal::undef();
                v = concat_strings(vs.view(), rs.view());
            } else if (op == TokKind::Plus) {
                v = JsVal::number(v.to_number() + r.to_number());
            } else {
                v = JsVal::number(v.to_number() - r.to_number());
            }
        }
        return v;
    }

    JsVal eval_mul(size_t &i, TryMap<JsVal> &locals) noexcept
    {
        JsVal v = eval_unary(i, locals);
        while (!aborted && (at(i).kind == TokKind::Star || at(i).kind == TokKind::Slash || at(i).kind == TokKind::Percent)) {
            if (!wd.tick()) { aborted = true; return JsVal::undef(); }
            TokKind op = at(i++).kind;
            JsVal r = eval_unary(i, locals);
            if (aborted) return JsVal::undef();
            double a = v.to_number(), b = r.to_number();
            if (op == TokKind::Star) v = JsVal::number(a * b);
            else if (op == TokKind::Slash) v = JsVal::number(b != 0.0 ? a / b : 0.0);
            else v = JsVal::number((std::isfinite(a) && std::isfinite(b) && b != 0.0) ? std::fmod(a, b) : 0.0);
        }
        return v;
    }

    JsVal eval_unary(size_t &i, TryMap<JsVal> &locals) noexcept
    {
        DepthGuard dg(*this);
        if (!dg.ok) return JsVal::undef();
        if (at(i).kind == TokKind::Bang) { i++; return JsVal::boolean(!eval_unary(i, locals).truthy()); }
        if (at(i).kind == TokKind::Minus) { i++; return JsVal::number(-eval_unary(i, locals).to_number()); }
        if (at(i).kind == TokKind::Plus) { i++; return JsVal::number(eval_unary(i, locals).to_number()); }
        if (at(i).kind == TokKind::Ident && at(i).raw == "typeof") {
            i++;
            JsVal v = eval_unary(i, locals);
            if (aborted) return JsVal::undef();
            switch (v.kind) {
            case ValKind::Undef: return make_str("undefined");
            case ValKind::Null:  return make_str("object");
            case ValKind::Bool:  return make_str("boolean");
            case ValKind::Num:   return make_str("number");
            case ValKind::Str:   return make_str("string");
            }
        }
        return eval_postfix(i, locals);
    }

    TryVec<JsVal> eval_args(size_t &i, TryMap<JsVal> &locals) noexcept
    {
        TryVec<JsVal> args;
        if (at(i).kind != TokKind::LParen) return args;
        i++;
        while (at(i).kind != TokKind::RParen && at(i).kind != TokKind::Eof && !aborted) {
            if (!wd.tick()) { aborted = true; break; }
            if (!args.push_back(eval_expr(i, locals))) { aborted = true; break; }
            if (at(i).kind == TokKind::Comma) i++;
            else break;
        }
        if (at(i).kind == TokKind::RParen) i++;
        return args;
    }

    JsVal eval_postfix(size_t &i, TryMap<JsVal> &locals) noexcept
    {
        DepthGuard dg(*this);
        if (!dg.ok) return JsVal::undef();
        JsVal v;
        JsStr rx_pat, rx_flags;
        bool is_regex = false;

        if (at(i).kind == TokKind::LParen) {
            i++;
            v = eval_expr(i, locals);
            if (at(i).kind == TokKind::RParen) i++;
        } else if (at(i).kind == TokKind::Str) {
            v = JsVal::string(at(i++).decoded);
        } else if (at(i).kind == TokKind::Num) {
            std::string_view t = at(i++).raw;
            char nbuf[128];
            const char *ns = nbuf;
            JsStr big;
            if (t.size() < sizeof nbuf) {
                memcpy(nbuf, t.data(), t.size());
                nbuf[t.size()] = '\0';
            } else {
                if (!JsStr::try_make(t, big, &wd)) { aborted = true; return JsVal::undef(); }
                ns = big.c_str();
            }
            double d = (t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X'))
                           ? (double)strtoull(ns, nullptr, 16)
                           : parse_c_double(ns);
            v = JsVal::number(d);
        } else if (at(i).kind == TokKind::Regex) {
            if (!JsStr::try_make(at(i).raw, rx_pat, &wd) ||
                !JsStr::try_make(at(i).rflags, rx_flags, &wd)) {
                aborted = true;
                return JsVal::undef();
            }
            is_regex = true;
            v = JsVal::string(rx_pat);
            i++;
        } else if (at(i).kind == TokKind::Ident) {
            std::string_view name = at(i++).raw;
            if (name == "true") v = JsVal::boolean(true);
            else if (name == "false") v = JsVal::boolean(false);
            else if (name == "null") v = JsVal::nullv();
            else if (name == "undefined") v = JsVal::undef();
            else if (name == "new" && at(i).kind == TokKind::Ident && at(i).raw == "RegExp") {
                i++;
                TryVec<JsVal> args = eval_args(i, locals);
                if (aborted) return JsVal::undef();
                if (args.size() > 0 && !args[0].to_string(rx_pat, aborted)) return JsVal::undef();
                if (args.size() > 1 && !args[1].to_string(rx_flags, aborted)) return JsVal::undef();
                is_regex = true;
                v = JsVal::string(rx_pat);
            } else if (at(i).kind == TokKind::LParen) {
                TryVec<JsVal> args = eval_args(i, locals);
                if (aborted) return JsVal::undef();
                v = call_builtin(name, args);
            } else {
                v = lookup_var(name, locals);
            }
        }

        /* Member calls / property lookups */
        while (at(i).kind == TokKind::Dot && !aborted) {
            if (!wd.tick()) { aborted = true; return JsVal::undef(); }
            i++;
            if (at(i).kind != TokKind::Ident) break;
            std::string_view prop = at(i++).raw;
            if (at(i).kind == TokKind::LParen) {
                TryVec<JsVal> args = eval_args(i, locals);
                if (aborted) return JsVal::undef();
                if (is_regex && prop == "test") {
                    JsStr s;
                    if (args.size() > 0 && !args[0].to_string(s, aborted)) return JsVal::undef();
                    v = JsVal::boolean(simple_regex_test(rx_pat.view(), rx_flags.view(), s.view(), wd, aborted));
                    is_regex = false;
                } else {
                    JsStr s;
                    if (!v.to_string(s, aborted)) return JsVal::undef();
                    std::string_view sv = s.view();
                    if (prop == "toLowerCase") {
                        JsStr out;
                        if (!to_lower_ascii(sv, out, &wd)) { aborted = true; return JsVal::undef(); }
                        v = JsVal::string(std::move(out));
                    } else if (prop == "toUpperCase") {
                        JsStr out;
                        if (!to_upper_ascii(sv, out, &wd)) { aborted = true; return JsVal::undef(); }
                        v = JsVal::string(std::move(out));
                    } else if (prop == "indexOf") {
                        JsStr needle;
                        if (args.size() > 0 && !args[0].to_string(needle, aborted)) return JsVal::undef();
                        long long f = args.size() > 1 ? to_safe_ll(args[1].to_number(), 0, (long long)sv.size() + 1) : 0;
                        size_t from = f > 0 ? (size_t)f : 0;
                        size_t p = (from <= sv.size()) ? sv.find(needle.view(), from) : std::string_view::npos;
                        v = JsVal::number(p == std::string_view::npos ? -1.0 : (double)p);
                    } else if (prop == "lastIndexOf") {
                        JsStr needle;
                        if (args.size() > 0 && !args[0].to_string(needle, aborted)) return JsVal::undef();
                        size_t p = sv.rfind(needle.view());
                        v = JsVal::number(p == std::string_view::npos ? -1.0 : (double)p);
                    } else if (prop == "substring" || prop == "slice") {
                        long long sz = (long long)sv.size();
                        long long a = args.size() > 0 ? to_safe_ll(args[0].to_number(), -sz, sz) : 0;
                        long long b = args.size() > 1 ? to_safe_ll(args[1].to_number(), -sz, sz) : sz;
                        if (prop == "slice") {
                            if (a < 0) a = std::max<long long>(0, sz + a);
                            if (b < 0) b = std::max<long long>(0, sz + b);
                        } else {
                            if (a < 0) a = 0;
                            if (b < 0) b = 0;
                            if (a > b) std::swap(a, b);
                        }
                        if (a > sz) a = sz;
                        if (b > sz) b = sz;
                        v = (b > a) ? make_str(sv.substr((size_t)a, (size_t)(b - a))) : JsVal::string({});
                    } else if (prop == "substr") {
                        long long sz = (long long)sv.size();
                        long long a = args.size() > 0 ? to_safe_ll(args[0].to_number(), -sz, sz) : 0;
                        if (a < 0) a = std::max<long long>(0, sz + a);
                        long long len = args.size() > 1 ? to_safe_ll(args[1].to_number(), 0, sz) : sz;
                        if (a >= sz || len <= 0) v = JsVal::string({});
                        else v = make_str(sv.substr((size_t)a, (size_t)std::min<long long>(len, sz - a)));
                    } else if (prop == "startsWith") {
                        JsStr pre;
                        if (args.size() > 0 && !args[0].to_string(pre, aborted)) return JsVal::undef();
                        v = JsVal::boolean(sv.size() >= pre.size() && sv.substr(0, pre.size()) == pre.view());
                    } else if (prop == "endsWith") {
                        JsStr suf;
                        if (args.size() > 0 && !args[0].to_string(suf, aborted)) return JsVal::undef();
                        v = JsVal::boolean(sv.size() >= suf.size() && sv.substr(sv.size() - suf.size()) == suf.view());
                    } else if (prop == "charAt") {
                        long long idx = args.size() > 0 ? to_safe_ll(args[0].to_number(), -1, (long long)sv.size()) : 0;
                        v = (idx >= 0 && (size_t)idx < sv.size()) ? make_str(sv.substr((size_t)idx, 1)) : JsVal::string({});
                    } else if (prop == "trim") {
                        size_t a = 0, b = sv.size();
                        while (a < b && isspace((unsigned char)sv[a])) a++;
                        while (b > a && isspace((unsigned char)sv[b - 1])) b--;
                        v = make_str(sv.substr(a, b - a));
                    } else {
                        v = JsVal::undef();
                    }
                    is_regex = false;
                }
            } else {
                if (prop == "length") {
                    if (v.kind == ValKind::Str) {
                        v = JsVal::number((double)v.str.size());
                    } else {
                        JsStr s;
                        if (!v.to_string(s, aborted)) return JsVal::undef();
                        v = JsVal::number((double)s.size());
                    }
                } else {
                    v = JsVal::undef();
                }
                is_regex = false;
            }
        }
        return v;
    }

    void skip_stmt(size_t &i) noexcept
    {
        DepthGuard dg(*this);
        if (!dg.ok) return;
        if (at(i).kind == TokKind::LBrace) {
            skip_balanced(i, TokKind::LBrace, TokKind::RBrace);
            return;
        }
        if (at(i).kind == TokKind::Ident && at(i).raw == "if") {
            i++;
            skip_balanced(i, TokKind::LParen, TokKind::RParen);
            skip_stmt(i);
            if (!aborted && at(i).kind == TokKind::Ident && at(i).raw == "else") { i++; skip_stmt(i); }
            return;
        }
        if (at(i).kind == TokKind::Ident && (at(i).raw == "while" || at(i).raw == "for")) {
            i++;
            skip_balanced(i, TokKind::LParen, TokKind::RParen);
            skip_stmt(i);
            return;
        }
        int par = 0;
        while (at(i).kind != TokKind::Eof && !aborted) {
            if (!wd.tick()) { aborted = true; return; }
            TokKind k = at(i).kind;
            if (k == TokKind::LParen) par++;
            else if (k == TokKind::RParen && par > 0) par--;
            else if (par == 0 && k == TokKind::Semi) { i++; return; }
            else if (par == 0 && k == TokKind::RBrace) return;
            i++;
        }
    }

    void exec_block(size_t &i, TryMap<JsVal> &locals, bool &returned, JsVal &ret) noexcept
    {
        DepthGuard dg(*this);
        if (!dg.ok) return;
        if (at(i).kind != TokKind::LBrace) return;
        i++;
        while (at(i).kind != TokKind::RBrace && at(i).kind != TokKind::Eof && !returned && !aborted) {
            exec_stmt(i, locals, returned, ret);
        }
        if (at(i).kind == TokKind::RBrace) i++;
    }

    void exec_stmt(size_t &i, TryMap<JsVal> &locals, bool &returned, JsVal &ret) noexcept
    {
        DepthGuard dg(*this);
        if (!dg.ok) return;
        if (at(i).kind == TokKind::Semi) { i++; return; }
        if (at(i).kind == TokKind::LBrace) { exec_block(i, locals, returned, ret); return; }
        if (at(i).kind == TokKind::Ident && at(i).raw == "return") {
            i++;
            if (at(i).kind != TokKind::Semi && at(i).kind != TokKind::RBrace && at(i).kind != TokKind::Eof)
                ret = eval_expr(i, locals);
            else
                ret = JsVal::undef();
            if (at(i).kind == TokKind::Semi) i++;
            returned = true;
            return;
        }
        if (at(i).kind == TokKind::Ident && (at(i).raw == "var" || at(i).raw == "let" || at(i).raw == "const")) {
            i++;
            while (at(i).kind == TokKind::Ident && !aborted) {
                std::string_view vname = at(i++).raw;
                JsVal val = JsVal::undef();
                if (at(i).kind == TokKind::Eq) { i++; val = eval_expr(i, locals); }
                if (!aborted && !locals.set(vname, std::move(val))) { aborted = true; return; }
                if (at(i).kind == TokKind::Comma) i++;
                else break;
            }
            if (at(i).kind == TokKind::Semi) i++;
            return;
        }
        if (at(i).kind == TokKind::Ident && at(i).raw == "if") {
            i++;
            JsVal cond = JsVal::boolean(false);
            if (at(i).kind == TokKind::LParen) {
                i++;
                cond = eval_expr(i, locals);
                if (at(i).kind == TokKind::RParen) i++;
            }
            if (aborted) return;
            if (cond.truthy()) {
                exec_stmt(i, locals, returned, ret);
                if (!returned && !aborted && at(i).kind == TokKind::Ident && at(i).raw == "else") {
                    i++;
                    skip_stmt(i);
                }
            } else {
                skip_stmt(i);
                if (!aborted && at(i).kind == TokKind::Ident && at(i).raw == "else") {
                    i++;
                    exec_stmt(i, locals, returned, ret);
                }
            }
            return;
        }
        if (at(i).kind == TokKind::Ident && at(i).raw == "while") {
            i++;
            size_t cond_tok = i;
            skip_balanced(i, TokKind::LParen, TokKind::RParen);
            size_t body_tok = i;
            skip_stmt(i);
            size_t end_tok = i;
            while (!returned && !aborted) {
                if (!wd.tick()) { aborted = true; break; }
                size_t ci = cond_tok;
                if (at(ci).kind == TokKind::LParen) ci++;
                JsVal cond = eval_expr(ci, locals);
                if (aborted || !cond.truthy()) break;
                size_t bi = body_tok;
                exec_stmt(bi, locals, returned, ret);
            }
            i = end_tok;
            return;
        }
        if (at(i).kind == TokKind::Ident && at(i).raw == "function") {
            i++;
            if (at(i).kind == TokKind::Ident) i++;
            skip_balanced(i, TokKind::LParen, TokKind::RParen);
            skip_balanced(i, TokKind::LBrace, TokKind::RBrace);
            return;
        }
        (void)eval_expr(i, locals);
        if (at(i).kind == TokKind::Semi) i++;
    }
};

std::string win_or_host_env(const char *name)
{
    if (char *v = tt_env_get(name)) {
        std::string r = v;
        free(v);
        if (!r.empty()) return r;
    }
    const char *e = getenv(name);
    return (e && *e) ? std::string(e) : std::string();
}

/* Honor system http_proxy / https_proxy / no_proxy env vars as fallback */
bool host_in_no_proxy(std::string_view host)
{
    std::string np_s = win_or_host_env("no_proxy");
    if (np_s.empty()) np_s = win_or_host_env("NO_PROXY");
    if (np_s.empty() || host.empty()) return false;
    return tt_proxy_bypassed(std::string(host), np_s, true, true);
}

bool proxy_from_env(std::string_view url, std::string_view host, JsStr &out)
{
    if (!host.empty() && host_in_no_proxy(host)) return JsStr::try_make("DIRECT", 6, out);
    bool is_https = url.size() >= 8 && !strncasecmp(url.data(), "https://", 8);
    std::string s = win_or_host_env(is_https ? "https_proxy" : "http_proxy");
    if (s.empty()) s = win_or_host_env(is_https ? "HTTPS_PROXY" : "HTTP_PROXY");
    if (s.empty()) s = win_or_host_env("all_proxy");
    if (s.empty()) s = win_or_host_env("ALL_PROXY");
    if (s.empty()) return JsStr::try_make("DIRECT", 6, out);
    const char *kind = "PROXY ";
    if (!strncasecmp(s.c_str(), "socks5://", 9) || !strncasecmp(s.c_str(), "socks4://", 9) || !strncasecmp(s.c_str(), "socks://", 8)) {
        kind = "SOCKS ";
    }
    size_t scheme_end = s.find("://");
    if (scheme_end != std::string::npos) s = s.substr(scheme_end + 3);
    size_t at_pos = s.rfind('@');
    if (at_pos != std::string::npos) s = s.substr(at_pos + 1);
    while (!s.empty() && s.back() == '/') s.pop_back();
    if (s.empty()) return JsStr::try_make("DIRECT", 6, out);
    return JsStr::try_concat(kind, s, out, nullptr);
}

std::string_view extract_host_from_url(std::string_view url) noexcept
{
    size_t s = url.find("://");
    size_t p = (s == std::string_view::npos) ? 0 : s + 3;
    size_t e = url.find_first_of("/?#", p);
    std::string_view auth = (e == std::string_view::npos) ? url.substr(p) : url.substr(p, e - p);
    size_t at_p = auth.rfind('@');
    if (at_p != std::string_view::npos) auth = auth.substr(at_p + 1);
    if (!auth.empty() && auth[0] == '[') {
        size_t rb = auth.find(']');
        return rb == std::string_view::npos ? auth : auth.substr(1, rb - 1);
    }
    size_t col = auth.find(':');
    return col == std::string_view::npos ? auth : auth.substr(0, col);
}

bool evaluate_pac_script(std::string_view script, const JsStr &url, const JsStr &host, JsStr &result_out) noexcept
{
    PacWatchdog wd;
    wd.start();
    TryVec<Tok> toks;
    if (!tokenize_pac(script, toks, wd) || toks.empty()) return false;
    PacEval ev(toks, wd);
    ev.index_top_level();
    if (ev.aborted) return false;
    const PacFuncDef *fn = ev.funcs.find("FindProxyForURL");
    if (!fn) return false;
    JsStr h = host;
    if (h.empty() && !JsStr::try_make(extract_host_from_url(url.view()), h, &wd)) return false;
    TryVec<JsVal> args;
    if (!args.push_back(JsVal::string(url)) || !args.push_back(JsVal::string(h))) return false;
    JsVal res = ev.call_func(*fn, args);
    if (ev.aborted || res.kind != ValKind::Str || res.str.empty()) return false;
    result_out = std::move(res.str);
    return true;
}

bool read_guest_cstr_buf(const char *p, DWORD max_len, bool has_len, tt::TryBuf &out, DWORD *err_out)
{
    out.drop_front(out.size());
    size_t scan = 0;
    if (has_len) {
        if (!tt_mem_readable(p, max_len)) { *err_out = ERROR_INVALID_PARAMETER; return false; }
        scan = max_len;
    } else {
        if (!tt_peek_len(p, &scan)) { *err_out = ERROR_INVALID_PARAMETER; return false; }
    }
    char chunk[2048];
    size_t off = 0;
    while (off < scan) {
        size_t take = std::min(sizeof(chunk), scan - off);
        if (!tt_peek_copy(chunk, p + off, take)) { *err_out = ERROR_INVALID_PARAMETER; return false; }
        const void *nul = memchr(chunk, '\0', take);
        size_t keep = nul ? (size_t)((const char *)nul - chunk) : take;
        if (keep && !out.append(chunk, keep)) { *err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
        if (nul) break;
        off += take;
    }
    return true;
}

bool read_pac_file(const char *win_path, tt::TryBuf &out, DWORD *err_out)
{
    *err_out = ERROR_FILE_NOT_FOUND;
    if (!win_path) return false;
    size_t plen = 0;
    if (!tt_peek_len(win_path, &plen) || plen == 0) return false;
    tt::TryBuf pbuf;
    char chunk[2048];
    size_t poff = 0;
    while (poff < plen) {
        size_t take = std::min(sizeof(chunk), plen - poff);
        if (!tt_peek_copy(chunk, win_path + poff, take)) return false;
        if (!pbuf.append(chunk, take)) { *err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
        poff += take;
    }
    char z = '\0';
    if (!pbuf.append(&z, 1)) { *err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
    char *u = tt_win_to_unix(tt::AU(pbuf.data()));
    if (!u) return false;
    int fd;
    do {
        fd = open(u, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    free(u);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return false;
    }
    for (;;) {
        ssize_t r = read(fd, chunk, sizeof(chunk));
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (r == 0) break;
        if (!out.append(chunk, (size_t)r)) {
            close(fd);
            *err_out = ERROR_NOT_ENOUGH_MEMORY;
            return false;
        }
    }
    close(fd);
    return true;
}

BOOL init_autoproxy_impl(DWORD version, char *tmpfile, char *mime, void *callbacks, AutoProxyScriptBuffer *buf)
{
    (void)version; (void)mime; (void)callbacks;
    auto *script = new (std::nothrow) PacScriptBuf();
    if (!script) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (buf) {
        if (!tt_mem_readable(buf, sizeof *buf)) {
            script->release();
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        AutoProxyScriptBuffer snap{};
        tt_read_once(snap, buf);
        if (snap.dwStructSize != sizeof snap ||
            !snap.lpszScriptBuffer || snap.dwScriptBufferSize == 0) {
            script->release();
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        DWORD err = ERROR_INVALID_PARAMETER;
        if (!read_guest_cstr_buf(snap.lpszScriptBuffer, snap.dwScriptBufferSize, true, script->data, &err)) {
            script->release();
            tt_set_last_error(err);
            return FALSE;
        }
    } else if (tmpfile) {
        DWORD err = ERROR_FILE_NOT_FOUND;
        if (!read_pac_file(tmpfile, script->data, &err)) {
            script->release();
            tt_set_last_error(err);
            return FALSE;
        }
    } else {
        script->release();
        return FALSE;
    }
    PacScriptBuf *old = nullptr;
    pthread_mutex_lock(&g_pac_mu);
    old = g_pac_script;
    g_pac_script = script;
    g_pac_loaded = true;
    pthread_mutex_unlock(&g_pac_mu);
    if (old) old->release();
    return TRUE;
}

BOOL deinit_autoproxy_impl(char *mime, DWORD reserved)
{
    (void)mime; (void)reserved;
    PacScriptBuf *old = nullptr;
    pthread_mutex_lock(&g_pac_mu);
    old = g_pac_script;
    g_pac_script = nullptr;
    g_pac_loaded = false;
    pthread_mutex_unlock(&g_pac_mu);
    if (old) old->release();
    return TRUE;
}

BOOL get_proxy_info_impl(const char *url, DWORD url_len, char *host, DWORD host_len, char **out_proxy, DWORD *out_len, bool allow_env_fallback)
{
    if (!url || !out_proxy || !out_len ||
        !tt_mem_writable(out_proxy, sizeof *out_proxy) ||
        !tt_mem_writable(out_len, sizeof *out_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::TryBuf url_buf;
    DWORD err = ERROR_INVALID_PARAMETER;
    if (!read_guest_cstr_buf(url, url_len, url_len > 0, url_buf, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    JsStr url_s;
    if (!JsStr::try_make(url_buf.data(), url_buf.size(), url_s)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    JsStr host_s;
    if (host) {
        tt::TryBuf host_buf;
        if (!read_guest_cstr_buf(host, host_len, host_len > 0, host_buf, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
        if (!JsStr::try_make(host_buf.data(), host_buf.size(), host_s)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    } else {
        if (!JsStr::try_make(extract_host_from_url(url_s.view()), host_s)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }

    PacScriptBuf *script = nullptr;
    bool loaded = false;
    pthread_mutex_lock(&g_pac_mu);
    loaded = g_pac_loaded;
    if (loaded && g_pac_script) {
        script = g_pac_script;
        script->add_ref();
    }
    pthread_mutex_unlock(&g_pac_mu);

    JsStr result;
    if (loaded) {
        std::string_view sv(script && script->data.data() ? script->data.data() : "",
                            script ? script->data.size() : 0);
        bool ok = evaluate_pac_script(sv, url_s, host_s, result);
        if (script) script->release();
        if (!ok) {
            if (allow_env_fallback) {
                if (!proxy_from_env(url_s.view(), host_s.view(), result)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
            } else {
                tt_set_last_error(ERR_CAN_NOT_COMPLETE);
                return FALSE;
            }
        }
    } else {
        if (script) script->release();
        if (!allow_env_fallback) {
            tt_set_last_error(ERR_CAN_NOT_COMPLETE);
            return FALSE;
        }
        if (!proxy_from_env(url_s.view(), host_s.view(), result)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }

    size_t alloc_len = 0;
    if (!tt::checked_add(result.size(), (size_t)1, &alloc_len) || alloc_len > 0xFFFFFFFFu) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    char *mem = (char *)tt_global_alloc(0x0040 /* GPTR = GMEM_FIXED | GMEM_ZEROINIT */, alloc_len);
    if (!mem) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    memcpy(mem, result.c_str(), alloc_len);
    *out_proxy = mem;
    *out_len = (DWORD)alloc_len;
    return TRUE;
}

} // namespace

static WINAPI BOOL tt_InternetInitializeAutoProxyDll(DWORD version, char *tmpfile, char *mime, void *callbacks, AutoProxyScriptBuffer *buf)
{
    return init_autoproxy_impl(version, tmpfile, mime, callbacks, buf);
}
static WINAPI BOOL tt_InternetDeInitializeAutoProxyDll(char *mime, DWORD reserved)
{
    return deinit_autoproxy_impl(mime, reserved);
}
static WINAPI BOOL tt_InternetGetProxyInfo(const char *url, DWORD url_len, char *host, DWORD host_len, char **out_proxy, DWORD *out_len)
{
    return get_proxy_info_impl(url, url_len, host, host_len, out_proxy, out_len, false);
}
static WINAPI BOOL tt_InternetInitializeAutoProxyDllEx(DWORD version, char *tmpfile, char *mime, void *callbacks, AutoProxyScriptBuffer *buf)
{
    return init_autoproxy_impl(version, tmpfile, mime, callbacks, buf);
}
static WINAPI BOOL tt_InternetDeInitializeAutoProxyDllEx(char *mime, DWORD reserved)
{
    return deinit_autoproxy_impl(mime, reserved);
}
static WINAPI BOOL tt_InternetGetProxyInfoEx(const char *url, DWORD url_len, char *host, DWORD host_len, char **out_proxy, DWORD *out_len)
{
    return get_proxy_info_impl(url, url_len, host, host_len, out_proxy, out_len, true);
}

TT_EXPORTS("jsproxy", jsproxy,
    TT_X(InternetInitializeAutoProxyDll),     { "#101", (void *)tt_InternetInitializeAutoProxyDll },
    TT_X(InternetDeInitializeAutoProxyDll),   { "#102", (void *)tt_InternetDeInitializeAutoProxyDll },
    TT_X(InternetGetProxyInfo),               { "#103", (void *)tt_InternetGetProxyInfo },
    TT_X(InternetInitializeAutoProxyDllEx),   { "#104", (void *)tt_InternetInitializeAutoProxyDllEx },
    TT_X(InternetDeInitializeAutoProxyDllEx), { "#105", (void *)tt_InternetDeInitializeAutoProxyDllEx },
    TT_X(InternetGetProxyInfoEx),             { "#106", (void *)tt_InternetGetProxyInfoEx })
