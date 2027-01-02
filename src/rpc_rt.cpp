/*
 * rpcrt4's runtime for plain (non-COM) RPC over ncalrpc, ncacn_np and ncacn_ip_tcp: string bindings, binding handles, the
 * server (protocol sequences, interfaces, listening), a local endpoint mapper, context handles and
 * impersonation. The NDR engine (src/ndr_call.cpp) marshals; this file moves the bytes.
 *
 *  - Transport: Titania's own. An endpoint is a unix stream socket in <runtime dir>/titania-<prefix hash>/
 *    com/rpc/ (the out-of-process COM directory, src/orpc.cpp: private 0700 directories of this user); both
 *    ends check the peer as the handle broker does (same user, same PID namespace, a Titania process).
 *    ncacn_np's pipe names, ncalrpc's port names and ncacn_ip_tcp's port numbers map to socket names; only the
 *    local machine is reachable (no TCP port is opened: the peer check needs the unix socket's credentials).
 *    An endpoint's security descriptor is in the file sd-<socket file>; the client asks it when it connects.
 *  - Associations: a client binding handle (and the context handles opened through it) owns one association
 *    with the server: a random id sent when each of its connections opens. A binding has as many connections
 *    as it has concurrent calls. When the association's last connection closes (RpcBindingFree with no context
 *    handle left, or the client's death), the server runs the rundown routines of its context handles.
 *  - Messages: request { len, type, procnum, flags, interface id + version, object uuid } + NDR data; reply
 *    { len, type (reply/fault), status } + NDR data. Payloads are 8-aligned in memory (NDR alignment).
 *  - Endpoint mapper: RpcEpRegister writes <dir>/ep-<interface>-<major>-<protseq>-<pid> with the endpoint;
 *    a binding without an endpoint resolves to a live registrant (or the interface's well-known endpoint).
 */
#include "ndr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/fiber_tls.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/rwlock.h"
#include "util/random.h"
#include "util/fnv1a.h"
#include "util/guid.h"
#include "util/guid_hash.h"
#include "util/url_pct.h"
#include "util/flock_ns.h"
#include "util/poll_eintr.h"
#include "util/sd_tail.h"
#include "util/win_id.h"
#include "util/io_threads.h"
#include "util/try_shared.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "fingerprint.h"
#include "ntdll_alpc_internal.h"
#include "orpc.h"
#include "rpc_server_flag.h"
#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <new>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unordered_set>
#include <sys/un.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>
#include <errno.h>

bool tt_hb_peer_ok(int fd);   /* src/hbroker.cpp */
ULONG tt_rpc_get_server_stack_size(void);   /* src/rpcrt4.cpp */
int tt_rpc_exception_filter(DWORD code);    /* src/rpcrt4.cpp */
extern bool tt_sched_ensure_rpc(void) __attribute__((weak));   /* src/taskschd_engine.cpp */
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
extern uint64_t tt_sec_effective_token_serial(void);
extern void *tt_sec_capture_pipe_token(int level, bool effective_only);
extern std::vector<uint8_t> tt_sec_pipe_token_blob(void *tok);
extern void *tt_sec_pipe_token_from_blob(const uint8_t *buf, size_t size, int level);
extern void tt_sec_ref_pipe_token(void *tok);
extern void tt_sec_release_pipe_token(void *tok);
extern BOOL tt_sec_impersonate_token(void *tok);

using namespace ndr;

namespace {
bool fill_random(void *p, size_t n)
{
    return tt_getrandom_full(p, n);
}

static inline char ascii_lo(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c; }
static bool ieq(const std::string &a, const std::string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) if (ascii_lo(a[i]) != ascii_lo(b[i])) return false;
    return true;
}
static bool ieq_lit(const std::string &a, const char *lit)
{
    size_t n = strlen(lit);
    if (a.size() != n) return false;
    for (size_t i = 0; i < n; i++) if (ascii_lo(a[i]) != lit[i]) return false;
    return true;
}
static bool iprefix_lit(const std::string &a, const char *lit)
{
    size_t n = strlen(lit);
    if (a.size() < n) return false;
    for (size_t i = 0; i < n; i++) if (ascii_lo(a[i]) != lit[i]) return false;
    return true;
}
static bool rpc_try_str_assign(std::string &dst, const std::string &src) noexcept
{
    if (!tt::try_str_reserve(dst, src.size())) return false;
    dst.assign(src.data(), src.size());
    return true;
}
static bool rpc_poke_ptr(void *dst, void *val) { return tt_poke((void **)dst, val); }
struct GuidEq { bool operator()(const GUID &a, const GUID &b) const { return tt_guid_eq(a, b); } };

constexpr DWORD RPC_S_DUPLICATE_ENDPOINT = 1740, RPC_S_SERVER_TOO_BUSY = 1723, RPC_S_ACCESS_DENIED = 5, RPC_S_INVALID_SECURITY_DESC = 1338,
                RPC_S_INVALID_ENDPOINT = 1706, RPC_S_OBJECT_NOT_FOUND = 1710, RPC_S_BINDING_HAS_NO_AUTH = 1746,
                RPC_S_MGR_TYPE_UNKNOWN = 1716, RPC_S_INVALID_STRING_UUID_ = 1705, RPC_S_MAX_CALLS_TOO_SMALL_ = 1742;
const GUID nil_uuid = {};

/* ------------------------------------------------------------------ strings */

std::string lower(std::string s) { for (char &c : s) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a'); return s; }
char *dup_a(const std::string &s)   /* UTF-8 -> the ANSI code page */
{
    tt::UA a(s.c_str());
    size_t n = a ? strlen(a) + 1 : 0;
    char *p = n ? (char *)tt_heap_alloc(n, false) : nullptr;
    if (p) memcpy(p, a, n);
    return p;
}
WCHAR *dup_w(const std::string &s)
{
    int n = tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0);
    WCHAR *p = (WCHAR *)tt_heap_alloc((size_t)(n > 0 ? n : 1) * 2, false);
    if (p) { if (n > 0) tt_utf8_to_utf16(s.c_str(), -1, p, n); else p[0] = 0; }
    return p;
}
std::string from_a(const char *a) { tt::AU u(a); return u ? std::string(u) : std::string(); }
std::string from_w(const WCHAR *w) { if (!w) return std::string(); tt::U8 u(w); return u.c_str() ? std::string(u.c_str()) : std::string(); }
std::string guid_text(const GUID &g)
{
    return tt_guid_format_a(g, false, false);
}
bool parse_guid(const std::string &s, GUID *g)
{
    return tt_guid_parse_a(s.data(), s.size(), g, TT_GUID_BARE_ONLY);
}

/* ------------------------------------------------------------------ bindings */

enum Protseq { PS_NONE, PS_LRPC, PS_NP, PS_TCP };
/* the names by Protseq: as string bindings spell them, and in socket and endpoint mapper file names */
constexpr const char *PROTSEQ_NAME[] = { "", "ncalrpc", "ncacn_np", "ncacn_ip_tcp" };
constexpr const char *PROTSEQ_FILE[] = { "", "lrpc", "np", "tcp" };
Protseq protseq_of(const std::string &p, DWORD *st)
{
    std::string l = lower(p);
    for (int i = PS_LRPC; i <= PS_TCP; i++) if (l == PROTSEQ_NAME[i]) return (Protseq)i;
    /* a well-formed one we lack (ncadg_ip_udp, ncacn_http, ..., also unknown ones: Win11 26100) is not supported */
    if (!l.compare(0, 6, "ncacn_") || !l.compare(0, 6, "ncadg_")) *st = RPC_S_PROTSEQ_NOT_SUPPORTED;
    else *st = RPC_S_INVALID_RPC_PROTSEQ;
    return PS_NONE;
}
/* an endpoint's syntax: a pipe's path, a port number */
bool endpoint_valid(Protseq ps, const std::string &ep)
{
    if (ep.empty()) return false;
    if (ps == PS_NP) return lower(ep).compare(0, 6, "\\pipe\\") == 0;
    if (ps != PS_TCP) return true;
    unsigned n = 0;
    for (char c : ep) { if (c < '0' || c > '9' || (n = n * 10 + (unsigned)(c - '0')) > 65535) return false; }
    return n != 0;
}
/* the machine names that mean this one */
bool local_address(const std::string &a)
{
    if (a.empty() || a == "." || lower(a) == "localhost" || a == "127.0.0.1" || a == "::1") return true;
    std::string s = a;
    if (s.size() > 2 && s[0] == '\\' && s[1] == '\\') s = s.substr(2);
    if (s == "." || lower(s) == "localhost") return true;
    std::string host = tt_fp::computer_name();
    return !host.empty() && ieq(s, host);
}

constexpr size_t RPC_BUF_SHARDS = 32;
struct alignas(64) RpcBufShard {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_set<void *> bufs;
};
static RpcBufShard g_rpc_buf_shards[RPC_BUF_SHARDS];
static inline RpcBufShard &rpc_buf_shard(const void *p)
{
    uintptr_t v = (uintptr_t)p;
    v ^= v >> 16;
    v *= 0x45d9f3bu;
    return g_rpc_buf_shards[(v >> 4) & (RPC_BUF_SHARDS - 1)];
}
static bool rpc_buf_track(void *p)
{
    if (!p) return true;
    RpcBufShard &sh = rpc_buf_shard(p);
    tt::SysvScopedLock l(sh.lock);
    if (!tt::try_hash_insert_probe(sh.bufs)) return false;
    sh.bufs.insert(p);
    return true;
}
static void rpc_buf_free(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        RpcBufShard &sh = rpc_buf_shard(p);
        tt::SysvScopedLock l(sh.lock);
        owned = sh.bufs.erase(p) > 0;
    }
    if (owned) tt_heap_free(p);
}

struct IdleConn { int fd = -1; uint64_t tok_serial = 0; uint32_t imp_level = 2; };
struct Binding {
    bool server = false;
    bool freed = false;            /* RpcBindingFree claimed the handle's reference */
    std::string protseq, addr, endpoint, options;
    GUID object = {};
    uint64_t assoc = 0;            /* the association's id (client) */
    LONG refs = 1;                 /* the handle, its context handles and calls in progress (g_bind_lock) */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<IdleConn> idle;    /* open connections between calls */
    struct ServerCall *call = nullptr;   /* server binding: the call it stands for */
    bool has_auth = false;
    std::string auth_princ;
    ULONG auth_level = 0, auth_svc = 0, authz_svc = 0;
    void *auth_identity = nullptr;
    ULONG qos_ver = 0, qos_caps = 0, qos_tracking = 0, qos_impersonation = 0;
    ~Binding() { for (const IdleConn &c : idle) close(c.fd); pthread_mutex_destroy(&lock); }
};
/* the handles this process gave out (leaf lock, 32 cache-line-aligned shards): never dereferenced unchecked */
constexpr size_t BIND_SHARDS = 32;
struct alignas(64) BindShard {
    pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
    std::unordered_set<void *> bindings, cctx;
};
BindShard g_bind_shards[BIND_SHARDS];
BindShard &bind_shard(const void *p)
{
    uintptr_t v = (uintptr_t)p;
    v ^= v >> 16;
    v *= 0x45d9f3bu;
    return g_bind_shards[(v >> 4) & (BIND_SHARDS - 1)];
}
void *binding_publish(Binding *b)
{
    BindShard &s = bind_shard(b);
    tt::SysvScopedWrLock l(s.lock);
    if (!tt::try_hash_insert_probe(s.bindings)) return nullptr;
    s.bindings.insert(b);
    return b;
}
extern "C" {
void tt_rpcrt4_ext_binding_freed(void *binding);
}
void server_call_delete(struct ServerCall *c);
void binding_release(Binding *b)
{
    if (!b) return;
    /* Lock-free CAS fast path while refs stays above 1. */
    LONG cur = __atomic_load_n(&b->refs, __ATOMIC_ACQUIRE);
    while (cur > 1) {
        if (__atomic_compare_exchange_n(&b->refs, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return;
    }
    bool del = false;
    {
        BindShard &s = bind_shard(b);
        tt::SysvScopedWrLock l(s.lock);
        del = (__atomic_sub_fetch(&b->refs, 1, __ATOMIC_ACQ_REL) == 0);
        if (del) s.bindings.erase(b);
    }
    if (del) {
        tt_rpcrt4_ext_binding_freed(b);
        if (b->server) server_call_delete(b->call);
        else delete b;
    }
}
/* a reference to a live binding for the scope of a call */
struct BindingRef {
    Binding *p = nullptr;
    BindingRef() = default;
    explicit BindingRef(Binding *b) : p(b) {}
    BindingRef(BindingRef &&o) : p(o.p) { o.p = nullptr; }
    BindingRef &operator=(BindingRef &&o) { if (this != &o) { binding_release(p); p = o.p; o.p = nullptr; } return *this; }
    ~BindingRef() { binding_release(p); }
    Binding *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};
BindingRef binding_acquire(void *h)
{
    if (!h) return BindingRef();
    BindShard &s = bind_shard(h);
    tt::SysvScopedRdLock l(s.lock);
    if (!s.bindings.count(h)) return BindingRef();
    Binding *b = (Binding *)h;
    if (b->server && __atomic_load_n(&b->freed, __ATOMIC_ACQUIRE)) return BindingRef();
    __atomic_add_fetch(&b->refs, 1, __ATOMIC_RELAXED);
    return BindingRef(b);
}
/* RpcBindingFree / RpcBindingVectorFree: atomically claim and drop the handle's reference once */
bool binding_free_handle(void *h)
{
    if (!h) return false;
    Binding *b = nullptr;
    bool del = false;
    {
        BindShard &s = bind_shard(h);
        tt::SysvScopedWrLock l(s.lock);
        if (!s.bindings.count(h)) return false;
        b = (Binding *)h;
        if (b->server || b->freed) return false;
        b->freed = true;
        del = (__atomic_sub_fetch(&b->refs, 1, __ATOMIC_ACQ_REL) == 0);
        if (del) s.bindings.erase(b);
    }
    if (del) {
        tt_rpcrt4_ext_binding_freed(b);
        delete b;
    }
    return true;
}

/* a backslash quotes the next character of a string binding's component */
std::string unescape(const std::string &s)
{
    std::string r;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '\\' && i + 1 < s.size()) i++;
        r += s[i];
    }
    return r;
}
std::string escape(const std::string &s, bool escape_comma = false)
{
    std::string r;
    for (char c : s) {
        if (strchr("@:[]\\", c) || (escape_comma && c == ',')) r += '\\';
        r += c;
    }
    return r;
}
/* the first unquoted c */
size_t find_unquoted(const std::string &s, char c, size_t from)
{
    for (size_t i = from; i < s.size(); i++) {
        if (s[i] == c) return i;
        if (s[i] == '\\') i++;
    }
    return std::string::npos;
}
/* "ObjUuid@protseq:address[endpoint,options]" */
DWORD parse_string_binding(const std::string &s, std::string *obj, std::string *ps, std::string *addr, std::string *ep, std::string *opt)
{
    size_t at = find_unquoted(s, '@', 0), colon;
    size_t start = 0;
    obj->clear(); ps->clear(); addr->clear(); ep->clear(); opt->clear();
    if (at != std::string::npos && at < find_unquoted(s, ':', 0)) { *obj = unescape(s.substr(0, at)); start = at + 1; }
    colon = find_unquoted(s, ':', start);
    if (colon == std::string::npos) return RPC_S_INVALID_STRING_BINDING;
    *ps = unescape(s.substr(start, colon - start));
    size_t br = find_unquoted(s, '[', colon + 1);
    *addr = unescape(s.substr(colon + 1, br == std::string::npos ? std::string::npos : br - colon - 1));
    if (br != std::string::npos) {
        size_t end = find_unquoted(s, ']', br);
        if (end == std::string::npos) return RPC_S_INVALID_ENDPOINT_FORMAT;   /* '[' never closed */
        if (end + 1 != s.size()) return RPC_S_INVALID_STRING_BINDING;
        std::string in = s.substr(br + 1, end - br - 1);
        size_t comma = find_unquoted(in, ',', 0);
        std::string first = in.substr(0, comma);
        if (first.compare(0, 9, "endpoint=") == 0) first = first.substr(9);
        *ep = unescape(first);
        if (comma != std::string::npos) *opt = unescape(in.substr(comma + 1));
    }
    /* an '@' always names an object UUID: "@ncalrpc:" is RPC_S_INVALID_STRING_UUID (Win11 26100) */
    if (start) { GUID g; if (!parse_guid(*obj, &g)) return RPC_S_INVALID_STRING_UUID_; }
    return 0;
}

std::string compose(const std::string &obj, const std::string &ps, const std::string &addr, const std::string &ep, const std::string &opt)
{
    std::string s;
    if (!obj.empty()) s += escape(obj) + "@";
    s += escape(ps) + ":" + escape(addr);
    if (!ep.empty() || !opt.empty()) { s += "[" + escape(ep, true); if (!opt.empty()) s += "," + escape(opt, true); s += "]"; }
    return s;
}

/* ------------------------------------------------------------------ endpoints: socket paths */

std::string rpc_dir(void)
{
    const char *com = orpc::com_directory();
    if (!com || !*com) return std::string();
    std::string d = std::string(com) + "/rpc";
    mkdir(d.c_str(), 0700);
    struct stat st;
    if (lstat(d.c_str(), &st) || !S_ISDIR(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 0777) != 0700) return std::string();
    return d;
}
/* the socket file name of an endpoint: endpoint names are case-insensitive */
std::string endpoint_file(Protseq ps, const std::string &ep)
{
    std::string e = lower(ep), out = std::string(PROTSEQ_FILE[ps]) + "-";
    if (e.size() > 60) {
        uint64_t h = tt_fnv1a_64(e.data(), e.size());
        char b[24]; snprintf(b, sizeof b, "h%016llx", (unsigned long long)h);
        return out + b;
    }
    for (unsigned char c : e) {
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') out += (char)c;
        else tt_pct_append_byte(out, c, false);
    }
    return out;
}
bool endpoint_addr(const std::string &dir, const std::string &file, sockaddr_un *sa)
{
    memset(sa, 0, sizeof *sa);
    sa->sun_family = AF_UNIX;
    std::string p = dir + "/" + file;
    if (p.size() >= sizeof sa->sun_path) {
        static int dfd = -1;
        int cur = __atomic_load_n(&dfd, __ATOMIC_ACQUIRE);
        if (cur < 0) {
            int f;
            do { f = open(dir.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC); } while (f < 0 && errno == EINTR);
            if (f >= 0) {
                int e = -1;
                if (__atomic_compare_exchange_n(&dfd, &e, f, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) cur = f;
                else { close(f); cur = e; }
            }
        }
        snprintf(sa->sun_path, sizeof sa->sun_path, "/proc/self/fd/%d/%s", cur, file.c_str());
        return cur >= 0 && strlen(sa->sun_path) < sizeof sa->sun_path - 1;
    }
    memcpy(sa->sun_path, p.c_str(), p.size() + 1);
    return true;
}

/* an endpoint's security descriptor (empty: none), in place before its socket is; what a dead server left goes */
bool endpoint_sd_put(const std::string &path, const std::vector<BYTE> &sd)
{
    unlink(path.c_str());
    if (sd.empty()) return true;
    int fd;
    do { fd = open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600); } while (fd < 0 && errno == EINTR);
    bool ok = fd >= 0 && tt_sd_tail_put(fd, 0, sd);
    if (fd >= 0) close(fd);
    return ok;
}
/* what the calling thread's token gets from it: as a pipe or an ALPC port, checked where it is opened. A pipe's client needs
 * to read and write, not FILE_CREATE_PIPE_INSTANCE, which GENERIC_WRITE holds and servers keep from clients (inferred, RPCS-5) */
DWORD endpoint_sd_check(const std::string &path, Protseq ps)
{
    if (ps == PS_TCP) return 0;
    std::vector<BYTE> sd;
    int fd;
    do { fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        if (errno != ENOENT) return RPC_S_SERVER_UNAVAILABLE;
    } else {
        bool there = tt_sd_tail_get(fd, 0, &sd);
        close(fd);
        if (!there) return RPC_S_ACCESS_DENIED;
    }
    return (ps == PS_NP ? tt_sd_buf_access_check(sd, TT_OBJ_FILE, 0, 0x0012019Bu, nullptr)
                        : tt_sd_buf_access_check(sd, TT_OBJ_CUSTOM, tt_alpc::KIND_PORT_CONN, tt_alpc::PORT_CONNECT, nullptr)) ? RPC_S_ACCESS_DENIED : 0;
}

/* ------------------------------------------------------------------ the wire */

/* T_LISTENING: RpcMgmtIsServerListening of another process; a T_REPLY with the answer as its status, no data.
 * A call's flags: the authentication level and service (<< 8) of its binding, 0 = none. */
enum : uint32_t { T_HELLO = 0x4F4C4548, T_CALL = 1, T_REPLY = 2, T_FAULT = 3, T_LISTENING = 4, T_TOKEN = 5 };
struct Hello { uint32_t type; uint32_t pid; uint64_t assoc; };
struct ReqHdr { uint32_t len, type, procnum, flags; GUID itf; uint16_t vmaj, vmin; GUID object; uint32_t pad; };
struct RepHdr { uint32_t len, type, status, pad; };
static_assert(sizeof(ReqHdr) % 8 == 0 && sizeof(RepHdr) % 8 == 0, "8-aligned payloads");
constexpr uint32_t MAX_MSG = 0x7FFFFFFFu;   /* Win11 RPC/NDR 2 GiB wire message limit */

static int g_rpc_srv_snd_timeout_ms = -1;
static WINAPI __attribute__((noinline, cold)) int rpc_srv_snd_timeout_init_slow()
{
    int ms = 30000;
    if (getenv("TITANIA_TEST_HOOKS")) {
        if (const char *s = getenv("TITANIA_TEST_RPC_SNDTIMEO_MS")) {
            int v = atoi(s);
            if (v > 0 && v < 30000) ms = v;
        }
    }
    __atomic_store_n(&g_rpc_srv_snd_timeout_ms, ms, __ATOMIC_RELAXED);
    return ms;
}
int rpc_srv_snd_timeout_ms()
{
    int ms = __atomic_load_n(&g_rpc_srv_snd_timeout_ms, __ATOMIC_RELAXED);
    return __builtin_expect(ms >= 0, 1) ? ms : rpc_srv_snd_timeout_init_slow();
}
bool write_all(int fd, const void *p, size_t n, int timeout_ms = -1)
{
    const uint8_t *b = (const uint8_t *)p;
    uint64_t dl = 0;
    while (n) {
        ssize_t k = send(fd, b, n, MSG_NOSIGNAL | (timeout_ms >= 0 ? MSG_DONTWAIT : 0));
        if (k > 0) {
            b += k; n -= (size_t)k;
            dl = 0;
            continue;
        }
        if (k == 0) return false;
        if (timeout_ms < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) return false;
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t now = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
        if (!dl) dl = now + (uint64_t)timeout_ms * 1000000ull;
        if (now >= dl) return false;
        uint64_t left = (dl - now + 999999ull) / 1000000ull;
        int rem = left > (uint64_t)INT_MAX ? INT_MAX : (int)left;
        if (tt_poll_fd_eintr(fd, POLLOUT, rem) <= 0) return false;
    }
    return true;
}
bool read_all(int fd, void *p, size_t n)
{
    uint8_t *b = (uint8_t *)p;
    while (n) {
        ssize_t k = recv(fd, b, n, 0);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        b += k; n -= (size_t)k;
    }
    return true;
}
uint32_t rpc_to_sec_imp_level(ULONG rpc_imp)
{
    switch (rpc_imp) {
    case 1: return 0; /* RPC_C_IMP_LEVEL_ANONYMOUS -> SecurityAnonymous */
    case 2: return 1; /* RPC_C_IMP_LEVEL_IDENTIFY -> SecurityIdentification */
    case 4: return 3; /* RPC_C_IMP_LEVEL_DELEGATE -> SecurityDelegation */
    default: return 2; /* RPC_C_IMP_LEVEL_DEFAULT / IMPERSONATE -> SecurityImpersonation */
    }
}
bool send_client_token_if_needed(int fd, uint64_t *tok_serial, uint32_t *imp_level, uint32_t want_imp)
{
    uint64_t cur = tt_sec_effective_token_serial();
    if (*tok_serial && *tok_serial == cur && *imp_level == want_imp) return true;
    void *tok = tt_sec_capture_pipe_token((int)want_imp, false);
    if (!tok) return false;
    std::vector<uint8_t> blob = tt_sec_pipe_token_blob(tok);
    tt_sec_release_pipe_token(tok);
    if (blob.empty() || blob.size() > MAX_MSG - sizeof(ReqHdr)) return false;
    ReqHdr th = {};
    th.len = (uint32_t)sizeof(th) + (uint32_t)blob.size();
    th.type = T_TOKEN;
    th.flags = want_imp;
    if (!write_all(fd, &th, sizeof th) || !write_all(fd, blob.data(), blob.size())) return false;
    *tok_serial = cur;
    *imp_level = want_imp;
    return true;
}

/* ------------------------------------------------------------------ the server */

struct Itf {
    const RPC_INTERFACE_ *spec;
    GUID mgr_type;
    void *epv;
    unsigned flags;
    void *callback;               /* RPC_IF_CALLBACK_FN */
    unsigned max_size;            /* MaxRpcSize, documented: not for ncalrpc; 0 is taken as no limit (not recorded) */
    std::shared_ptr<int> calls;   /* in progress (srv_lock); RpcServerUnregisterIf waits for them after the entry is gone */
    std::vector<BYTE> sd;         /* RpcServerRegisterIf3 security descriptor (self-relative), empty if none */
};
struct Endpoint { Protseq ps; std::string protseq, name, path; int fd; };
/* excl/shared/users: serialized calls take excl (wait for excl and shared); [context_handle_noserialize] /
 * RpcSsDontSerializeContext calls take shared (wait only for excl); users keeps SCtx alive until all in-flight
 * calls finish even if a concurrent call closes it (RCM-12). */
enum CtxHold : uint8_t { HOLD_NONE = 0, HOLD_SHARED = 1, HOLD_EXCL = 2 };
struct SCtx { NDR_SCONTEXT_ h; GUID uuid; void (WINAPI *rundown)(void *); bool registered; int excl; int shared; int users; uint64_t owner; bool retired = false; SCtx *next_retired = nullptr; };
struct CallCtx { SCtx *s; CtxHold hold; bool released; };
struct Assoc { DWORD pid; uint64_t id; Protseq ps; int conns = 0; std::unordered_map<GUID, SCtx *, tt::GuidHash, GuidEq> ctxs; Assoc *next_rundown = nullptr; };
struct ServerCall {
    Binding binding;
    Assoc *assoc = nullptr;
    DWORD client_pid = 0;
    bool impersonating = false;
    ULONG auth = 0;
    void *client_tok = nullptr;
    uint32_t client_imp_level = 2;
    std::vector<CallCtx> ctxs;
    std::shared_ptr<Itf> itf;
    RPC_MESSAGE_ msg = {};
    uint8_t *req_payload = nullptr;
    ServerCall *outer_call = nullptr;
    bool live = false;
    bool published = false;
    bool t_call_set = false;
    bool outer_imp = false;
    ServerCall *next_retired = nullptr;
    ~ServerCall() { tt_sec_release_pipe_token(client_tok); }
};
void server_call_delete(ServerCall *c) { delete c; }
struct ConnState {
    int fd = -1;
    Assoc *assoc = nullptr;
    void *conn_tok = nullptr;
    uint8_t *buf = nullptr;
    bool assoc_last = false;
    ConnState *next_retired = nullptr;
};
static std::atomic<bool> g_dont_serialize_ctx{ false };
static std::unordered_set<NDR_SCONTEXT_ *> g_live_sctx;   /* protected by srv_lock */
void revert_thread(void)
{
    static void *rev;
    ((BOOL (WINAPI *)(void))tt_cached_builtin(&rev, "advapi32", "RevertToSelf"))();
}

struct ItfKey {
    GUID guid;
    uint16_t vmaj;
    bool operator==(const ItfKey &o) const { return vmaj == o.vmaj && guid == o.guid; }
};
struct ItfKeyHash {
    size_t operator()(const ItfKey &k) const
    {
        uint64_t h = tt_fnv1a_64(&k.guid, sizeof(k.guid));
        return (size_t)(h ^ ((uint64_t)k.vmaj * 0x9e3779b97f4a7c15ull));
    }
};
using ItfMap = std::unordered_map<ItfKey, std::vector<std::shared_ptr<Itf>>, ItfKeyHash>;

alignas(64) pthread_rwlock_t itf_lock = PTHREAD_RWLOCK_INITIALIZER;
ItfMap *itf_map;
alignas(64) int active_calls = 0;
int srv_waiters = 0;
uint32_t g_listen_state = 0;   /* 1 iff listening && !stop_requested; synced via itf_lock wrlock on stop */

alignas(64) pthread_mutex_t srv_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t srv_cond = PTHREAD_COND_INITIALIZER;
std::vector<Endpoint> *endpoints;
std::unordered_map<std::string, Assoc *> *assocs;
bool listening, stop_requested;
int listen_waiters;   /* waiters: threads in RpcServerListen and RpcMgmtWaitServerListen */
int sctx_waiters;     /* waiters on srv_cond for SCtx holds (srv_lock) */
tt::FiberVal<ServerCall *> t_call;
static tt::FiberVal<bool> t_call_impersonating;
[[gnu::noinline]] static ServerCall *current_server_call(void)
{
    if (__builtin_expect(t_call.get() != nullptr, 0)) tt_undo_left();
    return t_call.get();
}

bool itf_init_locked(void)
{
    if (!itf_map) {
        itf_map = new (std::nothrow) ItfMap;
        if (!itf_map) return false;
    }
    return true;
}
bool srv_init_locked(void)
{
    if (!endpoints) {
        auto *ne = new (std::nothrow) std::vector<Endpoint>;
        auto *na = new (std::nothrow) std::unordered_map<std::string, Assoc *>;
        if (!ne || !na) { delete ne; delete na; return false; }
        endpoints = ne; assocs = na;
    }
    return true;
}
std::string assoc_key(DWORD pid, uint64_t id) { char b[40]; snprintf(b, sizeof b, "%u-%016llx", (unsigned)pid, (unsigned long long)id); return b; }

std::shared_ptr<Itf> find_itf_locked(const GUID &id, uint16_t vmaj, uint16_t vmin)
{
    if (!itf_map) return nullptr;
    auto it = itf_map->find({ id, vmaj });
    if (it == itf_map->end()) return nullptr;
    for (const auto &sp : it->second)
        if (sp->spec->InterfaceId.ver.minor >= vmin) return sp;
    return nullptr;
}

static SCtx *g_retired_sctx = nullptr;
static ServerCall *g_retired_calls = nullptr;
static ConnState *g_retired_conns = nullptr;
static Assoc *g_retired_rundown_assocs = nullptr;
static std::atomic<uint32_t> g_has_retired_rpc{ 0 };
static void rpc_drain_retired_sctx(void);
TT_RETIRE_DRAIN_HOOK(g_rpc_sctx_drain_hook, rpc_drain_retired_sctx)
void assoc_end(Assoc *a);
static DWORD WINAPI assoc_end_thread(void *p)
{
    assoc_end(static_cast<Assoc *>(p));
    return 0;
}
static void rpc_push_rundown_assoc_list(Assoc *list)
{
    if (!list) return;
    Assoc *tail = list;
    while (tail->next_rundown) tail = tail->next_rundown;
    Assoc *h = __atomic_load_n(&g_retired_rundown_assocs, __ATOMIC_RELAXED);
    do { tail->next_rundown = h; }
    while (!__atomic_compare_exchange_n(&g_retired_rundown_assocs, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static void rpc_repush_rundown_assocs(void *arg)
{
    rpc_push_rundown_assoc_list(static_cast<Assoc *>(arg));
}
static WINAPI __attribute__((noinline, cold)) void rpc_drain_rundown_assocs_slow(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_rundown_assocs, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
    tt::UnwindUndo u(nullptr, rpc_repush_rundown_assocs, /*at_end=*/true);
    Assoc *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_rundown_assocs, (Assoc *)nullptr, __ATOMIC_ACQ_REL);
        u.held(list);
    }
    while (list) {
        Assoc *la = list;
        {
            tt::NoStop ns;
            list = la->next_rundown;
            la->next_rundown = nullptr;
            u.held(list);
        }
        if (tt_process_is_terminating()) {
            {
                tt::SysvScopedLock l(srv_lock);
                for (auto &kv : la->ctxs)
                    if (kv.second) g_live_sctx.erase(&kv.second->h);
            }
            for (auto &kv : la->ctxs) delete kv.second;
            delete la;
            continue;
        }
        DWORD err = 0;
        HANDLE t = tt_thread_create_internal(tt_rpc_get_server_stack_size(), assoc_end_thread, la, 0, nullptr, &err);
        if (t) {
            if (tt::Ref ho = tt::handle(t, TT_OBJ_THREAD)) tt_handle_close_if(t, ho.get());
        } else {
            assoc_end(la);
        }
    }
    u.end();
}
static inline void rpc_drain_rundown_assocs(void)
{
    if (__builtin_expect(__atomic_load_n(&g_retired_rundown_assocs, __ATOMIC_ACQUIRE) != nullptr, 0))
        rpc_drain_rundown_assocs_slow();
}
static void rpc_repush_calls(void *arg)
{
    auto *list = static_cast<ServerCall *>(arg);
    if (!list) return;
    ServerCall *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    tt::PlainLock l(srv_lock);
    tail->next_retired = g_retired_calls;
    g_retired_calls = list;
    g_has_retired_rpc.store(1u, std::memory_order_release);
    tt_retire_drain_mark(&g_rpc_sctx_drain_hook);
}
static void rpc_repush_conns(void *arg)
{
    auto *list = static_cast<ConnState *>(arg);
    if (!list) return;
    ConnState *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    tt::PlainLock l(srv_lock);
    tail->next_retired = g_retired_conns;
    g_retired_conns = list;
    g_has_retired_rpc.store(1u, std::memory_order_release);
    tt_retire_drain_mark(&g_rpc_sctx_drain_hook);
}
static void rpc_repush_sctxs(void *arg)
{
    auto *list = static_cast<SCtx *>(arg);
    if (!list) return;
    SCtx *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    tt::PlainLock l(srv_lock);
    tail->next_retired = g_retired_sctx;
    g_retired_sctx = list;
    g_has_retired_rpc.store(1u, std::memory_order_release);
    tt_retire_drain_mark(&g_rpc_sctx_drain_hook);
}
static void rpc_drain_retired_sctx(void)
{
    if (!g_has_retired_rpc.load(std::memory_order_acquire)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_rpc_sctx_drain_hook);
        return;
    }
    tt::UnwindUndo sctxs_u(nullptr, rpc_repush_sctxs, /*at_end=*/true);
    tt::UnwindUndo calls_u(nullptr, rpc_repush_calls, /*at_end=*/true);
    tt::UnwindUndo conns_u(nullptr, rpc_repush_conns, /*at_end=*/true);
    ServerCall *calls = nullptr;
    ConnState *conns = nullptr;
    SCtx *sctxs = nullptr;
    {
        tt::SysvScopedLock l(srv_lock);
        calls = g_retired_calls;
        g_retired_calls = nullptr;
        conns = g_retired_conns;
        g_retired_conns = nullptr;
        sctxs = g_retired_sctx;
        g_retired_sctx = nullptr;
        g_has_retired_rpc.store(0u, std::memory_order_release);
        for (SCtx *it = sctxs; it; it = it->next_retired)
            g_live_sctx.erase(&it->h);
        sctxs_u.held(sctxs);
        calls_u.held(calls);
        conns_u.held(conns);
    }
    while (sctxs) {
        SCtx *cur = sctxs;
        {
            tt::NoStop ns;
            sctxs = cur->next_retired;
            cur->next_retired = nullptr;
            sctxs_u.held(sctxs);
        }
        delete cur;
    }
    sctxs_u.end();
    while (calls) {
        ServerCall *call = calls;
        if (call->msg.Buffer && call->msg.Buffer != call->req_payload) {
            void *b = nullptr;
            { tt::NoStop ns; b = call->msg.Buffer; call->msg.Buffer = nullptr; }
            rpc_buf_free(b);
        }
        if (call->published) {
            BindShard &s = bind_shard(&call->binding);
            tt::SysvScopedWrLock l(s.lock);
            s.bindings.erase(&call->binding);
            call->published = false;
        }
        bool do_free = false;
        {
            tt::NoStop ns;
            calls = call->next_retired;
            call->next_retired = nullptr;
            calls_u.held(calls);
            LONG cur = __atomic_load_n(&call->binding.refs, __ATOMIC_ACQUIRE);
            do_free = (cur == 0 || __atomic_sub_fetch(&call->binding.refs, 1, __ATOMIC_ACQ_REL) == 0);
        }
        if (do_free) {
            tt_rpcrt4_ext_binding_freed(&call->binding);
            delete call;
        }
    }
    calls_u.end();
    while (conns) {
        ConnState *cs = conns;
        if (cs->buf) {
            uint8_t *b = nullptr;
            { tt::NoStop ns; b = cs->buf; cs->buf = nullptr; }
            tt_heap_free(b);
        }
        if (cs->conn_tok) {
            void *tok = nullptr;
            { tt::NoStop ns; tok = cs->conn_tok; cs->conn_tok = nullptr; }
            tt_sec_release_pipe_token(tok);
        }
        if (cs->fd >= 0) {
            int fd = -1;
            { tt::NoStop ns; fd = cs->fd; cs->fd = -1; }
            close(fd);
        }
        Assoc *a = cs->assoc;
        if (a && !cs->assoc_last) {
            std::string k = assoc_key(a->pid, a->id);
            tt::SysvScopedLock l(srv_lock);
            if (!--a->conns) {
                if (assocs) assocs->erase(k);
                cs->assoc_last = true;
            } else {
                cs->assoc = nullptr;
            }
        }
        if (cs->assoc && cs->assoc_last) {
            Assoc *la = cs->assoc;
            bool has_rundown = false;
            if (!tt_process_is_terminating()) {
                for (auto &kv : la->ctxs) {
                    if (kv.second && kv.second->rundown && kv.second->h.userContext) {
                        has_rundown = true;
                        break;
                    }
                }
            }
            bool spawned = false;
            if (has_rundown) {
                tt::NoStop ns;
                cs->assoc = nullptr;
                cs->assoc_last = false;
                la->next_rundown = nullptr;
                rpc_push_rundown_assoc_list(la);
                spawned = true;
            }
            if (!spawned) {
                {
                    tt::SysvScopedLock l(srv_lock);
                    for (auto &kv : la->ctxs)
                        if (kv.second) g_live_sctx.erase(&kv.second->h);
                    cs->assoc = nullptr;
                    cs->assoc_last = false;
                }
                for (auto &kv : la->ctxs) delete kv.second;
                delete la;
            }
        }
        {
            tt::NoStop ns;
            conns = cs->next_retired;
            cs->next_retired = nullptr;
            conns_u.held(conns);
        }
        delete cs;
    }
    conns_u.end();
}

static void undo_sctx_waiter(void *p)
{
    if (!p) return;
    tt::PlainLock lk(srv_lock);
    if (sctx_waiters > 0) --sctx_waiters;
}
static void undo_srv_waiter(void *p)
{
    if (!p) return;
    __atomic_sub_fetch(&srv_waiters, 1, __ATOMIC_ACQ_REL);
}
static void undo_listen_waiter(void *p)
{
    uintptr_t flags = (uintptr_t)p;
    if (!flags) return;
    tt::PlainLock lk(srv_lock);
    if (flags & 2u) __atomic_sub_fetch(&srv_waiters, 1, __ATOMIC_ACQ_REL);
    if ((flags & 1u) && listen_waiters > 0) --listen_waiters;
    if (stop_requested && listen_waiters == 0) {
        listening = false;
        stop_requested = false;
        __atomic_store_n(&g_listen_state, 0u, __ATOMIC_RELEASE);
    }
    pthread_cond_broadcast(&srv_cond);
}
static void undo_sctx_lock_wait(void *p)
{
    SCtx *s = static_cast<SCtx *>(p);
    if (!s) return;
    tt::PlainLock lk(srv_lock);
    if (sctx_waiters > 0) --sctx_waiters;
    if (s->users > 0) --s->users;
    if (!s->registered && s->users == 0 && !s->retired) {
        s->retired = true;
        s->next_retired = g_retired_sctx;
        g_retired_sctx = s;
        g_has_retired_rpc.store(1u, std::memory_order_release);
        tt_retire_drain_mark(&g_rpc_sctx_drain_hook);
    }
}

static bool sctx_drop_hold_locked(SCtx *s, CtxHold hold)
{
    if (hold == HOLD_EXCL && s->excl > 0) --s->excl;
    else if (hold == HOLD_SHARED && s->shared > 0) --s->shared;
    if (s->users > 0) --s->users;
    if (hold != HOLD_NONE && sctx_waiters > 0) pthread_cond_broadcast(&srv_cond);
    if (!s->registered && s->users == 0 && !s->retired) {
        g_live_sctx.erase(&s->h);
        return true;
    }
    return false;
}
static void sctx_release_call(ServerCall *call)
{
    if (!call || call->ctxs.empty()) return;
    std::vector<SCtx *> to_del;
    if (tt::try_vec_grow(to_del, call->ctxs.size())) {
        {
            tt::SysvScopedLock l(srv_lock);
            for (CallCtx &e : call->ctxs) {
                if (e.released) continue;
                e.released = true;
                if (g_live_sctx.find(&e.s->h) == g_live_sctx.end() || e.s->retired) continue;
                if (sctx_drop_hold_locked(e.s, e.hold)) to_del.push_back(e.s);
            }
        }
        for (SCtx *s : to_del) delete s;
        return;
    }
    for (CallCtx &e : call->ctxs) {
        SCtx *del = nullptr;
        {
            tt::SysvScopedLock l(srv_lock);
            if (e.released) continue;
            e.released = true;
            if (g_live_sctx.find(&e.s->h) == g_live_sctx.end() || e.s->retired) continue;
            if (sctx_drop_hold_locked(e.s, e.hold)) del = e.s;
        }
        delete del;
    }
}

static void serve_call_unwind(void *p)
{
    auto *call = static_cast<ServerCall *>(p);
    if (!call) return;
    __atomic_store_n(&call->binding.freed, true, __ATOMIC_RELEASE);
    if (call->t_call_set) {
        if (tt_cur_fiber_tls) {
            t_call.set(call->outer_call);
            t_call_impersonating.set(call->outer_imp);
        }
        call->t_call_set = false;
    }
    if (call->live) {
        call->live = false;
        int rem_itf = __atomic_sub_fetch(call->itf->calls.get(), 1, __ATOMIC_SEQ_CST);
        int rem_all = __atomic_sub_fetch(&active_calls, 1, __ATOMIC_SEQ_CST);
        if ((rem_itf == 0 || rem_all == 0) && __atomic_load_n(&srv_waiters, __ATOMIC_SEQ_CST) > 0) {
            tt::PlainLock l(srv_lock);
            pthread_cond_broadcast(&srv_cond);
        }
    }
    {
        tt::PlainLock l(srv_lock);
        for (CallCtx &e : call->ctxs) {
            if (e.released) continue;
            e.released = true;
            SCtx *s = e.s;
            if (!s || s->retired) continue;
            if (e.hold == HOLD_EXCL && s->excl > 0) --s->excl;
            else if (e.hold == HOLD_SHARED && s->shared > 0) --s->shared;
            if (s->users > 0) --s->users;
            if (e.hold != HOLD_NONE && sctx_waiters > 0) pthread_cond_broadcast(&srv_cond);
            if (!s->registered && s->users == 0 && !s->retired) {
                s->retired = true;
                s->next_retired = g_retired_sctx;
                g_retired_sctx = s;
            }
        }
        call->next_retired = g_retired_calls;
        g_retired_calls = call;
        g_has_retired_rpc.store(1u, std::memory_order_release);
        tt_retire_drain_mark(&g_rpc_sctx_drain_hook);
    }
}
static void serve_call_revert_imp(void *p)
{
    auto *call = static_cast<ServerCall *>(p);
    if (call && (call->impersonating || (call->t_call_set && t_call_impersonating.get()))) {
        call->impersonating = false;
        if (call->t_call_set) t_call_impersonating.set(false);
        revert_thread();
    }
}
/* one call on a server connection: dispatch, then the reply */
bool serve_call(int fd, const ReqHdr &h, uint8_t *payload, uint32_t plen, Assoc *a, DWORD pid, void *conn_tok, uint32_t conn_imp_level)
{
    tt::UnwindUndo call_u(nullptr, serve_call_unwind, /*at_end=*/true);
    ServerCall *call = nullptr;
    {
        tt::NoStop ns;
        call = new (std::nothrow) ServerCall;
        if (call) call_u.held(call);
    }
    if (!call) {
        RepHdr r = { (uint32_t)sizeof(RepHdr), T_FAULT, RPC_S_OUT_OF_MEMORY, 0 };
        return write_all(fd, &r, sizeof r, rpc_srv_snd_timeout_ms());
    }
    tt::UnwindUndo imp_u(call, serve_call_revert_imp, /*at_end=*/false);
    {
        tt::SysvScopedRdLock rl(itf_lock);
        call->itf = find_itf_locked(h.itf, h.vmaj, h.vmin);
        if (call->itf) {
            bool can_listen = (__atomic_load_n(&g_listen_state, __ATOMIC_ACQUIRE) == 1u);
            if (can_listen || (call->itf->flags & 1u /* RPC_IF_AUTOLISTEN */)) {
                __atomic_add_fetch(&active_calls, 1, __ATOMIC_ACQ_REL);
                __atomic_add_fetch(call->itf->calls.get(), 1, __ATOMIC_ACQ_REL);
                call->live = true;
            }
        }
    }
    DWORD st = 0;
    call->req_payload = payload;
    call->binding.server = true;
    call->binding.call = call;
    call->assoc = a;
    call->client_pid = pid;
    call->binding.object = h.object;
    call->binding.protseq = PROTSEQ_NAME[a->ps];
    call->auth = h.flags;
    if (conn_tok) {
        tt::NoStop ns;
        tt_sec_ref_pipe_token(conn_tok);
        call->client_tok = conn_tok;
        call->client_imp_level = conn_imp_level;
    }
    {
        BindShard &s = bind_shard(&call->binding);
        tt::SysvScopedWrLock l(s.lock);
        if (tt::try_hash_insert_probe(s.bindings)) {
            s.bindings.insert(&call->binding);
            call->published = true;
        }
    }
    if (!call->published) st = RPC_S_OUT_OF_MEMORY;
    else if (!call->itf) st = RPC_S_UNKNOWN_IF;
    else if (!call->live) st = RPC_S_SERVER_TOO_BUSY;
    else if (!call->itf->spec->DispatchTable || h.procnum >= call->itf->spec->DispatchTable->DispatchTableCount) st = RPC_S_PROCNUM_OUT_OF_RANGE;
    /* documented: with this flag calls over ncacn_* are refused, except ncacn_np */
    else if ((call->itf->flags & 0x20 /* RPC_IF_ALLOW_LOCAL_ONLY */) && a->ps == PS_TCP) st = RPC_S_ACCESS_DENIED;
    else if ((call->itf->flags & 8 /* RPC_IF_ALLOW_SECURE_ONLY */) && a->ps != PS_LRPC && (h.flags & 0xFF) <= 1 /* RPC_C_AUTHN_LEVEL_NONE */) st = RPC_S_ACCESS_DENIED;
    else if (call->itf->max_size && a->ps != PS_LRPC && plen > call->itf->max_size) st = RPC_S_ACCESS_DENIED;
    if (!st && !call->itf->sd.empty()) {
        if (!call->client_tok || call->client_imp_level == 0 || !tt_sec_impersonate_token(call->client_tok)) {
            st = RPC_S_ACCESS_DENIED;
        } else {
            call->impersonating = true;
            DWORD ac = tt_sd_buf_access_check(call->itf->sd, TT_OBJ_CUSTOM, tt_alpc::KIND_PORT_CONN, tt_alpc::PORT_CONNECT, nullptr);
            call->impersonating = false;
            revert_thread();
            if (ac) st = RPC_S_ACCESS_DENIED;
        }
    }
    if (!st) {
        call->msg.Handle = &call->binding;
        call->msg.DataRepresentation = 0x10;
        call->msg.Buffer = payload;
        call->msg.BufferLength = plen;
        call->msg.ProcNum = h.procnum;
        call->msg.RpcInterfaceInformation = (void *)call->itf->spec;
        call->msg.ManagerEpv = call->itf->epv;
        call->outer_call = t_call.get();
        call->outer_imp = t_call_impersonating.get();
        if (!t_call.set(call)) {
            st = RPC_S_OUT_OF_MEMORY;
        } else {
            t_call_impersonating.set(false);
            call->t_call_set = true;
            if (call->itf->callback) {
                /* the interface's security callback: anything but RPC_S_OK refuses the call */
                struct CbArg { DWORD (WINAPI *fn)(const void *, void *); const void *spec; void *binding; DWORD r; };
                CbArg ca = { (DWORD (WINAPI *)(const void *, void *))call->itf->callback, call->itf->spec, &call->binding, 0 };
                DWORD code = 0;
                if (!tt_seh_guard([](void *arg) { CbArg *a = (CbArg *)arg; tt::AppCall app; a->r = a->fn(a->spec, a->binding); }, &ca, nullptr, nullptr, &code))
                    st = code ? code : RPC_S_ACCESS_DENIED;
                else if (ca.r) st = RPC_S_ACCESS_DENIED;
            }
            if (!st) st = ndr::dispatch(&call->msg, call->itf->spec->DispatchTable->DispatchTable[h.procnum]);
            imp_u.back();
            sctx_release_call(call);   /* RCM-22: release [in] context handles unmarshalled by /Os stubs or faulted calls */
            bool need_revert = call->impersonating || t_call_impersonating.get();
            call->impersonating = false;
            t_call.set(call->outer_call);
            t_call_impersonating.set(call->outer_imp);
            call->t_call_set = false;
            if (need_revert) revert_thread();   /* a routine that did not revert: the thread is the server again */
        }
    }
    imp_u.end();
    uint8_t *reply = st || call->msg.Buffer == payload ? nullptr : (uint8_t *)call->msg.Buffer;
    if (st && call->msg.Buffer && call->msg.Buffer != payload) {
        void *fb = nullptr;
        { tt::NoStop ns; fb = call->msg.Buffer; call->msg.Buffer = nullptr; }
        rpc_buf_free(fb);   /* a /Os stub that faulted after I_RpcGetBuffer */
    }
    uint32_t rlen = (!st && reply) ? call->msg.BufferLength : 0;
    RepHdr r = { (uint32_t)sizeof(RepHdr) + rlen, st ? T_FAULT : T_REPLY, st, 0 };
    /* (test hook, tests/run_tests.sh rpcndr: the reply leaves this many ms late, a server's exit must still wait) */
    static int g_reply_delay = -1;
    int reply_delay = __atomic_load_n(&g_reply_delay, __ATOMIC_RELAXED);
    if (__builtin_expect(reply_delay < 0, 0)) {
        struct Init {
            static WINAPI __attribute__((noinline, cold)) int run()
            {
                const char *v = getenv("TITANIA_TEST_HOOKS") ? getenv("TITANIA_TEST_RPC_REPLY_DELAY") : nullptr;
                int d = v ? atoi(v) : 0;
                if (d < 0) d = 0;
                __atomic_store_n(&g_reply_delay, d, __ATOMIC_RELAXED);
                return d;
            }
        };
        reply_delay = Init::run();
    }
    if (__builtin_expect(reply_delay > 0, 0)) usleep((useconds_t)reply_delay * 1000);
    const int snd_ms = rpc_srv_snd_timeout_ms();
    bool ok = write_all(fd, &r, sizeof r, snd_ms);
    if (ok && rlen) ok = write_all(fd, reply, rlen, snd_ms);
    if (reply) {
        void *fb = nullptr;
        { tt::NoStop ns; fb = reply; call->msg.Buffer = nullptr; }
        rpc_buf_free(fb);
    }
    /* The call is complete once its reply is with the client, as on Windows, where RpcMgmtWaitServerListen and
     * RpcServerUnregisterIf(wait) return after the calls in progress have completed. Bug: it counted as over
     * before the reply was written, so the server of a "stop listening" call (its main thread returning from
     * RpcMgmtWaitServerListen and exiting) could die with the reply unsent: the client's call failed with
     * RPC_S_CALL_FAILED (the i386 client of an x64 server about one run in ten). */
    if (call->live) {
        tt::NoStop ns;
        call->live = false;
        int rem_itf = __atomic_sub_fetch(call->itf->calls.get(), 1, __ATOMIC_SEQ_CST);
        int rem_all = __atomic_sub_fetch(&active_calls, 1, __ATOMIC_SEQ_CST);
        if ((rem_itf == 0 || rem_all == 0) && __builtin_expect(__atomic_load_n(&srv_waiters, __ATOMIC_SEQ_CST) > 0, 0)) {
            tt::SysvScopedLock l(srv_lock);
            pthread_cond_broadcast(&srv_cond);
        }
    }
    __atomic_store_n(&call->binding.freed, true, __ATOMIC_RELEASE);
    if (call->published) {
        BindShard &s = bind_shard(&call->binding);
        tt::SysvScopedWrLock l(s.lock);
        s.bindings.erase(&call->binding);
        call->published = false;
    }
    bool del = false;
    {
        tt::NoStop ns;
        if (__atomic_sub_fetch(&call->binding.refs, 1, __ATOMIC_ACQ_REL) == 0) {
            del = true;
        } else {
            call_u.end();
        }
    }
    if (del) {
        tt_rpcrt4_ext_binding_freed(&call->binding);
        void *ctok = nullptr;
        { tt::NoStop ns; ctok = call->client_tok; call->client_tok = nullptr; }
        tt_sec_release_pipe_token(ctok);
        call->itf.reset();
        tt::NoStop ns;
        call_u.end();
        delete call;
    }
    return ok;
}
void assoc_end(Assoc *a)
{
    /* the association is over: its context handles run down (on this thread, which has a TEB) */
    std::vector<SCtx *> list;
    for (auto &k : a->ctxs) list.push_back(k.second);
    a->ctxs.clear();
    {
        tt::SysvScopedLock l(srv_lock);
        for (SCtx *s : list) g_live_sctx.erase(&s->h);
    }
    for (SCtx *s : list) {
        if (s->rundown && s->h.userContext) {
            struct RdArg { void (WINAPI *fn)(void *); void *ctx; };
            RdArg ra = { s->rundown, s->h.userContext };
            DWORD code = 0;
            tt_seh_guard([](void *arg) { RdArg *a = (RdArg *)arg; tt::AppCall app; a->fn(a->ctx); }, &ra, nullptr, nullptr, &code);
        }
        delete s;
    }
    delete a;
}
struct ConnArg { int fd; DWORD pid; Protseq ps; };
struct AcceptArg { int fd; Protseq ps; };
static void conn_thread_unwind(void *p)
{
    auto *cs = static_cast<ConnState *>(p);
    if (!cs) return;
    if (cs->fd >= 0) {
        close(cs->fd);
        cs->fd = -1;
    }
    tt::PlainLock l(srv_lock);
    cs->next_retired = g_retired_conns;
    g_retired_conns = cs;
    g_has_retired_rpc.store(1u, std::memory_order_release);
    tt_retire_drain_mark(&g_rpc_sctx_drain_hook);
}
DWORD WINAPI conn_thread(void *p)
{
    tt::UnwindUndo conn_u(nullptr, conn_thread_unwind, /*at_end=*/true);
    ConnArg arg;
    ConnState *cs = nullptr;
    {
        tt::NoStop ns;
        arg = *(ConnArg *)p;
        delete (ConnArg *)p;
        cs = new (std::nothrow) ConnState;
        if (!cs) { close(arg.fd); return 0; }
        cs->fd = arg.fd;
        conn_u.held(cs);
    }
    int fd = arg.fd;
    Hello hello;
    Assoc *a = nullptr;
    if (read_all(fd, &hello, sizeof hello) && hello.type == T_HELLO && hello.pid == arg.pid) {
        std::string k = assoc_key(arg.pid, hello.assoc);
        tt::SysvScopedLock l(srv_lock);
        auto it = assocs->find(k);
        if (it == assocs->end()) {
            a = new (std::nothrow) Assoc;
            if (a) {
                if (!tt::try_hash_insert_probe(*assocs, k.size() + 1u)) {
                    delete a;
                    a = nullptr;
                } else {
                    a->pid = arg.pid; a->id = hello.assoc; a->ps = arg.ps;
                    assocs->emplace(std::move(k), a);
                }
            }
        }
        else a = it->second;
        if (a) { a->conns++; cs->assoc = a; }
    }
    uint32_t conn_imp_level = 2;
    while (a) {
        ReqHdr h;
        if (!read_all(fd, &h, sizeof h)) break;
        if (h.type == T_LISTENING && h.len == sizeof h) {
            RepHdr r = { (uint32_t)sizeof r, T_REPLY, 0, 0 };
            r.status = __atomic_load_n(&g_listen_state, __ATOMIC_ACQUIRE) == 1u ? 0 : RPC_S_NOT_LISTENING;
            if (!write_all(fd, &r, sizeof r, rpc_srv_snd_timeout_ms())) break;
            continue;
        }
        if (h.type == T_TOKEN && h.len >= sizeof h && h.len <= MAX_MSG) {
            uint32_t tlen = h.len - (uint32_t)sizeof h;
            uint8_t *blob = nullptr;
            if (tlen) {
                tt::NoStop ns;
                blob = (uint8_t *)tt_heap_alloc(tlen, false);
                cs->buf = blob;
            }
            if (tlen && !blob) break;
            if (tlen && !read_all(fd, blob, tlen)) break;
            uint32_t imp = h.flags & 3u;
            void *ntok = tlen ? tt_sec_pipe_token_from_blob(blob, tlen, (int)imp) : nullptr;
            if (blob) {
                { tt::NoStop ns; cs->buf = nullptr; }
                tt_heap_free(blob);
            }
            if (!ntok) break;
            void *old_tok = nullptr;
            { tt::NoStop ns; old_tok = cs->conn_tok; cs->conn_tok = ntok; }
            tt_sec_release_pipe_token(old_tok);
            conn_imp_level = imp;
            continue;
        }
        if (h.type != T_CALL || h.len < sizeof h || h.len > MAX_MSG) break;   /* a malformed stream ends the connection */
        uint32_t plen = h.len - (uint32_t)sizeof h;
        uint8_t *payload = nullptr;
        {
            tt::NoStop ns;
            payload = (uint8_t *)tt_heap_alloc(plen + 8, false);
            cs->buf = payload;
        }
        if (!payload) break;
        if (plen && !read_all(fd, payload, plen)) break;
        bool sent_ok = serve_call(fd, h, payload, plen, a, arg.pid, cs->conn_tok, conn_imp_level);
        { tt::NoStop ns; cs->buf = nullptr; }
        tt_heap_free(payload);
        if (!sent_ok) break;
    }
    if (cs->buf) {
        uint8_t *b = nullptr;
        { tt::NoStop ns; b = cs->buf; cs->buf = nullptr; }
        tt_heap_free(b);
    }
    if (cs->conn_tok) {
        void *tok = nullptr;
        { tt::NoStop ns; tok = cs->conn_tok; cs->conn_tok = nullptr; }
        tt_sec_release_pipe_token(tok);
    }
    if (cs->fd >= 0) {
        tt::NoStop ns;
        close(cs->fd);
        cs->fd = -1;
    }
    Assoc *end_a = nullptr;
    if (cs->assoc) {
        std::string k = assoc_key(cs->assoc->pid, cs->assoc->id);
        tt::SysvScopedLock l(srv_lock);
        Assoc *aa = cs->assoc;
        cs->assoc = nullptr;
        if (!--aa->conns) {
            assocs->erase(k);
            end_a = aa;
        }
    }
    {
        tt::NoStop ns;
        conn_u.end();
        delete cs;
    }
    if (end_a) assoc_end(end_a);
    rpc_drain_rundown_assocs();
    return 0;
}
DWORD WINAPI accept_thread(void *p)
{
    AcceptArg arg = *(AcceptArg *)p;
    delete (AcceptArg *)p;
    int lfd = arg.fd;
    for (;;) {
        rpc_drain_rundown_assocs();
        int fd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            if (errno == EINVAL || errno == EBADF) return 0;   /* the endpoint was closed */
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) usleep(100000);   /* no spin while out of fds */
            continue;
        }
        struct ucred cr; socklen_t cl = sizeof cr;
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &cl) || !tt_hb_peer_ok(fd)) { close(fd); continue; }
        /* a client that stops reading its reply must not hold the call, and with it the server's stop, for good:
         * server-side write_all enforces a monotonic 30 s deadline via tt_poll_fd_eintr (immune to EINTR resets). */
        ConnArg *a = new (std::nothrow) ConnArg{ fd, (DWORD)cr.pid, arg.ps };
        if (!a) { close(fd); continue; }
        DWORD err = 0;
        HANDLE t = tt_thread_create_internal(tt_rpc_get_server_stack_size(), conn_thread, a, 0, nullptr, &err);
        if (!t) { close(fd); delete a; continue; }
        if (tt::Ref ho = tt::handle(t, TT_OBJ_THREAD)) tt_handle_close_if(t, ho.get());
    }
}

DWORD use_protseq(const std::string &protseq, const std::string *ep_in, const void *sd_in)
{
    DWORD st = 0;
    Protseq ps = protseq_of(protseq, &st);
    if (ps == PS_NONE) return RPC_S_PROTSEQ_NOT_SUPPORTED;
    std::string ep = ep_in ? *ep_in : std::string();
    if (ep_in && !endpoint_valid(ps, ep)) return RPC_S_INVALID_ENDPOINT_FORMAT;
    /* recorded for a\b/c (sweep169 rpc2.after_UseProtseqEpW_ncalrpc_bad_endpoint); inferred that the backslash is what counts */
    if (ep_in && ps == PS_LRPC && ep.find('\\') != std::string::npos) return RPC_S_INVALID_ENDPOINT_FORMAT;
    std::vector<BYTE> sd;   /* (documented: only ncacn_np and ncalrpc use it) */
    if (ps != PS_TCP && tt_sd_for_new(sd_in, ps == PS_NP ? TT_OBJ_FILE : TT_OBJ_CUSTOM, ps == PS_NP ? 0 : tt_alpc::KIND_PORT_CONN, &sd)) return RPC_S_INVALID_SECURITY_DESC;
    if (!ep_in) {   /* a dynamic endpoint, unless the server has one already */
        {
            tt::SysvScopedLock l(srv_lock);
            if (!srv_init_locked()) return RPC_S_OUT_OF_MEMORY;
            for (const Endpoint &e : *endpoints) if (e.ps == ps) return 0;
        }
        uint8_t r[8]; if (!fill_random(r, sizeof r)) return RPC_S_CANT_CREATE_ENDPOINT;
        char b[40];
        if (ps == PS_TCP) snprintf(b, sizeof b, "%u", 49152u + ((r[0] | r[1] << 8) & 0x3FFF));   /* Windows' dynamic ports */
        else snprintf(b, sizeof b, "%sLRPC-%02x%02x%02x%02x%02x%02x%02x%02x", ps == PS_NP ? "\\pipe\\" : "", r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]);
        ep = b;
    }
    std::string dir = rpc_dir();
    if (dir.empty()) return RPC_S_CANT_CREATE_ENDPOINT;
    std::string file = endpoint_file(ps, ep);
    /* one server at a time: two that make the same endpoint must not mix one's socket with the other's descriptor */
    int lfd;
    do { lfd = open((dir + "/.lock").c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600); } while (lfd < 0 && errno == EINTR);
    tt::ScopedFlockFd making(lfd);
    if (making.lock_for(LOCK_EX, 5000)) return RPC_S_CANT_CREATE_ENDPOINT;
    std::string ps_name = PROTSEQ_NAME[ps];
    std::string path = dir + "/" + file;
    std::string sd_path = dir + "/sd-" + file;
    sockaddr_un sa;
    if (!endpoint_addr(dir, file, &sa)) return RPC_S_CANT_CREATE_ENDPOINT;
    {
        tt::SysvScopedLock l(srv_lock);
        if (!srv_init_locked()) return RPC_S_OUT_OF_MEMORY;
        for (Endpoint &e : *endpoints) if (e.ps == ps && ieq(e.name, ep)) return 0;   /* ours already */
    }
    /* Perform socket probe, unlink, SD persistence, bind and listen off srv_lock; making flock serializes endpoint creation. */
    int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (probe >= 0) {
        int cr;
        do { cr = connect(probe, (sockaddr *)&sa, sizeof sa); } while (cr < 0 && errno == EINTR);
        int why = cr < 0 ? errno : 0;
        bool live = cr == 0 || why == EINPROGRESS || why == EAGAIN || why == EALREADY || why == EISCONN;
        close(probe);
        if (live) return RPC_S_DUPLICATE_ENDPOINT;
    }
    unlink(path.c_str());
    if (!endpoint_sd_put(sd_path, sd)) return RPC_S_CANT_CREATE_ENDPOINT;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || bind(fd, (sockaddr *)&sa, sizeof sa)) {
        int e = errno;
        if (fd >= 0) close(fd);
        return e == EADDRINUSE ? RPC_S_DUPLICATE_ENDPOINT : RPC_S_CANT_CREATE_ENDPOINT;
    }
    if (listen(fd, 64)) {
        int e = errno;
        close(fd);
        unlink(path.c_str());
        return e == EADDRINUSE ? RPC_S_DUPLICATE_ENDPOINT : RPC_S_CANT_CREATE_ENDPOINT;
    }
    AcceptArg *arg = new (std::nothrow) AcceptArg{ fd, ps };
    if (!arg) { close(fd); unlink(path.c_str()); return RPC_S_OUT_OF_MEMORY; }
    std::string path_copy = path;
    {
        tt::SysvScopedLock l(srv_lock);
        for (Endpoint &e : *endpoints) {
            if (e.ps == ps && ieq(e.name, ep)) {
                l.unlock();
                delete arg;
                close(fd);
                return 0;
            }
        }
        if (!tt::try_vec_grow(*endpoints, endpoints->size() + 1u)) {
            l.unlock();
            delete arg;
            close(fd);
            unlink(path_copy.c_str());
            return RPC_S_OUT_OF_MEMORY;
        }
        endpoints->push_back({ ps, std::move(ps_name), std::move(ep), std::move(path), fd });
    }
    DWORD err;   /* (not CreateThread: no hook of the program on ntdll!NtCreateThreadEx may run here) */
    HANDLE t = tt_thread_create_internal(128 << 10, accept_thread, arg, 0, nullptr, &err);
    if (!t) {
        {
            tt::SysvScopedLock l(srv_lock);
            for (auto it = endpoints->begin(); it != endpoints->end(); ++it) {
                if (it->fd == fd) { endpoints->erase(it); break; }
            }
        }
        delete arg;
        close(fd);
        unlink(path_copy.c_str());
        return RPC_S_OUT_OF_MEMORY;
    }
    tt::Ref th_ref = tt::handle(t, TT_OBJ_THREAD);
    making.close();
    if (th_ref) tt_handle_close_if(t, th_ref.get());
    tt_rpc_server_start();
    return 0;
}

/* ------------------------------------------------------------------ the endpoint mapper */

std::string ep_prefix(const GUID &itf, uint16_t vmaj, Protseq ps)
{
    return "ep-" + guid_text(itf) + "-" + std::to_string(vmaj) + "-" + PROTSEQ_FILE[ps] + "-";
}
bool pid_alive(DWORD pid) { return pid && (!kill((pid_t)pid, 0) || errno == EPERM); }
bool is_schedsvc_itf(const GUID &g, uint16_t vmaj)
{
    if (vmaj != 1) return false;
    static const GUID kAtsvc = { 0x1ff70682, 0x0a51, 0x30e8, { 0x07, 0x6d, 0x74, 0x0b, 0xe8, 0xce, 0xe9, 0x8b } };
    static const GUID kSchRpc = { 0x86d35949, 0x83c9, 0x4044, { 0xb4, 0x24, 0xdb, 0x36, 0x32, 0x31, 0xfd, 0x0c } };
    return g == kAtsvc || g == kSchRpc;
}
/* a live registrant's endpoint for the interface */
bool ep_lookup_once(const GUID &itf, uint16_t vmaj, Protseq ps, std::string *ep)
{
    std::string dir = rpc_dir();
    if (dir.empty()) return false;
    std::string pre = ep_prefix(itf, vmaj, ps);
    DIR *d = opendir(dir.c_str());
    if (!d) return false;
    bool found = false;
    while (dirent *e = readdir(d)) {
        if (strncmp(e->d_name, pre.c_str(), pre.size())) continue;
        const char *ns = e->d_name + pre.size();
        if (!*ns || strspn(ns, "0123456789") != strlen(ns)) continue;
        DWORD pid = (DWORD)strtoul(ns, nullptr, 10);
        std::string path = dir + "/" + e->d_name;
        if (!pid_alive(pid)) { unlink(path.c_str()); continue; }
        int fd;
        do { fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
        if (fd < 0) continue;
        char b[512];
        size_t n = 0;
        while (n < sizeof b - 1) {
            ssize_t r = read(fd, b + n, sizeof b - 1 - n);
            if (r < 0) { if (errno == EINTR) continue; n = 0; break; }
            if (r == 0) break;
            n += (size_t)r;
        }
        close(fd);
        if (n == 0) continue;
        b[n] = 0;
        /* bug (found by the test): process ids are reused (a dead registrant's id may belong to another process
         * now, always so in a new pid namespace): the registration counts only while its socket answers (EAGAIN: a
         * process that hangs, its queue is full; bug: connect() waited for it for good) */
        sockaddr_un sa;
        if (!endpoint_addr(dir, endpoint_file(ps, b), &sa)) continue;
        int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (s < 0) continue;
        int cr;
        do { cr = connect(s, (sockaddr *)&sa, sizeof sa); } while (cr < 0 && errno == EINTR);
        int why = cr < 0 ? errno : 0;
        bool live = cr == 0 || why == EINPROGRESS || why == EAGAIN || why == EALREADY || why == EISCONN;
        close(s);
        if (!live) { if (why == ECONNREFUSED || why == ENOENT) unlink(path.c_str()); continue; }
        *ep = b;
        found = true;
        break;
    }
    closedir(d);
    return found;
}
/* demand-start the Schedule service when a client resolves atsvc / ITaskSchedulerService on ncalrpc */
bool ep_lookup_demand_start(const GUID &itf, uint16_t vmaj, Protseq ps, std::string *ep)
{
    if (ps != PS_LRPC || !is_schedsvc_itf(itf, vmaj) || !tt_sched_ensure_rpc) return false;
    if (!tt_sched_ensure_rpc()) return false;
    for (int i = 0; i < 300; i++) {
        if (ep_lookup_once(itf, vmaj, ps, ep)) return true;
        usleep(10000);
    }
    return false;
}
bool ep_lookup(const GUID &itf, uint16_t vmaj, Protseq ps, std::string *ep)
{
    if (ep_lookup_once(itf, vmaj, ps, ep)) return true;
    return ep_lookup_demand_start(itf, vmaj, ps, ep);
}
static LONG rpc_read_a(const char *s, std::string *out)
{
    out->clear();
    if (!s) return 0;
    std::string raw;
    bool oom = false;
    if (!tt_peek_guest_astr(s, raw, true, &oom))
        return oom ? RPC_S_OUT_OF_MEMORY : RPC_S_INVALID_ARG;
    *out = from_a(raw.c_str());
    return 0;
}
static LONG rpc_read_w(const WCHAR *s, std::string *out)
{
    out->clear();
    if (!s) return 0;
    std::u16string raw;
    bool oom = false;
    if (!tt_peek_guest_wstr(s, raw, true, &oom))
        return oom ? RPC_S_OUT_OF_MEMORY : RPC_S_INVALID_ARG;
    *out = from_w((const WCHAR *)raw.c_str());
    return 0;
}
/* resolve b->endpoint; the program's interface and any service demand-start without b->lock */
DWORD resolve_binding(Binding *b, const RPC_INTERFACE_ *itf)
{
    std::string seq, ep;
    {
        tt::SysvScopedLock l(b->lock);
        if (!b->endpoint.empty()) return 0;
        if (!rpc_try_str_assign(seq, b->protseq)) return RPC_S_OUT_OF_MEMORY;
    }
    if (!itf) return EPT_S_NOT_REGISTERED;
    RPC_INTERFACE_ sp = {};
    if (!tt_peek_copy(&sp, itf, sizeof(sp))) return EPT_S_NOT_REGISTERED;
    bool found = false;
    for (unsigned i = 0; !found && i < sp.RpcProtseqEndpointCount && sp.RpcProtseqEndpoint; i++) {
        RPC_PROTSEQ_ENDPOINT_ pe = {};
        if (!tt_peek_copy(&pe, &sp.RpcProtseqEndpoint[i], sizeof(pe))) break;
        std::string pe_ps, pe_ep;
        if (pe.RpcProtocolSequence && pe.Endpoint &&
            rpc_read_a((const char *)pe.RpcProtocolSequence, &pe_ps) == 0 &&
            rpc_read_a((const char *)pe.Endpoint, &pe_ep) == 0 &&
            ieq(pe_ps, seq)) {
            ep = std::move(pe_ep);
            found = true;
        }
    }
    DWORD st = 0;
    if (!found && !ep_lookup(sp.InterfaceId.guid, sp.InterfaceId.ver.major, protseq_of(seq, &st), &ep))
        return EPT_S_NOT_REGISTERED;
    tt::SysvScopedLock l(b->lock);
    if (b->endpoint.empty()) b->endpoint = std::move(ep);
    return 0;
}

/* ------------------------------------------------------------------ the client */

DWORD connect_endpoint(const std::string &protseq, const std::string &endpoint, uint64_t assoc, int *out)
{
    DWORD st;
    Protseq ps = protseq_of(protseq, &st);
    std::string dir = rpc_dir();
    if (ps == PS_NONE || dir.empty()) return RPC_S_SERVER_UNAVAILABLE;
    sockaddr_un sa;
    std::string file = endpoint_file(ps, endpoint);
    if (!endpoint_addr(dir, file, &sa)) return RPC_S_SERVER_UNAVAILABLE;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return RPC_S_SERVER_UNAVAILABLE;
    int cr;
    do { cr = connect(fd, (sockaddr *)&sa, sizeof sa); } while (cr < 0 && errno == EINTR);
    if (cr < 0 || !tt_hb_peer_ok(fd)) { close(fd); return RPC_S_SERVER_UNAVAILABLE; }
    /* (once connected: a live server's descriptor stays) */
    if ((st = endpoint_sd_check(dir + "/sd-" + file, ps))) { close(fd); return st; }
    Hello h = { T_HELLO, (uint32_t)getpid(), assoc };
    if (!write_all(fd, &h, sizeof h)) { close(fd); return RPC_S_SERVER_UNAVAILABLE; }
    *out = fd;
    return 0;
}

} // namespace

/* ------------------------------------------------------------------ the engine's hooks */

/* a connection of a client binding for one call: an idle one or a new one; the caller closes it or puts it back */
static DWORD binding_connection(Binding *b, const RPC_INTERFACE_ *itf, IdleConn *conn_out, GUID *object, uint32_t *auth, uint32_t *want_imp, bool *reused = nullptr)
{
    std::string protseq, addr, endpoint;
    uint64_t assoc;
    *conn_out = {};
    if (reused) *reused = false;
    if (DWORD st = resolve_binding(b, itf)) return st;
    {
        tt::SysvScopedLock l(b->lock);
        if (!rpc_try_str_assign(protseq, b->protseq) ||
            !rpc_try_str_assign(addr, b->addr) ||
            !rpc_try_str_assign(endpoint, b->endpoint))
            return RPC_S_OUT_OF_MEMORY;
        if (!b->idle.empty()) { *conn_out = b->idle.back(); b->idle.pop_back(); if (reused) *reused = true; }
        *object = b->object;
        *auth = b->has_auth ? (b->auth_level & 0xFF) | (b->auth_svc & 0xFFFF) << 8 : 0;
        if (want_imp) *want_imp = b->qos_impersonation ? rpc_to_sec_imp_level(b->qos_impersonation) : 2u;
        assoc = b->assoc;
    }
    if (!local_address(addr)) { if (conn_out->fd >= 0) { close(conn_out->fd); conn_out->fd = -1; } return RPC_S_SERVER_UNAVAILABLE; }
    /* an idle connection says nothing between calls: readable means the server closed it (EOF) or reset it.
     * Found here, before the request goes, a fresh connection is safe; after it went, the call may have run */
    while (conn_out->fd >= 0) {
        pollfd pf = { conn_out->fd, POLLIN, 0 };
        int r = poll(&pf, 1, 0);
        if (r == 0) break;   /* quiet: still open */
        if (r < 0 && errno == EINTR) continue;
        close(conn_out->fd);
        *conn_out = {};
        tt::SysvScopedLock l(b->lock);
        if (!b->idle.empty()) { *conn_out = b->idle.back(); b->idle.pop_back(); }
    }
    if (conn_out->fd >= 0) return 0;
    if (reused) *reused = false;
    conn_out->tok_serial = 0;
    conn_out->imp_level = 2;
    return connect_endpoint(protseq, endpoint, assoc, &conn_out->fd);
}

static void binding_drain_idle(Binding *b)
{
    std::vector<IdleConn> dead;
    {
        tt::SysvScopedLock l(b->lock);
        dead.swap(b->idle);
    }
    for (const IdleConn &c : dead) close(c.fd);
}

DWORD tt_rpc_send_receive(void *handle, RPC_MESSAGE_ *msg, DWORD *fault)
{
    *fault = 0;
    if (!msg) return RPC_S_INVALID_ARG;
    RPC_MESSAGE_ msnap = {};
    if (!tt_peek_copy(&msnap, msg, sizeof(msnap))) return RPC_S_INVALID_ARG;
    BindingRef b = binding_acquire(handle);   /* RpcBindingFree on another thread must not free it under the call */
    if (!b) return RPC_S_INVALID_BINDING;
    if (b->server) return RPC_S_WRONG_KIND_OF_BINDING;
    tt::UnwindUndo b_u(b.p, [](void *p) { binding_release((Binding *)p); });
    if (msnap.BufferLength > MAX_MSG - (uint32_t)sizeof(ReqHdr)) return RPC_S_OUT_OF_MEMORY;
    const RPC_INTERFACE_ *itf = (const RPC_INTERFACE_ *)msnap.RpcInterfaceInformation;
    RPC_INTERFACE_ sp = {};
    bool have_itf = false;
    if (itf) {
        if (!tt_peek_copy(&sp, itf, sizeof(sp))) return RPC_S_INVALID_ARG;
        have_itf = true;
    }
    for (int attempt = 0; attempt < 2; ++attempt) {
        IdleConn ic;
        GUID object;
        uint32_t auth, want_imp = 2;
        bool reused = false;
        if (DWORD st = binding_connection(b.p, have_itf ? &sp : nullptr, &ic, &object, &auth, &want_imp, &reused)) return st;
        ReqHdr h = {};
        h.len = (uint32_t)sizeof h + msnap.BufferLength;
        h.type = T_CALL;
        h.procnum = msnap.ProcNum & ~0x8000u;   /* RPC_FLAGS_VALID_BIT: /Os stubs (NdrClientInitializeNew) set it */
        h.flags = auth;
        if (have_itf) { h.itf = sp.InterfaceId.guid; h.vmaj = sp.InterfaceId.ver.major; h.vmin = sp.InterfaceId.ver.minor; }
        h.object = object;
        if (!send_client_token_if_needed(ic.fd, &ic.tok_serial, &ic.imp_level, want_imp) ||
            !write_all(ic.fd, &h, sizeof h) || (msnap.BufferLength && !write_all(ic.fd, msnap.Buffer, msnap.BufferLength))) {
            close(ic.fd);
            if (reused && attempt == 0) { binding_drain_idle(b.p); continue; }
            return RPC_S_SERVER_UNAVAILABLE;
        }
        RepHdr r;
        if (!read_all(ic.fd, &r, sizeof r) || r.len < sizeof r || r.len > MAX_MSG || (r.type != T_REPLY && r.type != T_FAULT)) {
            close(ic.fd);   /* never sent again: the server may have run it (calls are at most once, as on Windows) */
            if (reused) binding_drain_idle(b.p);
            return RPC_S_CALL_FAILED;
        }
        uint32_t plen = r.len - (uint32_t)sizeof r;
        uint8_t *p = (uint8_t *)tt_heap_alloc(plen + 8, false);
        if (!p) { close(ic.fd); return RPC_S_OUT_OF_MEMORY; }
        if (plen && !read_all(ic.fd, p, plen)) { tt_heap_free(p); close(ic.fd); return RPC_S_CALL_FAILED; }
        {
            tt::SysvScopedLock l(b->lock);
            if (tt::try_vec_grow(b->idle, b->idle.size() + 1u)) b->idle.push_back(ic);
            else close(ic.fd);
        }
        if (r.type == T_FAULT) {
            tt_heap_free(p);
            rpc_buf_free(msnap.Buffer);
            *fault = r.status ? r.status : RPC_S_CALL_FAILED;
            (void)tt_poke(&msg->Buffer, (void *)nullptr);
            (void)tt_poke(&msg->BufferLength, (ULONG)0);
            return 0;
        }
        if (!rpc_buf_track(p)) { tt_heap_free(p); return RPC_S_OUT_OF_MEMORY; }
        rpc_buf_free(msnap.Buffer);
        if (!tt_poke(&msg->BufferLength, (ULONG)plen) || !tt_poke(&msg->Buffer, (void *)p)) {
            rpc_buf_free(p);
            return RPC_S_INVALID_ARG;
        }
        return 0;
    }
    return RPC_S_SERVER_UNAVAILABLE;
}

struct tt_rpc_async_conn { void *binding; int fd; uint64_t tok_serial; uint32_t imp_level; bool reused; };

DWORD tt_rpc_async_send(void *handle, RPC_MESSAGE_ *msg, tt_rpc_async_conn *out)
{
    *out = { nullptr, -1, 0, 2, false };
    if (!msg) return RPC_S_INVALID_ARG;
    RPC_MESSAGE_ msnap = {};
    if (!tt_peek_copy(&msnap, msg, sizeof(msnap))) return RPC_S_INVALID_ARG;
    BindingRef b = binding_acquire(handle);
    if (!b) return RPC_S_INVALID_BINDING;
    if (b->server) return RPC_S_WRONG_KIND_OF_BINDING;
    tt::UnwindUndo b_u(b.p, [](void *p) { binding_release((Binding *)p); });
    if (msnap.BufferLength > MAX_MSG - (uint32_t)sizeof(ReqHdr)) return RPC_S_OUT_OF_MEMORY;
    const RPC_INTERFACE_ *itf = (const RPC_INTERFACE_ *)msnap.RpcInterfaceInformation;
    RPC_INTERFACE_ sp = {};
    bool have_itf = false;
    if (itf) {
        if (!tt_peek_copy(&sp, itf, sizeof(sp))) return RPC_S_INVALID_ARG;
        have_itf = true;
    }
    for (int attempt = 0; attempt < 2; ++attempt) {
        IdleConn ic;
        GUID object;
        uint32_t auth, want_imp = 2;
        bool reused = false;
        if (DWORD st = binding_connection(b.p, have_itf ? &sp : nullptr, &ic, &object, &auth, &want_imp, &reused)) return st;
        ReqHdr h = {};
        h.len = (uint32_t)sizeof h + msnap.BufferLength;
        h.type = T_CALL;
        h.procnum = msnap.ProcNum & ~0x8000u;
        h.flags = auth;
        if (have_itf) { h.itf = sp.InterfaceId.guid; h.vmaj = sp.InterfaceId.ver.major; h.vmin = sp.InterfaceId.ver.minor; }
        h.object = object;
        if (!send_client_token_if_needed(ic.fd, &ic.tok_serial, &ic.imp_level, want_imp) ||
            !write_all(ic.fd, &h, sizeof h) || (msnap.BufferLength && !write_all(ic.fd, msnap.Buffer, msnap.BufferLength))) {
            close(ic.fd);
            if (reused && attempt == 0) { binding_drain_idle(b.p); continue; }
            return RPC_S_SERVER_UNAVAILABLE;
        }
        out->binding = b.p;
        b_u.end();
        b.p = nullptr;   /* transfer acquired BindingRef to caller */
        out->fd = ic.fd;
        out->tok_serial = ic.tok_serial;
        out->imp_level = ic.imp_level;
        out->reused = reused;
        return 0;
    }
    return RPC_S_SERVER_UNAVAILABLE;
}

static_assert(sizeof(RepHdr) == 16, "RepHdr size must match tt_rpc_async_rx::hdr");
struct tt_rpc_async_rx {
    uint8_t hdr[sizeof(RepHdr)] = {};
    uint32_t hdr_got = 0;
    uint32_t body_len = 0;
    uint32_t body_got = 0;
    uint32_t rep_type = 0;
    uint32_t rep_status = 0;
    uint8_t *buf = nullptr;
};

/* Incremental non-blocking receive step for the shared epoll async-RPC reactor.
 * Returns 1 if waiting for more bytes (keep fd in epoll), 0 when done/error/cancelled.
 * Caller removes conn->fd from epoll BEFORE calling tt_rpc_async_conn_finish().
 * finish_mode: 0 = close only, 1 = return fd to binding->idle, 2 = close & drain idle. */
int tt_rpc_async_recv_step(tt_rpc_async_conn *conn, tt_rpc_async_rx *rx, bool cancel_now,
                           DWORD *wire_st_out, DWORD *fault_out, int *finish_mode_out)
{
    if (wire_st_out) *wire_st_out = 0;
    if (fault_out) *fault_out = 0;
    if (finish_mode_out) *finish_mode_out = 0;
    if (!conn || !rx || conn->fd < 0) {
        if (wire_st_out) *wire_st_out = RPC_S_CALL_FAILED;
        return 0;
    }
    if (cancel_now) {
        if (rx->buf) { free(rx->buf); rx->buf = nullptr; }
        if (wire_st_out) *wire_st_out = 1818u /* RPC_S_CALL_CANCELLED */;
        return 0;
    }
    const int fd = conn->fd;
    while (rx->hdr_got < sizeof(RepHdr)) {
        ssize_t k = recv(fd, rx->hdr + rx->hdr_got, sizeof(RepHdr) - rx->hdr_got, MSG_DONTWAIT);
        if (k < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return 1;
            if (wire_st_out) *wire_st_out = RPC_S_CALL_FAILED;
            if (finish_mode_out) *finish_mode_out = 2;
            return 0;
        }
        if (k == 0) {
            if (wire_st_out) *wire_st_out = RPC_S_CALL_FAILED;
            if (finish_mode_out) *finish_mode_out = 2;
            return 0;
        }
        rx->hdr_got += (uint32_t)k;
    }
    if (rx->rep_type == 0) {
        RepHdr r;
        memcpy(&r, rx->hdr, sizeof(r));
        if (r.len < sizeof(r) || r.len > MAX_MSG || (r.type != T_REPLY && r.type != T_FAULT)) {
            if (wire_st_out) *wire_st_out = RPC_S_CALL_FAILED;
            if (finish_mode_out) *finish_mode_out = 2;
            return 0;
        }
        rx->body_len = r.len - (uint32_t)sizeof(r);
        rx->rep_type = r.type;
        rx->rep_status = r.status;
        if (rx->rep_type == T_REPLY && rx->body_len > 0) {
            size_t alloc_sz = (size_t)rx->body_len + 8u;
            if (!tt::can_alloc_hw(alloc_sz) || !(rx->buf = (uint8_t *)malloc(alloc_sz))) {
                if (wire_st_out) *wire_st_out = RPC_S_OUT_OF_MEMORY;
                return 0;
            }
        }
    }
    while (rx->body_got < rx->body_len) {
        uint8_t sink[1024];
        size_t rem = (size_t)(rx->body_len - rx->body_got);
        void *dst = rx->buf ? (void *)(rx->buf + rx->body_got) : (void *)sink;
        size_t take = rx->buf ? rem : (rem < sizeof(sink) ? rem : sizeof(sink));
        ssize_t k = recv(fd, dst, take, MSG_DONTWAIT);
        if (k < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return 1;
            if (rx->buf) { free(rx->buf); rx->buf = nullptr; }
            if (wire_st_out) *wire_st_out = RPC_S_CALL_FAILED;
            return 0;
        }
        if (k == 0) {
            if (rx->buf) { free(rx->buf); rx->buf = nullptr; }
            if (wire_st_out) *wire_st_out = RPC_S_CALL_FAILED;
            return 0;
        }
        rx->body_got += (uint32_t)k;
    }
    if (finish_mode_out) *finish_mode_out = 1;
    if (rx->rep_type == T_FAULT) {
        if (rx->buf) { free(rx->buf); rx->buf = nullptr; }
        if (fault_out) *fault_out = rx->rep_status ? rx->rep_status : RPC_S_CALL_FAILED;
        return 0;
    }
    return 0;
}

void tt_rpc_async_conn_finish(tt_rpc_async_conn *conn, int finish_mode)
{
    if (!conn) return;
    Binding *b = (Binding *)conn->binding;
    int fd = conn->fd;
    bool reused = conn->reused;
    conn->binding = nullptr;
    conn->fd = -1;
    BindingRef ref(b);
    if (fd >= 0) {
        if (finish_mode == 1 && b) {
            tt::SysvScopedLock l(b->lock);
            if (tt::try_vec_grow(b->idle, b->idle.size() + 1u)) {
                b->idle.push_back({ fd, conn->tok_serial, conn->imp_level });
                fd = -1;
            }
        }
        if (fd >= 0) close(fd);
    }
    if (finish_mode == 2 && reused && b) binding_drain_idle(b);
}

uint8_t *tt_rpc_adopt_reply_buf(const uint8_t *raw, uint32_t len)
{
    uint8_t *p = (uint8_t *)tt_heap_alloc((size_t)len + 8u, false);
    if (!p) return nullptr;
    if (len && raw) memcpy(p, raw, len);
    if (!rpc_buf_track(p)) { tt_heap_free(p); return nullptr; }
    return p;
}

void tt_rpc_async_conn_close(tt_rpc_async_conn *conn)
{
    if (!conn) return;
    if (conn->fd >= 0) { close(conn->fd); conn->fd = -1; }
    if (conn->binding) { binding_release((Binding *)conn->binding); conn->binding = nullptr; }
}

/* client context handles */
struct CCtx { Binding *b; uint32_t attr; GUID uuid; };   /* live while in BindShard::cctx */
/* frees a live context handle once: the thread that takes it out of the set */
static bool cctx_destroy(void *p)
{
    if (!p) return false;
    {
        BindShard &s = bind_shard(p);
        tt::SysvScopedWrLock l(s.lock);
        if (!s.cctx.erase(p)) return false;
    }
    CCtx *c = (CCtx *)p;
    binding_release(c->b);
    delete c;
    return true;
}
void tt_rpc_cctx_marshal(void *ctx, uint8_t *wire)
{
    if (!wire) return;
    uint8_t tmp[20] = {};
    if (ctx) {
        BindShard &s = bind_shard(ctx);
        tt::SysvScopedRdLock l(s.lock);
        if (s.cctx.count(ctx)) { CCtx *c = (CCtx *)ctx; memcpy(tmp, &c->attr, 4); memcpy(tmp + 4, &c->uuid, 16); }
    }
    (void)tt_poke_copy(wire, tmp, 20);
}
DWORD tt_rpc_cctx_unmarshal(void **var, void *binding, const uint8_t *wire)
{
    uint8_t wbuf[20];
    if (!var || !wire || !tt_peek_copy(wbuf, wire, 20)) return RPC_S_INVALID_ARG;
    GUID g; uint32_t attr;
    memcpy(&attr, wbuf, 4); memcpy(&g, wbuf + 4, 16);
    void *old = nullptr;
    if (!tt_peek_copy(&old, var, sizeof(old))) return RPC_S_INVALID_ARG;
    if (g == nil_uuid) {   /* the server closed it */
        if (!tt_poke(var, (void *)nullptr)) return RPC_S_INVALID_ARG;
        cctx_destroy(old);
        return 0;
    }
    if (old) {
        BindShard &s = bind_shard(old);
        tt::SysvScopedRdLock l(s.lock);
        if (s.cctx.count(old) && ((CCtx *)old)->uuid == g) return 0;
    }
    BindingRef b = binding_acquire(binding);
    if (!b || b->server) return RPC_S_INVALID_BINDING;
    CCtx *c = new (std::nothrow) CCtx{ b.p, attr, g };
    if (!c) return RPC_S_OUT_OF_MEMORY;
    {
        BindShard &s = bind_shard(c);
        tt::SysvScopedWrLock l(s.lock);
        if (!tt::try_hash_insert_probe(s.cctx)) { delete c; return RPC_S_OUT_OF_MEMORY; }
        __atomic_add_fetch(&b->refs, 1, __ATOMIC_RELAXED);   /* the context handle keeps the association */
        s.cctx.insert(c);
    }
    if (!tt_poke(var, (void *)c)) {
        cctx_destroy(c);
        return RPC_S_INVALID_ARG;
    }
    cctx_destroy(old);
    return 0;
}
void *tt_rpc_cctx_binding(void *ctx)
{
    if (!ctx) return nullptr;
    BindShard &s = bind_shard(ctx);
    tt::ScopedRdLock l(s.lock);
    return s.cctx.count(ctx) ? ((CCtx *)ctx)->b : nullptr;
}

void tt_rpc_set_dont_serialize_ctx(void)
{
    g_dont_serialize_ctx.store(true, std::memory_order_release);
}
static int call_shared_count_locked(const ServerCall *call, const SCtx *s)
{
    int n = 0;
    for (const CallCtx &e : call->ctxs)
        if (!e.released && e.s == s && e.hold == HOLD_SHARED) n++;
    return n;
}
/* server context handles of the current call's association */
NDR_SCONTEXT_ *tt_rpc_sctx_unmarshal_ex(const uint8_t *wire, bool in, DWORD *status, uint32_t flags)
{
    *status = 0;
    ServerCall *call = current_server_call();
    if (!call) { *status = RPC_X_SS_CANNOT_GET_CALL_HANDLE; return nullptr; }
    uint8_t wbuf[20] = {};
    if (wire && !tt_peek_copy(wbuf, wire, 20)) { *status = RPC_S_INVALID_ARG; return nullptr; }
    GUID g = {};
    if (wire) memcpy(&g, wbuf + 4, 16);
    if (!wire || g == nil_uuid) {
        SCtx *s = new (std::nothrow) SCtx{};
        if (!s) { *status = RPC_S_OUT_OF_MEMORY; return nullptr; }
        s->users = 1;
        {
            tt::SysvScopedLock l(srv_lock);
            if (!tt::try_vec_grow(call->ctxs, call->ctxs.size() + 1u) || !tt::try_hash_insert_probe(g_live_sctx)) {
                delete s;
                *status = RPC_S_OUT_OF_MEMORY;
                return nullptr;
            }
            g_live_sctx.insert(&s->h);
            call->ctxs.push_back({ s, HOLD_NONE, false });
        }
        return &s->h;
    }
    (void)in;
    bool noserialize = (flags & 0x04u) || (!(flags & 0x02u) && g_dont_serialize_ctx.load(std::memory_order_acquire));
    uint64_t self = tt_fiber_id();
    tt::UnwindUndo wait_u(nullptr, undo_sctx_waiter, /*at_end=*/true);
    tt::SysvScopedLock l(srv_lock);
    for (;;) {   /* looked up again after every wait: the call that had it may have closed it */
        auto it = call->assoc->ctxs.find(g);
        if (it == call->assoc->ctxs.end()) { *status = RPC_X_SS_CONTEXT_MISMATCH; return nullptr; }
        SCtx *x = it->second;
        if (!noserialize) {
            int own_sh = call_shared_count_locked(call, x);
            if ((x->excl && x->owner != self) || x->shared > own_sh) {
                if (tt_process_only_exiter()) { *status = 1818u /* RPC_S_CALL_CANCELLED */; return nullptr; }
                sctx_waiters++;
                wait_u.held((void *)1);
                tt_cond_wait_look(&srv_cond, &srv_lock);
                wait_u.held(nullptr);
                sctx_waiters--;
                continue;
            }
            if (!tt::try_vec_grow(call->ctxs, call->ctxs.size() + 1u)) { *status = RPC_S_OUT_OF_MEMORY; return nullptr; }
            if (own_sh > 0) {
                for (CallCtx &e : call->ctxs)
                    if (!e.released && e.s == x && e.hold == HOLD_SHARED) { e.hold = HOLD_EXCL; x->shared--; x->excl++; }
            }
            x->excl++;
            x->owner = self;
            x->users++;
            call->ctxs.push_back({ x, HOLD_EXCL, false });
        } else {
            if (x->excl && x->owner != self) {
                if (tt_process_only_exiter()) { *status = 1818u /* RPC_S_CALL_CANCELLED */; return nullptr; }
                sctx_waiters++;
                wait_u.held((void *)1);
                tt_cond_wait_look(&srv_cond, &srv_lock);
                wait_u.held(nullptr);
                sctx_waiters--;
                continue;
            }
            if (!tt::try_vec_grow(call->ctxs, call->ctxs.size() + 1u)) { *status = RPC_S_OUT_OF_MEMORY; return nullptr; }
            if (x->excl > 0) {
                x->excl++;
                x->users++;
                call->ctxs.push_back({ x, HOLD_EXCL, false });
            } else {
                x->shared++;
                x->users++;
                call->ctxs.push_back({ x, HOLD_SHARED, false });
            }
        }
        return &x->h;
    }
}
NDR_SCONTEXT_ *tt_rpc_sctx_unmarshal(const uint8_t *wire, bool in, DWORD *status)
{
    return tt_rpc_sctx_unmarshal_ex(wire, in, status, 0);
}
NDR_SCONTEXT_ *tt_rpc_sctx_alloc_standalone(void)
{
    SCtx *s = new (std::nothrow) SCtx{};
    if (!s) return nullptr;
    s->users = 1;
    {
        tt::SysvScopedLock l(srv_lock);
        if (!tt::try_hash_insert_probe(g_live_sctx)) { delete s; return nullptr; }
        g_live_sctx.insert(&s->h);
    }
    return &s->h;
}
/* the call is over with a context handle it received and did not send back */
void tt_rpc_sctx_done(NDR_SCONTEXT_ *h)
{
    if (!h) return;
    SCtx *s = (SCtx *)h;
    ServerCall *call = current_server_call();
    bool del = false;
    {
        tt::SysvScopedLock l(srv_lock);
        if (g_live_sctx.find(h) == g_live_sctx.end() || s->retired) return;
        CtxHold hold = HOLD_NONE;
        if (call) {
            bool found = false;
            for (CallCtx &e : call->ctxs) {
                if (!e.released && e.s == s) { e.released = true; hold = e.hold; found = true; break; }
            }
            if (!found) return;   /* already marshalled or released */
        }
        del = sctx_drop_hold_locked(s, hold);
    }
    if (del) delete s;
}
void tt_rpc_sctx_marshal(NDR_SCONTEXT_ *h, uint8_t *wire, void (WINAPI *rundown)(void *))
{
    if (!wire || !tt_mem_writable(wire, 20)) return;
    if (!tt_poke_zero(wire, 20)) return;
    if (!h) return;
    SCtx *s = (SCtx *)h;
    ServerCall *call = current_server_call();
    GUID fresh_uuid = {};
    if (call && fill_random(&fresh_uuid, sizeof fresh_uuid)) {
        fresh_uuid.d3 = (WORD)((fresh_uuid.d3 & 0x0FFFu) | 0x4000u);
        fresh_uuid.d4[0] = (uint8_t)((fresh_uuid.d4[0] & 0x3Fu) | 0x80u);
    }
    GUID out_uuid = {};
    bool have_uuid = false;
    bool del = false;
    {
        tt::SysvScopedLock l(srv_lock);
        if (g_live_sctx.find(h) == g_live_sctx.end() || s->retired) return;
        CtxHold hold = HOLD_NONE;
        if (call) {
            bool found = false;
            for (CallCtx &e : call->ctxs) {
                if (!e.released && e.s == s) { e.released = true; hold = e.hold; found = true; break; }
            }
            if (!found) return;   /* already marshalled, released, or foreign SCtx */
        }
        if (!s->h.userContext) {   /* closed: no longer the association's */
            if (s->registered && call) {
                call->assoc->ctxs.erase(s->uuid);
                s->registered = false;
                if (sctx_waiters > 0) pthread_cond_broadcast(&srv_cond);   /* waiters look it up again: gone */
            }
            del = sctx_drop_hold_locked(s, hold);
        } else {
            if (!s->registered) {
                if (!call || !tt::try_hash_insert_probe(call->assoc->ctxs)) {
                    del = sctx_drop_hold_locked(s, hold);
                } else {
                    s->uuid = fresh_uuid;
                    s->rundown = rundown;
                    s->registered = true;
                    call->assoc->ctxs.emplace(s->uuid, s);
                    out_uuid = s->uuid;
                    have_uuid = true;
                    del = sctx_drop_hold_locked(s, hold);
                }
            } else {
                out_uuid = s->uuid;
                have_uuid = true;
                del = sctx_drop_hold_locked(s, hold);
            }
        }
    }
    if (have_uuid) tt_poke_copy(wire + 4, &out_uuid, 16);
    if (del) delete s;
}
DWORD tt_rpc_auto_binding(const RPC_INTERFACE_ *itf, void **out)
{
    if (!itf || !out) return RPC_S_NO_BINDINGS;
    RPC_INTERFACE_ sp = {};
    if (!tt_peek_copy(&sp, itf, sizeof(sp))) return RPC_S_NO_BINDINGS;
    std::string ep;
    Protseq ps = PS_LRPC;
    if (!ep_lookup(sp.InterfaceId.guid, sp.InterfaceId.ver.major, ps, &ep)) {
        ps = PS_NP;
        if (!ep_lookup(sp.InterfaceId.guid, sp.InterfaceId.ver.major, ps, &ep)) {
            ps = PS_TCP;
            if (!ep_lookup(sp.InterfaceId.guid, sp.InterfaceId.ver.major, ps, &ep)) return RPC_S_NO_BINDINGS;
        }
    }
    Binding *b = new (std::nothrow) Binding;
    if (!b) return RPC_S_OUT_OF_MEMORY;
    b->protseq = PROTSEQ_NAME[ps];
    b->endpoint = std::move(ep);
    fill_random(&b->assoc, sizeof b->assoc);
    void *h = binding_publish(b);
    if (!h) { delete b; return RPC_S_OUT_OF_MEMORY; }
    if (!tt_poke(out, h)) { binding_free_handle(h); return RPC_S_INVALID_ARG; }
    return 0;
}

/* ------------------------------------------------------------------ exports: string bindings */

static DWORD compose_common(const std::string &obj, const std::string &ps, const std::string &addr, const std::string &ep, const std::string &opt, std::string *out)
{
    GUID g = nil_uuid;
    if (!obj.empty() && !parse_guid(obj, &g)) return 1705 /* RPC_S_INVALID_STRING_UUID */;
    /* the nil UUID is left out, any other is written in lower case (Win11 26100) */
    *out = compose(g == nil_uuid ? std::string() : guid_text(g), ps, addr, ep, opt);
    return 0;
}
/* no StringBinding: Win11 26100's W form returns RPC_S_OK before looking at the parts, the A form checks them */
static WINAPI LONG tt_RpcStringBindingComposeA(const char *obj, const char *ps, const char *addr, const char *ep, const char *opt, char **out)
{
    if (out && !tt_mem_writable(out, sizeof(*out))) return RPC_S_INVALID_ARG;
    std::string s_obj, s_ps, s_addr, s_ep, s_opt;
    LONG r;
    if ((r = rpc_read_a(obj, &s_obj)) || (r = rpc_read_a(ps, &s_ps)) || (r = rpc_read_a(addr, &s_addr)) ||
        (r = rpc_read_a(ep, &s_ep)) || (r = rpc_read_a(opt, &s_opt)))
        return r;
    std::string s;
    DWORD st = compose_common(s_obj, s_ps, s_addr, s_ep, s_opt, &s);
    if (st || !out) return (LONG)st;
    char *res = dup_a(s);
    if (!res) return RPC_S_OUT_OF_MEMORY;
    if (!tt_poke(out, res)) { tt_heap_free(res); return RPC_S_INVALID_ARG; }
    return 0;
}
static WINAPI LONG tt_RpcStringBindingComposeW(const WCHAR *obj, const WCHAR *ps, const WCHAR *addr, const WCHAR *ep, const WCHAR *opt, WCHAR **out)
{
    if (!out) return 0;
    if (!tt_mem_writable(out, sizeof(*out))) return RPC_S_INVALID_ARG;
    std::string s_obj, s_ps, s_addr, s_ep, s_opt;
    LONG r;
    if ((r = rpc_read_w(obj, &s_obj)) || (r = rpc_read_w(ps, &s_ps)) || (r = rpc_read_w(addr, &s_addr)) ||
        (r = rpc_read_w(ep, &s_ep)) || (r = rpc_read_w(opt, &s_opt)))
        return r;
    std::string s;
    DWORD st = compose_common(s_obj, s_ps, s_addr, s_ep, s_opt, &s);
    if (st) return (LONG)st;
    WCHAR *res = dup_w(s);
    if (!res) return RPC_S_OUT_OF_MEMORY;
    if (!tt_poke(out, res)) { tt_heap_free(res); return RPC_S_INVALID_ARG; }
    return 0;
}
template <class C, class D>
static LONG parse_out(const std::string &sb, C **obj, C **ps, C **addr, C **ep, C **opt, D dup)
{
    C **outs[5] = { obj, ps, addr, ep, opt };
    for (C **q : outs) if (q && !tt_mem_writable(q, sizeof(*q))) return RPC_S_INVALID_ARG;
    std::string o, p, a, e, x;
    DWORD st = parse_string_binding(sb, &o, &p, &a, &e, &x);
    if (st) {
        for (C **q : outs) if (q && !rpc_poke_ptr(q, nullptr)) return RPC_S_INVALID_ARG;
        return (LONG)st;
    }
    const std::string *v[5] = { &o, &p, &a, &e, &x };
    C *vals[5] = {};
    for (int i = 0; i < 5; i++) {
        if (!outs[i]) continue;
        vals[i] = dup(*v[i]);
        if (!vals[i]) {
            for (int j = 0; j < i; j++) if (vals[j]) tt_heap_free(vals[j]);
            for (C **q : outs) if (q) (void)rpc_poke_ptr(q, nullptr);
            return RPC_S_OUT_OF_MEMORY;
        }
    }
    for (int i = 0; i < 5; i++) {
        if (outs[i] && !rpc_poke_ptr(outs[i], vals[i])) {
            for (int j = 0; j < i; j++) if (outs[j]) (void)rpc_poke_ptr(outs[j], nullptr);
            for (int j = 0; j < 5; j++) if (vals[j]) tt_heap_free(vals[j]);
            return RPC_S_INVALID_ARG;
        }
    }
    return 0;
}
static WINAPI LONG tt_RpcStringBindingParseA(const char *sb, char **obj, char **ps, char **addr, char **ep, char **opt)
{
    if (!sb) return RPC_S_INVALID_STRING_BINDING;
    std::string s;
    if (LONG r = rpc_read_a(sb, &s)) return r;
    return parse_out<char>(s, obj, ps, addr, ep, opt, dup_a);
}
static WINAPI LONG tt_RpcStringBindingParseW(const WCHAR *sb, WCHAR **obj, WCHAR **ps, WCHAR **addr, WCHAR **ep, WCHAR **opt)
{
    if (!sb) return RPC_S_INVALID_ARG;
    std::string s;
    if (LONG r = rpc_read_w(sb, &s)) return r;
    return parse_out<WCHAR>(s, obj, ps, addr, ep, opt, dup_w);
}
#define RPCRT_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

[[gnu::noinline]] static void ensure_wsa(void)
{
    static int started = 0;
    if (__builtin_expect(__atomic_load_n(&started, __ATOMIC_ACQUIRE), 1)) return;
    if (auto startup = (int (WINAPI *)(WORD, void *))RPCRT_CACHED_BUILTIN("ws2_32", "WSAStartup")) {
        alignas(8) uint8_t wd[512];
        if (startup(0x0202, wd) == 0) {
            int expected = 0;
            if (!__atomic_compare_exchange_n(&started, &expected, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                if (auto cleanup = (int (WINAPI *)(void))RPCRT_CACHED_BUILTIN("ws2_32", "WSACleanup"))
                    cleanup();
            }
        }
    }
}
static LONG from_string(const std::string &sb, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return RPC_S_INVALID_ARG;
    if (!tt_poke(out, (void *)nullptr)) return RPC_S_INVALID_ARG;
    std::string o, p, a, e, x;
    DWORD st = parse_string_binding(sb, &o, &p, &a, &e, &x);
    if (st) return (LONG)st;
    /* a string binding's protseq is case-sensitive; only an unknown ncacn_ one is "not supported" (Win11 26100) */
    Protseq ps = protseq_of(p, &st);
    if (ps == PS_NONE || p != PROTSEQ_NAME[ps]) return p.compare(0, 6, "ncacn_") ? RPC_S_INVALID_RPC_PROTSEQ : RPC_S_PROTSEQ_NOT_SUPPORTED;
    /* Win11 26100 takes a pipe name without \pipe\ here (the connection fails later) */
    if (!e.empty() && ps != PS_NP && !endpoint_valid(ps, e)) return RPC_S_INVALID_ENDPOINT_FORMAT;
    Binding *b = new (std::nothrow) Binding;
    if (!b) return RPC_S_OUT_OF_MEMORY;
    b->protseq = std::move(p); b->addr = std::move(a); b->endpoint = std::move(e); b->options = std::move(x);
    if (!o.empty()) parse_guid(o, &b->object);
    fill_random(&b->assoc, sizeof b->assoc);
    void *h = binding_publish(b);
    if (!h) { delete b; return RPC_S_OUT_OF_MEMORY; }
    if (!tt_poke(out, h)) { binding_free_handle(h); return RPC_S_INVALID_ARG; }
    if (ps == PS_TCP) ensure_wsa();
    tt_set_last_error(0);
    return 0;
}
static WINAPI LONG tt_RpcBindingFromStringBindingA(const char *sb, void **out)
{
    rpc_drain_rundown_assocs();
    if (!sb) return RPC_S_INVALID_STRING_BINDING;
    std::string s;
    if (LONG r = rpc_read_a(sb, &s)) return r;
    return from_string(s, out);
}
static WINAPI LONG tt_RpcBindingFromStringBindingW(const WCHAR *sb, void **out)
{
    rpc_drain_rundown_assocs();
    /* Win11 26100 reads the string unchecked: NULL faults */
    if (!sb) { ULONG_PTR info[2] = { 0, 0 }; tt_RaiseException(0xC0000005u, 0, 2, info); return RPC_S_INVALID_STRING_BINDING; }
    std::string s;
    if (LONG r = rpc_read_w(sb, &s)) return r;
    return from_string(s, out);
}
static bool binding_text(Binding *b, std::string *out)
{
    GUID obj;
    std::string ps, addr, ep, opt;
    {
        tt::SysvScopedLock l(b->lock);
        obj = b->object;
        if (!rpc_try_str_assign(ps, b->protseq) ||
            !rpc_try_str_assign(addr, b->addr) ||
            !rpc_try_str_assign(ep, b->endpoint) ||
            !rpc_try_str_assign(opt, b->options))
            return false;
    }
    *out = compose(obj == nil_uuid ? std::string() : guid_text(obj), ps, addr, ep, opt);
    return true;
}
static WINAPI LONG tt_RpcBindingToStringBindingA(void *h, char **out)
{
    BindingRef b = binding_acquire(h);
    if (!b) return RPC_S_INVALID_BINDING;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return RPC_S_INVALID_ARG;
    std::string text;
    if (!binding_text(b.p, &text)) return RPC_S_OUT_OF_MEMORY;
    char *res = dup_a(text);
    if (!res) return RPC_S_OUT_OF_MEMORY;
    if (!tt_poke(out, res)) { tt_heap_free(res); return RPC_S_INVALID_ARG; }
    return 0;
}
static WINAPI LONG tt_RpcBindingToStringBindingW(void *h, WCHAR **out)
{
    BindingRef b = binding_acquire(h);
    if (!b) return RPC_S_INVALID_BINDING;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return RPC_S_INVALID_ARG;
    std::string text;
    if (!binding_text(b.p, &text)) return RPC_S_OUT_OF_MEMORY;
    WCHAR *res = dup_w(text);
    if (!res) return RPC_S_OUT_OF_MEMORY;
    if (!tt_poke(out, res)) { tt_heap_free(res); return RPC_S_INVALID_ARG; }
    return 0;
}
static WINAPI LONG tt_RpcBindingFree(void **h)
{
    rpc_drain_rundown_assocs();
    if (!h || !tt_mem_writable(h, sizeof(void *))) return RPC_S_INVALID_ARG;
    void *bh = nullptr;
    if (!tt_peek_ptr(h, &bh)) return RPC_S_INVALID_ARG;
    if (!binding_free_handle(bh)) return RPC_S_INVALID_BINDING;
    if (!tt_poke(h, (void *)nullptr)) return RPC_S_INVALID_ARG;
    return 0;
}
static WINAPI LONG tt_RpcBindingCopy(void *src, void **dst)
{
    if (!dst || !tt_mem_writable(dst, sizeof(*dst)) || !tt_poke(dst, (void *)nullptr)) return RPC_S_INVALID_ARG;
    if (!src) return RPC_S_INVALID_ARG;   /* Win11 26100; a stale handle stays RPC_S_INVALID_BINDING */
    BindingRef b = binding_acquire(src);
    if (!b) return RPC_S_INVALID_BINDING;
    Binding *c = new (std::nothrow) Binding;
    if (!c) return RPC_S_OUT_OF_MEMORY;
    {
        tt::SysvScopedLock l(b->lock);
        if (!rpc_try_str_assign(c->protseq, b->protseq) ||
            !rpc_try_str_assign(c->addr, b->addr) ||
            !rpc_try_str_assign(c->endpoint, b->endpoint) ||
            !rpc_try_str_assign(c->options, b->options) ||
            !rpc_try_str_assign(c->auth_princ, b->auth_princ)) {
            delete c;
            return RPC_S_OUT_OF_MEMORY;
        }
        c->object = b->object;
        c->assoc = b->assoc;   /* a copy shares the association (and its context handles) */
        c->has_auth = b->has_auth; c->auth_level = b->auth_level;
        c->auth_svc = b->auth_svc; c->auth_identity = b->auth_identity; c->authz_svc = b->authz_svc;
        c->qos_ver = b->qos_ver; c->qos_caps = b->qos_caps; c->qos_tracking = b->qos_tracking; c->qos_impersonation = b->qos_impersonation;
    }
    void *h = binding_publish(c);
    if (!h) { delete c; return RPC_S_OUT_OF_MEMORY; }
    if (!tt_poke(dst, h)) { binding_free_handle(h); return RPC_S_INVALID_ARG; }
    return 0;
}
static WINAPI LONG tt_RpcBindingReset(void *h)
{
    BindingRef b = binding_acquire(h);
    if (!b || b->server) return RPC_S_INVALID_BINDING;
    tt::SysvScopedLock l(b->lock);
    b->endpoint.clear();
    for (const IdleConn &c : b->idle) close(c.fd);
    b->idle.clear();
    return 0;
}
static WINAPI LONG tt_RpcBindingSetObject(void *h, const GUID *obj)
{
    GUID g = nil_uuid;
    if (obj && !tt_peek_copy(&g, obj, sizeof(g))) return RPC_S_INVALID_ARG;
    BindingRef b = binding_acquire(h);
    if (!b) return RPC_S_INVALID_BINDING;
    tt::SysvScopedLock l(b->lock);
    b->object = g;
    return 0;
}
static WINAPI LONG tt_RpcBindingInqObject(void *h, GUID *obj)
{
    if (!h) return RPC_S_NO_CALL_ACTIVE;
    if (!obj || !tt_mem_writable(obj, sizeof(*obj))) return RPC_S_INVALID_ARG;
    BindingRef b = binding_acquire(h);
    if (!b) return RPC_S_INVALID_BINDING;
    GUID g;
    {
        tt::SysvScopedLock l(b->lock);
        g = b->object;
    }
    if (!tt_poke_copy(obj, &g, sizeof(g))) return RPC_S_INVALID_ARG;
    return 0;
}
struct RPC_SECURITY_QOS_ { ULONG Version, Capabilities, IdentityTracking, ImpersonationType; };
static LONG set_auth_info(void *h, std::string princ, ULONG level, ULONG svc, void *ident, ULONG authz, const RPC_SECURITY_QOS_ *qos)
{
    RPC_SECURITY_QOS_ q = {};
    if (qos && (!tt_peek_copy(&q, qos, sizeof(q)) || q.Version < 1 || q.Version > 5)) return RPC_S_INVALID_ARG;
    BindingRef b = binding_acquire(h);
    if (!b) return RPC_S_INVALID_BINDING;
    tt::SysvScopedLock l(b->lock);
    b->has_auth = (svc != 0 && level != 1);   /* RPC_C_AUTHN_NONE / RPC_C_AUTHN_LEVEL_NONE */
    b->auth_princ = std::move(princ);
    b->auth_level = level ? level : 2;   /* RPC_C_AUTHN_LEVEL_CONNECT default */
    b->auth_svc = svc;
    b->auth_identity = ident;
    b->authz_svc = authz;
    if (qos) {
        b->qos_ver = q.Version;
        b->qos_caps = q.Capabilities;
        b->qos_tracking = q.IdentityTracking;
        b->qos_impersonation = q.ImpersonationType;
    } else {
        b->qos_ver = 1; b->qos_caps = 0; b->qos_tracking = 0; b->qos_impersonation = 3;
    }
    return 0;
}
/* authentication: local transports always authenticate the caller (one user); the settings are stored and returned by InqAuthInfo */
static WINAPI LONG tt_RpcBindingSetAuthInfoA(void *h, const char *p, ULONG lv, ULONG sv, void *id, ULONG az)
{
    std::string ps;
    if (LONG r = rpc_read_a(p, &ps)) return r;
    return set_auth_info(h, std::move(ps), lv, sv, id, az, nullptr);
}
static WINAPI LONG tt_RpcBindingSetAuthInfoW(void *h, const WCHAR *p, ULONG lv, ULONG sv, void *id, ULONG az)
{
    std::string ps;
    if (LONG r = rpc_read_w(p, &ps)) return r;
    return set_auth_info(h, std::move(ps), lv, sv, id, az, nullptr);
}
static WINAPI LONG tt_RpcBindingSetAuthInfoExA(void *h, const char *p, ULONG lv, ULONG sv, void *id, ULONG az, void *qos)
{
    std::string ps;
    if (LONG r = rpc_read_a(p, &ps)) return r;
    return set_auth_info(h, std::move(ps), lv, sv, id, az, (const RPC_SECURITY_QOS_ *)qos);
}
static WINAPI LONG tt_RpcBindingSetAuthInfoExW(void *h, const WCHAR *p, ULONG lv, ULONG sv, void *id, ULONG az, void *qos)
{
    std::string ps;
    if (LONG r = rpc_read_w(p, &ps)) return r;
    return set_auth_info(h, std::move(ps), lv, sv, id, az, (const RPC_SECURITY_QOS_ *)qos);
}
static WINAPI LONG tt_RpcBindingSetOption(void *h, ULONG, ULONG_PTR) { return binding_acquire(h) ? 0 : RPC_S_INVALID_BINDING; }
static WINAPI LONG tt_RpcMgmtSetComTimeout(void *h, unsigned) { return binding_acquire(h) ? 0 : RPC_S_INVALID_BINDING; }
static WINAPI LONG tt_RpcEpResolveBinding(void *h, const RPC_INTERFACE_ *itf)
{
    BindingRef b = binding_acquire(h);
    if (!b || b->server) return RPC_S_INVALID_BINDING;
    tt::UnwindUndo b_u(b.p, [](void *p) { binding_release((Binding *)p); });
    return (LONG)resolve_binding(b.p, itf);
}

/* ------------------------------------------------------------------ exports: the server */

static bool sd_is_valid_safe(void *sd)
{
    if (!sd || !tt_mem_readable(sd, 20)) return false;
    uint16_t ctrl = 0;
    if (!tt_peek_u16((const uint8_t *)sd + 2, &ctrl)) return false;
    if (!(ctrl & 0x8000u) && sizeof(void *) == 8 && !tt_mem_readable(sd, 40)) return false;
    static void *ivs;
    auto p = (BOOL (WINAPI *)(void *))tt_cached_builtin(&ivs, "advapi32", "IsValidSecurityDescriptor");
    return p && p(sd);
}
static void check_sd_gle(void *sd)
{
    if (!sd) { tt_set_last_error(0); return; }
    if (!sd_is_valid_safe(sd)) tt_set_last_error(1305 /* ERROR_UNKNOWN_REVISION */);
}
static WINAPI LONG tt_RpcServerUseProtseqEpA(const char *ps, unsigned max, const char *ep, void *sd)
{
    (void)max;
    if (!ps) return RPC_S_INVALID_RPC_PROTSEQ;
    std::string s_ps, s_ep;
    if (LONG r = rpc_read_a(ps, &s_ps)) return r;
    if (ep) { if (LONG r = rpc_read_a(ep, &s_ep)) return r; }
    if (sd) check_sd_gle(sd);
    DWORD st = ep ? use_protseq(s_ps, &s_ep, sd) : use_protseq(s_ps, nullptr, sd);
    if (st == RPC_S_PROTSEQ_NOT_SUPPORTED && !sd) tt_set_last_error(0);
    return (LONG)st;
}
static WINAPI LONG tt_RpcServerUseProtseqEpW(const WCHAR *ps, unsigned max, const WCHAR *ep, void *sd)
{
    (void)max;
    if (!ps) return RPC_S_INVALID_RPC_PROTSEQ;
    std::string s_ps, s_ep;
    if (LONG r = rpc_read_w(ps, &s_ps)) return r;
    if (ep) { if (LONG r = rpc_read_w(ep, &s_ep)) return r; }
    if (sd) check_sd_gle(sd);
    DWORD st = ep ? use_protseq(s_ps, &s_ep, sd) : use_protseq(s_ps, nullptr, sd);
    if (st == RPC_S_PROTSEQ_NOT_SUPPORTED && !sd) tt_set_last_error(0);
    return (LONG)st;
}
static WINAPI LONG tt_RpcServerUseProtseqA(const char *ps, unsigned max, void *sd)
{
    (void)max;
    if (!ps) return RPC_S_INVALID_RPC_PROTSEQ;
    std::string s_ps;
    if (LONG r = rpc_read_a(ps, &s_ps)) return r;
    if (sd) check_sd_gle(sd);
    DWORD st = use_protseq(s_ps, nullptr, sd);
    if (st == RPC_S_PROTSEQ_NOT_SUPPORTED && !sd) tt_set_last_error(0);
    return (LONG)st;
}
static WINAPI LONG tt_RpcServerUseProtseqW(const WCHAR *ps, unsigned max, void *sd)
{
    (void)max;
    if (!ps) return RPC_S_INVALID_RPC_PROTSEQ;
    std::string s_ps;
    if (LONG r = rpc_read_w(ps, &s_ps)) return r;
    if (sd) check_sd_gle(sd);
    DWORD st = use_protseq(s_ps, nullptr, sd);
    if (st == RPC_S_PROTSEQ_NOT_SUPPORTED && !sd) tt_set_last_error(0);
    return (LONG)st;
}

struct BindingVector { ULONG Count; void *BindingH[1]; };
static WINAPI LONG tt_RpcServerInqBindings(BindingVector **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (BindingVector *)nullptr))
        return RPC_S_INVALID_ARG;
    std::vector<std::pair<std::string, std::string>> eps;
    {
        tt::SysvScopedLock l(srv_lock);
        if (!endpoints || endpoints->empty()) return RPC_S_NO_BINDINGS;
        if (!tt::try_vec_grow(eps, endpoints->size())) return RPC_S_OUT_OF_MEMORY;
        for (const auto &ep : *endpoints) {
            std::string ps, nm;
            if (!rpc_try_str_assign(ps, ep.protseq) || !rpc_try_str_assign(nm, ep.name))
                return RPC_S_OUT_OF_MEMORY;
            eps.emplace_back(std::move(ps), std::move(nm));
        }
    }
    size_t n = eps.size();
    size_t vbytes = 0;
    if (!tt::checked_mul(n, sizeof(void *), &vbytes) || !tt::checked_add(sizeof(BindingVector), vbytes, &vbytes))
        return RPC_S_OUT_OF_MEMORY;
    BindingVector *v = (BindingVector *)tt_heap_alloc(vbytes, true);
    if (!v) return RPC_S_OUT_OF_MEMORY;
    v->Count = (ULONG)n;
    for (size_t i = 0; i < n; i++) {
        Binding *b = new (std::nothrow) Binding;
        void *h = nullptr;
        if (b) {
            b->protseq = std::move(eps[i].first);
            b->endpoint = std::move(eps[i].second);
            h = binding_publish(b);
            if (!h) delete b;
        }
        if (!h) {
            for (size_t j = 0; j < i; j++) binding_free_handle(v->BindingH[j]);
            tt_heap_free(v);
            return RPC_S_OUT_OF_MEMORY;
        }
        v->BindingH[i] = h;
    }
    if (!tt_poke(out, v)) {
        for (size_t j = 0; j < n; j++) binding_free_handle(v->BindingH[j]);
        tt_heap_free(v);
        return RPC_S_INVALID_ARG;
    }
    return 0;
}
static WINAPI LONG tt_RpcBindingVectorFree(BindingVector **v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return RPC_S_INVALID_ARG;
    void *raw_vec = nullptr;
    ULONG cnt = 0;
    if (!tt_peek_ptr(v, &raw_vec) || !raw_vec) return RPC_S_INVALID_ARG;
    BindingVector *vec = (BindingVector *)raw_vec;
    if (!tt_peek_u32(&vec->Count, &cnt)) return RPC_S_INVALID_ARG;
    if (!tt_poke(v, (BindingVector *)nullptr)) return RPC_S_INVALID_ARG;
    size_t bbytes = 0;
    if (cnt && tt::checked_mul((size_t)cnt, sizeof(void *), &bbytes) && tt_mem_readable(vec->BindingH, bbytes)) {
        for (ULONG i = 0; i < cnt; i++) {
            void *bh = nullptr;
            if (!tt_peek_ptr(&vec->BindingH[i], &bh)) break;
            binding_free_handle(bh);
        }
    }
    tt_heap_free(vec);
    return 0;
}

static LONG register_if(const RPC_INTERFACE_ *spec, const GUID *mgr, void *epv, unsigned flags, void *cb, unsigned max_size = ~0u, std::vector<BYTE> sd = {})
{
    rpc_drain_rundown_assocs();
    RPC_INTERFACE_ sp = {};
    if (!spec || !tt_peek_copy(&sp, spec, sizeof(sp)) || sp.Length != sizeof(sp)) return RPC_S_UNKNOWN_IF;
    GUID type = nil_uuid;
    if (mgr && !tt_peek_copy(&type, mgr, sizeof(type))) return RPC_S_INVALID_ARG;
    auto entry = tt::try_make_shared<Itf>();
    if (!entry) return RPC_S_OUT_OF_MEMORY;
    entry->spec = spec;
    entry->mgr_type = type;
    entry->epv = epv ? epv : sp.DefaultManagerEpv;
    entry->flags = flags;
    entry->callback = cb;
    entry->max_size = max_size;
    entry->calls = tt::try_make_shared<int>(0);
    if (!entry->calls) return RPC_S_OUT_OF_MEMORY;
    entry->sd = std::move(sd);
    tt::SysvScopedWrLock wl(itf_lock);
    if (!itf_init_locked()) return RPC_S_OUT_OF_MEMORY;
    ItfKey key{ sp.InterfaceId.guid, sp.InterfaceId.ver.major };
    auto it = itf_map->find(key);
    if (it != itf_map->end()) {
        auto &bucket = it->second;
        for (const auto &sp : bucket) {
            if (sp->mgr_type == type) {
                /* Windows: the same interface and type again replaces nothing, unless the program asks for
                 * the same manager (then it is a no-op) */
                if (sp->epv == entry->epv) return 0;
                return RPC_S_TYPE_ALREADY_REGISTERED;
            }
        }
        if (!tt::try_vec_grow(bucket, bucket.size() + 1)) return RPC_S_OUT_OF_MEMORY;
        bucket.push_back(std::move(entry));
        return 0;
    }
    std::vector<std::shared_ptr<Itf>> bucket;
    if (!tt::try_vec_grow(bucket, 1)) return RPC_S_OUT_OF_MEMORY;
    bucket.push_back(std::move(entry));
    if (!tt::try_hash_insert_probe(*itf_map)) return RPC_S_OUT_OF_MEMORY;
    itf_map->emplace(key, std::move(bucket));
    return 0;
}
static WINAPI LONG tt_RpcServerRegisterIf(const RPC_INTERFACE_ *s, const GUID *mgr, void *epv) { return register_if(s, mgr, epv, 0, nullptr); }
static WINAPI LONG tt_RpcServerRegisterIfEx(const RPC_INTERFACE_ *s, const GUID *mgr, void *epv, unsigned flags, unsigned, void *cb) { return register_if(s, mgr, epv, flags, cb); }
static WINAPI LONG tt_RpcServerRegisterIf2(const RPC_INTERFACE_ *s, const GUID *mgr, void *epv, unsigned flags, unsigned, unsigned max_size, void *cb) { return register_if(s, mgr, epv, flags, cb, max_size); }
static WINAPI LONG tt_RpcServerRegisterIf3(const RPC_INTERFACE_ *s, const GUID *mgr, void *epv, unsigned flags, unsigned, unsigned max_size, void *cb, void *sd)
{
    std::vector<BYTE> sd_buf;
    if (sd) {
        if (!sd_is_valid_safe(sd) || tt_sd_for_new(sd, TT_OBJ_CUSTOM, tt_alpc::KIND_PORT_CONN, &sd_buf)) {
            tt_set_last_error(1338 /* ERROR_INVALID_SECURITY_DESCR */);
            return RPC_S_INVALID_ARG;
        }
    }
    return register_if(s, mgr, epv, flags, cb, max_size, std::move(sd_buf));
}
static WINAPI LONG tt_RpcServerUnregisterIf(const RPC_INTERFACE_ *spec, const GUID *mgr, unsigned wait)
{
    rpc_drain_rundown_assocs();
    RPC_INTERFACE_ sp = {};
    if (spec && !tt_peek_copy(&sp, spec, sizeof(sp))) return RPC_S_UNKNOWN_IF;
    GUID mgr_copy = nil_uuid;
    if (mgr && !tt_peek_copy(&mgr_copy, mgr, sizeof(mgr_copy))) return RPC_S_INVALID_ARG;
    std::vector<std::shared_ptr<int>> gone;
    bool removed = false;
    {
        tt::SysvScopedWrLock wl(itf_lock);
        if (!itf_map) return !spec ? 1716 /* RPC_S_UNKNOWN_MGR_TYPE */ : RPC_S_UNKNOWN_IF;
        if (wait) {
            size_t max_rm = 0;
            if (spec) {
                auto it = itf_map->find({ sp.InterfaceId.guid, sp.InterfaceId.ver.major });
                if (it != itf_map->end()) max_rm = it->second.size();
            } else {
                for (const auto &kv : *itf_map) max_rm += kv.second.size();
            }
            if (max_rm && !tt::try_vec_grow(gone, max_rm)) return RPC_S_OUT_OF_MEMORY;
        }
        auto remove_from = [&](std::vector<std::shared_ptr<Itf>> &bucket) {
            for (size_t k = bucket.size(); k-- > 0;) {
                const auto &sp_it = bucket[k];
                if (!spec && (sp_it->flags & 1u /* RPC_IF_AUTOLISTEN */)) continue;
                if (mgr && !(sp_it->mgr_type == mgr_copy)) continue;
                if (wait) gone.push_back(sp_it->calls);
                removed = true;
                bucket.erase(bucket.begin() + (ptrdiff_t)k);
            }
        };
        if (spec) {
            auto it = itf_map->find({ sp.InterfaceId.guid, sp.InterfaceId.ver.major });
            if (it != itf_map->end()) {
                remove_from(it->second);
                if (it->second.empty()) itf_map->erase(it);
            }
        } else {
            for (auto it = itf_map->begin(); it != itf_map->end(); ) {
                remove_from(it->second);
                if (it->second.empty()) it = itf_map->erase(it);
                else ++it;
            }
        }
    }
    if (!removed) return !spec ? 1716 /* RPC_S_UNKNOWN_MGR_TYPE */ : RPC_S_UNKNOWN_IF;
    if (wait) {
        tt::UnwindUndo sw_u(nullptr, undo_srv_waiter, /*at_end=*/true);
        tt::SysvScopedLock l(srv_lock);
        __atomic_add_fetch(&srv_waiters, 1, __ATOMIC_SEQ_CST);
        sw_u.held((void *)1);
        for (auto &calls : gone)
            while (__atomic_load_n(calls.get(), __ATOMIC_ACQUIRE) > 0 && !tt_process_only_exiter())
                tt_cond_wait_look(&srv_cond, &srv_lock);
        sw_u.end();
        __atomic_sub_fetch(&srv_waiters, 1, __ATOMIC_ACQ_REL);
    }
    return 0;
}
static WINAPI LONG tt_RpcServerUnregisterIfEx(const RPC_INTERFACE_ *spec, const GUID *mgr, int rundown)
{
    (void)rundown;
    if (!spec) return RPC_S_INVALID_ARG;
    return tt_RpcServerUnregisterIf(spec, mgr, 0);
}

static WINAPI LONG tt_RpcServerListen(unsigned minthreads, unsigned maxcalls, unsigned dontwait)
{
    rpc_drain_rundown_assocs();
    if (!minthreads || !maxcalls || minthreads > maxcalls) return RPC_S_MAX_CALLS_TOO_SMALL_;
    tt::UnwindUndo lw_u(nullptr, undo_listen_waiter, /*at_end=*/true);
    tt::SysvScopedLock l(srv_lock);
    if (!endpoints || endpoints->empty()) return RPC_S_NO_PROTSEQS_REGISTERED;
    /* stopped and nobody waits for the end: it listens again (inferred, RPCS-7); with a waiter that one ends it first */
    if (listening && (!stop_requested || listen_waiters)) return RPC_S_ALREADY_LISTENING;
    listening = true;
    stop_requested = false;
    __atomic_store_n(&g_listen_state, 1u, __ATOMIC_RELEASE);
    if (dontwait) return 0;
    listen_waiters++;
    lw_u.held((void *)(uintptr_t)1u);
    while (!stop_requested && !tt_process_only_exiter()) tt_cond_wait_look(&srv_cond, &srv_lock);
    __atomic_add_fetch(&srv_waiters, 1, __ATOMIC_SEQ_CST);
    lw_u.held((void *)(uintptr_t)3u);
    while (__atomic_load_n(&active_calls, __ATOMIC_ACQUIRE) > 0 && !tt_process_only_exiter())
        tt_cond_wait_look(&srv_cond, &srv_lock);
    lw_u.end();
    __atomic_sub_fetch(&srv_waiters, 1, __ATOMIC_ACQ_REL);
    listen_waiters--;
    listening = false;
    stop_requested = false;
    __atomic_store_n(&g_listen_state, 0u, __ATOMIC_RELEASE);
    pthread_cond_broadcast(&srv_cond);
    return 0;
}
static WINAPI LONG tt_RpcMgmtStopServerListening(void *h)
{
    rpc_drain_rundown_assocs();
    if (h) return binding_acquire(h) ? RPC_S_ACCESS_DENIED : RPC_S_INVALID_BINDING;   /* what a Windows server without RpcMgmtSetAuthorizationFn answers */
    tt::SysvScopedLock l(srv_lock);
    if (!listening) return RPC_S_NOT_LISTENING;
    stop_requested = true;
    __atomic_store_n(&g_listen_state, 0u, __ATOMIC_RELEASE);
    { tt::SysvScopedWrLock wl(itf_lock); }   /* drain any serve_call that read g_listen_state==1 before incrementing active_calls */
    pthread_cond_broadcast(&srv_cond);
    return 0;
}
static WINAPI LONG tt_RpcMgmtWaitServerListen(void)
{
    rpc_drain_rundown_assocs();
    tt::UnwindUndo lw_u(nullptr, undo_listen_waiter, /*at_end=*/true);
    tt::SysvScopedLock l(srv_lock);
    if (!listening) return RPC_S_NOT_LISTENING;
    listen_waiters++;
    lw_u.held((void *)(uintptr_t)1u);
    while (!stop_requested && listening && !tt_process_only_exiter()) tt_cond_wait_look(&srv_cond, &srv_lock);
    __atomic_add_fetch(&srv_waiters, 1, __ATOMIC_SEQ_CST);
    lw_u.held((void *)(uintptr_t)3u);
    while (__atomic_load_n(&active_calls, __ATOMIC_ACQUIRE) > 0 && !tt_process_only_exiter())
        tt_cond_wait_look(&srv_cond, &srv_lock);
    lw_u.end();
    __atomic_sub_fetch(&srv_waiters, 1, __ATOMIC_ACQ_REL);
    listen_waiters--;
    listening = false;
    stop_requested = false;
    __atomic_store_n(&g_listen_state, 0u, __ATOMIC_RELEASE);
    pthread_cond_broadcast(&srv_cond);
    return 0;
}
static WINAPI LONG tt_RpcMgmtIsServerListening(void *h)
{
    rpc_drain_rundown_assocs();
    if (h) {
        BindingRef b = binding_acquire(h);
        if (!b) return RPC_S_INVALID_BINDING;
        if (b->server) return RPC_S_WRONG_KIND_OF_BINDING;
        for (int attempt = 0; attempt < 2; ++attempt) {
            ReqHdr q = {};
            IdleConn ic;
            bool reused = false;
            if (DWORD st = binding_connection(b.p, nullptr, &ic, &q.object, &q.flags, nullptr, &reused)) return (LONG)st;
            q.len = (uint32_t)sizeof q;
            q.type = T_LISTENING;
            RepHdr r;
            if (!write_all(ic.fd, &q, sizeof q) || !read_all(ic.fd, &r, sizeof r) || r.type != T_REPLY || r.len != sizeof r) {
                close(ic.fd);
                if (reused && attempt == 0) { binding_drain_idle(b.p); continue; }
                return RPC_S_SERVER_UNAVAILABLE;
            }
            tt::SysvScopedLock l(b->lock);
            if (tt::try_vec_grow(b->idle, b->idle.size() + 1u)) b->idle.push_back(ic);
            else close(ic.fd);
            return (LONG)r.status;
        }
        return RPC_S_SERVER_UNAVAILABLE;
    }
    return __atomic_load_n(&g_listen_state, __ATOMIC_ACQUIRE) == 1u ? 0 : RPC_S_NOT_LISTENING;
}
static WINAPI LONG tt_RpcMgmtEnableIdleCleanup(void) { rpc_drain_rundown_assocs(); return 0; }

/* ------------------------------------------------------------------ exports: the endpoint mapper */

static LONG ep_register(const RPC_INTERFACE_ *spec, BindingVector *v, bool replace)
{
    if (!v) return RPC_S_NO_BINDINGS;
    ULONG count = 0;
    if (!tt_peek_u32(&v->Count, &count)) return RPC_S_INVALID_ARG;
    if (!count) return 0;
    RPC_INTERFACE_ sp = {};
    if (!spec || !tt_peek_copy(&sp, spec, sizeof(sp))) {
        tt_set_last_error(0);
        return RPC_S_INVALID_ARG;
    }
    size_t bbytes = 0;
    if (sp.Length != sizeof(sp) || !tt::checked_mul((size_t)count, sizeof(void *), &bbytes) || !tt_mem_readable(v->BindingH, bbytes)) {
        tt_set_last_error(0);
        return RPC_S_INVALID_ARG;
    }
    std::string dir = rpc_dir();
    if (dir.empty()) return RPC_S_CANT_CREATE_ENDPOINT;
    (void)replace;
    for (ULONG i = 0; i < count; i++) {
        void *bh = nullptr;
        if (!tt_peek_ptr(&v->BindingH[i], &bh)) return RPC_S_INVALID_ARG;
        BindingRef b = binding_acquire(bh);
        if (!b) return RPC_S_INVALID_BINDING;
        std::string protseq, endpoint;
        {
            tt::SysvScopedLock l(b->lock);
            if (!rpc_try_str_assign(protseq, b->protseq) || !rpc_try_str_assign(endpoint, b->endpoint))
                return RPC_S_OUT_OF_MEMORY;
        }
        DWORD st;
        Protseq ps = protseq_of(protseq, &st);
        if (ps == PS_NONE) return (LONG)st;
        std::string path = dir + "/" + ep_prefix(sp.InterfaceId.guid, sp.InterfaceId.ver.major, ps) + std::to_string(getpid());
        if (!tt_write_file_atomic(path.c_str(), endpoint.data(), endpoint.size(), 0600, false))
            return RPC_S_CANT_CREATE_ENDPOINT;
    }
    return 0;
}
static WINAPI LONG tt_RpcEpRegisterA(const RPC_INTERFACE_ *s, BindingVector *v, void *, const char *) { return ep_register(s, v, true); }
static WINAPI LONG tt_RpcEpRegisterW(const RPC_INTERFACE_ *s, BindingVector *v, void *, const WCHAR *) { return ep_register(s, v, true); }
static WINAPI LONG tt_RpcEpRegisterNoReplaceA(const RPC_INTERFACE_ *s, BindingVector *v, void *, const char *) { return ep_register(s, v, false); }
static WINAPI LONG tt_RpcEpRegisterNoReplaceW(const RPC_INTERFACE_ *s, BindingVector *v, void *, const WCHAR *) { return ep_register(s, v, false); }
static WINAPI LONG tt_RpcEpUnregister(const RPC_INTERFACE_ *spec, BindingVector *v, void *)
{
    if (!v) return RPC_S_NO_BINDINGS;
    ULONG count = 0;
    if (!tt_peek_u32(&v->Count, &count)) return RPC_S_INVALID_ARG;
    if (!count) { tt_set_last_error(0); return 0; }
    RPC_INTERFACE_ sp = {};
    if (!spec || !tt_peek_copy(&sp, spec, sizeof(sp))) return RPC_S_INVALID_ARG;
    size_t bbytes = 0;
    if (sp.Length != sizeof(sp) || !tt::checked_mul((size_t)count, sizeof(void *), &bbytes) || !tt_mem_readable(v->BindingH, bbytes))
        return RPC_S_INVALID_ARG;
    std::string dir = rpc_dir();
    bool any = false;
    for (ULONG i = 0; i < count; i++) {
        void *bh = nullptr;
        if (!tt_peek_ptr(&v->BindingH[i], &bh)) return RPC_S_INVALID_ARG;
        BindingRef b = binding_acquire(bh);
        if (!b) return RPC_S_INVALID_BINDING;
        std::string protseq;
        {
            tt::SysvScopedLock l(b->lock);
            if (!rpc_try_str_assign(protseq, b->protseq)) return RPC_S_OUT_OF_MEMORY;
        }
        DWORD st;
        Protseq ps = protseq_of(protseq, &st);
        if (ps == PS_NONE) continue;
        std::string path = dir + "/" + ep_prefix(sp.InterfaceId.guid, sp.InterfaceId.ver.major, ps) + std::to_string(getpid());
        if (!unlink(path.c_str())) any = true;
    }
    return any ? 0 : (LONG)EPT_S_NOT_REGISTERED;
}

/* ------------------------------------------------------------------ exports: calls in progress */

/* ref pins a handle's server binding (and so its call) for the caller's scope */
static ServerCall *call_of(void *h, BindingRef &ref)
{
    if (!h) return current_server_call();
    ref = binding_acquire(h);
    return ref && ref->server ? ref->call : nullptr;
}
/* the client is this user (the transport's peer check): the thread gets an impersonation token of the process's,
 * as ImpersonateNamedPipeClient gives (bug, review 153 M5: only a flag, OpenThreadToken found no token) */
static WINAPI LONG tt_RpcImpersonateClient(void *h)
{
    BindingRef ref;
    ServerCall *c = call_of(h, ref);
    if (!c) return h ? RPC_S_INVALID_BINDING : RPC_S_NO_CALL_ACTIVE;
    if (!c->client_tok) return RPC_S_NO_CONTEXT_AVAILABLE;
    if (c->client_imp_level == 0) return RPC_S_ACCESS_DENIED;
    if (!tt_sec_impersonate_token(c->client_tok)) return RPC_S_INTERNAL_ERROR;
    c->impersonating = true;
    if (c == t_call.get()) t_call_impersonating.set(true);
    return 0;
}
LONG tt_rpc_sctx_lock(void *binding, void *user_ctx, bool exclusive)
{
    if (!user_ctx) return RPC_S_INVALID_ARG;
    BindingRef ref;
    ServerCall *c = call_of(binding, ref);
    if (!c) return binding ? RPC_S_INVALID_BINDING : RPC_S_NO_CALL_ACTIVE;
    uint64_t self = tt_fiber_id();
    SCtx *del_sctx = nullptr;
    LONG rc = 0;
    {
        tt::UnwindUndo wait_u(nullptr, undo_sctx_lock_wait, /*at_end=*/true);
        tt::SysvScopedLock l(srv_lock);
        SCtx *s = nullptr;
        for (size_t i = 0; i < c->ctxs.size(); i++) {
            if (!c->ctxs[i].released && c->ctxs[i].s->h.userContext == user_ctx) { s = c->ctxs[i].s; break; }
        }
        if (!s) return RPC_X_SS_CONTEXT_MISMATCH;
        if (exclusive) {
            std::vector<size_t> idxs;
            if (!tt::try_vec_grow(idxs, c->ctxs.size())) return RPC_S_OUT_OF_MEMORY;
            for (size_t i = 0; i < c->ctxs.size(); i++)
                if (!c->ctxs[i].released && c->ctxs[i].s == s && c->ctxs[i].hold == HOLD_SHARED) idxs.push_back(i);
            if (idxs.empty()) return 0;   /* already exclusive or HOLD_NONE */
            for (size_t idx : idxs) {
                c->ctxs[idx].hold = HOLD_NONE;
                if (s->shared > 0) --s->shared;
            }
            if (s->shared == 0 && sctx_waiters > 0) pthread_cond_broadcast(&srv_cond);
            s->users++;   /* pin s across unlocked cond_wait against sctx_release_call freeing it */
            sctx_waiters++;
            wait_u.held(s);
            while ((s->shared > 0 || (s->excl > 0 && s->owner != self)) && !tt_process_only_exiter())
                tt_cond_wait_look(&srv_cond, &srv_lock);
            wait_u.end();
            sctx_waiters--;
            if (tt_process_only_exiter()) {
                rc = 1818 /* RPC_S_CALL_CANCELLED */;
            } else {
                bool upgraded = false;
                for (size_t idx : idxs) {
                    if (idx < c->ctxs.size() && !c->ctxs[idx].released && c->ctxs[idx].s == s) {
                        c->ctxs[idx].hold = HOLD_EXCL;
                        s->excl++;
                        upgraded = true;
                    }
                }
                if (upgraded && s->excl > 0) s->owner = self;
                else if (!upgraded) rc = RPC_X_SS_CONTEXT_MISMATCH;
            }
            if (sctx_drop_hold_locked(s, HOLD_NONE)) del_sctx = s;
        } else {
            bool any = false;
            for (size_t i = 0; i < c->ctxs.size(); i++) {
                if (!c->ctxs[i].released && c->ctxs[i].s == s && c->ctxs[i].hold == HOLD_EXCL) {
                    if (s->excl > 0) --s->excl;
                    s->shared++;
                    c->ctxs[i].hold = HOLD_SHARED;
                    any = true;
                }
            }
            if (any && sctx_waiters > 0) pthread_cond_broadcast(&srv_cond);
        }
    }
    if (del_sctx) delete del_sctx;
    return rc;
}
static WINAPI LONG tt_RpcRevertToSelfEx(void *h)
{
    BindingRef ref;
    ServerCall *c = call_of(h, ref);
    if (!c) return h ? RPC_S_INVALID_BINDING : RPC_S_NO_CALL_ACTIVE;
    if (c->impersonating) revert_thread();
    c->impersonating = false;
    if (c == t_call.get()) t_call_impersonating.set(false);
    return 0;
}
static WINAPI LONG tt_RpcRevertToSelf(void) { return tt_RpcRevertToSelfEx(nullptr); }
static WINAPI LONG tt_I_RpcBindingInqLocalClientPID(void *h, ULONG *pid)
{
    if (!pid || !tt_mem_writable(pid, sizeof(*pid))) return RPC_S_INVALID_ARG;
    BindingRef ref;
    ServerCall *c = call_of(h, ref);
    if (!c) return h ? RPC_S_INVALID_BINDING : RPC_S_NO_CALL_ACTIVE;
    if (!ieq_lit(c->binding.protseq, "ncalrpc")) return RPC_S_INVALID_BINDING;
    if (!tt_poke(pid, (ULONG)tt_win_id(c->client_pid))) return RPC_S_INVALID_ARG;
    return 0;
}
/* this user's account name, DOMAIN\user: every client's (one user) and the server's principal */
const WCHAR *tt_rpc_account_name(void)
{
    static std::atomic<const WCHAR *> cached{ nullptr };
    if (const WCHAR *p = cached.load(std::memory_order_acquire)) return p;
    std::string s = tt_fp::computer_name();
    s.push_back('\\');
    if (const char *u = tt_user_name()) s.append(u);
    int n = tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0);
    if (n <= 0) return nullptr;
    WCHAR *buf = (WCHAR *)tt_heap_alloc((size_t)n * sizeof(WCHAR), false);
    if (!buf) return nullptr;
    if (tt_utf8_to_utf16(s.c_str(), -1, buf, n) <= 0) { tt_heap_free(buf); return nullptr; }
    const WCHAR *exp = nullptr;
    if (!cached.compare_exchange_strong(exp, buf, std::memory_order_acq_rel, std::memory_order_acquire)) {
        tt_heap_free(buf);
        return exp;
    }
    return buf;
}
static WINAPI LONG tt_RpcBindingInqAuthClientW(void *h, void **privs, WCHAR **princ, ULONG *level, ULONG *svc, ULONG *authz)
{
    if ((privs && !tt_mem_writable(privs, sizeof(*privs))) || (princ && !tt_mem_writable(princ, sizeof(*princ))) ||
        (level && !tt_mem_writable(level, sizeof(*level))) || (svc && !tt_mem_writable(svc, sizeof(*svc))) ||
        (authz && !tt_mem_writable(authz, sizeof(*authz))))
        return RPC_S_INVALID_ARG;
    BindingRef ref;
    ServerCall *c = call_of(h, ref);
    if (!c) return h ? RPC_S_INVALID_BINDING : RPC_S_NO_CALL_ACTIVE;
    bool lrpc = c->binding.protseq == PROTSEQ_NAME[PS_LRPC];   /* LRPC always knows its client */
    if (!lrpc && !c->auth) return RPC_S_BINDING_HAS_NO_AUTH;
    const WCHAR *acct = tt_rpc_account_name();
    if (!acct) return RPC_S_OUT_OF_MEMORY;
    WCHAR *pw = nullptr;
    if (princ && !lrpc) {
        pw = dup_w(from_w(acct));
        if (!pw) return RPC_S_OUT_OF_MEMORY;
    }
    ULONG lv = lrpc ? 6u /* RPC_C_AUTHN_LEVEL_PKT_PRIVACY */ : (c->auth & 0xFFu);
    ULONG sv = lrpc ? 10u /* RPC_C_AUTHN_WINNT */ : (c->auth >> 8);
    ULONG az = 0;
    if ((privs && !tt_poke(privs, (void *)acct)) ||
        (level && !tt_poke(level, lv)) ||
        (svc && !tt_poke(svc, sv)) ||
        (authz && !tt_poke(authz, az)) ||
        (princ && !tt_poke(princ, pw))) {
        if (pw) tt_heap_free(pw);
        return RPC_S_INVALID_ARG;
    }
    return 0;
}
static WINAPI LONG tt_RpcBindingInqAuthClientA(void *h, void **privs, char **princ, ULONG *level, ULONG *svc, ULONG *authz)
{
    if (princ && !tt_mem_writable(princ, sizeof(*princ))) return RPC_S_INVALID_ARG;
    WCHAR *w = nullptr;
    LONG st = tt_RpcBindingInqAuthClientW(h, privs, princ ? &w : nullptr, level, svc, authz);
    if (!st && princ) {
        char *pa = nullptr;
        if (w) {
            pa = dup_a(from_w(w));
            tt_heap_free(w);
            if (!pa) return RPC_S_OUT_OF_MEMORY;
        }
        if (!tt_poke(princ, pa)) {
            if (pa) tt_heap_free(pa);
            return RPC_S_INVALID_ARG;
        }
    }
    return st;
}
/* RpcExceptionFilter: shared with I_RpcExceptionFilter (src/rpcrt4.cpp) */
static WINAPI int tt_RpcExceptionFilter(DWORD code) { return tt_rpc_exception_filter(code); }
static WINAPI void tt_RpcSsDestroyClientContext(void **ctx)
{
    rpc_drain_rundown_assocs();
    if (!ctx || !tt_mem_writable(ctx, sizeof(void *))) return;
    void *c = nullptr;
    if (!tt_peek_ptr(ctx, &c) || !tt_poke(ctx, (void *)nullptr)) return;
    cctx_destroy(c);
}
static WINAPI LONG tt_RpcSmDestroyClientContext(void **ctx)
{
    rpc_drain_rundown_assocs();
    if (!ctx || !tt_mem_writable(ctx, sizeof(void *))) return (LONG)0xC0000005u; /* STATUS_ACCESS_VIOLATION (Win11 SEH-caught return) */
    void *c = nullptr;
    if (!tt_peek_ptr(ctx, &c)) return (LONG)0xC0000005u;
    if (!cctx_destroy(c)) return RPC_X_SS_CONTEXT_MISMATCH;
    if (!tt_poke(ctx, (void *)nullptr)) return (LONG)0xC0000005u;
    return 0;
}
static WINAPI void *tt_NDRCContextBinding(void *ctx)
{
    void *b = tt_rpc_cctx_binding(ctx);
    if (!b) tt_RaiseException(RPC_X_SS_CONTEXT_MISMATCH, 0, 0, nullptr);
    return b;
}
/* I_RpcGetBuffer / I_RpcFreeBuffer: the buffers of /Os stubs (NdrGetBuffer, NdrStubGetBuffer) */
static WINAPI LONG tt_I_RpcGetBuffer(RPC_MESSAGE_ *msg)
{
    rpc_drain_rundown_assocs();
    if (!msg || !tt_mem_writable(msg, sizeof(*msg))) return RPC_S_INVALID_ARG;
    void *handle = nullptr;
    ULONG buf_len = 0;
    if (!tt_peek_ptr(&msg->Handle, &handle) || !tt_peek_u32(&msg->BufferLength, &buf_len))
        return RPC_S_INVALID_ARG;
    if (!binding_acquire(handle)) return RPC_S_INVALID_BINDING;
    if (buf_len > 0x7FFFFFF0u) return RPC_S_OUT_OF_MEMORY;
    void *buf = tt_heap_alloc((size_t)buf_len + 8u, true);
    if (!buf) return RPC_S_OUT_OF_MEMORY;
    if (!rpc_buf_track(buf)) { tt_heap_free(buf); return RPC_S_OUT_OF_MEMORY; }
    if (!tt_poke(&msg->Buffer, buf)) { rpc_buf_free(buf); return RPC_S_INVALID_ARG; }
    return 0;
}
static WINAPI LONG tt_I_RpcFreeBuffer(RPC_MESSAGE_ *msg)
{
    rpc_drain_rundown_assocs();
    if (!msg || !tt_mem_readable(msg, sizeof(*msg))) return RPC_S_INVALID_ARG;
    void *buf = nullptr;
    if (!tt_peek_ptr(&msg->Buffer, &buf)) return RPC_S_INVALID_ARG;
    /* Track live RPC buffers so repeated/mixed frees never double-free while keeping msg->Buffer non-NULL (Windows parity) */
    if (buf) rpc_buf_free(buf);
    return 0;
}

/* ---- internal hooks for src/rpcrt4_ext.cpp ---- */
namespace ndr {
void *rpc_alloc_buf(size_t len)
{
    void *p = tt_heap_alloc(len, true);
    if (p && !rpc_buf_track(p)) { tt_heap_free(p); return nullptr; }
    return p;
}
void rpc_free_buf(void *p) { rpc_buf_free(p); }
}
LONG tt_rpc_binding_inq_auth(void *h, tt_rpc_auth_snapshot *out)
{
    if (!out) return RPC_S_INVALID_ARG;
    BindingRef b = binding_acquire(h);
    if (!b) return RPC_S_INVALID_BINDING;
    tt::SysvScopedLock l(b->lock);
    if (!b->has_auth) return RPC_S_BINDING_HAS_NO_AUTH;
    memset(out, 0, sizeof *out);
    out->has_auth = true;
    snprintf(out->princ, sizeof out->princ, "%s", b->auth_princ.c_str());
    out->level = b->auth_level;
    out->svc = b->auth_svc;
    out->identity = b->auth_identity;
    out->authz = b->authz_svc;
    out->qos_ver = b->qos_ver;
    out->qos_caps = b->qos_caps;
    out->qos_tracking = b->qos_tracking;
    out->qos_impersonation = b->qos_impersonation;
    return 0;
}
LONG tt_rpc_binding_transport_type(void *h, unsigned int *type)
{
    if (!h) return RPC_S_NO_CALL_ACTIVE;
    if (!type || !tt_mem_writable(type, sizeof(*type))) return RPC_S_INVALID_ARG;
    BindingRef b = binding_acquire(h);
    if (!b) return RPC_S_INVALID_BINDING;
    unsigned int t;
    {
        tt::SysvScopedLock l(b->lock);
        if (ieq_lit(b->protseq, "ncalrpc")) t = 4;       /* TRANSPORT_TYPE_LPC */
        else if (ieq_lit(b->protseq, "ncacn_np")) t = 1; /* TRANSPORT_TYPE_CN */
        else if (ieq_lit(b->protseq, "ncacn_http")) t = 3;
        else if (iprefix_lit(b->protseq, "ncadg")) t = 2; /* TRANSPORT_TYPE_DG */
        else t = 1;
    }
    if (!tt_poke(type, t)) return RPC_S_INVALID_ARG;
    return 0;
}
LONG tt_rpc_binding_server_from_client(void *client_h, void **server_out)
{
    if (!server_out || !tt_mem_writable(server_out, sizeof(*server_out)) || !tt_poke(server_out, (void *)nullptr))
        return RPC_S_INVALID_ARG;
    BindingRef ref = binding_acquire(client_h);
    ServerCall *cur_call = client_h ? nullptr : current_server_call();
    Binding *b = client_h ? ref.p : (cur_call ? &cur_call->binding : nullptr);
    if (!b) return client_h ? RPC_S_INVALID_BINDING : RPC_S_NO_CALL_ACTIVE;
    Binding *c = new (std::nothrow) Binding;
    if (!c) return RPC_S_OUT_OF_MEMORY;
    {
        tt::SysvScopedLock l(b->lock);
        if (!rpc_try_str_assign(c->protseq, b->protseq) || !rpc_try_str_assign(c->addr, b->addr)) {
            delete c;
            return RPC_S_OUT_OF_MEMORY;
        }
        c->object = b->object;
        c->server = false;
    }
    if (c->protseq.empty()) c->protseq = "ncalrpc";
    if (c->addr.empty()) c->addr = "127.0.0.1";
    fill_random(&c->assoc, sizeof c->assoc);
    void *h = binding_publish(c);
    if (!h) { delete c; return RPC_S_OUT_OF_MEMORY; }
    if (!tt_poke(server_out, h)) { binding_free_handle(h); return RPC_S_INVALID_ARG; }
    return 0;
}
void *tt_rpc_current_call_handle(void)
{
    ServerCall *call = current_server_call();
    return call ? (void *)&call->binding : nullptr;
}
LONG tt_rpc_server_inq_if_ids(void **vec_out)
{
    if (!vec_out || !tt_mem_writable(vec_out, sizeof(*vec_out)) || !tt_poke(vec_out, (void *)nullptr))
        return RPC_S_INVALID_ARG;
    struct RPC_IF_ID_ { GUID Uuid; USHORT VersMajor, VersMinor; };
    struct RPC_IF_ID_VECTOR_ { ULONG Count; RPC_IF_ID_ *IfId[1]; };
    std::vector<RPC_IF_ID_> snap;
    {
        tt::SysvScopedRdLock rl(itf_lock);
        size_t n = 0;
        if (itf_map) for (const auto &kv : *itf_map) n += kv.second.size();
        size_t snap_bytes = 0;
        if (!tt::checked_mul(n, sizeof(RPC_IF_ID_), &snap_bytes)) return RPC_S_OUT_OF_MEMORY;
        if (snap_bytes && !tt::try_alloc_probe(snap_bytes)) return RPC_S_OUT_OF_MEMORY;
        snap.reserve(n);
        if (itf_map) {
            for (const auto &kv : *itf_map) {
                for (const auto &sp : kv.second) {
                    snap.push_back({ sp->spec->InterfaceId.guid,
                                     sp->spec->InterfaceId.ver.major,
                                     sp->spec->InterfaceId.ver.minor });
                }
            }
        }
    }
    size_t n = snap.size();
    size_t ptr_slots = n ? n : 1;
    size_t hdr = offsetof(RPC_IF_ID_VECTOR_, IfId) + ptr_slots * sizeof(RPC_IF_ID_ *);
    hdr = (hdr + alignof(RPC_IF_ID_) - 1) & ~(alignof(RPC_IF_ID_) - 1);
    size_t total = hdr + n * sizeof(RPC_IF_ID_);
    RPC_IF_ID_VECTOR_ *v = (RPC_IF_ID_VECTOR_ *)tt_heap_alloc(total, true);
    if (!v) return RPC_S_OUT_OF_MEMORY;
    v->Count = (ULONG)n;
    RPC_IF_ID_ *ids = (RPC_IF_ID_ *)((char *)v + hdr);
    for (size_t i = 0; i < n; i++) {
        ids[i] = snap[i];
        v->IfId[i] = &ids[i];
    }
    if (!tt_poke(vec_out, (void *)v)) { tt_heap_free(v); return RPC_S_INVALID_ARG; }
    return 0;
}
LONG tt_rpc_server_is_valid_binding(void *h)
{
    return binding_acquire(h) ? 0 : RPC_S_INVALID_BINDING;
}

TT_EXPORTS("rpcrt4", rpcrt4_rt,
    TT_X(RpcStringBindingComposeA), TT_X(RpcStringBindingComposeW), TT_X(RpcStringBindingParseA), TT_X(RpcStringBindingParseW),
    TT_X(RpcBindingFromStringBindingA), TT_X(RpcBindingFromStringBindingW), TT_X(RpcBindingToStringBindingA), TT_X(RpcBindingToStringBindingW),
    TT_X(RpcBindingFree), TT_X(RpcBindingCopy), TT_X(RpcBindingReset), TT_X(RpcBindingSetObject), TT_X(RpcBindingInqObject),
    TT_X(RpcBindingSetAuthInfoA), TT_X(RpcBindingSetAuthInfoW), TT_X(RpcBindingSetAuthInfoExA), TT_X(RpcBindingSetAuthInfoExW),
    TT_X(RpcBindingSetOption), TT_X(RpcMgmtSetComTimeout), TT_X(RpcEpResolveBinding),
    TT_X(RpcServerUseProtseqEpA), TT_X(RpcServerUseProtseqEpW), TT_X(RpcServerUseProtseqA), TT_X(RpcServerUseProtseqW),
    TT_X(RpcServerInqBindings), TT_X(RpcBindingVectorFree), TT_X(RpcServerRegisterIf), TT_X(RpcServerRegisterIfEx),
    TT_X(RpcServerRegisterIf2), TT_X(RpcServerRegisterIf3), TT_X(RpcServerUnregisterIf), TT_X(RpcServerUnregisterIfEx),
    TT_X(RpcServerListen), TT_X(RpcMgmtStopServerListening), TT_X(RpcMgmtWaitServerListen), TT_X(RpcMgmtIsServerListening),
    TT_X(RpcMgmtEnableIdleCleanup), TT_X(RpcEpRegisterA), TT_X(RpcEpRegisterW), TT_X(RpcEpRegisterNoReplaceA),
    TT_X(RpcEpRegisterNoReplaceW), TT_X(RpcEpUnregister), TT_X(RpcImpersonateClient), TT_X(RpcRevertToSelf), TT_X(RpcRevertToSelfEx),
    TT_X(I_RpcBindingInqLocalClientPID), TT_X(RpcBindingInqAuthClientA), TT_X(RpcBindingInqAuthClientW), TT_X(RpcExceptionFilter),
    TT_X(RpcSsDestroyClientContext), TT_X(RpcSmDestroyClientContext), TT_X(NDRCContextBinding), TT_X(I_RpcGetBuffer), TT_X(I_RpcFreeBuffer))
