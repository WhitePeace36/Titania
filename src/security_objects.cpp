/* security_objects.cpp: the security of files and directories, kernel objects and registry keys (split from security.cpp) */
#include "security_internal.h"
#include "util/k32_alloc.h"
#include "custom_kinds.h"
#include "console_session.h"
#include "util/base64.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/handle_rights.h"
#include "ktm_internal.h"
#include "util/sa_copy.h"
#include "util/sd_tail.h"
#include "proclist.h"
#include "util/token_serial.h"
#include "util/named_object.h"
#include "util/try_alloc.h"
#include "util/lru_map.h"
#include "util/readlink_str.h"
#include "util/keep_errno.h"
#include "util/sysv_lock.h"
#include <fcntl.h>
#include <limits.h>
#include <new>
#include <unordered_set>

/* ---- out-of-line tt_sd_tail_lock (shared across security_objects/spawn/proclist/pipe/rpc_rt/shobj) */
struct alignas(64) tt_sd_tail_stripe {
    pthread_rwlock_t rw = PTHREAD_RWLOCK_INITIALIZER;
    pthread_mutex_t rd_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    uint64_t next_gen = 0;
    struct rd_entry {
        int fd;
        off_t at;
        uint64_t gen;
        uint32_t refs;
        uint32_t waiters;
        bool acquiring;
        bool ok;
    };
    std::vector<rd_entry> readers;
};
static_assert(alignof(tt_sd_tail_stripe) >= 64 && (sizeof(tt_sd_tail_stripe) % 64) == 0);
static tt_sd_tail_stripe tt_sd_tail_stripes[64];

static tt_sd_tail_stripe &tt_sd_tail_stripe_for(int fd, off_t at)
{
    uint64_t h = ((uint64_t)(uint32_t)fd * 0x9e3779b97f4a7c15ULL) ^ ((uint64_t)at * 0xbf58476d1ce4e5b9ULL);
    return tt_sd_tail_stripes[(size_t)((h ^ (h >> 32)) & 63u)];
}

static size_t tt_sd_tail_find_gen(const std::vector<tt_sd_tail_stripe::rd_entry> &v, uint64_t g)
{
    for (size_t i = 0; i < v.size(); i++) if (v[i].gen == g) return i;
    return ~(size_t)0;
}

bool tt_sd_tail_lock::set(int cmd, short type)
{
    struct flock fl = {};
    fl.l_type = type; fl.l_whence = SEEK_SET; fl.l_start = at; fl.l_len = 1;
    int r;
    do r = fcntl(fd, cmd, &fl); while (r < 0 && errno == EINTR);
    return r == 0;
}

bool tt_sd_tail_lock::set_blocking(short type)
{
    tt_nosuspend_enter();
    tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_promote_nested_suspend();
    bool r = set(F_OFD_SETLKW, type);
    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    tt_nosuspend_leave();
    return r;
}

tt_sd_tail_lock::tt_sd_tail_lock(int f, off_t a, short type)
    : st(&tt_sd_tail_stripe_for(f, a)), fd(f), at(a), rd_gen(0), is_wr(type == F_WRLCK), ok(false)
{
    if (is_wr) {
        tt::tt_rwlock_wrlock_sysv(&st->rw);
        ok = set_blocking(F_WRLCK);
        return;
    }
    tt::tt_rwlock_rdlock_sysv(&st->rw);
    bool acquire = false;
    {
        tt::SysvScopedLock l(st->rd_mu);
        size_t idx = ~(size_t)0;
        for (size_t i = 0; i < st->readers.size(); i++) {
            const auto &e = st->readers[i];
            if (e.fd == fd && e.at == at && (e.acquiring || e.ok)) { idx = i; break; }
        }
        if (idx != ~(size_t)0) {
            auto &e = st->readers[idx];
            e.refs++;
            rd_gen = e.gen;
            while (idx < st->readers.size() && st->readers[idx].acquiring) {
                st->readers[idx].waiters++;
                tt_nosuspend_enter();
                tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_promote_nested_suspend();
                pthread_cond_wait(&st->cv, &st->rd_mu);
                __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
                tt_nosuspend_leave();
                idx = tt_sd_tail_find_gen(st->readers, rd_gen);
                if (idx == ~(size_t)0) break;
                st->readers[idx].waiters--;
            }
            if (idx != ~(size_t)0) {
                ok = st->readers[idx].ok;
                if (!ok) {
                    if (--st->readers[idx].refs == 0) st->readers.erase(st->readers.begin() + (ptrdiff_t)idx);
                    rd_gen = 0;
                }
            }
        } else {
            if (!tt::try_vec_grow(st->readers, st->readers.size() + 1)) {
                ok = false;
            } else {
                if (!++st->next_gen) ++st->next_gen;
                rd_gen = st->next_gen;
                st->readers.push_back({ fd, at, rd_gen, 1u, 0u, true, false });
                acquire = true;
            }
        }
    }
    if (acquire) {
        bool got = set_blocking(F_RDLCK);
        tt::SysvScopedLock l(st->rd_mu);
        size_t idx = tt_sd_tail_find_gen(st->readers, rd_gen);
        if (idx != ~(size_t)0) {
            st->readers[idx].acquiring = false;
            st->readers[idx].ok = got;
            if (st->readers[idx].waiters) pthread_cond_broadcast(&st->cv);
            if (!got) {
                if (--st->readers[idx].refs == 0) st->readers.erase(st->readers.begin() + (ptrdiff_t)idx);
                rd_gen = 0;
            }
        }
        ok = got;
    }
}

tt_sd_tail_lock::~tt_sd_tail_lock()
{
    if (is_wr) {
        if (ok) set(F_OFD_SETLK, F_UNLCK);
    } else if (ok && rd_gen) {
        tt::SysvScopedLock l(st->rd_mu);
        size_t idx = tt_sd_tail_find_gen(st->readers, rd_gen);
        if (idx != ~(size_t)0 && --st->readers[idx].refs == 0) {
            st->readers.erase(st->readers.begin() + (ptrdiff_t)idx);
            set(F_OFD_SETLK, F_UNLCK);
        }
    }
    tt::tt_rwlock_unlock_sysv(&st->rw);
}

/* ---- files and directories */
static std::string parent_dir(const std::string &p)
{
    size_t s = p.find_last_of('/');
    if (s == std::string::npos || p == "/") return "";
    return s ? p.substr(0, s) : "/";
}
/* the root of a drive: where the profile-like default sits (bug: the walk went on through the
 * prefix and $HOME to "/", so a user.wine.sd on a host directory changed every file of the drive).
 * C: is <prefix>/drive_c, other drives <prefix>/dosdevices/x:, Z: and paths outside "/". */
static bool drive_root(const std::string &p)
{
    static char *real_prefix;   /* the prefix with its symlinks resolved, for paths read back from /proc */
    if (!__atomic_load_n(&real_prefix, __ATOMIC_ACQUIRE)) {
        char *r = realpath(tt_prefix, NULL);
        if (!r) r = strdup(tt_prefix);
        char *exp = NULL;
        if (!__atomic_compare_exchange_n(&real_prefix, &exp, r, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) free(r);
    }
    if (p == "/") return true;
    for (const char *pre : { (const char *)tt_prefix, (const char *)real_prefix }) {
        size_t l = strlen(pre);
        if (p.compare(0, l, pre) || (p.size() > l && p[l] != '/')) continue;
        const char *rest = p.c_str() + l;
        if (!*rest || !strcmp(rest, "/drive_c")) return true;
        if (!strncmp(rest, "/dosdevices/", 12) && rest[12] && rest[13] == ':' && !rest[14]) return true;
    }
    return false;
}
/* directories' DACLs as their children see them, cached: a GetFileSecurity deep down reads its own
 * xattr and finds the rest here. An entry holds while this process stored no descriptor since
 * (sd_gen) and for one second (another process's change shows after that), and for that very directory
 * (bug: one deleted and made again, or renamed to the path, had the DACL of its predecessor). */
struct dir_id {
    uint64_t dev = 0, ino = 0; int64_t born_s = 0; uint32_t born_ns = 0;
    bool operator==(const dir_id &) const = default;
};
static dir_id dir_identity(const char *path)
{
    struct statx x;
    if (statx(AT_FDCWD, path, 0, STATX_INO | STATX_BTIME, &x)) return {};
    return { (uint64_t)x.stx_dev_major << 32 | x.stx_dev_minor, x.stx_ino, x.stx_btime.tv_sec, x.stx_btime.tv_nsec };
}
static constexpr size_t DIR_CACHE_MAX = 2048;
struct dir_cache_val { eff_dacl d; uint64_t gen; uint64_t when; dir_id id; };
static pthread_mutex_t dir_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static tt::LruMap<std::string, dir_cache_val> *dir_cache;
static uint64_t now_ms(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC_COARSE, &ts); return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000; }
static bool dir_cache_get(const std::string &p, const dir_id &id, eff_dacl &out)
{
    uint64_t g = __atomic_load_n(&sd_gen, __ATOMIC_ACQUIRE), t = now_ms();
    tt::SysvScopedLock l(dir_cache_lock);
    if (!dir_cache) return false;
    dir_cache_val *e = dir_cache->find(p);
    if (!e || e->gen != g || t - e->when > 1000 || !(e->id == id)) return false;
    if (!tt::try_vec_grow(out.acl, e->d.acl.size())) return false;
    out.null = e->d.null;
    out.acl.assign(e->d.acl.begin(), e->d.acl.end());
    out.ctrl = e->d.ctrl;
    return true;
}
static void dir_cache_put(const std::string &p, const dir_id &id, const eff_dacl &d, uint64_t g)
{
    eff_dacl copy;
    copy.null = d.null;
    copy.ctrl = d.ctrl;
    if (!tt::try_vec_grow(copy.acl, d.acl.size())) return;
    copy.acl.assign(d.acl.begin(), d.acl.end());
    uint64_t t = now_ms();
    tt::SysvScopedLock l(dir_cache_lock);
    if (!dir_cache) {
        dir_cache = new (std::nothrow) tt::LruMap<std::string, dir_cache_val>();
        if (!dir_cache) return;
    }
    dir_cache->try_put(p, dir_cache_val{ std::move(copy), g, t, id }, DIR_CACHE_MAX, p.size() + 1u);
}
struct dev_ino_key {
    uint64_t dev, ino;
    bool operator==(const dev_ino_key &) const = default;
};
struct dev_ino_hash {
    size_t operator()(const dev_ino_key &k) const noexcept {
        uint64_t h = k.dev * 0x9E3779B97F4A7C15ULL ^ (k.ino + 0x9E3779B97F4A7C15ULL);
        return (size_t)(h ^ (h >> 32));
    }
};
/* a directory's DACL as its children see it: iterative ancestor walk with (dev, ino) cycle guard */
static eff_dacl dir_dacl(const std::string &start_path)
{
    struct dir_step {
        std::string path;
        dir_id id;
        uint64_t gen;
        stored_t st;
    };
    std::vector<dir_step> chain;
    std::unordered_set<dev_ino_key, dev_ino_hash> seen;
    eff_dacl base;
    bool has_base = true;
    std::string cur = start_path;
    for (;;) {
        dir_id id = dir_identity(cur.c_str());
        if (dir_cache_get(cur, id, base)) break;
        if (id.ino != 0) {
            dev_ino_key key{ id.dev, id.ino };
            if (seen.count(key) || !tt::try_hash_insert_probe(seen, 1u)) {
                base = profile_root();
                break;
            }
            seen.insert(key);
        }
        uint64_t g = __atomic_load_n(&sd_gen, __ATOMIC_ACQUIRE);
        stored_t st = stored_sd(-1, cur.c_str());
        const BYTE *dacl = nullptr; bool present = false; WORD ctrl = 0;
        sd_view v;
        if (!st.sd.empty() && view_sd((const SD_ *)st.sd.data(), st.sd.size(), v)) { ctrl = v.ctrl; present = ctrl & 4; dacl = v.part[3]; }
        bool final_dacl = dacl_final(dacl, present, ctrl, st.dyn);
        if (!tt::try_vec_grow(chain, chain.size() + 1u)) {
            base = profile_root();
            break;
        }
        chain.push_back({ cur, id, g, std::move(st) });
        if (final_dacl) { has_base = false; break; }
        std::string up = parent_dir(cur);
        if (drive_root(cur) || up.empty()) { base = profile_root(); break; }
        cur = std::move(up);
    }
    if (chain.empty()) return base;
    bool ovf = acl_overflow;
    eff_dacl acc = std::move(base);
    sid_buf u = user_sid(), gr = none_group_sid();
    for (size_t i = chain.size(); i-- > 0; ) {
        auto &s = chain[i];
        acl_overflow = false;
        const BYTE *owner = u.b, *group = gr.b, *dacl = nullptr;
        bool present = false; WORD ctrl = 0;
        sd_view v;
        if (!s.st.sd.empty() && view_sd((const SD_ *)s.st.sd.data(), s.st.sd.size(), v)) {
            if (v.part[0]) owner = v.part[0];
            if (v.part[1]) group = v.part[1];
            ctrl = v.ctrl; present = ctrl & 4; dacl = v.part[3];
        }
        const eff_dacl *parent_p = (i == chain.size() - 1u && !has_base) ? nullptr : &acc;
        eff_dacl d = compose_dacl(dacl, present, ctrl, s.st.dyn, parent_p, true, owner, group, &file_mapping);
        if (!acl_overflow) dir_cache_put(s.path, s.id, d, s.gen);
        ovf |= acl_overflow;
        acc = std::move(d);
    }
    acl_overflow = ovf;
    return acc;
}
static eff_dacl file_dacl(const std::string &path, bool container, const stored_t &st, const BYTE *owner, const BYTE *group)
{
    const BYTE *dacl = nullptr; bool present = false; WORD ctrl = 0;
    sd_view v;
    if (!st.sd.empty() && view_sd((const SD_ *)st.sd.data(), st.sd.size(), v)) { ctrl = v.ctrl; present = ctrl & 4; dacl = v.part[3]; }
    if (dacl_final(dacl, present, ctrl, st.dyn)) return compose_dacl(dacl, present, ctrl, st.dyn, nullptr, container, owner, group, &file_mapping);
    std::string up = parent_dir(path);
    eff_dacl parent = drive_root(path) || up.empty() ? profile_root() : dir_dacl(up);
    return compose_dacl(dacl, present, ctrl, st.dyn, &parent, container, owner, group, &file_mapping);
}
/* the Unix path of an open file */
static std::string fd_path(int fd, const char *known)
{
    if (known) return known;
    char l[64];
    std::string res;
    snprintf(l, sizeof l, "/proc/self/fd/%d", fd);
    if (!tt_readlink_str(l, res)) return std::string();
    return res;
}
/* a file's descriptor: what it stored over the defaults (the user owns it, the group is the user's
 * primary group), the DACL computed as described above, the parts in `what` */
static std::vector<BYTE> file_sd_from_stored(int fd, const char *upath, const stored_t &st, DWORD what, DWORD *err = nullptr, int is_dir = -1)
{
    acl_overflow = false;
    sid_buf owner = user_sid(), group = none_group_sid();
    sd_view v = { { owner.b, group.b, NULL, NULL }, 0x4 };
    sd_view s;
    bool have = !st.sd.empty() && view_sd((const SD_ *)st.sd.data(), st.sd.size(), s);
    if (have) {
        if (s.part[0]) v.part[0] = s.part[0];
        if (s.part[1]) v.part[1] = s.part[1];
        if (s.ctrl & 0x10) { v.part[2] = s.part[2]; v.ctrl |= s.ctrl & part_ctrl[2]; }
    }
    eff_dacl d;
    if (what & 4) {
        std::string path = fd_path(fd, upath);
        while (path.size() > 1 && path.back() == '/') path.pop_back();
        struct stat sb;
        bool dir = is_dir >= 0 ? is_dir : fd >= 0 ? !fstat(fd, &sb) && S_ISDIR(sb.st_mode) : !stat(path.c_str(), &sb) && S_ISDIR(sb.st_mode);   /* known: no second stat */
        d = file_dacl(path, dir, st, v.part[0], v.part[1]);
        if (acl_overflow) { if (err) *err = 1336 /* ERROR_INVALID_ACL */; return {}; }
        v.part[3] = d.null ? NULL : d.acl.data();
        v.ctrl |= d.ctrl;
    }
    return finish_sd(v, what, nullptr);
}
static std::vector<BYTE> file_sd(int fd, const char *upath, DWORD what, DWORD *err = nullptr, int is_dir = -1)
{
    return file_sd_from_stored(fd, upath, stored_sd(fd, upath), what, err, is_dir);
}
/* LocalSystem: a service or its child (session 0; their tokens name the user), while the thread does not impersonate and unless
 * the process was started with a restricted, lowered or unelevated token or with one of LogonUser for another account.
 * shortcut: LocalService and NetworkService services count too; their tokens would have to know the account (RPCS-13) */
bool tt_caller_is_system_service(void)
{
    if (!tt_session0 || tt_impersonation_serial()) return false;
    token *t = process_token();
    tt::SysvScopedLock l(t->lock);
    return !t->nrestrict && !t->deny_only && token_il(t) >= 12288 &&
           (t->acct == TOK_ACCT_SYSTEM || (t->acct == TOK_ACCT_USER && !t->src_advapi));
}
/* is the owner one a token may give an object: its user, a group it holds with SE_GROUP_OWNER
 * (Administrators, enabled), SYSTEM for LocalSystem, or anyone with SeRestorePrivilege enabled */
static bool owner_allowed(const void *sid, token *tok = nullptr)
{
    if (!tok) {
        if (sid_eq(sid, make_sid(5, { 18 }).b) && tt_caller_is_system_service()) return true;
        TokRef t((HANDLE)(LONG_PTR)-6);
        if (!t) return false;
        if ((t.t->kind & IMP_ANONYMOUS) || (token_type_imp(t.t) && (t.t->kind & 0xFFu) < 2u)) return false;
        sid_buf u = token_user_sid(t.t), ba = make_sid(5, { 32, 544 });
        if (sid_eq(sid, u.b) || (sid_eq(sid, ba.b) && token_has_sid(t.t, ba.b, false))) return true;
        return token_priv_enabled(t.t, 18 /* SeRestorePrivilege */);
    }
    if (sid_eq(sid, make_sid(5, { 18 }).b)) {
        tt::SysvScopedLock l(tok->lock);
        if (tok->acct == TOK_ACCT_SYSTEM) return true;
    }
    sid_buf u = token_user_sid(tok), ba = make_sid(5, { 32, 544 });
    if (sid_eq(sid, u.b) || (sid_eq(sid, ba.b) && token_has_sid(tok, ba.b, false))) return true;
    return token_priv_enabled(tok, 18 /* SeRestorePrivilege */);
}
/* a SACL of only mandatory labels needs no SeSecurityPrivilege; an empty or a NULL one does (bug: they did not) */
static bool sacl_needs_privilege(const ACL_ *sacl)
{
    if (!sacl || !sacl->AceCount || sacl->AclSize < sizeof(ACL_)) return true;
    const BYTE *p = (const BYTE *)(sacl + 1), *lim = (const BYTE *)sacl + sacl->AclSize;
    for (WORD i = 0; i < sacl->AceCount; i++) {
        if ((size_t)(lim - p) < 4u) return true;
        WORD ace_sz = tt_rd16_le(p + 2);
        if (ace_sz < 4u || (size_t)ace_sz > (size_t)(lim - p)) return true;
        if (p[0] != 0x11) return true;
        p += ace_sz;
    }
    return false;
}
static bool sacl_has_label(const ACL_ *sacl)
{
    if (!sacl || sacl->AclSize < sizeof(ACL_)) return false;
    const BYTE *p = (const BYTE *)(sacl + 1), *lim = (const BYTE *)sacl + sacl->AclSize;
    for (WORD i = 0; i < sacl->AceCount; i++) {
        if ((size_t)(lim - p) < 4u) break;
        WORD ace_sz = tt_rd16_le(p + 2);
        if (ace_sz < 4u || (size_t)ace_sz > (size_t)(lim - p)) break;
        if (p[0] == 0x11) return true;
        p += ace_sz;
    }
    return false;
}
static DWORD caller_il_rid(void)
{
    TokRef t((HANDLE)(LONG_PTR)-6);
    if (!t) return 12288u;
    return token_effective_il(t.t);
}
/* Win11 26100 (sweep190 q1440.labels.*): mandatory labels above the caller's IL (e.g. SYSTEM 0x4000) need SeRelabelPrivilege (32) */
static bool sacl_label_needs_relabel(const ACL_ *sacl, DWORD limit_il)
{
    if (!sacl || sacl->AclSize < sizeof(ACL_)) return false;
    const BYTE *p = (const BYTE *)(sacl + 1), *lim = (const BYTE *)sacl + sacl->AclSize;
    for (WORD i = 0; i < sacl->AceCount; i++) {
        if ((size_t)(lim - p) < 4u) break;
        WORD ace_sz = tt_rd16_le(p + 2);
        if (ace_sz < 4u || (size_t)ace_sz > (size_t)(lim - p)) break;
        if (p[0] == 0x11 && ace_sz >= 20u) {
            const BYTE *sid = p + 8;
            if (sid[0] == 1 && sid[1] == 1 && memcmp(sid + 2, "\0\0\0\0\0\x10", 6) == 0 && tt_rd32_le(sid + 8) > limit_il)
                return true;
        }
        p += ace_sz;
    }
    return false;
}
/* checks a descriptor a program sets and copies it to v, which is what gets stored; 0 or the error */
static DWORD check_set_sd(const SD_ *sd, DWORD what, sd_snap &v, bool check_priv = true)
{
    if (!sd) return ERROR_INVALID_SECURITY_DESCR;
    if (!sd_copy(v, sd)) return v.err;
    if ((what & 1) && !v.part[0]) return ERROR_INVALID_SECURITY_DESCR;
    if ((what & 2) && !v.part[1]) return ERROR_INVALID_SECURITY_DESCR;
    if (check_priv && (what & 8) && !priv_enabled(8 /* SeSecurityPrivilege */)) return ERROR_PRIVILEGE_NOT_HELD;
    /* shortcut: on setters enforce SeRelabelPrivilege (32) for SYSTEM (0x4000+) labels; tighten HI under UAC once recorded on Win11 */
    if ((what & 0x18) && (v.ctrl & 0x10) && sacl_label_needs_relabel((const ACL_ *)v.part[2], std::max(caller_il_rid(), 12288u)) &&
        !priv_enabled(32 /* SeRelabelPrivilege */))
        return ERROR_PRIVILEGE_NOT_HELD;
    if ((what & 1) && !owner_allowed(v.part[0])) return ERROR_INVALID_OWNER;   /* bug: any owner was taken */
    return 0;
}
/* the DACL and SACL as they are stored: generic rights mapped; auto (SetSecurityInfo,
 * SetNamedSecurityInfo): the inherited ACEs of the given DACL dropped and the inherited part made
 * live, unless it is protected (then the given ACEs all become explicit) */
struct set_parts { sd_view v; std::vector<BYTE> dacl, sacl; bool dyn = false; };
static void prepare_parts(const sd_view &in, DWORD what, const GENERIC_MAPPING_ *map, bool autoinh, set_parts &out)
{
    out.v = in;
    if ((what & 4) && in.part[3]) {
        bool prot = in.ctrl & 0x1000;
        out.dacl = mapped_acl((const ACL_ *)in.part[3], map, autoinh && !prot, autoinh && prot);
        out.v.part[3] = out.dacl.data();
        if (autoinh) { out.v.ctrl |= 0x0400; out.dyn = !prot; }
    }
    if ((what & 8) && in.part[2]) { out.sacl = mapped_acl((const ACL_ *)in.part[2], map); out.v.part[2] = out.sacl.data(); }
}
/* merges the parts in `what` into what the file has stored */
/* LABEL_SECURITY_INFORMATION: the mandatory label ACEs of `given` replace those of `stored`, its
 * other (audit) ACEs stay; no SeSecurityPrivilege needed */
std::vector<BYTE> tt_sec::merge_labels(const ACL_ *stored, const ACL_ *given)
{
    std::vector<BYTE> aces; WORD n = 0;
    for (int pass = 0; pass < 2; pass++) {
        const ACL_ *a = pass ? stored : given;
        if (!a || a->AclSize < sizeof(ACL_)) continue;
        const BYTE *p = (const BYTE *)(a + 1), *lim = (const BYTE *)a + a->AclSize;
        for (WORD i = 0; i < a->AceCount; i++) {
            if ((size_t)(lim - p) < 4u) break;
            WORD ace_sz = tt_rd16_le(p + 2);
            if (ace_sz < 8u || (size_t)ace_sz > (size_t)(lim - p)) break;
            if ((p[0] == 0x11) == !pass) ace_put(aces, n, p, p[1], tt_rd32_le(p + 4), nullptr);
            p += ace_sz;
        }
    }
    return make_acl(aces, n, given ? acl_rev(given) : stored ? acl_rev(stored) : 2);
}
static DWORD store_sd(int fd, const char *upath, DWORD what, const SD_ *sd, bool autoinh, bool check_priv = true)
{
    sd_snap in;
    bool label = (what & 0x10) && !(what & 8);   /* bug: LABEL_SECURITY_INFORMATION was dropped */
    what &= 0xF;
    if (sd && check_priv && (what & 8) && !priv_enabled(8)) return ERROR_PRIVILEGE_NOT_HELD;   /* a file is opened for its SACL before the descriptor is read */
    if (DWORD e = check_set_sd(sd, what | (label ? 0x10u : 0u), in, check_priv)) return e;
    if (!what && !label) return 0;
    set_parts sp; prepare_parts(in, what, &file_mapping, autoinh, sp);
    stored_t st = stored_sd(fd, upath);
    sd_view v = { { NULL, NULL, NULL, NULL }, 0 };
    bool dyn = st.dyn;
    if (!st.sd.empty()) view_sd((const SD_ *)st.sd.data(), st.sd.size(), v), v.ctrl = ((const SD_ *)st.sd.data())->Control;
    for (int i = 0; i < 4; i++) if (what & info_bit(i)) { v.part[i] = sp.v.part[i]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[i]) | (sp.v.ctrl & part_ctrl[i])); }
    if (what & 4) dyn = sp.dyn;
    std::vector<BYTE> lab;
    if (label) {
        acl_overflow = false;
        lab = merge_labels((v.ctrl & 0x10) ? (const ACL_ *)v.part[2] : NULL, (in.ctrl & 0x10) ? (const ACL_ *)in.part[2] : NULL);
        if (acl_overflow) return 1336 /* ERROR_INVALID_ACL */;
        v.part[2] = lab.data(); v.ctrl = (WORD)((v.ctrl & ~0x0800u) | 0x10u);
    }
    return write_sd(fd, upath, v, dyn);
}
/* ---- kernel objects: tt_object::sd (self-relative, malloc, guarded by tt_obj_lock(o)), else the token's defaults */
static pthread_mutex_t objsd_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<BYTE> self_proc_sd;
static std::unordered_map<uint64_t, std::vector<BYTE>> self_thr_sds;   /* until the thread and its handles are gone */
static std::atomic<size_t> self_thr_sds_count{0};
/* ours, and behind our page for the others (proclist.h); own_sd_lock: of two changes at once the last one counts in both */
static pthread_mutex_t own_sd_lock = PTHREAD_MUTEX_INITIALIZER;
static DWORD own_proc_put(std::vector<BYTE> b, bool always_keep = false)
{
    tt::SysvScopedLock own(own_sd_lock);
    const bool fail = tt_proclist_sd_put(nullptr, 0, 0, 0, b) != 0;
    if (fail && !always_keep) return 1450 /* ERROR_NO_SYSTEM_RESOURCES */;
    tt::SysvScopedLock l(objsd_lock);
    self_proc_sd = std::move(b);
    return fail ? 1450 : 0;
}
static DWORD own_thr_put(tt_thread *t, std::vector<BYTE> b, bool always_keep = false)
{
    extern DWORD tt_thread_id(tt_thread *t);
    const DWORD tid = tt_thread_id(t);   /* (waits until a new thread is in the list) */
    tt::SysvScopedLock own(own_sd_lock);
    const bool fail = tt_proclist_sd_put(nullptr, 0, 0, tid, b) != 0;
    if (fail && !always_keep) return 1450;
    tt::SysvScopedLock l(objsd_lock);
    auto it = self_thr_sds.find(t->serial);
    if (it != self_thr_sds.end()) {
        it->second = std::move(b);
    } else if (tt::try_hash_insert_probe(self_thr_sds)) {
        self_thr_sds.emplace(t->serial, std::move(b));
        self_thr_sds_count.store(self_thr_sds.size(), std::memory_order_release);
    } else {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    return fail ? 1450 : 0;
}
void tt_thread_sd_erase(uint64_t serial)
{
    if (self_thr_sds_count.load(std::memory_order_acquire) == 0) return;
    tt::SysvScopedLock l(objsd_lock);
    if (self_thr_sds.erase(serial) > 0)
        self_thr_sds_count.store(self_thr_sds.size(), std::memory_order_release);
}

static const GENERIC_MAPPING_ *kobj_mapping_type(int type, int custom_kind)
{
    static const GENERIC_MAPPING_
        dbg = { 0x20001, 0x20002, 0x120000, 0x1F000F },
        wcp = { 0x20001, 0x20001, 0x20000, 0xF0001 },
        kmt = { 0x20001, 0x20002, 0x120000, 0x1F0003 },
        wf  = { 0x20008, 0x20037, 0x20000, 0xF003F },
        part = { 0x20001, 0x20002, 0x20000, 0xF0003 },
        rw_sync = { 0x20001, 0x20002, 0x20000, 0x1F0003 },
        evpair = { 0x20000, 0x20000, 0x120000, 0x1F0000 },
        prof = { 0x20001, 0x20001, 0x20001, 0xF0001 },
        sess = { 0x20001, 0x20002, 0x20000, 0xF0003 },
        pact = { 0x20001, 0x20001, 0x20001, 0x1F0001 },
        lpc  = { 0x20001, 0x10001, 0x0, 0x1F0001 },
        tx   = { tt_ktm::TX_GENERIC_READ, tt_ktm::TX_GENERIC_WRITE, tt_ktm::TX_GENERIC_EXECUTE, tt_ktm::TX_ALL_ACCESS },
        tm   = { tt_ktm::TM_GENERIC_READ, tt_ktm::TM_GENERIC_WRITE, tt_ktm::TM_GENERIC_EXECUTE, tt_ktm::TM_ALL_ACCESS },
        rm   = { tt_ktm::RM_GENERIC_READ, tt_ktm::RM_GENERIC_WRITE, tt_ktm::RM_GENERIC_EXECUTE, tt_ktm::RM_ALL_ACCESS },
        en   = { tt_ktm::EN_GENERIC_READ, tt_ktm::EN_GENERIC_WRITE, tt_ktm::EN_GENERIC_EXECUTE, tt_ktm::EN_ALL_ACCESS },
        sec  = { 0x20005, 0x20002, 0x20008, 0xF001F },
        custom_any = { 0x0012FFFFu, 0x0012FFFFu, 0x0012FFFFu, 0x001FFFFFu };
    if (type == TT_OBJ_CUSTOM) {
        switch (custom_kind) {
        case 0x4E544442 /* DBG_OBJ_KIND */: return &dbg;
        case TT_WCP_KIND: return &wcp;
        case 0x50414354 /* PACT_KIND */: return &pact;
        case 0x4B4D5453 /* TT_KMT_NT_KIND */: return &kmt;
        case 0x57464143 /* WF_OBJ_KIND */: return &wf;
        case TT_CK_PARTITION:
        case TT_CK_RESERVE: return &part;
        case TT_CK_PROC_STATE_CHANGE:
        case TT_CK_THR_STATE_CHANGE:
        case TT_CK_CPU_PARTITION:
        case TT_CK_IORING:
        case TT_CK_POWER_REQ:
        case TT_CK_DCOMP_SURF:
        case TT_CK_DCOMP_BC: return &rw_sync;
        case 0x45565052 /* EVENTPAIR_KIND */: return &evpair;
        case 0x50524F46 /* PROFILE_KIND */: return &prof;
        case 0x53455353 /* SESSION_KIND */: return &sess;
        case 0x4C504343: case 0x4C50434D: case 0x4C504357: return &lpc;
        case tt_ktm::KIND_TX: case tt_ktm::KIND_REGTX: return &tx;   /* (bug: these were kinds that no object has) */
        case tt_ktm::KIND_TM: return &tm;
        case tt_ktm::KIND_RM: return &rm;
        case tt_ktm::KIND_EN: return &en;
        case TT_CK_TOOLHELP: case TT_CK_PSS_SNAP: return &sec;
        case TT_CSB_KIND: case TT_CIB_KIND: case TT_CONDRV_IN_KIND: case TT_CONDRV_OUT_KIND: case TT_CONDRV_SRV_KIND:
        case TT_CK_HTTP_QUEUE: case TT_CK_VIRTDISK:
            return &file_mapping;
        case 'K': case 'J': case TT_CK_KEYED_EVENT: case TT_CK_DIR: case TT_CK_PNS: case TT_CK_SYMLINK:
            break;   /* handled by object_mapping() below */
        default: return &custom_any;
        }
    }
    tt_object tmp = {};
    tmp.type = type;
    if (type == TT_OBJ_CUSTOM) tmp.u.custom.kind = custom_kind;
    return object_mapping(&tmp);
}
static const GENERIC_MAPPING_ *kobj_mapping(const tt_object *o)
{
    if (!o) return object_mapping(nullptr);
    return kobj_mapping_type(o->type, o->type == TT_OBJ_CUSTOM ? o->u.custom.kind : 0);
}
static const GENERIC_MAPPING_ *pseudo_mapping(HANDLE h, const tt_object *o)
{
    static const GENERIC_MAPPING_ process = { 0x20410, 0x20BEA, 0x121001, 0x1FFFFF }, thread = { 0x20048, 0x20437, 0x121800, 0x1FFFFF };
    if (h == (HANDLE)(LONG_PTR)-1) return &process;
    if (h == (HANDLE)(LONG_PTR)-2) return &thread;
    return kobj_mapping(o);
}
/* a pagefile section's file, whose extended attribute keeps the descriptor; -1: no pagefile section, or one with a record */
static int mapping_sd_xattr_fd(const tt_object *o)
{
    if (o->type != TT_OBJ_MAPPING || o->u.mapping.held) return -1;
    /* Named/anonymous pagefile sections (shobj s.<name> or memfd) never alias a user file;
     * user-file-backed (SEC_FILE) and SEC_IMAGE sections never touch xattrs on the backing file. */
    return !(o->u.mapping.prot & (0x800000u /* SEC_FILE */ | 0x1000000u /* SEC_IMAGE */)) ? o->u.mapping.fd : -1;
}
extern WINAPI bool tt_process_is_self(const tt_object *o);
bool tt_process_sd_get(tt_object *o, std::vector<BYTE> *out);   /* spawn.cpp */
bool tt_process_sd_put(tt_object *o, const std::vector<BYTE> &sd);
static tt_thread *self_thread(const tt_object *o, HANDLE pseudo_h)   /* the thread of ours that is meant, or NULL */
{
    if (pseudo_h == (HANDLE)(LONG_PTR)-2) return tt_thread_has_teb() ? tt_current() : nullptr;
    return o && o->type == TT_OBJ_THREAD ? o->u.thread.t : nullptr;
}
static std::vector<BYTE> kobj_read_sd(tt_object *o, HANDLE pseudo_h = nullptr)
{
    std::vector<BYTE> st;
    if (pseudo_h == (HANDLE)(LONG_PTR)-1 || (o && o->type == TT_OBJ_PROCESS && tt_process_is_self(o))) {
        if (tt_proclist_sd_get(nullptr, 0, 0, 0, &st)) return st;   /* (another process may have changed it) */
        tt::SysvScopedLock l(objsd_lock);
        return self_proc_sd;
    }
    if (tt_thread *t = self_thread(o, pseudo_h)) {
        if (DWORD tid = (DWORD)__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE); tid && tt_proclist_sd_get(nullptr, 0, 0, tid, &st)) return st;
        if (self_thr_sds_count.load(std::memory_order_acquire) == 0) return st;
        tt::SysvScopedLock l(objsd_lock);
        auto it = self_thr_sds.find(t->serial);
        if (it != self_thr_sds.end()) return it->second;
        return st;
    }
    if (!o) return st;
    if ((o->type == TT_OBJ_PROCESS || o->type == TT_OBJ_THREAD) && tt_process_sd_get(o, &st)) return st;   /* (bug: only what we knew of it ourselves) */
    if (o->type == TT_OBJ_FILE && o->u.file.pipe) {
        extern bool tt_pipe_get_sd(const tt_object *o, std::vector<BYTE> *out);
        if (tt_pipe_get_sd(o, &st)) return st;
    } else if (o->type == TT_OBJ_FILE && o->u.file.fd < 0) {
        extern bool tt_mailslot_get_sd(tt_object *o, std::vector<BYTE> *out);
        if (tt_mailslot_get_sd(o, &st)) return st;
    }
    if (o->type == TT_OBJ_CUSTOM) {
        if (o->u.custom.kind == 0x4E544449 /* DIR_KIND */ || o->u.custom.kind == 0x4E54534C /* SYMLINK_KIND */) {
            extern bool tt_ntobj_get_sd(const tt_object *o, std::vector<BYTE> *out);
            if (tt_ntobj_get_sd(o, &st)) return st;
        } else if (o->u.custom.kind == 0x504E53 /* PNS_KIND */) {
            extern bool tt_pns_get_sd(const tt_object *o, std::vector<BYTE> *out);
            if (tt_pns_get_sd(o, &st)) return st;
        } else if (o->u.custom.kind == 'J') {
            extern bool tt_job_get_sd(const tt_object *o, std::vector<BYTE> *out);
            if (tt_job_get_sd(o, &st)) return st;
        } else if (o->u.custom.kind == 0x4C504343 || o->u.custom.kind == 0x4C50434D || o->u.custom.kind == 0x4C504357 /* KIND_PORT_CONN, KIND_PORT_COMM, KIND_PORT_WAITABLE */) {
            extern void tt_port_get_sd(const tt_object *o, std::vector<BYTE> *out);
            tt_port_get_sd(o, &st);
            return st;
        }
    }
    if (o->type == TT_OBJ_MAPPING && o->u.mapping.held && tt_sd_tail_get(o->u.mapping.hold, TT_SD_TAIL_OFF, &st)) return st;
    if (int sfd = mapping_sd_xattr_fd(o); sfd >= 0 && tt_sd_xattr_get(sfd, &st)) return st;
    tt_obj_lock(o);
    if (o->sh && o->sh->p && __atomic_load_n((uint32_t *)((BYTE *)o->sh->p + TT_SHOBJ_SD_OFF), __ATOMIC_ACQUIRE)) {
        tt_shobj_lock(o);
        tt_shobj_sd_get(o->sh->fd, o->sh->p, &st);
        tt_shobj_unlock(o);
    }
    if (st.empty() && o->sd) { DWORD n; memcpy(&n, o->sd, 4); st.assign((BYTE *)o->sd + 4, (BYTE *)o->sd + 4 + n); }
    tt_obj_unlock(o);
    return st;
}
static std::vector<BYTE> kobj_sd(tt_object *o, const GENERIC_MAPPING_ *map, DWORD what, const sid_buf *label, bool sacl_autoinh = true, HANDLE pseudo_h = nullptr)
{
    TokRef t((HANDLE)(LONG_PTR)-6);
    sid_buf owner = token_owner_sid(t.t), group;
    { tt::SysvScopedLock l(t->lock); group = t->group; }
    eff_dacl d = default_dacl(map);
    sd_view v = { { owner.b, group.b, NULL, d.null ? NULL : d.acl.data() }, 0x4 };
    std::vector<BYTE> st = kobj_read_sd(o, pseudo_h);
    sd_view s;
    if (!st.empty() && view_sd((const SD_ *)st.data(), st.size(), s)) {
        for (int i = 0; i < 4; i++) {
            bool has = i == 2 ? (s.ctrl & 0x10) : i == 3 ? (s.ctrl & 0x4) : s.part[i] != NULL;
            if (has) { v.part[i] = s.part[i]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[i]) | (s.ctrl & part_ctrl[i])); }
        }
    }
    return finish_sd(v, what, label, sacl_autoinh);
}
void tt_object_sd_free(void *sd) { if (sd != &TT_SD_NOBODY) free(sd); }
static void *local_sd_swap_locked(tt_object *o, const void *n)
{
    if (!n) n = &TT_SD_NOBODY;
    void *old = o->sd;
    o->sd = const_cast<void *>(n);
    return old;
}
static void local_sd(tt_object *o, const void *n)   /* n: malloc'd, or NULL: there was no memory for it */
{
    tt_obj_lock(o);
    void *old = local_sd_swap_locked(o, n);
    tt_obj_unlock(o);
    tt_object_sd_free(old);
}
static void *length_and_sd(const BYTE *sd, size_t len)   /* NULL: no memory. Test hook (TITANIA_TEST_HOOKS=1): TT_TEST_SD_NO_MEMORY=1 */
{
    static const bool none = [] { const char *h = getenv("TITANIA_TEST_HOOKS"), *n = getenv("TT_TEST_SD_NO_MEMORY"); return h && h[0] == '1' && n && n[0] == '1'; }();
    BYTE *n = none ? nullptr : (BYTE *)malloc(4 + len);
    DWORD sz = (DWORD)len;
    if (n) { memcpy(n, &sz, 4); memcpy(n + 4, sd, len); }
    return n;
}
/* replaces the object's descriptor with b (self-relative), first where other processes read it. 0, or the error:
 * then it is what it was (bug: one that did not fit was left out, the object without one, open to everybody) */
static DWORD kobj_put(tt_object *o, std::vector<BYTE> b, HANDLE pseudo_h = nullptr)
{
    if (pseudo_h == (HANDLE)(LONG_PTR)-1 || (o && o->type == TT_OBJ_PROCESS && tt_process_is_self(o))) return own_proc_put(std::move(b));
    if (tt_thread *t = self_thread(o, pseudo_h)) return own_thr_put(t, std::move(b));
    if (!o) return 0;
    void *n = length_and_sd(b.data(), b.size());
    if (!n) return ERROR_NOT_ENOUGH_MEMORY;
    bool kept = true;
    if (o->type == TT_OBJ_PROCESS || o->type == TT_OBJ_THREAD) kept = tt_process_sd_put(o, b);
    else if (o->type == TT_OBJ_FILE && o->u.file.pipe) {
        extern bool tt_pipe_set_sd(tt_object *o, const std::vector<BYTE> &sd);
        kept = tt_pipe_set_sd(o, b);
    } else if (o->type == TT_OBJ_FILE && o->u.file.fd < 0) {
        extern void tt_mailslot_set_sd(tt_object *o, const std::vector<BYTE> &sd);
        tt_mailslot_set_sd(o, b);
    }
    if (o->type == TT_OBJ_CUSTOM) {
        if (o->u.custom.kind == 0x4E544449 /* DIR_KIND */ || o->u.custom.kind == 0x4E54534C /* SYMLINK_KIND */) {
            extern void tt_ntobj_set_sd(tt_object *o, const std::vector<BYTE> &sd);
            tt_ntobj_set_sd(o, b);
        } else if (o->u.custom.kind == 0x504E53 /* PNS_KIND */) {
            extern bool tt_pns_set_sd(tt_object *o, const std::vector<BYTE> &sd);
            kept = tt_pns_set_sd(o, b);
        } else if (o->u.custom.kind == 'J') {
            extern bool tt_job_set_sd(tt_object *o, const std::vector<BYTE> &sd);
            kept = tt_job_set_sd(o, b);
        } else if (o->u.custom.kind == 0x4C504343 || o->u.custom.kind == 0x4C50434D || o->u.custom.kind == 0x4C504357) {
            extern void tt_port_set_sd(tt_object *o, const std::vector<BYTE> &sd);
            tt_port_set_sd(o, b);
        }
    }
    if (o->type == TT_OBJ_MAPPING && o->u.mapping.held) kept = tt_sd_tail_put(o->u.mapping.hold, TT_SD_TAIL_OFF, b);
    else if (int sfd = mapping_sd_xattr_fd(o); sfd >= 0 && !tt_sd_xattr_put(sfd, b)) {
        if (o->name) kept = false;
        else fremovexattr(sfd, TT_SD_XATTR);   /* nobody opens it by name: tt_object::sd, which goes along with each duplicate */
    }
    void *old_sd = nullptr;
    tt_obj_lock(o);
    if (kept && o->sh && o->sh->p) {
        tt_shobj_lock(o);
        kept = tt_shobj_sd_put(o->sh->fd, o->sh->p, b);
        tt_shobj_unlock(o);
    }
    if (kept) old_sd = local_sd_swap_locked(o, n);
    tt_obj_unlock(o);
    if (kept) tt_object_sd_free(old_sd);
    else free(n);
    return kept ? 0 : 1450 /* ERROR_NO_SYSTEM_RESOURCES */;
}
/* Mirror o->sd into a newly promoted shared page (called under tt_obj_lock(o) before o->sh is published). */
bool tt_object_sd_mirror_to_page(tt_object *o, int fd, void *page)
{
    if (!o->sd) return true;
    DWORD n;
    memcpy(&n, o->sd, 4);
    return tt_shobj_sd_put(fd, page, std::vector<BYTE>((BYTE *)o->sd + 4, (BYTE *)o->sd + 4 + n));
}
bool tt_object_sd_get_raw(tt_object *o, std::vector<BYTE> *out)
{
    if (!o || !out) return false;
    *out = kobj_read_sd(o);
    return out->size() >= 20;
}
void tt_object_sd_set_raw(tt_object *o, const BYTE *data, size_t len)
{
    if (!o || !data) return;
    sd_view v;
    if (len < 20 || len > TT_SD_MAX || !view_sd((const SD_ *)data, len, v)) { data = TT_SD_NOBODY.sd; len = TT_SD_NOBODY.n; }
    if (o->type == TT_OBJ_PROCESS && tt_process_is_self(o)) { own_proc_put(std::vector<BYTE>(data, data + len), true); return; }
    if (tt_thread *t = self_thread(o, nullptr)) { own_thr_put(t, std::vector<BYTE>(data, data + len), true); return; }
    local_sd(o, length_and_sd(data, len));
}
/* Serialize/restore a kernel object's self-relative SD across CreateProcess inheritance and hbroker
 * DuplicateHandle. Inline as base64 when that fits `room` (hb_msg::path[1024]); a longer one spills to a mode-0600
 * file in tt_rt_dir() referenced on the wire as "@sd:<basename>" and unlinked on import. One that cannot be sent or
 * read back ("@sd:" alone) is one that refuses everybody at the receiver, never none. */
static bool sd_spill_path(const char *tag, std::string &out)
{
    if (!tag || strncmp(tag, "@sd:", 4) != 0) return false;
    const char *bn = tag + 4;
    if (!*bn || bn[0] == '.') return false;
    for (const char *q = bn; *q; q++) {
        char c = *q;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'))
            return false;
        if (c == '.' && q[1] == '.') return false;
    }
    extern const char *tt_rt_dir(void);
    const char *dir = tt_rt_dir();
    if (!dir || !*dir) return false;
    out.assign(dir);
    out.push_back('/');
    out.append(bn);
    return true;
}
bool tt_object_sd_export(tt_object *o, std::string *out, size_t room)
{
    if (!o || !out) return false;
    std::vector<BYTE> st = kobj_read_sd(o);
    if (st.size() < 20) return false;
    if ((st.size() + 2) / 3 * 4 <= room) {
        *out = tt_base64_encode(st.data(), st.size());
        return !out->empty();
    }
    *out = "@sd:";
    extern const char *tt_rt_dir(void);
    const char *dir = tt_rt_dir();
    if (!dir || !*dir) return true;
    static uint32_t sd_seq;
    char bn[64];
    snprintf(bn, sizeof bn, "sd-%u-%u", (unsigned)getpid(), __atomic_add_fetch(&sd_seq, 1u, __ATOMIC_RELAXED));
    std::string p = std::string(dir) + "/" + bn;
    int fd;
    do { fd = open(p.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return true;
    size_t off = 0;
    while (off < st.size()) {
        ssize_t w = write(fd, st.data() + off, st.size() - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            close(fd); unlink(p.c_str()); return true;
        }
        off += (size_t)w;
    }
    close(fd);
    *out += bn;
    return true;
}
bool tt_object_sd_export(tt_object *o, std::string *out) { return tt_object_sd_export(o, out, 1000); }
void tt_object_sd_discard(const char *s)
{
    if (!s || !*s) return;
    const char *tag = !strncmp(s, "@sd:", 4) ? s : strstr(s, "\nSD:@sd:");
    if (!tag) return;
    if (*tag == '\n') tag += 4;
    std::string p;
    if (!sd_spill_path(tag, p)) return;
    struct stat st;
    if (!lstat(p.c_str(), &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid())
        unlink(p.c_str());
}
void tt_object_sd_import(tt_object *o, const char *b64)
{
    if (!o || !b64 || !*b64) return;
    std::vector<uint8_t> raw;
    if (!strncmp(b64, "@sd:", 4)) {
        std::string p;
        int fd = -1;
        if (sd_spill_path(b64, p)) {
            do { fd = open(p.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
        }
        struct stat st;
        if (fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid()) {
            unlink(p.c_str());
            int fl = fcntl(fd, F_GETFL, 0);
            if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
            if (st.st_size >= 20 && (uint64_t)st.st_size <= (uint64_t)TT_SD_MAX &&
                tt::try_vec_grow(raw, (size_t)st.st_size)) {
                raw.resize((size_t)st.st_size);
                size_t off = 0;
                while (off < raw.size()) {
                    ssize_t r = read(fd, raw.data() + off, raw.size() - off);
                    if (r < 0 && errno == EINTR) continue;
                    if (r <= 0) { raw.clear(); break; }
                    off += (size_t)r;
                }
            }
        }
        if (fd >= 0) close(fd);
    } else if (!tt_base64_decode(b64, strlen(b64), raw, TT_B64_STRICT)) raw.clear();
    static const uint8_t empty_sd = 0;   /* non-NULL even when empty: tt_object_sd_set_raw maps it to TT_SD_NOBODY */
    tt_object_sd_set_raw(o, raw.empty() ? &empty_sd : raw.data(), raw.size());
}
static bool is_unnamed_sync_no_sd(tt_object *o)
{
    if (!o || (o->name && o->name[0])) return false;
    if (o->type != TT_OBJ_EVENT && o->type != TT_OBJ_MUTEX &&
        o->type != TT_OBJ_SEMAPHORE && o->type != TT_OBJ_TIMER)
        return false;
    return kobj_read_sd(o).empty();
}
static DWORD kobj_store(tt_object *o, DWORD what, const SD_ *sd, HANDLE pseudo_h = nullptr, bool check_priv = false)
{
    sd_snap in;
    bool label = (what & 0x10) && !(what & 8);
    what &= 0xF;
    if (DWORD e = check_set_sd(sd, what | (label ? 0x10u : 0u), in, check_priv)) return e;
    if (is_unnamed_sync_no_sd(o)) return 1350 /* ERROR_NO_SECURITY_ON_OBJECT */;
    bool is_pseudo = pseudo_h == (HANDLE)(LONG_PTR)-1 || pseudo_h == (HANDLE)(LONG_PTR)-2;
    if ((!what && !label) || (!o && !is_pseudo)) return 0;
    const GENERIC_MAPPING_ *map = pseudo_mapping(pseudo_h, o);
    set_parts sp; prepare_parts(in, what, map, false, sp);
    std::vector<BYTE> cur = kobj_sd(o, map, 0xF, nullptr, true, pseudo_h);
    sd_view v; view_sd((const SD_ *)cur.data(), cur.size(), v);
    for (int i = 0; i < 4; i++) if (what & info_bit(i)) { v.part[i] = sp.v.part[i]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[i]) | (sp.v.ctrl & part_ctrl[i])); }
    std::vector<BYTE> lab;
    if (label) {   /* LABEL_SECURITY_INFORMATION: the label ACEs replace the object's */
        acl_overflow = false;
        lab = merge_labels((v.ctrl & 0x10) ? (const ACL_ *)v.part[2] : NULL, (in.ctrl & 0x10) ? (const ACL_ *)in.part[2] : NULL);
        if (acl_overflow) return 1336 /* ERROR_INVALID_ACL */;
        v.part[2] = lab.data(); v.ctrl = (WORD)((v.ctrl & ~0x0800u) | 0x10u);
    }
    return kobj_put(o, build_sd(v, 0xF), pseudo_h);
}
/* ---- creation: the SECURITY_ATTRIBUTES of CreateFile, CreateDirectory, CreateEvent & co */
struct SA_ { DWORD nLength; SD_ *sd; BOOL inherit; };
static bool sa_read(const void *sa, SA_ &snap)
{
    return sa && tt_peek_copy(&snap, sa, sizeof snap);
}
/* true when sa names a custom descriptor, or became unreadable (creation_sd then fails closed to empty DACL) */
static bool sa_has_sd(const void *sa)
{
    if (!sa) return false;
    SA_ snap;
    return !sa_read(sa, snap) || snap.sd != nullptr;
}
static DWORD creator_error(const sd_view &v)
{
    if (v.part[0] && !owner_allowed(v.part[0])) return ERROR_INVALID_OWNER;
    if ((v.ctrl & 0x10) && sacl_needs_privilege((const ACL_ *)v.part[2]) && !priv_enabled(8)) return ERROR_PRIVILEGE_NOT_HELD;
    if ((v.ctrl & 0x10) && sacl_label_needs_relabel((const ACL_ *)v.part[2], caller_il_rid()) && !priv_enabled(32 /* SeRelabelPrivilege */))
        return ERROR_PRIVILEGE_NOT_HELD;
    return 0;
}
/* checks the descriptor a creation call got before anything is made; 0 or the error (Windows' answers for each
 * damage: sweep164, q1440.create.*). Unreadable SA* itself raises 0xC0000005 (Win11 RUN30 sweep474). */
DWORD tt_sa_check(const void *sa)
{
    if (!sa) return 0;
    SA_ snap;
    tt_guest_read(&snap, sa, sizeof snap);
    sd_snap v;
    return !snap.sd ? 0 : sd_copy(v, snap.sd) ? creator_error(v) : v.err;
}
DWORD tt_sa_copy::check(const void *&sa, bool empty_sacl, bool null_sacl, bool skip_relabel)
{
    if (!sa) return 0;
    SA_ snap;
    tt_guest_read(&snap, sa, sizeof snap);
    own = { sizeof own, nullptr, snap.inherit };
    if (const SD_ *p = snap.sd) {
        sd_snap v;
        if (!sd_copy(v, p)) return v.err;
        const bool empty = v.part[2] && !((const ACL_ *)v.part[2])->AceCount;
        sacl = (v.ctrl & 0x10) && !empty && sacl_needs_privilege((const ACL_ *)v.part[2]);
        if ((empty ? empty_sacl : null_sacl && !v.part[2]) && !priv_enabled(8)) { v.part[2] = nullptr; v.ctrl &= ~part_ctrl[2]; }
        if (skip_relabel && (!sacl || priv_enabled(8)) && (v.ctrl & 0x10) &&
            sacl_label_needs_relabel((const ACL_ *)v.part[2], caller_il_rid()) && !priv_enabled(32)) {
            v.part[2] = nullptr; v.ctrl &= ~part_ctrl[2];
        }
        if (DWORD e = creator_error(v)) return e;
        sd = build_sd(v, 0xF);
        own.sd = sd.data();
    }
    sa = &own;
    return 0;
}
/* the descriptor a new object gets: a copy, checked again, for after tt_sa_check alone the program can have changed it
 * (tt_sa_copy: it cannot). One that no longer passes becomes an empty DACL: never the token's default DACL, which
 * would give access the program did not */
static bool creation_sd(const void *sa, sd_snap &v)
{
    static const ACL_ nobody = { 2, 0, sizeof(ACL_), 0, 0 };
    if (!sa) return false;
    SA_ snap;
    const bool ok = sa_read(sa, snap);
    if (ok && !snap.sd) return false;
    if (!ok || !sd_copy(v, snap.sd) || creator_error(v)) {
        v.part[0] = v.part[1] = v.part[2] = nullptr;
        v.part[3] = (const BYTE *)&nobody;
        v.ctrl = 0x4;
    }
    return true;
}
/* what a new file, directory or key keeps of its creator's descriptor: the owner and group it
 * names, its DACL unless defaulted while the parent passes ACEs on (generic rights mapped;
 * SE_DACL_AUTO_INHERIT_REQ: explicit ACEs plus a live inherited part), its SACL. False: nothing. */
static bool creation_parts(const sd_view &in, const GENERIC_MAPPING_ *map, bool parent_inherits, set_parts &out, bool proc_or_thr = false)
{
    DWORD what = (in.part[0] ? 1 : 0) | (in.part[1] ? 2 : 0) | ((in.ctrl & 0x10) ? 8 : 0);
    if ((in.ctrl & 4) && !((in.ctrl & 8) && parent_inherits)) what |= 4;
    bool autoinh = (what & 4) && (in.ctrl & 0x0100 /* SE_DACL_AUTO_INHERIT_REQ */) && !(in.ctrl & 0x1000);
    prepare_parts(in, what, map, autoinh, out);
    sd_view &v = out.v;
    WORD keep = 0;
    for (int i = 0; i < 4; i++) { if (!(what & info_bit(i))) v.part[i] = NULL; else keep |= part_ctrl[i]; }
    v.ctrl &= keep;
    v.ctrl &= ~0x0123;   /* not defaulted, no AUTO_INHERIT_REQ */
    /* Win11 26100 (sweep190 q1440.labels.* & kept.*): created objects with a mandatory label set SE_SACL_AUTO_INHERITED
     * (AI), and processes/threads automatically add SYSTEM_MANDATORY_LABEL_NO_READ_UP (NR) to the label mask. */
    if ((what & 8) && v.part[2] && sacl_has_label((const ACL_ *)v.part[2])) {
        v.ctrl |= 0x0800u;
        if (proc_or_thr && out.sacl.size() >= sizeof(ACL_)) {
            ACL_ *a = (ACL_ *)out.sacl.data();
            if (a->AclSize >= sizeof(ACL_) && a->AclSize <= out.sacl.size()) {
                BYTE *p = (BYTE *)(a + 1), *lim = (BYTE *)a + a->AclSize;
                for (WORD i = 0; i < a->AceCount; i++) {
                    if ((size_t)(lim - p) < 4u) break;
                    WORD ace_sz = tt_rd16_le(p + 2);
                    if (ace_sz < 8u || (size_t)ace_sz > (size_t)(lim - p)) break;
                    if (p[0] == 0x11) tt_wr32_le(p + 4, tt_rd32_le(p + 4) | 2u /* SYSTEM_MANDATORY_LABEL_NO_READ_UP */);
                    p += ace_sz;
                }
            }
        }
    }
    return what != 0;
}
static bool inherits_any(const eff_dacl &d, bool container)
{
    if (d.null || d.acl.size() < sizeof(ACL_)) return false;
    const ACL_ *a = (const ACL_ *)d.acl.data();
    if (a->AclSize < sizeof(ACL_) || a->AclSize > d.acl.size()) return false;
    const BYTE *p = (const BYTE *)(a + 1), *lim = (const BYTE *)a + a->AclSize;
    for (WORD i = 0; i < a->AceCount; i++) {
        if ((size_t)(lim - p) < 4u) break;
        WORD ace_sz = tt_rd16_le(p + 2);
        if (ace_sz < 4u || (size_t)ace_sz > (size_t)(lim - p)) break;
        if (p[1] & (container ? 0x03 : 0x01)) return true;
        p += ace_sz;
    }
    return false;
}
static DWORD file_created(int fd, const std::string &path, bool dir, const void *sa)
{
    sd_snap in;
    if (path.empty() || !creation_sd(sa, in)) return 0;
    std::string up = parent_dir(path);
    bool pi = (in.ctrl & 0xC) == 0xC && inherits_any(up.empty() ? profile_root() : dir_dacl(up), dir);
    set_parts sp;
    if (!creation_parts(in, &file_mapping, pi, sp)) return 0;
    return write_sd(fd, fd >= 0 ? nullptr : path.c_str(), sp.v, sp.dyn);
}
/* CreateFile made a new file: it keeps what the creator's descriptor says */
DWORD tt_sd_file_created(HANDLE h, const void *sa)
{
    if (!sa_has_sd(sa)) return 0;
    tt::Ref r = tt::handle(h, TT_OBJ_FILE);
    if (!r || r->u.file.fd < 0 || r->u.file.pipe || r->u.file.sock) return 0;
    struct stat st;
    if (!fstat(r->u.file.fd, &st) && S_ISFIFO(st.st_mode)) { tt_object_created(r.get(), sa); return 0; }
    tt::Malloc<char> fp(tt_file_path_dup(r.get()));
    return file_created(r->u.file.fd, fd_path(r->u.file.fd, fp), r->u.file.is_dir, sa);
}
DWORD tt_sd_path_created(int fd, const char *upath, bool dir, const void *sa) { return sa_has_sd(sa) ? file_created(fd, fd >= 0 ? fd_path(fd, upath) : upath, dir, sa) : 0; }
/* a new kernel object's descriptor: the creator's parts, the token's defaults for the others; empty: all defaults */
static std::vector<BYTE> kobj_creation_sd(const void *sa, const GENERIC_MAPPING_ *map, bool proc_or_thr = false)
{
    sd_snap in;
    set_parts sp;
    if (!creation_sd(sa, in)) return {};
    creation_parts(in, map, false, sp, proc_or_thr);
    sd_view &v = sp.v;
    sid_buf owner, group;
    eff_dacl d;
    if (!v.part[0] || !v.part[1]) {
        TokRef t((HANDLE)(LONG_PTR)-6);
        if (!v.part[0]) { owner = token_owner_sid(t.t); v.part[0] = owner.b; }
        if (!v.part[1]) { { tt::SysvScopedLock l(t->lock); group = t->group; } v.part[1] = group.b; }
    }
    if (!(v.ctrl & 0x4)) { d = default_dacl(map); v.part[3] = d.null ? NULL : d.acl.data(); v.ctrl |= 0x4; }
    return build_sd(v, 0xF);
}
/* Build initial self-relative SD for a newly created kernel object before publishing to shared/namespace state. */
bool tt_sa_build_sd_for_type(int obj_type, int custom_kind, const void *sa, std::vector<BYTE> *out)
{
    if (!out) return false;
    std::vector<BYTE> b = kobj_creation_sd(sa, kobj_mapping_type(obj_type, custom_kind),
                                           obj_type == TT_OBJ_PROCESS || obj_type == TT_OBJ_THREAD);
    if (b.empty()) return false;
    *out = std::move(b);
    return true;
}
/* a descriptor out of OBJECT_ATTRIBUTES: the program's memory is read once */
NTSTATUS tt_sd_for_new(const void *sd, int obj_type, int custom_kind, std::vector<BYTE> *out)
{
    out->clear();
    if (!sd) return 0;
    NTSTATUS st = 0;
    if (!probe_sd_read((const SD_ *)sd, &st)) return st;
    const SA_ box = { sizeof box, (SD_ *)const_cast<void *>(sd), FALSE };
    const void *sa = &box;
    tt_sa_copy own;
    if (DWORD e = own.check(sa)) return tt_sa_status(e, (NTSTATUS)0xC000000D);
    tt_sa_build_sd_for_type(obj_type, custom_kind, sa, out);
    return 0;
}
/* a new kernel object: the creator's descriptor over the token's defaults */
void tt_object_created(tt_object *o, const void *sa)
{
    if (!o || !sa_has_sd(sa)) return;
    std::vector<BYTE> b = kobj_creation_sd(sa, kobj_mapping(o), o->type == TT_OBJ_PROCESS || o->type == TT_OBJ_THREAD);
    if (!b.empty() && kobj_put(o, std::move(b))) local_sd(o, NULL);
}
/* Adopt initial CreateProcess lpProcessAttributes / lpThreadAttributes SDs on child startup. */
void tt_self_proc_sd_adopt(const BYTE *data, size_t len)
{
    if (!data || len < 20 || len > TT_SD_MAX) return;
    sd_view v;
    if (!view_sd((const SD_ *)data, len, v)) return;
    own_proc_put(std::vector<BYTE>(data, data + len), true);
}
void tt_self_thr_sd_adopt(const BYTE *data, size_t len)   /* of the calling thread */
{
    if (!data || len < 20 || len > TT_SD_MAX) return;
    sd_view v;
    if (!view_sd((const SD_ *)data, len, v)) return;
    tt_thread *t = tt_current();
    extern DWORD tt_thread_id(tt_thread *t);
    const DWORD tid = tt_thread_id(t);
    std::vector<BYTE> b(data, data + len);
    tt::SysvScopedLock own(own_sd_lock);
    std::vector<BYTE> cur;
    /* Keep any SD already published or updated by a CREATE_SUSPENDED parent before win_main_thread ran */
    if (tt_proclist_sd_get(nullptr, 0, 0, tid, &cur)) b = std::move(cur);
    else tt_proclist_sd_put(nullptr, 0, 0, tid, b);
    tt::SysvScopedLock l(objsd_lock);
    auto it = self_thr_sds.find(t->serial);
    if (it != self_thr_sds.end()) {
        it->second = std::move(b);
    } else if (tt::try_hash_insert_probe(self_thr_sds)) {
        self_thr_sds.emplace(t->serial, std::move(b));
        self_thr_sds_count.store(self_thr_sds.size(), std::memory_order_release);
    }
}
/* Default unlabeled object (Medium IL 0x2000 or default_label, mic_policy) + impersonation & default-DACL checks. */
static DWORD unlabeled_mic_access_check(const GENERIC_MAPPING_ *m, DWORD desired, DWORD eff, int tok_mode,
                                        DWORD *granted_out, DWORD default_label = 8192u, DWORD mic_policy = 1u,
                                        bool check_default_dacl = true)
{
    const bool max = (desired & 0x02000000u) != 0;
    const DWORD want = eff | (desired & 0x01000000u);
    if (!want && !max) return ERROR_ACCESS_DENIED;
    TokRef tok((HANDLE)(LONG_PTR)tok_mode);
    DWORD g = max ? (m->GenericAll | want) : want;
    if (!tok) {
        if (tok_mode != -5) return ERROR_ACCESS_DENIED;
        if (granted_out) *granted_out = g;
        return 0;
    }
    if (token_type_imp(tok.t) && (tok.t->kind & 0xFFu) < 2u /* SecurityImpersonation */)
        return ERROR_ACCESS_DENIED;
    if ((desired & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) &&
        ((tok.t->kind & IMP_ANONYMOUS) || !token_priv_enabled(tok.t, 8 /* SeSecurityPrivilege */)))
        return 1314 /* ERROR_PRIVILEGE_NOT_HELD */;
    bool need_dacl = false;
    DWORD level = 0;
    {
        tt::SysvScopedLock l(tok->lock);
        need_dacl = check_default_dacl && (tok->appcontainer || tok->nrestrict > 0 || (tok->kind & IMP_ANONYMOUS) != 0);
        level = (tok->kind & IMP_ANONYMOUS) ? 0u : token_effective_il_locked(tok.t);
    }
    if (need_dacl) {
        sid_buf own = user_sid(), grp = none_group_sid();
        std::vector<BYTE> dd = token_default_dacl(process_token());
        std::vector<BYTE> md = dd.empty() ? std::vector<BYTE>{} : mapped_acl((const ACL_ *)dd.data(), m);
        BYTE lsacl[28];
        sd_view v = {};
        v.part[0] = own.b;
        v.part[1] = grp.b;
        v.part[3] = md.empty() ? NULL : md.data();
        v.ctrl = 0x0004;
        if (default_label != 8192u) {
            memset(lsacl, 0, sizeof lsacl);
            lsacl[0] = 2; tt_wr16_le(lsacl + 2, 28); tt_wr16_le(lsacl + 4, 1);
            lsacl[8] = 0x11 /* SYSTEM_MANDATORY_LABEL_ACE_TYPE */;
            tt_wr16_le(lsacl + 10, 20);
            tt_wr32_le(lsacl + 12, mic_policy);
            lsacl[16] = 1; lsacl[17] = 1; lsacl[23] = 16; /* S-1-16-<default_label> */
            tt_wr32_le(lsacl + 24, default_label);
            v.part[2] = lsacl;
            v.ctrl |= 0x0010;
        }
        DWORD dg = 0;
        if (DWORD e = object_access_tok(v, desired, m, &dg, tok_mode)) return e;
        g = dg;
        if (default_label == 8192u && mic_policy != 1u && default_label > level) {
            g &= ~tt_mic_denied(mic_policy, m->GenericRead, m->GenericWrite, m->GenericExecute);
            if ((want & ~g) || (max && !g)) return ERROR_ACCESS_DENIED;
        }
        if (granted_out) *granted_out = g;
        return 0;
    }
    if (default_label > level) {
        g &= ~tt_mic_denied(mic_policy, m->GenericRead, m->GenericWrite, m->GenericExecute);
        if ((want & ~g) || (max && !g)) return ERROR_ACCESS_DENIED;
    }
    if (granted_out) *granted_out = g;
    return 0;
}
/* access check against a raw self-relative SD buffer; tok_mode: -6 effective, -5 thread imp only, -4 process primary */
static DWORD sd_buf_access_check_tok(const std::vector<BYTE> &st, int obj_type, int custom_kind, DWORD desired, int tok_mode,
                                     DWORD *granted_out, DWORD default_label = 8192u, bool check_default_dacl = true)
{
    if (granted_out) *granted_out = 0;
    const GENERIC_MAPPING_ *m = kobj_mapping_type(obj_type, custom_kind);
    DWORD valid = m->GenericAll;
    if (obj_type == TT_OBJ_MAPPING || obj_type == TT_OBJ_KEY ||
        (obj_type == TT_OBJ_CUSTOM && (custom_kind == 'K' || custom_kind == TT_CK_TOOLHELP || custom_kind == TT_CK_PSS_SNAP ||
                                       custom_kind == TT_CK_KEYED_EVENT || custom_kind == TT_WCP_KIND)))
        valid |= 0x00100000u;
    if (desired & ~0xF31FFFFFu) return ERROR_ACCESS_DENIED;
    DWORD eff = desired & 0x001FFFFFu;
    if (desired & 0x80000000u) eff |= m->GenericRead;
    if (desired & 0x40000000u) eff |= m->GenericWrite;
    if (desired & 0x20000000u) eff |= m->GenericExecute;
    if (desired & 0x10000000u) eff |= m->GenericAll;
    if (eff & ~valid) return ERROR_ACCESS_DENIED;
    if (desired & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) {
        TokRef t((HANDLE)(LONG_PTR)tok_mode);
        if (t && token_type_imp(t.t) && (t.t->kind & 0xFFu) < 2u /* SecurityImpersonation */)
            return ERROR_ACCESS_DENIED;
        if (t && ((t.t->kind & IMP_ANONYMOUS) || !token_priv_enabled(t.t, 8 /* SeSecurityPrivilege */)))
            return 1314 /* ERROR_PRIVILEGE_NOT_HELD */;
        if (!t && tok_mode != -5)
            return 1314 /* ERROR_PRIVILEGE_NOT_HELD */;
    }
    if (st.size() < 20) {
        const DWORD mic_policy = (obj_type == TT_OBJ_PROCESS || obj_type == TT_OBJ_THREAD) ? 3u : 1u;
        return unlabeled_mic_access_check(m, desired, eff, tok_mode, granted_out, default_label, mic_policy, check_default_dacl);
    }
    sd_view v;
    if (!view_sd((const SD_ *)st.data(), st.size(), v)) return ERROR_ACCESS_DENIED;   /* bug: a damaged descriptor allowed everything */
    DWORD granted = 0;
    DWORD e = object_access_tok(v, desired, m, &granted, tok_mode);
    if (!e && granted_out) *granted_out = granted;
    return e;
}
/* access check against a raw self-relative SD buffer (used by pipe/pns/ntobj before handle allocation) */
DWORD tt_sd_buf_access_check(const std::vector<BYTE> &st, int obj_type, int custom_kind, DWORD desired, DWORD *granted_out)
{
    return sd_buf_access_check_tok(st, obj_type, custom_kind, desired, -6, granted_out);
}
/* Effective default mandatory integrity level for an unlabeled kernel object. */
static DWORD default_obj_il(tt_object *o)
{
    if (!o) return 8192u;
    if ((o->type == TT_OBJ_PROCESS && tt_process_is_self(o)) ||
        (o->type == TT_OBJ_THREAD && o->u.thread.t))
        return tt_process_il();
    if (o->type == TT_OBJ_PROCESS || (o->type == TT_OBJ_THREAD && o->u.thread.proc)) {
        const pid_t pid = o->type == TT_OBJ_PROCESS ? o->u.process.pid : o->u.thread.proc->u.process.pid;
        if (pid == getpid()) return tt_process_il();
        DWORD target = 0;
        if (tt_spawn_child_il(pid, &target)) return target;
        uint64_t il = 0;
        return tt_hbroker_vm(pid, TT_VM_IL, 0, 0, 0, 0, 0, &il, NULL) ? 8192u : (DWORD)il;
    }
    if (o->type == TT_OBJ_CUSTOM && o->u.custom.kind == 'K' && o->u.custom.data) {
        token *tk = (token *)o->u.custom.data;
        tt::SysvScopedLock l(tk->lock);
        return (tk->kind & IMP_ANONYMOUS) ? 0u : token_effective_il_locked(tk);
    }
    return 8192u;
}
/* access check against a kernel object's stored SD using explicit token selector (-6/-5/-4) */
DWORD tt_object_access_check_tok(tt_object *o, DWORD desired, int tok_mode, DWORD *granted_out)
{
    if (!o) { if (granted_out) *granted_out = 0; return 0; }
    std::vector<BYTE> sd = kobj_read_sd(o);
    const DWORD def_il = sd.size() < 20 ? default_obj_il(o) : 8192u;
    return sd_buf_access_check_tok(sd, o->type, o->type == TT_OBJ_CUSTOM ? o->u.custom.kind : 0, desired, tok_mode, granted_out, def_il);
}
/* access check against a kernel object's stored SD (0 if no custom SD or access allowed, else error) */
DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out)
{
    (void)thread_only;   /* SIB-SD-1: never skip o->sd on cross-process DuplicateHandle when not impersonating */
    return tt_object_access_check_tok(o, desired, -6, granted_out);
}
/* OpenProcess, OpenThread and their kin: SeDebugPrivilege bypasses both DACL and Mandatory Integrity Label
 * (including unlabeled System-IL processes such as services.exe), except that an OWNER_RIGHTS (S-1-3-4) ACE
 * strips WRITE_DAC/WRITE_OWNER not granted by the DACL (RUN30 sweep474). */
DWORD tt_object_open_check(tt_object *o, DWORD desired, DWORD *granted_out)
{
    std::vector<BYTE> sd = kobj_read_sd(o);
    if (tt_privilege_enabled(20 /* SeDebugPrivilege */)) {
        sd_view v = {};
        if (sd.size() >= 20 && !view_sd((const SD_ *)sd.data(), sd.size(), v)) return ERROR_ACCESS_DENIED;
        DWORD g = 0;
        if (DWORD e = sd_buf_access_check_tok({}, o->type, 0, desired, -6, &g, 0u, false)) return e;
        if (sd.size() >= 20 && dacl_has_owner_rights((const ACL_ *)v.part[3])) {
            DWORD dacl_g = 0;
            object_access_tok(v, 0x02000000u /* MAXIMUM_ALLOWED */, kobj_mapping(o), &dacl_g, -6);
            g &= ~(0x000C0000u & ~dacl_g);
        }
        if (granted_out) *granted_out = g;
        return 0;
    }
    const DWORD def_il = sd.size() < 20 ? default_obj_il(o) : 8192u;
    return sd_buf_access_check_tok(sd, o->type, 0, desired, -6, granted_out, def_il);
}
/* a new handle to a thread of another process, whose rights are *rights so far (0: all): 0, or it does not grant the access */
DWORD tt_rthread_open_check(HANDLE h, DWORD desired, DWORD *rights)
{
    tt::Ref o = tt::handle(h, TT_OBJ_THREAD);
    DWORD g = 0;
    if (!o) return 0;
    if (DWORD e = tt_object_open_check(o.get(), desired, &g)) return e;
    if (desired & 0x02000000u /* MAXIMUM_ALLOWED */) {
        if ((g & 0x001FFFFFu) != 0x001FFFFFu)
            *rights = (*rights ? *rights & (g | ~0x001FFFFFu) : (g & 0x001FFFFFu)) | TT_PROCESS_ACCESS_TRACKED;
    } else {
        DWORD cur = *rights ? (*rights & 0x001FFFFFu) : 0x001FFFFFu;
        DWORD stripped = cur & 0x000C0000u & ~g;
        if (stripped)
            *rights = ((cur & ~stripped) | (*rights & 0x01000000u)) | TT_PROCESS_ACCESS_TRACKED;
    }
    return 0;
}
/* SIB-SD-11 / NH-44 / H32-PERF-02: enforce user.wine.sd xattr DACL (with real owner defaults & TT_SD_DYNAMIC parent inheritance)
 * on existing file/dir opens. Skips FS_KIND_NO_XATTR devices, reads directly into a 512 B stack buffer in a single fgetxattr/getxattr
 * call (avoiding size-0 probe + 2 re-reads), and never falls back to path getxattr when fgetxattr(fd) already returned ENODATA/ENOTSUP. */
extern bool tt_dev_is_no_xattr(dev_t dev);
extern void tt_dev_mark_no_xattr(dev_t dev);
DWORD tt_file_dev_xattr_access_check(int fd, const char *upath, dev_t dev, bool is_dir, DWORD desired, DWORD *granted_out)
{
    if (granted_out) *granted_out = 0;
    if ((fd < 0 && !upath) || !desired) return 0;
    auto unlabeled = [&]() -> DWORD {
        if (desired & ~0xF31FFFFFu) return ERROR_ACCESS_DENIED;
        DWORD eff = map_generic(desired & ~0x03000000u, &file_mapping);
        if (eff & ~file_mapping.GenericAll) return ERROR_ACCESS_DENIED;
        if (!tt_access_limited() && !(desired & 0x01000000u)) {
            if (granted_out) *granted_out = (desired & 0x02000000u) ? file_mapping.GenericAll : eff;
            return 0;
        }
        return unlabeled_mic_access_check(&file_mapping, desired, eff, -6, granted_out, 8192u, 1u, false);
    };
    if (dev && tt_dev_is_no_xattr(dev)) return unlabeled();
    BYTE small[512];
    int use_fd = fd;
    ssize_t r = -1;
    if (use_fd >= 0) {
        r = fgetxattr(use_fd, "user.wine.sd", small, sizeof small);
        if (r < 0 && errno == EBADF && upath) {
            use_fd = -1;   /* O_PATH fd: fall back to path for ERANGE / LONG_SD_REF too */
            r = getxattr(upath, "user.wine.sd", small, sizeof small);
        }
    } else if (upath) {
        r = getxattr(upath, "user.wine.sd", small, sizeof small);
    }
    stored_t st;
    if (r < 0) {
        if (errno == ERANGE) {
            st = stored_sd(use_fd, upath);
        } else {
            if (dev && (errno == ENOTSUP || errno == EOPNOTSUPP || errno == ENOSYS))
                tt_dev_mark_no_xattr(dev);
            return unlabeled();
        }
    } else if (r == 0) {
        return unlabeled();
    } else if (r == 36 /* LONG_SD_REF */ && !memcmp(small, "TSD\x01", 4)) {
        st = stored_sd(use_fd, upath);
    } else {
        st.sd = parse_wine_sd(small, (size_t)r, &st.dyn);
    }
    DWORD err = 0;
    std::vector<BYTE> sd = file_sd_from_stored(use_fd, upath, st, 0x17 /* OWNER | GROUP | DACL | LABEL */, &err, is_dir ? 1 : 0);
    if (err || sd.size() < 20) return unlabeled();
    DWORD g = 0;
    const DWORD wr_only = is_dir ? 0 : 6 /* FILE_WRITE_DATA | FILE_APPEND_DATA */;
    DWORD e = object_access((const SD_ *)sd.data(), desired, &file_mapping, &g, wr_only);
    if (!e && granted_out) *granted_out = g;
    return e;
}
DWORD tt_file_fd_xattr_access_check(int fd, const char *upath, bool is_dir, DWORD desired, DWORD *granted_out)
{
    return tt_file_dev_xattr_access_check(fd, upath, 0, is_dir, desired, granted_out);
}
DWORD tt_file_xattr_access_check(const char *upath, bool is_dir, DWORD desired, DWORD *granted_out)
{
    return tt_file_fd_xattr_access_check(-1, upath, is_dir, desired, granted_out);
}
/* May the image file be started or loaded (desired)? ERROR_ACCESS_DENIED only if an access list that a program set on this very file
 * says no: a file without a descriptor, on a file system that keeps none or with what it inherited is not refused here (PCR-1) */
DWORD tt_file_own_dacl_denies(const char *upath, DWORD desired)
{
    const DWORD e = tt_file_xattr_access_check(upath, false, desired, nullptr);
    if (!e) return 0;
    stored_t st = stored_sd(-1, upath);
    sd_view v;
    if (st.sd.empty() || !view_sd((const SD_ *)st.sd.data(), st.sd.size(), v) || !(v.ctrl & 4) || !v.part[3]) return 0;
    const ACL_ *a = (const ACL_ *)v.part[3];
    if (a->AclSize < sizeof(ACL_)) return 0;
    const BYTE *p = (const BYTE *)(a + 1), *lim = (const BYTE *)a + a->AclSize;
    if (!a->AceCount && !st.dyn) return e;   /* set, and nobody is in it */
    for (WORD i = 0; i < a->AceCount; i++) {
        if ((size_t)(lim - p) < 4u) break;
        WORD ace_sz = tt_rd16_le(p + 2);
        if (ace_sz < 4u || (size_t)ace_sz > (size_t)(lim - p)) break;
        if (!(p[1] & 0x10 /* INHERITED_ACE */)) return e;
        p += ace_sz;
    }
    return 0;
}
/* Resolve a Windows file path via tt_ads_resolve_unix (enforcing verbatim '..' checks) and open a pinned
 * O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK fd so subsequent access checks, xattr reads/writes, and fchmod operate on
 * the same inode without following symlinks. Returns 0 or a Win32 error. */
extern DWORD tt_ads_resolve_unix(const char *wpath, char **out_unix, char **out_base_unix, bool *is_ads);
static DWORD file_open_sec(const char *path, char **u, int *fd_out, int *is_dir = nullptr)
{
    *u = nullptr;
    *fd_out = -1;
    if (!path) return ERROR_INVALID_PARAMETER;
    if (!*path) return 3 /* ERROR_PATH_NOT_FOUND */;
    tt::KeepErrno ke;
    char *p = nullptr;
    if (DWORD ae = tt_ads_resolve_unix(path, &p, nullptr, nullptr)) return ae;
    if (!p) return 3 /* ERROR_PATH_NOT_FOUND */;
    int fd = -1;
    do { fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    if (fd < 0 && errno == ELOOP && drive_root(p)) {
        do { fd = open(p, O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    }
    struct stat st{};
    if (fd < 0 || fstat(fd, &st) != 0) {
        int oe = errno;
        if (fd >= 0) close(fd);
        DWORD e = oe == ENOTDIR ? 3 : oe == ENOENT ? 2 /* ERROR_FILE_NOT_FOUND */ : oe == ELOOP ? ERROR_ACCESS_DENIED : tt_errno_to_win(oe);
        if (e == 2) {   /* a missing directory on the way: ERROR_PATH_NOT_FOUND */
            char *slash = strrchr(p, '/');
            if (slash && slash != p) { *slash = 0; if (stat(p, &st)) e = 3; }
        }
        free(p);
        return e;
    }
    *u = p;
    *fd_out = fd;
    if (is_dir) *is_dir = S_ISDIR(st.st_mode);
    return 0;
}
/* Enforce file DACL + Mandatory Integrity Level for Get/SetFileSecurity and Get/SetNamedSecurityInfo(SE_FILE_OBJECT).
 * Evaluates the full effective SD (including inherited parent DACL and default Medium IL when no xattr is stored)
 * and honors SeSecurityPrivilege, SeTakeOwnershipPrivilege, SeRestorePrivilege (Set*), and SeBackupPrivilege (Get*). */
DWORD tt_sec_info_rights(DWORD what, bool set);
static DWORD file_sec_access_check(int fd, const char *upath, const stored_t &st, bool is_dir, DWORD what, bool set)
{
    const DWORD need = tt_sec_info_rights(what, set);
    if (!need) return 0;
    if ((need & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !priv_enabled(8 /* SeSecurityPrivilege */))
        return ERROR_PRIVILEGE_NOT_HELD;

    DWORD err = 0;
    std::vector<BYTE> sd = file_sd_from_stored(fd, upath, st, 0x17 /* OWNER | GROUP | DACL | LABEL */, &err, is_dir ? 1 : 0);
    if (err) return err;
    if (sd.size() < 20) return ERROR_ACCESS_DENIED;
    sd_view v{};
    if (!view_sd((const SD_ *)sd.data(), sd.size(), v)) return ERROR_ACCESS_DENIED;

    DWORD dacl_need = need;
    if (set && priv_enabled(18 /* SeRestorePrivilege */))
        dacl_need &= ~(0x00040000u /* WRITE_DAC */ | 0x00080000u /* WRITE_OWNER */);
    if (!set && priv_enabled(17 /* SeBackupPrivilege */))
        dacl_need &= ~0x00020000u /* READ_CONTROL */;
    if (dacl_need) {
        DWORD g = 0;
        const DWORD wr_only = is_dir ? 0 : 6 /* FILE_WRITE_DATA | FILE_APPEND_DATA */;
        if (DWORD e = object_access_tok(v, dacl_need, &file_mapping, &g, -6, true, wr_only))
            return e;
    }

    /* Enforce NO_WRITE_UP explicitly for WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY
     * (covers the SeRestorePrivilege path where dacl_need cleared WRITE_DAC/WRITE_OWNER). */
    if (need & 0x010C0000u) {
        DWORD label = 8192u /* Medium */, policy = 1u /* SYSTEM_MANDATORY_LABEL_NO_WRITE_UP */;
        if (const ACL_ *s = (const ACL_ *)v.part[2]; s && s->AclSize >= sizeof(ACL_)) {
            const BYTE *p = (const BYTE *)(s + 1), *lim = (const BYTE *)s + s->AclSize;
            for (WORD i = 0; i < s->AceCount; i++) {
                if ((size_t)(lim - p) < 4u) break;
                WORD sz = tt_rd16_le(p + 2);
                if (sz < 4u || (size_t)sz > (size_t)(lim - p)) break;
                if (p[0] == 0x11 && !(p[1] & 0x08) && sz >= 20u && p[9] >= 1 && (size_t)sz >= 16u + 4u * (size_t)p[9]) {
                    policy = tt_rd32_le(p + 4);
                    label = tt_rd32_le(p + 8 + 8 + 4 * (p[9] - 1));
                    break;
                }
                p += sz;
            }
        }
        DWORD level = caller_il_rid();
        bool appcontainer = false;
        {
            TokRef t((HANDLE)(LONG_PTR)-6);
            if (!t) return ERROR_ACCESS_DENIED;
            if (token_type_imp(t.t) && (t.t->kind & 0xFFu) < 2u /* SecurityImpersonation */)
                return ERROR_ACCESS_DENIED;
            tt::SysvScopedLock l(t->lock);
            if (t->kind & IMP_ANONYMOUS) level = 0;
            appcontainer = t->appcontainer;
        }
        if (appcontainer && level >= 4096u && level < 8192u && label <= 8192u)
            level = 8192u;
        if (label > level && (policy & 1u))
            return ERROR_ACCESS_DENIED;
    }
    return 0;
}
/* ---- registry keys (registry.cpp keeps each key's stored descriptor in the hive) */
/* the stored descriptors of a key and its ancestors (the key's first, up to its hive's root), whether each inherits
 * live, and its kind: 0 HKLM, 1 the user's hive, 2 HKCU\Software\AppDataLow, 3 below it; false: not an open key */
bool tt_key_sd_chain(HANDLE k, std::vector<std::vector<BYTE>> *sds, std::vector<char> *dyn, int *kind);   /* registry.cpp */
LONG tt_key_sd_put(HANDLE k, const std::vector<BYTE> &sd, bool dyn);
DWORD tt_key_need(HANDLE k, DWORD rights);   /* registry.cpp: the handle grants them (0) or ERROR_ACCESS_DENIED */
/* the rights Get/SetSecurityInfo of `what` need on the object (Windows: READ_CONTROL; WRITE_OWNER, WRITE_DAC,
 * ACCESS_SYSTEM_SECURITY; a label is written with WRITE_OWNER) */
DWORD tt_sec_info_rights(DWORD what, bool set)
{
    DWORD r = 0;
    if (!set) return (what & 0x17 ? 0x20000 : 0) | (what & 8 ? 0x01000000 : 0);
    if (what & 0x13) r |= 0x80000;
    if (what & 4) r |= 0x40000;
    if (what & 8) r |= 0x01000000;
    return r;
}
/* a key's descriptor from its chain: stored parts over the defaults of tt_key_security; the DACL inherits from the
 * nearest ancestor with a stored DACL (keys are containers), else it is the default. The mandatory label: its own,
 * else an ancestor's container-inheritable one, else Low below HKCU\Software\AppDataLow (S:(ML;OICI;NW;;;LW), as
 * Windows labels it), else none (Medium) */
static std::vector<BYTE> key_sd_of(const std::vector<std::vector<BYTE>> &chain, const std::vector<char> &dyn, int kind, DWORD what, DWORD *err)
{
    *err = 0;
    std::vector<BYTE> def = tt_key_security(7, kind != 0);
    sd_view v; view_sd((const SD_ *)def.data(), def.size(), v);
    sd_view own = {};
    bool have_own = !chain.empty() && !chain[0].empty() && view_sd((const SD_ *)chain[0].data(), chain[0].size(), own);
    if (have_own) {
        if (own.part[0]) v.part[0] = own.part[0];
        if (own.part[1]) v.part[1] = own.part[1];
        if (own.ctrl & 0x10) { v.part[2] = own.part[2]; v.ctrl |= own.ctrl & part_ctrl[2]; }
    }
    std::vector<BYTE> lab;
    if ((what & 0x10) && !(what & 8) && !(have_own && (own.ctrl & 0x10) && own.part[2])) {
        const BYTE *ace = nullptr;
        for (size_t i = 1; i < chain.size() && !ace; i++) {
            sd_view s = {};
            if (chain[i].empty() || !view_sd((const SD_ *)chain[i].data(), chain[i].size(), s) || !(s.ctrl & 0x10) || !s.part[2]) continue;
            const ACL_ *sacl = (const ACL_ *)s.part[2];
            if (sacl->AclSize < sizeof(ACL_)) continue;
            const BYTE *p = (const BYTE *)(sacl + 1), *lim = (const BYTE *)sacl + sacl->AclSize;
            for (WORD j = 0; j < sacl->AceCount; j++) {
                if ((size_t)(lim - p) < 4u) break;
                WORD ace_sz = tt_rd16_le(p + 2);
                if (ace_sz < 4u || (size_t)ace_sz > (size_t)(lim - p)) break;
                if (p[0] == 0x11 && (p[1] & 2 /* CONTAINER_INHERIT_ACE */)) { ace = p; break; }
                p += ace_sz;
            }
        }
        sid_buf low = make_sid(16, { 4096 });
        BYTE mine[8 + 12];
        if (!ace && kind >= 2) {
            mine[0] = 0x11; mine[1] = 3; tt_wr16_le(mine + 2, (WORD)sizeof mine); tt_wr32_le(mine + 4, 1u /* NO_WRITE_UP */);
            memcpy(mine + 8, low.b, 12);
            ace = mine;
        }
        if (ace) {
            WORD l = tt_rd16_le(ace + 2);
            lab.assign(8, 0);
            lab.insert(lab.end(), ace, ace + l);
            lab[8 + 1] = (BYTE)((ace[1] & 3) | (kind == 2 && ace == mine ? 0 : 0x10 /* INHERITED_ACE */));
            lab[0] = 2; tt_wr16_le(&lab[2], (WORD)lab.size()); tt_wr16_le(&lab[4], 1);
            v.part[2] = lab.data(); v.ctrl |= 0x10;
        }
    }
    eff_dacl d;
    int top = -1;
    for (size_t i = 0; i < chain.size(); i++) if (!chain[i].empty() && (((const SD_ *)chain[i].data())->Control & 4)) top = (int)i;
    if (top >= 0 && (what & 4)) {
        eff_dacl parent; parent.acl.assign(v.part[3], v.part[3] + ((const ACL_ *)v.part[3])->AclSize);
        acl_overflow = false;
        for (int i = top; i >= 0; i--) {
            sd_view s = {}; bool h = !chain[i].empty() && view_sd((const SD_ *)chain[i].data(), chain[i].size(), s);
            const BYTE *o = h && s.part[0] ? s.part[0] : v.part[0], *g = h && s.part[1] ? s.part[1] : v.part[1];
            parent = compose_dacl(h ? s.part[3] : NULL, h && (s.ctrl & 4), h ? s.ctrl : 0, dyn[i], &parent, true, o, g, &key_mapping);
        }
        if (acl_overflow) { *err = 1336 /* ERROR_INVALID_ACL */; return {}; }
        d = parent;
        v.part[3] = d.null ? NULL : d.acl.data();
        v.ctrl = (WORD)((v.ctrl & ~part_ctrl[3]) | 0x4 | d.ctrl);
    }
    return finish_sd(v, what, nullptr);
}
static std::vector<BYTE> key_sd_handle(HANDLE k, DWORD what, DWORD *err, bool sacl_by_priv)
{
    *err = 0;
    DWORD need = tt_sec_info_rights(sacl_by_priv ? (what & ~8u) : what, false);
    std::vector<std::vector<BYTE>> chain; std::vector<char> dyn; int kind = 0;
    if (!tt_key_sd_chain(k, &chain, &dyn, &kind)) {
        DWORD e = tt_key_need(k, need);
        if (e == 1018 /* ERROR_KEY_DELETED */ && sacl_by_priv && (what & 8) && !priv_enabled(8 /* SeSecurityPrivilege */))
            e = ERROR_PRIVILEGE_NOT_HELD;
        *err = e ? e : ERROR_INVALID_HANDLE;
        return {};
    }
    if (sacl_by_priv && (what & 8) && !priv_enabled(8 /* SeSecurityPrivilege */)) {
        *err = ERROR_PRIVILEGE_NOT_HELD; return {};
    }
    if (DWORD e = tt_key_need(k, need)) { *err = e; return {}; }
    return key_sd_of(chain, dyn, kind, what, err);
}
std::vector<BYTE> tt_key_sd(HANDLE k, DWORD what, DWORD *err)
{
    return key_sd_handle(k, what, err, false);
}
/* the access check of a key (registry.cpp, its chain as tt_key_sd_chain): 0 with the granted rights, or the error */
DWORD tt_key_access(const std::vector<std::vector<BYTE>> &chain, const std::vector<char> &dyn, int kind, DWORD desired, DWORD *granted)
{
    DWORD e;
    std::vector<BYTE> sd = key_sd_of(chain, dyn, kind, 0x17, &e);
    if (e) return e;
    return object_access((const SD_ *)sd.data(), desired, &key_mapping, granted, 0x00010006 /* DELETE | KEY_SET_VALUE | KEY_CREATE_SUB_KEY */);
}
/* merges the parts in `what` into what the key has stored; autoinh as store_sd */
static DWORD key_store_handle(HANDLE k, DWORD what, const void *sdp, bool autoinh, bool sacl_by_priv)
{
    const SD_ *sd = (const SD_ *)sdp;
    sd_snap in;
    what &= 0x1F;
    if (DWORD e = check_set_sd(sd, what, in, false)) return e;
    std::vector<std::vector<BYTE>> chain; std::vector<char> dyn; int kind = 0;
    if (!tt_key_sd_chain(k, &chain, &dyn, &kind)) {
        DWORD need = tt_sec_info_rights(sacl_by_priv ? (what & ~8u) : what, true);
        DWORD e = tt_key_need(k, need);
        if (e == 1018 /* ERROR_KEY_DELETED */ && sacl_by_priv && (what & 8) && !priv_enabled(8 /* SeSecurityPrivilege */))
            return ERROR_PRIVILEGE_NOT_HELD;
        return e ? e : ERROR_INVALID_HANDLE;
    }
    if (!what) return 0;
    if (sacl_by_priv && (what & 8) && !priv_enabled(8 /* SeSecurityPrivilege */)) return ERROR_PRIVILEGE_NOT_HELD;
    if (DWORD e = tt_key_need(k, tt_sec_info_rights(sacl_by_priv ? (what & ~8u) : what, true))) return e;
    set_parts sp; prepare_parts(in, what & 0xF, &key_mapping, autoinh, sp);
    sd_view v = {};
    bool d = !dyn.empty() && dyn[0];
    if (!chain[0].empty()) view_sd((const SD_ *)chain[0].data(), chain[0].size(), v), v.ctrl = ((const SD_ *)chain[0].data())->Control;
    for (int i = 0; i < 4; i++) if (what & info_bit(i)) { v.part[i] = sp.v.part[i]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[i]) | (sp.v.ctrl & part_ctrl[i])); }
    /* LABEL_SECURITY_INFORMATION alone: the label ACEs (as store_sd) */
    std::vector<BYTE> lab;
    if ((what & 0x10) && !(what & 8)) {
        acl_overflow = false;
        lab = merge_labels((v.ctrl & 0x10) ? (const ACL_ *)v.part[2] : NULL, (in.ctrl & 0x10) ? (const ACL_ *)in.part[2] : NULL);
        if (acl_overflow) return 1336 /* ERROR_INVALID_ACL */;
        v.part[2] = lab.data(); v.ctrl = (WORD)((v.ctrl & ~0x0800u) | 0x10u);
    }
    if (what & 4) d = sp.dyn;
    return (DWORD)tt_key_sd_put(k, build_sd(v, 0xF), d);
}
DWORD tt_key_store(HANDLE k, DWORD what, const void *sdp, bool autoinh)
{
    return key_store_handle(k, what, sdp, autoinh, false);
}
/* initial SD for a new key created with SECURITY_ATTRIBUTES (registry.cpp commits it atomically with OP_CREATE) */
bool tt_key_creation_sd(const void *sa, std::vector<BYTE> *sd, bool *dyn)
{
    sd_snap in;
    set_parts sp;
    if (!creation_sd(sa, in) || !creation_parts(in, &key_mapping, true, sp)) return false;
    *sd = build_sd(sp.v, 0xF);
    *dyn = sp.dyn;
    return true;
}
/* "MACHINE\Software", "CURRENT_USER\...", "CLASSES_ROOT\...", "USERS\..." (GetNamedSecurityInfo's key names) */
#define SEC_OBJ_CACHED_API(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
static HANDLE open_named_key(const char *n, int type, DWORD access, DWORD *err)
{
    static const struct { const char *p; uintptr_t k; } roots[] = { { "CLASSES_ROOT", 0x80000000 }, { "CURRENT_USER", 0x80000001 }, { "MACHINE", 0x80000002 },
                                                                     { "USERS", 0x80000003 }, { "CURRENT_CONFIG", 0x80000005 } };
    /* n is UTF-8 (the A entry points converted it): RegOpenKeyExW, never the A function (bug: a
     * non-ASCII key name was converted from the ANSI code page a second time) */
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    open_t op = (open_t)SEC_OBJ_CACHED_API("advapi32", "RegOpenKeyExW");
    DWORD view = type == 12 /* SE_REGISTRY_WOW64_32KEY */ ? 0x0200u /* KEY_WOW64_32KEY */
               : type == 13 /* SE_REGISTRY_WOW64_64KEY */ ? 0x0100u /* KEY_WOW64_64KEY */ : 0u;
    for (auto &r : roots) {
        size_t l = strlen(r.p);
        if (strncasecmp(n, r.p, l) || (n[l] && n[l] != '\\')) continue;
        HANDLE h = NULL;
        tt::U16 sub(n[l] ? n + l + 1 : "");
        LONG e = op ? op((HANDLE)(LONG_PTR)(LONG)r.k, sub, 0, (access ? access : 0x20000 /* READ_CONTROL */) | view, &h) : ERROR_INVALID_FUNCTION;
        if (e) { *err = (DWORD)e; return NULL; }
        return h;
    }
    *err = ERROR_INVALID_PARAMETER;
    return NULL;
}
extern bool tt_user_object_get_flags(HANDLE h, DWORD *flags_out);
/* handles without a tt_object slot that security calls accept: pseudo-handles, pseudo-tokens, window stations and desktops */
static bool known_handle(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1 || h == (HANDLE)(LONG_PTR)-2) return true;
    if (tt_is_pseudo_token(h) && is_token(h)) return true;
    if ((uintptr_t)h - 0x4E00u < 64u) return true;   /* user32_misc.cpp's legacy window stations and desktops */
    if ((uintptr_t)h >= 0x4E000000u && (uintptr_t)h < 0x50000000u) {
        DWORD fl = 0;
        return tt_user_object_get_flags(h, &fl);
    }
    return false;
}
/* GetSecurityInfo/GetNamedSecurityInfo: one LocalAlloc block, the part pointers point into it */
static DWORD return_sd(const std::vector<BYTE> &k, DWORD what, void **owner, void **group, void **dacl, void **sacl, void **sd)
{
    if (!sd && (((what & 1) && !owner) || ((what & 2) && !group) || ((what & 4) && !dacl) || ((what & 0x18) && !sacl))) return ERROR_INVALID_PARAMETER;
    if (((what & 1) && owner && !tt_mem_writable(owner, sizeof *owner)) ||
        ((what & 2) && group && !tt_mem_writable(group, sizeof *group)) ||
        ((what & 4) && dacl && !tt_mem_writable(dacl, sizeof *dacl)) ||
        ((what & 0x18) && sacl && !tt_mem_writable(sacl, sizeof *sacl)) ||
        (sd && !tt_mem_writable(sd, sizeof *sd)))
        return 998 /* ERROR_NOACCESS */;
    BYTE *b = (BYTE *)tt_local_alloc(k.size(), false);
    if (!b) return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(b, k.data(), k.size());
    const DWORD *off = (const DWORD *)(b + 4);
    void *v_owner = off[0] ? b + off[0] : NULL;
    void *v_group = off[1] ? b + off[1] : NULL;
    void *v_dacl  = off[3] ? b + off[3] : NULL;
    void *v_sacl  = off[2] ? b + off[2] : NULL;
    bool p_o = false, p_g = false, p_d = false, p_s = false;
    bool ok = true;
    if (ok && (what & 1) && owner) { ok = tt_poke(owner, v_owner); p_o = ok; }
    if (ok && (what & 2) && group) { ok = tt_poke(group, v_group); p_g = ok; }
    if (ok && (what & 4) && dacl)  { ok = tt_poke(dacl, v_dacl);   p_d = ok; }
    if (ok && (what & 0x18) && sacl) { ok = tt_poke(sacl, v_sacl); p_s = ok; }
    if (ok && sd) { ok = tt_poke(sd, (void *)b); }
    if (!ok) {
        if (p_o) tt_poke(owner, (void *)nullptr);
        if (p_g) tt_poke(group, (void *)nullptr);
        if (p_d) tt_poke(dacl, (void *)nullptr);
        if (p_s) tt_poke(sacl, (void *)nullptr);
        tt_LocalFree(b);
        return 998 /* ERROR_NOACCESS */;
    }
    return 0;
}
static bool read_w_u8(const WCHAR *s, std::string &out, bool &present, DWORD *err)
{
    out.clear(); present = false;
    std::u16string w;
    switch (tt_peek_cstr_u16(s, w, 32768, false)) {
    case TT_PROBE_STR_NULL:     return true;
    case TT_PROBE_STR_FAULT:    *err = 998 /* ERROR_NOACCESS */; return false;
    case TT_PROBE_STR_TOO_LONG: *err = ERROR_INVALID_PARAMETER; return false;
    case TT_PROBE_STR_OOM:      *err = ERROR_NOT_ENOUGH_MEMORY; return false;
    case TT_PROBE_STR_OK:       break;
    }
    char *u = tt_w2u((const WCHAR *)w.c_str(), -1);
    if (!u) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    out = u; free(u); present = true;
    return true;
}
static bool read_a_u8(const char *s, std::string &out, bool &present, DWORD *err, unsigned cp = tt_acp)
{
    out.clear(); present = false;
    std::string raw;
    switch (tt_peek_cstr_u8(s, raw, 32768, false)) {
    case TT_PROBE_STR_NULL:     return true;
    case TT_PROBE_STR_FAULT:    *err = 998 /* ERROR_NOACCESS */; return false;
    case TT_PROBE_STR_TOO_LONG: *err = ERROR_INVALID_PARAMETER; return false;
    case TT_PROBE_STR_OOM:      *err = ERROR_NOT_ENOUGH_MEMORY; return false;
    case TT_PROBE_STR_OK:       break;
    }
    tt::AU au(raw.c_str(), cp);
    if (!au.c_str()) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    out = au.c_str(); present = true;
    return true;
}
static bool is_registry_type(int type) { return type == 4 /* SE_REGISTRY_KEY */ || type == 12 /* SE_REGISTRY_WOW64_32KEY */ || type == 13 /* SE_REGISTRY_WOW64_64KEY */; }
static bool is_file_object(const tt::Ref &r)
{
    if (!r || r->type != TT_OBJ_FILE || r->u.file.fd < 0 || r->u.file.pipe || r->u.file.sock) return false;
    struct stat st;
    return !fstat(r->u.file.fd, &st) && !S_ISFIFO(st.st_mode);
}
/* Windows references the object with the rights tt_sec_info_rights names (READ_CONTROL to read a descriptor,
 * WRITE_DAC / WRITE_OWNER to change it, ACCESS_SYSTEM_SECURITY for SACL): a handle must grant them (ERROR_ACCESS_DENIED). */
static DWORD handle_sec_access(DWORD raw, const tt_object *o, DWORD what, bool set)
{
    DWORD need_all = tt_sec_info_rights(what, set);
    if (!need_all) return 0;
    if ((need_all & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !(raw & 0x01000000u))
        return ERROR_ACCESS_DENIED;
    DWORD need = need_all & 0x001FFFFFu;
    if (!o || !need) return 0;
    if (o->type == TT_OBJ_PROCESS || o->type == TT_OBJ_THREAD) {
        if (!(raw & TT_PROCESS_ACCESS_TRACKED)) return 0;
    } else if (!raw) return 0;
    return (raw & need) == need ? 0 : ERROR_ACCESS_DENIED;
}
/* the descriptor of a handle's object */
static std::vector<BYTE> sd_for_handle(HANDLE h, int type, DWORD what, DWORD *err)
{
    *err = 0;
    if (is_registry_type(type)) {
        if (((ULONG_PTR)h & 0xFFFFFFFFu) == 0x80000006u /* HKEY_DYN_DATA */) { *err = 120 /* ERROR_CALL_NOT_IMPLEMENTED */; return {}; }
        /* Win11 GetSecurityInfo(SE_REGISTRY_KEY, SACL) enforces SeSecurityPrivilege rather than handle ACCESS_SYSTEM_SECURITY */
        return key_sd_handle(h, what, err, true);
    }
    if (type != 0 && type != 6 /* SE_KERNEL_OBJECT */ && type != 11 /* SE_WMIGUID_OBJECT */ &&
        (h == (HANDLE)(LONG_PTR)-1 || h == (HANDLE)(LONG_PTR)-2 || tt_is_pseudo_token(h))) {
        *err = ERROR_INVALID_HANDLE; return {};
    }
    DWORD raw = 0;
    tt::Ref r = tt_ref_rights(h, 0, &raw);
    if (!r && !known_handle(h)) { *err = ERROR_INVALID_HANDLE; return {}; }
    if (tt_console_is_any_handle(h)) { *err = 50 /* ERROR_NOT_SUPPORTED */; return {}; }
    if (r && r->type == TT_OBJ_FILE && r->u.file.pipe) {
        extern bool tt_pipe_client_disconnected(const tt_object *o);
        if (tt_pipe_client_disconnected(r.get())) { *err = 233 /* ERROR_PIPE_NOT_CONNECTED */; return {}; }
    }
    if (!r || r->type != TT_OBJ_KEY) if (DWORD e = handle_sec_access(raw, r.get(), what, false)) { *err = e; return {}; }
    if (is_file_object(r)) { tt::Malloc<char> fp(tt_file_path_dup(r.get())); return file_sd(r->u.file.fd, fp, what, err, r->u.file.is_dir); }
    if (r && r->type == TT_OBJ_KEY) return tt_key_sd(h, what, err);
    if (is_token(h)) {
        sid_buf il = token_integrity(process_token());
        bool auto_inh = true;
        { TokRef tk(h); if (tk) { tt::SysvScopedLock l(tk->lock); auto_inh = !tk->label_explicit; } }
        return kobj_sd(r.get(), pseudo_mapping(h, r.get()), what, &il, auto_inh);
    }   /* a token object's label: the integrity of the process that made it (a linked token too) */
    return kobj_sd(r.get(), pseudo_mapping(h, r.get()), what, nullptr, true, h);
}
/* the object types GetSecurityInfo/SetSecurityInfo take for a handle (the WOW64 key views and the
 * directory-service types only by name) */
static bool handle_type_ok(int type) { return (type >= 1 && type <= 7) || type == 11 /* SE_WMIGUID_OBJECT */; }
static WINAPI DWORD tt_GetSecurityInfo(HANDLE h, int type, DWORD what, void **owner, void **group, void **dacl, void **sacl, void **sd)
{
    if (!h) return ERROR_INVALID_HANDLE;
    if (!handle_type_ok(type)) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    std::vector<BYTE> k = sd_for_handle(h, type, what & 0x1F, &err);
    if (err) { tt_set_last_error(err); return err; }
    return return_sd(k, what, owner, group, dacl, sacl, sd);
}
/* the object, held as by a handle: tt_object_handle_unpin (util/named_object.h) */
static tt_object *open_named_kernel_obj(const char *n, DWORD need, DWORD *err)
{
    *err = 0;
    if (!n || !*n) { *err = ERROR_INVALID_PARAMETER; return nullptr; }
    DWORD pe = 0;
    char *pn = tt_pns_translate(n, &pe);
    if (pe) { *err = pe; return nullptr; }
    const char *nm = pn ? pn : n;
    tt_object *o = tt_named_open(nm);
    if (!o) {
        static const int types[] = { TT_OBJ_EVENT, TT_OBJ_MUTEX, TT_OBJ_SEMAPHORE, TT_OBJ_TIMER };
        for (int tp : types) {
            bool ex = false; DWORD se = 0;
            o = tt_shobj_named(tp, nm, nullptr, false, &ex, &se);
            if (o) break;
        }
    }
    if (!o) {
        tt_named_sec s; DWORD se = 0;
        if (tt_named_section_open(nm, -1, 0, 0, false, &s, &se)) {
            char *name_copy = strdup(nm);
            o = name_copy ? tt_object_new(TT_OBJ_MAPPING) : nullptr;
            if (o) {
                o->u.mapping.fd = s.fd; o->u.mapping.size = s.size; o->u.mapping.prot = s.prot;
                o->name = name_copy; o->handles = 1;
                if (s.hold >= 0) { o->u.mapping.hold = s.hold; o->u.mapping.slot = s.slot; o->u.mapping.held = true; }
            } else {
                free(name_copy);
                extern void tt_named_section_release(int fd, const char *name);
                if (s.hold >= 0) { tt_named_section_unhold(s.hold, s.slot, nm); close(s.hold); }
                else tt_named_section_release(s.fd, nm);
                close(s.fd);
                free(pn);
                *err = ERROR_NOT_ENOUGH_MEMORY;
                return nullptr;
            }
        }
    }
    free(pn);
    if (!o) { *err = ERROR_FILE_NOT_FOUND; return nullptr; }
    if (need) {
        if (DWORD ae = tt_object_access_check(o, need, false, nullptr)) {
            tt_object_handle_unpin(o);
            *err = ae;
            return nullptr;
        }
    }
    return o;
}
static DWORD named_security(const char *n, int type, DWORD what, void **o, void **g, void **d, void **s, void **sd)
{
    if (!n) return ERROR_INVALID_PARAMETER;
    if (type <= 0 || type > 13) return ERROR_INVALID_PARAMETER;
    if (type == 3 /* SE_PRINTER */) { tt_set_last_error(1801u /* ERROR_INVALID_PRINTER_NAME */); return 1801u; }
    if ((what & 8) && !priv_enabled(8)) return ERROR_PRIVILEGE_NOT_HELD;
    std::vector<BYTE> k;
    if (is_registry_type(type)) {
        DWORD e = 0;
        HANDLE key = open_named_key(n, type, tt_sec_info_rights(what, false), &e);
        if (!key) return e;
        k = tt_key_sd(key, what & 0x1F, &e);
        typedef LONG (WINAPI *close_t)(HANDLE);
        if (auto cl = (close_t)SEC_OBJ_CACHED_API("advapi32", "RegCloseKey")) cl(key);
        if (e) return e;
    } else if (type == 1 /* SE_FILE_OBJECT */) {
        tt::KeepErrno ke;
        char *u = nullptr;
        int fd = -1, dir = -1;
        if (DWORD e = file_open_sec(n, &u, &fd, &dir)) return e;
        stored_t st = stored_sd(fd, u);
        DWORD e = file_sec_access_check(fd, u, st, dir != 0, what, false);
        if (!e) k = file_sd_from_stored(fd, u, st, what & 0x1F, &e, dir);
        close(fd);
        free(u);
        if (e) return e;
    } else if (type == 6 /* SE_KERNEL_OBJECT */) {
        DWORD e = 0;
        tt_object *ko = open_named_kernel_obj(n, tt_sec_info_rights(what, false), &e);
        if (!ko) return e;
        k = kobj_sd(ko, kobj_mapping(ko), what & 0x1F, nullptr);
        tt_object_handle_unpin(ko);
    } else k = kobj_sd(nullptr, kobj_mapping(nullptr), what & 0x1F, nullptr);
    return return_sd(k, what, o, g, d, s, sd);
}
static WINAPI DWORD tt_GetNamedSecurityInfoW(const WCHAR *n, int type, DWORD what, void **o, void **g, void **d, void **s, void **sd)
{ TT_REG_CALL; std::string u; bool has; DWORD pe = 0; if (!read_w_u8(n, u, has, &pe)) return pe; return named_security(has ? u.c_str() : nullptr, type, what, o, g, d, s, sd); }
static WINAPI DWORD tt_GetNamedSecurityInfoA(const char *n, int type, DWORD what, void **o, void **g, void **d, void **s, void **sd)
{ TT_REG_CALL; std::string u; bool has; DWORD pe = 0; if (!read_a_u8(n, u, has, &pe)) return pe; return named_security(has ? u.c_str() : nullptr, type, what, o, g, d, s, sd); }
/* the parts given separately, as an absolute descriptor; the PROTECTED/UNPROTECTED flags of the
 * SECURITY_INFORMATION set the P control bit */
static SD_ sd_from_parts(DWORD what, void *o, void *g, void *d, void *s)
{
    SD_ sd = {}; sd.Revision = 1;
    sd.Owner = o; sd.Group = g; sd.Dacl = d; sd.Sacl = s;
    if (what & 4) sd.Control |= 0x4;
    if (what & 0x18) sd.Control |= 0x10;   /* the SACL, or its labels (LABEL_SECURITY_INFORMATION) */
    if (what & 0x80000000) sd.Control |= 0x1000;   /* PROTECTED_DACL_SECURITY_INFORMATION */
    if (what & 0x40000000) sd.Control |= 0x2000;   /* PROTECTED_SACL_SECURITY_INFORMATION */
    return sd;
}
/* SetSecurityInfo/SetNamedSecurityInfo (autoinh: they manage inheritance) and
 * SetKernelObjectSecurity/SetFileSecurity (the descriptor as given) on a handle */
static DWORD set_handle_sd(HANDLE h, int type, DWORD what, const SD_ *sd, bool autoinh)
{
    if (!h) return ERROR_INVALID_HANDLE;
    if (is_registry_type(type)) return key_store_handle(h, what, sd, autoinh, autoinh);
    if (type != 0 && type != 6 /* SE_KERNEL_OBJECT */ && type != 11 /* SE_WMIGUID_OBJECT */ &&
        (h == (HANDLE)(LONG_PTR)-1 || h == (HANDLE)(LONG_PTR)-2 || tt_is_pseudo_token(h)))
        return ERROR_INVALID_HANDLE;
    DWORD raw = 0;
    tt::Ref r = tt_ref_rights(h, 0, &raw);
    if (!r && !known_handle(h)) return ERROR_INVALID_HANDLE;
    if (tt_console_is_any_handle(h)) return ERROR_ACCESS_DENIED;
    if (r && r->type == TT_OBJ_FILE && r->u.file.pipe) {
        extern bool tt_pipe_client_disconnected(const tt_object *o);
        if (tt_pipe_client_disconnected(r.get())) return 233 /* ERROR_PIPE_NOT_CONNECTED */;
    }
    if (!r || r->type != TT_OBJ_KEY) if (DWORD e = handle_sec_access(raw, r.get(), what, true)) return e;
    if (is_file_object(r)) return store_sd(r->u.file.fd, NULL, what, sd, autoinh, false);
    if (r && r->type == TT_OBJ_KEY) return tt_key_store(h, what, sd, autoinh);
    if (is_token(h)) {
        sd_snap v;
        if (DWORD e = check_set_sd(sd, what & 0x1F, v, false)) return e;
        if (what & 0x10 /* LABEL_SECURITY_INFORMATION */) {
            TokRef tk(h);
            if (tk) { tt::SysvScopedLock l(tk->lock); tk->label_explicit = true; }
        }
        return r ? kobj_store(r.get(), what, sd, nullptr, false) : 0;
    }
    return kobj_store(r.get(), what, sd, h, false);
}
static bool peek_sid_valid(sid_buf &out, const void *sid)
{
    if (!sid) return false;
    BYTE hdr[8];
    if (!tt_peek_copy(hdr, sid, sizeof hdr)) return false;
    if (hdr[0] != 1 || hdr[1] > 15) return false;
    const size_t len = 8u + 4u * (size_t)hdr[1];
    if (!tt_peek_copy(out.b, sid, len)) return false;
    out.b[0] = 1;
    out.b[1] = hdr[1];
    return true;
}
static bool peek_acl_valid(std::vector<BYTE> &out, const ACL_ *acl)
{
    if (!acl) return false;
    ACL_ h{};
    if (!tt_peek_copy(&h, acl, sizeof h)) return false;
    if (h.AclSize < sizeof h) return false;
    if (!tt::try_vec_grow(out, h.AclSize)) return false;
    out.resize(h.AclSize);
    if (!tt_peek_copy(out.data(), acl, h.AclSize)) return false;
    memcpy(out.data(), &h, sizeof h);
    return acl_ok((const ACL_ *)out.data(), h);
}
struct sd_parts_snap {
    sid_buf o, g;
    std::vector<BYTE> d, s;
    SD_ sd{};
};
static bool snap_sd_parts(DWORD what, void *o, void *g, void *d, void *s, sd_parts_snap &out)
{
    void *po = nullptr, *pg = nullptr, *pd = nullptr, *ps = nullptr;
    if ((what & 1) && o) { if (!peek_sid_valid(out.o, o)) return false; po = out.o.b; }
    if ((what & 2) && g) { if (!peek_sid_valid(out.g, g)) return false; pg = out.g.b; }
    if ((what & 4) && d) { if (!peek_acl_valid(out.d, (const ACL_ *)d)) return false; pd = out.d.data(); }
    if ((what & 0x18) && s) { if (!peek_acl_valid(out.s, (const ACL_ *)s)) return false; ps = out.s.data(); }
    out.sd = sd_from_parts(what, po, pg, pd, ps);
    return true;
}
static WINAPI DWORD tt_SetSecurityInfo(HANDLE h, int type, DWORD what, void *o, void *g, void *d, void *s)
{
    if (!h) return ERROR_INVALID_HANDLE;
    if (!handle_type_ok(type)) return ERROR_INVALID_PARAMETER;
    sd_parts_snap parts;
    if (!snap_sd_parts(what, o, g, d, s, parts)) return ERROR_INVALID_PARAMETER;
    DWORD e = set_handle_sd(h, type, what, &parts.sd, true);
    if (e == ERROR_INVALID_HANDLE) tt_set_last_error(e);
    return e;
}
static DWORD set_named_security(const char *n, int type, DWORD what, void *o, void *g, void *d, void *s)
{
    if (!n) return ERROR_INVALID_PARAMETER;
    if (type <= 0 || type > 13) return ERROR_INVALID_PARAMETER;
    if (type == 3 /* SE_PRINTER */) { tt_set_last_error(1801u /* ERROR_INVALID_PRINTER_NAME */); return 1801u; }
    sd_parts_snap parts;
    if (!snap_sd_parts(what, o, g, d, s, parts)) return ERROR_INVALID_PARAMETER;
    if ((what & 8) && !priv_enabled(8)) return ERROR_PRIVILEGE_NOT_HELD;
    SD_ &sd = parts.sd;
    if (is_registry_type(type)) {
        DWORD e = 0;
        HANDLE key = open_named_key(n, type, tt_sec_info_rights(what, true), &e);
        if (!key) return e;
        e = tt_key_store(key, what, &sd, true);
        typedef LONG (WINAPI *close_t)(HANDLE);
        if (auto cl = (close_t)SEC_OBJ_CACHED_API("advapi32", "RegCloseKey")) cl(key);
        return e;
    }
    if (type == 6 /* SE_KERNEL_OBJECT */) {
        DWORD e = 0;
        tt_object *ko = open_named_kernel_obj(n, tt_sec_info_rights(what, true), &e);
        if (!ko) return e;
        e = kobj_store(ko, what, &sd, nullptr, false);
        tt_object_handle_unpin(ko);
        return e;
    }
    if (type != 1) { sd_snap v; return check_set_sd(&sd, what & 0x1F, v, true); }
    tt::KeepErrno ke;
    char *u = nullptr;
    int fd = -1, dir = -1;
    if (DWORD e = file_open_sec(n, &u, &fd, &dir)) return e;
    stored_t st = stored_sd(fd, u);
    DWORD e = file_sec_access_check(fd, u, st, dir != 0, what, true);
    if (!e) e = store_sd(fd, u, what, &sd, true, true);
    close(fd);
    free(u);
    return e;
}
static WINAPI DWORD tt_SetNamedSecurityInfoW(WCHAR *n, int type, DWORD what, void *o, void *g, void *d, void *s)
{
    TT_REG_CALL;
    if (type <= 0 || type > 13) return ERROR_INVALID_PARAMETER;
    if (!n) return ERROR_INVALID_PARAMETER;
    std::string u; bool has = false; DWORD pe = 0;
    if (!read_w_u8(n, u, has, &pe)) return pe == 998 ? ERROR_INVALID_PARAMETER : pe;
    return set_named_security(has ? u.c_str() : nullptr, type, what, o, g, d, s);
}
static WINAPI DWORD tt_SetNamedSecurityInfoA(char *n, int type, DWORD what, void *o, void *g, void *d, void *s)
{
    TT_REG_CALL;
    if (type <= 0 || type > 13) return ERROR_INVALID_PARAMETER;
    if (!n) return ERROR_INVALID_PARAMETER;
    std::string u; bool has = false; DWORD pe = 0;
    if (!read_a_u8(n, u, has, &pe)) return pe == 998 ? ERROR_INVALID_PARAMETER : pe;
    return set_named_security(has ? u.c_str() : nullptr, type, what, o, g, d, s);
}
/* SetFileSecurity/SetKernelObjectSecurity: BOOL with the error in GetLastError */
static BOOL set_file_security(const char *f, DWORD what, const SD_ *sd)
{
    tt::KeepErrno ke;
    char *u = nullptr;
    int fd = -1, dir = -1;
    DWORD e = file_open_sec(f, &u, &fd, &dir);
    if (!e) {
        stored_t st = stored_sd(fd, u);
        e = file_sec_access_check(fd, u, st, dir != 0, what, true);
        if (!e) e = store_sd(fd, u, what, sd, false);
        close(fd);
        free(u);
    }
    if (e) { tt_set_last_error(e); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetFileSecurityA(const char *f, DWORD what, SD_ *sd)
{ std::string u; bool has; DWORD pe = 0; if (!read_a_u8(f, u, has, &pe)) { tt_set_last_error(pe); return FALSE; } return set_file_security(has ? u.c_str() : nullptr, what, sd); }
static WINAPI BOOL tt_SetFileSecurityW(const WCHAR *f, DWORD what, SD_ *sd)
{ std::string u; bool has; DWORD pe = 0; if (!read_w_u8(f, u, has, &pe)) { tt_set_last_error(pe); return FALSE; } return set_file_security(has ? u.c_str() : nullptr, what, sd); }
static WINAPI BOOL tt_SetKernelObjectSecurity(HANDLE h, DWORD what, SD_ *sd)
{
    if (TT_64 && h && tt_console_is_any_handle(h)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if ((!sd && !h) || (sd && !tt_mem_readable(sd, 20))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    DWORD e = set_handle_sd(h, 6 /* SE_KERNEL_OBJECT */, what, sd, false);
    if (!sd && e == ERROR_INVALID_SECURITY_DESCR) e = 998;   /* sweep166, q1440.sec.SetKernelObjectSecurity.*.DACL_NULL_descriptor */
    if (e) { tt_set_last_error(e); return FALSE; }
    return TRUE;
}
/* NtSetSecurityObject / NtQuerySecurityObject */
static NTSTATUS_S win_to_nt(DWORD e)
{
    switch (e) {
    case 0: return 0;
    case ERROR_INVALID_HANDLE: return (NTSTATUS_S)0xC0000008;
    case ERROR_INVALID_PRIMARY_GROUP: return (NTSTATUS_S)0xC000005B;
    case ERROR_INSUFFICIENT_BUFFER: return (NTSTATUS_S)0xC0000023;
    case ERROR_ACCESS_DENIED: return (NTSTATUS_S)0xC0000022;
    case 50 /* ERROR_NOT_SUPPORTED */: return (NTSTATUS_S)0xC00000BB;
    case 233 /* ERROR_PIPE_NOT_CONNECTED */: return (NTSTATUS_S)0xC00000B0;   /* STATUS_PIPE_DISCONNECTED */
    case 112 /* ERROR_DISK_FULL */: return (NTSTATUS_S)0xC000007F;
    case 19 /* ERROR_WRITE_PROTECT */: return (NTSTATUS_S)0xC00000A2;
    case 1450 /* ERROR_NO_SYSTEM_RESOURCES */: return (NTSTATUS_S)0xC000009A;
    case 1018 /* ERROR_KEY_DELETED */: return (NTSTATUS_S)0xC000017C;
    case 1350 /* ERROR_NO_SECURITY_ON_OBJECT */: return (NTSTATUS_S)0xC00000D7;
    default: return (NTSTATUS_S)tt_sa_status(e, (NTSTATUS)0xC000000D);
    }
}
WINAPI NTSTATUS_S tt_sec::tt_NtSetSecurityObject(HANDLE h, DWORD what, SD_ *sd)
{
    NTSTATUS pst = 0;
    sd_snap v;
    const bool ok = sd_copy(v, sd, &pst);
    if (pst) return (NTSTATUS_S)pst;
    if (TT_64 && h && tt_console_is_any_handle(h)) return (NTSTATUS_S)0xC0000022;
    if (!h) return (NTSTATUS_S)0xC0000008;
    if (!tt::handle(h) && !known_handle(h)) return (NTSTATUS_S)0xC0000008;
    SD_ own = { v.rev, v.sbz1, (WORD)(v.ctrl & ~0x8000), (void *)v.part[0], (void *)v.part[1], (void *)v.part[2], (void *)v.part[3] };
    return win_to_nt(set_handle_sd(h, 6, what, ok ? &own : sd, false));
}
WINAPI NTSTATUS_S tt_sec::tt_NtQuerySecurityObject(HANDLE h, DWORD what, BYTE *sd, ULONG len, ULONG *need)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(need, sizeof(ULONG), &pst)) return (NTSTATUS_S)pst;
    if (len && !tt_probe_write_range(sd, len, &pst)) return (NTSTATUS_S)pst;
    if (!h || (!tt::handle(h) && !known_handle(h))) return (NTSTATUS_S)0xC0000008;
    DWORD err = 0;
    std::vector<BYTE> k = sd_for_handle(h, 6, what & 0x1F, &err);
    if (err) return win_to_nt(err);
    ULONG sz = (ULONG)k.size();
    if (sd && len >= sz && sz && !tt_mem_writable(sd, sz)) return (NTSTATUS_S)0xC0000005;
    if (!tt_poke(need, sz)) return (NTSTATUS_S)0xC0000005;
    if (!sd || len < sz) return (NTSTATUS_S)0xC0000023;
    if (sz && !tt_poke_copy(sd, k.data(), sz)) return (NTSTATUS_S)0xC0000005;
    return 0;
}
/* GetFileSecurity/GetKernelObjectSecurity: copy into the caller's buffer, *need the size */
static BOOL copy_sd(const std::vector<BYTE> &k, BYTE *sd, DWORD len, DWORD *need)
{
    if (!need || !tt_mem_writable(need, sizeof *need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    /* Probe sd writability BEFORE writing *need so an RW need + RO sd never leaves *need clobbered. */
    if (sd && len >= k.size() && k.size() && !tt_mem_writable(sd, k.size())) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!tt_poke(need, (DWORD)k.size())) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!sd || len < k.size()) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (k.size() && !tt_poke_copy(sd, k.data(), k.size())) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
static BOOL file_security(const char *path, DWORD what, BYTE *sd, DWORD len, DWORD *need)
{
    if (!path || !path[0]) { tt_set_last_error(123u /* ERROR_INVALID_NAME */); return FALSE; }
    tt::KeepErrno ke;
    char *u = nullptr;
    int fd = -1, dir = -1;
    if (DWORD e = file_open_sec(path, &u, &fd, &dir)) { tt_set_last_error(e); return FALSE; }
    stored_t st = stored_sd(fd, u);
    DWORD e = file_sec_access_check(fd, u, st, dir != 0, what, false);
    std::vector<BYTE> k;
    if (!e) k = file_sd_from_stored(fd, u, st, what & 0x1F, &e, dir);
    close(fd);
    free(u);
    if (e) { tt_set_last_error(e); return FALSE; }
    return copy_sd(k, sd, len, need);
}
static WINAPI BOOL tt_GetFileSecurityW(const WCHAR *f, DWORD what, BYTE *sd, DWORD len, DWORD *need)
{ std::string u; bool has; DWORD pe = 0; if (!read_w_u8(f, u, has, &pe)) { tt_set_last_error(pe); return FALSE; } return file_security(has ? u.c_str() : nullptr, what, sd, len, need); }
static WINAPI BOOL tt_GetFileSecurityA(const char *f, DWORD what, BYTE *sd, DWORD len, DWORD *need)
{ std::string u; bool has; DWORD pe = 0; if (!read_a_u8(f, u, has, &pe)) { tt_set_last_error(pe); return FALSE; } return file_security(has ? u.c_str() : nullptr, what, sd, len, need); }
static WINAPI BOOL tt_GetKernelObjectSecurity(HANDLE h, DWORD what, BYTE *sd, DWORD len, DWORD *need)
{
    if (!need || !tt_mem_writable(need, sizeof(DWORD)) || (len && (!sd || !tt_mem_writable(sd, len)))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    DWORD err = 0;
    std::vector<BYTE> k = sd_for_handle(h, 6, what & 0x1F, &err);
    if (err) { tt_set_last_error(err); return FALSE; }
    return copy_sd(k, sd, len, need);
}
/* ---- private object security (CreatePrivateObjectSecurity & co, RtlNewSecurityObject): the
 * descriptor of a new object of a program's own from its parent's and its creator's */
#define SEF_DACL_AUTO_INHERIT 0x01
#define SEF_SACL_AUTO_INHERIT 0x02
#define SEF_AVOID_PRIVILEGE_CHECK 0x08
#define SEF_AVOID_OWNER_CHECK 0x10
static DWORD assign_sd(const SD_ *parent, const SD_ *creator, bool container, DWORD flags, HANDLE token, const GENERIC_MAPPING_ *map, std::vector<BYTE> &out)
{
    TokRef t(token ? token : (HANDLE)(LONG_PTR)-6, 0x8);
    if (token && !t) return t.err ? t.err : ERROR_INVALID_HANDLE;
    sd_snap p, c;
    bool bad_acl;
    NTSTATUS pst = 0;
    if (parent && !sd_copy(p, parent, &pst, &bad_acl)) return bad_acl ? 1336 /* ERROR_INVALID_ACL */ : ERROR_INVALID_SECURITY_DESCR;
    if (creator && !sd_copy(c, creator, &pst, &bad_acl)) return bad_acl ? 1336 : ERROR_INVALID_SECURITY_DESCR;
    GENERIC_MAPPING_ gm{};
    if (!map || !tt_peek_copy(&gm, map, sizeof gm)) return ERROR_INVALID_PARAMETER;
    acl_overflow = false;
    if (!t && (!c.part[0] || !c.part[1])) return t.err ? t.err : ERROR_NO_TOKEN;
    sid_buf to, tg;
    if (t) { to = token_owner_sid(t.t); tt::SysvScopedLock l(t->lock); tg = t->group; }
    sd_view v = { { c.part[0] ? c.part[0] : to.b, c.part[1] ? c.part[1] : tg.b, NULL, NULL }, 0 };
    if (c.part[0] && !(flags & SEF_AVOID_OWNER_CHECK) && !(token ? (t && owner_allowed(c.part[0], t.t)) : owner_allowed(c.part[0]))) return ERROR_INVALID_OWNER;
    /* the DACL */
    eff_dacl pd; bool pinh = false;
    if (parent && (p.ctrl & 4) && p.part[3]) { pd.acl.assign(p.part[3], p.part[3] + ((const ACL_ *)p.part[3])->AclSize); pinh = inherits_any(pd, container); }
    std::vector<BYTE> dacl, sacl;
    bool cdacl = c.ctrl & 4, cdef = c.ctrl & 8;
    if (cdacl && (!cdef || !pinh)) {
        if (!c.part[3]) v.ctrl |= 4;
        else if ((flags & SEF_DACL_AUTO_INHERIT) && !(c.ctrl & 0x1000) && pinh) {
            eff_dacl e = compose_dacl(c.part[3], true, c.ctrl, true, &pd, container, v.part[0], v.part[1], &gm);
            std::vector<BYTE> m = mapped_acl((const ACL_ *)e.acl.data(), &gm);
            dacl = m; v.ctrl |= 4 | 0x400;
        } else { dacl = mapped_acl((const ACL_ *)c.part[3], &gm); v.ctrl |= 4 | (c.ctrl & 0x1000); if (flags & SEF_DACL_AUTO_INHERIT) v.ctrl |= 0x400; }
    } else if (pinh) {
        std::vector<BYTE> aces; WORD n = 0;
        inherit_aces((const ACL_ *)pd.acl.data(), container, v.part[0], v.part[1], &gm, aces, n);
        dacl = make_acl(aces, n); v.ctrl |= 4 | ((flags & SEF_DACL_AUTO_INHERIT) ? 0x400 : 0);
    } else if (t) {
        std::vector<BYTE> d = token_default_dacl(t.t);
        if (!d.empty()) { dacl = mapped_acl((const ACL_ *)d.data(), &gm); v.ctrl |= 4; }
    }
    if (!dacl.empty()) v.part[3] = dacl.data();
    /* the SACL */
    bool psinh = false; eff_dacl ps;
    if (parent && (p.ctrl & 0x10) && p.part[2]) { ps.acl.assign(p.part[2], p.part[2] + ((const ACL_ *)p.part[2])->AclSize); psinh = inherits_any(ps, container); }
    if ((c.ctrl & 0x10) && (!(c.ctrl & 0x20) || !psinh)) {
        if (!(flags & SEF_AVOID_PRIVILEGE_CHECK)) {
            if (sacl_needs_privilege((const ACL_ *)c.part[2]) && !(t && token_priv_enabled(t.t, 8))) return ERROR_PRIVILEGE_NOT_HELD;
            if (c.part[2]) {
                DWORD lim = t ? token_effective_il(t.t) : 12288u;
                if (sacl_label_needs_relabel((const ACL_ *)c.part[2], lim) && !(t && token_priv_enabled(t.t, 32))) return ERROR_PRIVILEGE_NOT_HELD;
            }
        }
        if (c.part[2]) { sacl = mapped_acl((const ACL_ *)c.part[2], &gm); v.part[2] = sacl.data(); }
        v.ctrl |= 0x10 | (c.ctrl & 0x2000);
    } else if (psinh) {
        std::vector<BYTE> aces; WORD n = 0;
        inherit_aces((const ACL_ *)ps.acl.data(), container, v.part[0], v.part[1], &gm, aces, n);
        sacl = make_acl(aces, n); v.part[2] = sacl.data(); v.ctrl |= 0x10 | ((flags & SEF_SACL_AUTO_INHERIT) ? 0x800 : 0);
    }
    if (acl_overflow) return 1336;   /* ERROR_INVALID_ACL: what the child inherits does not fit an ACL */
    out = build_sd(v, 0xF);
    return 0;
}
static BYTE *heap_copy(const std::vector<BYTE> &b) { BYTE *p = (BYTE *)tt_heap_alloc(b.size(), false); if (p) memcpy(p, b.data(), b.size()); return p; }
static WINAPI BOOL tt_CreatePrivateObjectSecurityEx(SD_ *parent, SD_ *creator, void **out, GUID *type, BOOL container, ULONG flags, HANDLE token, GENERIC_MAPPING_ *map)
{
    (void)type;
    if (!out) { tt_set_last_error(998); return FALSE; }
    bool out_ok = tt_mem_writable(out, sizeof *out);
    if (out_ok) tt_poke(out, (void *)nullptr);
    std::vector<BYTE> b;
    if (DWORD e = assign_sd(parent, creator, container, flags, token, map, b)) { tt_set_last_error(e); return FALSE; }
    if (!out_ok) { tt_set_last_error(998); return FALSE; }
    BYTE *p = heap_copy(b);
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_poke(out, (void *)p)) { tt_heap_free(p); tt_set_last_error(998); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_CreatePrivateObjectSecurity(SD_ *parent, SD_ *creator, void **out, BOOL container, HANDLE token, GENERIC_MAPPING_ *map)
{ return tt_CreatePrivateObjectSecurityEx(parent, creator, out, NULL, container, 0, token, map); }
static WINAPI BOOL tt_CreatePrivateObjectSecurityWithMultipleInheritance(SD_ *parent, SD_ *creator, void **out, GUID **types, ULONG ntypes, BOOL container, ULONG flags, HANDLE token, GENERIC_MAPPING_ *map)
{ (void)types; (void)ntypes; return tt_CreatePrivateObjectSecurityEx(parent, creator, out, NULL, container, flags, token, map); }
static WINAPI BOOL tt_DestroyPrivateObjectSecurity(void **sd)
{
    if (!sd) return TRUE;
    if (!tt_mem_writable(sd, sizeof *sd)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    void *old = nullptr;
    if (!tt_peek_copy(&old, sd, sizeof old) || !tt_poke(sd, (void *)nullptr)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (old) tt_heap_free(old);
    return TRUE;
}
static WINAPI BOOL tt_GetPrivateObjectSecurity(SD_ *obj, DWORD what, BYTE *out, DWORD len, DWORD *need)
{
    sd_snap v;
    NTSTATUS pst = 0;
    if (!sd_copy(v, obj, &pst)) { tt_set_last_error(ERROR_INVALID_SECURITY_DESCR); return FALSE; }
    std::vector<BYTE> k = finish_sd(v, what & 0x1F, nullptr);
    return copy_sd(k, out, len, need);
}
static WINAPI BOOL tt_SetPrivateObjectSecurityEx(DWORD what, SD_ *mod, void **obj, ULONG flags, GENERIC_MAPPING_ *map, HANDLE token)
{
    if (!obj) { tt_set_last_error(ERROR_INVALID_SECURITY_DESCR); return FALSE; }
    if (!tt_mem_writable(obj, sizeof *obj)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    void *old = nullptr;
    if (!tt_peek_copy(&old, obj, sizeof old)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!old) { tt_set_last_error(ERROR_INVALID_SECURITY_DESCR); return FALSE; }
    GENERIC_MAPPING_ gm{};
    if (map) {
        if (!tt_peek_copy(&gm, map, sizeof gm)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    } else {
        gm = *object_mapping(nullptr);
    }
    TokRef t(token ? token : (HANDLE)(LONG_PTR)-6, 0x8);
    if (token && !t) { tt_set_last_error(t.err ? t.err : ERROR_INVALID_HANDLE); return FALSE; }

    sd_snap in, cur;
    auto fault = [](const sd_snap &v) { if (v.bad) (void)*(const volatile BYTE *)v.bad; };   /* on Windows this runs in the program and faults there */
    if (!sd_copy(cur, (const SD_ *)old)) { fault(cur); tt_set_last_error(ERROR_INVALID_SECURITY_DESCR); return FALSE; }
    bool label = (what & 0x10) && !(what & 8);
    if (!mod || !sd_copy(in, mod)) { fault(in); tt_set_last_error(mod ? in.err : ERROR_INVALID_SECURITY_DESCR); return FALSE; }
    if ((what & 1) && !in.part[0]) { tt_set_last_error(ERROR_INVALID_SECURITY_DESCR); return FALSE; }
    if ((what & 2) && !in.part[1]) { tt_set_last_error(ERROR_INVALID_SECURITY_DESCR); return FALSE; }
    if (!(flags & SEF_AVOID_PRIVILEGE_CHECK)) {
        if ((what & 8) && !(t && token_priv_enabled(t.t, 8 /* SeSecurityPrivilege */))) {
            tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD);
            return FALSE;
        }
        if ((what & 0x18) && (in.ctrl & 0x10)) {
            DWORD lim = t ? token_effective_il(t.t) : 12288u;
            if (!token) lim = std::max(lim, 12288u);
            if (sacl_label_needs_relabel((const ACL_ *)in.part[2], lim) && !(t && token_priv_enabled(t.t, 32 /* SeRelabelPrivilege */))) {
                tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD);
                return FALSE;
            }
        }
    }
    if ((what & 1) && !(flags & SEF_AVOID_OWNER_CHECK) && !(token ? (t && owner_allowed(in.part[0], t.t)) : owner_allowed(in.part[0]))) {
        tt_set_last_error(ERROR_INVALID_OWNER);
        return FALSE;
    }
    set_parts sp; prepare_parts(in, what & 0xF, &gm, (flags & SEF_DACL_AUTO_INHERIT) != 0, sp);
    if ((what & 8) && (flags & SEF_SACL_AUTO_INHERIT) && sp.v.part[2]) sp.v.ctrl |= 0x0800;
    for (int i = 0; i < 4; i++) if (what & info_bit(i)) { cur.part[i] = sp.v.part[i]; cur.ctrl = (WORD)((cur.ctrl & ~part_ctrl[i]) | (sp.v.ctrl & part_ctrl[i])); }
    std::vector<BYTE> lab;
    if (label) {
        acl_overflow = false;
        lab = merge_labels((cur.ctrl & 0x10) ? (const ACL_ *)cur.part[2] : NULL, (in.ctrl & 0x10) ? (const ACL_ *)in.part[2] : NULL);
        if (acl_overflow) { tt_set_last_error(1336 /* ERROR_INVALID_ACL */); return FALSE; }
        cur.part[2] = lab.data(); cur.ctrl |= 0x10;
    }
    BYTE *n = heap_copy(build_sd(cur, 0xF));
    if (!n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_poke(obj, (void *)n)) { tt_heap_free(n); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    tt_heap_free(old);
    return TRUE;
}
static WINAPI BOOL tt_SetPrivateObjectSecurity(DWORD what, SD_ *mod, void **obj, GENERIC_MAPPING_ *map, HANDLE token)
{ return tt_SetPrivateObjectSecurityEx(what, mod, obj, 0, map, token); }
WINAPI NTSTATUS_S tt_sec::tt_RtlNewSecurityObjectEx(SD_ *parent, SD_ *creator, void **out, GUID *type, BOOLEAN container, ULONG flags, HANDLE token, GENERIC_MAPPING_ *map)
{
    (void)type;
    if (!out || !tt_mem_writable(out, sizeof *out)) return (NTSTATUS_S)0xC0000005;
    std::vector<BYTE> b;
    if (DWORD e = assign_sd(parent, creator, container, flags, token, map, b)) return e == ERROR_NO_TOKEN ? (NTSTATUS_S)0xC000007C : win_to_nt(e);
    BYTE *p = heap_copy(b);
    if (!p) return (NTSTATUS_S)0xC0000017;
    if (!tt_poke(out, (void *)p)) { tt_heap_free(p); return (NTSTATUS_S)0xC0000005; }
    return 0;
}
WINAPI NTSTATUS_S tt_sec::tt_RtlNewSecurityObject(SD_ *parent, SD_ *creator, void **out, BOOLEAN container, HANDLE token, GENERIC_MAPPING_ *map)
{ return tt_RtlNewSecurityObjectEx(parent, creator, out, NULL, container, 0, token, map); }
WINAPI NTSTATUS_S tt_sec::tt_RtlDeleteSecurityObject(void **sd)
{
    if (!sd) return 0;
    if (!tt_mem_writable(sd, sizeof *sd)) return (NTSTATUS_S)0xC0000005;
    void *old = nullptr;
    if (!tt_peek_copy(&old, sd, sizeof old) || !tt_poke(sd, (void *)nullptr)) return (NTSTATUS_S)0xC0000005;
    if (old) tt_heap_free(old);
    return 0;
}
/* EFS: Titania's drives are Linux directories without the Encrypting File System, so no file is ever
 * encrypted. DecryptFile on a file or directory that exists succeeds with nothing to do, as on an
 * unencrypted NTFS file (WiX Burn calls it on every file it caches); FileEncryptionStatus reports
 * FILE_SYSTEM_NOT_SUPPORT. */
static BOOL efs_target(const char *f)
{
    if (!f || !*f) { tt_set_last_error(f ? 3 /* ERROR_PATH_NOT_FOUND */ : ERROR_INVALID_PARAMETER); return FALSE; }
    char *u = tt_win_to_unix(f);
    if (!u) { tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */); return FALSE; }
    struct stat st;
    if (stat(u, &st) != 0) {
        int e = errno;
        free(u);
        tt_set_last_error(tt_errno_to_win(e));
        return FALSE;
    }
    free(u);
    return TRUE;
}
static WINAPI BOOL tt_DecryptFileA(const char *f, DWORD reserved)
{ (void)reserved; std::string u; bool has; DWORD pe = 0; if (!read_a_u8(f, u, has, &pe, tt_file_cp())) { tt_set_last_error(pe); return FALSE; } return efs_target(has ? u.c_str() : nullptr); }
static WINAPI BOOL tt_DecryptFileW(const WCHAR *f, DWORD reserved)
{ (void)reserved; std::string u; bool has; DWORD pe = 0; if (!read_w_u8(f, u, has, &pe)) { tt_set_last_error(pe); return FALSE; } return efs_target(has ? u.c_str() : nullptr); }
static BOOL encryption_status(const char *f, DWORD *status)   /* f: UTF-8 */
{
    if (!status) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(status, sizeof *status)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!efs_target(f)) return FALSE;
    if (!tt_poke(status, (DWORD)0)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }   /* FILE_ENCRYPTABLE: match Windows NTFS C: drive parity */
    tt_set_last_error(234 /* ERROR_MORE_DATA */);   /* Win11 26100 internal probe LastError parity */
    return TRUE;
}
static WINAPI BOOL tt_FileEncryptionStatusA(const char *f, DWORD *status)
{ std::string u; bool has; DWORD pe = 0; if (!read_a_u8(f, u, has, &pe, tt_file_cp())) { tt_set_last_error(pe); return FALSE; } return encryption_status(has ? u.c_str() : nullptr, status); }
static WINAPI BOOL tt_FileEncryptionStatusW(const WCHAR *f, DWORD *status)
{ std::string u; bool has; DWORD pe = 0; if (!read_w_u8(f, u, has, &pe)) { tt_set_last_error(pe); return FALSE; } return encryption_status(has ? u.c_str() : nullptr, status); }

TT_EXPORTS("advapi32", security_objects, TT_X(CreatePrivateObjectSecurity), TT_X(CreatePrivateObjectSecurityEx),
    TT_X(CreatePrivateObjectSecurityWithMultipleInheritance), TT_X(DestroyPrivateObjectSecurity), TT_X(GetPrivateObjectSecurity),
    TT_X(SetPrivateObjectSecurity), TT_X(SetPrivateObjectSecurityEx), TT_X(GetSecurityInfo), TT_X(GetNamedSecurityInfoW), TT_X(GetNamedSecurityInfoA),
    TT_X(SetSecurityInfo), TT_X(SetNamedSecurityInfoW), TT_X(SetNamedSecurityInfoA), TT_X(SetKernelObjectSecurity), TT_X(GetKernelObjectSecurity),
    TT_X(SetFileSecurityA), TT_X(SetFileSecurityW), TT_X(GetFileSecurityW), TT_X(GetFileSecurityA), TT_X(DecryptFileA), TT_X(DecryptFileW),
    TT_X(FileEncryptionStatusA), TT_X(FileEncryptionStatusW))
